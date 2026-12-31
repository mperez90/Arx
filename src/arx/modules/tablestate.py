"""Arx · tablestate — ¿hace la tabla de Arx en nftables lo que Arx escribió en ella? (0.1.2)

Que la tabla y sus cadenas estén no basta: apagada, con una cadena sin enganchar o con otra regla delante, lo que corta Arx no corta.
En cada barrido (y al momento, si el núcleo avisa de que otro la cambió: `tablewatch`) se compara lo que hay con lo que sale de cargar
el texto de Arx en una tabla de referencia (`nftrules`), expresión por expresión:

  · la tabla, encendida y sin otro dueño;
  · `input`, `forward` y `output`, enganchadas en su sitio y con todas las reglas que cortan;
  · en ellas, y en las que se alcanzan desde ellas, ninguna regla que Arx no escribiera que deje pasar algo antes de tiempo, lo mande a
    otra parte o lo cambie. Una que solo corta o cuenta no estorba;
  · los conjuntos de los bloqueos, como se crearon.

Si algo no está así, y sigue sin estarlo medio segundo después (otro proceso de Arx puede estar escribiéndola), se pone como estaba en
UNA transacción que solo toca eso: se quita la regla que sobra, se pone la que falta en su sitio, y se hace otra vez la cadena o el
conjunto que era otro, con lo que tenía dentro. Lo demás de la tabla (los conjuntos, las cadenas y las reglas de cada sensor) sigue como
está. Solo si eso no entra se escribe la tabla entera, con lo bloqueado y lo que le quedaba a cada cosa, y lo demás lo vuelve a poner
cada sensor en el barrido siguiente, como tras una recarga del cortafuegos. Es un aviso alto, con quién fue si se pudo saber, salvo que
la tabla sea de otra versión de Arx o de otro nft: entonces solo se pone la de ahora. Mientras no cambie la generación de nftables, no
cuesta nada."""
from __future__ import annotations

import collections
import contextlib
import functools
import hashlib
import math
import re
import subprocess
import sys
import threading
import time
from typing import NamedTuple

from arx import config, runcmd, stateseal
from arx.modules import cutchain, nftrules, vitals
from arx.textio import textlines

CHAINS = ("input", "forward", "output")
SETTLE_S, SETTLES = 0.5, 4             # algo mal se mira otra vez tras una pausa, hasta que dos miradas digan lo mismo
AGAIN_S = 600.0                        # escribirla no la dejó bien: no se repite antes de esto (se dice)
LOCK_S = 5.0                           # lo que se espera al cerrojo de los bloqueos; si no, en la vuelta siguiente
DARK_S = 300.0                         # una pieza que no se pudo comparar se vuelve a mirar, aunque la tabla no cambie
CHECKS, CHECKS_S = 60, 20.0            # lo que se pregunta a nft para saber qué elementos de los guardados no entran
STATE = "nft_table.json"
PORTS_MAX = 16
SERVICE = ("arx.slice/arx.service", "system.slice/arx.service")     # en su slice, o donde estaba antes de tenerlo
SOCKET = b"socket".hex()               # lo que llevan todas las que dejan pasar algo
_OUT = frozenset(("return", "goto"))   # en una cadena enganchada acaban con ella; en las demás se vuelve a la que llamó


class Defect(NamedTuple):
    what: str                  # "asleep", "owned", "unhooked", "passes", "missing", "set", "stale" (de otra versión de Arx o de nft)
    at: str                    # la cadena, el conjunto o el proceso
    which: str = ""            # la regla: su handle, o su texto


_lock = threading.Lock()
_seen: dict = {"at": None, "found": None, "until": math.inf}   # (generación, marca), lo que se vio entonces y hasta cuándo vale
_busy: list = [0]                      # las veces seguidas que otro proceso tenía el cerrojo
_wait: dict = {"until": float("-inf"), "for": None}
_sig: list = [None]                    # con qué nft se comparan (cutchain hace lo mismo con la suya)
_known: list = [None]                  # la marca apuntada en el estado
_events: collections.deque = collections.deque(maxlen=32)


# ── lo que tendría que haber ─────────────────────────────────────────────────
def _lines(cmds) -> list[str]:
    return [c if isinstance(c, str) else " ".join(c[1:]) for c in cmds]


@functools.cache
def _groups() -> dict[str, tuple[str, list[str]]]:
    """Las reglas de Arx que cortan, por piezas: {pieza: (el conjunto que dice si está puesta, sus órdenes)}. Cada pieza se pone
    aparte porque un núcleo o un nft pueden no admitirla."""
    from arx.modules import crowdsec
    from arx.modules.response import confinement, nft
    slow = nft.sshslow_sets("")
    return {"base": ("", _lines(nft.setup_cmds(""))),
            "net": ("block_net4", _lines(nft.net_cmds(""))),
            "scan": ("scan_block4", _lines(nft.scan_cmds(""))),
            "slow": ("sshslow4", [*slow, *(r for _m, _n, r in nft.SSHSLOW_RULES)]),
            "slownet": ("sshslow6n", [*slow[-1:], *nft.sshslow_net_sets(""), *(r for _m, _n, r in nft.SSHSLOW_NET_RULES)]),
            "confine": (confinement._CONFINE_SETS[2], _lines(confinement.confine_cmds(""))),
            "crowdsec": (next(iter(crowdsec.SETS.values())),
                         [*crowdsec.set_lines(), *(f"add rule inet arx {c} {r}" for c in ("input", "forward") for r in crowdsec.DROPS)])}


def _passes(sets, ports: list[list[int]]) -> dict[str, tuple[str, list[str]]]:
    """Y las que dejan pasar: la salida del propio Arx y lo que necesita un servicio confinado."""
    from arx.modules import selfnet
    from arx.modules.response import confinement
    out = {}
    from arx.modules import selfprotect
    if own := selfnet.own_cgroup() or next((c for c in SERVICE if selfprotect._cg_isdir(f"{selfprotect.CGROUP_ROOT}/{c}")),
                                           None):
        out["own"] = ("", _lines(selfnet.mark_rules("", own)))
    for level, name in confinement._CONFINE_SETS.items():
        if confinement._allow_set(level, 4) in sets:
            out[f"allow{level}"] = ("", _lines(confinement.allow_cmds(level, "")))
        if name in sets and ports:
            mark = f'comment "{confinement._SSH_LIVE_MARK}-{level}"'
            out[f"live{level}"] = ("", [f"add set inet arx {name} {{ typeof socket cgroupv2 level {level}; }}",
                                        *(f"add rule inet arx output {' '.join(confinement.ssh_live_rule(level, p))} {mark}" for p in ports)])
    return out


_RULE = re.compile(r"(?:add|insert) rule inet arx (\w+) (.*)")
_HOOK = re.compile(r" \{ type filter hook .*\}$")


def _text(lines: list[str]):
    """El guion para cargar esas órdenes en una tabla de referencia: con las cadenas sin enganchar y las reglas, en su orden."""
    def text(table: str) -> str:
        body = [f"add table inet {table}", *(f"add chain inet {table} {c}" for c in CHAINS)]
        body += [_HOOK.sub("", re.sub(r"^insert ", "add ", ln)).replace(" inet arx", f" inet {table}", 1) for ln in lines]
        return "\n".join(body) + "\n"
    return text


def _made(lines: list[str]) -> dict[str, str]:
    return {ln.split()[4]: ln for ln in lines if ln.startswith("add set ")}


def _meters(lines) -> set[str]:
    """Los conjuntos que crea una regla al ponerla: lo que cuenta su `meter`."""
    return {m for ln in lines for m in re.findall(r" meter (\w+) ", ln)}


class _Piece(NamedTuple):
    rules: dict                # {(cadena, lo que hace): su texto}
    sets: dict                 # {conjunto: (cómo es, su orden)}


def _piece(lines: list[str], sig: str) -> _Piece | None:
    """Una pieza, con lo que hace cada una de sus reglas en este núcleo. None si no la admite (o no se pudo saber)."""
    ref = nftrules.reference(_text(lines), sig)
    if not ref:
        return None
    said: dict[str, list[str]] = {}
    for m in filter(None, map(_RULE.fullmatch, lines)):
        said.setdefault(m.group(1), []).append(m.group(2))
    if any(len(ref.rules.get(chain, ())) != len(texts) for chain, texts in said.items()):
        return None
    made = _made(lines)
    return _Piece({(chain, r.does): t for chain, texts in said.items() for r, t in zip(ref.rules[chain], texts)},
                  {name: (ref.sets[name], ln) for name, ln in made.items() if name in ref.sets})


# ── lo que hay ───────────────────────────────────────────────────────────────
def _reached(rules: dict) -> list[tuple[str, nftrules.Rule, bool]]:
    """(cadena, regla, ¿es la propia cadena enganchada?) de todo lo que recorre un paquete."""
    out, seen = [], set()
    todo = [(c, True) for c in CHAINS]
    while todo:
        chain, first = todo.pop()
        if (chain, first) in seen:
            continue
        seen.add((chain, first))
        for r in rules.get(chain, ()):
            out.append((chain, r, first))
            todo += [(to, False) for what, to in r.acts if what in ("jump", "goto")]     # el `goto` ya cuenta donde está
    return out


def _lets_go(rule: nftrules.Rule, first: bool) -> bool:
    return any(what != "jump" and (first or what not in _OUT) for what, _to in rule.acts)


def _of_before(does: str, mine) -> bool:
    """¿Es la exención de un arranque anterior de Arx? La misma que la de ahora con un cgroup que ya no existe: no deja pasar nada."""
    from arx.modules import ctrescape
    words = does.split()
    for other in (m.split() for m in mine):
        apart = [(a, b) for a, b in zip(words, other) if a != b] if len(words) == len(other) else []
        if len(apart) == 1 and len(apart[0][0]) == len(apart[0][1]) and apart[0][0][:-16] == apart[0][1][:-16]:
            at = int.from_bytes(bytes.fromhex(apart[0][0][-16:]), sys.byteorder)      # el valor con el que se compara: su id
            return ctrescape.cgroup_path_of(at) is None
    return False


class _View(NamedTuple):
    table: nftrules.Table
    pieces: dict               # {pieza: _Piece | None} de las que están puestas; None: ahora no se pudo saber cómo son sus reglas
    passes: dict               # {pieza: _Piece | None} de las que dejan pasar
    found: tuple               # los Defect
    ways: dict                 # {pieza: sus órdenes} de las que dejan pasar

    def mine(self) -> dict:
        """{(cadena, lo que hace): su texto} de las reglas de Arx."""
        return {k: text for p in (*self.passes.values(), *self.pieces.values()) if p for k, text in p.rules.items()}

    def lines(self) -> dict[str, list[str]]:
        """{pieza: sus órdenes} de todas las que están puestas."""
        return {**self.ways, **{n: _groups()[n][1] for n in self.pieces}}

    def known(self) -> set[str]:
        """Los conjuntos de las piezas que se han podido comparar (y que no usa ninguna de las que no)."""
        good, dark = set(), set()
        for name, lines in self.lines().items():
            (good if self.passes.get(name) or self.pieces.get(name) else dark).update(_made(lines), _meters(lines))
        return good - dark


def _tag() -> str:
    """De qué texto y de qué nft es la tabla que se da por buena."""
    if _sig[0] is None:
        _sig[0] = nftrules.signature()
    return hashlib.sha256("\n".join([_sig[0], *(ln for _k, lines in _groups().values() for ln in lines)]).encode()).hexdigest()[:12]


def _state() -> dict:
    st = config.read_json(config.state_dir() / STATE, {})
    return st if isinstance(st, dict) else {}


def pinned(ports: list[int]) -> None:
    """Los puertos de SSH con los que se va a escribir la regla de las sesiones abiertas: seguirá siendo de Arx si luego cambian."""
    ports = sorted({int(p) for p in ports})
    with config.locked("nft_table"):
        st = _state()
        known = st.get("ports") or []
        if ports and ports not in known:
            config.write_json(config.state_dir() / STATE, {**st, "ports": [*known, ports][-PORTS_MAX:]}, soft=True)
    _seen["at"] = None


def _view() -> _View | None | bool:
    """Lo que hay y lo que no está como Arx lo escribió. False sin tabla (la pone quien la monta); None si no se pudo saber."""
    from arx.modules.response import policy
    t = nftrules.table()
    if not t:
        return t
    if t.flags & nftrules.OWNED:
        return _View(t, {}, {}, (Defect("owned", str(t.owner)),), {})
    found = [Defect("asleep", "")] if t.flags & nftrules.DORMANT else []
    for chain in CHAINS:
        at = nftrules.base(chain)
        if at is None:
            return None
        if at != nftrules.Base("filter", nftrules.HOOKS[chain], 0, nftrules.ACCEPT):
            found.append(Defect("unhooked", chain))
    sig = _sig[0] or nftrules.signature()
    pieces = {n: _piece(lines, sig) for n, (key, lines) in _groups().items() if not key or key in t.sets}
    st = _state()
    ports = [list(x) for x in st.get("ports") or [] if isinstance(x, list)]
    if (now := sorted(policy.ssh_ports())) and now not in ports:
        ports.append(now)
    ways = {n: lines for n, (_key, lines) in _passes(t.sets, ports).items()}
    v = _View(t, pieces, {n: _piece(lines, sig) for n, lines in ways.items()}, (), ways)
    there = {(chain, r.does) for chain, rules in t.rules.items() for r in rules}
    mine = v.mine()
    for p in filter(None, pieces.values()):
        found += [Defect("missing", chain, text) for (chain, does), text in p.rules.items() if (chain, does) not in there]
        found += [Defect("set", name) for name, (want, _line) in p.sets.items() if not _alike(t.sets.get(name), want)]
    if any(pieces.values()):
        blind = None in v.passes.values()      # sin saber cómo son las suyas, una que podría serlo no se juzga
        found += [Defect("passes", chain, str(r.handle)) for chain, r, first in _reached(t.rules) if _lets_go(r, first) and
                  (chain, r.does) not in mine and not (blind and SOCKET in r.does) and
                  not _of_before(r.does, [d for c, d in mine if c == chain])]
    if _foreign(st):                           # la escribió otra versión de Arx, u otro nft: sus reglas de entonces sobran
        gone = {d.which for d in found if d.what == "passes"}
        found += [Defect("stale", chain, str(r.handle)) for chain, r in _old(v, mine) if str(r.handle) not in gone]
    return v._replace(found=tuple(dict.fromkeys(found)))


def _old(v: _View, mine) -> list[tuple[str, nftrules.Rule]]:
    """Las reglas con los conjuntos de Arx (solo con ellos, o con el que crea una de las suyas) que no son las de ahora."""
    known = v.known()
    own = known & _meters(ln for ls in v.lines().values() for ln in ls)
    return [(c, r) for c in CHAINS for r in v.table.rules.get(c, ()) if (c, r.does) not in mine and r.sets and
            (known.issuperset(r.sets) or own.intersection(r.sets))]


def _alike(have: nftrules.Set | None, want: nftrules.Set) -> bool:
    """Mismo tipo de clave, mismas opciones y mismo plazo; y sin un techo más bajo que el suyo."""
    return have is not None and have[:4] == want[:4] and (have.size == 0 or have.size >= want.size > 0)


def look() -> tuple | None:
    """Los Defect de la tabla de Arx: vacío si está como la escribió (o si no está). None si no se pudo saber."""
    from arx.modules import response
    tag, gen = _tag(), response._ruleset_generation()
    if gen is not None and _seen["at"] == (gen, tag) and time.monotonic() < _seen["until"]:
        return _seen["found"]
    for _ in range(2):                 # la primera vez, cargar las tablas de referencia también sube la generación
        v = _view()
        if v is None:
            return None
        before, gen = gen, response._ruleset_generation()
        if before == gen:
            break
    found = v.found if v else ()
    dark = v and None in (*v.pieces.values(), *v.passes.values())
    _seen.update(at=(gen, tag) if gen is not None and before == gen else None, found=found,
                 until=time.monotonic() + DARK_S if dark else math.inf)
    return found


# ── escribirla otra vez ──────────────────────────────────────────────────────
_SCANS = ("scan4", "scan6")            # lo que se vio en los últimos minutos: no se guarda
_CHUNK = 500


def _saved(name: str) -> list[str] | None:
    """Los elementos de un conjunto, como se escriben para volver a ponerlos, con lo que le queda a cada uno. None si no se pudo leer."""
    try:
        r = runcmd.run(["nft", "list", "set", "inet", "arx", name], capture_output=True, text=True, timeout=30,
                       env={"LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    m = re.search(r"\belements = \{(.*?)\}", " ".join(textlines(r.stdout or "")), re.S)
    out = []
    for one in (m.group(1).split(",") if m else ()):
        one = " ".join(one.split())
        left = re.search(r" expires (\S+)$", one)
        if left:
            one = re.sub(r"(?: timeout \S+)? expires \S+$", f" timeout {left.group(1)}", one)
        if one:
            out.append(one)
    return out


def _elements(saved: dict[str, list[str]]) -> list[str]:
    return [f"add element inet arx {name} {{ {', '.join(items[i:i + _CHUNK])} }}"
            for name, items in saved.items() for i in range(0, len(items), _CHUNK)]


def _roomy(line: str, saved: dict[str, list[str]]) -> str:
    """La orden que crea un conjunto, con sitio para lo que se va a guardar en él."""
    from arx.modules.response import nft
    name, most = line.split()[4], nft._base.NFT_SET_SIZE
    n = len(saved.get(name, ()))
    return line.replace(f"size {most};", f"size {nft._sized(n)};") if name in nft._BLOCK_SETS and n > most else line


class _Row(NamedTuple):
    handle: int                # 0: no está puesta
    does: str
    text: str


def _place(rows: list[_Row], want: list[tuple[str, str]], at: int) -> int:
    """Pone en una cadena lo que le falta de una pieza: cada regla detrás de la anterior de su pieza, o delante de la siguiente; si no
    hay ninguna, en `at`. Devuelve dónde va la pieza siguiente."""
    for i, (does, text) in enumerate(want):
        have = [r.does for r in rows]
        if does and does in have:
            at = have.index(does) + 1
            continue
        if not i:
            at = next((have.index(d) for d, _t in want if d and d in have), at)
        rows.insert(at, _Row(0, does, text))
        at += 1
    return at


def _orders(chain: str, rows: list[_Row]) -> list[str]:
    """Las órdenes que ponen las que no están, cada una en su sitio entre las que ya están."""
    out, i = [], 0
    while i < len(rows):
        j = i
        while j < len(rows) and not rows[j].handle:
            j += 1
        new = [r.text for r in rows[i:j]]
        if i:
            out += [f"add rule inet arx {chain} position {rows[i - 1].handle} {t}" for t in reversed(new)]
        elif j < len(rows):
            out += [f"insert rule inet arx {chain} position {rows[j].handle} {t}" for t in new]
        else:
            out += [f"add rule inet arx {chain} {t}" for t in new]
        i = j + 1
    return out


def _in_order(v: _View, chain: str, dark) -> list[list[tuple[str, str]]]:
    """Las reglas de Arx en una cadena, por piezas y en su orden: lo que deja pasar, y lo que corta detrás. `dark`: de qué piezas de las
    que ahora no se pueden comparar van también, con su texto."""
    there, all_lines, out = {r.does for r in v.table.rules.get(chain, ())}, v.lines(), []
    for parts, names in ((v.passes, v.passes), (v.pieces, sorted(v.pieces, key=lambda n: n != "crowdsec"))):
        for name in names:
            p, lines = parts[name], all_lines[name]
            said = [m.group(2) for m in map(_RULE.fullmatch, lines) if m and m.group(1) == chain]
            want = [(d, t) for (c, d), t in p.rules.items() if c == chain] if p else [("", t) for t in said if name in dark]
            if name.startswith("live") and want:     # las de las sesiones de SSH abiertas: las que estaban o, si algo sigue confinado
                want = [x for x in want if x[0] in there] or \
                    (want[-1:] if any(_saved(n) != [] for n in _made(lines)) else [])      # (o no se sabe), la de ahora
            out.append(want[::-1] if parts is v.passes else want)  # las que dejan pasar se ponen siempre las primeras
    return out


def _mend(v: _View, others: bool, dark: bool):
    """El guion que pone bien lo que no lo está, sin tocar lo demás, con lo que se le dé para los conjuntos que hace otra vez.
    `others`: las reglas que no son de estas piezas también vuelven a una cadena que hay que hacer otra vez, con el texto que les da
    nft (None si no lo da); `dark`: si no, las de las piezas que ahora no se pueden comparar, con el suyo."""
    keys = {**{n: _groups()[n][0] for n, p in v.pieces.items() if not p}, **{n: next(iter(_made(v.ways[n])), "") for n, p in v.passes.items() if not p}}
    rules, mine = v.table.rules, v.mine()
    whole, short, remade = ({d.at for d in v.found if d.what == what} for what in ("unhooked", "missing", "set"))
    gone = {int(d.which) for d in v.found if d.what in ("passes", "stale")}
    touched = whole | short | {c for c, rs in rules.items() if any(r.handle in gone or remade.intersection(r.sets) for r in rs)}
    gone |= {r.handle for c, r in _old(v, mine) if c in touched}
    drops, chains, adds = [], [], []
    used = {n for c, rs in rules.items() if c not in touched for r in rs for n in r.sets}
    for chain in sorted(touched):
        rows, again = [], [r for r in rules.get(chain, ()) if chain in whole or remade.intersection(r.sets)]
        texts = nftrules.texts(chain) if others and any((chain, r.does) not in mine for r in again) else {}
        for r in rules.get(chain, ()):
            if r.handle in gone:
                continue
            if r not in again:
                rows.append(_Row(r.handle, r.does, ""))
                used.update(r.sets)
            elif text := mine.get((chain, r.does)) or texts.get(r.handle):
                rows.append(_Row(0, r.does, text))
            elif others:
                return None
        spot, blind = 0, {n for n, key in keys.items() if dark and not others and (chain in whole or any(key in r.sets for r in again))}
        for want in _in_order(v, chain, blind) if chain in CHAINS else ():
            spot = _place(rows, want, spot)
        if chain in whole:
            chains += [f"add chain inet arx {chain}", f"flush chain inet arx {chain}", f"delete chain inet arx {chain}",
                       next(ln for ln in _groups()["base"][1] if ln.startswith(f"add chain inet arx {chain} {{"))]
        else:
            stay = {r.handle for r in rows}
            drops += [f"delete rule inet arx {chain} handle {r.handle}" for r in rules.get(chain, ()) if r.handle not in stay]
        adds += _orders(chain, rows)
    clears = [f"delete set inet arx {n}" for n in sorted(remade | _meters(adds) - used) if n in v.table.sets]
    news = {n: line for p in v.pieces.values() if p for n, (_want, line) in p.sets.items() if n in remade}

    def script(saved: dict[str, list[str]]) -> str:
        lines = [*drops, *chains, *clears, *(_roomy(ln, saved) for ln in news.values()), *_elements(saved), *adds]
        return "\n".join([*lines, ""])
    return script


def _script(v: _View, dark: bool, cut: str):
    """La tabla entera, de nuevo, en una transacción: hasta que entra corta la de antes, y desde que entra, esta. `dark`: también con
    las piezas que ahora no se pueden comparar."""
    v = v._replace(pieces={n: p for n, p in v.pieces.items() if p or dark}, passes={n: p for n, p in v.passes.items() if p or dark})
    lines = [ln for n in v.pieces for ln in _groups()[n][1] if n != "crowdsec" or ln.startswith("add set ")]
    lines += [ln for n in v.passes for ln in _made(v.ways[n]).values()]
    first = v._replace(pieces={n: p for n, p in v.pieces.items() if n == "crowdsec"})
    for chain in CHAINS:               # lo que deja pasar, delante; detrás, las decisiones de fuera, y después lo demás
        lines += [f"insert rule inet arx {chain} {t}" for want in reversed(_in_order(first, chain, first.lines())) for _d, t in reversed(want)]

    def script(saved: dict[str, list[str]]) -> str:
        made = [_roomy(ln, saved) if ln.startswith("add set ") else ln for ln in dict.fromkeys(lines)]
        kept = _elements({n: saved[n] for n in _made(lines) if n in saved})
        return "\n".join(["add table inet arx", "delete table inet arx", *made, *kept]) + "\n" + cut
    return script


def _keep(names) -> dict[str, list[str]]:
    """Lo que tienen esos conjuntos, para volver a ponerlo."""
    saved = {n: _saved(n) for n in sorted(set(names) - set(_SCANS))}
    if lost := [n for n, items in saved.items() if items is None]:
        vitals.swallowed("tablestate._write", RuntimeError(f"could not be read: {', '.join(lost)}"))
    return {n: items for n, items in saved.items() if items}


def _load(scripts, names, lock: bool = True, run=None) -> bool:
    """Carga el primero de esos guiones que entre, con lo que tienen esos conjuntos. Leerlo y volver a ponerlo va de una vez con el
    cerrojo de los bloqueos. Si algo no entra (un servicio que ya no está, algo de un conjunto que era de otra clase), se busca qué es
    con una copia y sin el cerrojo, que mientras tanto se puede bloquear y soltar, y se carga lo de entonces sin ello: lo que falte lo
    repone el barrido desde el registro. `run`: quien carga el guion, si no es `nftrules._load`."""
    out: set[tuple[str, str]] = set()
    for script in filter(None, scripts):
        for searched in (False, True):
            with _blocks_lock() if lock else contextlib.nullcontext():
                kept = _keep(names)
                saved = {n: good for n, items in kept.items() if (good := [x for x in items if (n, _which(x)) not in out])}
                if not (text := script(saved)) or (run or nftrules._load)(text):
                    if less := [f"{len(kept[n]) - len(saved.get(n, ()))} of {n}" for n in kept if saved.get(n) != kept[n]]:
                        vitals.swallowed("tablestate._load", RuntimeError(f"left out: {', '.join(less)}"))
                    return True
            if searched or not saved or not nftrules.fits(script({})):
                break                      # no es lo guardado: el siguiente
            out |= _misfits(script, saved)
    return False


def _which(item: str) -> str:
    """Un elemento, sin el plazo que le queda."""
    return item.split(" timeout ", 1)[0]


def _misfits(script, saved: dict[str, list[str]]) -> set[tuple[str, str]]:
    """Los elementos guardados que no entran con ese guion: por mitades, sin cargar nada. Lo que no dé tiempo a mirar cuenta como que no."""
    asked, until = [0], time.monotonic() + CHECKS_S

    def look_in(name: str, items: list[str]) -> set[tuple[str, str]]:
        late = asked[0] >= CHECKS or time.monotonic() > until
        asked[0] += 1
        if not late and nftrules.fits(script({name: items})):
            return set()
        half = len(items) // 2
        return {(name, _which(x)) for x in items} if late or not half else look_in(name, items[:half]) | look_in(name, items[half:])
    return set().union(*(look_in(n, items) for n, items in saved.items()))


def _write(v: _View) -> bool:
    """Pone la tabla como Arx la escribió. LockTimeout si otro proceso de Arx está cambiando los bloqueos y no acaba."""
    from arx.modules import sweepcache
    from arx.modules.response import nft
    kinds = {d.what for d in v.found}
    try:
        if "asleep" in kinds:
            nftrules._load("add table inet arx\n")
        remade = {d.at for d in v.found if d.what == "set"}
        done = _load((_mend(v, others, dark) for others, dark in ((True, True), (False, True), (False, False))),
                     remade & v.table.sets.keys(), lock=bool(remade))
        if not done or set(look() or ()) & set(v.found):      # no entra, o sigue mal lo mismo
            return _whole(v)
        if kinds - {"asleep", "passes", "stale"}:             # quien tocó eso pudo llevarse lo de los sensores: que lo miren
            nft._tracking.update(ok_until=0.0, epoch=nft._tracking["epoch"] + 1)
        return True
    finally:
        sweepcache.forget(("nft",))
        nft._kernel_verified.update(gen=None)


def _blocks_lock():
    """El cerrojo de los bloqueos, desde que se lee lo que tiene un conjunto hasta que se vuelve a poner: lo que otro proceso de Arx
    bloquee o suelte va antes o después, nunca en medio."""
    return config.locked(timeout=LOCK_S, soft=True)


def _whole(v: _View) -> bool:
    """La tabla entera, cuando no entra solo lo que falta."""
    from arx.modules import dnsowner, profile
    from arx.modules.response import nft
    want = profile.enforced_now()
    cut = cutchain.text() if want else ""
    names = {n for name in v.pieces for n in _made(_groups()[name][1])} | {n for ls in v.ways.values() for n in _made(ls)}
    scripts = [_script(v, dark, extra) for dark in (True, False)
               for extra in dict.fromkeys((cut + "".join(w["text"] for w in want.values()), cut, ""))]
    done = any(_load(scripts, kept, run=lambda text: dnsowner.remade(lambda: nftrules._load(text))) for kept in (names & v.table.sets.keys(), ()))
    if done:
        nft._tracking.update(ok_until=0.0, handle=None, epoch=nft._tracking["epoch"] + 1)   # los sensores ponen otra vez lo suyo
    return done


def check(who=(), pause=None) -> dict | None:
    """Mira la tabla y, si no está como Arx la escribió, la escribe otra vez. Lo que pasó, o None si no hay nada que contar (o si ya la
    está mirando otro hilo). `pause`: cómo espera entre dos miradas."""
    if not _lock.acquire(blocking=False):
        return None
    try:
        found = look()
        if not found:
            if found is not None:
                _remember()
                _busy[0] = 0
            return None
        for _ in range(SETTLES):       # ¿la está escribiendo otro proceso de Arx?
            (pause or time.sleep)(SETTLE_S)
            before, found = found, look()
            if not found:
                return None
            if found == before:
                break
        news = not _foreign(_state())
        if (sig := nftrules.signature()) != _sig[0]:      # nft se actualizó: las reglas eran del de antes
            _sig[0], _seen["at"], news = sig, None, False
        t0 = time.monotonic()
        if t0 < _wait["until"] and _wait["for"] == found:
            return None
        v = _view()
        if not v or not v.found:
            return None
        owned = v.found[0].what == "owned"
        try:
            done, _busy[0] = not owned and _write(v), 0
        except config.LockTimeout as err:      # en la vuelta siguiente; si tampoco se puede, se dice una vez
            vitals.counted("tablestate.check", err)
            _busy[0] += 1
            if _busy[0] != 2:
                return None
            done = False
        left = look() if done else v.found
        if not left:
            _remember()
        elif not _busy[0]:
            _wait.update(until=time.monotonic() + AGAIN_S, **{"for": left})
        if not news and not left:
            return None
        event = {"at": time.time(), "found": v.found, "left": left or (), "who": list(who)[:4],
                 "ms": round((time.monotonic() - t0) * 1000)}
        _events.append(event)
        return event
    finally:
        _lock.release()


def _foreign(st: dict) -> bool:
    """¿La tabla puede ser de otra versión de Arx o de otro nft? Lo apuntado no casa con esto, o este guardián acaba de
    volver de una versión anterior instalada con permiso y aún no ha visto la tabla entera."""
    return st.get("tag") != _tag() or (_known[0] is None and stateseal.came_back())


def _remember() -> None:
    """La tabla está entera: si mañana no lo está con este mismo texto y este mismo nft, la cambió alguien."""
    tag = _tag()
    if _known[0] == tag:
        return
    with config.locked("nft_table"):
        st = _state()
        if st.get("tag") == tag or config.write_json(config.state_dir() / STATE, {**st, "tag": tag}, soft=True):
            _known[0] = tag


# ── lo que se cuenta ─────────────────────────────────────────────────────────
def findings() -> list[dict]:
    """Lo que no estaba como Arx lo escribió desde el barrido anterior, en un aviso, y cómo quedó."""
    from arx.i18n import tr
    from arx.modules import tablewatch
    events = [_events.popleft() for _ in range(len(_events))]
    if not events:
        return []
    found = list(dict.fromkeys(d for e in events for d in e["found"]))
    left = events[-1]["left"]
    names, unit = tablewatch._culprits([e for e in events if e["who"]] or [{"who": tablewatch.lately()}])
    calm = unit and not left and len(events) <= tablewatch.RELOADS   # la recarga del firewall del host trae lo que guarde su fichero
    by = ", ".join(names[:4]) or tr("someone with root (it could not be seen who)")
    says = {"asleep": tr("the whole table was switched off"), "owned": tr("another process ({at}) keeps the table for itself"),
            "unhooked": tr("the chain {at} no longer saw the traffic"), "passes": tr("a rule in {at} let traffic skip Arx's"),
            "missing": tr("rules of Arx's were missing or were others in {at}"), "set": tr("the set {at} was another")}
    where: dict[str, list[str]] = {}
    for d in found:
        kind = "missing" if d.what == "stale" else d.what
        if d.at not in where.setdefault(kind, []):
            where[kind].append(d.at)
    what = "; ".join(says[k].replace("{at}", ", ".join(ats[:4]) + ("…" if len(ats) > 4 else "")) for k, ats in where.items())
    if left:
        end = tr("it could not be put back: Arx's blocks may not be cutting")
    else:
        end = tr("written again, with every block, in {ms} ms", ms=max(e["ms"] for e in events))
    owner = next((int(d.at) for d in left if d.what == "owned" and d.at.isdigit()), None)
    return [{"sev": "info" if calm else "high", "kind": "nft_table_changed", "detail": tr("{who} changed Arx's nftables table: {what}; {end}", who=by, what=what, end=end),
             "why": (tr("while that process is alive nobody else can change the table: end it (pid {pid}) and Arx writes it again. ",
                        pid=owner) if owner else "") +
             (tr("the rules of the host firewall were loaded again and brought an earlier copy of Arx's table: nothing to do") if calm else
              tr("only someone with root does this, and it leaves Arx's blocks without effect; if it was not you, look at that session")),
             "target": {"by": [w for e in events for w in e["who"]][:4], "found": [list(d) for d in found[:16]],
                        "left": [list(d) for d in left[:16]], **({"pid": owner} if owner else {}), **({"unit": unit} if calm else {})},
             "fp_key": "nft_table_changed|" + ",".join(sorted(where)) + "|" + ",".join(sorted(n.split(" (")[0] for n in names[:4])) +
             (", pending" if left else "")}]

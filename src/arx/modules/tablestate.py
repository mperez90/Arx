"""Arx · tablestate — ¿hace la tabla de Arx en nftables lo que Arx escribió en ella? (0.1.2)

Que la tabla y sus cadenas estén no basta: apagada, con una cadena sin enganchar o con otra regla delante, lo que corta Arx no corta.
En cada barrido (y al momento, si el núcleo avisa de que otro la cambió: `tablewatch`) se compara lo que hay con lo que sale de cargar
el texto de Arx en una tabla de referencia (`nftrules`), expresión por expresión:

  · la tabla, encendida y sin otro dueño;
  · `input`, `forward` y `output`, enganchadas en su sitio y con todas las reglas que cortan;
  · en ellas, y en las que se alcanzan desde ellas, ninguna regla que Arx no escribiera que deje pasar algo antes de tiempo, lo mande a
    otra parte o lo cambie. Una que solo corta o cuenta no estorba;
  · los conjuntos de los bloqueos, como se crearon.

Si algo no está así, y sigue sin estarlo medio segundo después (otro proceso de Arx puede estar escribiéndola), se escribe otra vez en
UNA transacción, con lo bloqueado y lo que le quedaba a cada cosa; el resto de la tabla lo vuelve a poner cada sensor en el barrido
siguiente, como tras una recarga del cortafuegos. Es un aviso alto, con quién fue si se pudo saber, salvo que la tabla sea de otra
versión de Arx o de otro nft: entonces solo se escribe la de ahora. Mientras no cambie la generación de nftables, no cuesta nada."""
from __future__ import annotations

import collections
import functools
import hashlib
import os
import re
import subprocess
import sys
import threading
import time
from typing import NamedTuple

from arx import config, runcmd
from arx.modules import cutchain, nftrules, vitals
from arx.textio import textlines

CHAINS = ("input", "forward", "output")
SETTLE_S, SETTLES = 0.5, 4             # algo mal se mira otra vez tras una pausa, hasta que dos miradas digan lo mismo
AGAIN_S = 600.0                        # escribirla no la dejó bien: no se repite antes de esto (se dice)
STATE = "nft_table.json"
PORTS_MAX = 16
SERVICE = ("arx.slice/arx.service", "system.slice/arx.service")     # en su slice, o donde estaba antes de tenerlo
SOCKET = b"socket".hex()               # lo que llevan todas las que dejan pasar algo
_OUT = frozenset(("return", "goto"))   # en una cadena enganchada acaban con ella; en las demás se vuelve a la que llamó


class Defect(NamedTuple):
    what: str                  # "asleep", "owned", "unhooked", "passes", "missing", "set"
    at: str                    # la cadena, el conjunto o el proceso
    which: str = ""            # la regla: su handle, o su texto


_lock = threading.Lock()
_seen: dict = {"at": None, "found": None}             # (generación, marca) y lo que se vio entonces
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
    if own := selfnet.own_cgroup() or next((c for c in SERVICE if os.path.isdir(f"/sys/fs/cgroup/{c}")), None):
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
    made = {ln.split()[4]: ln for ln in lines if ln.startswith("add set ")}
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
    pieces: dict               # {pieza: _Piece} de las que están puestas
    passes: dict               # {pieza: _Piece | None} de las que dejan pasar
    found: tuple               # los Defect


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
        return _View(t, {}, {}, (Defect("owned", str(t.owner)),))
    found = [Defect("asleep", "")] if t.flags & nftrules.DORMANT else []
    for chain in CHAINS:
        at = nftrules.base(chain)
        if at is None:
            return None
        if at != nftrules.Base("filter", nftrules.HOOKS[chain], 0, nftrules.ACCEPT):
            found.append(Defect("unhooked", chain))
    sig = _sig[0] or nftrules.signature()
    pieces = {n: p for n, (key, lines) in _groups().items() if not key or key in t.sets if (p := _piece(lines, sig)) is not None}
    ports = [list(x) for x in _state().get("ports") or [] if isinstance(x, list)]
    if (now := sorted(policy.ssh_ports())) and now not in ports:
        ports.append(now)
    passes = {n: _piece(lines, sig) for n, (_key, lines) in _passes(t.sets, ports).items()}
    there = {(chain, r.does) for chain, rules in t.rules.items() for r in rules}
    mine = {k for p in (*pieces.values(), *passes.values()) if p for k in p.rules}
    for p in pieces.values():
        found += [Defect("missing", chain, text) for (chain, does), text in p.rules.items() if (chain, does) not in there]
        found += [Defect("set", name) for name, (want, _line) in p.sets.items() if not _alike(t.sets.get(name), want)]
    if pieces:
        blind = None in passes.values()        # sin saber cómo son las suyas, una que podría serlo no se juzga
        found += [Defect("passes", chain, str(r.handle)) for chain, r, first in _reached(t.rules) if _lets_go(r, first) and
                  (chain, r.does) not in mine and not (blind and SOCKET in r.does) and
                  not _of_before(r.does, [d for c, d in mine if c == chain])]
    return _View(t, pieces, passes, tuple(dict.fromkeys(found)))


def _alike(have: nftrules.Set | None, want: nftrules.Set) -> bool:
    """Mismo tipo de clave, mismas opciones y mismo plazo; y sin un techo más bajo que el suyo."""
    return have is not None and have[:4] == want[:4] and (have.size == 0 or have.size >= want.size > 0)


def look() -> tuple | None:
    """Los Defect de la tabla de Arx: vacío si está como la escribió (o si no está). None si no se pudo saber."""
    from arx.modules import response
    tag, gen = _tag(), response._ruleset_generation()
    if gen is not None and _seen["at"] == (gen, tag):
        return _seen["found"]
    for _ in range(2):                 # la primera vez, cargar las tablas de referencia también sube la generación
        v = _view()
        if v is None:
            return None
        before, gen = gen, response._ruleset_generation()
        if before == gen:
            break
    found = v.found if v else ()
    _seen.update(at=(gen, tag) if gen is not None and before == gen else None, found=found)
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


def _script(v: _View, saved: dict[str, list[str]], cut: str) -> str:
    """La tabla entera, de nuevo, en una transacción: hasta que entra corta la de antes, y desde que entra, esta."""
    from arx.modules.response import nft
    lines, groups = [], _groups()
    for name in v.pieces:
        lines += [ln for ln in groups[name][1] if name != "crowdsec" or ln.startswith("add set ")]
    if "crowdsec" in v.pieces:         # delante de lo demás, y detrás de lo que deja pasar
        lines += [f"insert rule inet arx {chain} {text}" for (chain, _d), text in v.pieces["crowdsec"].rules.items()]
    there = {(chain, r.does) for chain, rules in v.table.rules.items() for r in rules}
    for name, p in reversed([(n, p) for n, p in v.passes.items() if p]):
        rules = list(p.rules.items())
        if name.startswith("live"):    # las de las sesiones de SSH abiertas: las que estaban o, si algo sigue confinado, la de ahora
            rules = [x for x in rules if x[0] in there] or (rules[-1:] if any(map(saved.get, p.sets)) else [])
        lines += [ln for _want, ln in p.sets.values()]
        lines += [f"insert rule inet arx {chain} {text}" for (chain, _d), text in rules]
    for name, items in saved.items():
        if name in nft._BLOCK_SETS and len(items) > nft._base.NFT_SET_SIZE:
            lines = [ln.replace(f"size {nft._base.NFT_SET_SIZE};", f"size {nft._sized(len(items))};") if f" {name} {{" in ln else ln
                     for ln in lines]
        lines += [f"add element inet arx {name} {{ {', '.join(items[i:i + _CHUNK])} }}" for i in range(0, len(items), _CHUNK)]
    return "\n".join(["add table inet arx", "delete table inet arx", *dict.fromkeys(lines)]) + "\n" + cut


def _write(v: _View) -> bool:
    """Escribe la tabla otra vez. Si algo de lo guardado no entra (un servicio que ya no está, un conjunto que era de otra clase), se
    prueba sin ello: lo que falte lo repone el barrido desde el registro."""
    from arx.modules import profile, sweepcache
    from arx.modules.response import nft
    want = profile.enforced_now()
    names = {n for p in (*v.pieces.values(), *v.passes.values()) if p for n in p.sets if n in v.table.sets and n not in _SCANS}
    saved = {n: _saved(n) for n in sorted(names)}
    if lost := [n for n, items in saved.items() if items is None]:
        vitals.swallowed("tablestate._write", RuntimeError(f"could not be read: {', '.join(lost)}"))
    saved = {n: items for n, items in saved.items() if items}
    plain = {n: items for n, items in saved.items() if n in v.pieces.get("base", _Piece({}, {})).sets}
    cut = cutchain.text() if want else ""
    try:
        return any(nftrules._load(_script(v, *a)) for a in
                   ((saved, cut + "".join(w["text"] for w in want.values())), (saved, cut), (plain, cut), ({}, cut)))
    finally:
        sweepcache.forget(("nft",))
        nft._tracking.update(ok_until=0.0, handle=None, epoch=nft._tracking["epoch"] + 1)   # los sensores ponen otra vez lo suyo
        nft._kernel_verified.update(gen=None)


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
            return None
        for _ in range(SETTLES):       # ¿la está escribiendo otro proceso de Arx?
            (pause or time.sleep)(SETTLE_S)
            before, found = found, look()
            if not found:
                return None
            if found == before:
                break
        news = _state().get("tag") == _tag()
        if (sig := nftrules.signature()) != _sig[0]:      # nft se actualizó: las reglas eran del de antes
            _sig[0], _seen["at"], news = sig, None, False
        t0 = time.monotonic()
        if t0 < _wait["until"] and _wait["for"] == found:
            return None
        v = _view()
        if not v or not v.found:
            return None
        owned = v.found[0].what == "owned"
        done = not owned and _write(v)
        left = look() if done else v.found
        if left:
            _wait.update(until=time.monotonic() + AGAIN_S, **{"for": left})
        else:
            _remember()
        if not news and not left:
            return None
        event = {"at": time.time(), "found": v.found, "left": left or (), "who": list(who)[:4],
                 "ms": round((time.monotonic() - t0) * 1000)}
        _events.append(event)
        return event
    finally:
        _lock.release()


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
        if d.at not in where.setdefault(d.what, []):
            where[d.what].append(d.at)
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

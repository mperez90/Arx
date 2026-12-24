"""Arx · nftrules — las reglas que tiene el núcleo en una cadena, comparadas con las que Arx escribió (0.1.2).

Cada versión de nft escribe las reglas a su manera, y el texto de un listado no sirve para compararlas. Aquí se comparan las
EXPRESIONES que guarda el núcleo, por netlink: lo que de verdad se ejecuta con cada paquete. Las de referencia las hace el
mismo `nft` del host, cargando el texto de Arx en una tabla aparte, sin enganchar, que se lee y se borra (unas decenas de
milisegundos, una vez por proceso y por versión de nft). Dos cadenas son iguales si tienen las mismas reglas, en el mismo orden
y con las mismas expresiones; los contadores no cuentan, y un conjunto anónimo se compara por lo que tiene dentro.

  · `read(cadena)`         las reglas que hay ahora: su handle, sus expresiones y su comentario;
  · `base(cadena)`         cómo está enganchada: tipo, gancho, prioridad y política;
  · `dormant(tabla)`       si la tabla está apagada (sus cadenas no ven ningún paquete);
  · `table()`              la tabla entera: cómo está, sus reglas por cadena y cómo son sus conjuntos;
  · `expected(texto)`      las reglas que salen de ese texto, para compararlas con las de `read`; `reference`, la tabla entera;
  · `texts(cadena)`        el texto de sus reglas, para volver a poner una; `fits(guion)`, si entraría, sin cargarlo;
  · `signature()`          de qué nft son esas expresiones: con otro, se vuelven a escribir;
  · `host_listing()`       el cortafuegos del equipo, sin la tabla de Arx y sin lo que guardan los conjuntos: el único sitio
                           de Arx que lista el cortafuegos entero.
"""
from __future__ import annotations

import errno
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import threading
from typing import NamedTuple

from arx import runcmd
from arx.modules import vitals
from arx.textio import textlines

TRIES = 3                      # un volcado con otro cambio por medio se repite
GETCHAIN, NEWCHAIN = 4, 3
GETSET, NEWSET = 10, 9
GETSETELEM, NEWSETELEM = 13, 12
CHAIN_TABLE, CHAIN_NAME, CHAIN_HOOK, CHAIN_POLICY, CHAIN_TYPE = 1, 3, 4, 5, 7
HOOK_NUM, HOOK_PRIORITY = 1, 2
TABLE_FLAGS, TABLE_OWNER = 2, 7
DORMANT, OWNED = 1, 2
RULE_CHAIN, RULE_EXPRESSIONS, RULE_USERDATA = 2, 4, 7
SET_NAME, SET_FLAGS, SET_KEY_LEN, SET_DESC, SET_TIMEOUT = 2, 3, 5, 9, 11
DYNAMIC = 0x20                 # nft lo pone en un conjunto según qué más lleve su guion: no dice nada
EXPR_NAME, EXPR_DATA = 1, 2
ELEM_KEY, ELEM_DATA, ELEM_FLAGS, ELEM_KEY_END = 1, 2, 3, 10
ACCEPT = 1                     # NF_ACCEPT, la política de una cadena base
HOOKS = {"prerouting": 0, "input": 1, "forward": 2, "output": 3, "postrouting": 4}
# lo que cambia solo mientras se usan, por expresión: no es parte de la regla
_MOVES = {b"counter": (1, 2), b"quota": (4,), b"last": (1, 2)}
_ANON = re.compile(rb"^__(?:set|map)\d+$")
_NAMED = {b"lookup": (1,), b"dynset": (1,), b"objref": (4,)}   # el atributo que dice qué conjunto usa
_LIBS = ("/usr/lib/*/libnftables.so*", "/usr/lib*/libnftables.so*", "/lib/*/libnftables.so*", "/usr/local/lib*/libnftables.so*")
_known: dict[tuple[str, str], tuple] = {}
_lock = threading.Lock()


class Rule(NamedTuple):
    handle: int
    does: str                  # sus expresiones, normalizadas
    mark: str                  # su comentario
    acts: tuple = ()           # lo que saca a un paquete de la cadena sin cortarlo, o lo cambia: (qué, a dónde)
    sets: tuple = ()           # los conjuntos con nombre que usa


class Set(NamedTuple):
    flags: int
    key: int                   # lo que ocupa su clave
    fields: str                # y cada una de sus partes
    timeout: int               # ms
    size: int                  # 0: sin tope


class Table(NamedTuple):
    flags: int
    owner: int                 # el proceso que la tiene para él solo (0: nadie)
    rules: dict                # {cadena: [Rule…]}
    sets: dict                 # {nombre: Set}


class Base(NamedTuple):
    kind: str                  # "filter"
    hook: int
    priority: int
    policy: int


# ── leer ─────────────────────────────────────────────────────────────────────
def _tlv(data: bytes):
    from arx.modules import nftnl
    return nftnl._attrs(data)


def _ask(msg: int, dump: bool, *attrs: tuple[int, str]):
    from arx.modules import dnsearly as nl
    try:
        return nl._nft_request(msg, b"".join(nl._nla(a, v.encode() + b"\0") for a, v in attrs), dump=dump)
    except (OSError, AttributeError):   # AttributeError: sin netlink (no es Linux)
        return None


def _settled(read):
    """Lo que da `read`, sin otro cambio de nftables por medio. None si no hubo manera."""
    from arx.modules import response
    for _ in range(TRIES):
        gen = response._ruleset_generation()
        got = read()
        if gen is None or got is None:
            return None
        if response._ruleset_generation() == gen:
            return got
    return None


def _inside(name: str, table: str) -> bytes | None:
    """Lo que tiene un conjunto anónimo (su nombre lo pone el núcleo): la huella de sus elementos."""
    got = _ask(GETSETELEM, True, (1, table), (2, name))
    if not isinstance(got, list):
        return None
    out = []
    for kind, body in got:
        if kind != NEWSETELEM:
            continue
        for k, v in _tlv(body):
            if k == 3:
                out += [b"".join(struct.pack("=H", a) + b for a, b in _tlv(e)
                                 if a in (ELEM_KEY, ELEM_DATA, ELEM_FLAGS, ELEM_KEY_END)) for _k, e in _tlv(v)]
    return b"<" + hashlib.sha256(b"|".join(sorted(out))).hexdigest()[:16].encode() + b">"


def _one(name: bytes, data: bytes, table: str) -> bytes | None:
    """Una expresión: su nombre y sus atributos, sin lo que cambia al usarla."""
    out = [name]
    for k, v in _tlv(data):
        if k in _MOVES.get(name, ()):
            continue
        if k in _NAMED.get(name, ()) and _ANON.match(v.rstrip(b"\0")):
            v = _inside(v.rstrip(b"\0").decode(), table)
            if v is None:
                return None
        out.append(struct.pack("=H", k) + v)
    return b"\0".join(x.hex().encode() for x in out)


def _mark(userdata: bytes) -> str:
    """El comentario de una regla: nft lo guarda en los datos de usuario (tipo 0, tamaño, texto)."""
    off = 0
    while off + 2 <= len(userdata):
        kind, size = userdata[off], userdata[off + 1]
        if kind == 0:
            return userdata[off + 2:off + 2 + size].rstrip(b"\0").decode("utf-8", "replace")
        off += 2 + size
    return ""


# el veredicto de una regla, y dónde va el registro que escriben las expresiones que cambian algo del paquete o de su conexión
_VERDICTS = {1: "accept", 3: "queue", -3: "jump", -4: "goto", -5: "return"}
_WRITES = {b"payload": 5, b"meta": 3, b"ct": 4, b"exthdr": 7}
_ELSEWHERE = frozenset((b"queue", b"notrack", b"tproxy", b"flow_offload", b"synproxy", b"nat", b"masq", b"redir"))
_TRACE = struct.pack("!I", 12)     # `meta nftrace set`: solo para seguir un paquete


def _act(name: bytes, data: bytes) -> tuple[str, str] | None:
    at = dict(_tlv(data))
    if name in _ELSEWHERE:
        return name.decode(), ""
    if name == b"immediate" and at.get(1, b"\1").strip(b"\0") == b"":        # hacia el registro del veredicto
        verdict = dict(_tlv(dict(_tlv(at.get(2, b""))).get(2, b"")))
        code = struct.unpack("!i", verdict[1])[0] if len(verdict.get(1, b"")) == 4 else 0
        what = _VERDICTS.get(code if code < 0 else code & 0xFF)
        return (what, verdict.get(2, b"").rstrip(b"\0").decode("utf-8", "replace")) if what else None
    if name == b"lookup" and at.get(3, b"\1").strip(b"\0") == b"":           # un `vmap`: el veredicto, según el elemento
        return "vmap", ""
    if _WRITES.get(name) in at and not (name == b"meta" and at.get(2) == _TRACE):
        return "writes", ""
    return None


def _uses(name: bytes, data: bytes) -> list[str]:
    return [n.decode("utf-8", "replace") for k, v in _tlv(data) if k in _NAMED.get(name, ()) and not _ANON.match(n := v.rstrip(b"\0"))]


def _rule(body: bytes, table: str) -> Rule | None:
    handle, does, mark, acts, sets = 0, [], "", [], []
    for k, v in _tlv(body):
        if k == 3 and len(v) >= 8:
            handle = struct.unpack("!Q", v[:8])[0]
        elif k == RULE_USERDATA:
            mark = _mark(v)
        elif k == RULE_EXPRESSIONS:
            for _k, e in _tlv(v):
                parts = dict(_tlv(e))
                one = _one(parts.get(EXPR_NAME, b"").rstrip(b"\0"), parts.get(EXPR_DATA, b""), table)
                if one is None:
                    return None
                does.append(one)
                if act := _act(parts.get(EXPR_NAME, b"").rstrip(b"\0"), parts.get(EXPR_DATA, b"")):
                    acts.append(act)
                sets += _uses(parts.get(EXPR_NAME, b"").rstrip(b"\0"), parts.get(EXPR_DATA, b""))
    return Rule(handle, b" ".join(does).decode(), mark, tuple(acts), tuple(sets))


def _rules(chain: str, table: str) -> list[Rule] | None:
    got = _by_chain(table, chain)
    return None if got is None else got.get(chain, [])


def _by_chain(table: str, chain: str = "") -> dict[str, list[Rule]] | None:
    """{cadena: sus reglas, en orden} de una cadena, o de toda la tabla."""
    from arx.modules import dnsearly as nl
    got = _ask(nl.NFT_MSG_GETRULE, True, (nl.NFTA_RULE_TABLE, table), *([(nl.NFTA_RULE_CHAIN, chain)] if chain else ()))
    if isinstance(got, int):
        return {} if got == errno.ENOENT else None
    if got is None:
        return None
    out: dict[str, list[Rule]] = {}
    for body in (body for kind, body in got if kind == nl.NFT_MSG_NEWRULE):
        rule = _rule(body, table)
        if rule is None:
            return None
        out.setdefault(dict(_tlv(body)).get(RULE_CHAIN, chain.encode()).rstrip(b"\0").decode("utf-8", "replace"), []).append(rule)
    return out


def _sets(table: str) -> dict[str, Set] | None:
    got = _ask(GETSET, True, (1, table))
    if not isinstance(got, list):
        return {} if got == errno.ENOENT else None
    out = {}
    for at in (dict(_tlv(body)) for kind, body in got if kind == NEWSET):
        desc = dict(_tlv(at.get(SET_DESC, b"")))
        out[at.get(SET_NAME, b"").rstrip(b"\0").decode("utf-8", "replace")] = Set(
            _be(at.get(SET_FLAGS)) & ~DYNAMIC, _be(at.get(SET_KEY_LEN)), desc.get(2, b"").hex(), _be(at.get(SET_TIMEOUT)), _be(desc.get(1)))
    return out


def _be(v: bytes | None) -> int:
    return int.from_bytes(v or b"", "big")


def table(name: str = "arx") -> Table | None | bool:
    """La tabla entera, de una vez. False si no existe; None si no se pudo saber."""
    def whole():
        info = _info(name)
        rules, sets = (_by_chain(name), _sets(name)) if info else (None, None)
        return info if not info else None if rules is None or sets is None else Table(*info, rules, sets)
    return _settled(whole)


def read(chain: str, table: str = "arx") -> list[Rule] | None:
    """Las reglas de una cadena, en su orden. Vacío si no existe; None si el núcleo no contesta como se espera."""
    return _settled(lambda: _rules(chain, table))


def base(chain: str, table: str = "arx") -> Base | None | bool:
    """Cómo está enganchada una cadena base. False si no existe o no está enganchada; None si no se pudo saber."""
    got = _ask(GETCHAIN, False, (CHAIN_TABLE, table), (CHAIN_NAME, chain))
    if isinstance(got, int):
        return False if got == errno.ENOENT else None
    body = next((b for kind, b in got or () if kind == NEWCHAIN), None)
    if body is None:
        return None
    at = dict(_tlv(body))
    if CHAIN_HOOK not in at:
        return False
    hook = dict(_tlv(at[CHAIN_HOOK]))
    try:
        return Base(at.get(CHAIN_TYPE, b"").rstrip(b"\0").decode(), struct.unpack("!I", hook[HOOK_NUM])[0],
                    struct.unpack("!i", hook[HOOK_PRIORITY])[0], struct.unpack("!I", at[CHAIN_POLICY])[0])
    except (KeyError, struct.error):
        return None


def dormant(table: str = "arx") -> bool | None:
    """¿Está la tabla apagada? Sus cadenas siguen ahí, sin engancharse a nada. False también si no existe; None si no se pudo
    saber."""
    info = _info(table)
    return bool(info[0] & DORMANT) if info else info


def _info(table: str) -> tuple[int, int] | None | bool:
    """(sus flags, su dueño). False si no existe; None si no se pudo saber."""
    from arx.modules import dnsearly as nl
    got = _ask(nl.NFT_MSG_GETTABLE, False, (nl.NFTA_TABLE_NAME, table))
    if isinstance(got, int):
        return False if got == errno.ENOENT else None
    body = next((b for kind, b in got or () if kind == nl.NFT_MSG_NEWTABLE), None)
    if body is None:
        return None
    at = dict(_tlv(body))
    return _be(at.get(TABLE_FLAGS)), _be(at.get(TABLE_OWNER))


# ── lo que tendría que haber ─────────────────────────────────────────────────
def signature() -> str:
    """De qué nft salen las expresiones: el programa y su biblioteca, por su tamaño y su fecha."""
    seen = []
    for p in sorted({os.path.realpath(p) for p in (runcmd.tool("nft") or "/usr/sbin/nft", *(x for g in _LIBS for x in glob.glob(g)))}):
        try:
            st = os.stat(p)
        except OSError:   # no está
            continue
        seen.append(f"{p}:{st.st_size}:{st.st_mtime_ns}")
    return hashlib.sha256("\n".join(seen).encode()).hexdigest()[:8]


_TABLE_LINE = re.compile(r"table (\w+) ([A-Za-z_.][A-Za-z0-9_.\-]*)")


def _list(*args: str, timeout: float) -> str | None:
    """La salida de `nft`, siempre con -t: sin los elementos de los conjuntos con nombre."""
    try:
        r = runcmd.run(["nft", "-t", *args], capture_output=True, text=True, timeout=timeout, errors="replace",
                       env={"LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (r.stdout or "") if r.returncode == 0 else None


def host_listing(as_json: bool = False, timeout: float = 10):
    """El cortafuegos del equipo: las tablas que no son de Arx, con sus cadenas y sus reglas, y sin lo que guardan los
    conjuntos con nombre. En texto o, con `as_json`, como lo da `nft -j` ({"nftables": [...]}). None si no se pudo leer.

    La tabla de Arx se queda fuera porque a quien pregunta no le sirve y es la que más cuesta: nft busca el nombre del
    cgroup de cada elemento recorriendo cgroupfs, y con miles de conexiones anotadas tarda decenas de segundos."""
    js = ("-j",) if as_json else ()
    for _ in range(2):                       # una tabla que se va entre las dos órdenes: se vuelve a mirar
        tables = _list("list", "tables", timeout=timeout)
        if tables is None:
            return None
        lines = [x.strip() for x in textlines(tables) if x.strip()]
        found = [_TABLE_LINE.fullmatch(x) for x in lines]
        if not all(found):
            break                            # un nombre que no se puede escribir en una orden: todas juntas
        names = [m.groups() for m in found if m.groups() != ("inet", "arx")]
        if not names:
            return {"nftables": []} if as_json else ""
        out = _list(*js, "; ".join(f"list table {family} {name}" for family, name in names), timeout=timeout)
        if out is not None:
            return _joined(out) if as_json else out
    out = _list(*js, "list", "ruleset", timeout=timeout)
    return out if out is None or not as_json else _joined(out)


def _joined(text: str) -> dict | None:
    """Los documentos de `nft -j` (uno por orden) en uno solo; None si no se entienden."""
    read, objs, at = json.JSONDecoder(), [], 0
    try:
        while at < len(text):
            if text[at].isspace():
                at += 1
                continue
            doc, at = read.raw_decode(text, at)
            objs += doc["nftables"]
    except (ValueError, KeyError, TypeError):
        return None
    return {"nftables": objs}


_HANDLE = re.compile(r"\s*(\S.*?) # handle (\d+)")


def texts(chain: str, table: str = "arx") -> dict[int, str]:
    """{handle: el texto} de las reglas de una cadena, como las escribe este nft: para volver a poner una que no es de quien
    pregunta. Vacío si no se pudieron leer."""
    out = _list("-a", "list", "chain", "inet", table, chain, timeout=10) or ""
    return {int(m.group(2)): m.group(1) for m in map(_HANDLE.fullmatch, textlines(out)) if m and not m.group(1).endswith("{")}


def _load(script: str, *options: str) -> bool:
    try:
        return runcmd.run(["nft", *options, "-f", "-"], input=script, capture_output=True, text=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def fits(script: str) -> bool:
    """¿Entraría ese guion? El núcleo lo mira entero y no cambia nada."""
    return _load(script, "-c")


def expected(text, chain: str, sig: str) -> tuple[str, ...] | None:
    """Las expresiones que salen de cargar ese texto: `text(tabla)` da el guion completo para esa tabla, con la cadena sin
    enganchar. None si no se pudo (entonces vale lo que sepa quien pregunta sin compararlas)."""
    return _loaded(text, chain, sig, lambda name: tuple(r.does for r in read(chain, name) or ()))


def reference(text, sig: str) -> Table | None:
    """La tabla entera que sale de ese texto, para compararla con la de verdad. None si no se pudo."""
    return _loaded(text, "", sig, table)


def _loaded(text, what: str, sig: str, get):
    """Lo que da `get(tabla)` con ese texto cargado en una tabla aparte, que se quita. Se recuerda; lo vacío, no."""
    key = (sig, hashlib.sha256(f"{what}\n{text('arx')}".encode()).hexdigest()[:12])
    with _lock:
        if key in _known:
            return _known[key]
        name = f"arx_ref_{key[1]}"
        gone = f"add table inet {name}\ndelete table inet {name}\n"
        got = None
        if _load(gone + text(name)):
            try:
                got = get(name)
            finally:
                if not _load(gone):
                    vitals.swallowed("nftrules._loaded", RuntimeError("the reference table could not be removed"))
        if got:
            _known[key] = got
        return got or None

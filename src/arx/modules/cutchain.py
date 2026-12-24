"""Arx · cutchain — la cadena que corta lo que un servicio vigilado abre fuera de lo permitido (0.1.2).

Es una cadena base propia (`cut`, en la salida, detrás de `output`) y su texto es siempre el mismo: la tabla, los sets, la
cadena y sus reglas, en UNA transacción. Vale igual si falta todo que si no falta nada: la cadena se vacía y se vuelve a
escribir en el mismo paso, y ningún paquete la ve a medias. Por eso la puede poner cualquiera de los tres:

  · Arx, al montar su tabla;
  · cada servicio vigilado, antes de arrancar (el `ExecStartPre` de su drop-in carga FILE y después su lista);
  · `tablewatch`, en cuanto alguien vacía el firewall.

Cada regla lleva en su comentario la huella del texto y del nft que las carga: así se sabe de qué versión son las del núcleo. Y
si lo son, se comparan una a una, por lo que hacen, con las que ese texto da (`nftrules`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import struct
import sys

from arx.modules import nftnl, nftrules
from arx.textio import textlines

CHAIN = "cut"
PRIORITY = 10                  # detrás de `output` (0), que anota y avisa antes de que esta corte
LEVELS = (2, 3, 4, 5)          # la altura del cgroup de un servicio: x.service en un slice, hasta tres slices más hondo
FILE = "cut.nft"
# Lo que se anota de lo cortado: hasta DENIED_BURST destinos distintos de una vez por servicio y luego DENIED_RATE. Uno que
# insiste contra miles no llena el conjunto de todos ni el aviso. El corte va en su propia regla, para todo.
DENIED_RATE, DENIED_BURST, DENIED_SIZE = "20/minute", 200, 65535
EPHEMERAL = 32768              # de aquí en adelante el núcleo elige los puertos de origen: por debajo, los de un servidor
CAP_DENIED = "cap_denied"
LOADED = ("watched2", "ok4", "ok6")   # lo que carga cada servicio
BARRED = ("barred4", "barred6")        # y lo que se le quitó de lo permitido
AS_BASE = nftrules.Base("filter", nftrules.HOOKS["output"], PRIORITY, nftrules.ACCEPT)
_nft: list = [None]                    # la huella del nft con el que se escribió la última vez
_PROTO = {"tcp": 6, "udp": 17}
_last: list = [None]                   # (generación de nftables, marca, cómo estaba): mientras no cambien, está igual


def key(level: int, fam: str) -> str:
    """La clave con la que se anota y se compara una conexión: el servicio, el protocolo, la dirección y el puerto."""
    return f"socket cgroupv2 level {level} . meta l4proto . {'ip' if fam == '4' else 'ip6'} daddr . th dport"


def sets() -> list[str]:
    out = ["add set inet arx watched2 { typeof socket cgroupv2 level 2; }"]
    for fam in ("4", "6"):
        out += [*(f"add set inet arx {name}{fam} {{ typeof {key(2, fam)}; flags interval; }}" for name in ("ok", "barred")),
                f"add set inet arx denied{fam} {{ typeof {key(2, fam)}; flags dynamic,timeout; timeout 1d; size {DENIED_SIZE}; }}"]
    return [f"add counter inet arx {CAP_DENIED}",
            f"add set inet arx {CAP_DENIED} {{ typeof socket cgroupv2 level 2; flags dynamic,timeout; timeout 2h; size 4096; }}",
            f"add set inet arx {CAP_DENIED}_o {{ type uid; flags dynamic,timeout; timeout 1h; size 1024; }}", *out]


def deny(level: int, fam: str) -> list[str]:
    """Lo que un servicio de ese nivel abre fuera de lo permitido, o hacia lo que se le quitó, cada cosa en su regla: se anota
    (con un límite por servicio), se cuenta lo que pasa del límite, y se corta."""
    k, out = key(level, fam), []
    for head in (f"socket cgroupv2 level {level} @watched2 {k} != @ok{fam}", f"socket cgroupv2 level {level} @watched2 {k} @barred{fam}"):
        out += [f"{head} {k} != @denied{fam} update @{CAP_DENIED} {{ socket cgroupv2 level {level} limit rate {DENIED_RATE} "
                f"burst {DENIED_BURST} packets }} add @denied{fam} {{ {k} }}",
                f'{head} {k} != @denied{fam} counter name "{CAP_DENIED}" update @{CAP_DENIED}_o {{ meta skuid counter }}',
                f"{head} drop"]
    return out


def rules() -> list[str]:
    """Solo se miran las conexiones que se abren hacia fuera, TCP y UDP; el resto deja la cadena en sus primeras reglas. De TCP,
    lo que abre es el primer paquete (SYN sin ACK), lo siga o no el núcleo: así tampoco cuentan como nuevas las respuestas de un
    servidor cuando se vacía la tabla de conexiones. De UDP, lo que el núcleo ve nuevo; y si no lo sigue (`notrack`, lo habitual
    en un servidor de DNS con mucha carga), lo que no sale de un puerto de servidor."""
    return ["ct state established,related accept", "meta oifname lo accept", "meta l4proto != tcp meta l4proto != udp accept",
            "tcp flags & (syn | ack) != syn accept",
            f"ct state invalid,untracked udp sport < {EPHEMERAL} accept",
            *(r for level in LEVELS for fam in ("4", "6") for r in deny(level, fam))]


def tag() -> str:
    if _nft[0] is None:
        _nft[0] = nftrules.signature()
    return "arx-cut-" + hashlib.sha256("\n".join([str(PRIORITY), _nft[0], *rules()]).encode()).hexdigest()[:8]


def _written(table: str) -> str:
    """El texto para esa tabla. En la que no es la de Arx (la de referencia) la cadena no se engancha a nada."""
    mark = tag()
    hook = f" {{ type filter hook output priority {PRIORITY}; policy accept; }}" if table == "arx" else ""
    return "\n".join([f"add table inet {table}", *(ln.replace(" inet arx ", f" inet {table} ", 1) for ln in sets()),
                      f"add chain inet {table} {CHAIN}{hook}", f"flush chain inet {table} {CHAIN}",
                      *(f'add rule inet {table} {CHAIN} {r} comment "{mark}"' for r in rules())]) + "\n"


def text() -> str:
    _nft[0] = nftrules.signature()   # se va a cargar ahora: la marca, con el nft que lo carga
    return _written("arx")


def in_listing(listing: str) -> bool:
    """¿Tiene la tabla listada (`nft -t list table`) esta cadena, entera, en su gancho y de esta versión? (`state` lo mira a
    fondo; esto vale cuando el núcleo no contesta por netlink)"""
    from arx.modules import response
    mark = f'comment "{tag()}"'
    lines = [ln.strip() for ln in textlines(response._nft_chain(listing, CHAIN))]
    mine = [ln for ln in lines if ln and not ln.startswith(("chain ", "type ", "}"))]
    return len(mine) == len(rules()) and all(mark in r for r in mine) and \
        any(re.fullmatch(rf"type filter hook output priority (filter \+ )?{PRIORITY}; policy accept;", ln) for ln in lines)


# ── el fichero que carga cada servicio ───────────────────────────────────────
def path() -> str:
    from arx.modules import profile
    return str(profile._files_dir() / FILE)


def replace(file: str, body: str) -> None:
    """El fichero, entero o el de antes: un servicio puede estar arrancando y leyéndolo."""
    tmp = f"{file}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        os.replace(tmp, file)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write() -> bool:
    """Deja el fichero con el texto de ahora. False si no se puede (el disco): queda el que hubiera."""
    from arx.modules import vitals
    file, body = path(), text()
    try:
        with open(file, encoding="utf-8", errors="replace", newline="\n") as f:
            if f.read() == body:
                return True
    except OSError:   # aún no existe
        pass
    try:
        os.makedirs(os.path.dirname(file), mode=0o700, exist_ok=True)
        replace(file, body)
        return True
    except OSError as err:
        vitals.swallowed("cutchain.write", err)
        return False


# ── lo que tiene el núcleo ahora, por netlink ────────────────────────────────
def _as_written(there: list[nftrules.Rule], mark: str, want: tuple[str, ...] | None) -> bool:
    """¿Son esas reglas las de `rules`, todas, en su orden y haciendo lo mismo (`want`)? Si no se pudo saber qué tendrían que
    hacer, valen el número y la marca."""
    return len(there) == len(rules()) and all(r.mark == mark for r in there) and \
        (want is None or tuple(r.does for r in there) == want)


def state() -> str | None:
    """Cómo está la cadena en el núcleo: «whole», entera y como se escribió; «changed», tiene reglas de esta versión pero no
    está como se escribió (falta alguna, sobra, es otra, o la cadena no corta desde donde debe); «other», no tiene ninguna de
    esta versión (no está, o es de otra). None si el núcleo no contesta como se espera."""
    from arx.modules import response
    gen, mark = response._ruleset_generation(), tag()
    if gen is None:
        return None
    if _last[0] and _last[0][:2] == (gen, mark):
        return _last[0][2]
    want = nftrules.expected(_written, CHAIN, mark)   # la primera vez carga y quita su tabla: la generación, después
    gen = response._ruleset_generation()
    there, at, asleep = nftrules.read(CHAIN), nftrules.base(CHAIN), nftrules.dormant()
    if there is None or at is None or asleep is None:
        return None
    got = "other"
    if any(r.mark == mark for r in there):
        got = "whole" if at == AS_BASE and not asleep and _as_written(there, mark, want) else "changed"
        if got == "changed":   # ¿se actualizó nft? Entonces son del de antes: se escriben otra vez, sin más
            _nft[0] = nftrules.signature()
            got, mark = ("changed", mark) if tag() == mark else ("other", tag())
    _last[0] = (gen, mark, got)
    return got


def intact() -> bool | None:
    """¿Está la cadena entera y como se escribió? None si el núcleo no contesta como se espera."""
    got = state()
    return None if got is None else got == "whole"


def loaded(name: str) -> set[int] | None:
    """Los ids de cgroup que hay en uno de los sets de LOADED o BARRED. None si no se pudo leer; vacío si el set no existe."""
    raw = nftnl.set_elements(name)
    if raw is None:
        return None
    if raw is nftnl.ABSENT:
        return set()
    if name == "watched2":
        return {i for e in raw if (i := nftnl.cgroup_key(e["key"])) is not None}
    return {i for e in raw for i in owners(e["key"])}


def owners(key: bytes) -> set[int]:
    """El cgroup de un elemento de `ok4/6` y `barred4/6` (intervalos con claves concatenadas): el id va en orden de red o en el
    del host, según el núcleo."""
    return {int.from_bytes(key[:8], order) for order in ("big", sys.byteorder)} if len(key) in (20, 32) else set()


def span(proto: str, net: str, port: int) -> tuple[bytes, bytes]:
    """El principio y el fin de lo que ocupa en esos conjuntos una red con su protocolo y su puerto, sin el cgroup."""
    n, head, tail = ipaddress.ip_network(net), bytes((_PROTO[proto], 0, 0, 0)), struct.pack("!HH", port, 0)
    return head + n.network_address.packed + tail, head + n.broadcast_address.packed + tail


def leftover(name: str, cgroup: int, keep: list[tuple[str, str, int]]) -> list | None:
    """Lo que ese cgroup tiene en el conjunto y no está en `keep`, como lo dio el núcleo (para quitarlo). None si no se pudo
    leer, o si no se reconoce en él todo lo de `keep`: entonces no se sabe leer, y no se quita nada."""
    from arx.modules import profile
    raw = profile._nl_elements(name)   # una lectura por barrido para todos los servicios
    if raw is None:
        return None
    mine = {(e["key"][8:], (e["key_end"] or e["key"])[8:]): (e["key"], e["key_end"]) if e["key_end"] is not None else e["key"]
            for e in ([] if raw is nftnl.ABSENT else raw) if cgroup in owners(e["key"])}
    fine = {span(*k) for k in keep}
    return None if fine - set(mine) else [e for k, e in mine.items() if k not in fine]


def unloaded(want: dict[str, dict]) -> list[str] | None:
    """De `want` ({ruta: {id, fams}}, `profile.enforced_now`), los que el núcleo no tiene enteros: ni ellos ni su lista."""
    have = {name: loaded(name) for name in (*LOADED, *BARRED)}
    if None in have.values():
        return None
    return sorted(p for p, w in want.items()
                  if w["id"] not in have["watched2"] or any(w["id"] not in have[f"ok{fam}"] for fam in w["fams"]) or
                  any(w["id"] not in have[f"barred{fam}"] for fam in w.get("barred") or ()))


def lay(more: str = "") -> bool:
    """La cadena (y `more`) en una transacción. Si la que hay está enganchada en otro sitio, nft no la puede cambiar: se quita y
    se pone en esa misma transacción."""
    from arx.modules import profile
    body = text()
    if profile._nft_script(body + more):
        return True
    return nftrules.base(CHAIN) not in (AS_BASE, None) and profile._nft_script(
        f"add table inet arx\nadd chain inet arx {CHAIN}\nflush chain inet arx {CHAIN}\ndelete chain inet arx {CHAIN}\n{body}{more}")


def put_back(want: dict[str, dict]) -> bool:
    """Todo de una vez; si algo no entra (un servicio que acaba de parar no tiene cgroup), cada cosa por su lado."""
    from arx.modules import profile
    if lay("".join(w["text"] for w in want.values())):
        return True
    ok = lay()
    for w in want.values():
        ok = profile._nft_script(w["text"]) and ok
    return ok

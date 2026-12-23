"""Arx · cutchain — la cadena que corta lo que un servicio vigilado abre fuera de lo permitido (0.1.2).

Es una cadena base propia (`cut`, en la salida, detrás de `output`) y su texto es siempre el mismo: la tabla, los sets, la
cadena y sus reglas, en UNA transacción. Vale igual si falta todo que si no falta nada: la cadena se vacía y se vuelve a
escribir en el mismo paso, y ningún paquete la ve a medias. Por eso la puede poner cualquiera de los tres:

  · Arx, al montar su tabla;
  · cada servicio vigilado, antes de arrancar (el `ExecStartPre` de su drop-in carga FILE y después su lista);
  · `tablewatch`, en cuanto alguien vacía el firewall.

Cada regla lleva en su comentario la huella del texto: así se sabe si las del núcleo son las de esta versión sin comparar cómo
las escribe cada versión de nft.
"""
from __future__ import annotations

import errno
import hashlib
import os
import sys

from arx.modules import nftnl
from arx.textio import textlines

CHAIN = "cut"
PRIORITY = 10                  # detrás de `output` (0), que anota y avisa antes de que esta corte
LEVELS = (2, 3, 4, 5)          # la altura del cgroup de un servicio: x.service en un slice, hasta tres slices más hondo
FILE = "cut.nft"
# Lo que se anota de lo cortado: hasta DENIED_BURST destinos distintos de una vez por servicio y luego DENIED_RATE. Uno que
# insiste contra miles no llena el conjunto de todos ni el aviso. El corte va en su propia regla, para todo.
DENIED_RATE, DENIED_BURST, DENIED_SIZE = "20/minute", 200, 65535
CAP_DENIED = "cap_denied"
LOADED = ("watched2", "ok4", "ok6")   # lo que carga cada servicio


def key(level: int, fam: str) -> str:
    """La clave con la que se anota y se compara una conexión: el servicio, el protocolo, la dirección y el puerto."""
    return f"socket cgroupv2 level {level} . meta l4proto . {'ip' if fam == '4' else 'ip6'} daddr . th dport"


def sets() -> list[str]:
    out = ["add set inet arx watched2 { typeof socket cgroupv2 level 2; }"]
    for fam in ("4", "6"):
        out += [f"add set inet arx ok{fam} {{ typeof {key(2, fam)}; flags interval; }}",
                f"add set inet arx denied{fam} {{ typeof {key(2, fam)}; flags dynamic,timeout; timeout 1d; size {DENIED_SIZE}; }}"]
    return [f"add counter inet arx {CAP_DENIED}",
            f"add set inet arx {CAP_DENIED} {{ typeof socket cgroupv2 level 2; flags dynamic,timeout; timeout 2h; size 4096; }}",
            f"add set inet arx {CAP_DENIED}_o {{ type uid; flags dynamic,timeout; timeout 1h; size 1024; }}", *out]


def deny(level: int, fam: str) -> list[str]:
    """Lo que un servicio de ese nivel abre fuera de lo permitido, cada cosa en su regla: se anota (con un límite por
    servicio), se cuenta lo que pasa del límite, y se corta."""
    k = key(level, fam)
    head = f"socket cgroupv2 level {level} @watched2 {k} != @ok{fam}"
    return [f"{head} {k} != @denied{fam} update @{CAP_DENIED} {{ socket cgroupv2 level {level} limit rate {DENIED_RATE} "
            f"burst {DENIED_BURST} packets }} add @denied{fam} {{ {k} }}",
            f'{head} {k} != @denied{fam} counter name "{CAP_DENIED}" update @{CAP_DENIED}_o {{ meta skuid counter }}',
            f"{head} drop"]


def rules() -> list[str]:
    """Solo se miran las conexiones nuevas de salida, TCP y UDP; el resto deja la cadena en su primera regla."""
    return ["ct state != new accept", "meta oifname lo accept", "meta l4proto != { tcp, udp } accept",
            *(r for level in LEVELS for fam in ("4", "6") for r in deny(level, fam))]


def tag() -> str:
    return "arx-cut-" + hashlib.sha256("\n".join([str(PRIORITY), *rules()]).encode()).hexdigest()[:8]


def text() -> str:
    mark = tag()
    return "\n".join(["add table inet arx", *sets(),
                      f"add chain inet arx {CHAIN} {{ type filter hook output priority {PRIORITY}; policy accept; }}",
                      f"flush chain inet arx {CHAIN}",
                      *(f'add rule inet arx {CHAIN} {r} comment "{mark}"' for r in rules())]) + "\n"


def in_listing(listing: str) -> bool:
    """¿Tiene la tabla listada (`nft -t list table`) esta cadena, entera y de esta versión?"""
    from arx.modules import response
    mark = f'comment "{tag()}"'
    return sum(mark in r for r in textlines(response._nft_chain(listing, CHAIN))) == len(rules())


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
def intact() -> bool | None:
    """¿Está la cadena con todas sus reglas? None si el núcleo no contesta como se espera."""
    from arx.modules import dnsearly as nl
    try:
        got = nl._nft_request(nl.NFT_MSG_GETRULE, nl._nla(nl.NFTA_RULE_TABLE, b"arx\0") +
                              nl._nla(nl.NFTA_RULE_CHAIN, CHAIN.encode() + b"\0"), dump=True)
    except (OSError, AttributeError):   # AttributeError: sin netlink (no es Linux)
        return None
    if isinstance(got, int):
        return False if got == errno.ENOENT else None
    mark = tag().encode()
    return sum(kind == nl.NFT_MSG_NEWRULE and mark in body for kind, body in got) == len(rules())


def loaded(name: str) -> set[int] | None:
    """Los ids de cgroup que hay en uno de los sets de LOADED. None si no se pudo leer; vacío si el set no existe."""
    raw = nftnl.set_elements(name)
    if raw is None:
        return None
    if raw is nftnl.ABSENT:
        return set()
    if name == "watched2":
        return {i for e in raw if (i := nftnl.cgroup_key(e["key"])) is not None}
    # en `ok4/6` (intervalos con claves concatenadas) el id va en orden de red o en el del host, según el núcleo
    return {int.from_bytes(e["key"][:8], order) for e in raw if len(e["key"]) in (20, 32) for order in ("big", sys.byteorder)}


def unloaded(want: dict[str, dict]) -> list[str] | None:
    """De `want` ({ruta: {id, fams}}, `profile.enforced_now`), los que el núcleo no tiene enteros: ni ellos ni su lista."""
    have = {name: loaded(name) for name in LOADED}
    if None in have.values():
        return None
    return sorted(p for p, w in want.items()
                  if w["id"] not in have["watched2"] or any(w["id"] not in have[f"ok{fam}"] for fam in w["fams"]))


def put_back(want: dict[str, dict]) -> bool:
    """Todo de una vez; si algo no entra (un servicio que acaba de parar no tiene cgroup), cada cosa por su lado."""
    from arx.modules import profile
    if profile._nft_script(text() + "".join(w["text"] for w in want.values())):
        return True
    ok = profile._nft_script(text())
    for w in want.values():
        ok = profile._nft_script(w["text"]) and ok
    return ok

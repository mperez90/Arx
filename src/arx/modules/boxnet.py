"""Arx · boxnet — de qué contenedor es lo que entra por una interfaz de este host (0.1.3).

Lo que sale de un contenedor con su propia red pasa por el host sin un socket detrás: solo lleva direcciones, y las pone el
contenedor. Lo que no pone es la interfaz por la que entra. Aquí se mira, por netlink y una vez por minuto:

  · qué interfaces del host son la mitad de un cable virtual cuya otra mitad está en otro espacio de red (`veth`), y en cuál;
  · en qué puerto de su puente está cada dirección MAC (la tabla del puente). Con las redes que no llevan puente (Calico), el
    cable es la propia interfaz;
  · y de qué contenedor es ese espacio de red: su imagen o su pod, con los mismos nombres que usan `beacon` y `flowwatch`.

Una dirección que se ve a la vez en dos puertos vivos no dice de quién es: lo suyo cuenta para la red entera. La que está en un
puerto que no es un cable (una máquina virtual, la red local) no es de un contenedor, y no se cuenta. En un host sin contenedores
es un listado de interfaces y nada más."""
from __future__ import annotations

import os
import re
import socket
import struct
import time

from arx.i18n import tr
from arx.modules import nethooks
from arx.textio import textlines

IFLA_LINK, IFLA_MASTER, IFLA_LINKINFO, IFLA_LINK_NETNSID, INFO_KIND = 5, 10, 18, 37, 1
RTM_NEWNEIGH, RTM_GETNEIGH, RTM_NEWNSID, RTM_GETNSID = 28, 30, 88, 90
NDA_LLADDR, NDA_MASTER = 2, 9
NETNSA_NSID, NETNSA_PID = 1, 2
AF_BRIDGE = 7
CABLES = frozenset(("veth", "netkit"))
KEEP_S = 1800                 # lo que se recuerda dónde estaba una dirección: lo que duran sus bytes en el conjunto del núcleo
PLACES_MAX = 8192
_COMPOSED = re.compile(r"^br-[0-9a-f]{12}$")   # una red de Docker con nombre propio: el suyo cambia al volver a crearla
# los puentes que solo tienen contenedores: se cuentan también vacíos, para no perder el primer minuto del primero
_THEIRS = re.compile(r"^(docker\d+|podman\d+|cni\d+|(lxc|lxd|incus)br\d+|br-[0-9a-f]{12})$")

_state: dict = {"links": {}, "places": {}, "who": {}, "last": {}, "lost": frozenset()}


def reset() -> None:
    _state.update(links={}, places={}, who={}, last={}, lost=frozenset())


# ── netlink ──────────────────────────────────────────────────────────────────
def links() -> dict[int, dict]:
    """{índice: {name, kind, master, nsid}} de las interfaces del host. `nsid`: el espacio de red de la otra mitad, si es otro."""
    out = {}
    body = struct.pack("=BxHiII", 0, 0, 0, 0, 0) + struct.pack("=HHI", 8, nethooks.IFLA_EXT_MASK, nethooks.SKIP_STATS)
    for typ, msg in nethooks._dump(nethooks.RTM_GETLINK, body):
        if typ != nethooks.RTM_NEWLINK or len(msg) < 16:
            continue
        at = nethooks._attrs(msg[16:])
        away = at.get(IFLA_LINK_NETNSID)
        out[struct.unpack_from("=i", msg, 4)[0]] = {
            "name": nethooks._text(at.get(nethooks.IFLA_IFNAME)), "master": nethooks._u32(at.get(IFLA_MASTER)),
            "kind": nethooks._text(nethooks._attrs(at.get(IFLA_LINKINFO, b"")).get(INFO_KIND)),
            "nsid": struct.unpack_from("=i", away)[0] if away and len(away) >= 4 else None}
    return out


def neighbours() -> list[tuple[int, str, int]]:
    """[(índice del puente, dirección MAC, índice del puerto)] de las tablas de los puentes."""
    out = []
    for typ, msg in nethooks._dump(RTM_GETNEIGH, struct.pack("=BxxxiHBB", AF_BRIDGE, 0, 0, 0, 0)):
        if typ != RTM_NEWNEIGH or len(msg) < 12 or msg[0] != AF_BRIDGE:
            continue
        at = nethooks._attrs(msg[12:])
        mac = at.get(NDA_LLADDR) or b""
        if len(mac) == 6 and NDA_MASTER in at:
            out.append((nethooks._u32(at[NDA_MASTER]), mac.hex(":"), struct.unpack_from("=i", msg, 4)[0]))
    return out


def nsid_of(pid: int) -> int | None:
    """Con qué número conoce este host el espacio de red de ese proceso; None si con ninguno."""
    with socket.socket(nethooks._AF_NETLINK, socket.SOCK_RAW, nethooks.NETLINK_ROUTE) as s:
        s.settimeout(3.0)
        s.send(struct.pack("=IHHIIBxxxHHI", 28, RTM_GETNSID, 0x1, 1, 0, 0, 8, NETNSA_PID, int(pid)))
        data = s.recv(4096)
    if len(data) < 20 or struct.unpack_from("=H", data, 4)[0] != RTM_NEWNSID:
        return None                                                  # el proceso ya no está
    got = nethooks._attrs(data[20:struct.unpack_from("=I", data)[0]]).get(NETNSA_NSID)
    n = struct.unpack_from("=i", got)[0] if got and len(got) >= 4 else -1
    return n if n >= 0 else None


# ── de quién es ──────────────────────────────────────────────────────────────
def _owner(pid: int) -> tuple[str, str]:
    """(quién, cómo se le llama) del contenedor de ese proceso."""
    from arx.modules import containers, imds, netcover
    path = (textlines(containers._cgroup(pid)) or [""])[-1].split("::", 1)[-1].strip("/")
    return imds.principal({"uid": os.stat(f"{containers.PROC_ROOT}/{int(pid)}").st_uid, "via": "host"}, path, netcover.image_of)


def _there(ns: str, pid: int) -> bool:
    try:
        return os.readlink(f"/proc/{int(pid)}/ns/net") == ns
    except OSError:
        return False


def _name_spaces(wanted: set[int]) -> None:
    """Apunta de quién es cada espacio de red de `wanted`. Lo que ya se sabe de uno que sigue vivo no cambia; si alguno se fue se
    vuelven a mirar todos, que el núcleo da su número al siguiente."""
    from arx.modules import flowwatch
    known = _state["who"]
    gone = [ns for ns, (_n, pid, *_w) in known.items() if not _there(ns, pid)]
    for ns in gone:
        known.pop(ns)
    for within in (0,) if gone else (90.0, 0):
        spaces = flowwatch.spaces(within)
        for ns in [ns for ns in known if ns not in spaces]:
            known.pop(ns)
        for ns, pid in spaces.items():
            if ns in known:
                continue
            try:
                n = nsid_of(pid)
                if n is not None:
                    known[ns] = (n, pid, *_owner(pid))
            except OSError:                                          # se fue entre medias
                continue
        left = frozenset(wanted - {n for n, *_ in known.values()})
        if left <= _state["lost"]:                                   # ninguno, o los de siempre: sin un proceso dentro
            break
    _state["lost"] = left


def look(now: float | None = None) -> list[str]:
    """Mira cómo están las redes de los contenedores y devuelve por qué interfaces entra al host lo que mandan."""
    now = time.monotonic() if now is None else now
    here = links()
    cables = {i: ln for i, ln in here.items() if _cable(ln)}
    _state["links"] = here
    if cables:
        _name_spaces({ln["nsid"] for ln in cables.values()})
    places = _state["places"]
    for bridge, mac, port in neighbours() if cables else ():
        if (bridge, mac) in places or len(places) < PLACES_MAX:
            places.setdefault((bridge, mac), {})[port] = now
    for k, ports in list(places.items()):
        for port in [p for p, at in ports.items() if p not in here or now - at > KEEP_S]:
            ports.pop(port)
        if not ports:
            places.pop(k)
    for k in [k for k, (at, _who) in _state["last"].items() if now - at > KEEP_S]:
        _state["last"].pop(k)
    out = {ln["name"] for ln in here.values() if ln["kind"] == "bridge" and _THEIRS.match(ln["name"])}
    for ln in cables.values():
        over = here.get(ln["master"])
        out.add(over["name"] if over and over["kind"] == "bridge" else ln["name"])
    return sorted(out)


def _cable(ln: dict) -> bool:
    return ln["kind"] in CABLES and ln["nsid"] is not None


def _whole(iif: str) -> tuple[str, str]:
    name = "br-*" if _COMPOSED.match(iif) else iif
    return f"network:{name}", tr("the containers of the network {name}", name=iif)


def who(iif: str, mac: str, now: float | None = None) -> tuple[str, str] | None:
    """(quién, cómo se le llama) manda desde esa dirección por esa interfaz: el contenedor de su cable; la red entera si no se sabe
    o está en dos a la vez. De un contenedor que ya se fue vale lo último que se supo. None si no es de un contenedor."""
    now = time.monotonic() if now is None else now
    here, last = _state["links"], _state["last"]
    index = next((i for i, ln in here.items() if ln["name"] == iif), None)
    ports = [index] if index is not None and _cable(here[index]) else list(_state["places"].get((index, mac)) or ())
    if ports and not any(_cable(here[p]) for p in ports):
        return None
    if len(ports) == 1:
        nsid = here[ports[0]]["nsid"]
        got = next(((w, label) for n, _pid, w, label in _state["who"].values() if n == nsid), None)
        if got:
            if (iif, mac) in last or len(last) < PLACES_MAX:
                last[(iif, mac)] = (now, got)
            return got
    elif not ports and (old := last.get((iif, mac))):
        return old[1]
    return _whole(iif)


def of_mac(mac: str) -> str:
    """Quién es una dirección, sin saber por qué interfaz entró."""
    for (bridge, m), _ports in _state["places"].items():
        if m == mac and (got := who(_state["links"].get(bridge, {}).get("name", "?"), mac)):
            return got[0]
    return next((g[0] for (_i, m), (_at, g) in _state["last"].items() if m == mac), f"container:{mac}")

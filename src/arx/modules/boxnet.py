"""Arx · boxnet — de qué contenedor es lo que entra por una interfaz de este host (0.1.3).

Lo que sale de un contenedor con su propia red pasa por el host sin un socket detrás: solo lleva direcciones, y las pone el
contenedor. Lo que no pone es la interfaz por la que entra. Aquí se mira, por netlink y una vez por minuto:

  · qué interfaces del host son la mitad de un cable virtual cuya otra mitad está en otro espacio de red (`veth`), y en cuál;
  · en qué puerto de su puente está cada dirección MAC (la tabla del puente), y cada una que cambió de puerto desde la vez
    anterior (el núcleo avisa de cada cambio). Con las redes que no llevan puente (Calico), el cable es la propia interfaz;
  · y de qué contenedor es ese espacio de red: su imagen o su pod, con los mismos nombres que usan `beacon` y `flowwatch`.

Una dirección que se ve a la vez en los cables de dos contenedores no dice de quién es: lo suyo cuenta para la red entera, y se dice
quiénes la usan. También quien usa más de PORT_MAX. La que está en un puerto que no es un cable (una máquina virtual, la red local) no
es de un contenedor, y no se cuenta. En un host sin contenedores es un listado de interfaces y nada más."""
from __future__ import annotations

import errno
import os
import re
import socket
import struct
import time
from collections import Counter

from arx.i18n import tr
from arx.modules import nethooks, vitals
from arx.redact import printable
from arx.textio import textlines

IFLA_LINK, IFLA_MASTER, IFLA_LINKINFO, IFLA_LINK_NETNSID, INFO_KIND = 5, 10, 18, 37, 1
RTM_NEWNEIGH, RTM_GETNEIGH, RTM_NEWNSID, RTM_GETNSID = 28, 30, 88, 90
NDA_LLADDR, NDA_MASTER = 2, 9
NETNSA_NSID, NETNSA_PID = 1, 2
AF_BRIDGE = 7
CABLES = frozenset(("veth", "netkit"))
LOST_S = 30.0                 # lo que puede tardar en verse el proceso de un contenedor que arranca
FIND_S = 5.0             # como mucho cada tanto se recorren los procesos por una red sin dueño
KEEP_S = 1800                 # lo que se recuerda dónde estaba una dirección: lo que duran sus bytes en el conjunto del núcleo
PLACES_MAX = 8192
PORT_MAX = 256                # direcciones que se apuntan de un contenedor: usa una, y lo de más no quita el sitio a los demás
MOVES_MAX = 4096
SET = "box_addresses"
RTMGRP_LINK, RTMGRP_NEIGH, RTM_NEWLINK = 1, 4, 16
# las que pasan de una máquina a otra por diseño: VRRP (también la de Keepalived) y HSRP
_SHARED = re.compile(r"^(00:00:5e:00:0[12]|00:00:0c:07:ac|00:00:0c:9f:f[0-9a-f]):")
_COMPOSED = re.compile(r"^br-[0-9a-f]{12}$")   # una red de Docker con nombre propio: el suyo cambia al volver a crearla
# los puentes que solo tienen contenedores: se cuentan también vacíos, para no perder el primer minuto del primero
_THEIRS = re.compile(r"^(docker\d+|podman\d+|cni\d+|(lxc|lxd|incus)br\d+|br-[0-9a-f]{12})$")

_state: dict = {"links": {}, "places": {}, "who": {}, "last": {}, "lost": {}, "crowd": {}, "sock": None, "news": None, "near": None}


def reset() -> None:
    for k in ("sock", "news", "near"):
        if _state[k] is not None:
            _state[k].close()
    _state.update(links={}, places={}, who={}, last={}, lost={}, crowd={}, sock=None, news=None, near=None)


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
    return [n for typ, msg in nethooks._dump(RTM_GETNEIGH, struct.pack("=BxxxiHBB", AF_BRIDGE, 0, 0, 0, 0)) if (n := _neighbour(typ, msg))]


def _neighbour(typ: int, msg: bytes) -> tuple[int, str, int] | None:
    if typ != RTM_NEWNEIGH or len(msg) < 12 or msg[0] != AF_BRIDGE:
        return None
    at = nethooks._attrs(msg[12:])
    mac = at.get(NDA_LLADDR) or b""
    return (nethooks._u32(at[NDA_MASTER]), mac.hex(":"), struct.unpack_from("=i", msg, 4)[0]) if len(mac) == 6 and NDA_MASTER in at else None


def moves() -> list[tuple[int, str, int]]:
    """Lo mismo, de cada dirección que apareció o cambió de puerto desde la vez anterior: la tabla solo enseña el último, y quien usa
    un momento la de otro ya no estaría cuando se mira."""
    return [n for typ, body in _told("sock", RTMGRP_NEIGH) if (n := _neighbour(typ, body))]


def link_came() -> bool:
    """¿Ha aparecido o cambiado algún enlace de red desde la vez anterior? También el de un contenedor que ya se fue."""
    return any(typ in (RTM_NEWLINK, 0) for typ, _body in _told("news", RTMGRP_LINK))


def _told(which: str, group: int) -> list[tuple[int, bytes]]:
    """[(tipo, cuerpo)] de lo que el núcleo dijo a ese grupo desde la vez anterior. Tipo 0: hubo más de lo que cabía."""
    out: list[tuple[int, bytes]] = []
    s = _state[which]
    if s is None:
        s = socket.socket(nethooks._AF_NETLINK, socket.SOCK_RAW | getattr(socket, "SOCK_CLOEXEC", 0), nethooks.NETLINK_ROUTE)
        try:
            s.setblocking(False)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            s.bind((0, group))
        except OSError:
            s.close()
            raise
        _state[which] = s
    for _ in range(MOVES_MAX):
        try:
            data, off = s.recv(1 << 16), 0
        except BlockingIOError:
            break
        except OSError as err:
            if err.errno == errno.ENOBUFS:           # hubo más de los que caben: los que quedan
                out.append((0, b""))
                continue
            _state[which] = None
            s.close()
            raise
        while off + 16 <= len(data):
            size, typ = struct.unpack_from("=IH", data, off)
            if size < 16:
                break
            out.append((typ, data[off + 16:off + size]))
            off += (size + 3) & ~3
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


def owner_at(path: str) -> tuple[str, str]:
    """Lo mismo por la ruta de su cgroup, aún sin procesos."""
    from arx.modules import imds, netcover
    return imds.principal({"uid": None, "via": "host"}, path, netcover.image_of)


def _there(ns: str, pid: int) -> bool:
    try:
        return os.readlink(f"/proc/{int(pid)}/ns/net") == ns
    except OSError:
        return False


def _name_spaces(wanted: set[int], at: float) -> None:
    """Apunta de quién es cada espacio de red de `wanted`. Lo que ya se sabe de uno que sigue vivo no cambia; si alguno se fue se
    vuelven a mirar todos, que el núcleo da su número al siguiente."""
    from arx.modules import flowwatch
    known, lost = _state["who"], _state["lost"]
    gone = [ns for ns, (_n, pid, *_w) in known.items() if not _there(ns, pid)]
    for ns in gone:
        known.pop(ns)
    for within in (0,) if gone else (90.0, FIND_S):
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
        if all(at - lost.get(n, at) >= LOST_S for n in left):        # ninguno, o los de siempre: sin un proceso dentro
            break
    _state["lost"] = {n: lost.get(n, at) for n in left}


def look(now: float | None = None) -> list[str]:
    """Mira cómo están las redes de los contenedores y devuelve por qué interfaces entra al host lo que mandan."""
    now = time.monotonic() if now is None else now
    here = links()
    cables = {i: ln for i, ln in here.items() if _cable(ln)}
    _state["links"] = here
    if cables:
        _name_spaces({ln["nsid"] for ln in cables.values()}, now)
    places = _state["places"]
    for k, ports in list(places.items()):
        for port in [p for p, at in ports.items() if p not in here or now - at > KEEP_S]:
            ports.pop(port)
        if not ports:
            places.pop(k)
    _put(places, [s for s in _seen() if s[2] in here] if cables else [], cables, now)
    for k in [k for k, (at, _who) in _state["last"].items() if now - at > KEEP_S]:
        _state["last"].pop(k)
    out = {ln["name"] for ln in here.values() if ln["kind"] == "bridge" and _THEIRS.match(ln["name"])}
    for ln in cables.values():
        over = here.get(ln["master"])
        out.add(over["name"] if over and over["kind"] == "bridge" else ln["name"])
    return sorted(out)


def _seen() -> list[tuple[int, str, int]]:
    try:
        moved = moves()                              # antes que la tabla: lo que cambie entre medias sale en la próxima
    except OSError as err:
        vitals.swallowed("boxnet.moves", err)
        moved = []
    return moved + neighbours()


def _put(places: dict, seen: list, cables: dict, now: float) -> None:
    """Apunta en qué puertos se vio cada dirección. Un contenedor con muchas no deja sin sitio las de los demás."""
    of = Counter(port for ports in places.values() for port in ports)
    crowd: Counter = Counter()
    for bridge, mac, port in dict.fromkeys(seen):
        ports = places.get((bridge, mac))
        if ports is None or port not in ports:
            if of[port] >= (PORT_MAX if port in cables else PLACES_MAX // 2) or ports is None and len(places) >= PLACES_MAX:
                crowd[port] += 1
                continue
            of[port] += 1
            ports = places.setdefault((bridge, mac), {})
        ports[port] = now
    _state["crowd"] = {port: of[port] + n for port, n in crowd.items()}


def _cable(ln: dict) -> bool:
    return ln["kind"] in CABLES and ln["nsid"] is not None


def _of_port(port: int) -> tuple[str, str] | None:
    ln = _state["links"].get(port)
    if ln is None or not _cable(ln):
        return None
    return next(((w, label) for n, _pid, w, label in _state["who"].values() if n == ln["nsid"]), None)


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
    if ports:
        owners = {_of_port(p) for p in ports if _cable(here[p])}
        got = owners.pop() if len(owners) == 1 else None      # las dos copias de una misma imagen, o un contenedor con dos cables
        if got:
            if (iif, mac) in last or len(last) < PLACES_MAX:
                last[(iif, mac)] = (now, got)
            return got
    elif old := last.get((iif, mac)):
        return old[1]
    return _whole(iif)


def of_mac(mac: str) -> str:
    """Quién es una dirección, sin saber por qué interfaz entró."""
    for (bridge, m), _ports in _state["places"].items():
        if m == mac and (got := who(_state["links"].get(bridge, {}).get("name", "?"), mac)):
            return got[0]
    return next((g[0] for (_i, m), (_at, g) in _state["last"].items() if m == mac), f"container:{mac}")


# ── lo que se dice ───────────────────────────────────────────────────────────
def _odd() -> dict[str, dict]:
    """{cómo se apunta: {detail, target}} de las direcciones que usan dos contenedores distintos y de quien usa demasiadas."""
    out: dict[str, dict] = {}
    here, unknown = _state["links"], ("?", tr("an unknown container"))
    for (bridge, mac), ports in list(_state["places"].items()):
        cables = [p for p in ports if p in here and _cable(here[p])]
        if len(cables) < 2 or _SHARED.match(mac):
            continue
        owners = list(dict.fromkeys(_of_port(p) or unknown for p in cables))      # el primero, quien ya la usaba
        net = here.get(bridge, {}).get("name", "?")
        if len(owners) > 1:
            out.setdefault(printable(" ".join(sorted(w for w, _l in owners[:2]))), {
                "detail": tr("{a} and {b} use the same network address on {net}: {mac}", a=owners[0][1], b=owners[1][1], net=net, mac=mac),
                "target": {"principals": [w for w, _l in owners], "network": net, "address": mac}})
    for port, n in _state["crowd"].items():
        ln = here.get(port) or {"kind": "", "nsid": None}
        if not _cable(ln) and len(_state["places"]) < PLACES_MAX:
            continue                                 # la red local, con muchas máquinas: a los contenedores no les quita nada
        who, label = _of_port(port) or (f"interface:{ln.get('name', '?')}", tr("the interface {name}", name=ln.get("name", "?")))
        out[printable(f"{who} *")] = {"detail": tr("{who} uses {n} network addresses", who=label, n=n),
                                      "target": {"principals": [who], "interface": ln.get("name"), "addresses": n}}
    return out


def findings(known, learning: bool = False, now: float | None = None) -> list[dict]:
    """Los contenedores que usan la dirección de otro, o demasiadas."""
    from arx.modules import baseline, egressbook
    if known is None and not _state["links"]:
        return []
    learning = learning or known is None or egressbook.settling("box", time.time() if now is None else now)
    mine, odd = set(known or ()), _odd()
    fresh = [i for i in odd if i not in mine]
    if learning:
        if known is None:
            baseline.adopt_items(SET, fresh)
        elif fresh:
            baseline.update_items(SET, fresh)
        return []
    return [{"sev": "med", "kind": "box_address", "set": SET, "item": i, "detail": printable(odd[i]["detail"]),
             "why": tr("each container has its own: with the address of another it gets what was meant for it, and what it sends looks like "
                       "the other one's. Two copies made by hand, or one that runs others inside, do it too: if it is yours, arx accept"),
             "target": odd[i]["target"], "fp_key": f"box_address|{i}"} for i in fresh]

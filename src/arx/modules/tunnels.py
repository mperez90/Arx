"""Arx · tunnels — las interfaces que llevan el tráfico de este servidor a otra máquina (0.1.3).

Un túnel del núcleo (WireGuard, GRE, IPIP, VXLAN, IPsec…) no es de ninguna cuenta: lo que sale por él no tiene detrás un proceso con su
socket, y lo que cuentan `beacon`, `flowwatch` y `volume` va por cuentas. Aquí se mira la interfaz:

  · cada minuto, por netlink, qué túneles hay en el host y en los contenedores con su propia red, y con quién habla cada uno: su
    extremo remoto, los pares de WireGuard o el programa que tiene abierto un `tun`. Sin ninguno, es un listado de interfaces;
  · el IPsec que va por políticas (lo normal en strongSwan) no tiene interfaz: es un túnel más, y sus pares, las máquinas a las que
    esas políticas mandan. Solo se pregunta si el núcleo ya lo tiene en marcha;
  · lo que hay mientras se aprende es lo normal; después avisa una interfaz nueva, un par nuevo hacia Internet al que se manda una
    red entera, o una interfaz de siempre con todos sus pares cambiados. Medio, sin acción, y dice qué servicio la creó si lo hizo
    uno con su orden;
  · los bytes que el núcleo cuenta de cada par, de cada asociación de IPsec y de cada interfaz con un extremo público van al cuaderno
    de la salida (`volume`), con la interfaz como actor.

Un par al que solo se manda su propia dirección es un cliente más de esa VPN, y los de una red privada son los de un clúster: se
apuntan como lo de siempre, y lo que se les manda se sigue sumando. En una red de malla, a partir de MANY_PEERS pares ya
conocidos, uno más también, salvo que se le mande todo el tráfico. De lo que contesta el núcleo no se guarda ninguna llave
secreta: solo el principio de la pública, que es como se nombra a un par."""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import struct
import threading

from arx.i18n import tr
from arx.modules import nethooks, vitals
from arx.redact import printable

SET = "net_tunnels"
IFLA_IFNAME, IFLA_LINKINFO, INFO_KIND, INFO_DATA, IFLA_STATS64, IFLA_XFRM_IF_ID = 3, 18, 1, 2, 23, 2
# tipo de interfaz → en qué atributo de sus datos está el extremo remoto
REMOTE = {"wireguard": (), "tun": (), "ppp": (), "l2tpeth": (), "xfrm": (),
          **dict.fromkeys(("gre", "gretap", "erspan", "ip6gre", "ip6gretap", "ip6erspan"), (7,)),
          **dict.fromkeys(("ipip", "sit", "ip6tnl"), (3,)), **dict.fromkeys(("vti", "vti6"), (5,)),
          "vxlan": (2, 16), "geneve": (2, 7)}
FALLBACK = frozenset(("tunl0", "gre0", "gretap0", "erspan0", "sit0", "ip6tnl0", "ip6gre0", "ip_vti0", "ip6_vti0"))   # las crea el módulo al cargarse
NETLINK_GENERIC, GENL_CTRL, CTRL_GETFAMILY = 16, 16, 3
FAMILY_ID, FAMILY_NAME = 1, 2
WG = "wireguard"
WG_GET_DEVICE, WG_IFINDEX, WG_IFNAME, WG_PEERS = 0, 1, 2, 8
PEER_KEY, PEER_ENDPOINT, PEER_TX, PEER_ALLOWED = 1, 4, 8, 9
NET_ADDR, NET_BITS = 2, 3
ESP = "esp"
NETLINK_XFRM, XFRM_NEWSA, XFRM_GETSA, XFRM_NEWPOLICY, XFRM_GETPOLICY = 6, 16, 18, 19, 21
XFRMA_TMPL, XFRMA_IF_ID = 5, 31
SA_SIZE, POLICY_SIZE, TMPL_SIZE = 224, 168, 64
POLICY_OUT, MODE_TRANSPORT = 1, 0
PEER_SHOWN = 10                 # letras de la llave pública con que se nombra a un par
MANY_PEERS = 8
PEERS_MAX, TUNNELS_MAX = 4096, 256
SHOWN, TOLD_PEERS = 4, 32
MAKERS = frozenset(("ip", "wg", "wg-quick", "wireguard-go", "boringtun", "boringtun-cli", "networkctl", "nmcli", "ifup", "openvpn", "pppd",
                    "ip-link", "swanctl", "ipsec", "ifconfig", "brctl", "tunctl"))
_NUMBERED = re.compile(r"^(vnet|tap|veth|ppp|macvtap|fwln|fwpr)")     # las de las máquinas virtuales y los accesos: cuentan por su familia

_lock = threading.Lock()
_state: dict = {"now": None, "last": {}, "family": None, "carriers": {}, "keepers": {}}


# ── netlink ──────────────────────────────────────────────────────────────────
def _addr(raw: bytes | None) -> str | None:
    """La dirección de un atributo, o None si no la hay (0.0.0.0 y :: son «cualquiera»)."""
    if raw is None or len(raw) not in (4, 16):
        return None
    ip = ipaddress.ip_address(raw)
    return None if ip.is_unspecified else str(getattr(ip, "ipv4_mapped", None) or ip)


def links() -> list[dict]:
    """[{index, name, kind, remote}] de los túneles del espacio de red de este hilo."""
    out = []
    body = struct.pack("=BxHiII", 0, 0, 0, 0, 0) + struct.pack("=HHI", 8, nethooks.IFLA_EXT_MASK, nethooks.SKIP_STATS)
    for typ, msg in nethooks._dump(nethooks.RTM_GETLINK, body):
        if typ != nethooks.RTM_NEWLINK or len(msg) < 16:
            continue
        at = nethooks._attrs(msg[16:])
        info = nethooks._attrs(at.get(IFLA_LINKINFO, b""))
        kind = nethooks._text(info.get(INFO_KIND))
        if kind not in REMOTE:
            continue
        data = nethooks._attrs(info.get(INFO_DATA, b""))
        name = nethooks._text(at.get(IFLA_IFNAME))
        remote = next((a for n in REMOTE[kind] if (a := _addr(data.get(n)))), None)
        if name in FALLBACK and remote is None:
            continue
        out.append({"index": struct.unpack_from("=i", msg, 4)[0], "name": name, "kind": kind, "remote": remote,
                    "if_id": nethooks._u32(data.get(IFLA_XFRM_IF_ID)) if kind == "xfrm" else 0})
        if len(out) >= TUNNELS_MAX:
            break
    return out


def _generic(family: int, cmd: int, version: int, attrs: bytes, dump: bool) -> list[bytes]:
    """Los atributos de cada mensaje que contesta una familia de netlink genérico."""
    with socket.socket(getattr(socket, "AF_NETLINK", 16), socket.SOCK_RAW, NETLINK_GENERIC) as s:
        s.settimeout(3.0)
        body = struct.pack("=BBH", cmd, version, 0) + attrs
        s.send(struct.pack("=IHHII", 16 + len(body), family, 0x301 if dump else 0x1, 1, 0) + body)
        out: list[bytes] = []
        while True:
            data, off = s.recv(1 << 18), 0
            while off + 16 <= len(data):
                size, typ = struct.unpack_from("=IH", data, off)
                if size < 16 or typ == 3:                      # NLMSG_DONE
                    return out
                if typ == 2:
                    raise OSError(-struct.unpack_from("=i", data, off + 16)[0], "generic netlink")
                out.append(data[off + 20:off + size])
                off += (size + 3) & ~3
            if not dump or not data:
                return out


def _nla(kind: int, value: bytes) -> bytes:
    return struct.pack("=HH", 4 + len(value), kind) + value + b"\0" * (-len(value) % 4)


def _wg_family() -> int:
    if _state["family"] is None:
        got = _generic(GENL_CTRL, CTRL_GETFAMILY, 1, _nla(FAMILY_NAME, WG.encode() + b"\0"), False)
        _state["family"] = struct.unpack_from("=H", nethooks._attrs(got[0])[FAMILY_ID])[0]
    return _state["family"]


def _endpoint(raw: bytes | None) -> tuple[str, int] | None:
    """(dirección, puerto) de un sockaddr."""
    if raw is None or len(raw) < 16:
        return None
    family, port = struct.unpack_from("=H", raw)[0], struct.unpack_from("!H", raw, 2)[0]
    ip = _addr(raw[4:8] if family == socket.AF_INET else raw[8:24])
    return (ip, port) if ip else None


def peers(index: int) -> list[dict]:
    """[{key, endpoint, port, sent, wide, all}] de los pares de una interfaz WireGuard: si se les manda más que su dirección, y si
    se les manda cualquier destino."""
    from arx.modules import nftnl
    out: dict[bytes, dict] = {}
    for msg in _generic(_wg_family(), WG_GET_DEVICE, 1, _nla(WG_IFINDEX, struct.pack("=I", index)), True):
        for _n, peer in nftnl._attrs(nethooks._attrs(msg).get(WG_PEERS, b"")):
            at = nethooks._attrs(peer)
            key = at.get(PEER_KEY)
            if not key or len(out) >= PEERS_MAX:
                continue
            end = _endpoint(at.get(PEER_ENDPOINT))
            nets = [nethooks._attrs(a) for _n, a in nftnl._attrs(at.get(PEER_ALLOWED, b""))]
            # un par con muchas redes llega en varios mensajes
            e = out.setdefault(key, {"key": base64.b64encode(key).decode("ascii")[:PEER_SHOWN], "endpoint": None, "port": 0, "sent": 0,
                                    "wide": False, "all": False})
            if end:
                e["endpoint"], e["port"] = end
            if len(at.get(PEER_TX, b"")) == 8:
                e["sent"] = struct.unpack("=Q", at[PEER_TX])[0]
            for a in nets:
                bits, full = (a.get(NET_BITS) or b"\xff")[0], 8 * len(a.get(NET_ADDR) or b"")
                e["wide"] = e["wide"] or bits < full
                e["all"] = e["all"] or bits <= 1             # 0.0.0.0/0, o las dos mitades con que lo escribe wg-quick
    return list(out.values())


def _sent_by(index: int) -> int | None:
    """Los bytes que ha mandado una interfaz."""
    for typ, msg in nethooks._dump(nethooks.RTM_GETLINK, struct.pack("=BxHiII", 0, 0, index, 0, 0), one=True):
        got = nethooks._attrs(msg[16:]).get(IFLA_STATS64) if typ == nethooks.RTM_NEWLINK else None
        if got and len(got) >= 32:
            return struct.unpack_from("=Q", got, 24)[0]
    return None


def _ipsec_there() -> bool:
    """¿Está ya en marcha en el núcleo? Abrir su netlink lo cargaría."""
    try:
        with open("/proc/thread-self/net/netlink", encoding="ascii", errors="replace", newline="\n") as f:
            return any(ln.split()[1:2] == [str(NETLINK_XFRM)] for ln in f)
    except OSError:
        return False


def ipsec() -> list[dict]:
    """[{if_id, peers, flows}] de lo que IPsec manda en modo túnel a otras máquinas, por la interfaz a la que va (0: ninguna, las
    políticas). De una asociación solo se leen su destino y sus bytes: sus claves llegan en el mismo mensaje y no se miran."""
    out: dict[int, dict] = {}
    if not _ipsec_there():
        return []
    for typ, msg in nethooks._dump(XFRM_GETPOLICY, b"", NETLINK_XFRM):
        if typ != XFRM_NEWPOLICY or len(msg) < POLICY_SIZE or msg[160] != POLICY_OUT or msg[161]:      # 161: no es «dejar pasar»
            continue
        at = nethooks._attrs(msg[POLICY_SIZE:])
        v4, bits, tmpl = struct.unpack_from("=H", msg, 40)[0] == socket.AF_INET, msg[42], at.get(XFRMA_TMPL, b"")
        full = 32 if v4 else 128
        net = f"{ipaddress.ip_address(msg[:4] if v4 else msg[:16])}/{bits}"
        its = out.setdefault(nethooks._u32(at.get(XFRMA_IF_ID)), {})
        for off in range(0, len(tmpl) - TMPL_SIZE + 1, TMPL_SIZE):
            v4 = struct.unpack_from("=H", tmpl, off + 24)[0] == socket.AF_INET
            end = _addr(tmpl[off:off + (4 if v4 else 16)])
            if tmpl[off + 48] == MODE_TRANSPORT:       # va a la misma máquina que el paquete: ya se cuenta con quien lo manda
                continue
            # un par es la red que se le manda: su IP puede cambiar. Quien recibe solo su dirección es un cliente más: cuentan juntos
            key = net if bits < full else "client"
            its.setdefault(key, {"key": key, "endpoint": end, "port": 0, "wide": bits < full, "all": bits <= 1, "ends": set()})["ends"].add(end)
    if not out:
        return []
    flows: dict[int, list] = {}
    for typ, msg in nethooks._dump(XFRM_GETSA, b"", NETLINK_XFRM):
        if typ != XFRM_NEWSA or len(msg) < SA_SIZE or msg[214] == MODE_TRANSPORT:
            continue
        i = nethooks._u32(nethooks._attrs(msg[SA_SIZE:]).get(XFRMA_IF_ID))
        end = _addr(msg[56:60] if struct.unpack_from("=H", msg, 212)[0] == socket.AF_INET else msg[56:72])
        if end and any(end in p["ends"] for p in out.get(i, {}).values()):
            flows.setdefault(i, []).append((msg[72:76].hex() + " " + end, end, struct.unpack_from("=Q", msg, 160)[0]))
    return [{"if_id": i, "peers": [{k: v for k, v in p.items() if k != "ends"} for p in its.values()], "flows": flows.get(i, [])}
            for i, its in out.items() if its]


# ── lo que hay ───────────────────────────────────────────────────────────────
def holders(names, proc: str = "/proc") -> dict[str, str]:
    """{interfaz: programa} de quien tiene abierto cada `tun`: lo dice el fdinfo de su descriptor. Y apunta en qué servicio o
    contenedor corre (`carriers`)."""
    out: dict[str, str] = {}
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            fds = [fd for fd in os.listdir(f"{proc}/{pid}/fd") if os.readlink(f"{proc}/{pid}/fd/{fd}") == "/dev/net/tun"]
            for fd in fds:
                with open(f"{proc}/{pid}/fdinfo/{fd}", encoding="utf-8", errors="replace", newline="\n") as f:
                    name = next((ln[4:].strip() for ln in f if ln.startswith("iff:")), "")
                if name in names and name not in out:
                    with open(f"{proc}/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
                        out[name] = f.read(64).strip()
                    _state["carriers"][name] = (_service(proc, pid), int(pid))
                    _state["keepers"][name] = _keeper(int(pid), proc)
        except OSError:                              # se fue entre medias
            continue
        if len(out) == len(names):
            break
    return out


def _keeper(pid: int, proc: str) -> dict:
    """De quién es el programa que tiene la interfaz: su servicio, contenedor o sesión, y su cuenta."""
    from arx.modules import rawsock
    of = rawsock._owner(pid, proc) or {}
    return {**({"principal": of["who"]} if of else {}), **{k: of[k] for k in ("label", "exe", "pid", "uid") if of.get(k) is not None}}


def _service(proc: str, pid: str) -> str:
    from arx.modules import imds, netcover
    with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
        path = f.read(4096).strip().rpartition("::")[2].strip("/")
    return imds.principal({"uid": os.stat(f"{proc}/{pid}").st_uid, "via": "host"}, path, netcover.image_of)[0]


def carriers() -> dict[str, bool]:
    """{quién: ¿es el servicio de un paquete, sin nada que lo cambie?} de los servicios y contenedores que llevan ahora un túnel. Con
    quién habla el primero es con quién habla su túnel; del resto, lo que se lleva casi todo lo que manda (`udpwatch`)."""
    from arx.modules import netroles
    here = {t["name"] for t in _state["now"] or ()}
    return {who: who.startswith("unit:") and netroles.verified(who[5:], pid) is True for name, (who, pid) in _state["carriers"].items()
            if name in here and who.startswith(("unit:", "user-unit:", "image:", "pod:"))}


def _look() -> list[dict]:
    """Los túneles de este espacio de red, con sus pares y con lo que el núcleo cuenta que mandó a cada extremo."""
    here = links()
    for t in here:
        t["peers"] = peers(t["index"]) if t["kind"] == WG else []
        t["flows"] = [(p["key"], p["endpoint"], p["sent"]) for p in t["peers"]]
        if t["kind"] != WG and _public(t["remote"]) and (n := _sent_by(t["index"])) is not None:
            t["flows"] = [("", t["remote"], n)]
    by_id, ends = {t["if_id"]: t for t in here if t["if_id"]}, {t["remote"] for t in here if t["remote"]}
    for its in ipsec():
        if t := by_id.get(its["if_id"]):
            t["peers"], t["flows"] = its["peers"], its["flows"]
            continue
        # las de un `vti` ya van por su interfaz
        ps, flows = ([x for x in its[k] if end(x) not in ends] for k, end in (("peers", lambda p: p["endpoint"]), ("flows", lambda f: f[1])))
        if ps:
            here.append({"index": 0, "name": f"ipsec{its['if_id'] or ''}", "kind": ESP, "remote": None, "if_id": its["if_id"], "peers": ps, "flows": flows})
    return here


def scan() -> None:
    """Los túneles de ahora, del host y de los contenedores con su red. De donde no contesta vale lo de la vez anterior."""
    from arx.modules import containers, flowwatch, volume
    before = {t["at"]: t for t in _state["now"] or ()}
    try:
        now = [_named(t, None, None) for t in _look()]
    except OSError as err:
        vitals.swallowed("tunnels.scan", err)
        return
    for ns, pid in flowwatch.spaces().items():
        got = flowwatch.in_netns(pid, _look)
        if got is None:
            now += [t for t in before.values() if t["at"][0] == ns]
        elif got:
            box = containers.of_pid(pid)
            now += [_named(t, ns, containers.image_name(box) if box else None) for t in got]
    fresh = [t for t in now if t["at"] not in before]
    for t in now:
        old = before.get(t["at"]) or {}
        t["holder"], t["maker"], t["maker_uid"] = old.get("holder"), old.get("maker"), old.get("maker_uid")
        if t["name"] in _state["carriers"] and not os.path.exists(f"/proc/{_state['carriers'][t['name']][1]}"):
            t["holder"] = None                       # su programa se reinició y la interfaz siguió
    if want := {t["name"] for t in now if t["kind"] == "tun" and not t["holder"]}:
        held = holders(want)
        for t in now:
            t["holder"] = t["holder"] or held.get(t["name"])
    if fresh and _state["now"] is not None:
        maker, uid = _maker()
        for t in fresh:
            t["maker"], t["maker_uid"] = maker, uid
    sent = {(t["at"], i): n for t in now for i, _end, n in t["flows"]}
    with _lock:
        last, _state["last"] = _state["last"], sent
        first, _state["now"] = _state["now"] is None, now
    if first:
        return                                       # lo contado hasta ahora es de antes
    for t in now:
        for i, end, n in t["flows"]:
            was = last.get((t["at"], i), 0)
            if _public(end) and (more := n - was if n >= was else n):
                volume.note(f"tunnel:{t['name']}", tr("the tunnel {name}", name=t["name"]), end, more)


def _named(t: dict, ns: str | None, box: str | None) -> dict:
    return {**t, "at": (ns, t["index"], t["name"]), "box": box}


def _maker() -> tuple[str | None, int | None]:
    """(servicio, su cuenta) que acaba de lanzar una orden de crear interfaces, si fue uno."""
    from arx.modules import execwatch
    ev = execwatch.latest_of(MAKERS)
    unit = str((ev or {}).get("unit") or "") or None
    return unit, ev.get("uid") if unit else None


def _whose(t: dict) -> dict:
    """De quién es el túnel, para el informe: de quien lo tiene abierto; si nadie, de quien lo creó."""
    if t["holder"]:
        return dict(_state["keepers"].get(t["name"]) or {})
    return {"container": t["box"]} if t.get("box") else {"uid": t["maker_uid"]} if t.get("maker_uid") is not None else {}


# ── lo que se dice ───────────────────────────────────────────────────────────
def _public(ip: str | None) -> bool:
    return ip is not None and ipaddress.ip_address(ip).is_global


def _items(t: dict) -> tuple[str, str, dict[str, dict]]:
    """(su nombre, la interfaz con su otro extremo, {par: datos}) como se apuntan en la base."""
    name = m.group(1) + "*" if (m := _NUMBERED.match(t["name"])) else t["name"]
    where = f" in {t['box'] or 'container'}" if t["at"][0] else ""
    head = printable(f"{t['kind']} {name}{where}")
    tail = t["remote"] or t["holder"]
    return head, f"{head} {printable(tail)}" if tail else head, {f"{head} {p['key']}": p for p in t["peers"]}


def _said(t: dict, new_peers: list[dict], whole: bool) -> str:
    ends = [f"{p['endpoint']}:{p['port']}" if p["port"] else p["endpoint"] for p in new_peers if p["endpoint"]] or ([t["remote"]] if t["remote"] else [])
    to = ", ".join(ends[:SHOWN]) + (tr(" and {n} more", n=len(ends) - SHOWN) if len(ends) > SHOWN else "")
    what = f"{t['name']} ({t['kind']})" + (tr(", in the container {name}", name=t["box"] or "?") if t["at"][0] else "")
    if whole:
        text = tr("a new tunnel: {what}", what=what) + (f" → {to}" if to else "")
    else:
        text = tr("the tunnel {what} talks to a new machine: {to}", what=what, to=to or tr("it has not connected yet"))
    if t["holder"]:
        text += tr(", held by {program}", program=t["holder"])
    if t["maker"]:
        text += tr(", made by {unit}", unit=t["maker"])
    return printable(text)


def _new_ones(t: dict, mine: set) -> tuple[bool, dict[str, dict], list[str]]:
    """(¿es nueva la interfaz?, los pares que se dicen, los que se apuntan sin decirlo)."""
    head, iface, there = _items(t)
    # un `tun` que aún no tiene abierto nadie es el de siempre si lo fue con su programa, y al revés
    known = iface in mine or t["kind"] == "tun" and (head in mine or not t["holder"] and any(i.startswith(head + " ") for i in mine))
    new = {i: p for i, p in there.items() if i not in mine}
    if not known:
        if t["kind"] == ESP:                         # sin interfaz: lo que dice si sale de la red privada son sus pares
            return any(_public(p["endpoint"]) for p in t["peers"]), {}, list(new)
        return t["remote"] is None or _public(t["remote"]), {}, list(new)
    out = {i: p for i, p in new.items() if p["endpoint"] is None or _public(p["endpoint"])}
    if len(new) == len(there) and any(i.startswith(iface + " ") for i in mine):
        return False, out, [i for i in new if i not in out]          # ninguno de los suyos sigue: es otro túnel con ese nombre
    crowd = len(there) - len(new) >= MANY_PEERS
    out = {i: p for i, p in out.items() if p["all"] or p["wide"] and not crowd}
    return False, out, [i for i in new if i not in out]


def findings(known, learning: bool = False) -> list[dict]:
    """Las interfaces y los pares nuevos. Lo que hay la primera vez, o mientras se aprende, es lo normal."""
    from arx.modules import baseline
    if _state["now"] is None:
        return []
    now, mine = _state["now"], set(known or ())
    if known is None or learning:
        there = [i for t in now for _head, iface, its in (_items(t),) for i in (iface, *its) if i not in mine]
        if known is None:
            baseline.adopt_items(SET, there)
        else:
            baseline.update_items(SET, there)
        return []
    out, learn = [], []
    for t in now:
        whole, told, quiet = _new_ones(t, mine)
        learn += quiet
        if not whole and not told:
            continue
        items = [_items(t)[1]] if whole else sorted(told)[:SHOWN]
        ps = t["peers"] if whole else [told[i] for i in items]
        out.append({"sev": "med", "kind": "net_tunnel", "set": SET, "item": " + ".join(items), "detail": _said(t, ps, whole),
                    "why": tr("what goes through it has no account behind it, and the machine at the other end decides where it goes. A VPN, a "
                              "cluster network or a site-to-site link looks like this: if it is yours, arx accept"),
                    "target": {"interface": t["name"], "type": t["kind"], "remote": t["remote"], "holder": t["holder"], "unit": t["maker"], **_whose(t),
                               "peers": [{k: p[k] for k in ("key", "endpoint", "port")} for p in ps[:TOLD_PEERS]]},
                    "fp_key": "net_tunnel|" + "|".join(items)})
    if learn:
        baseline.update_items(SET, learn)
    return out

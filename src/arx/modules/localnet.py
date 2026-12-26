"""Arx · localnet — la red de al lado: quién es la pasarela, quién reparte las direcciones y si una interfaz lo escucha todo (0.1.3).

Todo lo que sale de este servidor pasa por su pasarela, y a cuál se le entrega lo decide una tabla que cualquiera de su red puede
cambiar. No se captura tráfico ni se manda nada: se lee lo que el núcleo y el cliente de DHCP ya saben.

  · **La pasarela.** Su dirección física, de la tabla de vecinos y de los avisos de netlink de cada cambio (dos cambios entre dos
    miradas también se ven). Que cambie una vez es un router nuevo: se dice, una vez, en medio. Que contesten dos por turnos, la de
    siempre y otra que no estaba, es alto; una pareja que se releva cada mucho no son dos por turnos.
  · **DHCP.** Quién dio la dirección, de los arriendos de systemd-networkd, NetworkManager, dhclient y dhcpcd, cuando cambian sus
    ficheros. Otro servidor que da lo mismo se apunta; el que da otra pasarela u otro DNS es medio; y si la pasarela de antes sigue
    contestando después, se sigue diciendo; y es alto si los dos servidores se alternan o la pasarela nueva es otra máquina de la red.
  · **Escuchar.** Una interfaz en modo promiscuo que no lo estaba y que no es de un puente, de una VLAN suya ni de una máquina virtual.

Lo que cambia por diseño no cuenta: las direcciones virtuales (VRRP, HSRP, GLBP, CARP), otra interfaz, otra red, una inalámbrica que
se conecta a otro sitio, los puentes de contenedores y las nubes, donde la red la lleva el proveedor y nadie contesta por otro."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
import time
from collections import Counter

from arx import config
from arx.i18n import tr
from arx.modules import boxnet, nethooks
from arx.redact import printable
from arx.textio import textlines, textread

SET = "local_network"
FILE = "localnet.json"
IFLA_CARRIER_CHANGES, IFLA_PROMISCUITY, NDA_DST, NDA_CACHEINFO = 35, 30, 1, 3
NUD_USABLE = 0x02 | 0x04 | 0x08 | 0x10 | 0x80        # con dirección: REACHABLE, STALE, DELAY, PROBE y PERMANENT
IFF_UP, RTF_GATEWAY, RTF_ADDRCONF = 0x1, 0x2, 0x40000
TURNS = 2                     # los relevos cortos que hacen falta para decir que contestan las dos
TURNS_S = 24 * 3600
SHORT_S = 600                 # un relevo de verdad dura más: el que se deshace antes es corto
BACK_S = 3600                 # los relevos cortos de la otra cuentan juntos si caben en este rato
HOLD_S = 24 * 3600            # lo que se sigue diciendo después del último turno
AWAY_S = 86400                  # lo que se guarda el arriendo de una interfaz que ya no está
AFTER_S = 600                 # la pasarela de antes contestó este rato después del arriendo nuevo: sigue ahí
FILE_MAX = 1 << 20
LEASES_MAX = 64
USER_HZ = 100
# las que pasan de una máquina a otra: VRRP, CARP y Keepalived; HSRP 1 y 2; GLBP
_VIRTUAL = re.compile(r"^(00:00:5e:00:0[12]|00:00:0c:07:ac|00:00:0c:9f:f[0-9a-f]|00:05:73:a0:0[0-9a-f]|00:07:b4)[:0-9a-f]")
_CLOUD = re.compile(r"^(hetzner|amazon ec2|google|digitalocean|vultr|linode|akamai|scaleway|alibaba cloud|tencent cloud|exoscale|"
                    r"upcloud|openstack foundation|ovhcloud)\b", re.I)
_CLOUD_TAG = ("7783-7084-3265-9085-8269-3286-77", "OracleCloud.com", "HUAWEICLOUD")
_VIRTUAL_KINDS = frozenset({"veth", "bridge", "macvlan", "macvtap", "ipvlan", "ipvtap", "dummy", "ifb", "openvswitch", "team"})
_DMI = "/sys/class/dmi/id"
_NETWORKD = "/run/systemd/netif/leases"
_LEASE_DIRS = ("/var/lib/NetworkManager", "/var/lib/dhcp", "/var/lib/dhclient", "/var/lib/dhcpcd", "/var/lib/dhcpcd5",
               "/run/dhclient", "/run/net-conf")

_state: dict = {"cloud": None, "sig": None, "leases": [], "macs": {}, "book": None}


def reset() -> None:
    _state.update(cloud=None, sig=None, leases=[], macs={}, book=None)


# ── lo que da el núcleo ──────────────────────────────────────────────────────
def links() -> dict[int, dict]:
    """{índice: {name, kind, master, up, turns, promisc, over}} de las interfaces del host. `turns`: las veces que perdió o recuperó el
    enlace. `promisc`: cuántos le piden que lo escuche todo. `over`: el índice de aquella sobre la que está montada."""
    out = {}
    body = struct.pack("=BxHiII", 0, 0, 0, 0, 0) + struct.pack("=HHI", 8, nethooks.IFLA_EXT_MASK, nethooks.SKIP_STATS)
    for typ, msg in nethooks._dump(nethooks.RTM_GETLINK, body):
        if typ != nethooks.RTM_NEWLINK or len(msg) < 16:
            continue
        at = nethooks._attrs(msg[16:])
        out[struct.unpack_from("=i", msg, 4)[0]] = {
            "name": nethooks._text(at.get(nethooks.IFLA_IFNAME)), "master": nethooks._u32(at.get(boxnet.IFLA_MASTER)),
            "kind": nethooks._text(nethooks._attrs(at.get(boxnet.IFLA_LINKINFO, b"")).get(boxnet.INFO_KIND)),
            "over": nethooks._u32(at.get(boxnet.IFLA_LINK)), "up": bool(nethooks._u32(msg[8:12]) & IFF_UP),
            "turns": nethooks._u32(at.get(IFLA_CARRIER_CHANGES)), "promisc": nethooks._u32(at.get(IFLA_PROMISCUITY))}
    return out


def _neighbour(typ: int, msg: bytes) -> tuple[int, str, str, float | None] | None:
    """(índice, IP, dirección física, hace cuánto contestó) de una entrada de la tabla de vecinos."""
    if typ != boxnet.RTM_NEWNEIGH or len(msg) < 12 or msg[0] not in (socket.AF_INET, 10):
        return None
    if not struct.unpack_from("=H", msg, 8)[0] & NUD_USABLE:
        return None
    at = nethooks._attrs(msg[12:])
    mac, dst = at.get(boxnet.NDA_LLADDR) or b"", at.get(NDA_DST) or b""
    if len(mac) != 6 or not any(mac) or len(dst) not in (4, 16):
        return None
    ago = nethooks._u32(at.get(NDA_CACHEINFO)) / USER_HZ if NDA_CACHEINFO in at else None
    return struct.unpack_from("=i", msg, 4)[0], str(ipaddress.ip_address(dst)), mac.hex(":"), ago


def neighbours() -> list[tuple[int, str, str, float | None]]:
    """La tabla de vecinos de IPv4 e IPv6, y antes lo que cambió en ella desde la vez anterior, en su orden."""
    out = []
    try:
        out = [n for typ, msg in boxnet._told("near", boxnet.RTMGRP_NEIGH) if (n := _neighbour(typ, msg))]
    except OSError:
        pass                                         # sin avisos queda la tabla
    for family in (2, 10):
        out += [n for typ, msg in nethooks._dump(boxnet.RTM_GETNEIGH, struct.pack("=BxxxiHBB", family, 0, 0, 0, 0))
                if (n := _neighbour(typ, msg))]
    return out


def gateways(route: str = "/proc/net/route", route6: str = "/proc/net/ipv6_route") -> list[tuple[str, str, bool]]:
    """[(interfaz, IP, se anunció ella)] de las pasarelas por defecto."""
    out: list[tuple[str, str, bool]] = []
    try:
        with open(route, newline="\n") as f:
            for p in (ln.split() for ln in textlines(f.read(FILE_MAX))[1:]):
                if len(p) > 7 and p[1] == p[7] == "00000000" and int(p[3], 16) & RTF_GATEWAY:
                    out.append((p[0], str(ipaddress.IPv4Address(int(p[2], 16).to_bytes(4, "little"))), False))
    except (OSError, ValueError):
        pass
    try:
        with open(route6, newline="\n") as f:
            for p in (ln.split() for ln in textlines(f.read(FILE_MAX))):
                if len(p) >= 10 and p[0] == "0" * 32 and p[1] == "00" and p[4] != "0" * 32:
                    out.append((p[9], str(ipaddress.IPv6Address(bytes.fromhex(p[4]))), bool(int(p[8], 16) & RTF_ADDRCONF)))
    except (OSError, ValueError):
        pass
    return list(dict.fromkeys(out))


def _dmi(name: str) -> str:
    try:
        return textread(f"{_DMI}/{name}", errors="replace").strip()
    except OSError:
        return ""


def in_cloud() -> bool:
    """¿Lleva la red de esta máquina un proveedor? Allí la pasarela es suya, su dirección cambia sola y nadie contesta por otro."""
    if _state["cloud"] is None:
        _state["cloud"] = bool(any(_CLOUD.match(_dmi(n)) for n in ("sys_vendor", "bios_vendor", "product_name", "board_vendor"))
                               or _dmi("chassis_asset_tag") in _CLOUD_TAG)
    return _state["cloud"]


# ── los arriendos de DHCP ────────────────────────────────────────────────────
def _addresses(text: str) -> list[str]:
    out = []
    for part in re.split(r"[\s,]+", text):
        try:
            out.append(str(ipaddress.ip_address(part)))
        except ValueError:
            continue
    return out


def _lease(iface: str, server, address, mask, routers, dns, at: float) -> dict | None:
    server = (_addresses(server or "") or [None])[0]
    if not iface or not server:
        return None
    try:
        net = str(ipaddress.ip_network(f"{address}/{mask or 32}", strict=False))
    except ValueError:
        net = "?"
    return {"iface": iface, "server": server, "net": net, "gw": sorted(_addresses(routers or "")), "dns": sorted(_addresses(dns or "")),
            "at": at}


def _keyed(text: str, iface: str, at: float) -> dict | None:
    """Los de systemd-networkd y el cliente propio de NetworkManager: CLAVE=valor."""
    kv = dict(ln.split("=", 1) for ln in textlines(text) if "=" in ln and not ln.startswith("#"))
    return _lease(iface, kv.get("SERVER_ADDRESS"), kv.get("ADDRESS"), kv.get("NETMASK"), kv.get("ROUTER"), kv.get("DNS"), at)


def _blocks(text: str, at: float) -> list[dict]:
    """Los de dhclient: bloques `lease { … }`, y de cada interfaz vale el último."""
    out = {}
    for block in re.findall(r"(?m)^lease\s*\{(.*?)^\}", text, re.S):
        def opt(name, block=block):
            m = re.search(rf"(?m)^\s*(?:option\s+)?{name}\s+\"?([^;\"]+)\"?;", block)
            return m[1].strip() if m else None
        le = _lease(opt("interface") or "", opt("dhcp-server-identifier"), opt("fixed-address"), opt("subnet-mask"), opt("routers"),
                    opt("domain-name-servers"), at)
        if le:
            out[le["iface"]] = le
    return list(out.values())


def _packet(raw: bytes, iface: str, at: float) -> dict | None:
    """Los de dhcpcd: la respuesta del servidor tal cual."""
    if len(raw) < 241 or raw[236:240] != b"\x63\x82\x53\x63":
        return None
    opts, i = {}, 240
    while i + 1 < len(raw) and raw[i] != 255:
        if raw[i] == 0:
            i += 1
            continue
        opts.setdefault(raw[i], raw[i + 2:i + 2 + raw[i + 1]])
        i += 2 + raw[i + 1]

    def ips(n):
        v = opts.get(n, b"")
        return " ".join(str(ipaddress.IPv4Address(v[j:j + 4])) for j in range(0, len(v) - 3, 4))
    return _lease(iface, ips(54), str(ipaddress.IPv4Address(raw[16:20])), ips(1), ips(3), ips(6), at)


def _lease_files() -> list[tuple[str, tuple]]:
    out = []
    for top in (_NETWORKD, *_LEASE_DIRS):
        try:
            with os.scandir(top) as it:
                for e in it:
                    if (top == _NETWORKD or e.name.endswith((".lease", ".leases"))) and e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        out.append((e.path, (st.st_ino, st.st_size, st.st_mtime_ns)))
        except OSError:
            continue
    return sorted(out, key=lambda f: -f[1][2])[:LEASES_MAX]


def leases(names: dict[int, str]) -> list[dict]:
    """El arriendo vigente de cada interfaz. Los ficheros se leen solo cuando cambian."""
    files = _lease_files()
    if files == _state["sig"]:
        return _state["leases"]
    out: dict[str, dict] = {}
    for path, sig in files:
        try:
            with open(path, "rb") as f:
                raw = f.read(FILE_MAX)
        except OSError:
            continue
        at, name = sig[2] / 1e9, os.path.basename(path)
        text = raw.decode("utf-8", "replace")
        if os.path.dirname(path) == _NETWORKD:
            got = [_keyed(text, names.get(int(name), "") if name.isdigit() else "", at)]
        elif "dhcpcd" in path:
            stem = name[:-len(".lease")]              # <interfaz>.lease, o <interfaz>-<red inalámbrica>.lease
            got = [_packet(raw, stem if stem in names.values() else stem.partition("-")[0], at)]
        elif name.startswith("internal-"):           # internal-<uuid>-<interfaz>.lease
            got = [_keyed(text, name[len("internal-") + 37:-len(".lease")], at)]
        else:
            got = _blocks(text, at)
        for le in got:
            if le and le["at"] > out.get(le["iface"], {"at": 0})["at"]:
                out[le["iface"]] = le
    _state.update(sig=files, leases=list(out.values()))
    return _state["leases"]


# ── el juicio ────────────────────────────────────────────────────────────────
def _book() -> dict:
    """{pasarela: {"new": {mac: cuándo}, "turns": [cuándo], "pushed": [cuándo], "bad": {mac: cuándo}}, "dhcp": {interfaz: arriendo},
    "away": {interfaz: desde cuándo falta}, …} entre arranques."""
    if _state["book"] is None:
        got = config.read_json(config.state_dir() / FILE, {})
        _state["book"] = got if isinstance(got, dict) else {}
    for k in ("gw", "dhcp", "said", "away"):
        if not isinstance(_state["book"].get(k), dict):
            _state["book"][k] = {}
    return _state["book"]


def _wireless(iface: str) -> bool:
    return os.path.isdir(f"/sys/class/net/{iface}/wireless") or os.path.isdir(f"/sys/class/net/{iface}/phy80211")


def _macs(known: set[str], ctx: str) -> set[str]:
    return {i[len(ctx) + 1:] for i in known if i.startswith(ctx + "|")}


def _finding(sev: str, kind: str, item: str, detail: str, why: str, **target) -> dict:
    return {"sev": sev, "kind": kind, "set": SET, "item": item, "detail": detail, "why": why, "target": target,
            "fp_key": f"{kind}|{item}"}


def _gateway(iface: str, ip: str, seen: list[tuple[str, float | None]], known: set[str], others: dict[str, set[str]], quiet: bool,
             book: dict, now: float) -> tuple[list[dict], set[str], set[str]]:
    """(hallazgos, lo que entra en la base, lo que sale). `seen`: las direcciones físicas que dio esa IP desde la vez anterior."""
    ctx = f"gw|{iface}|{ip}"
    ours, out, add, drop = _macs(known, ctx), [], set(), set()
    e = book["gw"].setdefault(ctx, {})
    new, bad = e.setdefault("new", {}), e.setdefault("bad", {})
    turns = e["turns"] = [t for t in e.get("turns") or [] if now - t < BACK_S]          # la otra apareció y se fue enseguida
    pushed = e["pushed"] = [t for t in e.get("pushed") or [] if now - t < TURNS_S]      # la de siempre volvió y la quitaron enseguida
    for mac in [m for m, t in new.items() if now - t > TURNS_S]:
        new.pop(mac)
    for mac in list(bad):
        if mac not in ours:
            bad[mac]["out"] = True
        elif bad[mac].get("out"):                    # lo aceptó una persona
            bad.pop(mac)
            new.pop(mac, None)
    for mac, _ago in seen:
        last, e["last"] = e.get("last"), mac
        if mac == last:
            if mac in bad:
                bad[mac]["at"] = now
            continue
        before, e["before"] = e.get("before"), last
        short, e["since"] = now - e.get("since", 0) < SHORT_S, now
        if not ours or quiet or _VIRTUAL.match(mac):
            ours.add(mac)
            add.add(f"{ctx}|{mac}")
            continue
        if mac in bad:
            bad[mac]["at"] = now
            continue
        if mac in ours:
            # la pareja que se releva deja a una horas y vuelve a la otra; dos que contestan a la vez se quitan el sitio en minutos
            late, usual, times = (last, mac, turns) if last in new else (mac, last, pushed)
            if late not in new or usual in new or not short or (times is pushed and before != mac):
                continue
            times.append(now)
            if len(times) >= TURNS:                  # contestan las dos: la que llegó después no es la pasarela
                bad[late] = {"at": now, "old": usual}
                drop.add(f"{ctx}|{late}")
                ours.discard(late)
            continue
        old = last if last in ours else sorted(ours)[0]
        new[mac] = now
        ours.add(mac)
        add.add(f"{ctx}|{mac}")
        out.append(_finding("med", "gateway_changed", f"{ctx}|{mac}", tr(
            "the gateway {ip} on {iface} now answers from another machine: {mac} (it was {old})", ip=ip, iface=iface, mac=mac, old=old)
            + (tr(". That machine also has the address {others}", others=", ".join(sorted(others[mac])[:4])) if others.get(mac) else ""),
            tr("a replaced router looks like this, and it is said once. If nobody changed it, somebody on this network may be reading what "
               "this server sends"), iface=iface, ip=ip, mac=mac, old=old))
    for mac, b in list(bad.items()):
        if now - b["at"] > HOLD_S:
            bad.pop(mac)
            continue
        out.append(_finding("high", "gateway_contested", f"{ctx}|{mac}", tr(
            "two machines take turns answering as the gateway {ip} on {iface}: the usual one, {old}, and {mac}", ip=ip, iface=iface,
            old=b["old"], mac=mac) + (tr(". That machine also has the address {others}", others=", ".join(sorted(others[mac])[:4]))
                                      if others.get(mac) else ""),
            tr("a router that is replaced does not come back: this is how traffic is made to pass through another machine. Find the machine "
               "with that address, and until then use only encrypted connections"), iface=iface, ip=ip, mac=mac, old=b["old"]))
    return out, add - drop, drop


def _announced(iface: str, ip: str, mac: str, first: str) -> dict:
    return _finding("med", "gateway_changed", f"gw|{iface}|{ip}|{mac}", tr(
        "another machine announces itself on {iface} as an IPv6 gateway: {ip} ({mac}). The one there was, {first}, is still announced",
        iface=iface, ip=ip, mac=mac, first=first),
        tr("a second router looks like this, and it is said once. Any machine on the network can announce itself, and part of the traffic "
           "would go through it"), iface=iface, ip=ip, mac=mac, old=first)


def _dhcp(le: dict, known: set[str], alive, quiet: bool, book: dict, now: float, others: dict[str, set[str]],
          macs: dict[str, str]) -> tuple[list[dict], set[str], set[str]]:
    """(hallazgos, lo que entra en la base, lo que sale) de quién dio la dirección de una interfaz. `alive(ip, desde)`: ¿contestó después? `others`: las IP
    de cada dirección física de esa red; `macs`: la dirección física de cada IP."""
    ctx = f"dhcp|{le['iface']}"
    item, ours = f"{ctx}|{le['server']}", _macs(known, ctx)
    old = book["dhcp"].get(le["iface"])
    book["dhcp"][le["iface"]] = {k: le[k] for k in ("server", "net", "gw", "dns", "at")}
    open_ = book["said"].get(ctx)
    if open_ and open_["item"] != item and le["server"] == open_["old"] and now - open_["at"] <= HOLD_S:
        if not open_.get("back"):                    # volvió el de siempre: si repite el otro, los hay a la vez
            open_["back"], open_["backs"] = True, open_.get("backs", 0) + 1
        return [], set(), set()
    if open_ and (open_["item"] != item or now - open_["at"] > HOLD_S or (item in known and open_.get("out"))):
        book["said"].pop(ctx)
        open_ = None
    if open_ and item not in known:
        open_["out"] = True
    if open_ or le["server"] in ours or not ours or quiet or not old:
        if open_ and open_.pop("back", None):
            open_["both"], open_["lease"] = True, le["at"]
            open_["high"] = open_["high"] or open_["backs"] >= TURNS
        if open_ and open_["gw"] and alive(open_["gw"], open_["lease"] + AFTER_S):
            was, new = macs.get(open_["gw"]), {macs[g] for g in le["gw"] if g in macs}
            if not was or was not in new:            # la misma máquina con otra dirección es el mismo router
                open_["still"] = True
            # otro servidor que ya repitió, o una máquina de esta red que además hace de pasarela
            if open_.get("still") and (open_.get("both") or any(others.get(m, set()) - {*le["gw"], le["server"]} for m in new - {was})):
                open_["high"] = True
        if open_ and (open_["high"] or open_.get("still") or open_.get("both")):
            return [_rogue(le, open_, item)], set(), {item}
        return [], (set() if open_ else {item}), set()
    gone = [g for g in old["gw"] if g not in le["gw"]]
    moved = bool(gone) or set(le["dns"]) != set(old["dns"])
    if not moved:                                    # otro que da lo mismo: la pareja de siempre
        return [], {item}, set()
    book["said"][ctx] = {"item": item, "at": now, "lease": le["at"], "gw": gone[0] if gone else None, "high": False,
                         "old": old["server"]}
    sev = "med" if old["net"] == le["net"] else "low"
    return [_finding(sev, "dhcp_changed", item, tr(
        "another machine now gives {iface} its network settings by DHCP: {server} (it was {old}). Gateway: {gw}. DNS: {dns}",
        iface=le["iface"], server=le["server"], old=old["server"], gw=", ".join(le["gw"]) or "-", dns=", ".join(le["dns"][:4]) or "-"),
        tr("a new router or a move to another network looks like this, and it is said once. Whoever gives these settings decides where the "
           "traffic goes and who answers the names"), iface=le["iface"], server=le["server"], old=old["server"])], {item}, set()


def _rogue(le: dict, said: dict, item: str) -> dict:
    sure, gw = said["high"], ", ".join(le["gw"]) or "-"
    detail = tr("two machines take turns giving {iface} its network settings by DHCP: the usual one, {old}, and {server}, which sends the "
                "traffic to {gw}", iface=le["iface"], old=said["old"], server=le["server"], gw=gw) if said.get("both") else tr(
        "{server} gives {iface} its network settings by DHCP and sends the traffic to {gw}, while the gateway of always, {old}, is still "
        "answering", server=le["server"], iface=le["iface"], gw=gw, old=said["gw"])
    why = tr("nobody replaced the router: another machine on this network is taking its place. Find it, and give this server a fixed address "
             "and gateway if you can") if sure else tr(
        "a new router whose old one is still switched on looks like this, and so does a machine that takes its place. If nobody changed the "
        "router, find the machine with that address")
    return _finding("high" if sure else "med", "dhcp_rogue", item, detail, why, iface=le["iface"], server=le["server"], old=said["old"])


def _listening(ls: dict[int, dict]) -> set[str]:
    """Las interfaces que lo escuchan todo sin que lo pida un puente, un contenedor o una máquina virtual."""
    under = {v["over"] for v in ls.values() if v["kind"] in _VIRTUAL_KINDS}
    # cada VLAN que lo escucha todo se lo pide a la suya: eso no es de la de abajo, y lo que pase de ahí sí
    asked = Counter(v["over"] for v in ls.values() if v["kind"] == "vlan" and v["promisc"])
    return {v["name"] for i, v in ls.items() if v["promisc"] > asked[i] and not v["master"] and i not in under and v["kind"] not in _VIRTUAL_KINDS
            and not nethooks._FAMILY.match(v["name"])}


def _promisc(iface: str) -> dict:
    from arx.modules import rawsock
    who = sorted({printable(of.get("program") or of.get("label") or "") for of in (rawsock._state["of"] or {}).values()} - {""})
    return _finding("low" if who else "med", "iface_promiscuous", f"promisc|{iface}", (
        tr("{iface} is now taking in all the traffic of its network, not only its own. With a socket for that: {who}", iface=iface,
           who=", ".join(who[:4])) if who else
        tr("{iface} is now taking in all the traffic of its network, not only its own, and no program shows as the one that asked for it",
           iface=iface)),
        tr("a network monitor and whoever diagnoses a fault do this; so does a program that collects other machines' passwords"), iface=iface)


def sweep(base: dict, sets: dict) -> list[dict]:
    from arx.modules import baseline, sensors
    if not sensors._is_root():
        return []
    learning = not (base.get("meta") or {}).get("sealed")
    stored = sets.get(SET)
    known = set(stored or ())
    now = time.time()
    ls = links()
    names = {i: v["name"] for i, v in ls.items()}
    near = neighbours()
    book = _book()
    before = repr(book)
    others: dict[str, set[str]] = {}
    for _i, ip, mac, _ago in near:
        others.setdefault(mac, set()).add(ip)
    gws = [g for g in gateways() if not boxnet._THEIRS.match(g[0])]
    out, add, drop = [], set(), set()
    cloud = in_cloud()
    for iface, ip, ra in gws:
        seen = [(mac, ago) for i, a, mac, ago in near if a == ip and names.get(i) == iface]
        ctx, link = f"gw|{iface}|{ip}", next((v for v in ls.values() if v["name"] == iface), {})
        # una inalámbrica que se soltó y volvió a unirse está en otro sitio, y casi todos usan la misma dirección
        roamed = _wireless(iface) and book["gw"].get(ctx, {}).get("link") not in (None, link.get("turns"))
        quiet = learning or cloud or roamed
        first = [g for i, g, r in gws if r and i == iface and g != ip and _macs(known, f"gw|{iface}|{g}")]
        if ra and seen and first and not quiet and not _wireless(iface) and not _macs(known, ctx) and not _VIRTUAL.match(seen[-1][0]):
            out.append(_announced(iface, ip, seen[-1][0], first[0]))
        f, a, d = _gateway(iface, ip, seen, known, {m: s - {ip} for m, s in others.items()}, quiet, book, now)
        if seen:
            book["gw"][ctx]["link"] = link.get("turns")
        out, add, drop = out + f, add | a, drop | d

    def alike(iface: str) -> tuple[dict[str, set[str]], dict[str, str]]:
        on = [(a, m) for i, a, m, _g in near if names.get(i) == iface and ":" not in a]
        got: dict[str, set[str]] = {}
        for a, m in on:
            got.setdefault(m, set()).add(a)
        return got, dict(on)

    def alive(ip: str, since: float) -> bool:
        return any(a == ip and ago is not None and now - ago > since for _i, a, _m, ago in near)
    for le in leases(names):
        if le["iface"] in names.values() and not boxnet._THEIRS.match(le["iface"]):
            f, a, d = _dhcp(le, known, alive, learning or cloud or _wireless(le["iface"]), book, now, *alike(le["iface"]))
            out, add, drop = out + f, add | a, drop | d
    loud = {f"promisc|{n}" for n in _listening(ls)}
    if learning or stored is None:
        add |= loud
    else:
        out += [_promisc(i.partition("|")[2]) for i in sorted(loud - known)]
    if stored is None:
        baseline.adopt_items(SET, sorted(add))
    elif add - known or drop:
        baseline.update_items(SET, add=sorted(add - known), remove=sorted(drop))
    if ls:                                           # de una interfaz que ya no está no queda nada que comparar
        there = set(names.values())
        # su arriendo espera un día: la que se cae y vuelve se compara con el que tenía
        book["away"] = {i: book["away"].get(i, now) for i in book["dhcp"] if i not in there}
        waiting = {i for i, since in book["away"].items() if now - since < AWAY_S}
        book["away"] = {i: book["away"][i] for i in waiting}
        for part in ("gw", "dhcp", "said"):
            stay = there if part == "gw" else there | waiting
            for k in [k for k in book[part] if (k if part == "dhcp" else k.split("|")[1]) not in stay]:
                book[part].pop(k)
    if repr(book) != before:
        config.write_json(config.state_dir() / FILE, book, soft=True)
    return out

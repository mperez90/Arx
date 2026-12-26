"""Arx · udpwatch — con quién habla cada cuenta y cada contenedor por UDP, fuera del DNS y el HTTP/3 (0.1.3).

Lo que va por UDP no tiene conexiones que contar ni sockets con destino que mirar: un programa manda desde uno solo a quien
quiera. Aquí se apunta lo que sí se ve por la red:

  · el kernel cuenta los paquetes que este host manda a Internet en sentido original (contestar a quien llega no es esto) por
    (cuenta . cgroup . destino . puerto), y los de los contenedores con su propia red, que pasan de largo, por (interfaz .
    dirección MAC . destino . puerto), con los límites por cuenta de `sensorcap`;
  · cada minuto se lee por netlink qué destinos crecieron, y se guarda en qué horas y medias horas;
  · `lasting` decide, con las mismas reglas que para el resto: a todas horas o cada varias horas, y con un destino raro.

Un programa que habla con muchas direcciones sin nombre (una red de pares, una malla) lo hace por diseño: que nadie resolviera una no
dice nada si hay otras MESH con las que habla, por lo menos, la mitad de horas. Mandar un paquete suelto a muchas no la hace.

  · La hora la pide el servicio de la hora de este host, comprobado contra su paquete (`netroles`): lo suyo no se mira. De otro, a un
    servidor con nombre, solo cuenta que tenga mala fama. El DNS cifrado hacia un resolutor público lo mira `dnstunnel`.
  · De quien lleva un túnel, con su extremo ya cuenta `tunnels`: todo lo suyo si es el servicio de un paquete; si no, los destinos que
    se llevan CARRIED o más de lo que manda.

Lo que ya se usaba cuando Arx empezó a mirarlo, y los destinos con nombre de la primera semana, son lo de siempre.

Y quién recibe sin contestar nunca (0.1.3). De un puerto UDP que lleva abierto más de MUTE_WAIT_S se cuenta lo que le llega de fuera y lo
que sale de él; de un socket crudo de ICMP, si su cuenta manda alguno. En cuanto contesta se deja de contar, y sin ninguno por saber no
hay reglas: lo normal es no costar nada. A las MUTE_S se dice, si no estaba en la primera semana ni es el programa de un paquete."""
from __future__ import annotations

import socket
import struct
import threading
import time
import zlib

from arx.i18n import N_, tr
from arx.redact import printable

SETS_OUT, SETS_BOX = ("udpo4", "udpo6"), ("udpf4", "udpf6")
SET_TIMEOUT = "20m"
SKIP = "{ 53, 443 }"          # el DNS lo mira `dnstunnel`; el HTTP/3, `flowwatch`
DHCP, CLOCK, DNS_SAFE = 67, 123, 853
TAG = "arx-udp-1"
FLOWS_MAX = 4096
KEEP_H = 48
OFFER_EACH = 128              # los destinos de un actor que se ofrecen, los que más horas llevan
HOURS_FEW = 3                 # con menos horas distintas no hay nada que mirar
MESH = 8
CARRIED = 0.1
MUTE_IN, MUTE_OUT, MUTE_PING = "udpmute_in", "udpmute_out", "udpmute_ping"
MUTE_WAIT_S = 300             # lo que dura una pregunta suelta no se cuenta
MUTE_S = 24 * 3600            # un servicio recién puesto puede tardar en tener a quién contestar
MUTE_MIN = 3                  # los paquetes que le han llegado
MUTE_MAX = 1024
MUTE_BOX = tuple(f"udpmute_{way}{fam}{what}" for way in "io" for fam in "46" for what in ("", "p"))   # lo de los contenedores: puertos, y los ping
BOX_EVERY_S = 300             # cada cuánto se mira qué escucha en ellos
KEEP_EVERY_S = 300
NOTHING = (frozenset(), False, frozenset())
# Los puertos de los que se sabe para qué se escucha sin contestar: recoger registros o medidas, o callar ante quien no tiene la clave.
COLLECTS = {**dict.fromkeys((514, 1514, 5140, 5514), N_("receiving system logs")), **dict.fromkeys((2055, 2056, 4739, 6343, 9995, 9996), N_("receiving traffic statistics")),
            **dict.fromkeys((8125, 8126, 9125, 25826, 2003, 8089, 8092), N_("receiving metrics")), **dict.fromkeys((5044, 6831, 6832, 12201, 24224), N_("receiving application logs")),
            **dict.fromkeys((162, 1162), N_("receiving notices from network devices")), 69: N_("handing out boot files, which are answered from another port"),
            **dict.fromkeys((500, 1194, 4500, 51820), N_("a VPN, which does not answer whoever has no key"))}
_lock = threading.Lock()
_flows: dict[tuple, dict] = {}         # clave → {"n": paquetes, "all": los de siempre, "at": minuto, "h": {hora: minutos}, "s": {media hora}, "who"}
_state: dict = {"reads": 0}
# socks: inodo → {"port" (None si es de ICMP), "ips" (las de su contenedor; None en el host), "since", "from", "in", "out", "of", "done", "cg", "looks", "next"};
# have: lo que cuentan las reglas puestas (puertos, ping, contenedores); counts: lo último leído; boxes: {espacio de red: (sus direcciones, {inodo: puerto})}
_mute: dict = {}


def _mute_new() -> None:
    _mute.update(socks={}, have=None, counts={}, boxes={}, boxes_at=None, old=None, kept=None)


_mute_new()


def reset() -> None:
    with _lock:
        _flows.clear()
        _state.update(reads=0)
        _mute_new()


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, cgroup_key: bool = True) -> str:
    """Los conjuntos, las cadenas y las reglas que faltan (idempotente). Lo anotado suma; un destino nuevo pasa antes por los límites
    de su cuenta o de su contenedor."""
    from arx.modules import sensorcap, volume
    from arx.modules.netcover import rule_handles
    boxes = f"set {volume.BOX_IF} " in present and "chain forward " in present
    if "set beacon_ng4 " not in present:
        return ""
    tag = f'comment "{TAG}{"c" if cgroup_key else "n"}{"b" if boxes else ""}"'
    old = [(c, h, t) for c, h, t in rule_handles(present, lambda t: "jump udpwatch" in t) if c in ("output", "forward")]
    names = ("udp", "udpf") if boxes else ("udp",)
    if len(old) == 2 * len(names) and all(tag in t for _c, _h, t in old) and all(sensorcap.present(present, n) for n in names):
        return ""
    lines = [f"delete rule inet arx {c} handle {h}" for c, h, _t in old]
    jumps: list[str] = []
    cg, cgt = (" . socket cgroupv2 level 2", "typeof meta skuid . socket cgroupv2 level 2") if cgroup_key else ("", "typeof meta skuid")
    for name, front, chain, sets, whose, head in (
            ("udp", "udpwatch", "output", SETS_OUT, f"meta skuid{cg}", "meta oifname != lo"),
            *((("udpf", "udpwatchf", "forward", SETS_BOX, "iifname . ether saddr", f"iifname @{volume.BOX_IF}"),) if boxes else ())):
        known, final = [], []
        for fam, sset, ng in (("ip", sets[0], "beacon_ng4"), ("ip6", sets[1], "beacon_ng6")):
            v = "4" if fam == "ip" else "6"
            nf, key = f"meta nfproto ipv{v}", f"{whose} . {fam} daddr . udp dport"
            kind = f"{cgt} . {fam} daddr . udp dport" if name == "udp" else f"type ifname . ether_addr . ipv{v}_addr . inet_service"
            if f"set {sset} " not in present:
                lines.append(f"add set inet arx {sset} {{ {kind}; flags dynamic, timeout; timeout {SET_TIMEOUT}; "
                             f"size {sensorcap.CAPS[name].size}; }}")
            final.append(f"{nf} meta l4proto udp update @{sset} {{ {key} counter }}")
            known.append(f"add rule inet arx {front} {nf} {key} @{sset} update @{sset} {{ {key} counter }} return")
            jumps.append(f"add rule inet arx {chain} meta l4proto udp {head} ct direction original udp dport != {SKIP} {nf} "
                         f"{fam} daddr != @{ng} jump {front} {tag}")
        lines += sensorcap.chain(name, final, cgroup_key and name == "udp", None if name == "udp" else "ether saddr")
        lines += [f"add chain inet arx {front}", f"flush chain inet arx {front}", *known,
                  f"add rule inet arx {front} jump cap_{name}"]
    return "\n".join(lines + jumps) + "\n"


# ── lo que se lee cada minuto ────────────────────────────────────────────────
def decode(set_name: str, key: bytes) -> tuple | None:
    """("out", uid, id del cgroup o None, destino, puerto) o ("box", interfaz, dirección MAC, destino, puerto)."""
    from arx.modules import beacon, nftnl, volume
    a = 16 if set_name.endswith("6") else 4
    if set_name in SETS_BOX:
        f = nftnl._fields(key, (16, 6, a, 2))
        return ("box", volume._ifname(f[0]), f[1].hex(":"), beacon._addr(f[2]), struct.unpack("!H", f[3])[0]) if f else None
    f = nftnl._fields(key, (4, 8, a, 2))
    if f:
        return "out", struct.unpack("=I", f[0])[0], struct.unpack("=Q", f[1])[0], beacon._addr(f[2]), struct.unpack("!H", f[3])[0]
    f = nftnl._fields(key, (4, a, 2))
    return ("out", struct.unpack("=I", f[0])[0], None, beacon._addr(f[1]), struct.unpack("!H", f[2])[0]) if f else None


def ingest(elements, now: float) -> None:
    """[(clave, paquetes)]: los destinos que crecieron desde la lectura anterior suman este minuto. La primera lectura de este
    proceso solo fija la referencia."""
    from arx.modules import beacon, egressbook
    minute, hour = int(now // 60), int(now // 3600)
    with _lock:
        first, _state["reads"] = not _state["reads"], _state["reads"] + 1
        for key, n in elements:
            if key is None or beacon._skip(key[3], 0):
                continue
            f = _flows.get(key)
            if f is None:
                if len(_flows) >= FLOWS_MAX:
                    continue
                f = _flows[key] = {"n": n if first else 0, "all": 0, "at": None, "h": {}, "s": set(), "seen": minute}
            grew = n - f["n"] if n >= f["n"] else n
            f["n"], f["all"], f["seen"] = n, f["all"] + grew, minute
            if grew and f["at"] != minute:
                f["at"] = minute
                f["h"][hour] = f["h"].get(hour, 0) + 1
                f["s"].add(int(now // egressbook.SLOT_S))
        for k, f in list(_flows.items()):
            for h in [h for h in f["h"] if hour - h >= KEEP_H]:
                f["h"].pop(h)
            f["s"] = {s for s in f["s"] if s > now // egressbook.SLOT_S - egressbook.SLOTS_KEEP}
            if not f["h"] and minute - f["seen"] > 60:
                _flows.pop(k)


def read_kernel(now: float | None = None) -> bool:
    from arx.modules import beacon, boxnet, egress, nftnl, sensorcap, volume
    found, got, twice = [], False, volume.counts_twice()
    for name, sets in (("udp", SETS_OUT), ("udpf", SETS_BOX)):
        for sset in sets:
            elems = nftnl.set_elements(sset)
            if not isinstance(elems, list):
                continue
            got = True
            keys = [(decode(sset, e["key"]), volume._count(e, twice)[1]) for e in elems]
            sensorcap.note_size(name, len(elems), sensorcap.CAPS[name].size, lambda keys=keys: beacon._heaviest(
                [(("out", egress.owner_uid(k[1])) if k[0] == "out" else ("box", boxnet.of_mac(k[2])), n) for k, n in keys if k]))
            found += keys
    if got:
        ingest(found, time.time() if now is None else now)
        _owners()
    return got


def _owners() -> None:
    """De quién es lo que mandó cada contenedor, ahora que se sabe: dentro de un rato su cable puede no estar."""
    from arx.modules import boxnet
    with _lock:
        for k, f in _flows.items():
            if k[0] == "box" and "who" not in f:
                f["who"] = boxnet.who(k[1], k[2])


# ── lo que se ofrece a `lasting` ─────────────────────────────────────────────
def _its_job(k: tuple, who: str, path: str | None) -> bool:
    """¿Es de lo que se encarga ese servicio (la hora, las direcciones), o de lo que mira otro sensor?"""
    from arx.modules import dnstunnel, netroles
    if k[4] == DNS_SAFE:
        return dnstunnel.doh_resolver(k[3])
    names = {CLOCK: netroles.CLOCKS, DHCP: netroles.NETWORK}.get(k[4])
    unit = netroles.named(who, names) if names else None
    return unit is not None and netroles.all_verified(unit, path)


def _meshed(slots: int, bare: dict[str, int], ip: str) -> bool:
    """¿Habla también, al menos la mitad de veces, con otras MESH direcciones sin nombre?"""
    return sum(1 for other, n in bare.items() if other != ip and n >= max(HOURS_FEW, slots / 2)) >= MESH


def offer(eyes, cgroup_path=None, image_of=None, now: float | None = None) -> int:
    """A `lasting`, en qué horas habló cada quién con cada destino. Devuelve cuántos ofreció."""
    from arx.modules import beacon, egress, egressbook, lasting, tunnels
    now = time.time() if now is None else now
    settling, since = egressbook.settling("udp", now), egressbook.began("udp", now)
    with _lock:
        flows = [(k, {**f, "h": dict(f["h"]), "s": set(f["s"])}) for k, f in _flows.items()]
    own, carriers, who_of, by = beacon._own_destinations(), tunnels.carriers(), {}, {}
    for k, f in flows:
        if k[3] in own or not f["h"]:
            continue
        if k[:3] not in who_of:
            path = cgroup_path(k[2]) if k[0] == "out" and k[2] is not None and cgroup_path else None
            who = f.get("who") if k[0] == "box" else beacon.principal(k[:3], cgroup_path, image_of)
            who_of[k[:3]] = None if who is None or egress.own(path) or carriers.get(who[0]) or who[0].startswith("pod:qos:") or \
                eyes.skip(who[0], path) else (who[0], who[1], who[2] if len(who) > 2 else None, path)
        if who_of[k[:3]] is not None:
            by.setdefault(who_of[k[:3]][0], []).append((k, f))
    cands = []
    for who, mine in by.items():
        boxed = who.startswith(("image:", "container:", "pod:", "network:"))
        named = {k[3]: beacon._resolved(k[3]) is not False for k, _f in mine}
        bare: dict[str, int] = {}
        for k, f in mine:
            if not boxed and not named[k[3]] and k[4] not in (CLOCK, DNS_SAFE):
                bare[k[3]] = max(bare.get(k[3], 0), len(f["s"]))
        sent = sum(f.get("all", 0) for _k, f in mine) if who in carriers else 0
        mine = [(k, f) for k, f in mine if not (sent and f.get("all", 0) >= CARRIED * sent) and not _its_job(k, who, who_of[k[:3]][3])]
        mine.sort(key=lambda kf: len(kf[1]["h"]), reverse=True)
        for k, f in mine[:OFFER_EACH]:
            if len(f["s"]) < HOURS_FEW and len(mine) > MESH:
                continue                                                # uno de tantos, de una vez
            _w, label, user, path = who_of[k[:3]]
            unit, mesh = who.startswith("unit:"), _meshed(len(f["s"]), bare, k[3])
            cands.append({
                "who": who, "label": label, "user": user, "uid": k[1] if k[0] == "out" else None, "dest": beacon._dest_name(k[3]),
                "ip": k[3], "port": k[4], "udp": True, "hours": f["h"], "slots": f["s"], "open_h": 0.0, "beaconing": False, "shared": False,
                "literal": not boxed and not named[k[3]] and not mesh, "since": since,
                "mesh": mesh or k[4] in (CLOCK, DNS_SAFE) and named[k[3]],
                "learns": settling or (eyes.learns(path) if unit else eyes.learning or (boxed and egress.young(who, now))), "knew": False})
    lasting.offer(cands)
    return len(cands)


def status() -> dict:
    return {"flows": len(_flows), "reads": _state["reads"]}


# ── quién recibe y no contesta nunca ─────────────────────────────────────────
def mute_text(ports, pings: bool, cgroup_key: bool = True, boxes=()) -> str:
    """Las reglas que cuentan lo que llega de fuera a esos puertos y lo que sale de ellos, y quién manda ICMP; de los contenedores (`boxes`:
    parejas de dirección y puerto, None si son los ping), lo mismo al pasar por el host. Sin nada que contar, las que lo quitan todo."""
    chains = (("udpmutei", "input"), ("udpmuteo", "output"), ("udpmutef", "forward"))
    ping = "meta skuid . socket cgroupv2 level 2" if cgroup_key else "meta skuid"
    kinds = {MUTE_IN: "type inet_service", MUTE_OUT: "type inet_service", MUTE_PING: f"typeof {ping}",
             **{n: f"type ipv{n[9]}_addr" + ("" if n.endswith("p") else " . inet_service") for n in MUTE_BOX}}
    lines = ["add table inet arx"]
    for chain, hook in chains:
        lines += [f"add chain inet arx {chain} {{ type filter hook {hook} priority 300; policy accept; }}", f"flush chain inet arx {chain}"]
    for name, kind in kinds.items():
        lines += [f"add set inet arx {name} {{ {kind}; flags dynamic, timeout; timeout 2d; size 4096; }}", f"flush set inet arx {name}"]
    used, rules = set(), []
    if ports:
        those = "{ " + ", ".join(str(p) for p in sorted(ports)) + " }"
        rules += [f"udpmutei meta iifname != lo meta pkttype host udp dport {those} update @{MUTE_IN} {{ udp dport counter }}",
                  f"udpmuteo udp sport {those} update @{MUTE_OUT} {{ udp sport counter }}"]
    if pings:
        rules.append(f"udpmuteo meta l4proto {{ icmp, ipv6-icmp }} update @{MUTE_PING} {{ {ping} counter }}")
    if ports or pings:
        used |= {"udpmutei", "udpmuteo", MUTE_IN, MUTE_OUT, MUTE_PING}
    for name in MUTE_BOX:
        way, fam, what = name[8], name[9], name[10:]
        those = sorted((ip, port) for ip, port in boxes if (":" in ip) == (fam == "6") and (port is None) == bool(what))
        if not those:
            continue
        used |= {"udpmutef", name}
        addr = f"{'ip' if fam == '4' else 'ip6'} {'daddr' if way == 'i' else 'saddr'}"
        if what:                                                          # la respuesta a un ping la manda el núcleo: lo suyo es preguntar
            rules.append(f"udpmutef {'icmp' if fam == '4' else 'icmpv6'} type echo-request {addr} {{ {', '.join(ip for ip, _p in those)} }} "
                         f"update @{name} {{ {addr} counter }}")
        else:
            key = f"{addr} . udp {'dport' if way == 'i' else 'sport'}"
            rules.append(f"udpmutef {key} {{ {', '.join(f'{ip} . {port}' for ip, port in those)} }} update @{name} {{ {key} counter }}")
    lines += [f"add rule inet arx {r}" for r in rules]
    lines += [f"delete chain inet arx {c}" for c, _h in chains if c not in used] + [f"delete set inet arx {n}" for n in kinds if n not in used]
    return "\n".join(lines) + "\n"


def _mute_key(name: str, key: bytes) -> tuple | None:
    from arx.modules import nftnl
    if name in MUTE_BOX:
        size = 4 if name[9] == "4" else 16
        f = (key,) if name.endswith("p") else nftnl._fields(key, (size, 2))
        if not f or len(f[0]) != size:
            return None
        return name, socket.inet_ntop(socket.AF_INET if size == 4 else socket.AF_INET6, f[0]), struct.unpack("!H", f[1])[0] if len(f) > 1 else None
    if name != MUTE_PING:
        return (name, struct.unpack("!H", key[:2])[0]) if len(key) >= 2 else None
    f = nftnl._fields(key, (4, 8))
    if f:
        return name, struct.unpack("=I", f[0])[0], struct.unpack("=Q", f[1])[0]
    return (name, struct.unpack("=I", key[:4])[0], None) if len(key) >= 4 else None


def _mute_read() -> dict | None:
    """{(conjunto, puerto, cuenta o dirección…): paquetes}. None si las reglas no están, o no se pueden leer."""
    from arx.modules import nftnl
    ports, pings, boxes = _mute["have"]
    names = [MUTE_IN, MUTE_OUT] if ports or pings else []
    names += [MUTE_PING] if pings else []
    names += [n for n in MUTE_BOX if any((":" in ip) == (n[9] == "6") and (p is None) == n.endswith("p") for ip, p in boxes)]
    out: dict = {}
    for name in names:
        elems = nftnl.set_elements(name)
        if not isinstance(elems, list):
            return None
        for e in elems:
            if k := _mute_key(name, e["key"]):
                out[k] = (e.get("counter") or (0, 0))[1]          # la regla es una sola orden: cada paquete se cuenta una vez
    return out


def _level2(path: str) -> int | None:
    """El id del cgroup de segundo nivel de ese camino, que es lo que ven las reglas. None si no llega a tanto."""
    from arx.modules import exfil
    parts = path.split("/")
    return exfil.cgroup_ino("/".join(parts[:2])) if len(parts) > 1 and all(parts[:2]) else None


def _grown(names, now: dict, whose) -> int:
    """Lo que creció desde la lectura anterior."""
    was = _mute["counts"]
    return sum(n - was.get(k, 0) if n >= was.get(k, 0) else n for k, n in now.items() if k[0] in names and whose(k))


def _listening() -> dict[int, int]:
    """{inodo: puerto} de los sockets UDP que esperan a cualquiera en este espacio de red."""
    from arx.modules import portwatch
    return {i: port for _p, host, port, i in portwatch.listening_udp()
            if port not in portwatch.UDP_CLIENT_PORTS and not host.startswith("127.") and host != "::1"}


def _boxes(at: float) -> None:
    """Cada BOX_EVERY_S: lo que escucha en cada contenedor que tiene su red, y sus direcciones."""
    from arx.modules import containers, flowwatch, rawsock
    if _mute["boxes_at"] is not None and at - _mute["boxes_at"] < BOX_EVERY_S:
        return
    got = {}
    for ns, pid in flowwatch.spaces().items():
        socks = flowwatch.in_netns(pid, _listening)
        if socks is None:                                                 # no se pudo entrar esta vez
            if ns in _mute["boxes"]:
                got[ns] = _mute["boxes"][ns]
            continue
        rawsock.table(pid, pings=(pings := {}))
        socks = {**socks, **dict.fromkeys(pings)}
        got[ns] = (tuple(containers.addresses(pid)) if socks else (), socks)
    _mute.update(boxes=got, boxes_at=at)


def _keys(s: dict) -> set:
    return {(ip, s["port"]) for ip in s["ips"] or ()}


def mute_scan(run, cgroup_key: bool = True, now: float | None = None) -> None:
    """Cada minuto: qué sockets hay, cuáles faltan por saber si contestan, y lo que contaron de ellos las reglas. `run` carga un texto de nft."""
    from arx.modules import flowwatch, rawsock
    at = time.monotonic() if now is None else now
    if _mute["old"] is None:
        _recall(at, cgroup_key)
    _boxes(at)
    socks = _mute["socks"]
    here: dict[int, tuple] = {i: (port, ips) for ips, its in _mute["boxes"].values() for i, port in its.items()}
    here.update((i, (port, None)) for i, port in _listening().items())
    here.update((i, (None, None)) for i in list(rawsock._state["pings"]))
    with _lock:
        for i in [i for i, s in socks.items() if i not in here or s["port"] != here[i][0] or s["of"] and rawsock._gone(s["of"])]:
            socks.pop(i)
        for i, (port, ips) in here.items():
            if i not in socks and len(socks) < 4 * MUTE_MAX:
                socks[i] = _again(i, port, at) or {"port": port, "since": at, "from": None, "in": 0, "out": 0, "of": None, "done": False, "cg": None,
                                                   "looks": 0, "next": 0.0}
            if i in socks:
                socks[i]["ips"] = ips
        _mute["old"] = {}
        due = [i for i, s in socks.items() if not s["done"] and at - s["since"] >= MUTE_WAIT_S and at >= s["next"]]
    if _mute["have"] and any(_mute["have"]):
        if (got := _mute_read()) is None:
            _mute.update(have=None)                                       # la tabla se rehízo: se ponen otra vez, y lo contado sigue valiendo
        else:
            _mute_count(got)
            _mute["counts"] = got
    lost = [i for i in due if socks[i]["of"] is None]
    owners = flowwatch._owner_pids(set(lost)) if lost else {}
    for i in lost:
        s = socks[i]
        s["of"] = rawsock._owner(owners[i]) if i in owners else None
        if s["of"] is None:                                               # va de camino de un proceso a otro; si no aparece, es del núcleo:
            s["looks"] += 1                                               # un túnel, y lo suyo lo mira `tunnels`
            s.update(done=s["looks"] >= rawsock.LOOKS, next=at + 60 * 2 ** (s["looks"] - 1) - 5)
        elif s["port"] is None and s["ips"] is None:
            s["cg"] = _level2(s["of"]["path"]) if cgroup_key else None
            s["done"] = cgroup_key and s["cg"] is None
    due = [i for i in due if not socks[i]["done"] and socks[i]["of"]][:MUTE_MAX]
    for i in due:
        of = socks[i]["of"]
        if rawsock._by_hand(of["who"]):
            of["alone"] = (of["alone"] if of["alone"] is not None else at) if rawsock._alone(of["pid"], of["path"]) else None
    mine = [socks[i] for i in due if socks[i]["ips"] is None]
    want = (frozenset(s["port"] for s in mine) - {None}, any(s["port"] is None for s in mine), frozenset().union(*(_keys(socks[i]) for i in due)))
    have = _mute["have"]
    if have != want and (have is None or want == NOTHING or want[0] - have[0] or want[1] != have[1] or want[2] - have[2] or
                         any(s["done"] and (_keys(s) & have[2] if s["ips"] else s["port"] in have[0]) for s in socks.values())):
        ok = run(mute_text(want[0], want[1], cgroup_key, want[2])) or \
            cgroup_key and run(mute_text(want[0], want[1], False, want[2]))     # sin `socket cgroupv2`: el resto se cuenta igual
        _mute.update(have=want if ok else None, counts={}, kept=None)
        if not ok:
            return
    for i in due:
        if socks[i]["from"] is None and socks[i]["ips"] != ():
            socks[i]["from"] = at
    _keep(at, cgroup_key)


def _mute_count(got: dict) -> None:
    for s in _mute["socks"].values():
        if s["from"] is None or s["done"]:
            continue
        if s["ips"] is not None:
            keys, tail = _keys(s), ("p",) if s["port"] is None else ("4", "6")
            for way, field in (("i", "in"), ("o", "out")):
                s[field] += _grown([n for n in MUTE_BOX if n[8] == way and n.endswith(tail)], got, lambda k, keys=keys: k[1:] in keys)
        elif s["port"] is None:
            s["out"] += _grown((MUTE_PING,), got, lambda k, s=s: k[1] == s["of"]["uid"] and k[2] in (None, s["cg"]))
        else:
            s["in"] += _grown((MUTE_IN,), got, lambda k, s=s: k[1] == s["port"])
            s["out"] += _grown((MUTE_OUT,), got, lambda k, s=s: k[1] == s["port"])
        s["done"] = s["out"] > 0


# ── lo contado, de un arranque de Arx a otro ─────────────────────────────────
_KEPT = ("port", "since", "from", "in", "out", "done", "cg", "looks", "next")


def _sign(cgroup_key: bool) -> int:
    """La versión de las reglas: con otra, las que haya puestas no son las de ahora."""
    return zlib.crc32(mute_text((1,), True, cgroup_key, (("192.0.2.1", 1), ("2001:db8::1", None))).encode())


def _keep(at: float, cgroup_key: bool) -> None:
    """Lo contado, con lo que marcaban las reglas al contarlo: lo que sumen mientras Arx no está se cuenta al volver."""
    from arx.modules import egressbook, flowwatch
    boot = flowwatch._boot()[0]
    if not boot or _mute["kept"] is not None and at - _mute["kept"] < KEEP_EVERY_S:
        return
    _mute["kept"] = at
    ripe = sorted(((i, s) for i, s in _mute["socks"].items() if s["done"] or s["from"] is not None), key=lambda x: x[1]["done"])
    egressbook.part("mute")["now"] = {
        "boot": boot, "sign": _sign(cgroup_key), "at": at, "have": [sorted(_mute["have"][0]), _mute["have"][1], [list(b) for b in _mute["have"][2]]],
        "counts": [[*k, n] for k, n in _mute["counts"].items()],
        "socks": {str(i): {**{k: s[k] for k in _KEPT}, "of": {k: s["of"][k] for k in ("pid", "born", "alone")} if s["of"] else None}
                  for i, s in ripe[:2 * MUTE_MAX]}}


def _recall(at: float, cgroup_key: bool) -> None:
    from arx.modules import egressbook, flowwatch
    _mute["old"] = {}
    got = egressbook.part("mute").get("now") or {}
    try:
        if got and got["boot"] == flowwatch._boot()[0] and got["at"] <= at:
            _mute["old"] = {int(i): dict(s) for i, s in got["socks"].items()}
            if got["sign"] == _sign(cgroup_key):
                ports, pings, boxes = got["have"]
                _mute.update(counts={tuple(x[:-1]): int(x[-1]) for x in got["counts"]},
                             have=(frozenset(ports), bool(pings), frozenset((ip, port) for ip, port in boxes)))
    except (KeyError, TypeError, ValueError, AttributeError):             # de otra versión, o a medias: se empieza a contar ahora
        _mute.update(old={}, have=None, counts={})


def _again(i: int, port: int | None, at: float) -> dict | None:
    """Lo que ya se sabía de ese socket, si lo tiene todavía el mismo proceso."""
    from arx.modules import rawsock
    s = _mute["old"].get(i)
    try:
        if s is None or s["port"] != port or s["since"] > at:
            return None
        out, was = {k: s[k] for k in _KEPT}, s["of"]
        out["of"] = None
        if was is not None:
            of = None if rawsock._gone(was) else rawsock._owner(was["pid"])
            if of is None:
                return None
            out["of"] = {**of, "alone": was["alone"]}
        return out if was is not None or s["done"] else None
    except (KeyError, TypeError):
        return None


def _ephemeral() -> int:
    """El primer puerto de los que reparte el núcleo a quien no pide uno."""
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range", encoding="ascii", newline="\n") as f:
            return int(f.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def mute_findings(known, learning: bool = False, now: float | None = None) -> list[dict]:
    """Quién lleva MUTE_S recibiendo sin contestar, y no estaba."""
    from arx.modules import baseline, egressbook, rawsock
    now = time.time() if now is None else now
    with _lock:
        at = rawsock._state.get("at") or 0.0
        ripe = [dict(s) for s in _mute["socks"].values() if s["from"] is not None and not s["done"] and s["of"] and
                at - s["from"] >= MUTE_S and (s["port"] is None and s["ips"] is None or s["in"] >= MUTE_MIN)]
    settling, mine, learn, out, low = egressbook.settling("udpmute", now), set(known or ()), [], [], _ephemeral()
    for s in sorted(ripe, key=lambda s: s["port"] in COLLECTS):
        of, port = s["of"], s["port"]
        if not rawsock._counts(of, at):
            continue
        hand = rawsock._by_hand(of["who"])
        name = f"{of['who']} {of['exe']}" if hand else of["who"]
        item = printable(f"{name} icmp unanswered" if port is None else f"{name} udp {port} unanswered" if port < low or port in COLLECTS else f"{name} udp unanswered")
        if item in mine or item in learn or any(f["item"] == item for f in out) or rawsock.packaged(of) is not False:
            continue
        if learning or known is None or settling and not hand:
            learn.append(item)
            continue
        use = COLLECTS.get(port)
        if port is None and s["ips"] is not None:
            said = tr("{who} has had a socket open for a day that gets every ping its container receives ({n}), and has never sent one, opened by {program}",
                      who=of["label"], n=s["in"], program=printable(of["program"]))
        elif port is None:
            said = tr("{who} has had a socket open for a day that gets every ping this server receives, and has never sent one, opened by {program}",
                      who=of["label"], program=printable(of["program"]))
        else:
            said = tr("{who} has listened on UDP port {port} for a day: {n} packets have arrived and it has not answered any, opened by {program}",
                      who=of["label"], port=port, n=s["in"], program=printable(of["program"]))
        if use:                                                           # se dice igual, pero lo más probable es que sea eso
            why = tr("port {port} is the usual one for {use}, and that works without answering. If you put it there, arx accept; if you do not know "
                     "what it is, look at the program", port=port, use=tr(use))
        else:
            why = tr("a service answers whoever calls it. One that only listens can be waiting for an order, or be a collector of logs or "
                     "metrics, which works like this: if it is yours, arx accept")
        out.append({"sev": "low" if use else "med", "kind": "mute_listener", "set": rawsock.SET, "item": item, "detail": said, "why": why,
                    "target": {**rawsock._target(of, ["icmp" if port is None else "udp"]), **({"port": port} if port is not None else {})},
                    "fp_key": f"mute_listener|{item}"})
    if learn:
        (baseline.adopt_items if known is None else baseline.update_items)(rawsock.SET, learn)
    return out

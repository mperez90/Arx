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

Lo que ya se usaba cuando Arx empezó a mirarlo, y los destinos con nombre de la primera semana, son lo de siempre."""
from __future__ import annotations

import struct
import threading
import time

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
_lock = threading.Lock()
_flows: dict[tuple, dict] = {}         # clave → {"n": paquetes, "all": los de siempre, "at": minuto, "h": {hora: minutos}, "s": {media hora}, "who"}
_state: dict = {"reads": 0}


def reset() -> None:
    with _lock:
        _flows.clear()
        _state.update(reads=0)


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

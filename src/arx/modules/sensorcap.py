"""Arx · sensorcap — cuánto puede ocupar cada cuenta de los sensores de red (0.1.2).

Los sensores de salida (`netnew`, `beacon`, QUIC, el volumen por destino) anotan en sets del kernel, que tienen un tamaño,
y con un límite de tasa. Los dos van por cuenta: lo que una abre de más deja de anotarse uno a uno para ella, y las demás
conservan su sitio.

Cada sensor tiene una cadena propia (`cap_<sensor>`) a la que salta la regla que ve un destino que aún no está anotado:

  1. límite por cuenta (el uid del socket);
  2. límite por cgroup de nivel 2 (el servicio, o la rebanada de una cuenta: todo lo que corre en ella, también lo que usa
     los uid subordinados de sus contenedores sin root);
  3. lo común de todo el servidor;
  4. y, si eso se acabó, una reserva de la que cada servicio o cuenta saca poco: unos cuantos que abren mucho no dejan sin
     anotar a quien abre algún destino. Lo común y la reserva juntos no llenan nunca el set: tasa × caducidad + ráfaga ≤ tamaño;
  5. y se anota (cadena `cap_<sensor>_n`).

Quien pasa de un límite suma en un contador y en un set con su uid: `findings` lo dice, con su nombre. Un proxy, un
rastreador o un servidor de correo abren así por diseño: de cada cuenta se aprende hasta cuánto (`egressbook`, «busy»), y se
dice cuando pasa de ahí con margen. El límite de todo el servidor no se aprende: se dice siempre, y lo acepta una persona.
"""
from __future__ import annotations

import struct
import time
from typing import NamedTuple

from arx.modules import nftnl

SET_KEY = "sensor_busy"
CHECK_EVERY_S = 600
OVER_MIN = 500                # conexiones de más entre dos comprobaciones para decirlo
MARGIN = 2                    # y, de quien ya lo hacía mientras se aprendía, las veces que tiene que pasar de su máximo
KEEP_S = 45 * 86400           # lo aprendido de una cuenta caduca si en tanto tiempo no vuelve ni a la mitad
TELL_EVERY_S = 24 * 3600
FULL_SHARE = 0.8


class Rate(NamedTuple):
    n: int
    burst: int
    per: str = "second"

    def within(self) -> str:
        return f"limit rate {self.n}/{self.per} burst {self.burst} packets"

    def over(self) -> str:
        return f"limit rate over {self.n}/{self.per} burst {self.burst} packets"


class Cap(NamedTuple):
    each: Rate                # por cuenta (o por dirección de origen, en lo que se reenvía)
    group: Rate               # por cgroup de nivel 2
    common: Rate              # lo común de todo el servidor
    spare: Rate               # la reserva, cuando lo común se acabó
    little: Rate              # y lo que saca de ella cada uno
    size: int                 # el tamaño del set donde se anota
    ttl_s: int                # y lo que dura un elemento sin repetirse


_LINES = Cap(Rate(3, 800), Rate(5, 1200), Rate(9, 1100), Rate(3, 400), Rate(20, 40, "minute"), 16384, 1200)
CAPS = {
    "new": Cap(Rate(20, 50), Rate(40, 100), Rate(70, 140), Rate(30, 60), Rate(3, 10), 65536, 600),
    "beacon": _LINES,
    "beaconf4": _LINES._replace(group=Rate(3, 800)),
    "beaconf6": _LINES._replace(group=Rate(3, 800)),
    "udp": Cap(Rate(1, 200), Rate(1, 300), Rate(2, 250), Rate(1, 150), Rate(8, 15, "minute"), 4096, 1200),
    "udpf": Cap(Rate(1, 200), Rate(1, 300), Rate(2, 250), Rate(1, 150), Rate(8, 15, "minute"), 4096, 1200),
    "quic": Cap(Rate(1, 200), Rate(1, 300), Rate(2, 250), Rate(1, 150), Rate(8, 15, "minute"), 4096, 1200),
    "volume": Cap(Rate(2, 800), Rate(3, 1200), Rate(6, 1100), Rate(2, 400), Rate(15, 40, "minute"), 16384, 1800),
    "volumef": Cap(Rate(2, 800), Rate(3, 1200), Rate(6, 1100), Rate(2, 400), Rate(15, 40, "minute"), 16384, 1800),
}


def chain(name: str, final: list[str], cgroup_key: bool, src: str | None = None) -> list[str]:
    """Las órdenes de la cadena de un sensor: sus límites y, al final, `final` (lo que anota). `src`: «ip saddr», «ip6 saddr» o
    «ether saddr» en lo que se reenvía (el contenedor de origen, que no tiene uid aquí)."""
    cap, ch = CAPS[name], f"cap_{name}"
    who = src or "meta skuid"
    typ = {None: "uid", "ip saddr": "ipv4_addr", "ip6 saddr": "ipv6_addr", "ether saddr": "ether_addr"}[src]
    over = f'counter name "{ch}" update @{ch}_o {{ {who} counter }} return'
    lines = [f"add counter inet arx {ch}", f"add counter inet arx {ch}_all",
             f"add set inet arx {ch}_u {{ type {typ}; flags dynamic, timeout; timeout 1m; size 4096; }}",
             f"add set inet arx {ch}_o {{ type {typ}; flags dynamic, timeout; timeout 1h; size 1024; }}",
             f"add chain inet arx {ch}_n", f"flush chain inet arx {ch}_n", *(f"add rule inet arx {ch}_n {f}" for f in final),
             f"add chain inet arx {ch}", f"flush chain inet arx {ch}",
             f"add rule inet arx {ch} update @{ch}_u {{ {who} {cap.each.over()} }} {over}"]
    by, kind = who, f"type {typ}"   # de quién es lo que se saca de la reserva: su cgroup, si se sabe
    if cgroup_key and src is None:
        by, kind = "socket cgroupv2 level 2", "typeof socket cgroupv2 level 2"
        lines += [f"add set inet arx {ch}_c {{ {kind}; flags dynamic, timeout; timeout 1m; size 4096; }}",
                  f"add rule inet arx {ch} update @{ch}_c {{ {by} {cap.group.over()} }} {over}"]
    return [*lines, f"add set inet arx {ch}_s {{ {kind}; flags dynamic, timeout; timeout 5m; size 4096; }}",
            f"add rule inet arx {ch} {cap.common.within()} goto {ch}_n",
            f"add rule inet arx {ch} update @{ch}_s {{ {by} {cap.little.within()} }} {cap.spare.within()} goto {ch}_n",
            f'add rule inet arx {ch} counter name "{ch}_all" {over}']


def present(listing: str, name: str) -> bool:
    return all(f"chain cap_{name}{x} " in listing for x in ("", "_n"))


# ── quién pasó de su límite ──────────────────────────────────────────────────
_state: dict = {"at": None, "counters": {}, "who": {}, "told": {}, "full": {}}
SINCE = {"volumef": "box", "udp": "udp", "udpf": "udp"}   # los que otra versión no tenía: su primera semana es la de siempre
SENSORS = (*CAPS, "denied")    # lo que cuenta de más cada uno; `denied`, lo cortado a un servicio (profile.py)


def _over_of(name: str) -> dict:
    """{uid, dirección o contenedor: conexiones de más} del set de un sensor."""
    import ipaddress

    from arx.modules import boxnet
    elems = nftnl.set_elements(f"cap_{name}_o")
    out: dict = {}
    for e in elems if isinstance(elems, list) else []:
        key, n = e.get("key") or b"", (e.get("counter") or (0, 0))[1]
        if name.startswith("beaconf"):
            who = str(ipaddress.ip_address(key[:4] if name.endswith("4") else key[:16]))
        elif name in ("volumef", "udpf"):
            who = boxnet.of_mac(key[:6].hex(":"))
        else:
            who = struct.unpack("=I", key[:4])[0]
        out[who] = n
    return out


def read(counters=None, over=None) -> tuple[dict, dict]:
    """({sensor: {quién: de más desde la última vez}}, {sensor: de más por el límite de todo el servidor}). Los sets solo se
    leen de los sensores cuyo contador subió."""
    got = nftnl.counters() if counters is None else counters
    who, whole = {}, {}
    if not isinstance(got, dict):
        return who, whole
    for name in SENSORS:
        now, now_all = got.get(f"cap_{name}", (0, 0))[1], got.get(f"cap_{name}_all", (0, 0))[1]
        old, old_all = _state["counters"].get(name, (0, 0))
        _state["counters"][name] = (now, now_all)
        if now == old:
            continue
        table = (over or _over_of)(name)
        prev = _state["who"].get(name) or {}
        _state["who"][name] = table
        who[name] = {k: n - prev.get(k, 0) if n >= prev.get(k, 0) else n for k, n in table.items()}
        whole[name] = now_all - old_all if now_all >= old_all else now_all
    return who, whole


def note_size(name: str, n: int, size: int, owners=None) -> None:
    """Un set leído con `n` elementos de `size`: si está casi lleno, se dirá (con la cuenta que más tiene)."""
    if n >= FULL_SHARE * size:
        _state["full"][name] = (n, size, owners() if owners else None)


def _what(names) -> str:
    from arx.i18n import tr
    text = {"new": tr("new connections"), "beacon": tr("regular connections"), "beaconf4": tr("containers' connections"),
            "beaconf6": tr("containers' connections"), "quic": tr("QUIC connections"),
            "volume": tr("data sent by destination"), "volumef": tr("data sent by destination"),
            "udp": tr("UDP destinations"), "udpf": tr("UDP destinations"), "denied": tr("cut connections"),
            "seen": tr("what services learn")}
    return ", ".join(sorted({text.get(n, n) for n in names}))


def usual(item: str, n: int, learning: bool, now: float) -> bool:
    """¿Es `n` lo que esa cuenta ya hacía mientras se aprendía? Se aprende su máximo, no que valga cualquiera: pasar de MARGIN
    veces ese máximo se dice, y caduca si deja de hacerlo."""
    from arx.modules import egressbook
    with egressbook._lock:
        table = egressbook.part("busy")
        for k in [k for k, e in table.items() if not 0 <= now - float(e.get("last") or 0) < KEEP_S]:
            table.pop(k)
        e = table.get(item)
        if learning:
            table[item] = {"top": max(n, int((e or {}).get("top") or 0)), "last": round(now)}
            egressbook._trim(table, egressbook.BUSY_MAX, lambda v: float(v.get("last") or 0))
            return True
        top = int((e or {}).get("top") or 0)
        if e and n >= top / 2:
            e["last"] = round(now)
        return n <= MARGIN * top


def findings(learning: bool, known=(), now: float | None = None, counters=None, over=None,
             force: bool = False) -> list[dict]:
    """Los hallazgos, cada CHECK_EVERY_S. `known`: lo que aceptó una persona."""
    from arx.i18n import tr
    from arx.modules import egress, egressbook
    now = time.time() if now is None else now
    last = _state["at"]
    if not force and last is not None and 0 <= now - last < CHECK_EVERY_S:
        return []
    _state["at"] = now
    who, whole = read(counters, over)
    full, _state["full"] = _state["full"], {}
    if last is None and not force:
        return []   # la primera lectura fija la referencia: lo contado es de antes
    known, told = set(known or ()), _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    by: dict[str, dict] = {}
    young = {name for name, kind in SINCE.items() if egressbook.settling(kind, now)}
    for name in young:
        whole.pop(name, None)
        full.pop(name, None)
    for name, table in who.items():
        for w, n in table.items():
            who_name = egress.account(w) if isinstance(w, int) else w if name in ("volumef", "udpf") else f"container:{w}"
            if name in young:
                usual(who_name, n, True, now)
                continue
            e = by.setdefault(who_name, {"n": 0, "sensors": set()})
            e["n"] += n
            e["sensors"].add(name)
    out = []
    for item, e in sorted(by.items(), key=lambda kv: -kv[1]["n"]):
        if e["n"] < OVER_MIN or item in known or usual(item, e["n"], learning, now) or item in told:
            continue
        told[item] = now
        out.append({
            "sev": "med", "kind": "sensor_flooded", "set": SET_KEY, "item": item,
            "detail": tr("{who} opens more destinations than Arx notes for one account ({what}): {n} in the last {m} min were "
                         "not noted one by one", who=item, what=_what(e["sensors"]), n=e["n"], m=CHECK_EVERY_S // 60),
            "why": tr("a flood of connections can cover one that matters; the other accounts keep their own room. A proxy, a "
                      "crawler or a mail server does it by design: if it is yours, arx accept"),
            "target": {"user": item, "over": e["n"], "sensors": sorted(e["sensors"])},
            "fp_key": f"sensor_flooded|{item}"})
    hit = {n: c for n, c in whole.items() if c >= OVER_MIN}
    hit_full = {n: v for n, v in full.items()}
    # el límite de todo el servidor no se aprende: mientras se aprende es un dato, y después un aviso alto hasta que alguien
    # lo acepte
    key = "*learning" if learning else "*"
    if (hit or hit_full) and "*" not in known and key not in told:
        top = [k for k, _e in sorted(by.items(), key=lambda kv: -kv[1]["n"])[:3]] or \
            sorted({str(v[2]) for v in hit_full.values() if v[2]})
        told[key] = now
        out.append({
            # el UDP va aparte: una red de pares llena su sitio y no tapa ninguna conexión
            "sev": "info" if learning else "med" if {*hit, *hit_full} <= {"udp", "udpf"} else "high",
            "kind": "sensor_flooded", "set": SET_KEY, "item": "*",
            "detail": tr("the limit of what Arx notes for the whole server was reached ({what}); who opens the most: {top}",
                         what=_what({*hit, *hit_full}), top=", ".join(top) or "?"),
            "why": tr("while it lasts, each account and service still has a few new destinations noted: look at who opens the "
                      "most"),
            "target": {"sensors": sorted({*hit, *hit_full}), "top": top}, "fp_key": "sensor_flooded|*"})
    egressbook.save(now)
    return out


def status() -> dict:
    return {"over": {n: c[0] for n, c in _state["counters"].items() if c[0]}}

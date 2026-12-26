"""Arx · volume — cuánto manda cada actor a cada destino en un día (0.1.2).

`exfil` mira cada servicio en ventanas de 5 minutos. Aquí se suma el día entero, por actor (una cuenta, una sesión, un cron, un
servicio) y destino (su dominio; lo que va a direcciones sin nombre, junto):

  · el kernel cuenta los bytes de las conexiones que abre este host hacia Internet (sentido original: las respuestas de una
    web a sus visitantes no son esto) en un set por (cuenta . cgroup . dirección), con los límites por cuenta de `sensorcap`;
  · lo que abre un contenedor con su propia red, que pasa por el host sin un socket detrás, se cuenta aparte por (interfaz .
    dirección MAC . destino), y de quién es lo dice el cable por el que entra (`boxnet`), no la IP que lleva;
  · cada minuto se lee por netlink y cada 10 se suma en el cuaderno (`egressbook`), por horas;
  · raro es que las últimas 24 horas pasen de FACTOR veces el día más alto de ese actor con ese destino, y de DAY_MIN. Lo
    que hacía mientras se aprendía fija ese día más alto; después sube despacio, o cuando un nivel nuevo dura una semana.
    También se mira la suma de todos los destinos del actor;
  · con lo que se compara es con lo aprendido o lo aceptado por una persona, y con nada más: un día grande que solo se avisó no
    hace normal al siguiente;
  · de los dominios que son de muchos (`tlswire.SHARED`: el almacén de un proveedor, un servicio de mensajería) se cuenta también
    cada nombre entero. Uno que ese actor no usaba y al que manda más de HOST_MIN es raro aunque su dominio sea el de siempre;
  · en la sesión de quien administra, que baja un volcado o sube una imagen a mano, raro es a partir de ADMIN_MIN.

Una copia nocturna, una réplica o el envío de registros tienen su día más alto aprendido y no suenan; la primera copia a un
sitio nuevo suena una vez, y al aceptarla se acepta ese tamaño. Es medio, sin acción ni peso en la historia de la cuenta:
`egressbook.measure` guarda cuándo habría sonado con otros factores y suelos.
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import threading
import time

SETS = ("vol4", "vol6")
SETS_BOX, BOX_IF = ("volf4", "volf6"), "box_if"
SET_TIMEOUT = "30m"
SET_KEY = "egress_volume"
GB = 1 << 30
DAY_MIN = GB
FACTOR = 5
GROWTH = 1.25                 # lo aprendido sube hasta esto de una vez al día
SETTLED_S = 7 * 86400         # un nivel más alto que dura tanto sin pasar del umbral es lo normal
GRID = tuple((f, g) for f in (3, 5, 10) for g in (0.5, 1, 5))
JUDGE_EVERY_S = 600
WAIT_S = 6 * 3600             # lo que se espera a que termine de crecer lo que se va a decir
ADMIN_MIN = 10 * GB           # el suelo de la sesión de quien administra
UNNAMED, ALL = "ip", "*"
HOST_MIN = 100 << 20          # el suelo de un nombre nuevo en un dominio que es de muchos
HOSTS_EACH = 32               # los nombres que se siguen de cada actor en cada uno de esos dominios
AWAY_MAX = 2048               # y los ya conocidos que no caben ahí, que se guardan aparte por si vuelven
SIBLINGS = 3
NOTED = ("tunnel", "box")     # los actores que no son una cuenta: lo suyo se aprende desde que se empezó a contar
TAG = "arx-volume-1"
BOX_TAG = "arx-boxvol-1"
_lock = threading.Lock()
_state: dict = {"last": {}, "acc": {}, "judged": 0.0, "reads": 0,
                "waiting": {}, "labels": {}, "boxes": None, "hosts": {}}


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, cgroup_key: bool = True) -> str:
    """Los sets, la cadena y las reglas que faltan (idempotente). Por paquete de salida en sentido original hacia Internet:
    lo ya anotado suma; lo que no, pasa por los límites de su cuenta. `beacon_ng4/6` (lo que no es Internet) son de
    `beacon`."""
    from arx.modules import sensorcap
    from arx.modules.netcover import rule_handles
    if "set beacon_ng4 " not in present:
        return ""
    tag = f'comment "{TAG}{"c" if cgroup_key else "n"}"'
    old = [(c, h, t) for c, h, t in rule_handles(present, lambda t: "jump volume" in t or f'comment "{TAG[:-1]}' in t)
           if c == "output"]
    if len(old) == 2 and all(tag in t for _c, _h, t in old) and sensorcap.present(present, "volume"):
        return ""
    cg = " . socket cgroupv2 level 2" if cgroup_key else ""
    lines = [f"delete rule inet arx {c} handle {h}" for c, h, _t in old]
    final, known, jumps = [], [], []
    for fam, sset, ng in (("ip", SETS[0], "beacon_ng4"), ("ip6", SETS[1], "beacon_ng6")):
        nf, key = f"meta nfproto {'ipv4' if fam == 'ip' else 'ipv6'}", f"meta skuid{cg} . {fam} daddr"
        if f"set {sset} " not in present:
            lines.append(f"add set inet arx {sset} {{ typeof {key}; flags dynamic, timeout; timeout {SET_TIMEOUT}; "
                         f"size {sensorcap.CAPS['volume'].size}; }}")
        final.append(f"{nf} update @{sset} {{ {key} counter }}")
        known.append(f"add rule inet arx volume {nf} {key} @{sset} update @{sset} {{ {key} counter }} return")
        jumps.append(f"add rule inet arx output ct direction original {nf} meta oifname != lo {fam} daddr != @{ng} "
                     f"jump volume {tag}")
    lines += sensorcap.chain("volume", final, cgroup_key)
    lines += ["add chain inet arx volume", "flush chain inet arx volume", *known, "add rule inet arx volume jump cap_volume"]
    return "\n".join(lines + jumps) + "\n"


def box_rules_text(present: str) -> str:
    """Lo mismo para lo que mandan los contenedores con su propia red, en lo que se reenvía. Solo lo que entra por sus interfaces
    (`box_if`, que se llena al leer): en un router o una VPN, lo de las otras máquinas no es de este host."""
    from arx.modules import sensorcap
    from arx.modules.netcover import rule_handles
    if "set beacon_ng4 " not in present or "chain forward " not in present:
        return ""
    old = [(h, t) for c, h, t in rule_handles(present, lambda t: "jump volumef" in t) if c == "forward"]
    if len(old) == 2 and all(f'comment "{BOX_TAG}"' in t for _h, t in old) and sensorcap.present(present, "volumef"):
        return ""
    lines, final, known, jumps = [f"delete rule inet arx forward handle {h}" for h, _t in old], [], [], []
    if f"set {BOX_IF} " not in present:
        lines.append(f"add set inet arx {BOX_IF} {{ type ifname; }}")
    for fam, sset, ng in (("ip", SETS_BOX[0], "beacon_ng4"), ("ip6", SETS_BOX[1], "beacon_ng6")):
        v = "4" if fam == "ip" else "6"
        nf, key = f"meta nfproto ipv{v}", f"iifname . ether saddr . {fam} daddr"
        if f"set {sset} " not in present:
            lines.append(f"add set inet arx {sset} {{ type ifname . ether_addr . ipv{v}_addr; flags dynamic, timeout; "
                         f"timeout {SET_TIMEOUT}; size {sensorcap.CAPS['volumef'].size}; }}")
        final.append(f"{nf} update @{sset} {{ {key} counter }}")
        known.append(f"add rule inet arx volumef {nf} {key} @{sset} update @{sset} {{ {key} counter }} return")
        jumps.append(f"add rule inet arx forward iifname @{BOX_IF} ct direction original {nf} {fam} daddr != @{ng} "
                     f'jump volumef comment "{BOX_TAG}"')
    lines += sensorcap.chain("volumef", final, False, "ether saddr")
    lines += ["add chain inet arx volumef", "flush chain inet arx volumef", *known, "add rule inet arx volumef jump cap_volumef"]
    return "\n".join(lines + jumps) + "\n"


# ── lo que se lee cada minuto ────────────────────────────────────────────────
def decode(set_name: str, key: bytes) -> tuple | None:
    """(uid, id del cgroup o None, dirección) de un elemento."""
    from arx.modules import beacon, nftnl
    a = 16 if set_name.endswith("6") else 4
    f = nftnl._fields(key, (4, 8, a))
    if f:
        return struct.unpack("=I", f[0])[0], struct.unpack("=Q", f[1])[0], beacon._addr(f[2])
    f = nftnl._fields(key, (4, a))
    return (struct.unpack("=I", f[0])[0], None, beacon._addr(f[1])) if f else None


def counts_twice() -> bool:
    """Si la regla de lo ya anotado (`clave @set update @set { … counter }`) suma dos veces cada paquete: en muchos núcleos
    también consultar un elemento pone al día su contador, y el `update`, que renueva su caducidad, lo vuelve a hacer. Se mira
    una vez en este núcleo (`_probe`): el número de versión no dice qué cambios trae el de una distribución."""
    if _state.get("twice") is None:
        seen = _probe()
        _state["twice"] = _twice_by_release(os.uname().release) if seen is None else seen
    return _state["twice"]


def _twice_by_release(release: str) -> bool:
    """Lo esperable por la versión, si no se pudo mirar."""
    m = re.match(r"(\d+)\.(\d+)", release)
    return bool(m) and (int(m[1]), int(m[2])) >= (5, 7)


PROBE_N = 5
_PROBE = """add table inet arx_probe
add set inet arx_probe seen { type ipv4_addr; flags dynamic, timeout; timeout 1h; size 16; }
add chain inet arx_probe known
add rule inet arx_probe known ip daddr @seen update @seen { ip daddr counter } return
add rule inet arx_probe known update @seen { ip daddr counter }
add chain inet arx_probe output { type filter hook output priority 0; }
add rule inet arx_probe output meta l4proto udp jump known
"""


def _probe(timeout: float = 8.0) -> bool | None:
    """Cuenta unos paquetes propios con la misma regla, en un espacio de red nuevo y vacío que desaparece con el hilo que lo
    crea: ni la red ni las tablas del servidor lo notan. None si no se pudo."""
    got: dict = {}

    def worker() -> None:
        try:
            import ctypes
            import fcntl
            import socket

            from arx import runcmd
            from arx.modules import nftnl
            if ctypes.CDLL(None, use_errno=True).unshare(0x40000000) != 0:   # CLONE_NEWNET: solo este hilo
                return
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                fcntl.ioctl(s, 0x8914, struct.pack("16sh14x", b"lo", 0x1))   # SIOCSIFFLAGS, IFF_UP
                if runcmd.run(["nft", "-f", "-"], input=_PROBE, capture_output=True, text=True, timeout=timeout).returncode:
                    return
                for _ in range(PROBE_N):
                    s.sendto(b"arx", ("127.0.0.1", 9))
            got["elems"] = nftnl.set_elements("seen", table="arx_probe")
        except Exception:  # noqa: BLE001 - sin permiso, sin nft: vale la versión
            return
    t = threading.Thread(target=worker, name="arx-volume-probe", daemon=True)
    t.start()
    t.join(timeout + 2)
    elems = got.get("elems")
    packets = (elems[0].get("counter") or (0, 0))[1] if isinstance(elems, list) and len(elems) == 1 else 0
    return {PROBE_N: False, 2 * PROBE_N - 1: True}.get(packets)


def _count(elem: dict, twice: bool) -> tuple[int, int]:
    """(bytes, paquetes) que mandó, una vez cada uno. La mitad de lo que solo crece también solo crece: `_more` lo necesita."""
    nbytes, packets = (elem.get("counter") or (0, 0))[:2]
    return ((nbytes + 1) // 2, (packets + 1) // 2) if twice else (nbytes, packets)


def _more(last: dict | None, elements) -> tuple[dict, list[tuple[tuple, int]]]:
    """(lo leído, [(clave, bytes desde la lectura anterior)]). Sin una lectura anterior no hay con qué restar: lo contado es de
    antes de este proceso."""
    now, more = {}, []
    for key, nbytes in elements:
        if key is None:
            continue
        now[key] = nbytes
        prev = (last or {}).get(key, 0)
        delta = nbytes - prev if nbytes >= prev else nbytes   # caducó y volvió a nacer
        if last is not None and delta:
            more.append((key, delta))
    return now, more


def ingest(elements: list[tuple[tuple, int]]) -> None:
    """Suma lo que cuenta el kernel desde la lectura anterior: [(clave, bytes)]."""
    with _lock:
        _state["last"], more = _more(_state["last"] if _state["reads"] else None, elements)
        for key, delta in more:
            _state["acc"][key] = _state["acc"].get(key, 0) + delta
        _state["reads"] += 1


def note(who: str, label: str, ip: str, nbytes: int) -> None:
    """Bytes que mandó a esa dirección algo que no es una cuenta de este host (un túnel del núcleo, un contenedor): los cuenta quien
    lo sabe."""
    with _lock:
        _state["labels"][who] = label
        _state["acc"][(who, None, ip)] = _state["acc"].get((who, None, ip), 0) + nbytes


def read_kernel() -> bool:
    from arx.modules import beacon, collect, egress, nftnl, sensorcap
    found, sizes, got, twice = [], [], False, counts_twice()
    for name in SETS:
        elems = nftnl.set_elements(name)
        if not isinstance(elems, list):
            continue
        got = True
        keys = [(decode(name, e["key"]), _count(e, twice)[0]) for e in elems]
        sensorcap.note_size("volume", len(elems), sensorcap.CAPS["volume"].size,
                            lambda keys=keys: beacon._heaviest([(("out", egress.owner_uid(k[0])), n) for k, n in keys if k]))
        found += keys
        sizes += [(k, *_count(e, twice)) for (k, _n), e in zip(keys, elems, strict=True)]
    if got:
        ingest(found)
        collect.counted("host", sizes)   # 0.1.3: lo que manda quien antes juntó datos
    return got


def decode_box(set_name: str, key: bytes) -> tuple[str, str, str] | None:
    """(interfaz, dirección MAC, destino) de un elemento."""
    from arx.modules import beacon, nftnl
    f = nftnl._fields(key, (16, 6, 16 if set_name.endswith("6") else 4))
    return (_ifname(f[0]), f[1].hex(":"), beacon._addr(f[2])) if f else None


def _ifname(key: bytes) -> str:
    return key[:16].split(b"\0", 1)[0].decode("utf-8", "replace")


def sync_boxes(nft) -> list[str] | None:
    """Pone en el conjunto las interfaces por las que entra lo de los contenedores. Cuáles son; None: las reglas no están."""
    from arx.modules import boxnet, nftnl
    inside = nftnl.set_elements(BOX_IF)
    if not isinstance(inside, list):
        return None
    names, have = boxnet.look(), {_ifname(e["key"]) for e in inside}
    for verb, some in (("add", set(names) - have), ("delete", have - set(names))):
        quoted = [f'"{n}"' for n in sorted(some) if n and '"' not in n]
        if quoted:
            nft(f"{verb} element inet arx {BOX_IF} {{ {', '.join(quoted)} }}\n")
    return names


def read_boxes(nft) -> None:
    """Lo que mandaron los contenedores desde la lectura anterior, cada uno a su cuenta. `nft`: quien carga un texto."""
    from arx.modules import boxnet, collect, nftnl, sensorcap
    names = sync_boxes(nft)
    if names is None:
        return                        # las reglas no están
    if not names and not _state["boxes"]:
        _state["boxes"] = {}          # sin contenedores: lo primero que se vea será todo de ahora
        return
    found, sizes, twice = [], [], counts_twice()
    for name in SETS_BOX:
        elems = nftnl.set_elements(name)
        if not isinstance(elems, list):
            return
        keys = [(decode_box(name, e["key"]), _count(e, twice)[0]) for e in elems]
        sensorcap.note_size("volumef", len(elems), sensorcap.CAPS["volumef"].size, lambda keys=keys: _heaviest(keys))
        found += keys
        sizes += [(k, *_count(e, twice)) for (k, _n), e in zip(keys, elems, strict=True) if k]
    _state["boxes"], more = _more(_state["boxes"], found)
    for (iif, mac, dst), n in more:
        if who := boxnet.who(iif, mac):
            note(*who, dst, n)
    whose = {k[:2]: (boxnet.who(*k[:2]) or (None,))[0] for k in {k[:2]: k for k, _b, _n in sizes}.values()} if collect.busy() else {}
    collect.counted("box", [((whose[k[:2]], None, k[2]), b, n) for k, b, n in sizes if whose.get(k[:2])] if whose else [])


def _heaviest(keys: list) -> str | None:
    """El contenedor con más destinos anotados."""
    from collections import Counter

    from arx.modules import boxnet
    top = Counter(k[:2] for k, _n in keys if k).most_common(1)
    return (boxnet.who(*top[0][0]) or (None,))[0] if top else None


def note_name(uid, cg, name: str, ip: str, nbytes: int) -> None:
    """Bytes que mandó a ese nombre. Van aparte: en la dirección ya están contados."""
    with _lock:
        key = (uid, cg, name)
        _state["hosts"][key] = (_state["hosts"].get(key, (0, ""))[0] + nbytes, ip)


def read_names() -> None:
    """Lo que mandó cada conexión cuyo saludo se vio, al nombre al que llamaba, si su dominio es de muchos."""
    from arx.modules import boxnet, dnswatch, tlswire
    for who, cg, name, ip, n in tlswire.read_kernel():
        if tlswire.zone_of(name) is None or name == dnswatch.registrable(name):
            continue
        if isinstance(who, tuple):
            got = boxnet.who(*who)
            if got is None:
                continue
            with _lock:
                _state["labels"][got[0]] = got[1]
            note_name(got[0], None, name, ip, n)
        elif who not in tlswire.desktop_uids():
            note_name(who, cg, name, ip, n)


# ── el día de cada par ───────────────────────────────────────────────────────
def accepted_max(known) -> dict[str, int]:
    """{«quién|destino»: bytes} de lo aceptado: cada `arx accept` da por bueno un día de ese tamaño, también en la suma de quien
    lo manda."""
    from arx.modules import dnswatch, tlswire
    out: dict[str, int] = {}
    for item in known or ():
        pair, _, size = str(item).rpartition("|")
        if pair and size.endswith("G") and size[:-1].isdigit():
            out[pair] = max(out.get(pair, 0), int(size[:-1]) * GB)
    each: dict[str, int] = {}
    for pair, size in out.items():
        who, _, dest = pair.rpartition("|")
        if tlswire.zone_of(dest) and (dom := dnswatch.registrable(dest)) != dest and f"{who}|{dom}" not in out:
            each[f"{who}|{dom}"] = each.get(f"{who}|{dom}", 0) + size      # un nombre, también en su dominio
        if dest != ALL:
            each[f"{who}|{ALL}"] = each.get(f"{who}|{ALL}", 0) + size
    return {**out, **{pair: max(size, out.get(pair, 0)) for pair, size in each.items()}}


def item_of(pair: str, total: int) -> str:
    return f"{pair}|{max(1, -(-total // GB))}G"


def day(e: dict, now: float) -> int:
    """Los bytes de las últimas 24 horas de un par, y fuera lo más viejo."""
    this = int(now // 3600)
    h = e.setdefault("h", {})
    for k in [k for k in h if not k.isdigit() or not 0 <= this - int(k) < 24]:
        h.pop(k)
    return int(sum(h.values()))


def settle(e: dict, total: int, learning: bool, now: float) -> None:
    """Ajusta el día más alto de un par: mientras se aprende, tal cual; después, un poco al día, o lo que dure una semana."""
    top = int(e.get("max") or 0)
    if total <= top:
        e.pop("level", None)
        return
    if learning:
        e["max"], e["grown"] = total, round(now)
        e.pop("level", None)
        return
    if total <= GROWTH * top:
        if now - float(e.get("grown") or 0) >= 86400:
            e["max"], e["grown"] = total, round(now)
        return
    since = float(e.setdefault("level", round(now)))
    if now - since >= SETTLED_S and total < max(DAY_MIN, FACTOR * top):
        e["max"], e["grown"] = total, round(now)
        e.pop("level", None)


def ripe(e: dict, total: int, over: bool, now: float) -> bool:
    """¿Se dice ya? Cuando deja de crecer (menos de un 2 % desde la vez anterior) o a las WAIT_S de pasar del umbral: así el
    aviso, y lo que se acepta con él, llevan el tamaño de la copia y no el de sus primeros minutos."""
    before, e["seen"] = int(e.get("seen") or 0), total
    if not over:
        e.pop("over", None)
        return False
    since = float(e.setdefault("over", round(now)))
    return now - since >= WAIT_S or (now > since and total - before < 0.02 * total)


def anew(e: dict, total: int, now: float) -> bool:
    """¿Es noticia? La primera vez, si es el doble del día que ya se dijo (ese día termina de sumarse), o un mes después. Lo
    apunta."""
    from arx.modules import egressbook
    told = e.get("told")
    if isinstance(told, list) and len(told) == 2 and now - told[0] < egressbook.SAID_KEEP_S:
        if now - told[0] < 86400:
            told[1] = max(told[1], total)
            return False
        if total < 2 * told[1]:
            return False
    e["told"] = [round(now), total]
    return True


def _away(pair: str) -> str:
    return hashlib.blake2b(pair.encode("utf-8", "surrogateescape"), digest_size=8).hexdigest()


def _set_aside(away: dict, pair: str, e: dict) -> None:
    """Lo que ya se le conocía a un nombre que deja su sitio a otro. Su día, en tramos de seis horas: guardarlo otra vez no
    lo hace durar más."""
    h: dict[str, int] = {}
    for k, n in e.get("h", {}).items():
        k = str(int(k) // 6 * 6)
        h[k] = h.get(k, 0) + int(n)
    away[_away(pair)] = {**{k: v for k, v in e.items() if k not in ("seen", "over", "ip")}, "h": h}


def _near(e: dict, now: float) -> tuple:
    """Lo cerca que está un nombre de lo que haría hablar de él, y su día más alto."""
    top = int(e.get("max") or 0)
    return day(e, now) / max(HOST_MIN, FACTOR * top), top


def _fold(now: float, cgroup_path, eyes) -> dict[str, dict]:
    """Lo acumulado desde el último juicio, al cuaderno por (quién, destino) y por (quién, todo). {par: quién es}."""
    from arx.modules import beacon, egress, egressbook, tlswire
    with _lock:
        acc, _state["acc"] = _state["acc"], {}
        labels, _state["labels"] = _state["labels"], {}
        hosts, _state["hosts"] = _state["hosts"], {}
    who_of: dict[tuple, tuple] = {}
    hour, who_is, top = str(int(now // 3600)), {}, {}
    with egressbook._lock:
        table, away = egressbook.part("days"), egressbook.part("away")
        for (uid, cg, dst), n, host in [*((k, n, "") for k, n in acc.items()),
                                        *(((uid, cg, ip), n, name) for (uid, cg, name), (n, ip) in hosts.items())]:
            if (uid, cg) not in who_of:
                path = cgroup_path(cg) if cg is not None and cgroup_path else None
                who_of[(uid, cg)] = (uid, labels.get(uid, uid), None, None) if isinstance(uid, str) else \
                    (*beacon.principal(("out", egress.owner_uid(uid), cg), cgroup_path), path)
            who, label, user, path = who_of[(uid, cg)]
            if egress.own(path):
                continue
            name = beacon._dest_name(dst)
            dest = name if name != dst else UNNAMED
            for pair in ((f"{who}|{host}",) if host else (f"{who}|{dest}", f"{who}|{ALL}")):
                e = table.get(pair)
                if e is None:
                    e = table[pair] = (away.pop(_away(pair), None) if host else None) or {"first": round(now), "h": {}}
                e["h"][hour] = int(e["h"].get(hour, 0)) + n
                e["last"] = round(now)
                if host:
                    e["host"] = 1
                who_is[pair] = {"who": who, "label": label, "user": user, "uid": None if isinstance(uid, str) else uid, "path": path,
                                "dest": pair.rpartition("|")[2], "zone": f"{who}|{dest}" if host else "",
                                "noted": ("tunnel" if who.startswith("tunnel:") else "box") if isinstance(uid, str) else None}
                if n > top.get(pair, (0, ""))[0]:
                    top[pair] = (n, dst)
        for pair, (_n, dst) in top.items():
            table[pair]["ip"] = dst
        crowd: dict[tuple, list] = {}
        for pair in table:
            who, _, host = pair.rpartition("|")
            if zone := tlswire.zone_of(host):
                crowd.setdefault((who, zone), []).append(pair)
        for pairs in crowd.values():      # de cada actor en cada dominio, los que más cerca están de su umbral
            pairs.sort(key=lambda p: _near(table[p], now), reverse=True)
            # los que aún no tienen un día juzgado van aparte: con poco todavía, los de siempre no les dejarían sumar
            for some in ([p for p in pairs if table[p].get("max")], [p for p in pairs if not table[p].get("max")]):
                for pair in some[HOSTS_EACH:]:
                    e = table.pop(pair)
                    who_is.pop(pair, None)
                    if e.get("max"):      # conocido: si vuelve, no es nuevo
                        _set_aside(away, pair, e)
        for pair in [p for p, e in table.items() if p not in who_is and now - float(e.get("last") or 0) > egressbook.USE_KEEP_S]:
            table.pop(pair)
        for k in [k for k, e in away.items() if now - float(e.get("last") or 0) > egressbook.USE_KEEP_S]:
            away.pop(k)
        egressbook._trim(away, AWAY_MAX, lambda e: float(e.get("last") or 0))
        # sin sitio, sale antes lo que nunca mandó bastante para mover su umbral
        egressbook._trim(table, egressbook.DAYS_MAX,
                         lambda e: (int(e.get("max") or 0) * FACTOR >= (HOST_MIN if e.get("host") else DAY_MIN), float(e.get("last") or 0)))
    return who_is


def _shape(host: str) -> str:
    """El nombre sin sus números: `trozo-7` y `trozo-77` son de la misma serie."""
    return "".join(c if not c.isdigit() else "#" if not i or not host[i - 1].isdigit() else "" for i, c in enumerate(host))


def _one_more(table: dict, pair: str) -> bool:
    """¿Es uno más de una serie que ese actor ya usa (`almacen7` cuando ya se le conocen SIBLINGS como él)?"""
    who, _, host = pair.rpartition("|")
    if not any(c.isdigit() for c in host):
        return False
    shape = _shape(host)
    return sum(1 for p, e in table.items() if p != pair and p.startswith(who + "|") and int(e.get("max") or 0)
               and _shape(p.rpartition("|")[2]) == shape) >= SIBLINGS


def judge(known=(), cgroup_path=None, eyes=None, now: float | None = None, force: bool = False, admins=()) -> list[dict]:
    """Los hallazgos de volumen, cada JUDGE_EVERY_S. `eyes`: si se aprende (beacon._Eyes); `admins`: las cuentas que
    administran."""
    from arx.i18n import tr
    from arx.modules import egressbook, tlswire
    now = time.time() if now is None else now
    if not force and 0 <= now - _state["judged"] < JUDGE_EVERY_S:
        return []
    _state["judged"] = now
    who_is = {**_state["waiting"], **_fold(now, cgroup_path, eyes)}
    _state["waiting"] = {}
    ok, out, said = accepted_max(known), [], set()
    names_new, quiet = egressbook.settling("names", now), set()
    young = {kind for kind in NOTED if egressbook.settling(kind, now)}
    table = egressbook.part("days")
    with egressbook._lock:
        # primero los destinos y luego la suma de cada actor: si ya se dijo un destino suyo, la suma no añade nada
        for pair in sorted(who_is, key=lambda p: (p.endswith(f"|{ALL}"), not who_is[p].get("zone"), p)):
            e, w = table.get(pair), who_is[pair]
            if e is None:
                continue
            total = day(e, now)
            learned = max(int(e.get("max") or 0), ok.get(pair, 0))
            learning = eyes.learns(w["path"]) if w["who"].startswith("unit:") else bool(eyes and eyes.learning)
            host = bool(w.get("zone"))
            learning = learning or w["noted"] in young or (host and names_new)
            marks = [f"{f}x{g}G" for f, g in GRID if total >= max(g * GB, f * learned)]
            whole = w["dest"] == ALL
            # la suma de un actor recién visto no tiene con qué compararse: de él hablan sus destinos
            judged = not whole or now - float(e.get("first") or now) >= SETTLED_S or w["who"].startswith("network:")
            if host:   # de un actor recién visto todo es nuevo: de él habla el dominio
                sums = table.get(f"{w['who']}|{ALL}") or {}
                judged = now - float(sums.get("first") or now) >= SETTLED_S and not _one_more(table, pair)
            floor = ADMIN_MIN if w["who"].startswith("session:") and w["user"] in admins else DAY_MIN \
                if not host or w["who"].startswith("session:") else HOST_MIN
            over = judged and total >= max(floor, FACTOR * learned)
            verdict = "learned" if learning else "told" if over else "short"
            if judged:
                egressbook.measure("volume", pair, marks, now, day=total, max=learned, verdict=verdict)
            settle(e, total, learning, now)
            ready = ripe(e, total, over and not learning, now)
            if learning or not over:
                continue
            if not ready:
                _state["waiting"][pair] = w
                said.add(w["who"])   # su suma tampoco se dice aún
                quiet.add(w.get("zone"))
                continue
            if (whole and w["who"] in said) or pair in quiet:
                continue
            said.add(w["who"])
            quiet.add(w.get("zone"))
            item = item_of(pair, total)
            if not anew(e, total, now):
                continue
            gb, top = round(total / GB, 1), round(learned / GB, 2)
            where = {ALL: tr("all its destinations"), UNNAMED: tr("addresses with no name ({ip})", ip=e.get("ip") or "?")
                     }.get(w["dest"], w["dest"])
            claim = tlswire.said_of(w["uid"], e.get("ip") or "", now) if w["uid"] is not None and not whole else None
            told = tr("; the connection said it was for {name}, which is not what this server asked for", name=claim[0]) \
                if claim and claim[0] and claim[0] != w["dest"] else ""
            out.append({
                "sev": "med", "kind": "egress_volume", "set": SET_KEY, "item": item,
                "detail": (tr("{who} sent {gb} GB to {dst} in the last 24 h; its highest day was {top} GB", who=w["label"], gb=gb,
                             dst=where, top=top) if learned else
                tr("{who} sent {gb} GB to {dst} in the last 24 h, where it had never sent that much", who=w["label"], gb=gb,
                   dst=where)) + told,
                "why": tr("a copy of the data leaving slowly looks like this, and so does the first run of a new backup. If it is "
                          "yours: arx accept (it takes a day of that size as normal)"),
                "target": {"principal": w["who"], "label": w["label"], "user": w["user"], "uid": w["uid"],
                           "destination": w["dest"], "bytes": total, "learned": learned,
                           **({"ip": e["ip"]} if e.get("ip") and not whole else {})},
                "fp_key": f"egress_volume|{item}"})
    egressbook.save(now)
    return out


def status() -> dict:
    return {"reads": _state["reads"], "keys": len(_state["last"])}

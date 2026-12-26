"""Arx · tlswire — a qué nombre llama cada programa cuando abre una conexión cifrada (0.1.3).

La dirección ya no dice con quién se habla: detrás de una sola están los cubos de todos los clientes de un proveedor, o todos los que
usan la misma mensajería. El nombre va en claro en el primer paquete de TLS (y en el de QUIC, con una clave que sale del propio
paquete):

  · una regla de salida reconoce ese paquete por sus primeros octetos y manda una copia por el grupo que ya escucha `netcover`, una por
    conexión y con un tope por cuenta y destino. Lo que viene después en la conexión no se copia;
  · si llega partido, se piden también los trozos que siguen, unos pocos y durante SPLIT_S;
  · de esas conexiones el kernel cuenta lo que mandan, con su cuenta y su cgroup: así `volume` sabe cuánto fue a cada nombre;
  · lo que abre un contenedor con su propia red se ve en lo que se reenvía, y de quién es lo dice su cable (`boxnet`).

El nombre lo escribe quien conecta, y puede poner otro. Por eso se compara con lo que este host preguntó por DNS para esa dirección
(`dnstunnel.names_of`): si no concuerda, vale lo preguntado, y se apunta que decía otra cosa. No se guarda ningún paquete: el nombre,
el protocolo y la forma del saludo, en memoria y FLOW_TTL_S como mucho."""
from __future__ import annotations

import collections
import itertools
import os
import socket
import struct
import threading
import time

from arx.modules import tlshello

PREFIX, PREFIX_MORE = "arxtls:", "arxtlsm:"              # el saludo, y los trozos que le faltan
PREFIX_QUIC = "arxquic:"
PREFIX_BOX, PREFIX_BOX_MORE, PREFIX_BOX_QUIC = "arxtlsf:", "arxtlsn:", "arxquif:"
MINE = frozenset({PREFIX, PREFIX_MORE, PREFIX_QUIC, PREFIX_BOX, PREFIX_BOX_MORE, PREFIX_BOX_QUIC})
BOXED = frozenset({PREFIX_BOX, PREFIX_BOX_MORE, PREFIX_BOX_QUIC})
SNAP = 4200              # un saludo con claves poscuánticas mide unos 2 KB, y sale de aquí en un solo trozo
FLOWS = ("tlsf4", "tlsf6")
FLOWS_BOX = ("tlsb4", "tlsb6")
FLOW_S = 300             # lo que puede callar una conexión sin que se deje de contar
SPLIT_S = 10
EACH = "1/second burst 30 packets"            # saludos de una cuenta a una dirección
TOTAL = "10/second burst 200 packets"         # y a todas
BIG = 1000               # lo que manda datos de verdad los manda en paquetes de este tamaño
TAG = "arx-tls-1"

FLOWS_MAX, FLOW_TTL_S = 8192, 3600
PENDING_MAX, PENDING_S, PIECES_MAX = 256, 15, 24
ODD_MAX = 256

# Dominios de los que cada cliente tiene un nombre propio, o en los que cada nombre es un servicio distinto. Una sola dirección, y un
# solo dominio, son de todos ellos: hay que contar por el nombre entero. Lista propia.
SHARED = frozenset("""
amazonaws.com amazonaws.com.cn on.aws cloudfront.net blob.core.windows.net file.core.windows.net dfs.core.windows.net
azurewebsites.net azurefd.net azureedge.net googleapis.com appspot.com run.app cloudfunctions.net firebaseio.com web.app
googleusercontent.com r2.cloudflarestorage.com r2.dev workers.dev pages.dev trycloudflare.com digitaloceanspaces.com
ondigitalocean.app backblazeb2.com wasabisys.com your-objectstorage.com scw.cloud cloud.ovh.net ovh.net linodeobjects.com
vultrobjects.com myhuaweicloud.com aliyuncs.com myqcloud.com oraclecloud.com cloud-object-storage.appdomain.cloud
storjshare.io filebase.com idrivee2.com github.com githubusercontent.com github.io gitlab.io vercel.app netlify.app
herokuapp.com fly.dev onrender.com railway.app deno.dev supabase.co sharepoint.com 1drv.com dropboxapi.com
dropboxusercontent.com google.com slack.com discord.com discordapp.com telegram.org office.com webhook.office.com
atlassian.net zendesk.com ngrok.io ngrok.app ngrok-free.app ngrok.dev devtunnels.ms loca.lt repl.co
""".split())

_lock = threading.Lock()
_flows: "collections.OrderedDict[tuple, tuple]" = collections.OrderedDict()     # (dirección, sport, dst, dport) → (nombre, estado, cuándo)
_boxed: dict[tuple, dict] = {}                                                  # (sport, dst, dport) → las de los contenedores con eso
_pending: "collections.OrderedDict[tuple, dict]" = collections.OrderedDict()    # saludos a medias
_odd: "collections.OrderedDict[tuple, tuple]" = collections.OrderedDict()       # (quién, qué) → (cuándo, dirección, nombre)
_state: dict = {"hellos": 0, "quic": 0, "cut": 0, "last": None, "boxes": None}
_desktop: list = [(-1e9, frozenset())]
_watchers: list = []     # a quién se le cuenta cada saludo


# ── las reglas ───────────────────────────────────────────────────────────────

def _at(doff, bit: int, width: int) -> str:
    """Los octetos de los datos de TCP: con `@ih`, o en los núcleos que no lo tienen, según cuánto ocupe la cabecera."""
    return f"@ih,{bit},{width}" if doff is None else f"tcp doff {doff} @th,{doff * 32 + bit},{width}"


def _way(fwd: bool, cgroup_key: bool, doffs: list) -> tuple[list[str], list[str], list[str]]:
    """(sets, cadenas, saltos) de lo que sale de este host o, con `fwd`, de lo que reenvía de sus contenedores."""
    w, hook = ("f", "forward") if fwd else ("o", "output")
    who = "iifname . ether saddr" if fwd else "meta skuid" + (" . socket cgroupv2 level 2" if cgroup_key else "")
    each = "iifname . ether saddr" if fwd else "meta skuid"
    hello, more, quic = (PREFIX_BOX, PREFIX_BOX_MORE, PREFIX_BOX_QUIC) if fwd else (PREFIX, PREFIX_MORE, PREFIX_QUIC)
    log = f'log prefix "{{}}" group 9 snaplen {SNAP}'
    sets, chains, jumps = [], [], []
    names = {x: f"arxtls_{x}{w}" for x in ("in", "udp", "hello", "part", "more", "done", "quic")}

    def new(name, lines):
        chains.extend([f"add chain inet arx {names[name]}", f"flush chain inet arx {names[name]}",
                       *(f"add rule inet arx {names[name]} {x}" for x in lines)])
    fams = []
    for v, fam in (("4", "ip"), ("6", "ip6")):
        flow = f"{who} . {{p}} sport . {fam} daddr . {{p}} dport"
        fams.append((v, fam, f"meta nfproto ipv{v}", flow, f"{fam} saddr . tcp sport . {fam} daddr . tcp dport"))
        fset = f"tls{'b' if fwd else 'f'}{v}"
        sets += [f"add set inet arx {fset} {{ typeof {flow.format(p='th')}; flags dynamic, timeout; timeout {FLOW_S}s; size 16384; }}",
                 f"add set inet arx tlse{w}{v} {{ typeof {each} . {fam} daddr; flags dynamic, timeout; timeout 1m; size 8192; }}",
                 f"add set inet arx tlss{w}{v} {{ typeof {fam} saddr . tcp sport . {fam} daddr . tcp dport; flags dynamic, timeout; "
                 f"timeout {SPLIT_S}s; size 4096; }}",
                 f"add set inet arx tlsl{w}{v} {{ typeof {fam} saddr . tcp sport . {fam} daddr . tcp dport; flags dynamic, timeout; "
                 f"timeout 1m; size 4096; }}"]
    sets.append(f"add set inet arx tlst{w} {{ typeof {each}; flags dynamic, timeout; timeout 1m; size 4096; }}")

    def limited(proto, over):
        out = [f"update @tlst{w} {{ {each} limit rate over {TOTAL} }} return"]
        for v, fam, nf, flow, _five in fams:
            out += [f"{nf} update @tlse{w}{v} {{ {each} . {fam} daddr limit rate over {over} }} return",
                    f"{nf} update @tls{'b' if fwd else 'f'}{v} {{ {flow.format(p=proto)} counter }}"]
        return [*out, "limit rate over 200/second burst 400 packets return"]
    five = [(v, nf, five) for v, _fam, nf, _flow, five in fams]
    new("hello", [*limited("th", EACH), *(f"{nf} add @tlss{w}{v} {{ {k} }}" for v, nf, k in five), log.format(hello)])
    # menos de seis octetos y el primero es el de un registro de saludo: todavía no se sabe qué es
    new("part", [*(x for d in doffs for x in (f"{_at(d, 40, 8)} != 0 return", f"{_at(d, 40, 8)} 0 return")),
                 *(f"{nf} add @tlss{w}{v} {{ {k} }}" for v, nf, k in five),
                 "limit rate 100/second burst 200 packets " + log.format(more)])
    # lo que sigue a un saludo: ni cambio de cifra, ni aviso, ni datos, ni la segunda vuelta de TLS 1.2
    # (y con eso ya se acabó: los trozos que siguen no empiezan por nada que se reconozca)
    new("done", [f"{nf} delete @tlss{w}{v} {{ {k} }} return" for v, nf, k in five])
    new("more", [*(f"{_at(d, 0, 16)} {{ 0x1403, 0x1503, 0x1703 }} goto {names['done']}" for d in doffs),
                 *(f"{_at(d, 0, 16)} 0x1603 {_at(d, 40, 8)} {{ 0x0b, 0x10, 0x14 }} goto {names['done']}" for d in doffs),
                 *(f"{nf} update @tlsl{w}{v} {{ {k} limit rate over 6/minute burst 6 packets }} return" for v, nf, k in five),
                 "limit rate 200/second burst 400 packets " + log.format(more)])
    new("quic", [*limited("th", EACH), log.format(quic)])
    big = [f"{nf} meta length >= {BIG} {flow.format(p='th')} @tls{'b' if fwd else 'f'}{v} update @tls{'b' if fwd else 'f'}{v} "
           f"{{ {flow.format(p='th')} counter }}" for v, _fam, nf, flow, _five in fams]
    new("in", [*(f"{_at(d, 0, 16)} 0x1603 {_at(d, 40, 8)} 0x01 goto {names['hello']}" for d in doffs),
               *big,
               *(f"{nf} {k} @tlss{w}{v} goto {names['more']}" for v, nf, k in five),
               *(f"{_at(d, 0, 8)} 0x16 goto {names['part']}" for d in doffs)])
    new("udp", [*(f"@th,64,8 & 0xf0 {kind} @th,72,32 {ver} meta length >= 1200 goto {names['quic']}"
                  for kind, ver in (("0xc0", "0x00000001"), ("0xd0", "0x6b3343cf"))), *big])
    chains.sort(key=lambda x: x.split()[4] in (names["in"], names["udp"]))     # las que llaman a las otras, al final
    head = f"add rule inet arx {hook} {'iifname @box_if' if fwd else 'meta oifname != lo'} ct direction original"
    end = f'comment "{TAG}{"c" if cgroup_key or fwd else "n"}{"i" if doffs == [None] else "d"}"'
    jumps = [f"{head} meta l4proto tcp jump {names['in']} {end}",
             f"{head} meta l4proto udp meta length >= {BIG} jump {names['udp']} {end}"]
    return sets, chains, jumps


def rules_text(present: str, cgroup_key: bool = True, ih: bool = True, boxes: bool = True) -> str:
    """Lo que falta en la tabla de Arx para ver los saludos (idempotente). Lo de los contenedores, cuando están el set de sus
    interfaces y la cadena de lo que se reenvía."""
    from arx.modules.netcover import rule_handles
    doffs = [None] if ih else list(range(5, 16))
    ways = [False] + ([True] if boxes and "set box_if " in present and "chain forward " in present else [])
    lines: list[str] = []
    for fwd in ways:
        hook = "forward" if fwd else "output"
        sets, chains, jumps = _way(fwd, cgroup_key, doffs)
        old = [(c, h, t) for c, h, t in rule_handles(present, lambda t: f'comment "{TAG[:-1]}' in t) if c == hook]
        tag = jumps[0].rpartition("comment ")[2]
        if len(old) == len(jumps) and all(tag in t for _c, _h, t in old):
            continue
        lines += [f"delete rule inet arx {c} handle {h}" for c, h, _t in old]
        lines += [s for s in sets if f"set {s.split()[4]} " not in present]
        lines += chains + jumps
    return "\n".join(lines) + ("\n" if lines else "")


# ── lo que llega ─────────────────────────────────────────────────────────────

def _segment(packet: bytes) -> tuple | None:
    """(origen, puerto, destino, puerto, número de secuencia, datos) de un paquete IP con TCP o UDP."""
    try:
        if packet[0] >> 4 == 4:
            at, proto = (packet[0] & 15) * 4, packet[9]
            src, dst = socket.inet_ntop(socket.AF_INET, packet[12:16]), socket.inet_ntop(socket.AF_INET, packet[16:20])
        elif packet[0] >> 4 == 6:
            at, proto = 40, packet[6]
            for _ in range(4):               # opciones de IPv6 antes del transporte
                if proto not in (0, 43, 60):
                    break
                proto, at = packet[at], at + 8 + packet[at + 1] * 8
            src, dst = socket.inet_ntop(socket.AF_INET6, packet[8:24]), socket.inet_ntop(socket.AF_INET6, packet[24:40])
        else:
            return None
        sport, dport = struct.unpack_from("!HH", packet, at)
        if proto == 17:
            return src, sport, dst, dport, 0, packet[at + 8:]
        if proto != 6:
            return None
        return src, sport, dst, dport, struct.unpack_from("!I", packet, at + 4)[0], packet[at + (packet[at + 12] >> 4) * 4:]
    except (IndexError, struct.error, ValueError, OSError):
        return None


def note_packet(prefix: str, who, packet: bytes, now: float | None = None) -> tlshello.Hello | None:
    """Un saludo, o un trozo de uno. `who`: la cuenta, o (interfaz, dirección MAC) de un contenedor. Lo que dice, cuando se sabe."""
    now = time.time() if now is None else now
    got = _segment(packet)
    if got is None or not got[5]:
        return None
    src, sport, dst, dport, seq, data = got
    flow = (src, sport, dst, dport)
    boxed = prefix in BOXED
    if prefix in (PREFIX_QUIC, PREFIX_BOX_QUIC):
        opened = tlshello.quic_open(data[:SNAP])
        if not opened or not opened[1]:
            return None
        msg = _joined((flow, opened[0]), opened[1], now)
        hello, whole = tlshello.parse(msg, quic=True) if msg else None, tlshello._complete(msg)
        key = (flow, opened[0])
    else:
        key = (flow, b"")
        first = prefix in (PREFIX, PREFIX_BOX)
        if not first and key not in _pending and data[:1] != b"\x16":
            return None                       # de un saludo que ya se leyó entero
        if first and tlshello.whole(data):
            hello, whole = tlshello.read(data), True
            _pending.pop(key, None)
        else:
            raw = _joined(key, [(seq, data)], now)
            hello, whole = tlshello.read(raw), tlshello.whole(raw) and len(raw) > 5
    if hello is None:
        if whole:
            _pending.pop(key, None)
        return None
    if not whole and not hello.name:
        held = _pending.get(key)              # todavía puede llegar lo que falta: lo cierra `expire`
        if held is not None:
            held["said"] = (who, flow, hello, boxed, key[1] != b"")
        return None
    _pending.pop(key, None)
    _note(who, flow, hello, boxed, prefix in (PREFIX_QUIC, PREFIX_BOX_QUIC), now)
    return hello


def _joined(key: tuple, pieces: list[tuple[int, bytes]], now: float) -> bytes:
    """Los trozos de esa conexión, juntos por su posición. En TCP la posición es el número de secuencia, contado desde el menor."""
    entry = _pending.get(key)
    if entry is None:
        entry = _pending[key] = {"at": now, "pieces": {}, "tcp": key[1] == b""}
        while len(_pending) > PENDING_MAX:
            _pending.popitem(last=False)
    held = entry["pieces"]
    for at, data in pieces:
        if len(held) < PIECES_MAX and len(data) > len(held.get(at, b"")):
            held[at] = data[:tlshello.HELLO_MAX]
    if not entry["tcp"]:
        return tlshello.join(held)
    start = next(iter(held))
    for at in held:                           # el menor, con la vuelta a cero de los 32 bits
        if (start - at) & 0xFFFFFFFF < 1 << 31:
            start = at
    return tlshello.join({(at - start) & 0xFFFFFFFF: d for at, d in held.items()})


def expire(now: float | None = None) -> int:
    """Los saludos que no se completaron en PENDING_S: su conexión queda como la de quien no dice nombre. Cuántos."""
    now = time.time() if now is None else now
    gone = [k for k, e in _pending.items() if not 0 <= now - e["at"] <= PENDING_S]
    for k in gone:
        said = _pending.pop(k).get("said")
        if said:
            _note(*said, now)
    _state["cut"] += len(gone)
    return len(gone)


def zone_of(name: str) -> str | None:
    """El dominio compartido del que cuelga ese nombre, si es de uno."""
    labels = name.split(".")
    return next((z for i in range(1, len(labels) - 1) if (z := ".".join(labels[i:])) in SHARED), None)


def desktop_uids(now: float | None = None, root: str = "/run/systemd/sessions") -> frozenset:
    """Las cuentas con un escritorio abierto: con qué hablan es la vida de una persona, y de ellas solo se guarda el dominio."""
    now = time.monotonic() if now is None else now
    at, held = _desktop[0]
    if 0 <= now - at < 60:
        return held
    from arx.textio import textlines
    out = set()
    try:
        names = [n for n in os.listdir(root) if not n.endswith(".ref")][:512]
    except OSError:
        names = []
    for name in names:
        try:
            with open(os.path.join(root, name), encoding="utf-8", errors="replace", newline="\n") as f:
                said = dict(x.strip().split("=", 1) for x in textlines(f.read(8192)) if "=" in x)
        except OSError:
            continue
        if said.get("TYPE") in ("x11", "wayland", "mir") and said.get("CLASS", "user") != "greeter" and said.get("UID", "").isdigit():
            out.add(int(said["UID"]))
    _desktop[0] = (now, frozenset(out))
    return _desktop[0][1]


# ── de quién es y a dónde va ─────────────────────────────────────────────────

def agreed(name: str, ip: str, ech: bool = False, now: float | None = None) -> tuple[str, str]:
    """(nombre que vale, cómo se sabe) de una conexión a esa dirección que dice llamar a `name`:

      asked    este host preguntó por ese nombre y le dieron esa dirección
      other    por otros: vale el último de ellos que sea del mismo dominio, o el último
      unasked  nadie preguntó por nada que diera esa dirección: el nombre no vale
      unknown  no se estaban mirando las respuestas de DNS: vale lo que dice
      none     no dice nombre; ech, lo que dice es el del proveedor que lo oculta"""
    from arx.modules import dnstunnel, dnswatch
    names = dnstunnel.names_of(ip, now)
    if name and (name in names or dnswatch.registrable(name) in names):   # con un escritorio solo se guarda el dominio
        return name, "asked"
    before = dnstunnel.gave(ip, name, now) if names and name else False
    if before is not False:                   # con muchos nombres en una dirección, los que ya no caben en la lista
        return name, "asked" if before else "unknown"
    if names:
        same = [n for n in names if name and dnswatch.registrable(n) == dnswatch.registrable(name)]
        return (same or names)[-1], "ech" if ech and name else "other" if name else "none"
    known = dnstunnel.resolved(ip, now)
    if not name:
        return "", "none"
    if known is None or known:            # resuelta antes de este proceso: se sabe que se preguntó, no por qué nombre
        dom = dnstunnel.domain_of(ip, now) if known else None
        return (name, "unknown") if dom in (None, dnswatch.registrable(name)) else (dom, "other")
    return "", "ech" if ech else "unasked"


def _note(who, flow: tuple, hello: tlshello.Hello, boxed: bool, quic: bool, now: float) -> None:
    from arx.modules import dnswatch
    src, sport, dst, dport = flow
    name, state = agreed("" if hello.odd else hello.name, dst, hello.ech, now)
    keep, said = (dnswatch.registrable(x) if x and not boxed and who in desktop_uids() else x for x in (name, hello.name))
    with _lock:
        _state["quic" if quic else "hellos"] += 1
        key = (src if boxed else "", sport, dst, dport)
        _flows.pop(key, None)
        _flows[key] = (keep, state, now)
        if boxed:
            same = _boxed.setdefault(key[1:], {})
            same.pop(key, None)
            same[key] = None
        while len(_flows) > FLOWS_MAX:
            old, _x = _flows.popitem(last=False)
            if old[0]:
                same = _boxed.get(old[1:], {})
                same.pop(old, None)
                if not same:
                    _boxed.pop(old[1:], None)
        if state not in ("asked", "unknown"):
            _odd.pop((str(who), state), None)
            _odd[(str(who), state)] = (now, dst, said)
            while len(_odd) > ODD_MAX:
                _odd.popitem(last=False)
    for tell in _watchers:
        tell({"who": who, "box": boxed, "src": src, "sport": sport, "dst": dst, "dport": dport, "said": hello.name, "name": name,
              "state": state, "alpn": hello.alpn, "print": hello.print, "quic": quic, "at": now})


def name_of(sport: int, dst: str, dport: int, src: str = "", now: float | None = None,
            seen: bool = False) -> tuple[str, str] | None:
    """(nombre, cómo se sabe) de una conexión que se vio abrir. Con `seen`, sigue mandando: no se olvida."""
    now = time.time() if now is None else now
    with _lock:
        got = _flows.get((src, sport, dst, dport))
        if got is None or not 0 <= now - got[2] <= FLOW_TTL_S:
            return None
        if seen:
            _flows[(src, sport, dst, dport)] = (*got[:2], now)
    return got[:2]


def said_of(who, dst: str, now: float | None = None) -> tuple[str, str] | None:
    """(nombre que dijo, qué no concordaba) lo último que se apuntó de ese actor con esa dirección."""
    now = time.time() if now is None else now
    with _lock:
        for (whom, state), (at, ip, name) in reversed(_odd.items()):
            if whom == str(who) and ip == dst and 0 <= now - at <= 86400:
                return name, state
    return None


# ── cuánto mandó cada conexión ───────────────────────────────────────────────

def _decode(set_name: str, key: bytes) -> tuple | None:
    """(cuenta, cgroup, puerto, dirección, puerto) o ((interfaz, MAC), None, …) de un elemento."""
    from arx.modules import beacon, nftnl, volume
    addr = 16 if set_name.endswith("6") else 4
    if set_name in FLOWS_BOX:
        f = nftnl._fields(key, (16, 6, 2, addr, 2))
        return ((volume._ifname(f[0]), f[1].hex(":")), None, _port(f[2]), beacon._addr(f[3]), _port(f[4])) if f else None
    f = nftnl._fields(key, (4, 8, 2, addr, 2))
    if f:
        return struct.unpack("=I", f[0])[0], struct.unpack("=Q", f[1])[0], _port(f[2]), beacon._addr(f[3]), _port(f[4])
    f = nftnl._fields(key, (4, 2, addr, 2))
    return (struct.unpack("=I", f[0])[0], None, _port(f[1]), beacon._addr(f[2]), _port(f[3])) if f else None


def _port(raw: bytes) -> int:
    return int.from_bytes(raw[:2], "big")


def read_kernel(now: float | None = None) -> list[tuple]:
    """[(quién, cgroup, nombre, dirección, octetos)] que mandaron desde la lectura anterior las conexiones cuyo saludo se vio.
    Quién: la cuenta, o (interfaz, MAC) de un contenedor."""
    from arx.modules import nftnl, volume
    now = time.time() if now is None else now
    expire(now)
    out, twice = [], volume.counts_twice()
    for state, names in (("last", FLOWS), ("boxes", FLOWS_BOX)):
        found, got = [], False
        for name in names:
            elems = nftnl.set_elements(name)
            if isinstance(elems, list):
                got = True
                found += [(_decode(name, e["key"]), volume._count(e, twice)[0]) for e in elems]
        if not got:
            continue
        _state[state], more = volume._more(_state[state] if _state[state] is not None else {}, found)
        for (who, cg, sport, dst, dport), nbytes in more:
            hit = _by_flow(who, sport, dst, dport, now)
            if hit and hit[0]:
                out.append((who, cg, hit[0], dst, nbytes))
    return out


def _by_flow(who, sport: int, dst: str, dport: int, now: float) -> tuple | None:
    if not isinstance(who, tuple):
        return name_of(sport, dst, dport, now=now, seen=True)
    with _lock:                               # de un contenedor el set no lleva su dirección: vale si solo hay una conexión así
        those = reversed(_boxed.get((sport, dst, dport), {}))
        hits = [(k, _flows[k]) for k in itertools.islice((k for k in those if k in _flows), 2)]
        for k, v in hits:
            _flows[k] = (*v[:2], now)
    return hits[0][1][:2] if len({v[0] for _k, v in hits}) == 1 else None


def status() -> dict:
    with _lock:
        return {**{k: _state[k] for k in ("hellos", "quic", "cut")}, "flows": len(_flows), "odd": len(_odd)}

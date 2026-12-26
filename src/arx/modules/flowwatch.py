"""Arx · flowwatch — el latido DENTRO de una conexión que no se cierra (0.1.2 · lim-red, L2-1).

`beacon` cuenta conexiones NUEVAS: un C2 por una sola conexión persistente (WebSocket, HTTP/2, una sesión TLS larga o
QUIC) abre una y la mantiene días, y no deja serie que mirar. Lo que sí hace es hablar por ella con su ritmo: pedir
órdenes cada N segundos (con jitter) y devolver un poco. Eso se ve sin leer nada del contenido:

  · TCP: cada minuto, `tcp_info` de los sockets TCP establecidos de este host (sock_diag INET con INET_DIAG_INFO, lo
    mismo que `ss -ti`, por netlink y con la biblioteca estándar): `tcpi_data_segs_out` dice si en ese minuto el
    socket mandó datos y `tcpi_bytes_acked` cuánto. Sin coste en el núcleo (no hay regla que tocar por paquete) y sin
    depender de `nf_conntrack_acct`, apagado en casi todas las distribuciones. Con root el núcleo da además la marca
    del socket (INET_DIAG_MARK): los del propio Arx (su sondeo de Telegram es también una conexión larga) no cuentan.
  · QUIC (UDP/443): un set de nftables con contador por (cuenta . destino . puerto) que solo cuentan los paquetes de
    salida en sentido original de UDP/443 (en un servidor casi no hay QUIC saliente); cada minuto, los que crecieron.

Por flujo vivo ≥ LONG_MIN (menos los de un servicio cuya salida ya compara el kernel con su perfil: profile.guard_view),
los minutos con datos salientes forman la serie y pasan las mismas pruebas que un latido (periodo, dispersión, CV acotado del jitter alto, persistencia,
tamaño). Nunca contiene sola: es la misma señal `beacon` (mando y control en la historia de la cuenta). Un cliente SSH
(lo que de verdad es un ssh, también por el cable) no cuenta: sus túneles los juzga la cobertura de SSH. Acotado:
FLOWS_MAX flujos, BEATS_MAX minutos cada uno.
"""
from __future__ import annotations

import collections
import errno
import ipaddress
import os
import re
import socket
import struct
import threading
import time
from array import array

from arx.modules import vitals
from arx.textio import textlines

NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY, SOCK_DESTROY = 4, 20, 21
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 0x1, 0x4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
INET_DIAG_INFO, INET_DIAG_MARK, INET_DIAG_CGROUP_ID = 2, 15, 21
TCP_ESTABLISHED = 1
TCP_OPEN = 1 << 1 | 1 << 2 | 1 << 4 | 1 << 5 | 1 << 8   # abriéndose, abierta o cerrándose con datos por salir
_MSG = struct.Struct("=BBBB2s2s16s16sI8sIIIII")   # inet_diag_msg (72 bytes)
FLOWS_MAX = 2048
BEATS_MAX = 400
BYTES_MAX = 64
LONG_MIN = 60                 # minutos de vida para mirarlo
ANALYZE_EVERY_S = 600
QUIC_SETS = ("quicp4", "quicp6")
QUIC_TIMEOUT = "20m"
QUIC_SIZE = 4096

UID_FLOWS_MAX = 512
CONNS_PER_FLOW = 64   # conexiones vivas que se siguen dentro de un flujo (cuenta, destino)
_lock = threading.Lock()
_per_uid: dict[int, int] = {}
_overflow: dict[int, int] = {}
_cg_of: dict[tuple, int] = {}
_flows: dict[tuple, dict] = {}   # (tcp, cuenta, destino) → {"uid","dst","port","inode","first","seen","c","m","b"}
_state = {"samples": 0, "analyzed": 0.0, "errors": 0, "told": {}}


# ── tcp_info por sock_diag ───────────────────────────────────────────────────
INET_DIAG_REQ_BYTECODE, INET_DIAG_BC_S_GE, INET_DIAG_BC_S_LE = 1, 2, 3


def _ephemeral(path: str = "/proc/sys/net/ipv4/ip_local_port_range") -> tuple[int, int]:
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            lo, hi = (int(x) for x in f.read().split()[:2])
        if 0 < lo <= hi < 65536:
            return lo, hi
    except (OSError, ValueError):
        pass
    return 32768, 60999


def bytecode(lo: int, hi: int) -> bytes:
    """El filtro del núcleo: solo los sockets cuyo puerto LOCAL es efímero (lo que inicia este host). En un servidor web
    con cien mil clientes conectados, sin esto se volcarían todos cada minuto; con él, solo sus conexiones de salida.
    inet_diag_bc_run: «yes» salta a la siguiente prueba; «no» salta más allá del final (rechazo)."""
    return struct.pack("=BBH", INET_DIAG_BC_S_GE, 8, 16 + 4) + struct.pack("=BBH", 0, 0, lo) + \
        struct.pack("=BBH", INET_DIAG_BC_S_LE, 8, 8 + 4) + struct.pack("=BBH", 0, 0, hi)


def bytecode_not(ports) -> bytes:
    """Revisión #8: el filtro por NEGACIÓN de los puertos en escucha: un socket cuyo puerto local es uno en escucha es
    de entrada y se rechaza; todo lo demás, de salida, pasa, sea cual sea su puerto local. El núcleo (inet_diag_bc_audit) solo admite «yes» hacia la prueba siguiente y «no»
    hacia una prueba de esa cadena, al final (acepta) o 4 bytes más allá (rechaza). Por puerto p, dos pruebas: ≥p (si
    no, al bloque siguiente) y ≥p+1 (si no, es p: rechazo); para 65535, ≤65534 (tras ≥65535, nunca: rechazo)."""
    ports = sorted({int(p) for p in ports if 0 < int(p) < 65536})[:256]
    n = len(ports)
    out = b""
    for i, p in enumerate(ports):
        remaining = 16 * (n - i)   # lo que queda desde este bloque hasta el final
        out += struct.pack("=BBH", INET_DIAG_BC_S_GE, 8, 16) + struct.pack("=BBH", 0, 0, p)
        second = (INET_DIAG_BC_S_GE, p + 1) if p < 65535 else (INET_DIAG_BC_S_LE, 65534)
        out += struct.pack("=BBH", second[0], 8, remaining - 8 + 4) + struct.pack("=BBH", 0, 0, second[1])
    return out


def _request(family: int, ports: tuple[int, int] | None = None, not_ports=None, states: int | None = None,
             proto: int = socket.IPPROTO_TCP) -> bytes:
    states = 1 << TCP_ESTABLISHED if states is None else states
    req = struct.pack("=BBBBI", family, proto, 1 << (INET_DIAG_INFO - 1), 0, states) + b"\0" * 48
    bc = bytecode_not(not_ports) if not_ports else (bytecode(*ports) if ports else b"")
    if bc:
        req += struct.pack("=HH", 4 + len(bc), INET_DIAG_REQ_BYTECODE) + bc
    return struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0) + req


def _addr(family: int, raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET, raw[:4]) if family == socket.AF_INET else \
        socket.inet_ntop(socket.AF_INET6, raw[:16])


def parse_tcp_info(info: bytes) -> dict:
    """Lo que se usa de struct tcp_info (linux/tcp.h, que solo crece por el final)."""
    out = {"last_data_sent": None, "last_data_recv": None, "data_segs_out": None, "bytes_acked": None,
           "bytes_received": None, "data_segs_in": None}
    if len(info) >= 48:
        out["last_data_sent"] = struct.unpack_from("=I", info, 44)[0]
    if len(info) >= 56:
        out["last_data_recv"] = struct.unpack_from("=I", info, 52)[0]
    if len(info) >= 156:
        out["data_segs_in"] = struct.unpack_from("=I", info, 152)[0]
    if len(info) >= 136:
        out["bytes_acked"], out["bytes_received"] = struct.unpack_from("=QQ", info, 120)
    if len(info) >= 160:
        out["data_segs_out"] = struct.unpack_from("=I", info, 156)[0]
    elif len(info) >= 140:
        out["data_segs_out"] = struct.unpack_from("=I", info, 136)[0]   # tcpi_segs_out (4.2): mejor que nada
    return out


def cookie_int(raw: bytes) -> int:
    """La cookie de inet_diag (dos u32, primero la mitad baja) como el número que da el núcleo."""
    low, high = struct.unpack("=II", raw)
    return low | high << 32


def parse_dump(data: bytes) -> tuple[list[dict], bool]:
    """(sockets, ¿terminó?) de un bloque de respuestas de sock_diag."""
    out, done, off = [], False, 0
    while off + 16 <= len(data):
        ln, typ = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            break
        body = data[off + 16:off + ln]
        off += (ln + 3) & ~3
        if typ in (NLMSG_DONE, NLMSG_ERROR):
            done = True
            break
        if typ != SOCK_DIAG_BY_FAMILY or len(body) < _MSG.size:
            continue
        fam, state, _t, _r, sport, dport, src, dst, dev, cookie, _e, _rq, _wq, uid, inode = _MSG.unpack_from(body)
        if fam not in (socket.AF_INET, socket.AF_INET6):
            continue
        # la cookie como número (única en el host mientras el socket vive): así se guarda entre reinicios de Arx y se
        # compara con la que vio el vigía del DNS desde el arranque
        sock = {"family": fam, "state": state, "sport": struct.unpack("!H", sport)[0],
                "dport": struct.unpack("!H", dport)[0], "src": _addr(fam, src), "dst": _addr(fam, dst),
                "cookie": cookie_int(cookie), "uid": uid, "inode": inode, "mark": None, "dev": dev}
        a = _MSG.size
        while a + 4 <= len(body):
            alen, atype = struct.unpack_from("=HH", body, a)
            if alen < 4 or a + alen > len(body):
                break
            val = body[a + 4:a + alen]
            if atype == INET_DIAG_INFO:
                sock.update(parse_tcp_info(val))
            elif atype == INET_DIAG_MARK and len(val) >= 4:
                sock["mark"] = struct.unpack("=I", val[:4])[0]
            elif atype == INET_DIAG_CGROUP_ID and len(val) >= 8:   # el cgroup del socket (5.7+): su dueño, sin /proc
                sock["cgroup"] = struct.unpack("=Q", val[:8])[0]
            a += (alen + 3) & ~3
        out.append(sock)
    return out, done


def listen_ports_here() -> set[int]:
    """Los puertos TCP en escucha del espacio de red de ESTE hilo (en un contenedor, los suyos)."""
    out: set[int] = set()
    for name in ("tcp", "tcp6"):
        try:
            with open(f"/proc/thread-self/net/{name}", encoding="ascii", errors="replace", newline="\n") as f:
                next(f, None)
                for line in f:
                    p = line.split()
                    if len(p) > 3 and p[3] == "0A":
                        out.add(int(p[1].rsplit(":", 1)[1], 16))
        except (OSError, ValueError):
            continue
    return out


def dump_tcp(timeout: float = 3.0, outbound_only: bool = False, sport: int | None = None,
             states: int | None = None) -> list[dict] | None:
    """Los sockets TCP establecidos del espacio de red de este hilo, con su tcp_info. None si no se puede.
    `outbound_only`: los que no tienen como puerto local uno en escucha (filtro en el núcleo); `sport`: solo ese puerto
    local (la búsqueda de un socket concreto: revisión #13, sin volcarlo todo); `states`: la máscara de estados TCP
    (por defecto, los establecidos)."""
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG)
    except (OSError, AttributeError):
        return None
    out: list[dict] = []
    try:
        s.settimeout(timeout)
        listen = listen_ports_here() if outbound_only and sport is None else None
        for fam in (socket.AF_INET, socket.AF_INET6):
            s.send(_request(fam, (sport, sport) if sport else None, not_ports=listen, states=states))
            while True:
                data = s.recv(1 << 17)
                if not data:
                    break
                got, done = parse_dump(data)
                out += got
                if done or len(out) > 200000:
                    break
    except OSError:
        _state["errors"] += 1
        return out or None
    finally:
        s.close()
    return out


def dump_out(timeout: float = 3.0) -> list[dict]:
    """Las conexiones que este host tiene abiertas hacia fuera, TCP y UDP (de UDP, los sockets con un destino fijo), con su
    protocolo en `proto`. Lo que no se pueda leer, falta."""
    out = [{**k, "proto": "tcp"} for k in dump_tcp(timeout, outbound_only=True, states=TCP_OPEN) or ()]
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as s:
            s.settimeout(timeout)
            for fam in (socket.AF_INET, socket.AF_INET6):
                s.send(_request(fam, proto=socket.IPPROTO_UDP))
                done = False
                while not done:
                    got, done = parse_dump(s.recv(1 << 17))
                    out += [{**k, "proto": "udp"} for k in got]
    except (OSError, AttributeError):   # sin él, lo que haya de TCP
        _state["errors"] += 1
    return out


def _destroy(k: dict) -> bytes:
    """La orden de cerrar ESE socket: por sus direcciones y por su cookie, que no se repite."""
    def raw(ip: str) -> bytes:
        return socket.inet_pton(k["family"], ip).ljust(16, b"\0")
    body = struct.pack("=BBBBI", k["family"], socket.IPPROTO_TCP if k["proto"] == "tcp" else socket.IPPROTO_UDP, 0, 0, 0xFFFFFFFF) + \
        struct.pack("!HH", k["sport"], k["dport"]) + raw(k["src"]) + raw(k["dst"]) + struct.pack("=I", k.get("dev") or 0) + \
        k["cookie"].to_bytes(8, "little")
    return struct.pack("=IHHII", 16 + len(body), SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, 1, 0) + body


def close(socks: list[dict], timeout: float = 3.0) -> int:
    """Cierra esas conexiones (de `dump_out`) en el núcleo: el programa ve su conexión abortada. Cuántas se cerraron; un núcleo
    sin INET_DIAG_DESTROY no cierra ninguna."""
    cut = 0
    if not socks:
        return cut
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as s:
            s.settimeout(timeout)
            for k in socks:
                s.send(_destroy(k))
                data = s.recv(1 << 16)
                if len(data) >= 20 and struct.unpack_from("=H", data, 4)[0] == NLMSG_ERROR:
                    cut += struct.unpack_from("=i", data, 16)[0] == 0
    except (OSError, AttributeError, ValueError):
        _state["errors"] += 1
    return cut


def cut_peer(ip: str, port: int | None = None, uid: int | None = None) -> tuple[int, int]:
    """Cierra las conexiones TCP abiertas con esa dirección (con ese puerto suyo y de esa cuenta, si se dan). Devuelve cuántas
    se han cerrado y cuántas siguen, esto último mirándolo otra vez en el núcleo; lo que no se puede mirar cuenta como abierto."""
    from arx.modules import selfnet
    peer = selfnet.canon(ip)

    def still() -> list[dict] | None:
        now = dump_tcp(states=TCP_OPEN)
        return None if now is None else [{**k, "proto": "tcp"} for k in now if selfnet.canon(k["dst"]) == peer
                                         and port in (None, k["dport"]) and uid in (None, k["uid"])]
    socks = still()
    if not socks:
        return 0, int(socks is None)
    close(socks)
    mine = {k["cookie"] for k in socks}
    after = still()
    left = len(socks) if after is None else sum(k["cookie"] in mine for k in after)
    return len(socks) - left, left


def can_close() -> bool | None:
    """Si este núcleo sabe cerrar un socket ajeno (INET_DIAG_DESTROY): se le pide cerrar uno que no existe y se mira si lo ha
    buscado. None si no se ha podido preguntar."""
    ghost = {"family": socket.AF_INET, "proto": "tcp", "sport": 1, "dport": 1, "src": "127.0.0.1", "dst": "127.0.0.1",
             "cookie": 1}
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as s:
            s.settimeout(3.0)
            s.send(_destroy(ghost))
            data = s.recv(1 << 16)
    except (OSError, AttributeError):
        return None
    if len(data) < 20 or struct.unpack_from("=H", data, 4)[0] != NLMSG_ERROR:
        return None
    err = -struct.unpack_from("=i", data, 16)[0]
    return True if err == errno.ENOENT else False if err in (errno.EINVAL, errno.EOPNOTSUPP) else None


# ── la serie de cada flujo ───────────────────────────────────────────────────
def _skip(dst: str, port: int) -> bool:
    from arx.modules import beacon
    return beacon._skip(dst, port)


def _listening_ports() -> set[int]:
    try:
        from arx.modules import portwatch
        return {int(p) for (_h, p, _i), _u in portwatch.listening().items()}
    except Exception:  # noqa: BLE001
        return set()


def note(socks: list[dict], now: float | None = None, listening: set | None = None, quic=None) -> int:
    """Un muestreo: cada socket de salida hacia Internet que mandó datos este minuto suma un latido a su flujo.
    `quic`: [(uid, destino, puerto, paquetes acumulados)] del set de QUIC. Devuelve cuántos flujos latieron."""
    from arx.modules import egress, selfnet
    now = time.time() if now is None else now
    minute = int(now // 60)
    listening = _listening_ports() if listening is None else set(listening)
    seen, hits = set(), 0
    entries = []
    for s in socks or ():
        if s.get("mark") == selfnet.OWN_MARK:
            # revisión #1: la marca de Arx en un socket que no abrió Arx (CAP_NET_RAW basta para ponerla desde 5.17). De
            # Arx es el que marcó este proceso (también si ya lo cerró: la descarga de un .deb, H11), y se compara la
            # cookie del socket, no su inodo ni su cgroup
            if s.get("cookie") is not None and not selfnet.opened(s["cookie"]) and len(_foreign_marks) < 64:
                _foreign_marks.append({"uid": s.get("uid"), "inode": s.get("inode"), "dst": s.get("dst"),
                                       "port": s.get("dport"), "netns": s.get("netns"), "cgroup": s.get("cgroup")})
            continue
        if s.get("sport") in listening or _skip(s["dst"], s["dport"]):
            continue
        key = ("tcp", s["uid"], s["dst"])
        entries.append((key, s["uid"], s["dst"], s["dport"], s.get("inode"), s.get("cookie"),
                        s.get("data_segs_out"), s.get("bytes_acked"), s.get("netns"), s.get("ns_pid"), s.get("cgroup")))
    for uid, dst, port, packets in quic or ():
        if not _skip(dst, port):
            entries.append((("udp", uid, dst, port), uid, dst, port, None, "q", packets, None, None, None, None))
    minute_hit: set = set()
    live: set = set()
    with _lock:
        for key, uid, dst, port, inode, cookie, segs, nbytes, netns, ns_pid, cg in entries:
            f = _flows.get(key)
            if f is None:
                # revisión #8 (ronda 2): el flujo es (cuenta, destino): mil conexiones de relleno hacia un mismo sitio
                # son UN flujo y no echan a nadie. Lleno el cupo (cuenta o total), no entra lo nuevo, nunca se desaloja
                # lo que ya se sigue; el desborde es un aviso (flow_overflow)
                payer = egress.owner_uid(uid)   # los uid subordinados de una cuenta gastan de ella
                mine = _per_uid.get(payer, 0)
                if mine >= UID_FLOWS_MAX:
                    _overflow[payer] = _overflow.get(payer, 0) + 1
                    continue
                if len(_flows) >= FLOWS_MAX and not _make_room(payer, mine):
                    _overflow[payer] = _overflow.get(payer, 0) + 1
                    continue
                _per_uid[payer] = mine + 1
                f = _flows[key] = {"uid": uid, "dst": dst, "port": port, "inode": inode, "first": now, "seen": now,
                                   "c": {}, "m": array("I"), "b": array("f"), "_bytes": 0.0}
            seen.add(key)
            f["seen"], f["port"] = now, port
            if inode:
                f["inode"] = inode
            if netns:
                f["netns"], f["ns_pid"] = netns, ns_pid
            if cg:
                f["cgroup"] = cg
            conns = f["c"]
            live.add((key, cookie))
            prev = conns.get(cookie)
            if prev is None:
                if len(conns) >= CONNS_PER_FLOW:
                    conns.pop(min(conns, key=lambda c: conns[c][2]), None)   # la conexión más vieja de ese flujo
                # [segmentos, bytes, visto por primera vez, abierto después de]: lo que se sabe de cuándo se abrió.
                # Si el Arx de antes ya la había visto (mismo arranque del host), su ventana de entonces; si no, tras
                # su último muestreo (o tras el arranque del host: antes no había conexión). None: no se sabe
                opened = _opened_before_restart(cookie)
                conns[cookie] = [segs, nbytes, opened[1] if opened else now,
                                 opened[0] if opened else _opened_after_floor(cookie, netns)]
                continue
            if segs is None or prev[0] is None or segs < prev[0]:
                prev[0], prev[1] = segs, nbytes
                continue
            if segs > prev[0]:
                if not f["m"] or f["m"][-1] != minute:
                    f["m"].append(minute)
                    hits += 1
                    while len(f["m"]) > BEATS_MAX:
                        del f["m"][0]
                    minute_hit.add(key)
                    f["_bytes"] = 0.0
                if nbytes is not None and prev[1] is not None and nbytes >= prev[1]:
                    f["_bytes"] += float(nbytes - prev[1])
            prev[0], prev[1] = segs, nbytes
        minute_hit &= _flows.keys()   # alguno pudo dejar su sitio a otra cuenta en este mismo muestreo
        seen &= _flows.keys()
        for key in minute_hit:   # los bytes de ese latido, sumados entre las conexiones del flujo
            f = _flows[key]
            f["b"].append(f["_bytes"])
            if len(f["b"]) > BYTES_MAX:
                del f["b"][0]
        for key in seen:   # las conexiones que ya no están (este muestreo trajo el flujo, pero no a ellas)
            conns = _flows[key]["c"]
            for c in [c for c in conns if (key, c) not in live]:
                conns.pop(c, None)
        for k in [k for k, f in _flows.items() if k not in seen and now - f["seen"] > 180]:
            f = _flows.pop(k, None)   # cerrado (se le da un margen por si un muestreo falla)
            payer = egress.owner_uid(f["uid"]) if f is not None else None
            if payer is not None and _per_uid.get(payer):
                _per_uid[payer] -= 1
    _state["samples"] += 1
    _state["last_round"] = now
    _persist_openings(now)
    return hits


def _make_room(payer: int, mine: int) -> bool:
    """Lleno el cupo de todo el servidor, una cuenta con menos flujos que la que más tiene ocupa el sitio de uno de esta: el
    que menos ha latido, de los más nuevos. False si quien llega es quien más tiene. Con _lock tomado."""
    from arx.modules import egress
    if not _per_uid:
        return False
    top = max(_per_uid, key=lambda u: _per_uid[u])
    if _per_uid[top] <= mine + 1:
        return False
    keys = [k for k, f in _flows.items() if egress.owner_uid(f["uid"]) == top]
    if not keys:
        return False
    out = min(keys, key=lambda k: (len(_flows[k]["m"]), -_flows[k]["first"]))
    _flows.pop(out)
    _per_uid[top] -= 1
    _overflow[top] = _overflow.get(top, 0) + 1
    return True


# Cuándo se abrió cada conexión, entre reinicios de Arx (revisión de flakes5, punto 1): el muestreo guarda, por conexión
# (su cookie, única en un arranque del host), su ventana de apertura y la hora de su último muestreo. El Arx que arranca
# después, en el mismo arranque del host, sabe así qué conexiones ya estaban vistas (su ventana de entonces) y que las
# demás se abrieron tras ese último muestreo; tras reiniciar el host, tras el arranque.
OPEN_PERSIST_EVERY_S = 60.0
_restart: dict = {"loaded": False, "cookies": {}, "floor": None}


def _open_path():
    from arx import config
    return config.state_dir() / "flow_openings.json"


def _boot() -> tuple[str, float | None]:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii", newline="\n") as f:
            boot = f.read(64).strip()
        with open("/proc/stat", encoding="ascii", newline="\n") as f:
            btime = next((float(ln.split()[1]) for ln in f if ln.startswith("btime ")), None)
        return boot, btime
    except (OSError, ValueError, IndexError):
        return "", None


def _load_restart() -> None:
    if _restart["loaded"]:
        return
    _restart["loaded"] = True
    from arx import config
    boot, btime = _boot()
    data = config.read_json(_open_path(), {}) or {}
    if boot and data.get("boot") == boot and isinstance(data.get("last_round"), (int, float)):
        _restart["floor"] = float(data["last_round"])
        for c, w in (data.get("cookies") or {}).items():
            if isinstance(w, list) and len(w) == 2 and isinstance(w[1], (int, float)) and str(c).isdigit():
                _restart["cookies"][int(c)] = (w[0] if isinstance(w[0], (int, float)) else None, float(w[1]))
    else:
        _restart["floor"] = btime   # otro arranque del host: nada se abrió antes de él


def _opened_before_restart(cookie):
    """(abierta después de, vista por primera vez) que guardó el Arx de antes para esta conexión, o None."""
    _load_restart()
    return _restart["cookies"].get(cookie) if isinstance(cookie, int) else None


def _opened_after_floor(cookie=None, netns=None):
    """Lo más temprano en que pudo abrirse una conexión que este muestreo trae por primera vez: el muestreo anterior;
    en el primero tras arrancar Arx, el último muestreo del Arx de antes (o el arranque del host). 0.1.2: una conexión
    del host que no existía cuando el vigía del DNS empezó a escuchar en este arranque (antes de la red) se abrió
    después de ese momento."""
    last = _state.get("last_round")
    if last is not None:
        return last
    _load_restart()
    floor = _restart["floor"]
    if isinstance(cookie, int) and not netns:
        try:
            from arx.modules import dnsearly
            early = dnsearly.before()
        except Exception:  # noqa: BLE001
            early = None
        if early and cookie not in early[1]:
            floor = early[0] if floor is None else max(floor, early[0])
    return floor


def _persist_openings(now: float) -> None:
    if now - _restart.get("saved", 0.0) < OPEN_PERSIST_EVERY_S:
        return
    _restart["saved"] = now
    boot, _btime = _boot()
    if not boot:
        return
    from arx import config
    with _lock:
        cookies = {str(c): [v[3] if len(v) > 3 else None, v[2]] for f in _flows.values()
                   for c, v in (f.get("c") or {}).items() if isinstance(c, int)}
    try:
        config.write_json(_open_path(), {"boot": boot, "last_round": now, "cookies": cookies}, soft=True)
    except Exception:  # noqa: BLE001 - sin disco, sigue lo de memoria
        pass


def _dns_saw_opening(cookies, now: float | None = None) -> bool:
    """¿Miraba Arx las respuestas DNS durante toda la ventana en que se abrió ALGUNA de estas conexiones? «Nadie resolvió
    esa dirección» se afirma con lo que Arx vio mientras la conexión se abría (basta una de ellas). Una conexión que el
    muestreo anterior no traía se abrió después de él."""
    from arx.modules import dnstunnel
    now = time.time() if now is None else now
    cookies = [c for c in cookies or () if c is not None]
    if not cookies:
        return False
    with _lock:
        win = {c: ((v[3] if len(v) > 3 else None), v[2]) for f in _flows.values() for c, v in (f.get("c") or {}).items()}
    for c in cookies:
        after, first = win[c] if c in win else (_opened_after_floor(c), now)
        if after is not None and dnstunnel.watched(after, first, now):
            return True
    return False


_foreign_marks: list[dict] = []


def _overflow_findings(now: float) -> list[dict]:
    """Una cuenta con más conexiones de salida vivas que su cupo: lo nuevo no se sigue (se dice, una vez al día)."""
    from arx.i18n import tr
    import pwd
    out = []
    told = _state.setdefault("told_over", {})
    for uid, n in list(_overflow.items()):
        _overflow.pop(uid, None)
        if uid in told and 0 <= now - told[uid] < 86400:
            continue
        told[uid] = now
        try:
            user = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ValueError):
            user = str(uid)
        out.append({"sev": "med", "kind": "flow_overflow",
                    "detail": tr("account {user} keeps more long outbound connections than Arx follows per account "
                                 "({max}): new ones only take the place of silent ones", user=user, max=UID_FLOWS_MAX),
                    "why": tr("thousands of live connections can be cover for one that calls home: look at what "
                              "keeps them open"),
                    "target": {"user": user, "uid": uid, "max": UID_FLOWS_MAX}, "fp_key": f"flow_overflow|{uid}"})
    return out


def foreign_mark_findings(now: float | None = None) -> list[dict]:
    """Los sockets con la marca de Arx que no abrió Arx, y los paquetes que ownmark descartó por lo mismo: alguien intenta
    pasar por Arx."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    out = []
    told = _state.setdefault("told_marks", {})
    why = tr("only Arx's guardian marks its sockets, so that its channels survive its own blocks; anyone else doing it is "
             "trying to slip past them")
    from arx.modules import ownmark
    out += ownmark.findings()
    n = ownmark.new_drops()
    if n and not ("dropped" in told and 0 <= now - told["dropped"] < 3600):
        told["dropped"] = now
        out.append({"sev": "high", "kind": "own_mark_foreign",
                    "detail": tr("the kernel dropped {n} packet(s) with Arx's own mark from a socket Arx did not open, "
                                 "inside Arx's service", n=n),
                    "why": why, "target": {"dropped": n}, "fp_key": "own_mark_foreign|dropped"})
    while _foreign_marks:
        e = _foreign_marks.pop(0)
        pid = _owner_pid(e.get("inode"))
        try:
            exe = os.readlink(f"/proc/{pid}/exe") if pid else "?"
        except OSError:
            exe = "?"
        if pid is None:
            exe = _cgroup_path(e.get("cgroup")) or "?"   # sin dueño vivo, su cgroup dice de qué servicio era
        key = f"{e.get('uid')}|{exe}"
        if key in told and 0 <= now - told[key] < 3600:
            continue
        told[key] = now
        out.append({"sev": "high", "kind": "own_mark_foreign",
                    "detail": tr("{exe} (pid {pid}, uid {uid}) marks its connection to {ip}:{port} with Arx's own mark",
                                 exe=exe, pid=pid or "?", uid=e.get("uid"), ip=e.get("dst"), port=e.get("port")),
                    "why": why,
                    "target": {"pid": pid, "exe": exe, "uid": e.get("uid"), "ip": e.get("dst"), "port": e.get("port")},
                    "fp_key": f"own_mark_foreign|{key}"})
    return out


def _owner_pid(inode, proc: str = "/proc") -> int | None:
    if not inode:
        return None
    want = f"socket:[{inode}]"
    try:
        names = os.listdir(proc)
    except OSError:
        return None
    for name in names:
        if not name.isdigit():
            continue
        try:
            for fd in os.listdir(f"{proc}/{name}/fd"):
                if os.readlink(f"{proc}/{name}/fd/{fd}") == want:
                    return int(name)
        except OSError:
            continue
    return None


def _flow_path(f: dict, pid: int | None = None, proc: str = "/proc") -> str | None:
    """La ruta del cgroup del flujo: la del socket (5.7+) o la del proceso que lo tiene."""
    path = _cgroup_path(f.get("cgroup")) if f.get("cgroup") else None
    if path is None and pid:
        try:
            with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
                path = textlines(fh.read(4096))[-1].split("::", 1)[-1].strip("/")
        except (OSError, IndexError):
            path = None
    return path


def _who(f: dict, cgroup_path=None, image_of=None, proc: str = "/proc") -> tuple[str, str, str | None, int | None]:
    """(principal, descripción, cuenta, pid) del dueño del flujo. Deja en `f["path"]` la ruta de su cgroup."""
    import pwd

    from arx.modules import imds
    path = _cgroup_path(f.get("cgroup")) if f.get("cgroup") else None   # revisión #8: por el cgroup del socket
    pid = _owner_pid(f.get("inode"), proc) if f.get("inode") and path is None else None
    if pid and path is None:
        try:
            with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
                path = textlines(fh.read(4096))[-1].split("::", 1)[-1].strip("/")
        except (OSError, IndexError):
            path = None
    try:
        user = pwd.getpwuid(int(f["uid"])).pw_name
    except (KeyError, ValueError):
        user = str(f["uid"])
    if path is None and f.get("ns_pid"):   # el dueño no se encontró: el cgroup del proceso del contenedor
        try:
            with open(f"{proc}/{int(f['ns_pid'])}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
                path = textlines(fh.read(4096))[-1].split("::", 1)[-1].strip("/")
        except (OSError, IndexError, ValueError):
            path = None
    who, label = imds.principal({"uid": f["uid"], "via": "host"}, path, image_of)
    f["path"] = path
    return who, label, user, pid


_cg_paths: dict[int, str] = {}


def _cgroup_path(cg_id, root: str = "/sys/fs/cgroup", depth: int = 7) -> str | None:
    """La ruta de un cgroup v2 por su id (el inodo de su directorio), con caché. Solo para los candidatos. Desde la copia
    del árbol (selfprotect.cg_path_of_id)."""
    from arx.modules import selfprotect
    return selfprotect.cg_path_of_id(cg_id, root, depth, _cg_paths)


def _owner_pids(inodes: set, proc: str = "/proc") -> dict[int, int]:
    """{inodo de socket: pid} de varios sockets, de una pasada por /proc."""
    want = {f"socket:[{i}]": i for i in inodes if i}
    out: dict[int, int] = {}
    try:
        names = os.listdir(proc) if want else []
    except OSError:
        return out
    for name in names:
        if not name.isdigit():
            continue
        try:
            for fd in os.listdir(f"{proc}/{name}/fd"):
                hit = want.get(os.readlink(f"{proc}/{name}/fd/{fd}"))
                if hit is not None:
                    out.setdefault(hit, int(name))
        except OSError:
            continue
        if len(out) == len(want):
            break
    return out


def _ssh_client(pid) -> bool:
    if not pid:
        return False
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return False
    try:
        from arx.modules import sensors
        if sensors.ssh_identity(exe):
            return True
    except Exception:  # noqa: BLE001
        pass
    try:
        from arx.modules import netcover
        return pid in netcover.ssh_wire_pids()
    except Exception:  # noqa: BLE001
        return False


def _opened(f: dict) -> float:
    """Desde cuándo se conoce la conexión viva más antigua del flujo (también antes de reiniciar Arx)."""
    seen = [v[2] for v in (f.get("c") or {}).values() if isinstance(v[2], (int, float))]
    return min(seen) if seen else f["first"]


def _offer_lasting(long: list, own: set, eyes, cgroup_path, image_of, owner, now: float, beating: set) -> None:
    """A `lasting`, las conexiones largas: en qué horas mandaron datos y cuánto llevan abiertas, tengan ritmo o no."""
    from arx.modules import beacon, egress, egressbook, lasting
    cands = []
    for key, f in long:
        open_h = (now - _opened(f)) / 3600
        by_hour: dict[int, int] = {}
        for m in f["m"]:
            by_hour[m // 60] = by_hour.get(m // 60, 0) + 1
        if f["dst"] in own or (open_h < lasting.WINDOWS[0] and len(by_hour) < lasting.WINDOWS[0] // 2):
            continue
        who, label, user, _pid = (owner or (lambda fl: _who(fl, cgroup_path, image_of)))(f)
        path = f.get("path") or _flow_path(f, _pid)
        if eyes.skip(who, path, _opened(f)):
            continue
        unit, boxed = who.startswith("unit:"), who.startswith(("image:", "container:", "pod:"))
        literal = not f.get("netns") and beacon._resolved(f["dst"]) is False and _dns_saw_opening(f.get("c"), now)
        if literal and unit:
            literal = eyes.bare(path, f["dst"], _opened(f))
        k = ("out", f["uid"], None, f["dst"], f["port"])
        cands.append({
            "who": who, "label": label, "user": None if boxed else user, "uid": f["uid"], "dest": beacon._dest_name(f["dst"]),
            "ip": f["dst"], "port": f["port"], "hours": by_hour,
            "slots": {m * 60 // egressbook.SLOT_S for m in f["m"]}, "open_h": open_h, "literal": literal and not boxed,
            "beaconing": key in beating, "shared": False, "inode": f.get("inode"),
            "learns": eyes.learns(path) if unit else eyes.learning or (boxed and egress.young(who, now)),
            "knew": eyes.knew(path, f["dst"], f["port"]) if unit else eyes.used(k, f["dst"], f["port"])})
    lasting.offer(cands)


def analyze(learning: bool, known=(), cgroup_path=None, image_of=None, now: float | None = None,
            force: bool = False, owner=None, eyes=None) -> tuple[list[dict], list[str]]:
    """(hallazgos, lo que se aprende) de los flujos largos con latido. `owner(flow) -> (who, label, user, pid)` para
    las pruebas; `eyes`: cómo se miran los servicios (beacon._Eyes)."""
    from arx.modules import beacon, egress, egressbook
    now = time.time() if now is None else now
    if not force and now - _state["analyzed"] < ANALYZE_EVERY_S:
        return [], []
    _state["analyzed"] = now
    now_min = int(now // 60)
    known = beacon.Known(known or ())
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > beacon.TELL_EVERY_S]:
        told.pop(k, None)
    with _lock:
        long = [(k, dict(f, m=array("I", f["m"]), b=array("f", f["b"]), c=dict(f.get("c") or {})))
                for k, f in _flows.items() if now - f["first"] >= LONG_MIN * 60]
    cand = [(k, f) for k, f in long if len(f["m"]) >= beacon.MIN_BEATS]
    own = beacon._own_destinations()
    eyes = eyes or beacon._Eyes(learning, None, now)
    out, learn = foreign_mark_findings(now) + _overflow_findings(now), []
    beating = []
    for key, f in cand:
        if f["dst"] in own:
            continue
        r = beacon.tests({"m": f["m"], "c": array("H", [1] * len(f["m"])), "b": f["b"]}, now_min)
        if not r["timing"] or r["passed"] < 2:
            continue
        who, label, user, pid = (owner or (lambda fl: _who(fl, cgroup_path, image_of)))(f)
        path = f.get("path") or _flow_path(f, pid)
        if eyes.skip(who, path, _opened(f)) or known.has(who, user, f["dst"], f["port"]):
            continue
        beating.append((key, f, r, who, label, user, pid, path))
    _offer_lasting(long, own, eyes, cgroup_path, image_of, owner, now, {b[0] for b in beating})
    # el programa que tiene la conexión, de una pasada por /proc y solo de lo que se va a decir: un cliente SSH no cuenta
    pids = _owner_pids({x[1].get("inode") for x in beating if x[6] is None}) if owner is None else {}
    for key, f, r, who, label, user, pid, path in beating:
        pid = pid or pids.get(f.get("inode"))
        if _ssh_client(pid):
            continue
        # en un contenedor con su red, su DNS va por FORWARD: «nadie la resolvió» se mide en el host
        literal = not f.get("netns") and beacon._resolved(f["dst"]) is False and _dns_saw_opening(f.get("c"), now)
        if literal and who.startswith("unit:"):   # y de un servicio, desde que arrancó el programa que la usa
            literal = eyes.bare(path, f["dst"], _opened(f), _readlink(f"/proc/{pid}/exe") if pid else None)
        r = {**r, "group": "flow", "ip": f["dst"], "literal": literal,
             "shown": f"{f['dst']} ({'QUIC' if key[0] == 'udp' else 'TCP'}, "
                      f"{int((now - f['first']) // 60)} min{', container' if f.get('netns') else ''})"}
        res = beacon._finding(learning, known, told, now, ("out", f["uid"], None, f["dst"], f["port"]), who, label,
                              user, f["dst"], f["port"], r, eyes, path)
        if res == "learn":
            learn.append(beacon._item(who, f["dst"], f["port"]))
        elif res:
            res["target"]["persistent"] = True
            res["target"]["flow_minutes"] = int((now - f["first"]) // 60)
            res["fp_key"] = res["fp_key"] + "|flow"
            out.append(res)
    egressbook.say([f["item"] for f in out if f["kind"] == "beacon"], now)
    return egress.grouped(beacon._once(out)), sorted(set(learn))


# ── QUIC: el set de nftables ─────────────────────────────────────────────────
def rules_text(present: str, cgroup_key: bool = True) -> str:
    """El set y las reglas de QUIC si faltan (idempotente): lo anotado se cuenta; un destino nuevo pasa antes por los
    límites de su cuenta (sensorcap)."""
    from arx.modules import sensorcap
    from arx.modules.netcover import rule_handles
    old = [(c, h, t) for c, h, t in rule_handles(present, lambda t: any(f"@{s} " in t for s in QUIC_SETS))
           if c == "output"]
    ok = sensorcap.present(present, "quic") and len(old) == 4 and sum("jump cap_quic" in t for _c, _h, t in old) == 2
    lines = [] if ok else [f"delete rule inet arx {c} handle {h}" for c, h, _t in old]
    rules, final = [], []
    for fam, sset in (("ip", QUIC_SETS[0]), ("ip6", QUIC_SETS[1])):
        nf, key = f"meta nfproto {'ipv4' if fam == 'ip' else 'ipv6'}", f"meta skuid . {fam} daddr . udp dport"
        if f"set {sset} " not in present:
            lines.append(f"add set inet arx {sset} {{ typeof meta skuid . {fam} daddr . udp dport; "
                         f"flags dynamic, timeout; timeout {QUIC_TIMEOUT}; size {QUIC_SIZE}; }}")
        head = f"add rule inet arx output meta l4proto udp udp dport 443 ct direction original {nf} {key}"
        rules += [f"{head} @{sset} update @{sset} {{ {key} counter }}", f"{head} != @{sset} jump cap_quic"]
        final.append(f"{nf} update @{sset} {{ {key} counter }}")
    if not ok:
        lines += sensorcap.chain("quic", final, cgroup_key) + rules
    return "\n".join(lines) + ("\n" if lines else "")


def read_quic() -> list[tuple[int, str, int, int]]:
    from arx.modules import nftnl, volume
    out, twice = [], volume.counts_twice()
    for name in QUIC_SETS:
        elems = nftnl.set_elements(name)
        if not isinstance(elems, list):
            continue
        a = 16 if name.endswith("6") else 4
        for e in elems:
            k = nftnl._fields(e["key"], (4, a, 2))
            if k and e.get("counter"):
                ip = str(ipaddress.ip_address(k[1]))
                out.append((struct.unpack("=I", k[0])[0], ip, struct.unpack("!H", k[2])[0], volume._count(e, twice)[1]))
    return out


# 0.1.2 · lim-red (L2-1): los contenedores con su propia red. Sus sockets no están en el espacio de red del host: un C2
# por una conexión persistente desde dentro de uno no dejaba serie. sock_diag responde por el espacio de red del socket
# netlink que pregunta, y ese espacio es el del HILO que lo crea: un hilo propio entra en el espacio de red del
# contenedor (setns, CLONE_NEWNET: solo afecta a ese hilo), abre ahí el socket, vuelca (con el mismo filtro de puerto
# efímero, que en ese hilo lee el rango del contenedor) y termina. Acotado: NETNS_MAX espacios por muestreo.
CLONE_NEWNET = 0x40000000
NETNS_MAX = 64


_spaces: dict = {"at": -1e18, "got": {}}


def netns_targets(proc: str = "/proc", limit: int = NETNS_MAX) -> dict[str, int]:
    """{espacio de red: un pid que vive en él} de los que no son el del host."""
    try:
        host = os.readlink(f"{proc}/1/ns/net")
        names = [n for n in os.listdir(proc) if n.isdigit()]
    except OSError:
        return {}
    out: dict[str, int] = {}
    for name in names:
        try:
            ns = os.readlink(f"{proc}/{name}/ns/net")
        except OSError:
            continue
        if ns != host and ns not in out:
            out[ns] = int(name)
            if len(out) >= limit:
                break
    return out


def spaces(within: float = 90.0) -> dict[str, int]:
    """Los de `netns_targets`, de la última vez que se miró si fue hace menos de `within`: recorrer los procesos una vez por
    minuto vale para todo lo que mira dentro de los contenedores."""
    at, got = _spaces["at"], _spaces["got"]
    if time.monotonic() - at > within:
        got = netns_targets() if hasattr(os, "geteuid") and os.geteuid() == 0 else {}
        _spaces.update(at=time.monotonic(), got=got)
    return got


def dump_tcp_in(pid: int, timeout: float = 5.0) -> list[dict] | None:
    """El volcado de salida dentro del espacio de red de `pid`."""
    return in_netns(pid, lambda: dump_tcp(outbound_only=True), timeout)


def in_netns(pid: int, fn, timeout: float = 5.0):
    """Lo que devuelva `fn()` dentro del espacio de red de `pid`, desde un hilo que entra en él; None si no se pudo."""
    import ctypes
    got: dict = {}

    def worker() -> None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            fd = os.open(f"/proc/{int(pid)}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            try:
                if libc.setns(fd, CLONE_NEWNET) != 0:
                    got["v"] = None
                    return
            finally:
                os.close(fd)
            got["v"] = fn()
        except Exception:  # noqa: BLE001 - un espacio que desaparece a mitad no para el muestreo
            got["v"] = None
    t = threading.Thread(target=worker, name="arx-flow-netns", daemon=True)
    t.start()
    t.join(timeout)
    return got.get("v")


def sample(now: float | None = None) -> int:
    """Un muestreo completo (lo llama el hilo de la cobertura de red cada minuto)."""
    socks = dump_tcp(outbound_only=True)   # lo de entrada (los clientes de la web) ni se vuelca
    for ns, pid in spaces(0).items():
        for x in dump_tcp_in(pid) or []:
            x.update(netns=ns, ns_pid=pid)
            socks = (socks or []) + [x]
    quic = []
    try:
        quic = read_quic()
    except Exception:  # noqa: BLE001
        quic = []
    if socks is None and not quic:
        return 0
    try:   # el nombre de lo que sigue abierto no caduca: una conexión de días se resolvió una vez
        from arx.modules import dnstunnel
        dnstunnel.keep({s["dst"] for s in socks or []}, now)
    except Exception as _err:  # noqa: BLE001 - sin nombres, la dirección
        vitals.swallowed("flowwatch.sample", _err)
    return note(socks or [], now, quic=quic)


def status() -> dict:
    with _lock:
        return {"flows": len(_flows), "samples": _state["samples"], "errors": _state["errors"]}


# ── Punto 8 de la revisión: la orden y su llegada ─────────────────────────────
# Arx mira también qué pasa con lo que llega por una conexión de salida, tenga el ritmo que tenga: le llega una orden
# y, al momento, un descendiente del dueño del socket ejecuta una shell o un intérprete. Del exec (el conector de procesos) a su llegada: los antecesores del proceso nuevo,
# sus sockets de salida y, de cada uno, cuánto hace que recibió datos (tcpi_last_data_recv). Lo recibido hace menos de
# CMD_RECV_MS es una orden que llegó. Una vez no es nada (pip descarga y
# ejecuta setup.py); CMD_MIN veces hacia el mismo destino, y además una IP que nadie resolvió, una conexión que dura o un
# destino nuevo para esa cuenta: un C2 que recibe órdenes. Un agente de gestión (salt, SSM) hace lo mismo: se aprende.
CMD_RECV_MS, CMD_CHECKS_PER_S, CMD_MIN, CMD_KEYS_MAX = 2000, 10, 2, 512
CMD_ANCESTORS, CMD_FDS_MAX, CMD_KEEP_S, CMD_NEW_S = 4, 1024, 24 * 3600, 24 * 3600
CMD_CHECKS_TOTAL_S, CMD_DUMP_REUSE_S = 100, 0.05
CMD_SET = "c2_command"
_CMD_RE = re.compile(r"^(?:(?:ba|da|z|k|a|tc|c|fi|mk|ya|po)?sh|busybox|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|"
                     r"php[0-9.]*(?:-cli|-cgi)?|node|nodejs|lua[0-9.]*|luajit|pwsh|tclsh[0-9.]*|socat|nc|ncat)$")
_cmd: "collections.OrderedDict[tuple, dict]" = collections.OrderedDict()
# revisión (ronda 2): el tope, por CUENTA (una cuenta que lanza shells sin parar no agota el de las demás), con uno total
# que acota el coste; y lo leído de los descriptores de cada antecesor (inodo → pid), reutilizado dentro del segundo
_cmd_budget: dict = {"t": 0.0, "n": 0, "by": {}}
_cmd_socks = {"at": -1e9, "socks": None}
_cmd_fds: dict = {"t": 0.0, "pids": {}}


def _ppid(pid: int, proc: str) -> int | None:
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            raw = f.read(1024).decode("ascii", "replace")
        return int(raw.rsplit(")", 1)[1].split()[1])
    except (OSError, IndexError, ValueError):
        return None


def _socket_inodes(pid: int, proc: str) -> list[int]:
    out = []
    try:
        fds = os.listdir(f"{proc}/{pid}/fd")
    except OSError:
        return out
    for fd in fds[:CMD_FDS_MAX]:
        try:
            link = os.readlink(f"{proc}/{pid}/fd/{fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            try:
                out.append(int(link[8:-1]))
            except ValueError:
                continue
    return out


# 0.1.2: `sh -c «un comando»` (bash, y dash en algunas distribuciones) se convierte en ese comando en el mismo proceso, y
# una orden corta termina enseguida: cuando el aviso de netlink de la shell se atiende, /proc ya puede decir el comando
# (o nada). El exec de cada shell lo apunta el aviso de fanotify (execfanwatch), que el núcleo encola antes; aquí se
# consulta cuando /proc ya no dice una shell (el proceso terminó, o hizo otro exec hace un momento).
REEXEC_S = 10.0
EXECS_SEEN_MAX = 4096
_execs_seen: "collections.OrderedDict[int, float]" = collections.OrderedDict()   # pid → su último exec (netlink)
_shell_noted: "collections.OrderedDict[int, float]" = collections.OrderedDict()  # pid → cuándo se miró su shell


def _seen(table: "collections.OrderedDict[int, float]", pid: int, mono: float) -> float | None:
    prev = table.pop(pid, None)
    table[pid] = mono
    # lo de hace más de REEXEC_S ya no cuenta (quien lo lee lo compara con REEXEC_S): se olvida, no
    # solo al llegar al tope; tras una ráfaga de exec la tabla se quedaba con EXECS_SEEN_MAX entradas para siempre
    while table:
        first = next(iter(table.values()))
        if mono - first <= REEXEC_S:
            break
        table.popitem(last=False)
    while len(table) > EXECS_SEEN_MAX:
        table.popitem(last=False)
    return prev


def _start_ticks(pid: int, proc: str) -> int | None:
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            return int(f.read(1024).decode("ascii", "replace").rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def _shell_before(pid: int, proc: str, since: float) -> tuple[str, int | None, int | None] | None:
    """(shell, padre, uid) del exec de una shell que este proceso hizo justo antes (lo apuntó fanotify), o None."""
    try:
        from arx.modules import execfanwatch
        return execfanwatch.shell_exec(pid, start=_start_ticks(pid, proc), since=since)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("flowwatch._shell_before", _err)
        return None


def _parent(pid: int, proc: str, known: int | None) -> int | None:
    """El padre: el de /proc; si el proceso ya terminó, el que se apuntó en su exec o el de su aviso de fork."""
    got = _ppid(pid, proc)
    if got:
        return got
    if known:
        return known
    try:
        from arx.modules import born
        return born.parent_of(pid)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("flowwatch._parent", _err)
        return None


def _note_arrivals(socks, owners: dict, base: str, now: float, proc: str) -> dict | None:
    """De un volcado, los sockets de los antecesores que acaban de recibir algo: se anotan. El primero, o None."""
    from arx.modules import selfnet
    hit = None
    for s in socks:
        owner = owners.get(s.get("inode"))
        recv = s.get("last_data_recv")
        if owner is None or recv is None or recv > CMD_RECV_MS:
            continue
        if s.get("mark") == selfnet.OWN_MARK or _skip(s["dst"], s["dport"]):
            continue
        try:
            owner_exe = os.readlink(f"{proc}/{owner}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        key = (s["uid"], owner_exe, s["dst"], s["dport"])
        unit = _unit_name(owner, proc)
        with _lock:
            known_entry = key in _cmd
        foreign = None if known_entry else _foreign_program(owner, owner_exe, proc)
        with _lock:
            e = _cmd.pop(key, None) or {"n": 0, "first": now, "shells": [], "cookies": [], "unit": unit,
                                        "unpackaged": foreign}
            e.update(n=e["n"] + 1, last=now, pid=owner)
            if base not in e["shells"] and len(e["shells"]) < 4:
                e["shells"].append(base)
            if s.get("cookie") not in e["cookies"] and len(e["cookies"]) < 8:
                e["cookies"].append(s.get("cookie"))
            _cmd[key] = e
            while len(_cmd) > CMD_KEYS_MAX:
                _cmd.popitem(last=False)
        hit = hit or {"owner": owner, "exe": owner_exe, "dst": s["dst"], "port": s["dport"], "shell": base}
    return hit


def note_exec(pid: int, proc: str = "/proc", now: float | None = None, socks=None) -> dict | None:
    """Del hilo de exec: si `pid` es una shell o un intérprete y a un antecesor suyo acaba de llegarle algo por un socket
    de salida, se anota (sin juzgar: lo juzga el barrido). Acotado por segundo."""
    mono = time.monotonic()
    prev = _seen(_execs_seen, pid, mono)
    try:
        base = os.path.basename(os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)"))
    except OSError:
        base = None
    parent = uid = None
    if base is not None and _CMD_RE.match(base):
        _seen(_shell_noted, pid, mono)
    else:
        # /proc ya no dice una shell: el proceso ya terminó (nada en /proc) o hizo otro exec hace un momento. Si aquel
        # exec fue el de una shell, lo dice su aviso del núcleo (fanotify); se mira una vez por proceso
        noted = _shell_noted.get(pid)
        if noted is not None and mono - noted <= REEXEC_S:
            return None
        if base is not None and (prev is None or mono - prev > REEXEC_S):
            return None
        if mono - _cmd_budget["t"] < 1.0 and _cmd_budget["n"] >= CMD_CHECKS_TOTAL_S:
            return None   # el presupuesto de este segundo, gastado: ni se pregunta al lector
        shell = _shell_before(pid, proc, mono)
        if shell is None:
            return None
        _seen(_shell_noted, pid, mono)
        base, parent, uid = shell
    if mono - _cmd_budget["t"] >= 1.0:
        _cmd_budget.update(t=mono, n=0, by={})
    try:
        uid = os.stat(f"{proc}/{pid}").st_uid
    except OSError:
        if uid is None:   # terminó justo después de leer su ejecutable: su padre y su usuario, los de su aviso
            shell = _shell_before(pid, proc, mono)
            if shell is not None:
                parent, uid = shell[1], shell[2]
    if _cmd_budget["n"] >= CMD_CHECKS_TOTAL_S or _cmd_budget["by"].get(uid, 0) >= CMD_CHECKS_PER_S:
        return None
    _cmd_budget["n"] += 1
    _cmd_budget["by"][uid] = _cmd_budget["by"].get(uid, 0) + 1
    now = time.time() if now is None else now
    if mono - _cmd_fds["t"] >= 1.0:
        _cmd_fds.update(t=mono, pids={})
    owners: dict[int, int] = {}
    cur = pid
    for i in range(CMD_ANCESTORS):
        cur = _parent(cur, proc, parent) if i == 0 else _ppid(cur, proc)
        if not cur or cur <= 1:
            break
        inodes = _cmd_fds["pids"].get(cur)
        if inodes is None:
            inodes = _cmd_fds["pids"][cur] = _socket_inodes(cur, proc)
        for ino in inodes:
            owners.setdefault(ino, cur)
    if not owners:
        return None
    reused = False
    if socks is None:
        # el volcado tiene que ser de DESPUÉS de este exec (si no, una orden que llegó después del volcado anterior no
        # se vería): solo se reutiliza dentro de una tanda de avisos (50 ms)
        if mono - _cmd_socks["at"] > CMD_DUMP_REUSE_S or _cmd_socks["socks"] is None:
            _cmd_socks.update(at=mono, socks=dump_tcp(outbound_only=True) or [])
        else:
            reused = True
        socks = _cmd_socks["socks"]
    hit = _note_arrivals(socks, owners, base, now, proc)
    if hit is None and reused:
        # el volcado de la tanda se hizo para otro exec de esos mismos milisegundos: lo que le llegó a ESTE pudo llegar
        # justo después. Sin nada en él, se vuelve a mirar el núcleo una vez
        _cmd_socks.update(at=time.monotonic(), socks=dump_tcp(outbound_only=True) or [])
        hit = _note_arrivals(_cmd_socks["socks"], owners, base, now, proc)
    return hit


def _unpackaged_path(path: str, packaged=None) -> bool | None:
    """¿Un fichero que no es de un paquete (borrado, escribible por otros que root, o de nadie)? None si no se sabe."""
    if not path or path.endswith(" (deleted)"):
        return True
    try:
        st, sd = os.stat(path), os.stat(os.path.dirname(path) or "/")
    except OSError:
        return True
    if st.st_uid != 0 or st.st_mode & 0o022 or (sd.st_mode & 0o002 and not sd.st_mode & 0o1000):
        return True
    try:
        return not (packaged or _packaged_strict)(path)
    except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: no se sabe
        return None


def _foreign_program(pid: int, exe: str, proc: str = "/proc") -> bool | None:
    """Revisión (ronda 3): ¿el dueño del socket corre algo que no es de un paquete? Su programa (borrado, en una ruta
    escribible, de nadie) o, si es un intérprete, su script (o código en la línea de órdenes: -c, -e)."""
    from arx.modules import exeid
    hit = _unpackaged_path(exe)
    if hit or exeid.another(pid, exe, proc):
        return True
    if not _CMD_RE.match(os.path.basename(exe)):
        return hit
    try:
        with open(f"{proc}/{pid}/cmdline", "rb") as f:
            argv = [x.decode("utf-8", "replace") for x in f.read(8192).split(b"\0") if x]
    except OSError:
        return None
    for arg in argv[1:8]:
        if arg in ("-c", "-e", "-E", "--eval", "-r"):
            return True   # código en la propia orden: de ningún paquete
        if arg.startswith("-"):
            continue
        script = arg if arg.startswith("/") else os.path.join(_readlink(f"{proc}/{pid}/cwd") or "/", arg)
        return _unpackaged_path(os.path.normpath(script))
    return hit


def _readlink(path: str) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def _packaged_strict(path: str) -> bool:
    from arx.modules import provenance
    return bool(provenance.package_of(path))


def _unit_name(pid: int, proc: str = "/proc") -> str | None:
    """La unidad de systemd (un servicio del sistema) del proceso, o None."""
    try:
        with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
            line = next((ln for ln in textlines(fh.read(4096)) if ln.startswith("0::")), "")
    except OSError:
        return None
    m = re.search(r"(?:^|/)system\.slice/(?:[^/]+\.slice/)?([A-Za-z0-9@_.:\\-]{1,200}\.service)(?:/|$)", line[3:])
    return m.group(1) if m else None


def _sealed_at() -> float | None:
    try:
        from arx.modules import baseline
        base = baseline.load() or {}
        at = (base.get("meta") or {}).get("sealed_at")
        from datetime import datetime
        return datetime.fromisoformat(str(at).replace("Z", "+00:00")).timestamp() if at else None
    except Exception:  # noqa: BLE001
        return None


def command_findings(learning: bool, known=(), now: float | None = None, sealed_at=None,
                     packaged=None) -> tuple[list[dict], list[str]]:
    """(hallazgos, lo que se aprende): órdenes que llegaron CMD_MIN veces y algo más del destino. Revisión (ronda 2): un
    agente de gestión (SSM, Salt, runners de CI, Jenkins, Telegraf) también tiene una conexión que dura y recibe
    órdenes: eso solo da medio. Alto, una IP que nadie resolvió o de mala reputación. Ronda 3: lo alto NUNCA se aprende
    (un webshell dentro de php-fpm, unidad de antes y programa de paquete, envenenaba lo aprendido; lo legítimo, con
    arx accept); un dueño del socket que no es de un paquete (o un intérprete con un script que no lo es) da al menos
    medio y no se aprende en silencio; y «nuevo para la cuenta» se mide desde el sellado (la memoria de netnew)."""
    import pwd

    from arx.i18n import tr
    from arx.modules import beacon
    now = time.time() if now is None else now
    known = set(known or ())
    told = _state.setdefault("told_cmd", {})
    with _lock:
        for k in [k for k, e in _cmd.items() if now - e["last"] > CMD_KEEP_S]:
            _cmd.pop(k, None)
        snap = [(k, dict(e)) for k, e in _cmd.items() if e["n"] >= CMD_MIN]
        long_cookies = {c for f in _flows.values() for c, v in (f.get("c") or {}).items()
                        if now - v[2] >= LONG_MIN * 60}
    out, learn = [], []
    for (uid, exe, dst, port), e in snap:
        try:
            user = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ValueError):
            user = str(uid)
        unit = e.get("unit")
        item = f"{f'unit:{unit}' if unit else user}|{exe}|{dst}:{port}"
        if item in known or f"{user}|{exe}|{dst}:{port}" in known:
            continue
        literal = beacon._resolved(dst) is False and _dns_saw_opening(e.get("cookies"), now)
        bad = beacon._bad_reputation(dst)
        lasting = any(c in long_cookies for c in e["cookies"])
        first = _first_seen(uid, dst, port, now)
        sealed = _sealed_at() if sealed_at is None else sealed_at
        new = first is not None and (first >= sealed if sealed else now - first < CMD_NEW_S)
        unpackaged = e.get("unpackaged")
        if unpackaged is None:   # no se pudo ver al anotarlo: por su ruta (o lo que diga quien llama)
            unpackaged = (not packaged(exe)) if packaged else _unpackaged_path(exe)
        unpackaged = bool(unpackaged)
        if not (literal or bad or lasting or new or unpackaged):
            continue
        high = literal or bad
        if learning and not high and not unpackaged:
            learn.append(item)
            continue
        if item in told and 0 <= now - told[item] < beacon.TELL_EVERY_S:
            continue
        told[item] = now
        why = [x for x, on in ((tr("an address nobody looked up by DNS"), literal),
                               (tr("an address with a bad reputation"), bad),
                               (tr("a connection that stays open"), lasting),
                               (tr("a destination new for this account"), new),
                               (tr("a program (or script) that no package installed"), unpackaged)) if on]
        out.append({
            "sev": "high" if high else "med", "kind": "c2_command", "set": CMD_SET, "item": item,
            "detail": tr("{exe} (account {user}) received data from {ip}:{port} and, within {s} s, started {shells} "
                         "({n} times): {why}", exe=exe, user=user, ip=dst, port=port, s=CMD_RECV_MS // 1000,
                         shells=", ".join(e["shells"]), n=e["n"], why="; ".join(why)),
            "why": tr("a command that arrives and a shell right after is how an implant works, whatever its rhythm. A "
                      "remote management agent does the same: if it is yours, arx accept"),
            "target": {"user": user, "uid": uid, "exe": exe, "pid": e.get("pid"), "ip": dst, "port": port,
                       "count": e["n"], "shells": e["shells"], "literal": literal, "persistent": lasting,
                       "new": new, "unpackaged": unpackaged, **({"unit": unit} if unit else {}),
                       **({"bad_reputation": True} if bad else {})},
            "fp_key": f"c2_command|{item}"})
    return out, sorted(set(learn))


def _first_seen(uid, dst, port, now):
    try:
        from arx.modules import netnew
        return netnew.first_seen(int(uid), dst, int(port), now)
    except Exception:  # noqa: BLE001
        return None

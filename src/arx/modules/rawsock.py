"""Arx · rawsock — quién tiene abierto un socket que manda y lee paquetes por su cuenta (0.1.3).

Lo que sale por un socket de paquete (`AF_PACKET`) o por uno crudo (`SOCK_RAW`) lo escribe entero el programa: no abre una conexión
que contar, y el de paquete ni siquiera pasa por el firewall. Hacen falta privilegios, y pocos servicios los usan. Aquí se mira
quién tiene uno:

  · cada minuto, las tablas que el núcleo da de cada espacio de red (`/proc/net/packet`, `raw`, `raw6`), en el host y en los
    contenedores. Lo normal es que estén vacías o con lo de siempre, y entonces es leer tres ficheros;
  · de un socket que no estaba, qué proceso lo tiene y en qué servicio o contenedor corre. Si nadie lo tiene, se busca otra vez, cada
    vez con más espera, y si sigue sin dueño también se dice;
  · lo de la primera semana, y lo que hay mientras se aprende, es lo normal. Después avisa en medio, sin acción.

Quien administra captura tráfico para mirar un problema: lo de una sesión no se dice mientras alguien está con ello. Sí cuando el
programa se quedó solo (sin terminal y sin nadie de su sesión por encima) o lleva LONG_S abierto. Los de ICMP (un `ping`, un
monitor) no cuentan, ni los servicios que llevan la red de este host, comprobados contra su paquete (`netroles`)."""
from __future__ import annotations

import ctypes
import errno
import os
import re
import socket
import struct
import threading
import time

from arx.i18n import tr
from arx.redact import printable
from arx.textio import textlines

SET = "raw_sockets"
PINGS = frozenset((1, 58))
FILES = ("packet", "raw", "raw6")
TABLE_MAX = 1 << 20
KNOWN_MAX = 4096
NOBODY = "nobody"             # un socket que ningún proceso enseña como suyo
LOOKS = 5                     # las veces que se busca antes de decirlo: al verlo y al cabo de 1, 3, 7 y 15 min
AGAIN_MAX_S = 3600
ALONE_S = 300                 # solo durante este tiempo: cerrar una sesión tarda un momento en llevarse lo suyo
LONG_S = 12 * 3600
DOUBT_S = 1800                # el tiempo sin poder comprobar de quién es el programa de un servicio de la red antes de decirlo
DUMP_MAX = 1 << 24            # lo más que se lee de un volcado de sock_diag
LISTENS = frozenset(("socket_filter", "sk_lookup", "sk_skb"))
FILTER_LOOKS = 2              # abrir el socket y ponerle el filtro son dos pasos: se mira al verlo y otra vez al minuto
BPF_LOOKS = 3
REREAD_S = 900                 # cada cuánto se relee lo ya mirado: a un socket abierto se le puede cambiar el filtro
ANY = -1                      # el número con que un programa marca sus pings puede ser cualquiera
SHOWN = 4
SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/nix/store/")
ETH = 14
WAYS = 16                     # caminos distintos que se siguen por instrucción de un filtro
VLANS = (0x8100, 0x88A8, 0x9100)
WITHIN = (0x8847, 0x8848, 0x8863, 0x8864)         # MPLS y PPPoE: el paquete IP va dentro
MSH = 0xB1                    # ldxb 4*([k]&0xf): el tamaño de la cabecera IPv4 que empieza en k
ETHERTYPES = frozenset((
    0x0800, 0x0806, 0x0842, 0x22EA, 0x22F0, 0x22F3, 0x4305, 0x6002, 0x6003, 0x6004, 0x6558, 0x8035, 0x809B, 0x80F3, 0x8100, 0x8102, 0x8137, 0x86DD,
    0x8808, 0x8809, 0x880B, 0x8847, 0x8848, 0x8863, 0x8864, 0x887B, 0x888E, 0x8892, 0x8899, 0x88A2, 0x88A4, 0x88A8, 0x88AB, 0x88B8, 0x88B9, 0x88BA,
    0x88BF, 0x88C7, 0x88CA, 0x88CC, 0x88CD, 0x88DC, 0x88E1, 0x88E3, 0x88E5, 0x88E7, 0x88F5, 0x88F6, 0x88F7, 0x88F8, 0x88FB, 0x8902, 0x8906, 0x8912,
    0x8914, 0x8915, 0x891D, 0x892D, 0x892F, 0x893A, 0x894F, 0x9000, 0x9100, 0x9200))
# valores que un filtro busca en la carga porque son del protocolo: máscaras y tamaños, puertos, TLS, DHCP, STUN, Tailscale y los verbos de HTTP
COMMON = frozenset((
    0x1FFF, 0x3FFF, 0x2000, 0x4000, 0x8000, 0xC000, 0xF000, 0x05DC, 546, 547, 514, 520, 1812, 1813, 1900, 1985, 3478, 3784, 4789, 5353,
    0x0301, 0x0302, 0x0303, 0x0304, 0x1603, 0x1601, 0x160301, 0x160303, 0x63825363, 0x2112A442, 0x5453F09F, 0x92AC,
    *(int.from_bytes(w, "big") for w in (b"GET ", b"POST", b"HTTP", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"CONN", b"PATC", b"SSH-", b"SIP/", b"INVI",
                                         b"REGI", b"NOTI", b"M-SE", b"PRI ", b"HT", b"GE", b"PO", b"SS"))))
LOCAL_ETH = (0x88B5, 0x88B6)  # los tipos reservados para que cada uno haga pruebas con el suyo; los asignados van casi todos de 0x8000 a 0x9FFF
VXLAN = frozenset((4789, 4790, 8472))
ECHO = frozenset((0, 8, 128, 129))
DHCP = bytes.fromhex("638253633501")          # dónde acaba lo fijo de DHCP (byte 236) y empieza la opción con el tipo de mensaje
# lo que dice cada protocolo en un sitio fijo de su carga, si el filtro mira también su puerto: (puertos, byte, qué puede haber desde ahí)
FIELDS = tuple((frozenset(ports), at, re.compile(what, re.S)) for ports, at, what in (
    (VXLAN, 0, rb"\x08\0(\0\0)?"), (VXLAN | {6081}, 4, rb"...\0"), ((6081,), 0, rb"[\0-\x3f][\0\x40\x80](\x65\x58|\x08\0|\x86\xdd)"), ((6081,), 2, rb"\x65\x58"),
    ((27017, 27018, 27019), 12, rb"\0\0\x07[\xd1-\xdd]|[\xd1-\xdd]\x07\0\0"),
    ((6379, 16379, 26379), 0, rb"[*$]\d{1,3}(\r\n?.?)?|\+(OK|PO)(\r\n|NG)?|-ERR"),
    ((5432, 6432), 4, rb"\0\x03\0[\0-\x02]|\x04\xd2\x16[\x2e-\x30]"),
    ((139, 445), 4, rb"[\xfe\xff]SMB|[\xfe\xff]S"), ((102, 3389), 0, rb"\x03\0(\0.)?"), ((51820,), 0, rb"[\x01-\x04]\0\0\0"), ((5672,), 0, rb"AMQP|AM"),
    ((25, 465, 587, 2525), 0, rb"EHLO|HELO|MAIL|RCPT|DATA|QUIT|RSET|STAR|AUTH|[245]\d\d[ -]|EH|HE"),
    ((21, 110, 119, 143), 0, rb"USER|PASS|RETR|STOR|LIST|QUIT|PASV|EPSV|PORT|DELE|STAT|[1-5]\d\d[ -]|\+OK |-ERR|\* OK"),
    ((11211,), 0, rb"[gs]et |gets|add |incr|decr|stat|dele|VALU|STOR|END\r"),
    ((5060, 5061), 0, rb"ACK |BYE |CANC|SUBS|MESS|UPDA|PUBL|REFE|PRAC|INFO"),
    ((443, 3391, 4433, 5684), 1, rb"\xfe[\xfd\xff]"), ((53, 5353, 5355), 2, rb"[\x01\x80-\x87][\0-\x3f\x80-\xbf]")))
_lock = threading.Lock()
# lo que hay; {inodo: de quién es}; {inodo: (veces, cuándo toca otra)}; {servicio sin comprobar: desde cuándo}; {inodo: qué busca su
# filtro}; {id: el programa eBPF y de quién es}
_state: dict = {"now": None, "of": {}, "lost": {}, "doubt": {}, "filter": {}, "bpf": {}, "unsure": {}, "pings": {}, "reread": None}


def reset() -> None:
    with _lock:
        _state.update(now=None, of={}, lost={}, doubt={}, filter={}, bpf={}, unsure={}, pings={}, reread=None)


# ── lo que da el núcleo ──────────────────────────────────────────────────────
def table(pid="self", proc: str = "/proc", pings: dict | None = None) -> dict[int, str]:
    """{inodo: qué es} de los sockets de este tipo en el espacio de red de ese proceso. Los de ICMP, aparte: en `pings`."""
    out: dict[int, str] = {}
    for name in FILES:
        try:
            with open(f"{proc}/{pid}/net/{name}", encoding="ascii", errors="replace", newline="\n") as f:
                lines = textlines(f.read(TABLE_MAX))[1:]
        except OSError:                              # sin IPv6, o el proceso se fue
            continue
        for ln in lines:
            p = ln.split()
            try:
                if name == "packet":
                    out[int(p[8])] = "packet"
                else:
                    proto = int(p[1].rpartition(":")[2], 16)
                    if proto not in PINGS:
                        out[int(p[9])] = f"raw {proto}"
                    elif pings is not None:
                        pings[int(p[9])] = f"icmp {proto}"
            except (IndexError, ValueError):
                continue
    return out


# ── qué busca su filtro ──────────────────────────────────────────────────────
def _nl_packets() -> list[bytes]:
    """Los mensajes de sock_diag de los sockets de paquete de este espacio de red, con su filtro."""
    out: list[bytes] = []
    req = struct.pack("=BBHIIII", socket.AF_PACKET, 0, 0, 0, 0x1 | 0x20, 0, 0)                   # PACKET_SHOW_INFO | PACKET_SHOW_FILTER
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 4) as nl:                           # NETLINK_SOCK_DIAG
        nl.settimeout(2.0)
        nl.send(struct.pack("=IHHII", 16 + len(req), 20, 0x1 | 0x300, 1, 0) + req)               # SOCK_DIAG_BY_FAMILY, volcado
        got = 0
        while got < DUMP_MAX:
            data = nl.recv(1 << 18)
            got, pos = got + len(data), 0
            while pos + 16 <= len(data):
                ln, typ = struct.unpack_from("=IH", data, pos)
                if typ == 2:                                                                     # NLMSG_ERROR: este núcleo no lo da
                    raise OSError(-struct.unpack_from("=i", data, pos + 16)[0], "sock_diag")
                if typ == 3 or ln < 16:
                    return out
                out.append(data[pos + 16:pos + ln])
                pos += (ln + 3) & ~3
    raise OSError(0, "sock_diag")


def packet_filters() -> dict[int, dict]:
    """{inodo: {"type", "proto", "link", "filter"}} de los sockets de paquete de este espacio de red. `filter` es la lista de instrucciones,
    [] si el núcleo no enseña ninguna (no hay, o es eBPF) y None si no deja leerla."""
    out: dict[int, dict] = {}
    for m in _nl_packets():
        if len(m) < 16:
            continue
        _family, kind, proto, inode = struct.unpack_from("=BBHI", m, 0)
        e: dict = {"type": kind, "proto": proto, "link": 0, "filter": []}
        pos = 16
        while pos + 4 <= len(m):
            ln, typ = struct.unpack_from("=HH", m, pos)
            if ln < 4:
                break
            body = m[pos + 4:pos + ln]
            if typ == 0 and len(body) >= 4:                                                      # PACKET_DIAG_INFO: su interfaz
                e["link"] = _link(struct.unpack_from("=I", body, 0)[0])
            elif typ == 7:                                                                       # PACKET_DIAG_FILTER; vacío, sin permiso
                e["filter"] = [struct.unpack_from("=HBBI", body, i) for i in range(0, len(body) - 7, 8)] or None
            pos += (ln + 3) & ~3
        out[inode] = e
    return out


def _link(index: int) -> int:
    """Los bytes que lleva delante del paquete lo que se lee de esa interfaz; sin una concreta, los de Ethernet."""
    if not index:
        return ETH
    try:
        with open(f"/sys/class/net/{socket.if_indextoname(index)}/type", encoding="ascii", newline="\n") as f:
            return ETH if int(f.read()) in (1, 772) else 0
    except (OSError, ValueError):
        return ETH


def _sockets_of(pid: int, proc: str = "/proc") -> dict[int, int]:
    """{inodo: descriptor} de los sockets que tiene abiertos ese proceso."""
    out: dict[int, int] = {}
    try:
        names = os.listdir(f"{proc}/{pid}/fd")
    except OSError:
        return out
    for fd in names:
        try:
            to = os.readlink(f"{proc}/{pid}/fd/{fd}")
            if to.startswith("socket:["):
                out[int(to[8:-1])] = int(fd)
        except (OSError, ValueError):
            continue
    return out


def _borrowed(pid: int, inode: int, fds: dict | None = None) -> int | None:
    """Una copia del descriptor con el que ese proceso tiene el socket; None si no se pudo. `fds`: {proceso: sus sockets}, lo ya leído en
    esta pasada; la copia se comprueba siempre."""
    from arx.modules import peerid
    fds = {} if fds is None else fds
    if pid not in fds:
        fds[pid] = _sockets_of(pid)
    if inode not in fds[pid]:
        return None
    try:
        pidfd = os.pidfd_open(pid)
    except (OSError, AttributeError):
        return None
    try:
        mine = peerid._getfd(pidfd, fds[pid][inode])
        if peerid._readlink_fd("self", mine) == f"socket:[{inode}]":
            return mine
        os.close(mine)
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        os.close(pidfd)
    return None


def _own_filter(pid: int, inode: int, fds: dict | None = None) -> dict | None:
    """Lo mismo que `packet_filters`, preguntado al propio socket: vale también para uno crudo, y dice si el filtro es eBPF."""
    fd = _borrowed(pid, inode, fds)
    if fd is None:
        return None
    try:
        with socket.socket(fileno=fd) as s:
            code = (ctypes.c_uint64 * 4096)()
            n = ctypes.c_uint32(4096)                                                            # en instrucciones, no en bytes
            if ctypes.CDLL(None, use_errno=True).getsockopt(s.fileno(), socket.SOL_SOCKET, 26, code, ctypes.byref(n)):
                if ctypes.get_errno() == errno.EACCES:                                           # lo hay y no es clásico
                    return {"type": s.type, "ebpf": True}
                return None
            flt = [struct.unpack_from("=HBBI", code, i * 8) for i in range(min(n.value, 4096))]
            # de uno crudo se lee desde la cabecera IP, y en IPv6 desde lo que va detrás de ella
            return {"type": s.type, "family": s.family, "filter": flt}
    except (OSError, ValueError, AttributeError):
        return None


def _where(rel: int, size: int, eth, proto, upper: bool = False) -> tuple[str, int]:
    """Qué hay en ese sitio del paquete: («link», «eth», «ver», «proto», «head», «port», «type» (de ICMP), «doff» (lo que mide la cabecera
    TCP), «id» o «load», y el byte de la carga). `eth`: el tipo que
    el filtro ya comprobó, -1 si lo miró y no es ninguno de los que probó, None si no lo ha mirado."""
    if not upper:
        if rel < 0:
            return ("eth" if rel == -2 and size == 2 else "link"), 0
        if eth in (0x0806, 0x8035):
            return ("load", rel - 28) if rel >= 28 else ("head", 0)
        if eth not in (None, -1, 0x0800, 0x86DD):                # lo que lleva otro paquete dentro (MPLS, PPPoE), hasta pasada su dirección
            least = 48 if eth in WITHIN else 0
            return ("load", rel - least) if size == 4 and rel >= least else ("head", 0)
        if rel == 0 and size == 1:
            return "ver", 0
        if rel == (6 if eth == 0x86DD else 9) and size == 1:
            return "proto", 0
        if eth in (None, -1):                                    # sin saber si es IPv4 o IPv6: pasado UDP sobre IPv6; si ni lo mira, sobre IPv4
            least = 28 if size == 4 and eth is None else 48
            return ("load", rel - least) if rel >= least else ("head", 0)
        if eth == 0x0800 and rel == 4 and size == 2:
            return "id", 0
        rel -= 40 if eth == 0x86DD else 20
        if rel < 0:
            return "head", 0
    if proto in (1, 58):
        return ("load", rel - 8) if rel >= 8 else ("id" if rel >= 4 else "type" if rel == 0 and size < 4 else "head", rel)
    if rel in (0, 2) and size == 2:
        return "port", 0
    if proto in (6, None) and rel == 12 and size == 1:
        return "doff", 0
    if proto == 6:
        return ("load", rel - 20) if rel >= 20 else ("head" if rel < 4 or rel in (12, 13) or size == 1 else "id", 0)
    if proto is None and rel in (12, 13):                        # si es TCP, las marcas
        return "head", 0
    return ("load", rel - 8) if rel >= 8 else ("head", 0)


def _undo(k: int, ops: tuple) -> int:
    """El valor del paquete que, pasado por esas cuentas, da `k`."""
    for op, by in reversed(ops):
        if op == 0xA0:
            k ^= by
        elif op == 0x00:
            k -= by
        elif op == 0x10:
            k += by
        elif op == 0x60:
            k >>= by & 31
        elif op == 0x70:
            k <<= by & 31
    return k & 0xFFFFFFFF


def _mix(a, b):
    """Lo que puede haber en un registro al que se llega por dos sitios, o al juntar dos valores."""
    if a == b:
        return a
    return ("mix", any(v is not None and (v[0] == "at" and v[1] == "load" or v[0] == "mix" and v[1]) for v in (a, b)))


def _index(v):
    """El registro índice: («ihl», n) es la longitud de la cabecera IP más n, también cuando el filtro la calcula paso a paso."""
    if v is not None and v[0] == "at" and v[1] == "ver" and v[4][:2] == ((0x50, 0xF), (0x60, 2)) and all(op == 0 for op, _by in v[4][2:]):
        return "ihl", sum(by for _op, by in v[4][2:])
    return v


def _past_tcp(v) -> int | None:
    """Lo que ese registro añade a lo que miden la cabecera IP y la de TCP; None si no es eso."""
    if v is None or v[:2] != ("at", "doff"):
        return None
    n = next((i for i, (op, _by) in enumerate(v[4]) if op == 0), len(v[4]))
    if v[4][:n] not in (((0x50, 0xF0), (0x70, 2)), ((0x70, 2),), ((0x70, 2), (0x50, 0x3C))) or any(op for op, _by in v[4][n:]):
        return None
    return sum(by for _op, by in v[4][n:])


def looks_for(flt: list, link: int = ETH, eth: int | None = None, proto: int | None = None, upper: bool = False, own: int | None = None) -> list[int]:
    """Los valores fijos que ese filtro clásico exige en la carga del paquete, o en un campo que cada emisor pone a su aire, y que no son
    de un protocolo conocido. Se siguen los registros hacia delante (un filtro clásico no salta hacia atrás). `own`: el número con el que un
    programa marca sus propios pings."""
    base = next((k for code, _t, _f, k in flt if code == MSH and k <= 22 and k - link not in (4, 8)), link)          # +4 y +8: VLAN, MPLS o PPPoE
    states: dict[int, list] = {0: [(("k", 0), ("k", 0), {}, eth, proto, base, None)]}           # cada camino por el que se llega, por separado
    found: list[tuple[str, int, int, int]] = []                                                 # (qué es, byte de la carga, tamaño, valor)

    def flow(pc: int, *new) -> None:
        if pc >= len(flt):
            return
        old = states.setdefault(pc, [])
        if new in old:
            return
        old.append(new)
        if len(old) > WAYS:                                                                      # demasiados: lo que tengan en común
            a, x, mem, eth, proto, base, inner = old[0]
            for a2, x2, mem2, eth2, proto2, base2, inner2 in old[1:]:
                a, x, mem = _mix(a, a2), _mix(x, x2), {i: _mix(mem.get(i), mem2.get(i)) for i in {*mem, *mem2}}
                eth, proto = eth if eth == eth2 else -1, proto if proto == proto2 else None
                base, inner = min(base, base2), inner if inner == inner2 else None
            old[:] = [(a, x, mem, eth, proto, base, inner)]

    def compared(v, k: int, op: int) -> None:
        if v is None or v[0] in ("k", "ihl"):
            return
        if v[0] == "mix":
            if v[1]:
                found.append(("load", -1, 4, k))
            return
        _at, what, off, size, ops = v
        what = "load" if what == "var" else what
        mask = next((by for o, by in reversed(ops) if o == 0x50), 0xFFFFFFFF)
        size = 1 if mask <= 0xFF else size
        if op == 0x10:
            found.append((what, off, size, _undo(k, ops)))
            return
        found.append((what, off, size, _undo(0, ops)))                                           # «menos K» y mirar si da cero
        if op != 0x40 and size == 4 and k > 0xFFFF:                                              # entre K y K
            found.append((what, off, size, _undo(k, ops)))

    def step(code: int, k: int, a, x, mem: dict, eth, proto, base: int, inner):
        """Lo que queda en los registros tras una instrucción que no salta."""
        cls, size, mode = code & 7, {0: 4, 8: 2, 16: 1}.get(code & 0x18, 4), code & 0xE0
        if cls in (0, 1):
            v = None
            if mode == 0:
                v = ("k", k)
            elif mode == 0x60:
                v = mem.get(k)
            elif cls == 1 and mode == 0xA0:
                v = ("ihl", base - k if eth in WITHIN and k > base else 0)                       # la del paquete de dentro
            elif cls == 0 and mode == 0x20:
                if k >= 0xFFFFF000:                                                              # lo que añade el núcleo: 0, el protocolo
                    v = ("at", "eth", 0, 2, ()) if k == 0xFFFFF000 else None
                else:
                    rel = k - 0xFFF00000 if k >= 0xFFF00000 else k - 0xFFE00000 - ETH if k >= 0xFFE00000 else k - base
                    v = ("at", *_where(rel, size, eth, proto, upper), size, ())
            elif cls == 0 and mode == 0x40:
                rel = k - 0xFFF00000 if k >= 0xFFF00000 else k - base
                if x is not None and x[0] == "ihl":
                    what, off = _where(rel + x[1], size, eth, proto, True)
                elif x is not None and x[0] == "k":
                    what, off = _where(rel + x[1], size, eth, proto, upper)
                elif inner is None:                                                              # detrás de una cabecera de tamaño variable
                    far = _past_tcp(x)                                                           # la de TCP: se sabe en qué byte de la carga cae
                    what, off = "var", -1 - k if far is None else rel + far
                else:                                                                            # el paquete que va dentro de otro
                    what, off = ("port", 0) if size == 2 and k < 4 else _where(k, size, inner, None)
                v = ("at", what, off, size, ())
            return (v, x, mem) if cls == 0 else (a, _index(v), mem)
        if cls in (2, 3):
            return a, x, {**mem, k: a if cls == 2 else x}
        if cls == 7:
            return (x, x, mem) if code & 0x80 else (a, _index(a), mem)
        op, by = code & 0xF0, x if code & 8 else ("k", k)
        if a is not None and by is not None and op == 0 and {a[0], by[0]} == {"ihl", "k"}:
            return ("ihl", a[1] + by[1]), x, mem
        if a is not None and a[0] == "at" and by is not None and by[0] == "k" and op in (0, 0x10, 0x50, 0x60, 0x70, 0xA0):
            a = (*a[:4], (*a[4], (op, by[1])))
        elif a is not None and a[0] == "k" and by is not None and by[0] == "at" and op in (0, 0xA0):
            a = (*by[:4], (*by[4], (op, a[1])))
        elif op == 0 and a is not None and by is not None and a[:2] == ("at", "doff") and by[0] == "ihl":
            a = (*a[:4], (*a[4], (0, by[1])))
        elif a is not None and by is not None and a[0] == by[0] == "k":
            a = ("k", _alu(op, a[1], by[1]))
        else:
            a = _mix(a, by) if a != by else ("mix", False)
        return a, x, mem

    def jump(pc: int, code: int, jt: int, jf: int, k: int, a, x, mem: dict, eth, proto, base: int, inner) -> None:
        op, by, v = code & 0xF0, x if code & 8 else ("k", k), a
        if op == 0:
            flow(pc + 1 + k, a, x, mem, eth, proto, base, inner)
            return
        if v is not None and v[0] == "k":
            v, by = by, v
        yes, no = (eth, proto, base, inner), (eth, proto, base, inner)
        if by is not None and by[0] == "k":
            compared(v, by[1], op)
            if v is not None and v[0] == "at" and v[1] in ("eth", "ver"):
                no = (-1 if eth is None else eth, *no[1:])
                if op != 0x10:
                    yes = no
                elif v[1] == "ver":
                    yes = ({4: 0x0800, 6: 0x86DD}.get(_undo(by[1], v[4]) >> 4, no[0]), *yes[1:])
                elif by[1] in VLANS:                                                             # la etiqueta corre lo demás cuatro bytes
                    yes = (-1, proto, base + 4, inner)
                else:
                    yes = (by[1], *yes[1:])
            elif op == 0x10 and v is not None and v[0] == "at" and v[1] == "proto":
                yes = (eth, by[1], base, inner)
            elif op == 0x10 and v is not None and v[0] == "at" and v[1] in ("var", "load") and v[3] == 2 and by[1] in (0x0800, 0x86DD, 0x0806, 0x8035):
                yes = (*yes[:3], by[1])
        flow(pc + 1 + jt, a, x, mem, *yes)
        flow(pc + 1 + jf, a, x, mem, *no)

    for pc, (code, jt, jf, k) in enumerate(flt):
        for a, x, mem, *rest in states.pop(pc, ()):
            if code & 7 == 5:
                jump(pc, code, jt, jf, k, a, x, mem, *rest)
            elif code & 7 != 6:
                flow(pc + 1, *step(code, k, a, x, mem, *rest), *rest)
    return _odd(found, own)


def _alu(op: int, a: int, b: int) -> int:
    return {0: a + b, 0x10: a - b, 0x20: a * b, 0x30: a // b if b else 0, 0x40: a | b, 0x50: a & b, 0x60: a << (b & 31), 0x70: a >> (b & 31),
            0x80: -a, 0x90: a % b if b else 0, 0xA0: a ^ b}.get(op, 0) & 0xFFFFFFFF


def odd_values(values) -> list[int]:
    """De los valores con los que compara un programa eBPF, los que no son de un protocolo, en ningún orden de bytes, ni un código de error."""
    skip = COMMON | ETHERTYPES | {0x7F000001}
    return sorted(k for k in values if 0xFFFF < k < 0xFFFFF000 and not {k, int.from_bytes(k.to_bytes(4, "little"), "big")} & skip)


def _of_a_field(off: int, size: int, k: int, ports: set[int]) -> bool:
    """¿Es ese valor, en ese byte de la carga, uno de los que pone ahí un protocolo conocido? El de DHCP vale sin su puerto: dice cuál es."""
    try:
        raw = k.to_bytes(size, "big")
    except OverflowError:
        return False
    if off >= 236 and size > 1 and off + size <= 243:
        fixed, kind = raw[:242 - off], raw[242 - off:]
        if fixed == DHCP[off - 236:off - 236 + size] and all(1 <= t <= 18 for t in kind):
            return True
    if off >= 240 and ports & {67, 68} and re.fullmatch(rb"\x35\x01([\x01-\x12].?)?", raw, re.S):    # detrás de otras opciones
        return True
    return any(at == off and ports & its and what.fullmatch(raw) for its, at, what in FIELDS)


def _odd(found: list, own: int | None) -> list[int]:
    ports = {k for what, _off, _size, k in found if what == "port"}
    loads = {(off, size, k) for what, off, size, k in found if what == "load"}
    if (0, 4, 0x08000000) in loads:                                                              # la marca de VXLAN, en el puerto que sea
        ports |= VXLAN
    dhcp = any(236 <= off < 240 and _of_a_field(off, size, k, ports) for off, size, k in loads)        # el número de su petición y su dirección
    echo = any(what == "type" and (k if size == 1 else k >> 8) in ECHO for what, _off, size, k in found)
    out, loose = set(), {}
    for what, off, size, k in found:
        if what == "id" and (off, size) == (4, 2) and (own == ANY or echo) or what == "load" and (dhcp and 4 <= off < 44 or _of_a_field(off, size, k, ports)):
            continue
        if what == "eth":
            if 0x600 <= k <= 0xFFFF and k not in ETHERTYPES and (k in LOCAL_ETH or not 0x8000 <= k < 0xA000):
                out.add(k)
        elif what in ("load", "id") and k not in COMMON and k not in ETHERTYPES:
            if size == 1:
                if what == "load" and 0x1F < k < 0xFF:
                    loose[off] = k
            elif 0xFF < k < 0xFFFFFFFF and k != own and not (size == 2 and k >= 0xFFFF):
                out.add(k)
    return sorted(out | (set(loose.values()) if len(loose) > 1 else set()))


def _cgroup(pid: int, proc: str) -> str:
    with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
        return f.read(4096).strip().rpartition("::")[2].strip("/")


def _stat(pid: int, proc: str) -> tuple[int, int, float]:
    """(su padre, su terminal, segundos desde el arranque del sistema en que nació)."""
    with open(f"{proc}/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
        p = f.read(4096).rpartition(")")[2].split()
    return int(p[1]), int(p[4]), int(p[19]) / (os.sysconf("SC_CLK_TCK") or 100)


def _owner(pid: int, proc: str = "/proc") -> dict | None:
    from arx.modules import imds, netcover
    try:
        path = _cgroup(pid, proc)
        with open(f"{proc}/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            comm = f.read(64).strip()
        uid, born = os.stat(f"{proc}/{pid}").st_uid, _stat(pid, proc)[2]
    except (OSError, ValueError, IndexError):
        return None
    try:
        exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        exe = comm
    who, label = imds.principal({"uid": uid, "via": "host"}, path, netcover.image_of)
    return {"who": who, "label": label, "program": comm, "pid": pid, "exe": exe, "path": path, "born": born, "alone": None, "uid": uid}


def _alone(pid: int, path: str, proc: str = "/proc") -> bool:
    """¿Se quedó solo? Sin terminal, y por encima solo procesos de su sesión hasta el primero del sistema: quien lo lanzó ya no está."""
    try:
        for up in range(64):
            parent, tty, _born = _stat(pid, proc)
            if not up and tty:
                return False
            if parent <= 1:
                return True
            if _cgroup(parent, proc) != path:        # quien la abrió (el servidor SSH, un gestor de sesiones) sigue ahí
                return False
            pid = parent
    except (OSError, ValueError, IndexError):
        return False
    return False


def _gone(of: dict, proc: str = "/proc") -> bool:
    """¿Terminó el proceso que lo tenía? Quien se hace demonio abre, se bifurca y termina: el socket es ahora de su hijo."""
    try:
        return _stat(of["pid"], proc)[2] != of["born"]
    except (OSError, ValueError, IndexError):
        return True


def _by_hand(who: str) -> bool:
    return who.startswith(("session:", "uid:"))


def scan(now: float | None = None) -> None:
    """Los sockets de ahora, del host y de los contenedores con su red, y de quién es cada uno que no estaba."""
    from arx.modules import flowwatch
    at = time.monotonic() if now is None else now
    pings: dict[int, str] = {}
    here = table(pings=pings)
    here.update(pings)                               # hacer ping es lo normal: de estos solo cuenta lo que busca su filtro
    where = dict.fromkeys(here)                      # {inodo: un proceso de su espacio de red}, None en el del host
    for pid in flowwatch.spaces().values():
        its = table(pid, pings=(also := {}))
        its.update(also)
        where.update((i, pid) for i in its if i not in here)
        here.update(its)
    known, lost = _state["of"], _state["lost"]
    with _lock:
        for i in [i for i, of in known.items() if i not in here or _gone(of)]:
            known.pop(i)
    asked = {i for i in here if i not in known and at >= lost.get(i, (0, at))[1]}
    owners = flowwatch._owner_pids(asked) if asked else {}
    with _lock:
        for i in [i for i in lost if i not in here]:
            lost.pop(i)
        for i in asked:
            of = _owner(owners[i]) if i in owners else None
            if of is not None and len(known) < KNOWN_MAX:
                lost.pop(i, None)
                known[i] = of
            elif of is not None:
                lost[i] = (0, at + AGAIN_MAX_S)
            elif i in lost or len(lost) < KNOWN_MAX:                      # se cierra enseguida, o va de camino de un proceso a otro
                n = lost.get(i, (0, at))[0] + 1
                lost[i] = (n, at + min(AGAIN_MAX_S, 60 * 2 ** (n - 1)) - 5)
        for of in known.values():
            if _by_hand(of["who"]):
                of["alone"] = (of["alone"] if of["alone"] is not None else at) if _alone(of["pid"], of["path"]) else None
        _state.update(now=here, at=at, pings=pings)
    _read_filters(here, where, at)
    _scan_bpf(at)


def _read_filters(here: dict[int, str], where: dict[int, int | None], at: float = 0.0) -> None:
    """Qué busca el filtro de cada socket que no estaba y, cada REREAD_S, el de todos. El volcado del núcleo, solo de los espacios de red con
    alguno por mirar. `n`: las veces seguidas que se pudo leer, o que no; sin saber de quién es no se le puede preguntar, y no cuenta."""
    from arx.modules import flowwatch
    done, known = _state["filter"], _state["of"]
    for i in [i for i in done if i not in here]:
        done.pop(i)
    was = _state["reread"]
    if slow := was is None or at - was >= REREAD_S:
        _state["reread"] = at
    due = [i for i in here if slow or i not in done or done[i]["n"] < (LOOKS if done[i]["unread"] else FILTER_LOOKS) and (i in known or not done[i]["blind"])]
    due = sorted(due, key=lambda i: done[i]["at"] if i in done else -1.0)[:KNOWN_MAX]       # los nuevos, y luego los que hace más que no se leen
    dumps: dict[int | None, dict] = {}
    for pid in {where[i] for i in due if here[i] == "packet"}:
        try:
            dumps[pid] = (packet_filters() if pid is None else flowwatch.in_netns(pid, packet_filters)) or {}
        except (OSError, struct.error, AttributeError):
            dumps[pid] = {}
    fds: dict[int, dict] = {}
    for i in due:
        e, own = dumps.get(where[i], {}).get(i) if here[i] == "packet" else None, None
        if (e is None or not e["filter"]) and i in known:                 # no se vio ninguno: se le pregunta al socket, que sabe si es eBPF
            own = _own_filter(known[i]["pid"], i, fds)
        got, blind = _verdict(here[i], e, own, known[i]["pid"] if i in known else 0), i not in known and not (e and e["filter"])
        n = done[i]["n"] if i in done and done[i]["unread"] == got["unread"] else 0
        done[i] = {"n": n if blind else n + 1, "at": at, "blind": blind, **got}


def _barred() -> bool:
    """¿Este núcleo no deja a nadie preguntarle a un socket ajeno, tampoco a root? Entonces no poder leerlo no dice nada de su programa."""
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope", encoding="ascii", newline="\n") as f:
            return f.read(8).strip() == "3"
    except (OSError, ValueError):
        return False


def _verdict(kind: str, e: dict | None, own: dict | None, pid: int) -> dict:
    """{"odd": los valores que pide y no son de un protocolo, "ebpf", "unread"}."""
    out = {"odd": [], "ebpf": bool(own and own.get("ebpf")), "unread": False}
    flt = e["filter"] if e and e["filter"] else own.get("filter") if own else None
    if out["ebpf"]:
        return out
    if flt is None:
        return {**out, "unread": True}
    if kind == "packet":
        link, proto = (e or {}).get("link", ETH), (e or {}).get("proto", 0)
        link = link if (e or own or {}).get("type") == socket.SOCK_RAW else 0
        got = looks_for(flt, link, proto if proto >= 0x600 else None, own=pid & 0xFFFF)
    else:
        six = (own or {}).get("family") == socket.AF_INET6
        got = looks_for(flt, 0, 0x86DD if six else 0x0800, int(kind.split()[1]), six, ANY if kind.startswith("icmp") else pid & 0xFFFF)
    return {**out, "odd": got}


# ── los programas eBPF que escuchan ──────────────────────────────────────────
def _scan_bpf(at: float) -> None:
    """Los programas que miran o reparten lo que llega (los que ya enumeró `rootcheck`) y de quién es cada uno: el proceso que lo tiene, o
    su enlace; si no, dónde está fijado. Los de XDP y de control de tráfico los juzga `nethooks`."""
    from arx.modules import rootcheck
    listed = {i: info for i, info in list(rootcheck._state["bpf_seen"].items()) if info.get("type") in LISTENS}
    mine = _state["bpf"]
    for i in [i for i in mine if i not in listed or mine[i]["of"] and _gone(mine[i]["of"])]:
        mine.pop(i)
    asked = [i for i in listed if i not in mine or not (mine[i]["of"] or mine[i]["pin"]) and at >= mine[i]["next"]]
    if not asked:
        return
    held, pins = rootcheck.bpf_held(links=True), rootcheck.bpf_pinned()
    for i in asked[:KNOWN_MAX]:
        n = mine[i]["n"] + 1 if i in mine else 1
        of = next((of for p in held.get(i, ()) if (of := _owner(p))), None)
        mine[i] = {"type": listed[i]["type"], "wants": listed[i].get("wants") or [] if listed[i]["type"] != "sk_lookup" else [], "of": of, "pin": pins.get(i), "n": n,
                   "next": at + min(AGAIN_MAX_S, 60 * 2 ** (n - 1)) - 5}


# ── lo que se dice ───────────────────────────────────────────────────────────
def _uptime() -> float:
    try:
        with open("/proc/uptime", encoding="ascii", newline="\n") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def _counts(of: dict, at: float) -> bool:
    who = of["who"]
    if _by_hand(who):
        return of["alone"] is not None and at - of["alone"] >= ALONE_S or _uptime() - of["born"] >= LONG_S
    return who.startswith(("unit:", "image:", "pod:", "container:", "cron:", "user-unit:"))


def _its_job(ofs: list[dict]) -> tuple[bool | None, dict]:
    """¿Es uno de los servicios que llevan la red de este host, en cada proceso que tiene uno? None si no se puede comprobar ahora. Y
    el proceso del que se habla: el primero que no lo es."""
    from arx.modules import netroles
    unit = netroles.named(ofs[0]["who"], netroles.NETWORK)
    if not unit:
        return False, ofs[0]
    got = [(netroles.verified(unit, of["pid"]), of) for of in ofs]
    return next((g for want in (False, None) for g in got if g[0] is want), (True, ofs[0]))


def findings(known, learning: bool = False, now: float | None = None, network=()) -> list[dict]:
    """Quién tiene un socket de estos y no lo tenía. `network`: los programas de red que ya son de este servidor (`nethooks`)."""
    from arx.modules import baseline, egressbook
    with _lock:
        if _state["now"] is None:
            return []
        at, here = _state.get("at") or 0.0, [(kind, _state["of"].get(i), _state["filter"].get(i)) for i, kind in _state["now"].items()]
        lost = sorted({_state["now"][i] for i, (n, _next) in _state["lost"].items() if n >= LOOKS and not _state["now"].get(i, "icmp").startswith("icmp")})
    by: dict[str, dict] = {}
    for kind, of, flt in here:
        if of is None or not _counts(of, at):
            continue
        # lo de una sesión va con su programa: aceptar uno no vale para lo que esa cuenta abra después
        name = f"{of['who']} {of['exe']}" if _by_hand(of["who"]) else of["who"]
        e = by.setdefault(name, {"kinds": set(), "by": {}, "odd": {}, "ebpf": False, "unread": False})
        e["kinds"].add(kind)
        e["by"].setdefault(of["pid"], of)
        if flt:
            e["odd"].update(dict.fromkeys(flt["odd"], of))
            e["ebpf"] |= flt["ebpf"]
            e["unread"] |= flt["unread"] and flt["n"] >= FILTER_LOOKS and not (_barred() and _as_shipped(of) is not False)
    mine, learn, out = set(known or ()), [], []
    settling = egressbook.settling("rawsock", time.time() if now is None else now)
    doubt, _state["doubt"] = _state["doubt"], {}
    for name, e in sorted(by.items()):
        fresh = sorted(item for k in e["kinds"] if not k.startswith("icmp") and (item := printable(f"{name} {k}")) not in mine)
        # lo que pide su filtro va aparte: que ya tuviera el socket, o que Arx acabe de llegar, no lo hace normal
        odd = [i] if e["odd"] and (i := printable(f"{name} packet filter")) not in mine else []
        unread = [i] if e["unread"] and not odd and (i := printable(f"{name} packet filter unread")) not in mine else []
        if not (fresh or odd or unread):
            continue
        job, of = _its_job(list(e["by"].values()))
        if odd and job is False:
            of = next(iter(e["odd"].values()))
        if job:
            continue
        if job is None:
            _state["doubt"][name] = doubt.get(name, at)
        # lo que alguien dejó corriendo y se fue no es lo de siempre de este servidor, por mucho que Arx acabe de llegar
        usual = learning or known is None or settling and not _by_hand(of["who"])
        if usual:
            learn += fresh + unread if job is False else []
            fresh = unread = []
        kinds = sorted(e["kinds"])
        if job is None:                                                   # se sabrá en la próxima; si no, también se dice
            if not usual and at - _state["doubt"][name] >= DOUBT_S and (item := printable(f"{name} unchecked")) not in mine:
                out.append({**_told([item], tr("{who} has a socket that writes its own packets ({kinds}), and it could not be checked that "
                                               "{program} is the program of its package", who=of["label"], kinds=", ".join(kinds),
                                               program=printable(of["program"])), _target(of, kinds)), "sev": "low"})
            continue
        if fresh or odd or unread:
            said = [tr("{who} has a socket that writes its own packets ({kinds}), opened by {program}", who=of["label"], kinds=", ".join(kinds),
                       program=printable(of["program"])), *_of_filter(e)]
            told = _told(fresh + odd + unread, ". ".join(said), _target(of, kinds))
            out.append({**told, "sev": "high" if odd else "med" if fresh else "low"})
    if lost and not learning and (fresh := [i for k in lost if (i := f"{NOBODY} {k}") not in mine]):
        out.append(_told(fresh, tr("there is an open socket that writes its own packets ({kinds}) and no process shows it as its own",
                                   kinds=", ".join(lost)), {"sockets": lost}))
    told, usual = _bpf_findings(mine, learning or known is None, time.time() if now is None else now, at, network)
    out, learn = out + told, learn + usual
    if known is None:
        baseline.adopt_items(SET, learn)             # aunque no haya nada: desde ahora lo que aparezca es nuevo
    elif learn:
        baseline.update_items(SET, learn)
    return out


def _of_filter(e: dict) -> list[str]:
    said = []
    if e["odd"]:
        said.append(tr("Its filter waits for packets that carry a fixed value of no known protocol ({values}): that is how a program is woken up "
                       "without opening a port", values=_hex(e["odd"])))
    if e["ebpf"]:
        said.append(tr("Its filter is an eBPF program, and what it looks for does not show"))
    if e["unread"]:
        said.append(tr("What its filter looks for could not be read"))
    return said


def _hex(values) -> str:
    return ", ".join(f"0x{k:x}" for k in sorted(values)[:SHOWN])


def loaded_by(ids) -> tuple[str, bool]:
    """De quién son esos programas eBPF («» si no lo enseña nadie), y si todos son de un servicio comprobado con su paquete."""
    from arx.modules import rootcheck
    held, said, sure = rootcheck.bpf_held(links=True), [], bool(ids)
    lone = [i for i in ids if i not in held]
    pins = rootcheck.bpf_pinned() if lone else {}
    for i in sorted(ids):
        ofs = [of for p in held.get(i, ())[:8] if (of := _owner(p))]
        sure = sure and any(packaged(of) for of in ofs)
        said += [f"{of['label']} ({printable(of['program'])})" for of in ofs] or ([printable(pins[i])] if i in pins else [])
    return ", ".join(dict.fromkeys(said)), sure


def packaged(of: dict) -> bool | None:
    """¿Es ese proceso el programa del paquete de su servicio, o el primero del sistema, sin tocar? None si no se puede saber ahora."""
    from arx.modules import exeid, netroles, provenance
    if not provenance.available():
        return _of_the_system(of)
    if of["pid"] == 1:
        try:
            pkg = None if exeid.another(1, of["exe"]) else provenance.package_of(of["exe"])
            return bool(pkg) and provenance.intact(of["exe"], pkg) is not False
        except provenance.NoAnswer:
            return None
    return netroles.verified(of["who"][5:], of["pid"]) if of["who"].startswith("unit:") else False


def _as_shipped(of: dict) -> bool | None:
    """Lo mismo, y además lo que lanzó una persona o su servicio: ¿es un programa de un paquete, sin tocar, que no ejecuta el de otro?"""
    from arx.modules import exeid, provenance, users
    if (ours := packaged(of)) is not False or not provenance.available() or of["who"].startswith(("image:", "pod:", "container:")):
        return ours
    if os.path.basename(of["exe"]).rstrip("0123456789.") in users.INTERPRETERS:
        return False
    try:
        pkg = None if exeid.another(of["pid"], of["exe"]) else provenance.package_of(of["exe"])
        return bool(pkg) and provenance.intact(of["exe"], pkg) is not False
    except provenance.NoAnswer:
        return None


def _of_the_system(of: dict) -> bool | None:
    """Donde no hay una base de paquetes: ¿es un servicio de los que trae el sistema, con un programa suyo que solo puede cambiar root?"""
    from arx import sdbus
    from arx.modules import fusefence
    if not of["exe"].startswith(SYSTEM) or of["exe"].startswith("/usr/local/"):
        return None if _gone(of) else False
    if (st := fusefence.stat_proc_exe(of["pid"])) is None:                # ya no está, o su fichero lo sirve otro programa
        return None if _gone(of) else False
    if st.st_uid or st.st_mode & 0o022:
        return False
    if of["pid"] == 1:
        return True
    if not of["who"].startswith("unit:"):
        return False
    got = sdbus.show(of["who"][5:], ("FragmentPath",))
    return None if got is None else str(got.get("FragmentPath") or "").startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/"))


def _bpf_findings(mine: set, learning: bool, now: float, at: float, network=()) -> tuple[list[dict], list[str]]:
    """Los programas eBPF que escuchan y no estaban: (lo que se dice, lo que se aprende)."""
    from arx.modules import egressbook, nethooks
    settling = egressbook.settling("bpflisten", now)
    by: dict[str, dict] = {}
    for prog in list(_state["bpf"].values()):
        of = prog["of"]
        if of is not None:
            if not _counts(of, at) and of["pid"] != 1:
                continue
            name = f"{of['who']} {of['exe']}" if _by_hand(of["who"]) else of["who"]
        elif prog["pin"]:
            name = f"pinned:{prog['pin']}"
        elif prog["n"] < BPF_LOOKS or prog["type"] == "socket_filter" and any(f["ebpf"] for f in _state["filter"].values()):
            continue                                                      # una prueba que se carga y se quita, o el de un socket que ya se dice
        else:
            name = NOBODY
        e = by.setdefault(name, {"types": set(), "of": of, "pin": prog["pin"], "wants": set()})
        e["types"].add(prog["type"])
        e["wants"].update(prog["wants"])
    out, learn, agents = [], [], None
    for name, e in sorted(by.items()):
        fresh = sorted(i for t in e["types"] if (i := printable(f"{name} bpf {t}")) not in mine)
        of, types = e["of"], ", ".join(sorted(e["types"]))
        if not fresh or of is not None and (packaged(of) or not learning and packaged(of) is None and not _overdue(name, at)):
            continue
        hand = of is not None and _by_hand(of["who"])
        if of is not None and not hand and agents is None:
            agents = nethooks.its_agents(network)
        if learning or settling and not hand or of is not None and of["who"] in (agents or ()):       # o es de quien lleva la red de contenedores
            learn += fresh
            continue
        if of is not None:
            said = tr("{who} has an eBPF program that sees what arrives before any program does ({types}), loaded by {program}", who=of["label"],
                      types=types, program=printable(of["program"]))
        elif e["pin"]:
            said = tr("an eBPF program that sees what arrives before any program does ({types}) is kept in {path}, with no process that has it open",
                      types=types, path=printable(e["pin"]))
        else:
            said = tr("an eBPF program sees what arrives before any program does ({types}), and no process shows it as its own", types=types)
        if e["wants"]:
            said += ". " + tr("It compares it with a fixed value of no known protocol ({values}): that is how a program is woken up without opening "
                              "a port", values=_hex(e["wants"]))
        target = _target(of, sorted(e["types"])) if of is not None else {"sockets": sorted(e["types"]), **({"path": e["pin"]} if e["pin"] else {})}
        out.append({**_told(fresh, said, target), "sev": "high" if e["wants"] else "med"})
    return out, learn


def _overdue(name: str, at: float) -> bool:
    """¿Lleva ya un rato sin que se pueda comprobar su paquete?"""
    since = _state["unsure"].setdefault(name, at)
    return at - since >= DOUBT_S


def _target(of: dict, kinds: list[str]) -> dict:
    return {"principal": of["who"], **{k: of[k] for k in ("label", "program", "exe", "pid")},
            **({"uid": of["uid"]} if of.get("uid") is not None else {}), "sockets": kinds}


def _told(items: list[str], detail: str, target: dict) -> dict:
    return {"sev": "med", "kind": "raw_socket", "set": SET, "item": " + ".join(items), "detail": detail,
            "why": tr("what goes out through it is not a connection that can be counted. A sniffer or a hidden channel looks like this, and so "
                      "does a network monitor: if it is yours, arx accept"),
            "target": target, "fp_key": "raw_socket|" + "|".join(items)}

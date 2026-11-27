"""Arx · nftnl — los elementos de un set de nftables por netlink, sin lanzar `nft`.

Cada `nft list set` es un proceso nuevo (4–6 ms de CPU, y 8–12 ms o más si el set lleva cgroups: nft resuelve la ruta de cada
uno recorriendo /sys/fs/cgroup). Arx los lee en cada barrido (`denied`, `novel`), cada minuto (`scan`) y por cadencia (`seen`,
`seenp`, `watched`), y en u24 el reposo gasta más en esos procesos que en Python (M5.5). Aquí se pide lo mismo al kernel por
`NFT_MSG_GETSETELEM` con un volcado: ni proceso ni ruta de cgroup (el id de un cgroup v2 es el inodo de su directorio en
cgroupfs, que es lo que guarda el set).

`set_elements()` devuelve los elementos en bruto (clave, fin de rango si lo hay, timeout); los `*_key` los descomponen según
cómo Arx define cada set (cada campo de una clave concatenada ocupa un múltiplo de 4 bytes). Quien llama vuelve a `nft` si
esto devuelve None (sin permiso, sin netlink, un kernel que no contesta como se espera): nada depende de que funcione.

Límite: no lee los sets con INTERVALOS y claves concatenadas (`ok4/6`): su representación (pipapo) cambia entre versiones del
kernel; esos siguen por `nft`.
"""
from __future__ import annotations

import errno
import ipaddress
import socket
import struct

NETLINK_NETFILTER = 12
_AF_NETLINK = getattr(socket, "AF_NETLINK", 16)  # Linux; en otro sistema el socket falla y se usa `nft`
NFNL_SUBSYS_NFTABLES = 10
NFT_MSG_NEWSETELEM = 12
NFT_MSG_GETSETELEM = 13
NFPROTO_INET = 1
NLM_F_REQUEST = 0x1
NLM_F_MULTI = 0x2
NLM_F_DUMP = 0x300           # ROOT | MATCH
NLM_F_DUMP_INTR = 0x10       # el volcado se interrumpió por un cambio: no vale
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLA_TYPE_MASK = 0x3FFF       # sin NLA_F_NESTED (0x8000) ni NLA_F_NET_BYTEORDER (0x4000)

NFTA_SET_ELEM_LIST_TABLE = 1
NFTA_SET_ELEM_LIST_SET = 2
NFTA_SET_ELEM_LIST_ELEMENTS = 3
NFTA_LIST_ELEM = 1
NFTA_SET_ELEM_KEY = 1
NFTA_SET_ELEM_TIMEOUT = 4
NFTA_SET_ELEM_EXPIRATION = 5
NFTA_SET_ELEM_KEY_END = 10
NFTA_DATA_VALUE = 1

RECV_BYTES = 1 << 20
TIMEOUT_S = 3.0
MAX_ELEMENTS = 200_000       # una cota: un set no pasa de 65.535 en Arx; más es que algo va mal
MAX_RETRIES = 2              # un volcado interrumpido por un cambio concurrente se repite

_PROTO = {6: "tcp", 17: "udp"}
ABSENT = object()  # el set (o la tabla) no existe: distinto de un set vacío (el escaneo degrada a /proc si no hay tabla)


def _attr(kind: int, payload: bytes) -> bytes:
    raw = struct.pack("=HH", 4 + len(payload), kind) + payload
    return raw + b"\0" * ((-len(raw)) % 4)


def _attrs(data: bytes):
    """(tipo, contenido) de cada atributo de un bloque; para si el bloque viene cortado."""
    off = 0
    while off + 4 <= len(data):
        length, kind = struct.unpack_from("=HH", data, off)
        if length < 4 or off + length > len(data):
            return
        yield kind & NLA_TYPE_MASK, data[off + 4:off + length]
        off += (length + 3) & ~3


def request(set_name: str, table: str = "arx", family: int = NFPROTO_INET, seq: int = 1) -> bytes:
    """El volcado de los elementos de un set de esa tabla."""
    body = struct.pack("=BBH", family, 0, 0)
    body += _attr(NFTA_SET_ELEM_LIST_TABLE, table.encode() + b"\0")
    body += _attr(NFTA_SET_ELEM_LIST_SET, set_name.encode() + b"\0")
    return struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETSETELEM,
                       NLM_F_REQUEST | NLM_F_DUMP, seq, 0) + body


def _value(blob: bytes) -> bytes | None:
    """El dato de un NFTA_DATA: el valor en bruto."""
    for kind, payload in _attrs(blob):
        if kind == NFTA_DATA_VALUE:
            return payload
    return None


def _elements_of(blob: bytes) -> list[dict]:
    out = []
    for kind, payload in _attrs(blob):
        if kind != NFTA_LIST_ELEM:
            continue
        elem = {"key": None, "key_end": None, "timeout_ms": None, "expires_ms": None}
        for k, v in _attrs(payload):
            if k == NFTA_SET_ELEM_KEY:
                elem["key"] = _value(v)
            elif k == NFTA_SET_ELEM_KEY_END:
                elem["key_end"] = _value(v)
            elif k == NFTA_SET_ELEM_TIMEOUT and len(v) == 8:
                elem["timeout_ms"] = struct.unpack("!Q", v)[0]
            elif k == NFTA_SET_ELEM_EXPIRATION and len(v) == 8:
                elem["expires_ms"] = struct.unpack("!Q", v)[0]
        if elem["key"] is not None:
            out.append(elem)
    return out


def parse(reply: bytes) -> tuple[list[dict], str]:
    """(elementos, estado) de un datagrama: estado «more» (faltan), «done», «intr» (volcado interrumpido), «absent» (el set o
    la tabla no existen), «error» (otro error del kernel)."""
    out, off = [], 0
    while off + 16 <= len(reply):
        length, kind, flags, _seq, _pid = struct.unpack_from("=IHHII", reply, off)
        if length < 16 or off + length > len(reply):
            return out, "error"
        body = reply[off + 16:off + length]
        if flags & NLM_F_DUMP_INTR:
            return out, "intr"
        if kind == NLMSG_DONE:
            return out, "done"
        if kind == NLMSG_ERROR:
            code = struct.unpack_from("=i", body, 0)[0] if len(body) >= 4 else -1
            if code == 0:
                return out, "done"
            return out, "absent" if code == -errno.ENOENT else "error"
        if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM:
            for k, v in _attrs(body[4:]):  # tras el nfgenmsg
                if k == NFTA_SET_ELEM_LIST_ELEMENTS:
                    out += _elements_of(v)
        off += (length + 3) & ~3
    return out, "more"


def set_elements(set_name: str, table: str = "arx", family: int = NFPROTO_INET):
    """Los elementos del set (una lista, vacía si el set está vacío); `ABSENT` si el set o la tabla no existen (como
    `nft list set` fallando); None si el kernel no contesta como se espera (el llamador usa `nft`)."""
    for attempt in range(MAX_RETRIES + 1):
        elements: list[dict] = []
        try:
            with socket.socket(_AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
                sock.settimeout(TIMEOUT_S)
                sock.bind((0, 0))
                sock.send(request(set_name, table, family, seq=attempt + 1))
                state = "more"
                while state == "more":
                    data = sock.recv(RECV_BYTES)
                    if not data:  # netlink no entrega datagramas vacíos; si pasara, sin esto el bucle no avanzaría (RV de Q)
                        return None
                    got, state = parse(data)
                    elements += got
                    if len(elements) > MAX_ELEMENTS:
                        return None
        except (OSError, ValueError, struct.error):
            return None
        if state == "done":
            return elements
        if state == "absent":
            return ABSENT
        if state == "intr":
            continue
        return None
    return None


# ── las claves, según cómo Arx define cada set ───────────────────────────────
def _padded(width: int) -> int:
    return (width + 3) & ~3


def _fields(key: bytes, widths: tuple[int, ...]) -> list[bytes] | None:
    out, off = [], 0
    for w in widths:
        if off + w > len(key):
            return None
        out.append(key[off:off + w])
        off += _padded(w)
    return out if off == len(key) else None


def cgroup_key(key: bytes) -> int | None:
    """`typeof socket cgroupv2 level 2`: el id (el inodo del directorio en cgroupfs, en el orden del host)."""
    f = _fields(key, (8,))
    return struct.unpack("=Q", f[0])[0] if f else None


def egress_key(key: bytes, v6: bool) -> tuple[int, str, str, int] | None:
    """`seen`, `denied`, `novel`: cgroup . protocolo . dirección de destino . puerto de destino → (id, «tcp»/«udp», dirección,
    puerto). None si no es lo que se espera (otro tamaño, otro protocolo)."""
    f = _fields(key, (8, 1, 16 if v6 else 4, 2))
    if not f or f[1][0] not in _PROTO:
        return None
    addr = ipaddress.IPv6Address(f[2]) if v6 else ipaddress.IPv4Address(f[2])
    return struct.unpack("=Q", f[0])[0], _PROTO[f[1][0]], str(addr), struct.unpack("!H", f[3])[0]


def port_key(key: bytes) -> tuple[int, str, int] | None:
    """`seenp`: cgroup . protocolo . puerto."""
    f = _fields(key, (8, 1, 2))
    if not f or f[1][0] not in _PROTO:
        return None
    return struct.unpack("=Q", f[0])[0], _PROTO[f[1][0]], struct.unpack("!H", f[2])[0]


def scan_key(key: bytes, v6: bool) -> tuple[str, int] | None:
    """`scan`: dirección de origen . puerto de destino."""
    f = _fields(key, (16 if v6 else 4, 2))
    if not f:
        return None
    addr = ipaddress.IPv6Address(f[0]) if v6 else ipaddress.IPv4Address(f[0])
    return str(addr), struct.unpack("!H", f[1])[0]

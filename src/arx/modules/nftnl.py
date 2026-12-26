"""Arx · nftnl — los elementos de un set de nftables por netlink, sin lanzar `nft`.

Cada `nft list set` es un proceso nuevo (4–6 ms de CPU, y 8–12 ms o más si el set lleva cgroups: nft resuelve la ruta de cada
uno recorriendo /sys/fs/cgroup). Arx los lee en cada barrido (`denied`, `novel`), cada minuto (`scan`) y por cadencia (`seen`,
`seenp`, `watched`), y en u24 el reposo gasta más en esos procesos que en Python (M5.5). Aquí se pide lo mismo al kernel por
`NFT_MSG_GETSETELEM` con un volcado: ni proceso ni ruta de cgroup (el id de un cgroup v2 es el inodo de su directorio en
cgroupfs, que es lo que guarda el set).

`set_elements()` devuelve los elementos en bruto (clave, fin de rango si lo hay, timeout); los `*_key` los descomponen según
cómo Arx define cada set (cada campo de una clave concatenada ocupa un múltiplo de 4 bytes). Quien llama vuelve a `nft` si
esto devuelve None (sin permiso, sin netlink, un kernel que no contesta como se espera): nada depende de que funcione.

Los sets con INTERVALOS y claves concatenadas (`ok4/6`) se leen con `nft`: su representación (pipapo) cambia entre
versiones del kernel.
"""
from __future__ import annotations

import errno
import ipaddress
import socket
import struct

NETLINK_NETFILTER = 12
_AF_NETLINK = getattr(socket, "AF_NETLINK", 16)  # Linux; en otro sistema el socket falla y se usa `nft`
NFNL_SUBSYS_NFTABLES = 10
NFT_MSG_NEWSET = 9
NFT_MSG_GETSET = 10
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

NFTA_SET_TABLE = 1
NFTA_SET_NAME = 2
NFTA_SET_ELEM_LIST_TABLE = 1
NFTA_SET_ELEM_LIST_SET = 2
NFTA_SET_ELEM_LIST_ELEMENTS = 3
NFTA_LIST_ELEM = 1
NFTA_SET_ELEM_KEY = 1
NFTA_SET_ELEM_TIMEOUT = 4
NFTA_SET_ELEM_EXPIRATION = 5
NFTA_SET_ELEM_KEY_END = 10
NFTA_SET_ELEM_EXPR = 7          # 0.1.2 · cobertura-red: el contador de cada elemento (5.4: una expresión)
NFTA_SET_ELEM_EXPRESSIONS = 11  # (5.11+: una lista de expresiones)
NFTA_EXPR_NAME = 1
NFTA_EXPR_DATA = 2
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
            if k in (NFTA_SET_ELEM_EXPR, NFTA_SET_ELEM_EXPRESSIONS):
                got = _counter_of(v, k == NFTA_SET_ELEM_EXPRESSIONS)
                if got is not None:
                    elem["counter"] = got
                continue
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


def _counter_of(blob: bytes, listed: bool) -> tuple[int, int] | None:
    """(bytes, paquetes) del contador de un elemento (`update @set { … counter }`): NFTA_SET_ELEM_EXPR es UNA expresión
    (nombre y datos); NFTA_SET_ELEM_EXPRESSIONS, una lista de ellas (NFTA_LIST_ELEM). Lo que no es un contador, None."""
    exprs = [v for k, v in _attrs(blob) if k == NFTA_LIST_ELEM] if listed else [blob]
    for e in exprs:
        name, data = None, None
        for k, v in _attrs(e):
            if k == NFTA_EXPR_NAME:
                name = v.rstrip(b"\0")
            elif k == NFTA_EXPR_DATA:
                data = v
        if name != b"counter" or data is None:
            continue
        nbytes = npackets = None
        for k, v in _attrs(data):
            if k == NFTA_COUNTER_BYTES and len(v) == 8:
                nbytes = struct.unpack("!Q", v)[0]
            elif k == NFTA_COUNTER_PACKETS and len(v) == 8:
                npackets = struct.unpack("!Q", v)[0]
        if nbytes is not None and npackets is not None:
            return nbytes, npackets
    return None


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


def has_set(set_name: str, table: str = "arx", family: int = NFPROTO_INET) -> bool | None:
    """¿Está ese conjunto? Sin leer lo que tiene. None si el kernel no contesta como se espera."""
    body = struct.pack("=BBH", family, 0, 0) + _attr(NFTA_SET_TABLE, table.encode() + b"\0") + _attr(NFTA_SET_NAME, set_name.encode() + b"\0")
    ask = struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETSET, NLM_F_REQUEST, 1, 0) + body
    try:
        with socket.socket(_AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
            sock.settimeout(TIMEOUT_S)
            sock.bind((0, 0))
            sock.send(ask)
            data = sock.recv(RECV_BYTES)
        kind = struct.unpack_from("=H", data, 4)[0]
        if kind == NLMSG_ERROR:
            return False if struct.unpack_from("=i", data, 16)[0] == -errno.ENOENT else None
        return True if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET else None
    except (OSError, ValueError, struct.error):
        return None


# ── contadores con nombre ────────────────────────────────────────────────────
# exfil lee los suyos (tx_<servicio>) cada ~50 s; con `nft -j list counters` eran 1,2 procesos por minuto (soak de rc4 en
# Rocky 9: los hijos de Arx, 0,13 % de CPU de un 0,71 % en reposo). Por netlink: NFT_MSG_GETOBJ filtrado por tabla y tipo.
NFT_MSG_NEWOBJ = 18
NFT_MSG_GETOBJ = 19
NFT_OBJECT_COUNTER = 1
NFTA_OBJ_TABLE = 1
NFTA_OBJ_NAME = 2
NFTA_OBJ_TYPE = 3
NFTA_OBJ_DATA = 4
NFTA_COUNTER_BYTES = 1
NFTA_COUNTER_PACKETS = 2


def counters_request(table: str = "arx", family: int = NFPROTO_INET, seq: int = 1) -> bytes:
    body = struct.pack("=BBH", family, 0, 0)
    body += _attr(NFTA_OBJ_TABLE, table.encode() + b"\0")
    body += _attr(NFTA_OBJ_TYPE, struct.pack("!I", NFT_OBJECT_COUNTER))
    return struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETOBJ,
                       NLM_F_REQUEST | NLM_F_DUMP, seq, 0) + body


def parse_counters(reply: bytes, table: str = "arx") -> tuple[dict[str, tuple[int, int]], str]:
    """({nombre: (bytes, paquetes)}, estado) de un datagrama; estados como `parse`."""
    out: dict[str, tuple[int, int]] = {}
    off = 0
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
        if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWOBJ:
            name, tbl, typ, nbytes, npackets = None, None, None, None, None
            for k, v in _attrs(body[4:]):
                if k == NFTA_OBJ_TABLE:
                    tbl = v.rstrip(b"\0").decode("utf-8", "replace")
                elif k == NFTA_OBJ_NAME:
                    name = v.rstrip(b"\0").decode("utf-8", "replace")
                elif k == NFTA_OBJ_TYPE and len(v) == 4:
                    typ = struct.unpack("!I", v)[0]
                elif k == NFTA_OBJ_DATA:
                    for ck, cv in _attrs(v):
                        if ck == NFTA_COUNTER_BYTES and len(cv) == 8:
                            nbytes = struct.unpack("!Q", cv)[0]
                        elif ck == NFTA_COUNTER_PACKETS and len(cv) == 8:
                            npackets = struct.unpack("!Q", cv)[0]
            # un kernel que no filtra por tabla o tipo devolvería otros objetos: se descartan aquí
            if name and tbl == table and typ == NFT_OBJECT_COUNTER and nbytes is not None:
                out[name] = (nbytes, npackets or 0)
        off += (length + 3) & ~3
    return out, "more"


def counters(table: str = "arx", family: int = NFPROTO_INET):
    """{nombre: (bytes, paquetes)} de los contadores con nombre de la tabla; `ABSENT` si la tabla no existe; None si el
    kernel no contesta como se espera (el llamador usa `nft`)."""
    for attempt in range(MAX_RETRIES + 1):
        found: dict[str, tuple[int, int]] = {}
        try:
            with socket.socket(_AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
                sock.settimeout(TIMEOUT_S)
                sock.bind((0, 0))
                sock.send(counters_request(table, family, seq=attempt + 1))
                state = "more"
                while state == "more":
                    data = sock.recv(RECV_BYTES)
                    if not data:
                        return None
                    got, state = parse_counters(data, table)
                    found.update(got)
                    if len(found) > MAX_ELEMENTS:
                        return None
        except (OSError, ValueError, struct.error):
            return None
        if state == "done":
            return found
        if state == "absent":
            return ABSENT
        if state == "intr":
            continue
        return None
    return None


# ── borrar elementos ─────────────────────────────────────────────────────────
# `nft delete element` escribe la clave como texto, y el número de un cgroup que ya no existe no se puede escribir: nft lo
# toma por una ruta («cgroupv2 path fails: No such file or directory»; medido en nft 1.0.9, kernel 6.8, también en un set
# plano). Esos elementos solo caducaban por su timeout y se acumulaban. Por netlink se borra con la clave en bruto que dio el
# volcado, que es lo único que el kernel guarda: sin ruta, sin cgroupfs y sin lanzar `nft`.
NFT_MSG_DELSETELEM = 14
NFNL_MSG_BATCH_BEGIN = 16    # NLMSG_MIN_TYPE
NFNL_MSG_BATCH_END = 17
NLM_F_ACK = 0x4
NLA_F_NESTED = 0x8000
CHUNK = 200                  # claves por mensaje: un atributo de netlink mide como mucho 65.535 bytes (cada clave, ~50)
BATCH_KEYS = 1000            # claves por transacción: el kernel rechaza un envío mayor que el buffer del socket
# con estos errores netlink no sirve (sin permiso, sin nf_tables): quien llama usa `nft`
_UNUSABLE = frozenset({errno.EPERM, errno.EACCES, errno.EOPNOTSUPP, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT,
                       errno.ENOSYS, errno.ENOPROTOOPT})


def _nested(kind: int, payload: bytes) -> bytes:
    return _attr(kind | NLA_F_NESTED, payload)


def _element(item) -> bytes:
    """Un elemento a borrar: la clave en bruto o, en un set de intervalos, (clave, fin de rango), tal como los dio el volcado."""
    key, end = item if isinstance(item, tuple) else (item, None)
    body = _nested(NFTA_SET_ELEM_KEY, _attr(NFTA_DATA_VALUE, key))
    if end is not None:
        body += _nested(NFTA_SET_ELEM_KEY_END, _attr(NFTA_DATA_VALUE, end))
    return _nested(NFTA_LIST_ELEM, body)


def delete_message(set_name: str, keys: list, table: str = "arx", family: int = NFPROTO_INET, seq: int = 1) -> bytes:
    """NFT_MSG_DELSETELEM: borra esos elementos (en bruto, como los dio el volcado) de un set."""
    elements = b"".join(_element(item) for item in keys)
    body = struct.pack("=BBH", family, 0, 0)
    body += _attr(NFTA_SET_ELEM_LIST_TABLE, table.encode() + b"\0")
    body += _attr(NFTA_SET_ELEM_LIST_SET, set_name.encode() + b"\0")
    body += _nested(NFTA_SET_ELEM_LIST_ELEMENTS, elements)
    return struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM,
                       NLM_F_REQUEST | NLM_F_ACK, seq, 0) + body


def _marker(kind: int, seq: int) -> bytes:
    """El principio o el fin de un batch: el subsistema (nftables) va en el res_id, en orden de red."""
    return struct.pack("=IHHII", 20, kind, NLM_F_REQUEST, seq, 0) + struct.pack("=BB", 0, 0) + struct.pack("!H", NFNL_SUBSYS_NFTABLES)


def _acknowledgements(sock) -> list[int]:
    """Los códigos de los acuses ya en cola (0 o -errno). nfnetlink procesa el batch dentro de la llamada de quien envía: al
    volver de `send` todas las respuestas están ahí, y no se espera a ninguna."""
    sock.setblocking(False)
    codes: list[int] = []
    while True:
        try:
            data = sock.recv(RECV_BYTES)
        except BlockingIOError:
            return codes
        if not data:
            return codes
        off = 0
        while off + 16 <= len(data):
            length, kind = struct.unpack_from("=IH", data, off)
            if length < 16 or off + length > len(data):
                break
            if kind == NLMSG_ERROR and length >= 20:
                codes.append(struct.unpack_from("=i", data, off + 16)[0])
            off += (length + 3) & ~3


def _transact(sock, set_name: str, groups: list[list], table: str, family: int, seq: int) -> int | None:
    """Una transacción: cada grupo de claves, un mensaje. 0 si el kernel la aplicó; si no, el errno del primer fallo (la
    transacción entera se descarta); None si no acusó todo (no se sabe qué hizo)."""
    messages = [delete_message(set_name, group, table, family, seq + 1 + i) for i, group in enumerate(groups)]
    sock.settimeout(TIMEOUT_S)
    sock.send(_marker(NFNL_MSG_BATCH_BEGIN, seq) + b"".join(messages) + _marker(NFNL_MSG_BATCH_END, seq + 1 + len(messages)))
    codes = _acknowledgements(sock)
    failures = [code for code in codes if code]
    if failures:
        return -failures[0]
    return 0 if len(codes) >= len(messages) else None


def delete_elements(set_name: str, keys: list, table: str = "arx", family: int = NFPROTO_INET):
    """Borra esos elementos del set: cada uno, su clave en bruto o, en un set de intervalos, (clave, fin de rango), como los dio
    el volcado. Devuelve los que siguen ahí (vacía: todos fuera; el que ya no estaba cuenta como fuera: caducó entre la lectura
    y el borrado) o None si netlink no sirve (sin permiso, sin respuesta, un kernel que no acusa): quien llama usa `nft`.
    Todos en una transacción; si el kernel la rechaza (un elemento ya no está: el batch entero se descarta) se repite por
    mensajes y, si hace falta, de uno en uno."""
    todo = list(dict.fromkeys(keys))
    if not todo:
        return []
    failed: list = []
    seq = 1
    try:
        with socket.socket(_AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
            sock.bind((0, 0))

            def transact(groups):
                nonlocal seq
                first, seq = seq, seq + len(groups) + 2      # el principio, un mensaje por grupo y el fin
                return _transact(sock, set_name, groups, table, family, first)

            for start in range(0, len(todo), BATCH_KEYS):
                batch = todo[start:start + BATCH_KEYS]
                groups = [batch[i:i + CHUNK] for i in range(0, len(batch), CHUNK)]
                code = transact(groups)
                if code == 0:
                    continue
                if code is None or code in _UNUSABLE:
                    return None
                for group in groups:
                    code = transact([group])
                    if code == 0:
                        continue
                    if code is None or code in _UNUSABLE:
                        return None
                    for key in group:
                        code = transact([[key]])
                        if code in (0, errno.ENOENT):
                            continue
                        if code is None or code in _UNUSABLE:
                            return None
                        failed.append(key)
    except (OSError, ValueError, struct.error):
        return None
    return failed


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


def account_key(key: bytes, v6: bool) -> tuple[int, str, int] | None:
    """`seen_new`: cuenta . dirección de destino . puerto → (uid, dirección, puerto)."""
    f = _fields(key, (4, 16 if v6 else 4, 2))
    if not f:
        return None
    addr = ipaddress.IPv6Address(f[1]) if v6 else ipaddress.IPv4Address(f[1])
    return struct.unpack("=I", f[0])[0], str(addr), struct.unpack("!H", f[2])[0]


def scan_key(key: bytes, v6: bool) -> tuple[str, int] | None:
    """`scan`: dirección de origen . puerto de destino."""
    f = _fields(key, (16 if v6 else 4, 2))
    if not f:
        return None
    addr = ipaddress.IPv6Address(f[0]) if v6 else ipaddress.IPv4Address(f[0])
    return str(addr), struct.unpack("!H", f[1])[0]

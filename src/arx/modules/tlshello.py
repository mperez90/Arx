"""El saludo con el que un programa abre una conexión cifrada: a qué nombre dice que llama, qué protocolo pide y cómo saluda (0.1.3).

Va en claro en el primer paquete de TLS y, cifrado con una clave que se calcula del propio paquete, en el primero de QUIC. Aquí solo se
lee lo que llega: ni se guarda ni se mira nada de lo que viene después. Todo lo que entra lo escribe otro, así que se recorre por
longitudes, con un tope para cada cosa, y lo que no encaja no vale. Solo biblioteca estándar.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import struct
from typing import NamedTuple

HELLO_MAX = 16384        # un saludo mide de 200 octetos a 2 KB; con un billete de sesión muy grande, algo más
RECORDS_MAX = 64         # en cuántos registros puede venir partido
EXT_MAX = 128
ALPN_MAX = 16
LIST_MAX = 512           # cifrados o firmas que se apuntan
NAME_MAX = 253
FRAMES_MAX = 256         # tramas de un paquete de QUIC
PACKETS_MAX = 4          # los que se miran de un datagrama
QUIC_MAX = 2048          # lo que se descifra de un paquete: el primero no pasa de lo que cabe en un cable

_LABEL = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")


class Hello(NamedTuple):
    """Lo que dice un saludo. `name` vacío es que no trae nombre (o que no lo es: `odd`); `print` vacío, que vino incompleto."""
    name: str
    alpn: tuple
    version: int
    ech: bool           # trae un segundo saludo cifrado (los navegadores mandan uno de relleno aunque no lo usen)
    odd: bool
    whole: bool
    print: str


class _Short(Exception):
    """Falta un trozo."""


def _take(data: bytes, at: int, size: int) -> tuple[bytes, int]:
    if at + size > len(data):
        raise _Short
    return data[at:at + size], at + size


def _vec(data: bytes, at: int, width: int) -> tuple[bytes, int]:
    """Lo que hay detrás de una longitud de `width` octetos."""
    raw, at = _take(data, at, width)
    return _take(data, at, int.from_bytes(raw, "big"))


def _grease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def _pairs(data: bytes) -> list[int]:
    return [v for (v,) in struct.iter_unpack("!H", data[:min(len(data), 2 * LIST_MAX) // 2 * 2]) if not _grease(v)]


def host_name(raw: bytes) -> str:
    """El nombre de máquina que hay en esos octetos, en minúsculas; "" si no es uno (una dirección tampoco lo es)."""
    raw = raw.lower().rstrip(b".")
    if not 0 < len(raw) <= NAME_MAX or any(not 0 < len(x) <= 63 or not _LABEL.issuperset(x) for x in raw.split(b".")):
        return ""
    name = raw.decode("ascii")
    try:
        ipaddress.ip_address(name)
        return ""
    except ValueError:
        return name


def message(data: bytes) -> bytes | None:
    """El mensaje de saludo que llevan esos registros de TLS, junto aunque venga en varios. None: esto no es un saludo de cliente."""
    out, at = bytearray(), 0
    for _ in range(RECORDS_MAX):
        head = data[at:at + 5]
        if not head or len(out) >= HELLO_MAX or _complete(out):
            break
        if head[0] != 0x16 or head[1:2] not in (b"", b"\x03"):
            if not out:
                return None
            break
        if len(head) < 5:
            break
        size = int.from_bytes(head[3:5], "big")
        if not 0 < size <= 16640:
            return None
        out += data[at + 5:at + 5 + size]
        if len(data) < at + 5 + size:
            break
        at += 5 + size
    return bytes(out[:HELLO_MAX]) if out[:1] in (b"", b"\x01") else None


def _complete(msg: bytes | bytearray) -> bool:
    return len(msg) >= 4 and len(msg) >= 4 + int.from_bytes(msg[1:4], "big")


def whole(data: bytes) -> bool:
    """¿Está ya el saludo entero en esos octetos de la conexión? Si no es un saludo, también: no hay nada que esperar."""
    msg = message(data)
    return msg is None or len(msg) >= HELLO_MAX or _complete(msg)


def read(data: bytes, quic: bool = False) -> Hello | None:
    """Lo que dice el saludo del comienzo de una conexión TCP. None si no lo es."""
    msg = message(data[:2 * HELLO_MAX])
    return parse(msg, quic) if msg else None


def parse(msg: bytes, quic: bool = False) -> Hello | None:
    """Lo que dice un mensaje de saludo, aunque le falte el final. None si no lo es."""
    msg = msg[:HELLO_MAX]
    if msg[:1] != b"\x01":
        return None
    body = msg[4:4 + int.from_bytes(msg[1:4], "big")] if len(msg) >= 4 else b""
    name, alpn, version, ech, odd, done = "", [], 0, False, False, False
    ciphers, kinds, signs = [], [], []
    try:
        raw, at = _take(body, 0, 34)                       # versión y azar
        version = int.from_bytes(raw[:2], "big")
        if version >> 8 != 3:
            return None
        _sid, at = _vec(body, at, 1)
        raw, at = _vec(body, at, 2)
        ciphers = _pairs(raw)
        _comp, at = _vec(body, at, 1)
        if at < len(body) or not _complete(msg):
            size, at = _take(body, at, 2)
            end = at + int.from_bytes(size, "big")
            for _ in range(EXT_MAX):
                if at >= end:
                    break
                head, at = _take(body, at, 4)
                kind, size = struct.unpack("!HH", head)
                # el nombre va dentro de una extensión que puede venir cortada por detrás: se lee lo que haya
                value = body[at:min(at + size, end)]
                if not _grease(kind):
                    odd = odd or kind in kinds       # repetida: ningún servidor lo admite
                    kinds.append(kind)
                if kind == 0 and not name and not odd:
                    name, odd = _server_name(value)
                elif kind == 16:
                    alpn = _alpn(value)
                elif kind == 43:
                    version = max([v for v in _pairs(value[1:1 + (value[0] if value else 0)]) if v >> 8 == 3], default=version)
                elif kind == 13:
                    signs = _pairs(value[2:])
                elif kind == 0xFE0D:
                    ech = True
                _x, at = _take(body, at, size)
            else:
                odd = True
        done = _complete(msg)
    except _Short:
        done = False
        if _complete(msg):      # dice que está entero y sus longitudes no cuadran
            odd = True
    return Hello(name, tuple(alpn), version, ech, odd, done,
                 _print(quic, version, bool(name), ciphers, kinds, signs, alpn) if done and not odd else "")


def _server_name(value: bytes) -> tuple[str, bool]:
    try:
        names, _ = _vec(value, 0, 2)
        kind, at = _take(names, 0, 1)
        raw, _ = _vec(names, at, 2)
    except _Short:
        return "", False      # cortado: todavía no se sabe
    name = host_name(raw) if kind == b"\0" else ""
    return name, not name


def _alpn(value: bytes) -> list[str]:
    out, at = [], 0
    try:
        names, _ = _vec(value, 0, 2)
        while at < len(names) and len(out) < ALPN_MAX:
            raw, at = _vec(names, at, 1)
            if raw and not (len(raw) == 2 and _grease(int.from_bytes(raw, "big"))):
                out.append(raw[:32].decode("ascii") if raw.isalnum() or all(0x20 < c < 0x7F for c in raw) else raw[:16].hex())
    except _Short:
        pass
    return out


_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}


def _print(quic, version, named, ciphers, kinds, signs, alpn) -> str:
    """Cómo saluda el programa, en el formato JA4: qué cifrados y extensiones trae, sin su orden, que los navegadores barajan."""
    first = alpn[0] if alpn else "00"
    ends = first[0] + first[-1] if first[0].isalnum() and first[-1].isalnum() else "99"
    own = sorted(f"{k:04x}" for k in kinds if k not in (0, 16))
    tail = ",".join(own) + ("_" + ",".join(f"{s:04x}" for s in signs) if signs else "")
    return (f"{'q' if quic else 't'}{_VERSIONS.get(version, '00')}{'d' if named else 'i'}{min(len(ciphers), 99):02d}{min(len(kinds), 99):02d}{ends}"
            f"_{_short(','.join(sorted(f'{c:04x}' for c in ciphers)))}_{_short(tail if own else '')}")


def _short(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12


# ── AES-128, solo cifrar: es lo que piden la máscara de la cabecera y el modo contador ─────────────────────────────────────────────

def _tables():
    box, p, q = [0] * 256, 1, 1
    while True:
        p = p ^ (p << 1 & 0xFF) ^ (0x1B if p & 0x80 else 0)
        for s in (1, 2, 4):
            q ^= q << s & 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for s in range(1, 5):
            x ^= (q << s | q >> 8 - s) & 0xFF
        box[p] = x ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    t0 = []
    for s in box:
        d = (s << 1 ^ (0x11B if s & 0x80 else 0)) & 0xFF
        t0.append(d << 24 | s << 16 | s << 8 | d ^ s)
    return box, t0, *([(v >> n | v << 32 - n) & 0xFFFFFFFF for v in t0] for n in (8, 16, 24))


_BOX, _T0, _T1, _T2, _T3 = _tables()


def _expand(key: bytes) -> list[int]:
    w, r = list(struct.unpack("!4I", key)), 1
    for i in range(4, 44):
        t = w[-1]
        if i % 4 == 0:
            t = (t << 8 | t >> 24) & 0xFFFFFFFF
            t = _BOX[t >> 24] << 24 | _BOX[t >> 16 & 255] << 16 | _BOX[t >> 8 & 255] << 8 | _BOX[t & 255]
            t ^= r << 24
            r = r << 1 ^ (0x11B if r & 0x80 else 0)
        w.append(w[i - 4] ^ t)
    return w


def _block(w: list[int], block: bytes) -> bytes:
    a, b, c, d = (x ^ k for x, k in zip(struct.unpack("!4I", block), w))
    for i in range(4, 40, 4):
        a, b, c, d = (_T0[a >> 24] ^ _T1[b >> 16 & 255] ^ _T2[c >> 8 & 255] ^ _T3[d & 255] ^ w[i],
                      _T0[b >> 24] ^ _T1[c >> 16 & 255] ^ _T2[d >> 8 & 255] ^ _T3[a & 255] ^ w[i + 1],
                      _T0[c >> 24] ^ _T1[d >> 16 & 255] ^ _T2[a >> 8 & 255] ^ _T3[b & 255] ^ w[i + 2],
                      _T0[d >> 24] ^ _T1[a >> 16 & 255] ^ _T2[b >> 8 & 255] ^ _T3[c & 255] ^ w[i + 3])
    s = _BOX
    return struct.pack("!4I", *((s[p >> 24] << 24 | s[q >> 16 & 255] << 16 | s[r >> 8 & 255] << 8 | s[t & 255]) ^ k for (p, q, r, t), k in
                                zip(((a, b, c, d), (b, c, d, a), (c, d, a, b), (d, a, b, c)), w[40:])))


# ── El primer paquete de QUIC (RFC 9001 y 9369) ────────────────────────────────────────────────────────────────────────────────────

_QUIC = {1: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), "quic", 0),
         0x6B3343CF: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), "quicv2", 1)}


def _label(secret: bytes, label: str, size: int) -> bytes:
    text = b"tls13 " + label.encode()
    return hmac.new(secret, struct.pack("!HB", size, len(text)) + text + b"\0\1", "sha256").digest()[:size]


def quic_keys(version: int, dcid: bytes) -> tuple[bytes, bytes, bytes]:
    """Clave, vector y clave de la cabecera de lo que manda el cliente en sus primeros paquetes: salen del propio paquete."""
    salt, word, _kind = _QUIC[version]
    client = _label(hmac.new(salt, dcid, "sha256").digest(), "client in", 32)
    return _label(client, word + " key", 16), _label(client, word + " iv", 12), _label(client, word + " hp", 16)


def _varint(data: bytes, at: int) -> tuple[int, int]:
    first, _ = _take(data, at, 1)
    size = 1 << (first[0] >> 6)
    raw, at = _take(data, at, size)
    return int.from_bytes(raw, "big") & (1 << 8 * size - 2) - 1, at


def quic_open(packet: bytes) -> tuple[bytes, list[tuple[int, bytes]]] | None:
    """(identificador de la conexión, [(posición, trozo del saludo)]) del datagrama con el que un cliente de QUIC empieza. None si no lo es.

    Un datagrama puede llevar varios paquetes seguidos, y el saludo ir repartido en ellos. No comprueba el sello del final: la clave la
    puede calcular cualquiera, así que no dice nada de quién lo escribió."""
    who, out, at = None, [], 0
    for _ in range(PACKETS_MAX):
        got = _initial(packet, at, who)
        if got is None:
            break
        who, pieces, at = got
        if pieces is not None:
            out.append(pieces)
    return (who[1], [p for pieces in out for p in pieces]) if out else None


def _initial(packet: bytes, start: int, who: tuple | None) -> tuple | None:
    """((versión, identificador), trozos, dónde acaba) del paquete que empieza ahí: sin trozos, None, si no es de los primeros. None si no
    es de esa conexión o no está entero."""
    try:
        head, at = _take(packet, start, 5)
        version = int.from_bytes(head[1:], "big")
        if head[0] & 0xC0 != 0xC0 or version not in _QUIC:
            return None
        kind = (head[0] >> 4) - _QUIC[version][2] & 3
        dcid, at = _vec(packet, at, 1)
        scid, at = _vec(packet, at, 1)
        if len(dcid) > 20 or len(scid) > 20 or kind == 3 or who not in (None, (version, dcid)):
            return None
        if kind == 0:
            size, at = _varint(packet, at)
            _token, at = _take(packet, at, size)
        size, at = _varint(packet, at)
        if kind:
            return (version, dcid), None, at + size
        key, iv, hp = quic_keys(version, dcid)
        sample, _ = _take(packet, at + 4, 16)
    except _Short:
        return None
    mask = _block(_expand(hp), sample)
    long = ((head[0] ^ mask[0] & 0x0F) & 3) + 1
    number = bytes(x ^ y for x, y in zip(packet[at:at + long], mask[1:]))
    if size < long + 16:
        return None
    end = min(at + size - 16, at + long + QUIC_MAX)
    data = packet[at + long:end]
    nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(number, "big")).to_bytes(12, "big")
    w = _expand(key)
    pad = b"".join(_block(w, nonce + struct.pack("!I", i + 2)) for i in range((len(data) + 15) // 16))
    plain = (int.from_bytes(data, "big") ^ int.from_bytes(pad[:len(data)], "big")).to_bytes(len(data), "big")
    return (version, dcid), _crypto(plain), at + size


def _crypto(plain: bytes) -> list[tuple[int, bytes]]:
    """Los trozos de saludo de un paquete ya abierto. En los primeros no caben más que relleno, avisos de recibo y cierre."""
    out, at = [], 0
    try:
        for _ in range(FRAMES_MAX):
            while at < len(plain) and plain[at] == 0:
                at += 1
            if at >= len(plain):
                break
            kind, at = _varint(plain, at)
            if kind == 1:
                continue
            if kind == 6:
                offset, at = _varint(plain, at)
                size, at = _varint(plain, at)
                out.append((offset, plain[at:at + size]))
                _x, at = _take(plain, at, size)
            elif kind in (2, 3):
                _largest, at = _varint(plain, at)
                _delay, at = _varint(plain, at)
                ranges, at = _varint(plain, at)
                for _r in range(1 + 2 * min(ranges, FRAMES_MAX) + (3 if kind == 3 else 0)):
                    _n, at = _varint(plain, at)
            else:
                break
    except _Short:
        pass
    return [(o, d) for o, d in out if d and o + len(d) <= HELLO_MAX]


def join(pieces: dict[int, bytes]) -> bytes:
    """Lo que hay seguido desde el principio con esos trozos (posición: octetos), lleguen en el orden que lleguen."""
    out = bytearray()
    for at in sorted(pieces):
        if at > len(out) or len(out) >= HELLO_MAX:
            break
        out += pieces[at][len(out) - at:]
    return bytes(out[:HELLO_MAX])

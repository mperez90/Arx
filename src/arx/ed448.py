"""Arx · ed448: verificación de firmas Ed448 (RFC 8032 §5.2), en Python puro. Solo verificar (Arx nunca firma con Ed448).

Para qué (0.1.2 · lim-confianza, revisión de L3): la llave «PQC» de Rocky Linux 9.9 es compuesta, ML-DSA-87 + Ed448
(draft-ietf-openpgp-pqc, algoritmo 31): las dos firmas tienen que verificar. Esta es la mitad clásica; la otra, mldsa.py.

PureEdDSA con contexto vacío (lo que usa OpenPGP): H(x) = SHAKE256(dom4(0, "") ‖ x, 114). La comprobación es la de la
RFC con cofactor: [4][S]B = [4]R + [4][k]A. Las cuentas no son de tiempo constante: aquí no hay secretos.
"""
from __future__ import annotations

import hashlib

P = 2 ** 448 - 2 ** 224 - 1
D = -39081 % P
L = 2 ** 446 - 13818066809895115352007386748515426880336692474882178609894547503885
B = (int("224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075"
          "146446173674602635247710"),
     int("298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233"
         "503462500531545062832660"))
_NEUTRAL = (0, 1, 1)


class Error(ValueError):
    pass


def _add(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    a = z1 * z2 % P
    b = a * a % P
    c = x1 * x2 % P
    d = y1 * y2 % P
    e = D * c * d % P
    f = (b - e) % P
    g = (b + e) % P
    h = (x1 + y1) * (x2 + y2) % P
    return (a * f * (h - c - d) % P, a * g * (d - c) % P, f * g % P)


def _mul(k: int, pt):
    q = _NEUTRAL
    while k:
        if k & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        k >>= 1
    return q


def _eq(p1, p2) -> bool:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _decode(s: bytes):
    if len(s) != 57:
        raise Error("bad point length")
    n = int.from_bytes(s, "little")
    x0 = n >> 455
    y = n & ((1 << 455) - 1)
    if y >= P:
        raise Error("y out of range")
    u = (y * y - 1) % P
    v = (D * y * y - 1) % P
    x = u ** 3 * v * pow(u ** 5 * v ** 3 % P, (P - 3) // 4, P) % P
    if v * x * x % P != u:
        raise Error("not on the curve")
    if x == 0 and x0 == 1:
        raise Error("bad sign bit")
    if x & 1 != x0:
        x = P - x
    return (x, y, 1)


def _dom4(ctx: bytes) -> bytes:
    return b"SigEd448" + bytes([0, len(ctx)]) + ctx


def valid_public(public) -> bool:
    """Tercera revisión de L3 (T8): una llave Ed448 que se puede FIJAR: 57 octetos, un punto de la curva con su
    codificación canónica y que no es de orden pequeño ([4]A ≠ neutro; el cofactor es 4). Con una de orden pequeño, la
    verificación (que multiplica por el cofactor) da por buena la misma firma para muchos mensajes."""
    try:
        if not isinstance(public, (bytes, bytearray)) or len(public) != 57:
            return False
        return not _eq(_mul(4, _decode(bytes(public))), _NEUTRAL)
    except Error:
        return False


def verify(public: bytes, message: bytes, signature: bytes, ctx: bytes = b"") -> bool:
    """¿`signature` (114 octetos) es la firma Ed448 de `message` con la llave `public` (57)? Contexto vacío salvo que se
    diga otro (OpenPGP siempre usa el vacío)."""
    try:
        if len(public) != 57 or len(signature) != 114 or len(ctx) > 255:
            return False
        a = _decode(bytes(public))
        r_bytes = bytes(signature[:57])
        r = _decode(r_bytes)
        s = int.from_bytes(signature[57:], "little")
        if s >= L:
            return False
        k = int.from_bytes(hashlib.shake_256(_dom4(ctx) + r_bytes + bytes(public) + bytes(message)).digest(114),
                           "little") % L
        left = _mul(4 * s, (B[0], B[1], 1))
        right = _add(_mul(4, r), _mul(4 * k, a))
        return _eq(left, right)
    except Error:
        return False

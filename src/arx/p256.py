"""Arx · p256 — verificar firmas ECDSA sobre la curva NIST P-256 (FIPS 186-5, SEC 1), solo con la stdlib.

Para qué (revisión 0.1.2, 01-H1 y 01-M3): el segundo factor que resiste a root es una firma hecha con una llave cuyo
secreto no está en el servidor. Ed25519 ya estaba (arx/ed25519.py); muchas llaves de hardware FIDO2 y casi todas las
passkeys firman con ECDSA P-256 (`sk-ecdsa-sha2-nistp256@openssh.com` en SSH, ES256 en WebAuthn), y la biblioteca
estándar de Python no verifica firmas asimétricas.

Solo VERIFICA: aquí no hay ningún secreto, así que no hace falta tiempo constante. Lo que entra lo controla quien
quiere entrar, y se comprueba todo antes de operar:

  · la clave pública es un punto de la curva (ni el infinito ni fuera de ella: un punto de otra curva daría firmas
    falsificables), en forma sin comprimir (0x04 ‖ X ‖ Y), que es la única que usan SSH y COSE;
  · r y s están en [1, n-1];
  · el resultado no es el punto del infinito.

Probado contra los vectores de la RFC 6979 (A.2.5), contra firmas hechas por OpenSSH y contra los casos límite de
Wycheproof que aplican a un verificador (r o s fuera de rango, s = 0, puntos fuera de la curva).
"""
from __future__ import annotations

import hashlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_INF = (0, 1, 0)   # Jacobiano: Z = 0


def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _double(p: tuple) -> tuple:
    x, y, z = p
    if not z or not y:
        return _INF
    y2 = y * y % P
    s = 4 * x * y2 % P
    z2 = z * z % P
    m = 3 * (x - z2) * (x + z2) % P            # a = -3: 3x² + a·z⁴ = 3(x - z²)(x + z²)
    x3 = (m * m - 2 * s) % P
    return x3, (m * (s - x3) - 8 * y2 * y2) % P, 2 * y * z % P


def _add(p: tuple, q: tuple) -> tuple:
    if not p[2]:
        return q
    if not q[2]:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _double(p) if s1 == s2 else _INF
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3, v = h * h2 % P, u1 * h2 % P
    x3 = (r * r - h3 - 2 * v) % P
    return x3, (r * (v - x3) - s1 * h3) % P, h * z1 * z2 % P


def _mul2(u1: int, u2: int, q: tuple) -> tuple:
    """u1·G + u2·Q (el truco de Shamir: una sola pasada por los bits)."""
    g = (GX, GY, 1)
    both = _add(g, q)
    acc = _INF
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        acc = _double(acc)
        a, b = (u1 >> i) & 1, (u2 >> i) & 1
        if a and b:
            acc = _add(acc, both)
        elif a:
            acc = _add(acc, g)
        elif b:
            acc = _add(acc, q)
    return acc


def decode_point(data) -> tuple[int, int] | None:
    """(x, y) de un punto sin comprimir de 65 bytes (0x04 ‖ X ‖ Y) que está en la curva; None si no."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 65 or data[0] != 4:
        return None
    x, y = int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big")
    return (x, y) if on_curve(x, y) else None


def verify_digest(point: tuple[int, int], digest: bytes, r: int, s: int) -> bool:
    """True solo si (r, s) es una firma ECDSA de ese resumen con la clave pública `point` (ya validada)."""
    if not (isinstance(r, int) and isinstance(s, int) and 0 < r < N and 0 < s < N):
        return False
    if not on_curve(*point):
        return False
    e = int.from_bytes(digest[:32], "big")   # P-256: los 256 bits más a la izquierda del resumen
    w = pow(s, -1, N)
    x, _y, z = _mul2(e * w % N, r * w % N, (point[0], point[1], 1))
    if not z:
        return False
    zinv = pow(z, -1, P)
    return (x * zinv * zinv % P) % N == r


def verify(public: bytes, message: bytes, r: int, s: int) -> bool:
    """ECDSA con SHA-256 (ES256, ecdsa-sha2-nistp256): `public` es el punto sin comprimir de 65 bytes."""
    point = decode_point(public)
    return point is not None and verify_digest(point, hashlib.sha256(message).digest(), r, s)


def parse_der(sig) -> tuple[int, int] | None:
    """(r, s) de una firma en DER estricto (SEQUENCE de dos INTEGER positivos, sin relleno ni bytes de sobra): el
    formato de WebAuthn/COSE para ES256. None si no es exactamente eso (una codificación laxa es maleable)."""
    if not isinstance(sig, (bytes, bytearray)) or not 8 <= len(sig) <= 72 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        return None
    out, i = [], 2
    for _ in range(2):
        if i + 2 > len(sig) or sig[i] != 0x02:
            return None
        n = sig[i + 1]
        body = bytes(sig[i + 2:i + 2 + n])
        if not 1 <= n <= 33 or len(body) != n or body[0] & 0x80:            # negativo: no
            return None
        if n > 1 and body[0] == 0 and not body[1] & 0x80:                    # un cero de relleno que sobra: no
            return None
        out.append(int.from_bytes(body, "big"))
        i += 2 + n
    return (out[0], out[1]) if i == len(sig) else None

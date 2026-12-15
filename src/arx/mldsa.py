"""Arx · mldsa: verificación de firmas ML-DSA (FIPS 204), en Python puro. Solo verificar.

Para qué (0.1.2 · lim-confianza, revisión de L3): la llave «PQC» de Rocky Linux 9.9 es compuesta, ML-DSA-87 + Ed448
(draft-ietf-openpgp-pqc, algoritmo 31). Esta es la mitad poscuántica; la clásica, ed448.py. Las tres parametrizaciones
(44, 65, 87), la interfaz externa «pura» (FIPS 204 Alg. 3, con contexto) y la interna (Alg. 8). Comprobado con los
vectores de NIST (ACVP, ML-DSA-sigVer-FIPS204).

Las cuentas no son de tiempo constante: aquí no hay secretos. SHAKE128/256 son los de hashlib.
"""
from __future__ import annotations

import hashlib

Q = 8380417
N = 256
D = 13
ZETA = 1753
PARAMS = {   # nombre: (k, l, η, τ, λ, γ1, γ2, ω)
    "ML-DSA-44": (4, 4, 2, 39, 128, 1 << 17, (Q - 1) // 88, 80),
    "ML-DSA-65": (6, 5, 4, 49, 192, 1 << 19, (Q - 1) // 32, 55),
    "ML-DSA-87": (8, 7, 2, 60, 256, 1 << 19, (Q - 1) // 32, 75),
}


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


_ZETAS = [pow(ZETA, _bitrev8(k), Q) for k in range(256)]
_N_INV = pow(256, Q - 2, Q)


def _ntt(w: list[int]) -> list[int]:
    a = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length //= 2
    return a


def _intt(a_hat: list[int]) -> list[int]:
    a = list(a_hat)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = Q - _ZETAS[m]
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = z * (t - a[j + length]) % Q
            start += 2 * length
        length *= 2
    return [x * _N_INV % Q for x in a]


def _rej_ntt_poly(seed: bytes) -> list[int]:
    out: list[int] = []
    size = 840
    while True:
        stream = hashlib.shake_128(seed).digest(size)
        out = []
        for i in range(0, size - 2, 3):
            z = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if z < Q:
                out.append(z)
                if len(out) == 256:
                    return out
        size *= 2


def _expand_a(rho: bytes, k: int, l_: int) -> list[list[list[int]]]:
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(l_)] for r in range(k)]


def _sample_in_ball(seed: bytes, tau: int) -> list[int]:
    size = 8 + 256
    while True:
        stream = hashlib.shake_256(seed).digest(size)
        signs = int.from_bytes(stream[:8], "little")
        c = [0] * 256
        pos = 8
        ok = True
        for i in range(256 - tau, 256):
            while True:
                if pos >= size:
                    ok = False
                    break
                j = stream[pos]
                pos += 1
                if j <= i:
                    break
            if not ok:
                break
            c[i] = c[j]
            c[j] = Q - 1 if (signs >> (i + tau - 256)) & 1 else 1
        if ok:
            return c
        size *= 2


def _unpack(data: bytes, bits: int) -> list[int]:
    v = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(256)]


def _decompose(r: int, gamma2: int) -> tuple[int, int]:
    rp = r % Q
    r0 = rp % (2 * gamma2)
    if r0 > gamma2:
        r0 -= 2 * gamma2
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * gamma2), r0


def _use_hint(h: int, r: int, gamma2: int) -> int:
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = _decompose(r, gamma2)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _hint_unpack(y: bytes, k: int, omega: int) -> list[list[int]] | None:
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def verify_internal(params: str, pk: bytes, message_prime: bytes, sig: bytes, mu: bytes | None = None) -> bool:
    """ML-DSA.Verify_internal (FIPS 204, Alg. 8). Con `mu`, ese μ en vez de calcularlo (μ externo)."""
    k, l_, _eta, tau, lam, gamma1, gamma2, omega = PARAMS[params]
    beta = tau * _eta
    zbits = (gamma1 - 1).bit_length() + 1
    w1bits = ((Q - 1) // (2 * gamma2) - 1).bit_length()
    c_len = lam // 4
    if len(pk) != 32 + 320 * k or len(sig) != c_len + 32 * zbits * l_ + omega + k:
        return False
    rho = pk[:32]
    t1 = [_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(k)]
    c_tilde = sig[:c_len]
    off = c_len
    z = []
    for _i in range(l_):
        raw = _unpack(sig[off:off + 32 * zbits], zbits)
        z.append([gamma1 - x for x in raw])
        off += 32 * zbits
    h = _hint_unpack(sig[off:], k, omega)
    if h is None:
        return False
    if max(abs(x) for poly in z for x in poly) >= gamma1 - beta:
        return False
    a_hat = _expand_a(rho, k, l_)
    if mu is None:
        pk_hash = hashlib.shake_256(pk).digest(64)
        mu = hashlib.shake_256(pk_hash + message_prime).digest(64)
    c_hat = _ntt(_sample_in_ball(c_tilde, tau))
    z_hat = [_ntt([x % Q for x in poly]) for poly in z]
    w1 = bytearray()
    w1_bits = []
    for i in range(k):
        acc = [0] * 256
        for j in range(l_):
            a = a_hat[i][j]
            zj = z_hat[j]
            for n in range(256):
                acc[n] += a[n] * zj[n]
        t1_hat = _ntt([(x << D) % Q for x in t1[i]])
        w_approx = _intt([(acc[n] - c_hat[n] * t1_hat[n]) % Q for n in range(256)])
        w1_bits.append([_use_hint(h[i][n], w_approx[n], gamma2) for n in range(256)])
    for poly in w1_bits:
        v = 0
        for n, x in enumerate(poly):
            v |= x << (w1bits * n)
        w1 += v.to_bytes(32 * w1bits, "little")
    c_check = hashlib.shake_256(mu + bytes(w1)).digest(c_len)
    return c_check == c_tilde


def valid_public(params: str, pk) -> bool:
    """Tercera revisión de L3 (T8): una llave ML-DSA que se puede FIJAR: el tamaño de su parametrización y t1 no nulo.
    Con t1 = 0, w'₁ = HighBits(A·z) ya no depende de ningún secreto y cualquiera fabrica firmas que verifican."""
    if params not in PARAMS or not isinstance(pk, (bytes, bytearray)):
        return False
    k = PARAMS[params][0]
    return len(pk) == 32 + 320 * k and any(pk[32:])


def verify(params: str, pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """ML-DSA.Verify (FIPS 204, Alg. 3): la interfaz pura, con contexto (OpenPGP usa el vacío)."""
    if params not in PARAMS or len(ctx) > 255:
        return False
    try:
        return verify_internal(params, bytes(pk), bytes([0, len(ctx)]) + bytes(ctx) + bytes(message), bytes(sig))
    except (IndexError, ValueError):
        return False

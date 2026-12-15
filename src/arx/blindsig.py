"""Arx · blindsig — firmas RSA ciegas (RFC 9474, RSABSSA-SHA384-PSS-Randomized). Solo la biblioteca estándar.

Revisión 0.1.2 de la pista canarios (R1): dar de alta canarios en el relevo es anónimo, y desde lo anónimo solo se
frena con topes y trabajo. Un nodo que late en la red de Arx puede pedir a la autoridad TICKETS: la autoridad firma a
ciegas un mensaje que no ve (blinded), el nodo quita el cegado (finalize) y tiene una firma RSA-PSS normal sobre un
mensaje que la autoridad nunca vio. Al dar de alta un canario, el ticket demuestra «esto lo pidió un nodo de la red»
sin decir cuál: el relevo verifica la firma (WebCrypto, RSA-PSS SHA-384, sal de 48) y apunta su resumen como gastado.

Lo que cuida este fichero: el factor de cegado r uniforme en [1, n) y coprimo con n; m coprimo con n; la firma ciega
se comprueba (s^e == z) antes de devolverla (fallo inducido: un s erróneo filtraría un factor de n con CRT); la firma
final se verifica antes de entregarla; I2OSP con la longitud del módulo. Python no da tiempo constante en enteros
grandes: la autoridad firma en su máquina (el NAS), sin que nadie mida sus tiempos de cerca.
"""
from __future__ import annotations

import hashlib
import math
import os
import secrets

HASH = hashlib.sha384
HLEN = 48
SLEN = 48
PREFIX_LEN = 32
E = 65537


def _i2osp(x: int, n: int) -> bytes:
    return x.to_bytes(n, "big")


def _os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    for c in range(-(-length // HLEN)):
        out += HASH(seed + c.to_bytes(4, "big")).digest()
    return out[:length]


def _emsa_pss_encode(msg: bytes, em_bits: int, salt: bytes) -> bytes:
    em_len = -(-em_bits // 8)
    m_hash = HASH(msg).digest()
    if em_len < HLEN + SLEN + 2:
        raise ValueError("encoding error")
    h = HASH(b"\x00" * 8 + m_hash + salt).digest()
    db = b"\x00" * (em_len - SLEN - HLEN - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, _mgf1(h, em_len - HLEN - 1)))
    first = masked[0] & (0xFF >> (8 * em_len - em_bits))
    return bytes([first]) + masked[1:] + h + b"\xbc"


def _emsa_pss_verify(msg: bytes, em: bytes, em_bits: int) -> bool:
    em_len = -(-em_bits // 8)
    if len(em) != em_len or em_len < HLEN + SLEN + 2 or em[-1] != 0xBC:
        return False
    masked, h = em[:em_len - HLEN - 1], em[em_len - HLEN - 1:-1]
    if masked[0] & ~(0xFF >> (8 * em_len - em_bits)) & 0xFF:
        return False
    db = bytearray(a ^ b for a, b in zip(masked, _mgf1(h, em_len - HLEN - 1)))
    db[0] &= 0xFF >> (8 * em_len - em_bits)
    pad = em_len - HLEN - SLEN - 2
    if any(db[:pad]) or db[pad] != 1:
        return False
    salt = bytes(db[-SLEN:])
    return secrets.compare_digest(HASH(b"\x00" * 8 + HASH(msg).digest() + salt).digest(), h)


# ── llaves ───────────────────────────────────────────────────────────────────
def _probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int) -> int:
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if math.gcd(p - 1, E) == 1 and _probable_prime(p):
            return p


def generate(bits: int = 2048) -> dict:
    """{n, e, d, p, q} (enteros). RFC 9474 pide al menos 2048 bits."""
    if bits < 2048:
        raise ValueError("at least 2048 bits")
    while True:
        p, q = _prime(bits // 2), _prime(bits - bits // 2)
        n = p * q
        if p != q and n.bit_length() == bits:
            d = pow(E, -1, (p - 1) * (q - 1))
            return {"n": n, "e": E, "d": d, "p": p, "q": q}


def public(key: dict) -> dict:
    return {"n": key["n"], "e": key["e"]}


def _mod_len(n: int) -> int:
    return -(-n.bit_length() // 8)


# ── el protocolo ─────────────────────────────────────────────────────────────
def prepare(msg: bytes, _prefix: bytes | None = None) -> bytes:
    """PrepareRandomize: 32 bytes aleatorios delante del mensaje (input_msg). `_prefix`: solo para el KAT del RFC."""
    return (_prefix if _prefix is not None else os.urandom(PREFIX_LEN)) + msg


def blind(pk: dict, input_msg: bytes, _salt: bytes | None = None, _r: int | None = None) -> tuple[bytes, int]:
    """(blinded_msg, inv): lo que va a la autoridad y lo que el cliente guarda para quitar el cegado. `_salt` y `_r`:
    solo para el KAT del RFC 9474 (Apéndice A); en uso, siempre aleatorios."""
    n, e = pk["n"], pk["e"]
    em = _emsa_pss_encode(input_msg, n.bit_length() - 1, _salt if _salt is not None else os.urandom(SLEN))
    m = _os2ip(em)
    if math.gcd(m, n) != 1:
        raise ValueError("invalid input")
    while True:
        r = _r if _r is not None else secrets.randbelow(n - 1) + 1
        if math.gcd(r, n) == 1:
            break
        if _r is not None:
            raise ValueError("blinding error")
    inv = pow(r, -1, n)
    return _i2osp(m * pow(r, e, n) % n, _mod_len(n)), inv


def blind_sign(sk: dict, blinded_msg: bytes) -> bytes:
    """La firma ciega (la autoridad): s = z^d mod n, comprobada antes de devolverla."""
    n = sk["n"]
    if len(blinded_msg) != _mod_len(n):
        raise ValueError("unexpected input size")
    z = _os2ip(blinded_msg)
    if z >= n:
        raise ValueError("message representative out of range")
    p, q, d = sk["p"], sk["q"], sk["d"]
    sp, sq = pow(z % p, d % (p - 1), p), pow(z % q, d % (q - 1), q)   # CRT
    s = (sq + q * ((pow(q, -1, p) * (sp - sq)) % p)) % n
    if pow(s, sk["e"], n) != z:
        raise ValueError("signing failure")
    return _i2osp(s, _mod_len(n))


def finalize(pk: dict, input_msg: bytes, blind_sig: bytes, inv: int) -> bytes:
    """La firma RSA-PSS de input_msg (verificada), sin el cegado."""
    n = pk["n"]
    if len(blind_sig) != _mod_len(n):
        raise ValueError("unexpected input size")
    sig = _i2osp(_os2ip(blind_sig) * inv % n, _mod_len(n))
    if not verify(pk, input_msg, sig):
        raise ValueError("invalid signature")
    return sig


def verify(pk: dict, input_msg: bytes, sig: bytes) -> bool:
    """RSASSA-PSS-VERIFY (SHA-384, MGF1-SHA384, sal de 48) de input_msg."""
    n, e = pk["n"], pk["e"]
    if len(sig) != _mod_len(n):
        return False
    s = _os2ip(sig)
    if s >= n:
        return False
    em_bits = n.bit_length() - 1
    return _emsa_pss_verify(input_msg, _i2osp(pow(s, e, n), -(-em_bits // 8)), em_bits)


def jwk(pk: dict) -> dict:
    """La pública en JWK (para el Worker: WebCrypto RSA-PSS)."""
    import base64

    def b64u(x: int) -> str:
        return base64.urlsafe_b64encode(x.to_bytes(-(-x.bit_length() // 8), "big")).decode().rstrip("=")
    return {"kty": "RSA", "n": b64u(pk["n"]), "e": b64u(pk["e"]), "alg": "PS384", "ext": True}

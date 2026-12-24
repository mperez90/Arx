"""Arx · sealbox — una muestra cifrada para cada jurado de la red de Arx (rc11). Solo stdlib.

Una muestra (el binario de un intruso) viaja por el Worker de la red hasta los jurados de su caso. El Worker no debe
poder leerla (Cloudflare nunca aloja malware ni ficheros de un cliente) y cada jurado solo debe poder abrir la suya:

  · Una llave de contenido aleatoria por muestra: ChaCha20-Poly1305 (RFC 8439) con nonce 0, porque cada llave cifra
    una sola cosa. AAD = el contexto canónico (red, caso, sha256 de la muestra): no se puede mover a otro caso.
  · Esa llave, envuelta para cada jurado: X25519 efímera (RFC 7748) contra su llave X25519, HKDF-SHA256 (RFC 5869) con
    sal = efímera ‖ la del jurado e info atada al caso, al jurado y a la muestra; y otra vez ChaCha20-Poly1305.

Lo que cuida este fichero: el escalar X25519 se fija («clamp») y del punto se ignora el bit 255; un secreto compartido
todo ceros (punto de orden pequeño) se rechaza; la etiqueta Poly1305 se compara en tiempo constante ANTES de
descifrar; los tamaños se miran antes de nada. ChaCha20-Poly1305 no dice quién mandó la muestra: el jurado exige que
su sha256 esté en la lista que firmó quien informa (peers.py), no aquí.

Python no da tiempo constante en enteros grandes: aquí no hace falta (nadie mide cuánto tarda un jurado en abrir una
muestra), pero no se use esto para un servicio que descifre a petición de otros.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct

# ── X25519 (RFC 7748) ────────────────────────────────────────────────────────
_P = 2 ** 255 - 19
_A24 = 121665
BASE = (9).to_bytes(32, "little")


def _clamp(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    """El producto escalar de X25519: k (32 bytes, se fija) por el punto u (32 bytes, sin el bit 255)."""
    if len(k) != 32 or len(u) != 32:
        raise ValueError("x25519 takes 32-byte inputs")
    scalar = _clamp(k)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) * (da + cb) % _P
        z3 = x1 * (da - cb) * (da - cb) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def x25519_keypair(secret: bytes | None = None) -> tuple[bytes, bytes]:
    """(secreta, pública). La secreta: 32 bytes aleatorios (se fijan al usarse)."""
    secret = secret if secret is not None else os.urandom(32)
    return secret, x25519(secret, BASE)


def shared(secret: bytes, public: bytes) -> bytes:
    """El secreto compartido, o ValueError si es todo ceros (la otra parte mandó un punto de orden pequeño)."""
    out = x25519(secret, public)
    if hmac.compare_digest(out, bytes(32)):
        raise ValueError("small-order X25519 point")
    return out


# ── HKDF-SHA256 (RFC 5869) ───────────────────────────────────────────────────
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if length > 255 * 32:
        raise ValueError("hkdf length too large")
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


# ── ChaCha20 y Poly1305 (RFC 8439) ───────────────────────────────────────────
_M32 = 0xFFFFFFFF
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl(v: int, c: int) -> int:
    return ((v << c) & _M32) | (v >> (32 - c))


def _block_words(key_words: tuple, counter: int, nonce_words: tuple) -> list[int]:
    s = [*_SIGMA, *key_words, counter & _M32, *nonce_words]
    x = list(s)
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & _M32
            x[d] = _rotl(x[d] ^ x[a], 16)
            x[c] = (x[c] + x[d]) & _M32
            x[b] = _rotl(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & _M32
            x[d] = _rotl(x[d] ^ x[a], 8)
            x[c] = (x[c] + x[d]) & _M32
            x[b] = _rotl(x[b] ^ x[c], 7)
    return [(x[i] + s[i]) & _M32 for i in range(16)]


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("chacha20 takes a 32-byte key and a 12-byte nonce")
    return struct.pack("<16I", *_block_words(struct.unpack("<8I", key), counter, struct.unpack("<3I", nonce)))


def chacha20(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    """Cifra (o descifra: es lo mismo) `data` desde el bloque `counter`."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("chacha20 takes a 32-byte key and a 12-byte nonce")
    if counter + (len(data) + 63) // 64 > 2 ** 32:
        raise ValueError("chacha20 counter overflow")
    kw, nw = struct.unpack("<8I", key), struct.unpack("<3I", nonce)
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = struct.pack("<16I", *_block_words(kw, counter + i // 64, nw))
        chunk = data[i:i + 64]
        n = len(chunk)
        out[i:i + n] = (int.from_bytes(chunk, "little") ^ int.from_bytes(ks[:n], "little")).to_bytes(n, "little")
    return bytes(out)


_P1305 = (1 << 130) - 5


def poly1305(key: bytes, msg: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("poly1305 takes a 32-byte key")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(n: int) -> bytes:
    return bytes((16 - n % 16) % 16)


def _mac_data(aad: bytes, ct: bytes) -> bytes:
    return aad + _pad16(len(aad)) + ct + _pad16(len(ct)) + struct.pack("<QQ", len(aad), len(ct))


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305: cifrado ‖ etiqueta (16 bytes)."""
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20(key, 1, nonce, plaintext)
    return ct + poly1305(otk, _mac_data(aad, ct))


def aead_decrypt(key: bytes, nonce: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """El claro, o ValueError si la etiqueta no cuadra (no se descifra nada antes de comprobarla)."""
    if len(blob) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = blob[:-16], blob[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    if not hmac.compare_digest(poly1305(otk, _mac_data(aad, ct)), tag):
        raise ValueError("authentication failed")
    return chacha20(key, 1, nonce, ct)


# ── la caja: muestra cifrada una vez, llave envuelta por jurado ──────────────
_NONCE0 = bytes(12)
MAX_SAMPLE = 1024 * 1024


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "backslashreplace")


def sample_aad(net: str, case_id: str, sample_sha256: str) -> bytes:
    return _canon({"ctx": "arx-sample-v1", "net": net, "case_id": case_id, "sample_sha256": sample_sha256})


def wrap_aad(net: str, case_id: str, sample_sha256: str, juror_pk: str, juror_x25519: str) -> bytes:
    return _canon({"ctx": "arx-wrap-v1", "net": net, "case_id": case_id, "sample_sha256": sample_sha256,
                   "juror_pk": juror_pk, "juror_x25519": juror_x25519})


def encrypt_sample(data: bytes, net: str, case_id: str) -> tuple[bytes, bytes, str]:
    """(llave de contenido, cifrado, sha256 del claro). La llave no se guarda: solo se envuelve para cada jurado."""
    if len(data) > MAX_SAMPLE:
        raise ValueError("sample too large")
    sha = hashlib.sha256(data).hexdigest()
    key = os.urandom(32)
    return key, aead_encrypt(key, _NONCE0, data, sample_aad(net, case_id, sha)), sha


def _kek(shared_secret: bytes, eph_pub: bytes, juror_x: bytes, case_id: str, juror_pk: str, sha: str) -> bytes:
    info = b"arx-sealbox-v1" + case_id.encode() + juror_pk.encode() + sha.encode()
    return hkdf(shared_secret, eph_pub + juror_x, info, 32)


def wrap_key(key: bytes, net: str, case_id: str, sha: str, juror_pk: str, juror_x25519: str) -> dict:
    """La llave de contenido, envuelta para un jurado (su pública X25519 en hex)."""
    juror_x = bytes.fromhex(juror_x25519)
    if len(juror_x) != 32 or len(key) != 32:
        raise ValueError("bad key size")
    eph_sec, eph_pub = x25519_keypair()
    kek = _kek(shared(eph_sec, juror_x), eph_pub, juror_x, case_id, juror_pk, sha)
    blob = aead_encrypt(kek, _NONCE0, key, wrap_aad(net, case_id, sha, juror_pk, juror_x25519))
    return {"eph": eph_pub.hex(), "key": blob.hex()}


def unwrap_key(wrap: dict, x_secret: bytes, net: str, case_id: str, sha: str, juror_pk: str) -> bytes:
    """La llave de contenido, abierta con la secreta X25519 de este jurado. ValueError si no es para él."""
    eph = bytes.fromhex(str(wrap.get("eph") or ""))
    blob = bytes.fromhex(str(wrap.get("key") or ""))
    if len(eph) != 32 or len(blob) != 48:
        raise ValueError("bad wrap")
    juror_x = x25519(x_secret, BASE)
    kek = _kek(shared(x_secret, eph), eph, juror_x, case_id, juror_pk, sha)
    return aead_decrypt(kek, _NONCE0, blob, wrap_aad(net, case_id, sha, juror_pk, juror_x.hex()))


def decrypt_sample(key: bytes, blob: bytes, net: str, case_id: str, sha: str) -> bytes:
    """El claro de la muestra; ValueError si no cuadra la etiqueta o su sha256 no es el anunciado."""
    if len(blob) > MAX_SAMPLE + 16:
        raise ValueError("sample too large")
    data = aead_decrypt(key, _NONCE0, blob, sample_aad(net, case_id, sha))
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), sha):
        raise ValueError("sample hash mismatch")
    return data


# ── a una llave pública (rc12: la prueba de instancia, solo para la autoridad) ──
# Llave efímera X25519 → secreto compartido → HKDF (sal: las dos públicas; info: el contexto) → ChaCha20-Poly1305 con
# nonce cero (la llave es de un solo uso). Formato: efímera (32) ‖ cifrado ‖ etiqueta (16). `aad` ata el sobre a su
# contexto (red, nodo, latido): pegado en otro, no abre.
SEAL_MAX = 16 * 1024


def seal_to(public: bytes, data: bytes, aad: bytes, *, _eph: bytes | None = None) -> bytes:
    """`_eph`: solo para los vectores compartidos con el Worker (0.1.2 · canarios); en uso, siempre aleatoria."""
    if len(public) != 32 or len(data) > SEAL_MAX:
        raise ValueError("bad key or too large")
    eph_secret, eph_public = x25519_keypair(_eph)
    key = hkdf(shared(eph_secret, public), eph_public + public, b"arx-seal-to-v1|" + aad)
    return eph_public + aead_encrypt(key, _NONCE0, data, aad)


def open_from(secret: bytes, blob: bytes, aad: bytes) -> bytes:
    """El claro, o ValueError (sobre corto, punto de orden pequeño, otra llave u otro contexto)."""
    if len(blob) < 32 + 16 or len(blob) > 32 + SEAL_MAX + 16:
        raise ValueError("bad sealed blob")
    eph_public = blob[:32]
    public = x25519(secret, BASE)
    key = hkdf(shared(secret, eph_public), eph_public + public, b"arx-seal-to-v1|" + aad)
    return aead_decrypt(key, _NONCE0, blob[32:], aad)

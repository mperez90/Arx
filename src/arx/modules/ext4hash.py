"""Arx · ext4hash — el orden en que ext4 devuelve los nombres de un directorio (rc8, cebos contra ransomware).

En ext4 con `dir_index` (lo normal), `readdir` devuelve las entradas de un directorio indexado, y también de uno de un
solo bloque, ordenadas por el hash de su nombre (`ext4_dx_readdir`). Ese hash es half_md4 o TEA, con la semilla del
sistema de ficheros (`s_hash_seed`, en el superbloque) y su variante con o sin signo. Quien recorre un directorio en el
orden en que se lo da el núcleo (casi todo el ransomware: listar y cifrar) encuentra primero el nombre con el hash más
bajo. Arx calcula ese hash para poner un cebo el PRIMERO de cada directorio de datos.

Esto es una copia fiel de fs/ext4/hash.c y lib/halfmd4.c (Linux), en Python puro y sin E/S salvo `superblock()`, que
lee 1 KB del dispositivo (solo lectura, como root). Lo comprueba `os.listdir` después de crear el cebo: si el orden
real no es el calculado, se dice y no se confía en él.
"""
from __future__ import annotations

import os
import struct

DX_HASH_LEGACY, DX_HASH_HALF_MD4, DX_HASH_TEA = 0, 1, 2
DX_HASH_LEGACY_UNSIGNED, DX_HASH_HALF_MD4_UNSIGNED, DX_HASH_TEA_UNSIGNED = 3, 4, 5
DX_HASH_SIPHASH = 6
EXT2_FLAGS_SIGNED_HASH, EXT2_FLAGS_UNSIGNED_HASH = 0x0001, 0x0002
EXT4_FEATURE_COMPAT_DIR_INDEX = 0x0020
EXT4_HTREE_EOF_32BIT = (1 << 31) - 1
MAGIC = 0xEF53
_M = 0xFFFFFFFF
_DELTA = 0x9E3779B9
_K2, _K3 = 0o13240474631, 0o15666365641
REST_EVERY = 256   # nombres entre dos descansos de quien busca en segundo plano


def _half_md4(buf: list[int], data: list[int]) -> None:
    """Las 24 vueltas de half_md4, escritas una a una: se llama una vez por nombre probado, y ahí una llamada por
    operación costaba más que la cuenta."""
    a, b, c, d = buf
    d0, d1, d2, d3, d4, d5, d6, d7 = data
    # ronda 1
    t = (a + (d ^ (b & (c ^ d))) + d0) & _M
    a = (t << 3 | t >> 29) & _M
    t = (d + (c ^ (a & (b ^ c))) + d1) & _M
    d = (t << 7 | t >> 25) & _M
    t = (c + (b ^ (d & (a ^ b))) + d2) & _M
    c = (t << 11 | t >> 21) & _M
    t = (b + (a ^ (c & (d ^ a))) + d3) & _M
    b = (t << 19 | t >> 13) & _M
    t = (a + (d ^ (b & (c ^ d))) + d4) & _M
    a = (t << 3 | t >> 29) & _M
    t = (d + (c ^ (a & (b ^ c))) + d5) & _M
    d = (t << 7 | t >> 25) & _M
    t = (c + (b ^ (d & (a ^ b))) + d6) & _M
    c = (t << 11 | t >> 21) & _M
    t = (b + (a ^ (c & (d ^ a))) + d7) & _M
    b = (t << 19 | t >> 13) & _M
    # ronda 2
    t = (a + ((b & c) + ((b ^ c) & d)) + d1 + _K2) & _M
    a = (t << 3 | t >> 29) & _M
    t = (d + ((a & b) + ((a ^ b) & c)) + d3 + _K2) & _M
    d = (t << 5 | t >> 27) & _M
    t = (c + ((d & a) + ((d ^ a) & b)) + d5 + _K2) & _M
    c = (t << 9 | t >> 23) & _M
    t = (b + ((c & d) + ((c ^ d) & a)) + d7 + _K2) & _M
    b = (t << 13 | t >> 19) & _M
    t = (a + ((b & c) + ((b ^ c) & d)) + d0 + _K2) & _M
    a = (t << 3 | t >> 29) & _M
    t = (d + ((a & b) + ((a ^ b) & c)) + d2 + _K2) & _M
    d = (t << 5 | t >> 27) & _M
    t = (c + ((d & a) + ((d ^ a) & b)) + d4 + _K2) & _M
    c = (t << 9 | t >> 23) & _M
    t = (b + ((c & d) + ((c ^ d) & a)) + d6 + _K2) & _M
    b = (t << 13 | t >> 19) & _M
    # ronda 3
    t = (a + (b ^ c ^ d) + d3 + _K3) & _M
    a = (t << 3 | t >> 29) & _M
    t = (d + (a ^ b ^ c) + d7 + _K3) & _M
    d = (t << 9 | t >> 23) & _M
    t = (c + (d ^ a ^ b) + d2 + _K3) & _M
    c = (t << 11 | t >> 21) & _M
    t = (b + (c ^ d ^ a) + d6 + _K3) & _M
    b = (t << 15 | t >> 17) & _M
    t = (a + (b ^ c ^ d) + d1 + _K3) & _M
    a = (t << 3 | t >> 29) & _M
    t = (d + (a ^ b ^ c) + d5 + _K3) & _M
    d = (t << 9 | t >> 23) & _M
    t = (c + (d ^ a ^ b) + d0 + _K3) & _M
    c = (t << 11 | t >> 21) & _M
    t = (b + (c ^ d ^ a) + d4 + _K3) & _M
    b = (t << 15 | t >> 17) & _M
    buf[0] = (buf[0] + a) & _M
    buf[1] = (buf[1] + b) & _M
    buf[2] = (buf[2] + c) & _M
    buf[3] = (buf[3] + d) & _M


def _tea(buf: list[int], data: list[int]) -> None:
    s = 0
    b0, b1 = buf[0], buf[1]
    a, b, c, d = data
    for _ in range(16):
        s = (s + _DELTA) & _M
        b0 = (b0 + ((((b1 << 4) + a) & _M) ^ ((b1 + s) & _M) ^ (((b1 >> 5) + b) & _M))) & _M
        b1 = (b1 + ((((b0 << 4) + c) & _M) ^ ((b0 + s) & _M) ^ (((b0 >> 5) + d) & _M))) & _M
    buf[0] = (buf[0] + b0) & _M
    buf[1] = (buf[1] + b1) & _M


def _str2hashbuf(msg: bytes, length: int, num: int, signed: bool) -> list[int]:
    pad = (length | (length << 8)) & _M
    pad = (pad | (pad << 16)) & _M
    if not signed or msg.isascii():   # sin bytes con signo, las palabras son los propios bytes: de una vez
        full, rest = divmod(min(length, num * 4), 4)
        out = list(struct.unpack_from(f">{full}I", msg))
        if full < num:
            val = pad
            for ch in msg[full * 4:full * 4 + rest]:
                val = (ch + (val << 8)) & _M
            out.append(val)
            out += [pad] * (num - full - 1)
        return out
    val = pad
    out: list[int] = []
    if length > num * 4:
        length = num * 4
    for i in range(length):
        ch = msg[i]
        if signed and ch >= 128:
            ch -= 256
        val = (ch + (val << 8)) & _M
        if i % 4 == 3:
            out.append(val)
            val = pad
            num -= 1
    num -= 1
    if num >= 0:
        out.append(val)
    while True:
        num -= 1
        if num < 0:
            break
        out.append(pad)
    return out


def _legacy(name: bytes, signed: bool) -> int:
    h0, h1 = 0x12A3FE2D, 0x37ABE8F9
    for ch in name:
        if signed and ch >= 128:
            ch -= 256
        h = (h1 + (h0 ^ ((ch * 7152373) & _M))) & _M
        if h & 0x80000000:
            h = (h - 0x7FFFFFFF) & _M
        h1, h0 = h0, h
    return (h0 << 1) & _M


def dirhash(name: str | bytes, version: int = DX_HASH_HALF_MD4, seed: tuple | list | None = None) -> tuple[int, int]:
    """(hash, minor_hash) de un nombre, como ext4fs_dirhash. `version` ya resuelta (con o sin signo)."""
    raw = name.encode("utf-8", "surrogateescape") if isinstance(name, str) else bytes(name)
    buf = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    if seed and any(seed):
        buf = [int(x) & _M for x in seed]
    minor = 0
    if version in (DX_HASH_LEGACY, DX_HASH_LEGACY_UNSIGNED):
        h = _legacy(raw, signed=version == DX_HASH_LEGACY)
    elif version in (DX_HASH_HALF_MD4, DX_HASH_HALF_MD4_UNSIGNED):
        signed, p, n = version == DX_HASH_HALF_MD4, 0, len(raw)
        while n > 0:
            _half_md4(buf, _str2hashbuf(raw[p:], n, 8, signed))
            n -= 32
            p += 32
        h, minor = buf[1], buf[2]
    elif version in (DX_HASH_TEA, DX_HASH_TEA_UNSIGNED):
        signed, p, n = version == DX_HASH_TEA, 0, len(raw)
        while n > 0:
            _tea(buf, _str2hashbuf(raw[p:], n, 4, signed))
            n -= 16
            p += 16
        h, minor = buf[0], buf[1]
    else:
        raise ValueError("hash version")
    h &= ~1 & _M
    if h == (EXT4_HTREE_EOF_32BIT << 1):
        h = (EXT4_HTREE_EOF_32BIT - 1) << 1
    return h, minor


def parse_superblock(raw: bytes) -> dict | None:
    """Lo que importa del superbloque (los 1024 bytes que empiezan en el byte 1024 del dispositivo)."""
    if len(raw) < 0x168 or struct.unpack_from("<H", raw, 0x38)[0] != MAGIC:
        return None
    compat = struct.unpack_from("<I", raw, 0x5C)[0]
    seed = struct.unpack_from("<4I", raw, 0xEC)
    version = raw[0xFC]
    flags = struct.unpack_from("<I", raw, 0x160)[0]
    if version <= DX_HASH_TEA and flags & EXT2_FLAGS_UNSIGNED_HASH:
        version += 3   # el núcleo hace lo mismo: s_hash_unsigned
    return {"dir_index": bool(compat & EXT4_FEATURE_COMPAT_DIR_INDEX), "seed": seed, "version": version}


def device_of(path: str) -> str | None:
    """El dispositivo de bloques del sistema de ficheros de `path` (/dev/<nombre> por su mayor:menor)."""
    try:
        st = os.stat(path)
        link = os.readlink(f"/sys/dev/block/{os.major(st.st_dev)}:{os.minor(st.st_dev)}")
    except OSError:
        return None
    dev = "/dev/" + os.path.basename(link)
    return dev if os.path.exists(dev) else None


def superblock(path: str) -> dict | None:
    """La semilla y la versión de hash del ext4 que contiene `path`, leídas del dispositivo (solo lectura)."""
    dev = device_of(path)
    if not dev:
        return None
    try:
        fd = os.open(dev, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        raw = os.pread(fd, 1024, 1024)
    except OSError:
        return None
    finally:
        os.close(fd)
    return parse_superblock(raw)


def first_name(existing, sb: dict, make, tries: int = 200_000, rest=None) -> str | None:
    """Un nombre (de `make(i)`) cuyo hash quede por debajo de todos los de `existing`: el primero del directorio para
    readdir. None si no se encontró en `tries` intentos (un directorio enorme con un nombre de hash casi 0).
    `rest`, si se da, se llama cada REST_EVERY nombres: quien busca en segundo plano cede ahí la CPU."""
    version, seed = sb["version"], sb["seed"]
    existing = set(existing)
    low = None
    for i, n in enumerate(existing, 1):
        h = dirhash(n, version, seed)
        if low is None or h < low:
            low = h
        if rest is not None and not i % REST_EVERY:
            rest()
    for i in range(tries):
        if rest is not None and i and not i % REST_EVERY:
            rest()
        cand = make(i)
        if cand in existing:
            continue
        if low is None or dirhash(cand, version, seed) < low:
            return cand
    return None

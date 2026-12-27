"""Arx · ext4raw: ext4 leído directamente del dispositivo, sin pasar por el sistema de ficheros (rc10, plan 4a)

Un rootkit de kernel esconde un fichero enganchando lo que lista directorios (getdents, filldir): a partir de ahí
mienten `ls`, la libc y hasta la llamada al sistema cruda, porque todas pasan por el mismo kernel. Lo que no engancha
es la lectura del dispositivo de bloques: los bloques del directorio están ahí con todos sus nombres.

Esto lee lo justo de ext4 para listar un directorio y leer un fichero: superbloque, descriptores de grupo, inodos,
árboles de extents (y bloques indirectos de ext2/3), entradas de directorio (lineales: el índice htree está hecho para
que un lector lineal lo vea como entradas vacías) y datos en línea. Solo lectura y en Python puro. Se lee el
dispositivo con E/S normal (no O_DIRECT): los metadatos de ext4 viven en la caché del propio dispositivo, así que se
ve lo último aunque aún no esté en el disco.

Los descriptores de grupo van seguidos tras el superbloque o, con meta_bg, repartidos: uno de sus bloques al principio de
cada tramo de grupos. Lo que no reconoce se dice, y nunca acusa de más.
"""
from __future__ import annotations

import io
import os
import stat
import struct

MAGIC = 0xEF53
EXTENT_MAGIC = 0xF30A
ROOT_INO = 2
INCOMPAT_FILETYPE, INCOMPAT_META_BG, INCOMPAT_EXTENTS, INCOMPAT_64BIT = 0x2, 0x10, 0x40, 0x80
RO_SPARSE_SUPER, COMPAT_SPARSE_SUPER2 = 0x1, 0x200
EXTENTS_FL, INLINE_DATA_FL, ENCRYPT_FL = 0x80000, 0x10000000, 0x800
MAX_DEPTH = 5
MAX_EXTENTS = 100_000
MAX_DIR_BYTES = 64 << 20
FT = {1: "file", 2: "dir", 3: "chr", 4: "blk", 5: "fifo", 6: "sock", 7: "link"}


class NotExt4(Exception):
    pass


class Reader(io.RawIOBase):
    """Un fichero leído en orden, con `read` y nada más, a partir de sus trozos."""

    def __init__(self, chunks):
        self._chunks, self._left = chunks, memoryview(b"")

    def readable(self) -> bool:
        return True

    def readinto(self, into) -> int:
        while not self._left:
            piece = next(self._chunks, None)
            if piece is None:
                return 0
            self._left = memoryview(piece)
        n = min(len(into), len(self._left))
        into[:n], self._left = self._left[:n], self._left[n:]
        return n


class Ext4:
    root = ROOT_INO

    def __init__(self, fd: int, offset: int = 0):
        self.fd, self.base = fd, offset
        sb = self._pread(1024, 1024)
        if len(sb) < 1024 or struct.unpack_from("<H", sb, 0x38)[0] != MAGIC:
            raise NotExt4("no ext2/3/4 superblock")
        self.first_data_block = struct.unpack_from("<I", sb, 0x14)[0]
        self.block_size = 1024 << struct.unpack_from("<I", sb, 0x18)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        rev = struct.unpack_from("<I", sb, 0x4C)[0]
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0] if rev >= 1 else 128
        self.incompat = struct.unpack_from("<I", sb, 0x60)[0]
        self.is64 = bool(self.incompat & INCOMPAT_64BIT)
        self.desc_size = (struct.unpack_from("<H", sb, 0xFE)[0] or 32) if self.is64 else 32
        self.meta_bg = bool(self.incompat & INCOMPAT_META_BG)
        self.first_meta_bg = struct.unpack_from("<I", sb, 0x104)[0] if self.meta_bg else 0
        self.blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
        self.sparse = bool(struct.unpack_from("<I", sb, 0x64)[0] & RO_SPARSE_SUPER)
        self.backups = struct.unpack_from("<II", sb, 0x24C) \
            if struct.unpack_from("<I", sb, 0x5C)[0] & COMPAT_SPARSE_SUPER2 else None
        if not (1024 <= self.block_size <= 65536 and self.inodes_per_group and 128 <= self.inode_size <= 4096
                and self.desc_size in (32, 64, 128, 256, 512, 1024)):
            raise NotExt4("implausible superblock")
        if self.meta_bg and not self.blocks_per_group:
            raise NotExt4("implausible superblock")
        self._tables: dict[int, int] = {}
        self._dirs: dict[int, dict] = {}      # listados por inodo (verify-disk resuelve miles de rutas)

    # E/S
    def _pread(self, n: int, off: int) -> bytes:
        return os.pread(self.fd, n, self.base + off)

    def block(self, n: int, count: int = 1) -> bytes:
        return self._pread(self.block_size * count, n * self.block_size)

    # inodos
    def _has_super(self, group: int) -> bool:
        """¿Empieza ese grupo con una copia del superbloque?"""
        if group == 0:
            return True
        if self.backups is not None:
            return group in self.backups
        if group == 1 or not self.sparse:
            return True
        for base in (3, 5, 7):
            n = base
            while n < group:
                n *= base
            if n == group:
                return True
        return False

    def _desc_block(self, group: int) -> int:
        """El bloque donde está el descriptor de ese grupo."""
        per = self.block_size // self.desc_size
        nr = group // per
        if not self.meta_bg or nr < self.first_meta_bg:
            return 1024 // self.block_size + 1 + nr       # seguidos, tras el superbloque
        first = nr * per                                  # el primer grupo del tramo guarda los de todo el tramo
        after = int(self._has_super(first))
        if self.block_size == 1024 and nr == 0 and self.first_data_block == 0:
            after += 1
        return self.first_data_block + first * self.blocks_per_group + after

    def _inode_table(self, group: int) -> int:
        if group not in self._tables:
            at = self._desc_block(group) * self.block_size + group % (self.block_size // self.desc_size) * self.desc_size
            raw = self._pread(self.desc_size, at)
            lo = struct.unpack_from("<I", raw, 0x8)[0]
            hi = struct.unpack_from("<I", raw, 0x28)[0] if self.is64 and self.desc_size >= 64 else 0
            self._tables[group] = lo | (hi << 32)
        return self._tables[group]

    def inode(self, ino: int) -> dict:
        if ino < 1:
            raise ValueError("inode")
        group, idx = divmod(ino - 1, self.inodes_per_group)
        raw = self._pread(self.inode_size, self._inode_table(group) * self.block_size + idx * self.inode_size)
        if len(raw) < 128:
            raise ValueError("short inode")
        mode = struct.unpack_from("<H", raw, 0)[0]
        size = struct.unpack_from("<I", raw, 0x4)[0] | (struct.unpack_from("<I", raw, 0x6C)[0] << 32)
        ctime, mtime = struct.unpack_from("<ii", raw, 0xC)
        cns = mns = 0
        if len(raw) >= 0x8C and struct.unpack_from("<H", raw, 0x80)[0] >= 0xC:     # los nanosegundos y el siglo
            cx, mx = struct.unpack_from("<II", raw, 0x84)
            ctime, cns, mtime, mns = ctime + ((cx & 3) << 32), cx >> 2, mtime + ((mx & 3) << 32), mx >> 2
        return {"ino": ino, "mode": mode, "size": size, "links": struct.unpack_from("<H", raw, 0x1A)[0],
                "mtime_ns": mtime * 10**9 + mns, "ctime_ns": ctime * 10**9 + cns,
                "flags": struct.unpack_from("<I", raw, 0x20)[0], "block": raw[0x28:0x28 + 60],
                **{k: struct.unpack_from("<H", raw, lo)[0] | struct.unpack_from("<H", raw, hi)[0] << 16
                   for k, lo, hi in (("uid", 0x02, 0x78), ("gid", 0x18, 0x7A))}}

    # dónde están los datos: (bloque lógico, bloque físico, cuántos; inicializado)
    def extents(self, ino: dict) -> list[tuple[int, int, int, bool]]:
        if ino["flags"] & EXTENTS_FL:
            out: list = []
            self._walk(ino["block"], 0, out)
            return out
        return self._indirect(ino)

    def _walk(self, node: bytes, depth: int, out: list) -> None:
        magic, entries, _max, level = struct.unpack_from("<HHHH", node, 0)
        if magic != EXTENT_MAGIC or depth > MAX_DEPTH or 12 + entries * 12 > len(node):
            raise ValueError("bad extent node")
        for i in range(entries):
            off = 12 + i * 12
            if level == 0:
                lblk, length, hi, lo = struct.unpack_from("<IHHI", node, off)
                init = length <= 32768
                out.append((lblk, lo | (hi << 32), length if init else length - 32768, init))
                if len(out) > MAX_EXTENTS:
                    raise ValueError("too many extents")
            else:
                _lblk, lo, hi = struct.unpack_from("<IIH", node, off)
                self._walk(self.block(lo | (hi << 32)), depth + 1, out)

    def _indirect(self, ino: dict) -> list[tuple[int, int, int, bool]]:
        ptrs = struct.unpack("<15I", ino["block"])
        per = self.block_size // 4
        out: list = []
        logical = 0

        def add(phys: int):
            nonlocal logical
            if phys:
                out.append((logical, phys, 1, True))
            logical += 1

        def level(blk: int, depth: int):
            nonlocal logical
            if not blk:
                logical += per ** depth
                return
            for p in struct.unpack(f"<{per}I", self.block(blk)):
                if depth == 1:
                    add(p)
                else:
                    level(p, depth - 1)
                if len(out) > MAX_EXTENTS:
                    raise ValueError("too many blocks")

        for p in ptrs[:12]:
            add(p)
        for i, depth in ((12, 1), (13, 2), (14, 3)):
            level(ptrs[i], depth)
        return out

    def chunks(self, ino: dict, chunk: int = 1 << 20):
        """Los datos de un fichero en orden, a trozos (los huecos, ceros): para resumir sin tenerlo entero en memoria
        (un inodo puede decir que mide un terabyte: un fichero disperso, o una imagen preparada)."""
        size = ino["size"]
        if ino["flags"] & INLINE_DATA_FL:
            yield ino["block"][:size]
            return
        bs, pos = self.block_size, 0
        for lblk, phys, count, init in sorted(self.extents(ino)):
            start = lblk * bs
            if start >= size:
                break
            if start > pos:                       # un hueco
                gap = start - pos
                while gap > 0:
                    n = min(gap, chunk)
                    yield bytes(n)
                    gap -= n
                pos = start
            end = min(start + count * bs, size)
            while pos < end:
                n = min(chunk, end - pos)
                if init:
                    off = pos - start
                    first = phys + off // bs
                    nblk = (off % bs + n + bs - 1) // bs
                    data = self.block(first, nblk)[off % bs:off % bs + n]
                    yield data if len(data) == n else data + bytes(n - len(data))
                else:
                    yield bytes(n)
                pos += n
        while pos < size:
            n = min(chunk, size - pos)
            yield bytes(n)
            pos += n

    def read(self, ino: dict, limit: int | None = None) -> bytes:
        size = ino["size"] if limit is None else min(ino["size"], limit)
        if ino["flags"] & INLINE_DATA_FL:
            return ino["block"][:size]
        buf = bytearray(size)
        bs = self.block_size
        for lblk, phys, count, init in self.extents(ino):
            start = lblk * bs
            if start >= size:
                continue
            n = min(count * bs, size - start)
            if init:
                buf[start:start + n] = self.block(phys, (n + bs - 1) // bs)[:n]
        return bytes(buf)

    def target(self, ino: dict) -> bytes:
        if ino["size"] < 60 and not ino["flags"] & (EXTENTS_FL | INLINE_DATA_FL):
            return ino["block"][:ino["size"]]             # enlace rápido: el destino va en el propio inodo
        return self.read(ino, 4096)

    def open(self, ino: dict) -> "Reader":
        return Reader(self.chunks(ino))

    # directorios
    def child(self, ino: dict, name: str):
        """El número del inodo de `name` en esa carpeta, o None."""
        hit = self.listdir(ino, cache=True).get(name)
        return None if hit is None else hit[0]

    def listdir(self, ino: dict, cache: bool = False) -> dict[str, tuple[int, str]]:
        if cache and ino["ino"] in self._dirs:
            return self._dirs[ino["ino"]]
        out = self._listdir(ino)
        if cache:
            if len(self._dirs) > 8192:
                self._dirs.clear()
            self._dirs[ino["ino"]] = out
        return out

    def _listdir(self, ino: dict) -> dict[str, tuple[int, str]]:
        if not stat.S_ISDIR(ino["mode"]) or ino["flags"] & ENCRYPT_FL:
            return {}
        out: dict[str, tuple[int, str]] = {}
        if ino["flags"] & INLINE_DATA_FL:
            parent = struct.unpack_from("<I", ino["block"], 0)[0]
            out[".."] = (parent, "dir")
            self._entries(ino["block"][4:], out)
            return out
        data = self.read(ino, MAX_DIR_BYTES)
        for off in range(0, len(data), self.block_size):
            self._entries(data[off:off + self.block_size], out)
        return out

    def _entries(self, blk: bytes, out: dict) -> None:
        pos, ft_ok = 0, bool(self.incompat & INCOMPAT_FILETYPE)
        while pos + 8 <= len(blk):
            ino, rec_len = struct.unpack_from("<IH", blk, pos)
            name_len, ftype = (blk[pos + 6], blk[pos + 7]) if ft_ok else (struct.unpack_from("<H", blk, pos + 6)[0], 0)
            if rec_len == 0 and self.block_size == 65536 and pos == 0:
                rec_len = 65536
            if rec_len < 8 or pos + rec_len > len(blk):
                break
            if ino and name_len and 8 + name_len <= rec_len:
                name = blk[pos + 8:pos + 8 + name_len].decode("utf-8", "surrogateescape")
                out[name] = (ino, FT.get(ftype, "?"))
            pos += rec_len

    def lookup(self, parts: list[str]) -> dict | None:
        ino = self.inode(ROOT_INO)
        for part in parts:
            if not part or part == ".":
                continue
            hit = self.listdir(ino).get(part)
            if hit is None:
                return None
            ino = self.inode(hit[0])
        return ino


# ── para quien llama: un directorio del sistema montado, leído por debajo ──────
def mount_point(path: str) -> str:
    path = os.path.realpath(path)
    dev = os.stat(path).st_dev
    while path != "/":
        parent = os.path.dirname(path)
        if os.stat(parent).st_dev != dev:
            return path
        path = parent
    return "/"


def fs_type(path: str, mounts: str = "/proc/self/mounts") -> str | None:
    mp = mount_point(path)
    found = None
    try:
        with open(mounts, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[1].replace("\\040", " ") == mp:
                    found = parts[2]           # el último montado en ese punto es el que se ve
    except OSError:
        return None
    return found


def fresh(fd: int) -> None:
    """Lo que se lea del dispositivo, del disco y no de su caché. La caché de un dispositivo de bloques no se entera de
    lo que se escribe por el sistema de ficheros (otra caché, y otra más si se lee el disco entero y no la partición):
    tras sync, lo limpio que tenga se descarta. Lo sucio (metadatos de ext4 aún sin escribir) no se toca."""
    try:
        os.sync()
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except (OSError, AttributeError):
        pass


def open_for(path: str, data: bool = False):
    """(Ext4 del dispositivo que contiene `path`, ruta relativa a su punto de montaje, fd) o None si no es ext4 local."""
    from arx.modules import ext4hash
    if fs_type(path) not in ("ext4", "ext3", "ext2"):
        return None
    dev = ext4hash.device_of(path)
    if not dev:
        return None
    try:
        fd = os.open(dev, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    if data:
        fresh(fd)              # se van a leer datos de ficheros, no solo directorios
    try:
        fs = Ext4(fd)
    except (NotExt4, OSError, struct.error, ValueError):
        os.close(fd)
        return None
    real = os.path.realpath(path)
    rel = os.path.relpath(real, mount_point(real))
    return fs, ([] if rel == "." else rel.split("/")), fd


def raw_listdir(path: str) -> set[str] | None:
    """Los nombres de un directorio según sus bloques en el disco; None si no se puede leer así."""
    got = open_for(path)
    if got is None:
        return None
    fs, parts, fd = got
    try:
        ino = fs.lookup(parts)
        # el mismo inodo que ve el sistema: un montaje enlazado (bind) o un subvolumen darían otra carpeta
        if ino is None or ino["ino"] != os.stat(path).st_ino:
            return None
        return {n for n in fs.listdir(ino) if n not in (".", "..")}
    except (OSError, struct.error, ValueError):
        return None
    finally:
        os.close(fd)

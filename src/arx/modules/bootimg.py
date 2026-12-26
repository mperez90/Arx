"""0.1.3 · Lee en flujo lo que hay dentro de las imágenes de arranque, sin escribir nada y sin cargarlas enteras.

Un initrd es una fila de archivos cpio (newc), sueltos o dentro de gzip, xz, bzip2, lzma, zstd o lz4, con ceros entre
ellos: el microcódigo suele ir delante, sin comprimir. El núcleo los desempaqueta uno tras otro (init/initramfs.c), y
`members` los recorre igual, dando cada fichero con sus resúmenes. Lo que no se puede leer se dice (`Unreadable`): nunca
se da por visto lo que no se vio.

Aquí también se leen, por sus formatos publicados, las secciones de un ejecutable PE, los módulos que lleva dentro una
imagen de GRUB y lo que carga en memoria un ELF."""
from __future__ import annotations

import bz2
import hashlib
import lzma
import os
import re
import stat as stat_
import struct
import subprocess
import threading
import zlib

from arx import runcmd

try:
    from compression import zstd as _native   # Python 3.14
except ImportError:
    _native = None

CHUNK = 256 * 1024
KEEP_FILE = 512 * 1024          # un texto mayor no se guarda: se juzga por su resumen
KEEP_MODULES = 4 * 1024 * 1024  # las listas de depmod
KEEP_TOTAL = 48 * 1024 * 1024
MEMBERS_MAX = 200_000
OUT_MAX = 4 * 1024 * 1024 * 1024
DEPTH_MAX = 3
NAME_MAX = 4096
LZ4_BLOCK = 8 * 1024 * 1024
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
LZ4_LEGACY = b"\x02\x21\x4c\x18"
LZMA_MEM = 100 * 1024 * 1024    # el diccionario de `xz -9` es de 64 MiB
_NEWC = re.compile(rb"07070[12][0-9A-Fa-f]{104}")
_ODD = (struct.error, IndexError, OverflowError, ValueError)
# lo que sale al leer un fichero estropeado, o de un disco que falla
DAMAGED = (OSError, EOFError, zlib.error, lzma.LZMAError, *_ODD, *((_native.ZstdError,) if _native else ()))


class Unreadable(ValueError):
    """Un trozo de la imagen que no se sabe leer: el motivo, y desde qué byte."""


class Src:
    """Un flujo de bytes con vuelta atrás: `read(n)` da n bytes salvo al final."""

    def __init__(self, read):
        self._read, self._buf, self.pos = read, b"", 0

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        parts, have = [], 0
        while have < n:
            piece = self._buf or self._read(max(CHUNK, n - have))
            self._buf = b""
            if not piece:
                break
            if len(piece) > n - have:
                piece, self._buf = piece[:n - have], piece[n - have:]
            parts.append(piece)
            have += len(piece)
        self.pos += have
        return b"".join(parts)

    def some(self) -> bytes:
        piece = self._buf or self._read(CHUNK)
        self._buf = b""
        self.pos += len(piece)
        return piece

    def back(self, data: bytes) -> None:
        self._buf = data + self._buf
        self.pos -= len(data)

    def peek(self, n: int) -> bytes:
        got = self.read(n)
        self.back(got)
        return got

    def exact(self, n: int) -> bytes:
        got = self.read(n)
        if len(got) != n:
            raise Unreadable(f"it ends in the middle of its data (byte {self.pos})")
        return got


def _from_iter(chunks):
    it = iter(chunks)

    def read(_n: int) -> bytes:
        for piece in it:
            if piece:
                return piece
        return b""
    return read


def over(data: bytes) -> Src:
    """Un flujo sobre lo que ya está en memoria, a trozos: cada lectura recorta el suyo, y no el total."""
    return Src(_from_iter(data[i:i + CHUNK] for i in range(0, len(data), CHUNK)))


# ---- los compresores: cada uno da lo de dentro y deja el flujo justo detrás de su final --------------------------------

def _zlib_like(src: Src, make):
    dec = make()
    while not dec.eof:
        data = src.some() if dec.needs_input else b""
        if dec.needs_input and not data:
            raise Unreadable(f"a compressed part is cut short (byte {src.pos})")
        yield dec.decompress(data, CHUNK)
    src.back(dec.unused_data)


def _zstd_range(src: Src):
    """Los bytes de una trama zstd, ni uno más: por sus cabeceras de trama y de bloque."""
    head = src.exact(5)
    fhd = head[4]
    single = (fhd >> 5) & 1
    more = (0 if single else 1) + (0, 1, 2, 4)[fhd & 3] + ((1 if single else 0), 2, 4, 8)[fhd >> 6]
    yield head + src.exact(more)
    while True:
        raw = src.exact(3)
        bh = int.from_bytes(raw, "little")
        kind, size = (bh >> 1) & 3, bh >> 3
        if kind == 3:
            raise Unreadable(f"a zstd part is damaged (byte {src.pos})")
        yield raw + src.exact(1 if kind == 1 else size)
        if bh & 1:
            break
    if (fhd >> 2) & 1:
        yield src.exact(4)


def _lz4_range(src: Src):
    """Los bytes de un archivo lz4 «legacy» (el del núcleo): bloques con su tamaño delante, hasta el final, unos ceros u
    otro archivo."""
    yield src.exact(4)
    while True:
        raw = src.peek(4)
        size = int.from_bytes(raw, "little")
        if raw == LZ4_LEGACY:
            src.read(4)
            continue
        if len(raw) < 4 or size == 0 or size > LZ4_BLOCK + LZ4_BLOCK // 200 + 64:
            return
        yield src.exact(4 + size)


def _through(tool: str, chunks):
    """Por la herramienta del sistema: un hilo le da lo comprimido y se lee lo que devuelve."""
    proc = subprocess.Popen([tool, "-dcq"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=runcmd.system_env())
    failed: list[BaseException] = []

    def feed():
        try:
            for piece in chunks:
                proc.stdin.write(piece)
        except BaseException as exc:  # noqa: BLE001 - lo cuenta quien lee
            failed.append(exc)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    thread = threading.Thread(target=feed, name="arx-bootimg-feed", daemon=True)
    thread.start()
    try:
        while True:
            piece = proc.stdout.read(CHUNK)
            if not piece:
                break
            yield piece
        thread.join()
        code = proc.wait()
        for exc in failed:
            if isinstance(exc, Unreadable):
                raise exc
        if code or failed:
            raise Unreadable(f"{os.path.basename(tool)} could not decompress it")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def _zstd(src: Src, tools: dict):
    chunks = _zstd_range(src)
    if _native is not None:
        dec = _native.ZstdDecompressor(options={_native.DecompressionParameter.window_log_max: 27})
        for piece in chunks:            # bloque a bloque: cada uno da 128 KiB como mucho
            yield dec.decompress(piece)
        return
    if tools.get("zstd"):
        yield from _through(tools["zstd"], chunks)
        return
    from arx import zstd
    try:
        yield from zstd.iter_decompress(Src(_from_iter(chunks)), max_out=OUT_MAX, window_max=1 << 27)
    except zstd.Error as exc:
        raise Unreadable(f"a zstd part could not be decompressed ({exc})") from None


def lz4_block(data: bytes) -> bytes:
    """Un bloque lz4 (formato publicado): literales y copias de lo ya escrito."""
    out, i, n = bytearray(), 0, len(data)
    try:
        while i < n:
            token = data[i]
            i += 1
            lit = token >> 4
            if lit == 15:
                while True:
                    b = data[i]
                    i += 1
                    lit += b
                    if b != 255:
                        break
            if i + lit > n:
                raise Unreadable("an lz4 block is damaged")
            out += data[i:i + lit]
            i += lit
            if i >= n:
                break
            off = data[i] | data[i + 1] << 8
            i += 2
            size = (token & 15) + 4
            if size == 19:
                while True:
                    b = data[i]
                    i += 1
                    size += b
                    if b != 255:
                        break
            start = len(out) - off
            if off == 0 or start < 0 or len(out) + size > LZ4_BLOCK:
                raise Unreadable("an lz4 block is damaged")
            if off >= size:
                out += out[start:start + size]
            else:
                pattern = bytes(out[start:])
                out += (pattern * (size // off + 1))[:size]
    except IndexError:
        raise Unreadable("an lz4 block is damaged") from None
    return bytes(out)


def _lz4(src: Src, tools: dict):
    chunks = _lz4_range(src)
    if tools.get("lz4"):
        yield from _through(tools["lz4"], chunks)
        return
    next(chunks)
    for block in chunks:
        yield lz4_block(block[4:])


def _inner(src: Src, head: bytes, tools: dict):
    """El descompresor que toca por sus primeros bytes, o None."""
    if head[:2] in (b"\x1f\x8b", b"\x1f\x9e"):
        return _zlib_like(src, lambda: _Gz())
    if head[:6] == b"\xfd7zXZ\0":
        return _zlib_like(src, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ, LZMA_MEM))
    if head[:3] == b"BZh":
        return _zlib_like(src, bz2.BZ2Decompressor)
    if head[:3] == b"\x5d\0\0":
        return _zlib_like(src, lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE, LZMA_MEM))
    if head[:4] == ZSTD_MAGIC:
        return _zstd(src, tools)
    if head[:4] == LZ4_LEGACY:
        return _lz4(src, tools)
    return None


class _Gz:
    def __init__(self):
        self._d, self.needs_input = zlib.decompressobj(31), True

    def decompress(self, data: bytes, most: int) -> bytes:
        out = self._d.decompress(self._d.unconsumed_tail + data, most)
        self.needs_input = not self._d.unconsumed_tail and len(out) < most
        return out

    eof = property(lambda self: self._d.eof)
    unused_data = property(lambda self: self._d.unused_data)


def plain(name: str, read, tools: dict):
    """Un fichero comprimido suelto (un módulo .ko.xz), descomprimido en trozos. Tal cual si no lo está."""
    src = Src(read)
    inner = _inner(src, src.peek(6), tools)
    try:
        if inner is None:
            while True:
                piece = src.some()
                if not piece:
                    return
                yield piece
        yield from inner
    except Unreadable:
        raise
    except DAMAGED as exc:
        raise Unreadable(f"{name}: {type(exc).__name__}") from None


# ---- cpio ------------------------------------------------------------------------------------------------------------

class Member:
    __slots__ = ("path", "mode", "size", "md5", "sha256", "head", "data", "link", "ino", "early")

    def __init__(self, path: str, mode: int, size: int, ino, early: bool):
        self.path, self.mode, self.size, self.ino, self.early = path, mode, size, ino, early
        self.md5 = self.sha256 = self.link = ""
        self.head, self.data = b"", None

    @property
    def elf(self) -> bool:
        return self.head[:4] == b"\x7fELF"


class _Keep:
    """Cuánto contenido queda por guardar en toda la pasada; con `want`, solo el de esas rutas, sea lo que sea."""

    def __init__(self, want=None):
        self.left, self.want = KEEP_TOTAL, want


def packed(head: bytes) -> bool:
    """¿Empieza como un fichero comprimido?"""
    return head[:2] == b"\x1f\x8b" or head[:6] == b"\xfd7zXZ\0" or head[:4] == ZSTD_MAGIC


def keeps(m) -> bool:
    """¿Hace falta el contenido de ese fichero para juzgarlo? Los programas y lo comprimido se juzgan por su resumen."""
    limit = KEEP_MODULES if m.path.rsplit("/", 1)[-1].startswith("modules.") else KEEP_FILE
    return stat_.S_ISREG(m.mode) and m.size <= limit and not m.elf and not packed(m.head)


def clean(name: str) -> str:
    parts = [p for p in name.split("/") if p not in ("", ".")]
    return "/".join(parts)


def _cpio(src: Src, keep: _Keep, early: bool, count: list[int]):
    """Los ficheros de un archivo newc, hasta su TRAILER!!!. Un enlace duro lleva los datos en el último nombre."""
    groups: dict[tuple, list[Member]] = {}
    while True:
        head = src.exact(110)
        if head[:6] not in (b"070701", b"070702"):
            raise Unreadable(f"it stops being a cpio archive (byte {src.pos - 110})")
        if not _NEWC.fullmatch(head):
            raise Unreadable(f"a cpio header is damaged (byte {src.pos - 110})")
        f = [int(head[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        ino, mode, nlink, size, namesize = f[0], f[1], f[4], f[6], f[11]
        if not 0 < namesize <= NAME_MAX:
            raise Unreadable(f"a cpio name is out of range (byte {src.pos - 110})")
        raw = src.exact(namesize)
        src.exact(-(110 + namesize) % 4)
        name = os.fsdecode(raw.split(b"\0", 1)[0])
        if name == "TRAILER!!!":
            src.exact(-size % 4 + size)
            return
        count[0] += 1
        if count[0] > MEMBERS_MAX:
            raise Unreadable("it has too many files")
        m = Member(clean(name), mode, size, (f[7], f[8], ino), early)
        if stat_.S_ISLNK(mode):
            if size > NAME_MAX:
                raise Unreadable("a link inside it is out of range")
            m.link = os.fsdecode(src.exact(size).split(b"\0", 1)[0])
        else:
            _body(src, m, keep)
        src.exact(-size % 4)
        if stat_.S_ISREG(mode) and nlink > 1:
            group = groups.setdefault(m.ino, [])
            group.append(m)
            full = next((g for g in reversed(group) if g.size), None)
            for g in group if full is not None else ():
                g.size, g.md5, g.sha256, g.head, g.data = full.size, full.md5, full.sha256, full.head, full.data
        yield m


def _body(src: Src, m: Member, keep: _Keep) -> None:
    md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    left, parts = m.size, None
    first = True
    while left > 0:
        piece = src.exact(min(left, CHUNK))
        left -= len(piece)
        if first:
            m.head, first = piece[:64], False
            if keep.want is not None:
                parts = [] if m.path in keep.want and m.size <= 4 * KEEP_TOTAL else None
            elif m.size <= keep.left and keeps(m):
                parts = []
        md5.update(piece)
        sha.update(piece)
        if parts is not None:
            parts.append(piece)
    m.md5, m.sha256 = md5.hexdigest(), sha.hexdigest()
    if parts is not None:
        m.data = b"".join(parts)
        keep.left -= len(m.data)
    elif m.size == 0:
        m.data = b""


def members(src: Src, tools: dict, depth: int = 0, keep: _Keep | None = None, count: list[int] | None = None):
    """Cada fichero de la imagen, en el orden en que los pone el núcleo. Los enlaces duros se dan al leer su nombre, y
    sus datos quedan puestos cuando acaba el grupo: hay que mirarlos al terminar, no al recibirlos."""
    keep, count = keep or _Keep(), count or [0]
    seen = False
    while True:
        while True:                     # ceros de relleno entre archivos
            piece = src.some()
            if not piece:
                if not seen:
                    raise Unreadable("there is nothing in it")
                return
            rest = piece.lstrip(b"\0")
            if rest:
                src.back(rest)
                break
        head = src.peek(6)
        if head in (b"070701", b"070702"):
            early = depth == 0 and not seen
            yield from _cpio(src, keep, early, count)
            seen = True
            continue
        inner = _inner(src, head, tools) if depth < DEPTH_MAX else None
        if inner is None:
            raise Unreadable(f"there is a part in a format Arx does not read (byte {src.pos})")
        sub = Src(_from_iter(_counted(inner)))
        try:
            yield from members(sub, tools, depth + 1, keep, count)
        except Unreadable:
            raise
        except DAMAGED as exc:
            raise Unreadable(f"a compressed part is damaged ({type(exc).__name__})") from None
        seen = True


def _counted(chunks):
    total = 0
    for piece in chunks:
        total += len(piece)
        if total > OUT_MAX:
            raise Unreadable("it is too large once decompressed")
        yield piece


# ---- ejecutables: PE, GRUB, ELF ----------------------------------------------------------------------------------------

def pe_sections(data: bytes) -> dict[str, bytes] | None:
    """Las secciones de un PE por su nombre, o None si no lo es."""
    try:
        if data[:2] != b"MZ":
            return None
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        count, = struct.unpack_from("<H", data, pe + 6)
        opt, = struct.unpack_from("<H", data, pe + 20)
        out: dict[str, bytes] = {}
        left = 2 * len(data)
        for i in range(min(count, 96)):
            at = pe + 24 + opt + 40 * i
            name = data[at:at + 8].rstrip(b"\0").decode("latin-1")
            while name in out:             # repetida: cada una cuenta, con su propio nombre
                name += "'"
            vsize, _va, rsize, roff = struct.unpack_from("<IIII", data, at + 8)
            out[name] = data[roff:roff + (min(vsize, rsize) if vsize else rsize)]
            left -= len(out[name])
            if left < 0:                    # unas encima de otras
                return None
        return out
    except _ODD:
        return None


GRUB_MOD = {0: "module", 1: "memdisk", 2: "config", 3: "prefix", 4: "pubkey", 5: "dtb", 6: "disable_shim_lock"}


def grub_modules(blob: bytes) -> list[tuple[str, bytes]] | None:
    """Lo que grub-mkimage puso dentro (cabecera «mimg», grub/kernel.h), o None si no cuadra."""
    try:
        if blob[:4] != b"mimg":
            return None
        off, size = struct.unpack_from("<QQ", blob, 8)
        if off < 24 or off > 64:       # la de 32 bits: magia, desplazamiento y tamaño
            off, size = struct.unpack_from("<II", blob, 4)
        out, at, end = [], off, min(size, len(blob))
        while at + 8 <= end:
            kind, n = struct.unpack_from("<II", blob, at)
            if n < 8 or at + n > end:
                return None
            out.append((GRUB_MOD.get(kind, str(kind)), blob[at + 8:at + n]))
            at += n
        return out
    except _ODD:
        return None


def elf_name(data: bytes) -> str | None:
    """El nombre de un módulo de GRUB (su sección .modname)."""
    return (_elf_section(data, b".modname") or b"").split(b"\0", 1)[0].decode("latin-1") or None


def _elf_section(data: bytes, want: bytes) -> bytes | None:
    try:
        if data[:4] != b"\x7fELF":
            return None
        wide = data[4] == 2
        shoff, = struct.unpack_from("<Q" if wide else "<I", data, 0x28 if wide else 0x20)
        shent, shnum, shstr = struct.unpack_from("<HHH", data, 0x3A if wide else 0x2E)

        def sec(i):
            at = shoff + i * shent
            name, = struct.unpack_from("<I", data, at)
            off, size = struct.unpack_from("<QQ" if wide else "<II", data, at + (0x18 if wide else 0x10))
            return name, off, size
        _n, soff, _s = sec(shstr)
        for i in range(shnum):
            name, off, size = sec(i)
            if data[soff + name:soff + name + len(want) + 1] == want + b"\0":
                return data[off:off + size]
    except _ODD:
        pass
    return None


def loaded(data: bytes) -> str | None:
    """El resumen de lo que un ELF pone en memoria: sus segmentos PT_LOAD y cómo se colocan, sin lo que `strip` cambia
    (la tabla de secciones y los desplazamientos en el fichero). None si no es un ejecutable o una biblioteca."""
    try:
        if data[:4] != b"\x7fELF" or data[5] != 1:
            return None
        wide = data[4] == 2
        etype, = struct.unpack_from("<H", data, 0x10)
        if etype not in (2, 3):
            return None
        phoff, = struct.unpack_from("<Q" if wide else "<I", data, 0x20 if wide else 0x1C)
        phent, phnum = struct.unpack_from("<HH", data, 0x36 if wide else 0x2A)
        buf = bytearray(data)
        for at, n in (((0x28, 8), (0x3C, 4)) if wide else ((0x20, 4), (0x30, 4))):
            buf[at:at + n] = bytes(n)
        segs = []
        for i in range(phnum):
            at = phoff + i * phent
            kind, = struct.unpack_from("<I", data, at)
            if wide:
                flags, off, va, _pa, fsz, msz = struct.unpack_from("<IQQQQQ", data, at + 4)
                buf[at + 8:at + 16] = bytes(8)
            else:
                off, va, _pa, fsz, msz, flags = struct.unpack_from("<IIIIII", data, at + 4)
                buf[at + 4:at + 8] = bytes(4)
            segs.append((kind, flags, off, va, fsz, msz))
        h = hashlib.sha256(repr([(k, fl, va, fs, ms) for k, fl, _o, va, fs, ms in segs]).encode())
        for kind, _fl, off, _va, fsz, _ms in segs:
            if kind == 1:
                if off + fsz > len(buf):
                    return None
                h.update(buf[off:off + fsz])
        h.update(data[0x10:0x20])
        return h.hexdigest()
    except _ODD:
        return None

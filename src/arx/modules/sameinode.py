"""Arx · sameinode: ¿es este el fichero que se apuntó?

El número de disco (`st_dev`) lo reparte el núcleo al montar: tras un arranque, o al desmontar y volver a montar, el mismo
fichero puede tener otro, y un disco distinto puede tener el que tenía el suyo. Lo que se guarda para más tarde se reconoce
aquí, y no comparando ese número:

- el identificador que da el sistema de ficheros (`name_to_handle_at`: inodo y generación, escritos en el disco) decide
  siempre que esté apuntado y se pueda leer: el siguiente fichero que reciba ese inodo tiene otro;
- sin él (apuntado por una versión anterior, o un sistema de ficheros que no los da), el mismo número de disco y de inodo
  bastan, como hasta ahora;
- con otro número de disco, solo si quien pregunta lo demuestra con lo que Arx dejó en el fichero (`proof`);
- en btrfs, el identificador lleva también el subvolumen, y una instantánea conserva inodos y generaciones: si solo cambia
  el subvolumen (se volvió a una instantánea), puede ser su copia o lo que había entonces, y decide `proof`; sin ella, el
  número de disco.
Ante la duda, no es el mismo. Quien va a tocarlo usa los números de AHORA, no los apuntados.
"""
from __future__ import annotations

import hashlib
import os
import sys
from typing import Callable

AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000
_MOST = 128      # MAX_HANDLE_SZ
# btrfs (struct btrfs_fid): inodo (8 octetos), subvolumen (8), generación (4) y, con el directorio, lo suyo (8 + 4 y, si está
# en otro subvolumen, 8). {tipo: (cifras en hexadecimal, dónde está cada subvolumen)}
_BTRFS = {0x4d: (40, ((16, 32),)), 0x4e: (64, ((16, 32),)), 0x4f: (80, ((16, 32), (64, 80)))}
_TAIL = 256      # lo que se recuerda de un registro antes de donde se dejó de leer
_libc: list = []


def _load():
    import ctypes
    if not _libc:
        _libc.append(ctypes.CDLL(None, use_errno=True))
    return _libc[0]


def handle(at: int | str, name: str = "") -> dict | None:
    """El identificador ({"type", "bytes"}) de un descriptor (vale con O_PATH), de `name` en un directorio abierto, o de una
    ruta; sin abrirlo ni seguir el enlace final. None fuera de Linux o si el sistema de ficheros no los da."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    if isinstance(at, str):
        at, name = AT_FDCWD, at
    try:
        buf = ctypes.create_string_buffer(8 + _MOST)
        ctypes.memmove(buf, _MOST.to_bytes(4, sys.byteorder), 4)
        mount = ctypes.c_int()
        if _load().name_to_handle_at(at, os.fsencode(name), buf, ctypes.byref(mount), 0 if name else AT_EMPTY_PATH) != 0:
            return None
        size = int.from_bytes(buf.raw[:4], sys.byteorder)
        return {"type": int.from_bytes(buf.raw[4:8], sys.byteorder, signed=True), "bytes": buf.raw[8:8 + size].hex()}
    except (OSError, AttributeError, ValueError):
        return None


def open_handle(mount_fd: int, kept: dict) -> int:
    """The inode of a handle, O_PATH, asked to the file system of `mount_fd` (open for reading). OSError otherwise: ESTALE
    when that file system no longer has it."""
    import ctypes
    raw = bytes.fromhex(str(kept.get("bytes")))
    buf = ctypes.create_string_buffer(len(raw).to_bytes(4, sys.byteorder)
                                      + int(kept.get("type")).to_bytes(4, sys.byteorder, signed=True) + raw)
    fd = _load().open_by_handle_at(mount_fd, buf, getattr(os, "O_PATH", 0) | os.O_CLOEXEC)
    if fd < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return fd


def other_subvolume(kept, now) -> bool:
    """¿Son dos identificadores de btrfs que solo se distinguen en el subvolumen?"""
    if not (isinstance(kept, dict) and isinstance(now, dict)) or kept.get("type") != now.get("type") \
            or kept.get("type") not in _BTRFS:
        return False
    size, roots = _BTRFS[kept["type"]]
    a, b = str(kept.get("bytes")), str(now.get("bytes"))
    if a == b or not len(a) == len(b) == size:
        return False
    for lo, hi in roots:
        a, b = a[:lo] + "0" * (hi - lo) + a[hi:], b[:lo] + "0" * (hi - lo) + b[hi:]
    return a == b


def verdict(kept, now) -> bool | None:
    """Lo que dicen dos identificadores: el mismo, otro, o no se sabe (falta uno, están en otro formato -xfs lo cambia con
    sus opciones de montaje- o solo cambia el subvolumen de btrfs)."""
    if not (isinstance(kept, dict) and isinstance(now, dict)) or not kept.get("bytes") or not now.get("bytes") \
            or kept.get("type") != now.get("type"):
        return None
    if kept["bytes"] == now["bytes"]:
        return True
    return None if other_subvolume(kept, now) else False


def same(st: os.stat_result, dev, ino, kept=None, now: Callable[[], dict | None] | None = None,
         proof: Callable[[], bool] | None = None) -> bool:
    """¿Es `st` (lo que hay ahora) el fichero apuntado con (`dev`, `ino`) y el identificador `kept`? `now` lee el de ahora
    y `proof` comprueba lo que Arx dejó en él; solo se llaman si hacen falta."""
    if ino is None or st.st_ino != ino:
        return False
    if kept and now is not None:
        live = now()
        said = verdict(kept, live)
        if said is not None:
            return said
        if proof is not None and other_subvolume(kept, live):
            return bool(proof())
    if dev is not None and st.st_dev == dev:
        return True
    return proof is not None and bool(proof())


def unsure(st: os.stat_result, ino, kept=None, now: Callable[[], dict | None] | None = None) -> bool:
    """Con el mismo inodo, ¿falta con qué decir que es otro? Para explicar un «no» de `same`."""
    return ino is not None and st.st_ino == ino and verdict(kept, now() if kept and now is not None else None) is not False


def before(at: int | str, off: int, size: int = _TAIL) -> bytes:
    """Los `size` octetos (o los que haya) que hay antes de `off`, sin mover el descriptor."""
    size = min(size, off)
    if size <= 0:
        return b""
    try:
        fd = os.open(at, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK) if isinstance(at, str) else at
        try:
            data = os.pread(fd, size, off - size)
        finally:
            if isinstance(at, str):
                os.close(fd)
    except OSError:
        return b""
    return data if len(data) == size else b""


def brief(data: bytes) -> str | None:
    return hashlib.sha256(data[-_TAIL:]).hexdigest() if data else None


def tail(at: int | str, off: int) -> str | None:
    """Un resumen de lo último leído de un registro (antes de `off`), para reconocerlo por su contenido."""
    return brief(before(at, off))


def same_log(path: str, st: os.stat_result, cur: dict) -> bool:
    """¿Es `path` el registro que se estaba leyendo ({dev, ino, off, handle, tail})? Si el identificador no lo decide y tiene
    otro número de disco, lo es si antes de donde se dejó de leer está lo mismo que entonces; de uno apuntado sin ese resumen,
    si ahí acaba una línea."""
    off = cur.get("off") or 0

    def as_read() -> bool:
        if not 0 < off <= st.st_size:
            return False
        if cur.get("tail"):
            return tail(path, off) == cur["tail"]
        return before(path, off, 1) == b"\n"
    return same(st, cur.get("dev"), cur.get("ino"), cur.get("handle"), lambda: handle(path), as_read)

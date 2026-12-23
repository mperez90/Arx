"""0.1.2 · cgvista (rev-lanzamiento2, M1): el árbol de cgroups se lee desde un descriptor de su raíz, no por ruta.

El gate decide qué inodos protege (los directorios de las unidades de Arx y sus ficheros de control) y el ancla del
lanzamiento lee las horas del directorio de cada unidad: los dos leen el árbol de cgroups de verdad, no lo que haya en
la ruta. Para eso:
  · la raíz se abre una vez (`Root`): tiene que ser cgroup2 (fstatfs: CGROUP2_SUPER_MAGIC) y la raíz de verdad, no la
    de un espacio de nombres de cgroups (la raíz de verdad no tiene cgroup.events);
  · todo lo de debajo se resuelve desde ese descriptor con openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV |
    RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS): un montaje en el camino (de cualquier sistema de ficheros, también
    otro bind de cgroup2) da EXDEV y no se lee nada de él;
  · sin openat2 (un núcleo anterior a 5.6, o fuera de Linux), componente a componente sin seguir enlaces y con el mismo
    st_dev que la raíz. Eso no ve un bind del mismo sistema de ficheros: `verified` es falso, y quien lee lo tiene en
    cuenta (el gate no quita nada de lo que protege con una vista que no puede comprobar).
"""
from __future__ import annotations

import ctypes
import errno
import os
import struct

CGROUP2_SUPER_MAGIC = 0x63677270
SYS_OPENAT2 = 437                 # el mismo número en x86_64 y aarch64 (la tabla unificada)
RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x02, 0x04, 0x08
RESOLVE = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
O_PATH = getattr(os, "O_PATH", None)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_libc: list = [None]


class ViewError(OSError):
    """Lo que hay en la ruta no es el árbol de cgroups que Arx abrió (otro sistema de ficheros, un montaje encima)."""


def _lib():
    if _libc[0] is None:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.syscall.restype = ctypes.c_long
        _libc[0] = lib
    return _libc[0]


def fstype(fd: int) -> int | None:
    """El f_type de fstatfs (el primer campo de struct statfs en Linux), o None si no se pudo preguntar."""
    try:
        lib = _lib()
        buf = ctypes.create_string_buffer(256)
        if lib.fstatfs(ctypes.c_int(fd), buf) != 0:
            return None
        return struct.unpack_from("<Q" if ctypes.sizeof(ctypes.c_long) == 8 else "<I", buf.raw, 0)[0] & 0xFFFFFFFF
    except (OSError, AttributeError, ValueError):
        return None


def openat2(dirfd: int, path: str, flags: int, resolve: int = RESOLVE) -> int:
    """openat2(2) por syscall; OSError con su errno (ENOSYS si no lo hay)."""
    how = struct.pack("<QQQ", flags | O_CLOEXEC, 0, resolve)
    buf = ctypes.create_string_buffer(how, len(how))
    try:
        fd = _lib().syscall(ctypes.c_long(SYS_OPENAT2), ctypes.c_int(dirfd), ctypes.c_char_p(os.fsencode(path)), buf,
                            ctypes.c_size_t(len(how)))
    except (OSError, AttributeError) as e:
        raise OSError(errno.ENOSYS, "openat2") from e
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), path)
    return int(fd)


def _parts(rel: str) -> list[str]:
    parts = [p for p in rel.strip("/").split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ViewError(errno.EXDEV, "..", rel)
    return parts


class Root:
    """La raíz del árbol de cgroups, abierta una vez. `verified`: lo de debajo se resuelve con openat2 (un montaje en
    el camino no pasa). `magic`: el tipo que tiene que tener (None: no se mira; solo para las pruebas)."""

    def __init__(self, path: str = "/sys/fs/cgroup", magic: int | None = CGROUP2_SUPER_MAGIC):
        self.path = path
        self.fd = os.open(path, os.O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        try:
            self.dev = os.fstat(self.fd).st_dev
            self.verified = self._probe()
            if magic is not None and fstype(self.fd) != magic:
                raise ViewError(errno.EXDEV, "not cgroup2", path)
            if magic is not None and self.exists("cgroup.events"):
                raise ViewError(errno.EXDEV, "not the root of the cgroup tree (a cgroup namespace)", path)
        except BaseException:
            os.close(self.fd)
            raise

    def _probe(self) -> bool:
        if O_PATH is None:
            return False
        try:
            os.close(openat2(self.fd, ".", O_PATH))
            return True
        except OSError:
            return False

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def _dir(self, rel: str) -> int:
        """Un descriptor del directorio `rel` (para leerlo o para resolver desde él)."""
        if self.verified:
            return openat2(self.fd, rel.strip("/") or ".", os.O_RDONLY | O_DIRECTORY)
        fd = os.dup(self.fd)
        for part in _parts(rel):
            try:
                nxt = os.open(part, os.O_RDONLY | O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=fd)
            finally:
                os.close(fd)
            fd = nxt
            if os.fstat(fd).st_dev != self.dev:
                os.close(fd)
                raise ViewError(errno.EXDEV, "another filesystem on the way", rel)
        return fd

    def stat(self, rel: str) -> os.stat_result:
        if self.verified:
            fd = openat2(self.fd, rel.strip("/") or ".", O_PATH)
            try:
                return os.fstat(fd)
            finally:
                os.close(fd)
        parent, _, name = rel.strip("/").rpartition("/")
        if not name:
            return os.fstat(self.fd)
        pfd = self._dir(parent)
        try:
            st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
        finally:
            os.close(pfd)
        if st.st_dev != self.dev:
            raise ViewError(errno.EXDEV, "another filesystem on the way", rel)
        return st

    def exists(self, rel: str) -> bool:
        try:
            self.stat(rel)
            return True
        except OSError:
            return False

    def read(self, rel: str, limit: int = 1 << 20) -> bytes:
        if self.verified:
            fd = openat2(self.fd, rel.strip("/"), os.O_RDONLY)
        else:
            parent, _, name = rel.strip("/").rpartition("/")
            pfd = self._dir(parent)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=pfd)
            finally:
                os.close(pfd)
            if os.fstat(fd).st_dev != self.dev:
                os.close(fd)
                raise ViewError(errno.EXDEV, "another filesystem on the way", rel)
        try:
            with os.fdopen(fd, "rb", closefd=False) as f:
                return f.read(limit)
        finally:
            os.close(fd)

    def listdir(self, rel: str) -> list[tuple[str, bool]]:
        """[(nombre, es directorio)] de `rel`, sin seguir enlaces."""
        fd = self._dir(rel)
        try:
            with os.scandir(fd) as it:
                return [(e.name, e.is_dir(follow_symlinks=False)) for e in it]
        finally:
            os.close(fd)

    def walk(self, rel: str):
        """(directorio relativo, nombres de lo que no es directorio) de `rel` y de los de dentro, sin cruzar montajes.
        Un directorio que no se puede leer así (un montaje encima) no sale, ni lo de dentro."""
        stack = [rel.strip("/")]
        while stack:
            d = stack.pop()
            try:
                entries = self.listdir(d)
            except OSError:
                continue
            yield d, [n for n, isdir in entries if not isdir]
            stack += [f"{d}/{n}" for n, isdir in entries if isdir]

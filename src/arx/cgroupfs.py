"""0.1.2 · cgvista (rev-lanzamiento2, M1): el árbol de cgroups se lee desde un descriptor de su raíz, no por ruta.

El gate decide qué inodos protege (los directorios de las unidades de Arx y sus ficheros de control) y el ancla del
lanzamiento lee las horas del directorio de cada unidad: los dos leen el árbol de cgroups de verdad, no lo que haya en
la ruta. Para eso:
  · la raíz se abre una vez (`Root`): tiene que ser cgroup2 (fstatfs: CGROUP2_SUPER_MAGIC) y la raíz de verdad, no la
    de un espacio de nombres de cgroups (la raíz de verdad no tiene cgroup.events);
  · todo lo de debajo se resuelve desde ese descriptor con openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV |
    RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS): un montaje en el camino (de cualquier sistema de ficheros, también
    otro bind de cgroup2) da EXDEV y no se lee nada de él;
  · sin openat2 (un núcleo anterior a 5.6; o una unidad con RestrictSUIDSGID=, que lo deja en ENOSYS porque seccomp
    no puede mirar el modo dentro de struct open_how: el guardián y el gate la llevan), componente a componente sin
    seguir enlaces, con el mismo st_dev que la raíz, y sin pasar por ningún punto de montaje de los que da
    /proc/self/mountinfo bajo la raíz (un bind del mismo sistema de ficheros tiene el mismo st_dev). Sin mountinfo que
    leer, `verified` es falso, y quien lee lo tiene en cuenta (el gate no quita nada de lo que protege con una vista que
    no puede comprobar).
"""
from __future__ import annotations

import ctypes
import errno
import os
import struct
import sys

CGROUP2_SUPER_MAGIC = 0x63677270
SYS_OPENAT2 = 437                 # el mismo número en x86_64 y aarch64 (la tabla unificada)
RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x02, 0x04, 0x08
RESOLVE = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
O_PATH = getattr(os, "O_PATH", None)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_libc: list = [None]
MOUNTINFO = "/proc/self/mountinfo"
MOUNTINFO_TTL_S = 1.0


# H1 de rev-clase7: la raíz es una copia separada del montaje de cgroup2 (open_tree con OPEN_TREE_CLONE, sin lo que esté
# montado debajo: los bind de ReadWritePaths= del espacio de montajes de una unidad). Nadie más tiene su descriptor, y
# nada se monta en ella. La de escritura (LimitFiles) se pone de escritura con mount_setattr, y solo abre los topes
SYS_OPEN_TREE, SYS_MOUNT_SETATTR = 428, 442      # la tabla unificada: los mismos en x86_64 y aarch64
OPEN_TREE_CLONE = 1
AT_EMPTY_PATH = 0x1000
MOUNT_ATTR_RDONLY = 0x1
CGROUP2_ROOT_INO = 1                              # kernfs: la raíz del árbol de cgroup2
LIMIT_FILES = ("memory.high", "memory.max", "memory.swap.max", "pids.max")


class ViewError(OSError):
    """Lo que hay en la ruta no es el árbol de cgroups que Arx abrió (otro sistema de ficheros, un montaje encima)."""


def _lib():
    if _libc[0] is None:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.syscall.restype = ctypes.c_long
        _libc[0] = lib
    return _libc[0]


def fstype(fd: int) -> int | None:
    """El f_type de fstatfs (el primer campo de struct statfs en Linux), o None si no se pudo preguntar. Solo en Linux:
    otros sistemas tienen otra struct statfs (en macOS, de más de 2 KiB)."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        lib = _lib()
        buf = ctypes.create_string_buffer(4096)   # struct statfs de Linux: 120 bytes en 64 bits; de sobra
        if lib.fstatfs(ctypes.c_int(fd), buf) != 0:
            return None
        return struct.unpack_from("<Q" if ctypes.sizeof(ctypes.c_long) == 8 else "<I", buf.raw, 0)[0] & 0xFFFFFFFF
    except (OSError, AttributeError, ValueError):
        return None


def openat2(dirfd: int, path: str, flags: int, resolve: int = RESOLVE) -> int:
    """openat2(2) por syscall; OSError con su errno (ENOSYS si no lo hay). Solo en Linux: el número es suyo."""
    if not sys.platform.startswith("linux"):
        raise OSError(errno.ENOSYS, "openat2")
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


def open_tree_clone(path: str) -> int:
    """open_tree(path, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC): un descriptor de una copia separada de ese montaje (solo
    ese, sin lo montado debajo). OSError con su errno (ENOSYS si no lo hay)."""
    if not sys.platform.startswith("linux"):
        raise OSError(errno.ENOSYS, "open_tree")
    try:
        fd = _lib().syscall(ctypes.c_long(SYS_OPEN_TREE), ctypes.c_int(-100), ctypes.c_char_p(os.fsencode(path)),
                            ctypes.c_uint(OPEN_TREE_CLONE | O_CLOEXEC))
    except (OSError, AttributeError) as e:
        raise OSError(errno.ENOSYS, "open_tree") from e
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), path)
    return int(fd)


def mount_writable(fd: int) -> None:
    """mount_setattr(fd, "", AT_EMPTY_PATH, {attr_clr: MOUNT_ATTR_RDONLY}): esa copia separada, de escritura."""
    if not sys.platform.startswith("linux"):
        raise OSError(errno.ENOSYS, "mount_setattr")
    attr = struct.pack("<QQQQ", 0, MOUNT_ATTR_RDONLY, 0, 0)
    buf = ctypes.create_string_buffer(attr, len(attr))
    try:
        r = _lib().syscall(ctypes.c_long(SYS_MOUNT_SETATTR), ctypes.c_int(fd), ctypes.c_char_p(b""),
                           ctypes.c_uint(AT_EMPTY_PATH), buf, ctypes.c_size_t(len(attr)))
    except (OSError, AttributeError) as e:
        raise OSError(errno.ENOSYS, "mount_setattr") from e
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), "mount_setattr")


def mnt_id(fd: int) -> int | None:
    """El montaje de un descriptor (mnt_id de /proc/self/fdinfo), o None si no se sabe."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", "rb") as f:
            for line in f.read(4096).split(b"\n"):
                if line.startswith(b"mnt_id:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _unescape(field: str) -> str:
    """mountinfo escribe el espacio, el tabulador, el salto de línea y la barra invertida en octal (\\ooo)."""
    out, i = [], 0
    while i < len(field):
        if field[i] == "\\" and field[i + 1:i + 4].isdigit() and len(field[i + 1:i + 4]) == 3:
            out.append(chr(int(field[i + 1:i + 4], 8)))
            i += 4
            continue
        out.append(field[i])
        i += 1
    return "".join(out)


def mount_points(path: str | None = None) -> list[str] | None:
    """Los puntos de montaje del espacio de montajes de este proceso, o None si no se pueden leer."""
    path = MOUNTINFO if path is None else path
    try:
        with open(path, "rb") as f:
            raw = f.read(1 << 22)
    except OSError:
        return None
    out = []
    for line in raw.decode("utf-8", "replace").split("\n"):
        parts = line.split(" ")
        if len(parts) > 4:
            out.append(_unescape(parts[4]))
    return out


def _parts(rel: str) -> list[str]:
    parts = [p for p in rel.strip("/").split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ViewError(errno.EXDEV, "..", rel)
    return parts


class Root:
    """La raíz del árbol de cgroups, abierta una vez. `verified`: lo de debajo se resuelve con openat2 (un montaje en
    el camino no pasa). `magic`: el tipo que tiene que tener (None: no se mira; solo para las pruebas). `clone`: una
    copia separada de ese montaje (open_tree_clone; sin poder hacerla, la ruta, como antes), y con `writable`, de
    escritura (sin poder, OSError). `detached`: es la copia. Paso a paso, cada descriptor tiene que ser del mismo
    montaje que la raíz (mnt_id)."""

    def __init__(self, path: str = "/sys/fs/cgroup", magic: int | None = CGROUP2_SUPER_MAGIC, clone: bool = False,
                 writable: bool = False, host_root: str = "/proc/1/root"):
        self.path = os.path.abspath(path)
        self._below: tuple = (0.0, None)
        self.detached = False
        self.clone_why: str | None = None
        fd = None
        if clone or writable:
            try:
                fd = open_tree_clone(path)
                self.detached = True
            except OSError as e:
                if writable:
                    raise
                self.clone_why = f"open_tree: {e.strerror or e}"
        self.fd = fd if fd is not None else os.open(path, os.O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        try:
            if writable:
                mount_writable(self.fd)
            st = os.fstat(self.fd)
            self.dev = st.st_dev
            self.mnt = mnt_id(self.fd)
            self.openat2 = self._probe()
            self.verified = self.checkable()
            if magic is not None and fstype(self.fd) != magic:
                raise ViewError(errno.EXDEV, "not cgroup2", path)
            if magic is not None and self.exists("cgroup.events"):
                raise ViewError(errno.EXDEV, "not the root of the cgroup tree (a cgroup namespace)", path)
            if magic is not None and st.st_ino != CGROUP2_ROOT_INO:
                raise ViewError(errno.EXDEV, "not the root of the cgroup tree (another root inode)", path)
            if magic is not None and host_root:
                try:
                    host = os.stat(host_root.rstrip("/") + self.path)
                except OSError:
                    host = None          # sin poder mirar el de PID 1: como antes
                if host is not None and host.st_dev != self.dev:
                    raise ViewError(errno.EXDEV, "not the cgroup tree of PID 1", path)
        except BaseException:
            os.close(self.fd)
            raise

    def _probe(self) -> bool:
        self.why = None
        if O_PATH is None:
            self.why = "no O_PATH"
            return False
        try:
            os.close(openat2(self.fd, ".", O_PATH))
            return True
        except OSError as e:
            self.why = f"openat2: {e.strerror or e}"
            return False

    def mounts_below(self, now: float | None = None) -> set[str] | None:
        """Las rutas (relativas a la raíz) donde hay algo montado debajo de ella, según mountinfo; None si no se puede
        leer. Se vuelve a leer como mucho cada MOUNTINFO_TTL_S."""
        import time
        if self.detached:
            return set()            # en la copia separada no hay nada montado (y paso a paso se mira el mnt_id)
        now = time.monotonic() if now is None else now
        at, got = self._below
        if got is not None and 0 <= now - at < MOUNTINFO_TTL_S:
            return got
        points = mount_points()
        got = None if points is None else {p[len(self.path) + 1:] for p in points if p.startswith(self.path + "/")}
        self._below = (now, got)
        return got

    def checkable(self) -> bool:
        """¿Se ve ahora un montaje en el camino? Con openat2, siempre; sin él, si se sabe el montaje de cada descriptor
        (mnt_id) o mountinfo se puede leer. Pedida la copia separada y sin poder hacerla (clone_why), no: por la ruta,
        lo montado debajo en este espacio de montajes taparía lo de debajo, y quien lo usa no quita nada de lo que
        protege (y lo dice, con el motivo)."""
        if getattr(self, "clone_why", None):
            return False
        return bool(self.openat2) or getattr(self, "mnt", None) is not None or self.mounts_below() is not None

    def _no_mount_on(self, rel: str) -> None:
        """Sin openat2: que ningún prefijo de `rel` (ni ella) sea un punto de montaje."""
        below = self.mounts_below()
        if not below:
            return
        parts = _parts(rel)
        for i in range(1, len(parts) + 1):
            if "/".join(parts[:i]) in below:
                raise ViewError(errno.EXDEV, "a mount on the way", rel)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def _same_mount(self, fd: int, rel: str) -> None:
        """Paso a paso: ese descriptor, del mismo sistema de ficheros y del mismo montaje que la raíz."""
        if os.fstat(fd).st_dev != self.dev:
            os.close(fd)
            raise ViewError(errno.EXDEV, "another filesystem on the way", rel)
        if self.mnt is not None and mnt_id(fd) != self.mnt:
            os.close(fd)
            raise ViewError(errno.EXDEV, "a mount on the way", rel)

    def _dir(self, rel: str) -> int:
        """Un descriptor del directorio `rel` (para leerlo o para resolver desde él)."""
        if self.openat2:
            return openat2(self.fd, rel.strip("/") or ".", os.O_RDONLY | O_DIRECTORY)
        self._no_mount_on(rel)
        fd = os.dup(self.fd)
        for part in _parts(rel):
            try:
                nxt = os.open(part, os.O_RDONLY | O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=fd)
            finally:
                os.close(fd)
            fd = nxt
            self._same_mount(fd, rel)
        return fd

    def open(self, rel: str, flags: int) -> int:
        """Un descriptor de `rel` (un fichero) con esos `flags`, sin cruzar montajes ni seguir enlaces."""
        if self.openat2:
            return openat2(self.fd, rel.strip("/"), flags)
        self._no_mount_on(rel)
        parent, _, name = rel.strip("/").rpartition("/")
        if not name:
            raise ViewError(errno.EINVAL, "no file", rel)
        pfd = self._dir(parent)
        try:
            fd = os.open(name, flags | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=pfd)
        finally:
            os.close(pfd)
        self._same_mount(fd, rel)
        return fd

    def stat(self, rel: str) -> os.stat_result:
        if self.openat2:
            fd = openat2(self.fd, rel.strip("/") or ".", O_PATH)
            try:
                return os.fstat(fd)
            finally:
                os.close(fd)
        if not rel.strip("/"):
            return os.fstat(self.fd)
        fd = self.open(rel, O_PATH if O_PATH is not None else os.O_RDONLY)
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)

    def exists(self, rel: str) -> bool:
        try:
            self.stat(rel)
            return True
        except OSError:
            return False

    def read(self, rel: str, limit: int = 1 << 20) -> bytes:
        fd = self.open(rel, os.O_RDONLY)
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


class LimitFiles:
    """H1 de rev-clase7: la copia del árbol de cgroups en escritura (Root con `writable`), abierta una vez, y de ella
    solo los topes (LIMIT_FILES) de los cgroups que se le dan (`dirs`, relativos a la raíz: el del gate y el slice de
    Arx). Lo demás, PermissionError."""

    def __init__(self, path: str, dirs, magic: int | None = CGROUP2_SUPER_MAGIC, host_root: str = "/proc/1/root"):
        self.dirs = tuple(sorted({d.strip("/") for d in dirs if d and d.strip("/")}))
        self.root = Root(path, magic=magic, clone=True, writable=True, host_root=host_root)

    def open(self, rel_dir: str, name: str, flags: int = os.O_RDWR) -> int:
        """Uno de esos topes, para leerlo y escribirlo (O_RDWR) o para escribirlo entero (O_WRONLY | O_TRUNC)."""
        if name not in LIMIT_FILES or rel_dir.strip("/") not in self.dirs:
            raise PermissionError(errno.EPERM, "not a limit Arx keeps", f"{rel_dir}/{name}")
        if flags not in (os.O_RDWR, os.O_WRONLY | os.O_TRUNC):
            raise PermissionError(errno.EPERM, "not a way to open a limit", f"{rel_dir}/{name}")
        return self.root.open(f"{rel_dir.strip('/')}/{name}", flags)

    def close(self) -> None:
        self.root.close()


class ProcsFiles:
    """cgprocs (a): de una copia del árbol de cgroups en escritura (la de LimitFiles en el gate; la del guardián, cuyo
    árbol ya es de escritura), solo el cgroup.procs de los cgroups que se le dan (las unidades de Arx), y solo para
    escribir un pid. Quién es ese pid lo comprueba quien llama (un proceso de Arx comprobado, nunca uno de fuera)."""

    def __init__(self, root: "Root", dirs):
        self.root = root
        self.dirs = tuple(sorted({d.strip("/") for d in dirs if d and d.strip("/")}))

    def move(self, rel_dir: str, pid: int) -> None:
        if rel_dir.strip("/") not in self.dirs or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            raise PermissionError(errno.EPERM, "not a move Arx makes", rel_dir)
        fd = self.root.open(f"{rel_dir.strip('/')}/cgroup.procs", os.O_WRONLY)
        try:
            os.write(fd, str(pid).encode())
        finally:
            os.close(fd)

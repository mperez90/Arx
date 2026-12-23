"""0.1.2 · cgvista (rev-lanzamiento2, M1; rev-cgvista, C1 y C3): el árbol de cgroups se lee desde un descriptor de su
raíz, no por ruta.

El gate decide qué inodos protege (los directorios de las unidades de Arx y sus ficheros de control) y el ancla del
lanzamiento lee las horas del directorio de cada unidad: los dos leen el árbol de cgroups de verdad, no lo que haya en
la ruta. Para eso:
  · la raíz sale de un montaje propio sin colgar: open_tree(OPEN_TREE_CLONE) de /sys/fs/cgroup sin AT_RECURSIVE (núcleo
    5.2) o, si no se puede, fsmount de cgroup2 con las opciones de todo el sistema que estén puestas (comprobadas
    después): un montaje que no está en ningún espacio de montajes y no tiene nada debajo, así que nada montado en
    ninguno lo tapa (ni encima ni más arriba), y lo de debajo se resuelve con openat normal, componente a componente;
  · tiene que ser cgroup2 (fstatfs: CGROUP2_SUPER_MAGIC) y la raíz de verdad, no la de un espacio de nombres de cgroups
    (la raíz de verdad no tiene cgroup.events);
  · si el núcleo no lo deja, la raíz se abre por su ruta, y lo de debajo con openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV
    | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS): un montaje en el camino da EXDEV;
  · sin openat2 (un núcleo anterior a 5.6, o una unidad con RestrictSUIDSGID=, que lo deja en ENOSYS: el guardián y el
    gate la llevan), componente a componente sin seguir enlaces, y cada descriptor del mismo montaje que la raíz (su
    mnt_id, de statx con STATX_MNT_ID o de /proc/self/fdinfo): un bind del mismo sistema de ficheros tiene otro.
    Sin poder saberlo, `verified` es falso, y quien lee lo tiene en cuenta (el gate no quita nada de lo que protege con
    una vista que no puede comprobar).
"""
from __future__ import annotations

import ctypes
import errno
import os
import struct
import sys

CGROUP2_SUPER_MAGIC = 0x63677270
# la tabla unificada de llamadas (424 en adelante): el mismo número en x86_64 y aarch64
SYS_OPEN_TREE, SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT, SYS_FSPICK, SYS_OPENAT2 = 428, 430, 431, 432, 433, 437
SYS_STATX = {"x86_64": 332, "aarch64": 291}
RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x02, 0x04, 0x08
RESOLVE = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
FSOPEN_CLOEXEC, FSCONFIG_SET_FLAG, FSCONFIG_CMD_CREATE, FSCONFIG_CMD_RECONFIGURE, FSMOUNT_CLOEXEC = 0x01, 0, 6, 7, 0x01
FSPICK_CLOEXEC = 0x01
# las opciones de cgroup2 que son de todo el sistema (kernel/cgroup/cgroup.c, apply_cgroup_root_flags): montar cgroup2
# sin ellas las QUITA a todos; con fsmount se pasan las activas
CG2_GLOBAL = ("nsdelegate", "favordynmods", "memory_localevents", "memory_recursiveprot", "memory_hugetlb_accounting",
              "pids_localevents")
MOUNTINFOS = ("/proc/self/mountinfo", "/proc/1/mountinfo")
INIT_CGROUP_NS = 0xEFFFFFFB    # el inodo del espacio de cgroups inicial (include/linux/proc_ns.h)
_restored: list = []   # lo que el respaldo con fsmount tuvo que reponer de las opciones de cgroup2 (para decirlo)
MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NODEV, MOUNT_ATTR_NOEXEC = 0x01, 0x02, 0x04, 0x08
OPEN_TREE_CLONE = 0x01
AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW = 0x1000, 0x100
STATX_MNT_ID = 0x1000
O_PATH = getattr(os, "O_PATH", None)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_libc: list = [None]
FDINFO = "/proc/self/fdinfo"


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


def _syscall(nr: int, *args) -> int:
    """Una llamada por número (solo en Linux); OSError con su errno (ENOSYS si no la hay)."""
    if not sys.platform.startswith("linux"):
        raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
    try:
        r = _lib().syscall(ctypes.c_long(nr), *args)
    except (OSError, AttributeError) as e:
        raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS)) from e
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(r)


def cgroup2_options(paths=None) -> list[str] | None:
    """Las opciones de todo el sistema de cgroup2 que están puestas (las de su superbloque, en mountinfo: son las mismas
    en todos sus montajes), o None si no hay ningún cgroup2 montado (cgroup v1 sin la jerarquía unificada)."""
    for p in MOUNTINFOS if paths is None else paths:
        try:
            with open(p, "rb") as f:
                raw = f.read(1 << 22)
        except OSError:
            continue
        for line in raw.decode("utf-8", "replace").split("\n"):
            _left, sep, right = line.partition(" - ")
            parts = right.split(" ")
            if sep and len(parts) >= 3 and parts[0] == "cgroup2":
                return [o for o in parts[2].split(",") if o in CG2_GLOBAL]
    return None


def _set_flags(fsfd: int, flags) -> None:
    for o in flags:
        _syscall(SYS_FSCONFIG, ctypes.c_int(fsfd), ctypes.c_uint(FSCONFIG_SET_FLAG), ctypes.c_char_p(o.encode()), None,
                 ctypes.c_int(0))


def _restore_options(want: list[str], path: str = "/sys/fs/cgroup") -> None:
    """Vuelve a poner en cgroup2 exactamente las opciones `want` (fspick + RECONFIGURE: las de todo el sistema)."""
    fd = _syscall(SYS_FSPICK, ctypes.c_int(-100), ctypes.c_char_p(path.encode()), ctypes.c_uint(FSPICK_CLOEXEC))
    try:
        _set_flags(fd, want)
        _syscall(SYS_FSCONFIG, ctypes.c_int(fd), ctypes.c_uint(FSCONFIG_CMD_RECONFIGURE), None, None, ctypes.c_int(0))
    finally:
        os.close(fd)


def detached_cgroup2(path: str = "/sys/fs/cgroup", fsmount_only: bool = False) -> tuple[int, str]:
    """(descriptor, cómo) de la raíz de cgroup2 en un montaje propio sin colgar, de solo lectura.
    Primero open_tree(OPEN_TREE_CLONE) de `path` sin AT_RECURSIVE: el montaje de esa ruta sin nada de lo que tiene
    debajo, sin tocar las opciones de cgroup2. Si no se puede, fsmount de cgroup2 con las opciones de todo el sistema que
    están puestas (sin ellas, montar las quitaría a todos: nsdelegate, memory_recursiveprot…); después se comprueba que
    siguen igual y, si no, se reponen (y queda en _restored para decirlo). Sin ningún cgroup2 montado (cgroup v1), no
    se monta nada. `fsmount_only`: lo que hay en la ruta no es la raíz de cgroup2 (algo montado encima): directamente el
    respaldo. OSError si el núcleo (o su seccomp, o sus capacidades) no lo deja."""
    first = OSError(errno.EXDEV, "not the cgroup2 root")
    if not fsmount_only:
        try:
            return _syscall(SYS_OPEN_TREE, ctypes.c_int(-100), ctypes.c_char_p(path.encode()),
                            ctypes.c_uint(OPEN_TREE_CLONE | O_CLOEXEC)), "open_tree"
        except OSError as e:
            first = e
    before = cgroup2_options()
    if before is None:
        raise OSError(errno.ENOENT, f"open_tree: {first.strerror}; no cgroup2 mounted")
    try:   # en un espacio de cgroups (un contenedor), fsmount daría la raíz de ese espacio: no se monta
        if sys.platform.startswith("linux") and os.stat("/proc/self/ns/cgroup").st_ino != INIT_CGROUP_NS:
            raise OSError(errno.EXDEV, f"open_tree: {first.strerror}; in a cgroup namespace")
    except FileNotFoundError:
        pass
    attrs = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC
    try:
        fsfd = _syscall(SYS_FSOPEN, ctypes.c_char_p(b"cgroup2"), ctypes.c_uint(FSOPEN_CLOEXEC))
        try:
            _set_flags(fsfd, before)
            _syscall(SYS_FSCONFIG, ctypes.c_int(fsfd), ctypes.c_uint(FSCONFIG_CMD_CREATE), None, None, ctypes.c_int(0))
            mfd = _syscall(SYS_FSMOUNT, ctypes.c_int(fsfd), ctypes.c_uint(FSMOUNT_CLOEXEC), ctypes.c_uint(attrs))
        finally:
            os.close(fsfd)
    except OSError as e:
        raise OSError(e.errno, f"open_tree: {first.strerror}; fsmount: {e.strerror}") from e
    after = cgroup2_options()
    if after is not None and set(after) != set(before):
        try:
            _restore_options(before, path)
            _restored[:] = [{"was": sorted(before), "found": sorted(after), "restored": True}]
        except OSError as e:
            _restored[:] = [{"was": sorted(before), "found": sorted(after), "restored": False,
                             "why": e.strerror or str(e)}]
    return mfd, "fsmount"


def mnt_id(fd: int) -> int | None:
    """El montaje de un descriptor (statx con STATX_MNT_ID, núcleo 5.8; si no, /proc/self/fdinfo), o None."""
    if not sys.platform.startswith("linux"):
        return None
    buf = ctypes.create_string_buffer(256)
    lib = _lib()
    try:
        fn = getattr(lib, "statx", None)
        if fn is not None:
            r = fn(ctypes.c_int(fd), ctypes.c_char_p(b""), ctypes.c_int(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW),
                   ctypes.c_uint(STATX_MNT_ID), buf)
        else:
            nr = SYS_STATX.get(os.uname().machine)
            r = -1 if nr is None else lib.syscall(ctypes.c_long(nr), ctypes.c_int(fd), ctypes.c_char_p(b""),
                                                   ctypes.c_int(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW),
                                                   ctypes.c_uint(STATX_MNT_ID), buf)
        if r == 0 and struct.unpack_from("<I", buf.raw, 0)[0] & STATX_MNT_ID:
            return struct.unpack_from("<Q", buf.raw, 0x90)[0]
    except (OSError, AttributeError, ValueError):
        pass
    try:
        with open(f"{FDINFO}/{int(fd)}", "rb") as f:
            for line in f.read(4096).split(b"\n"):
                if line.startswith(b"mnt_id:"):
                    return int(line.split(b":", 1)[1])
    except (OSError, ValueError):
        pass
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


def _parts(rel: str) -> list[str]:
    parts = [p for p in rel.strip("/").split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ViewError(errno.EXDEV, "..", rel)
    return parts


class Root:
    """La raíz del árbol de cgroups, abierta una vez. `how`: «fsmount» u «open_tree» (un montaje propio sin colgar:
    nada lo tapa), «openat2» (por su ruta; un montaje en el camino no pasa), «mnt_id» (por su ruta, componente a
    componente, cada uno del montaje de la raíz) o «path» (sin poder comprobarlo). `verified`: lo de debajo es lo de la
    raíz, sin cruzar montajes. `magic`: el tipo que tiene que tener (None: no se mira; solo para las pruebas, que
    tampoco montan nada)."""

    def __init__(self, path: str = "/sys/fs/cgroup", magic: int | None = CGROUP2_SUPER_MAGIC,
                 detached: bool | None = None):
        self.path = os.path.abspath(path)
        self.why = None
        self.how = "path"
        self.detached = False
        if detached is None:
            detached = magic is not None and self.path in ("/sys/fs/cgroup", "/sys/fs/cgroup/unified")
        if detached:
            try:   # open_tree; si lo de la ruta no es la raíz de cgroup2 (algo montado encima), el respaldo con fsmount
                self._open_detached(magic, False)
                return
            except ViewError as e:
                try:
                    self._open_detached(magic, True)
                    return
                except OSError as e2:   # por la ruta se vería lo mismo que no vale
                    raise ViewError(errno.EXDEV, f"{e.strerror}; fsmount: {e2.strerror or e2}", path) from e2
            except OSError as e:
                self.why = str(e)   # ni open_tree ni fsmount: por la ruta
            self.how, self.detached = "path", False
        self.fd = os.open(path, os.O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        self._settle(magic)

    def _open_detached(self, magic: int | None, fsmount_only: bool) -> None:
        mfd, self.how = detached_cgroup2(self.path, fsmount_only)
        try:
            self.fd = os.open(".", os.O_RDONLY | O_DIRECTORY | O_CLOEXEC, dir_fd=mfd)
        finally:
            os.close(mfd)
        self.detached = True
        self._settle(magic)

    def _settle(self, magic: int | None) -> None:
        path = self.path
        try:
            self.dev = os.fstat(self.fd).st_dev
            self.openat2 = False if self.detached else self._probe()
            self.mnt = None if self.detached or self.openat2 else mnt_id(self.fd)
            if not self.detached:
                self.how = "openat2" if self.openat2 else ("mnt_id" if self.mnt is not None else "path")
            self.verified = self.checkable()
            if magic is not None and fstype(self.fd) != magic:
                raise ViewError(errno.EXDEV, "not cgroup2", path)
            if magic is not None and self.exists("cgroup.events"):
                raise ViewError(errno.EXDEV, "not the root of the cgroup tree (a cgroup namespace)", path)
        except BaseException:
            os.close(self.fd)
            raise

    def _probe(self) -> bool:
        if O_PATH is None:
            self.why = "no O_PATH"
            return False
        try:
            os.close(openat2(self.fd, ".", O_PATH))
            return True
        except OSError as e:
            self.why = f"openat2: {e.strerror or e}"
            return False

    def checkable(self) -> bool:
        """¿Lo de debajo es lo de la raíz, sin cruzar montajes? Con un montaje propio o con openat2, siempre; si no, si
        se sabe el montaje de cada descriptor."""
        return bool(self.detached or self.openat2 or self.mnt is not None)

    def _same(self, fd: int, rel: str) -> None:
        """Sin montaje propio ni openat2: el descriptor tiene que ser del mismo sistema de ficheros y del mismo montaje
        que la raíz (un bind de cgroup2 tiene el mismo st_dev, pero otro mnt_id). Si no, ViewError (y lo cierra)."""
        try:
            if os.fstat(fd).st_dev != self.dev:
                raise ViewError(errno.EXDEV, "another filesystem on the way", rel)
            if not self.detached and self.mnt is not None and mnt_id(fd) != self.mnt:
                raise ViewError(errno.EXDEV, "a mount on the way", rel)
        except BaseException:
            os.close(fd)
            raise

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def _dir(self, rel: str) -> int:
        """Un descriptor del directorio `rel` (para leerlo o para resolver desde él)."""
        if self.openat2:
            return openat2(self.fd, rel.strip("/") or ".", os.O_RDONLY | O_DIRECTORY)
        fd = os.dup(self.fd)
        for part in _parts(rel):
            try:
                nxt = os.open(part, os.O_RDONLY | O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=fd)
            finally:
                os.close(fd)
            self._same(nxt, rel)
            fd = nxt
        return fd

    def stat(self, rel: str) -> os.stat_result:
        if self.openat2:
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
            if self.detached:
                st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
                if st.st_dev != self.dev:
                    raise ViewError(errno.EXDEV, "another filesystem on the way", rel)
                return st
            # O_PATH (Linux): también un fichero de solo escritura, como cgroup.kill
            fd = os.open(name, (O_PATH if O_PATH is not None else os.O_RDONLY) | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=pfd)
        finally:
            os.close(pfd)
        self._same(fd, rel)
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
        if self.openat2:
            fd = openat2(self.fd, rel.strip("/"), os.O_RDONLY)
        else:
            parent, _, name = rel.strip("/").rpartition("/")
            pfd = self._dir(parent)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=pfd)
            finally:
                os.close(pfd)
            self._same(fd, rel)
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

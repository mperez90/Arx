"""0.1.2 · cgvista (rev-lanzamiento2 M1; rev-cgvista, rev-cgvista2 y rev-cgvista3; H1 de rev-clase7): el árbol de cgroups
se lee desde un descriptor de su raíz, no por ruta.

El gate decide qué inodos protege (los directorios de las unidades de Arx y sus ficheros de control) y el ancla del
lanzamiento lee las horas del directorio de cada unidad: los dos leen el árbol de cgroups de verdad, no lo que haya en
la ruta. Para eso:
  · la raíz es una copia separada del montaje de cgroup2 (`Root` con `clone`: open_tree con OPEN_TREE_CLONE, sin lo que
    esté montado debajo): nadie más tiene su descriptor y nada se monta en ella. En un árbol híbrido (tmpfs en
    /sys/fs/cgroup, cgroup2 en unified/), la de unified/. Nunca se vuelve a montar cgroup2 (fsopen/fsmount): montarlo
    cambia las opciones de todo el sistema;
  · tiene que ser cgroup2 (fstatfs: CGROUP2_SUPER_MAGIC), la raíz de verdad (su inodo, y sin cgroup.events: no la de un
    espacio de nombres de cgroups) y el árbol de PID 1;
  · sin copia (sin open_tree), la ruta, y `checkable()` es falso: quien lo usa no quita nada de lo que protege y lo
    dice. Lo de debajo, con openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS) o,
    sin él, componente a componente sin seguir enlaces y cada descriptor del mismo montaje que la raíz (mnt_id);
  · la copia de escritura (LimitFiles) solo abre los topes; la del guardián (writable_root) es para su contención.
Las opciones de cgroup2 (las de todo el sistema) las mira el gate y las repone el guardián (restore_options, lo único
que reconfigura un superbloque: fspick, solo desde el guardián).
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import re
import struct
import sys
import threading

CGROUP2_SUPER_MAGIC = 0x63677270
CGROUP_SUPER_MAGIC = 0x27E0EB                     # cgroup v1 (la jerarquía «systemd» de un sistema v1 o híbrido)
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
SYS_STATX = {"x86_64": 332, "aarch64": 291}
AT_SYMLINK_NOFOLLOW, STATX_MNT_ID = 0x100, 0x1000
FDINFO = "/proc/self/fdinfo"
# rev-cgvista3: solo el guardián reconfigura el superbloque de cgroup2 (restore_options); el gate no lo hace nunca
SYS_FSCONFIG, SYS_FSPICK = 431, 433
FSCONFIG_SET_FLAG, FSCONFIG_SET_STRING, FSCONFIG_CMD_RECONFIGURE, FSPICK_CLOEXEC = 0, 1, 7, 0x01
SYS_UNSHARE = {"x86_64": 272, "aarch64": 97}
SYS_SETNS = {"x86_64": 308, "aarch64": 268}
CLONE_FS, CLONE_NEWNS = 0x200, 0x20000
# las opciones del superbloque de cgroup2 son de todo el sistema (kernel/cgroup/cgroup.c, apply_cgroup_root_flags):
# todas, sin lista cerrada, menos rw y las que añade un LSM a la línea (seclabel y los contextos de SELinux, Smack).
# «ro» cuenta: es el superbloque entero en solo lectura, no un montaje (un bind ro de un contenedor lo dice antes del
# « - » de mountinfo, y ahí no se mira)
CG2_SKIP = ("rw", "seclabel")
CG2_SKIP_PREFIX = ("context=", "fscontext=", "defcontext=", "rootcontext=", "smackfs")
MOUNTINFOS = ("/proc/self/mountinfo", "/proc/1/mountinfo")
# lo que systemd (PID 1) pone al montar /sys/fs/cgroup en la jerarquía unificada, y desde qué versión (su mount-setup.c:
# de src/core hasta la 247, de src/shared desde la 248). Si el núcleo no admite una, la deja: hasta la 253, volviendo a
# montar sin ella; desde la 254, preguntando antes al núcleo
SYSTEMD_CG2 = (("nsdelegate", 235), ("memory_recursiveprot", 247), ("memory_hugetlb_accounting", 259))
CG2_FEATURES = "/sys/kernel/cgroup/features"
CG2_KERNEL = (("nsdelegate", (4, 13)), ("memory_recursiveprot", (5, 7)))   # desde qué núcleo, siempre
INIT_CGROUP_NS = 0xEFFFFFFB    # el inodo del espacio de cgroups inicial (include/linux/proc_ns.h)


class ViewError(OSError):
    """Lo que hay en la ruta no es el árbol de cgroups que Arx abrió (otro sistema de ficheros, un montaje encima)."""


def _lib():
    if _libc[0] is None:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.syscall.restype = ctypes.c_long
        _libc[0] = lib
    return _libc[0]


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


def _attr_clr(dirfd: int, path: str, flags: int, clr: int) -> None:
    """mount_setattr(dirfd, path, flags, {attr_clr: clr}): la única llamada a mount_setattr."""
    attr = ctypes.create_string_buffer(struct.pack("<QQQQ", 0, clr, 0, 0), 32)   # struct mount_attr (VER0)
    _syscall(SYS_MOUNT_SETATTR, ctypes.c_int(dirfd), ctypes.c_char_p(os.fsencode(path)), ctypes.c_uint(flags), attr,
             ctypes.c_size_t(32))


def mount_writable(fd: int) -> None:
    """mount_setattr(fd, "", AT_EMPTY_PATH, {attr_clr: MOUNT_ATTR_RDONLY}): esa copia separada, de escritura."""
    _attr_clr(fd, "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY)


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


def _cg2_opts(superopts: str) -> list[str]:
    return [o for o in superopts.split(",") if o and o not in CG2_SKIP and not o.startswith(CG2_SKIP_PREFIX)]


def _cg2_line(paths=None) -> tuple[list[str], list[str]] | None:
    """Los campos (de antes y de después del « - ») del primer cgroup2 de mountinfo."""
    for p in MOUNTINFOS if paths is None else paths:
        try:
            with open(p, "rb") as f:
                raw = f.read(1 << 22)
        except OSError:
            continue
        for line in raw.decode("utf-8", "replace").split("\n"):
            left, sep, right = line.partition(" - ")
            parts, lparts = right.split(" "), left.split(" ")
            if sep and len(parts) >= 3 and parts[0] == "cgroup2" and len(lparts) > 4:
                return lparts, parts
    return None


def cgroup2_mount(paths=None) -> tuple[str, list[str]] | None:
    """(punto de montaje, opciones de su superbloque) del primer cgroup2 de mountinfo, o None si no hay ninguno (cgroup
    v1 sin la jerarquía unificada). Las opciones son las mismas en todos sus montajes: son de todo el sistema."""
    got = _cg2_line(paths)
    return None if got is None else (_unescape(got[0][4]), _cg2_opts(got[1][2]))


def cgroup2_dev(paths=None) -> int | None:
    """El dispositivo de su superbloque (sb->s_dev, en el formato del núcleo: mayor << 20 | menor), o None."""
    got = _cg2_line(paths)
    try:
        major, minor = (int(x) for x in got[0][2].split(":")) if got else (None, None)
    except ValueError:
        return None
    return None if major is None else (major << 20) | minor


def cgroup2_mounts(path: str) -> dict[str, bool] | None:
    """rev-cgvista3 (3b): los montajes de cgroup2 de un mountinfo (el de un proceso: su espacio de montajes), punto de
    montaje → ¿de solo lectura? (las banderas de ESE montaje, no las del superbloque). Con varios en el mismo punto,
    el de encima (el último). {} si no hay ninguno; None si no se puede leer."""
    out: dict[str, bool] = {}
    try:
        with open(path, "rb") as f:
            raw = f.read(1 << 22)
    except OSError:
        return None
    for line in raw.decode("utf-8", "replace").split("\n"):
        left, sep, right = line.partition(" - ")
        parts, lparts = right.split(" "), left.split(" ")
        if sep and parts and parts[0] == "cgroup2" and len(lparts) > 5:
            out[_unescape(lparts[4])] = "ro" in lparts[5].split(",")
    return out


def cgroup2_options(paths=None) -> list[str] | None:
    """Las opciones de todo el sistema de cgroup2 que están puestas, o None si no hay ningún cgroup2 montado."""
    got = cgroup2_mount(paths)
    return None if got is None else got[1]


def cgroup2_supported(path: str | None = None, release: str | None = None) -> set[str]:
    """Las opciones de cgroup2 que admite este núcleo: las de /sys/kernel/cgroup/features y, por su versión, las que
    lleva siempre (también si ese fichero no se puede leer)."""
    out: set[str] = set()
    try:
        with open(CG2_FEATURES if path is None else path, encoding="ascii", errors="replace", newline="\n") as f:
            out = set(f.read(1 << 16).split())
    except OSError:
        pass
    m = re.match(r"(\d+)\.(\d+)", os.uname().release if release is None else release)
    if m:
        out |= {o for o, since in CG2_KERNEL if (int(m.group(1)), int(m.group(2))) >= since}
    return out


def systemd_options(version: int | None, supported: set[str]) -> list[str]:
    """Las opciones con las que un systemd de esa versión monta la jerarquía unificada en un núcleo que admite
    `supported`."""
    return [o for o, since in SYSTEMD_CG2 if version is not None and version >= since and o in supported]


def _reconfigure(want: list[str], path: str) -> None:
    """fspick + FSCONFIG_CMD_RECONFIGURE con exactamente las opciones `want` (las de todo el sistema) y de escritura: sin
    decir «rw», un superbloque en solo lectura se queda así. Solo desde
    restore_options, y esta solo desde el guardián (lo fija una guardiana): el gate no reconfigura superbloques."""
    fd = _syscall(SYS_FSPICK, ctypes.c_int(-100), ctypes.c_char_p(os.fsencode(path)), ctypes.c_uint(FSPICK_CLOEXEC))
    try:
        for o in ("rw", *want):   # cada opción: una bandera, o «clave=valor» como cadena
            key, eq, val = o.partition("=")
            cmd, value = (FSCONFIG_SET_STRING, ctypes.c_char_p(val.encode())) if eq else (FSCONFIG_SET_FLAG, None)
            _syscall(SYS_FSCONFIG, ctypes.c_int(fd), ctypes.c_uint(cmd), ctypes.c_char_p((key if eq else o).encode()),
                     value, ctypes.c_int(0))
        _syscall(SYS_FSCONFIG, ctypes.c_int(fd), ctypes.c_uint(FSCONFIG_CMD_RECONFIGURE), None, None, ctypes.c_int(0))
    finally:
        os.close(fd)


def restore_options(want: list[str]) -> list[str] | None:
    """En el guardián: vuelve a poner las opciones `want` en el cgroup2 que esté montado (su punto de montaje, de
    mountinfo) y las vuelve a leer: las que quedaron (iguales a `want` si se pudo), o None sin cgroup2."""
    got = cgroup2_mount()
    if got is None:
        return None
    _reconfigure(want, got[0])
    return cgroup2_options()


def _arch() -> str:
    return os.uname().machine


def make_writable(path: str, pid: int | None = None, timeout: float = 10.0, proc: str = "/proc") -> None:
    """rev-cgvista3 (3b): quita el solo lectura al montaje de `path` (mount_setattr; volver a ponerlo de escritura no
    pasa por ningún gancho). Con `pid`, en SU espacio de montajes: desde un hilo propio, que deja de compartir con los
    demás su raíz y su directorio (unshare(CLONE_FS)) y entra en él (setns); el resto del proceso no cambia de espacio
    y el hilo termina ahí. OSError si no se pudo."""
    if pid is None:
        _attr_clr(-100, path, 0, MOUNT_ATTR_RDONLY)
        return
    arch = _arch()
    if arch not in SYS_SETNS:
        raise OSError(errno.ENOSYS, "setns")
    err: list = []

    def run() -> None:
        try:
            nsfd = os.open(f"{proc}/{int(pid)}/ns/mnt", os.O_RDONLY | O_CLOEXEC)
            try:
                _syscall(SYS_UNSHARE[arch], ctypes.c_int(CLONE_FS))
                _syscall(SYS_SETNS[arch], ctypes.c_int(nsfd), ctypes.c_int(CLONE_NEWNS))
            finally:
                os.close(nsfd)
            _attr_clr(-100, path, 0, MOUNT_ATTR_RDONLY)
        except OSError as e:
            err.append(e)

    t = threading.Thread(target=run, name="arx-cgns", daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise OSError(errno.ETIMEDOUT, "mount_setattr")
    if err:
        raise err[0]


_own_rw: dict = {"root": None, "why": None}


def writable_root(path: str = "/sys/fs/cgroup") -> str | None:
    """rev-cgvista3 (3b), en el guardián: la raíz de cgroup2 en una copia separada y de escritura (Root con `writable`),
    abierta una vez, como /proc/self/fd/N: lo que su contención escribe por ahí no depende de las banderas del montaje
    de `path` en su espacio de montajes (un mount_setattr de fuera puede dejarlo de solo lectura). None si no se puede."""
    if _own_rw["root"] is not None:
        return f"/proc/self/fd/{_own_rw['root'].fd}"
    try:
        r = Root(path, clone=True, writable=True)
    except OSError as e:
        _own_rw["why"] = e.strerror or str(e)
        return None
    _own_rw.update(root=r, why=None)
    return f"/proc/self/fd/{r.fd}"


def writable_tree() -> "Root | None":
    """La copia de escritura que abrió writable_root (en el guardián), o None (no se abre aquí)."""
    return _own_rw["root"]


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
    montaje que la raíz (mnt_id). rev-cgvista3: si lo de `path` no es cgroup2 (un árbol híbrido: tmpfs en /sys/fs/cgroup
    y cgroup2 en unified/), su unified/. `how`: «open_tree» (la copia) o «path»; `why`, por qué no hay copia.
    `nsroot`: la raíz de un espacio de cgroups (un contenedor en el que también está PID 1): del tipo pedido, sin exigir
    que sea la raíz del árbol ni la de PID 1 del anfitrión."""

    def __init__(self, path: str = "/sys/fs/cgroup", magic: int | None = CGROUP2_SUPER_MAGIC, clone: bool = False,
                 writable: bool = False, host_root: str = "/proc/1/root", nsroot: bool = False):
        self.nsroot = nsroot
        try:
            self._open(path, magic, clone, writable, host_root)
        except ViewError as e:
            unified = os.path.join(os.path.abspath(path), "unified")
            if magic is None or e.strerror != "not cgroup2" or not os.path.isdir(unified):
                raise
            self._open(unified, magic, clone, writable, host_root)

    @property
    def how(self) -> str:
        return "open_tree" if self.detached else "path"

    def _open(self, path: str, magic: int | None, clone: bool, writable: bool, host_root: str) -> None:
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
            if magic is not None and not self.nsroot and self.exists("cgroup.events"):
                raise ViewError(errno.EXDEV, "not the root of the cgroup tree (a cgroup namespace)", path)
            if magic is not None and not self.nsroot and st.st_ino != CGROUP2_ROOT_INO:
                raise ViewError(errno.EXDEV, "not the root of the cgroup tree (another root inode)", path)
            if magic is not None and host_root and not self.nsroot:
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
        self.why = self.clone_why
        if O_PATH is None:
            self.why = self.clone_why or "no O_PATH"
            return False
        try:
            os.close(openat2(self.fd, ".", O_PATH))
            return True
        except OSError as e:
            self.why = self.clone_why or f"openat2: {e.strerror or e}"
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
        parts = _parts(rel)                     # antes de abrir: un nombre que no vale no deja nada abierto
        # la raíz, abierta otra vez y no duplicada: la copia separada es un O_PATH (no se lee), y un duplicado comparte
        # la posición de lectura con otro hilo que la esté listando
        fd = os.open(".", os.O_RDONLY | O_DIRECTORY | O_CLOEXEC, dir_fd=self.fd)
        self._same_mount(fd, rel)
        for part in parts:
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

    def entries(self, rel: str) -> list[tuple[str, bool, int]]:
        """[(nombre, es directorio, inodo)] de `rel`, sin seguir enlaces (el inodo de un cgroup es su id)."""
        fd = self._dir(rel)
        try:
            with os.scandir(fd) as it:
                return [(e.name, e.is_dir(follow_symlinks=False), e.inode()) for e in it]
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
            stack += [f"{d}/{n}" if d else n for n, isdir in entries if isdir]


class KeptFiles:
    """Ficheros del núcleo que se leen en cada vuelta, abiertos una vez: cada lectura (pread desde el principio) la
    contesta el núcleo con lo de ese momento, sin recorrer la ruta otra vez. Uno que ya no se puede leer (su cgroup se
    quitó) se cierra y se abre de nuevo en el acto."""

    def __init__(self):
        self.fds: dict = {}
        self.lock = threading.Lock()      # quien cierra uno no lo hace mientras otro hilo lo lee

    @staticmethod
    def _pread(fd: int, n: int, whole: bool) -> str:
        data = part = os.pread(fd, n, 0)
        while whole and part and len(data) < n:
            part = os.pread(fd, n - len(data), len(data))
            data += part
        return data.decode("ascii", "replace")

    def read(self, key, opener, n: int = 64, whole: bool = False) -> str:
        """Hasta `n` bytes. `whole`: hasta el final (de una lista larga, el núcleo da en cada lectura una página como
        mucho, aunque quede más): con menos de `n`, está entera."""
        with self.lock:
            fd = self.fds.get(key)
            if fd is not None:
                try:
                    return self._pread(fd, n, whole)
                except OSError:
                    self._drop(key)
            fd = self.fds[key] = opener()
            try:
                return self._pread(fd, n, whole)
            except OSError:
                self._drop(key)
                raise

    def _drop(self, key) -> None:
        fd = self.fds.pop(key, None)
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    def drop(self, key) -> None:
        with self.lock:
            self._drop(key)

    def close(self) -> None:
        with self.lock:
            for key in list(self.fds):
                self._drop(key)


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

"""Arx · procsys: leer y reponer unas pocas claves de /proc/sys desde el gate y el guardián.

Las unidades de Arx ven /proc/sys en solo lectura. Para reponer una clave, el proceso abre su propio procfs (fsopen,
fsconfig, fsmount: un montaje suelto que no está en ningún directorio, solo en su descriptor) una vez, y desde él lee y
escribe. Solo se escriben las claves de `WRITABLE`, con los valores que cada una admite.

    procsys.read("kernel/pid_max")            → "4194304" (o None)
    procsys.probe("kernel/pid_max")           → ("4194304", None) o (None, por qué no)
    r = procsys.write("kernel/pid_max", "4194304")
    r.ok, r.value, r.why                      → (¿quedó con ese valor?, el que tiene ahora, por qué no: ver Wrote)

Las claves van como en /proc/sys, con «/» (también valen con «.»). Todo se puede llamar desde varios hilos.
"""
from __future__ import annotations

import ctypes
import errno
import os
import platform
import sys
import threading
from typing import NamedTuple

from arx import cgroupfs

PROC_SUPER_MAGIC = 0x9FA0
SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 430, 431, 432    # los mismos números en x86_64 y aarch64
MACHINES = ("x86_64", "aarch64")
FSOPEN_CLOEXEC, FSMOUNT_CLOEXEC, FSCONFIG_CMD_CREATE = 1, 1, 6
MOUNT_ATTR = 0x2 | 0x4 | 0x8                             # nosuid, nodev, noexec
MOUNTABLE = ("proc", "tracefs", "debugfs")               # cada instancia de procfs lleva sus propias opciones; de las otras hay una sola
MAX_VALUE = 4096
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _one_of(*values: str):
    return lambda v: v in values


def _positive(v: str) -> bool:
    return v.isascii() and v.isdigit() and 0 < int(v) < 1 << 63


# La lista cerrada: clave → qué valores se le pueden escribir
WRITABLE = {
    "kernel/ftrace_enabled": _one_of("1"),
    "net/core/bpf_jit_enable": _one_of("1", "2"),
    "fs/fanotify/max_user_groups": _positive,
    "fs/fanotify/max_user_marks": _positive,
    "fs/fanotify/max_queued_events": _positive,
    "fs/inotify/max_user_instances": _positive,
    "fs/inotify/max_user_watches": _positive,
    "fs/inotify/max_queued_events": _positive,
    "fs/file-max": _positive,
    "kernel/threads-max": _positive,
    "kernel/pid_max": _positive,
}


class Wrote(NamedTuple):
    """El resultado de una escritura. `ok`: la clave tiene ahora ese valor (se vuelve a leer siempre). `value`: el que
    tiene (None si no se pudo leer). `why`, si no quedó: «key» (no está en la lista), «value» (no se admite ese valor),
    «missing» (este núcleo no tiene la clave), «readonly» (no hay procfs propio y el de la unidad es de solo lectura),
    «refused» (EPERM o EACCES), «broken» (ENODEV: hace falta reiniciar el servidor), «kept» (se escribió y la clave
    sigue con otro valor) o el nombre del error (EINVAL, EIO…)."""
    ok: bool
    value: str | None
    why: str | None = None


_WHY = {errno.ENOENT: "missing", errno.EROFS: "readonly", errno.EPERM: "refused", errno.EACCES: "refused",
        errno.ENODEV: "broken"}


def _why(e: OSError) -> str:
    return _WHY.get(e.errno or 0) or errno.errorcode.get(e.errno or 0, type(e).__name__)


def norm(key: str) -> str:
    """La clave con «/» (kernel.pid_max → kernel/pid_max)."""
    return key if "/" in key else key.replace(".", "/")


class ProcSys:
    """El procfs de este proceso y los descriptores de lo que ya abrió para escribir. `own`: el montaje es suyo (si el
    núcleo no lo permitió, se usa el /proc que ve, y `why` dice el error)."""

    def __init__(self, root: str = "/proc"):
        self.lock = threading.RLock()
        self.root = root
        self.pid = os.getpid()
        self.fd: int | None = None
        self.own = False
        self.why: str | None = None
        self.held: dict[str, int] = {}
        self.opened = False

    def open(self) -> bool:
        """Abre el procfs, una vez. True si es el suyo."""
        with self.lock:
            if self.opened:
                return self.own
            self.opened = True
            try:
                self.fd = mount_detached("proc")
                self.own = True
            except OSError as e:
                self.why = _why(e)
                try:
                    fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | O_CLOEXEC)
                except OSError as err:
                    self.why = _why(err)
                    return False
                if cgroupfs.fstype(fd) not in (PROC_SUPER_MAGIC, None):   # algo montado encima de /proc
                    os.close(fd)
                    self.why = "not procfs"
                    return False
                self.fd = fd
            return self.own

    def _open_key(self, key: str, flags: int) -> int:
        self.open()
        if self.fd is None:
            raise OSError(errno.ENXIO, self.why or "no procfs")
        if ".." in key.split("/"):
            raise OSError(errno.EINVAL, "..", key)
        fd = os.open("sys/" + key, flags | os.O_NOFOLLOW | O_CLOEXEC, dir_fd=self.fd)
        if cgroupfs.fstype(fd) not in (PROC_SUPER_MAGIC, None):
            os.close(fd)
            raise OSError(errno.ENXIO, "not procfs")
        return fd

    def hold(self, key: str) -> str | None:
        """Deja la clave abierta para escribir. None si lo está; si no, por qué (los nombres de Wrote.why)."""
        key = norm(key)
        if key not in WRITABLE:
            return "key"
        with self.lock:
            if key in self.held:
                return None
            try:
                self.held[key] = self._open_key(key, os.O_RDWR)
                return None
            except OSError as e:
                return _why(e)

    def probe(self, key: str) -> tuple[str | None, str | None]:
        """(valor, None) o (None, por qué no se pudo leer: «missing», «refused»…)."""
        key = norm(key)
        with self.lock:
            try:
                fd = self.held.get(key)
                if fd is not None:
                    return _text(os.pread(fd, MAX_VALUE, 0)), None
                fd = self._open_key(key, os.O_RDONLY)
                try:
                    return _text(os.pread(fd, MAX_VALUE, 0)), None
                finally:
                    os.close(fd)
            except OSError as e:
                return None, _why(e)

    def read(self, key: str) -> str | None:
        """El valor (sin el salto final), o None si no se puede leer."""
        return self.probe(key)[0]

    def write(self, key: str, value) -> Wrote:
        """Escribe la clave y comprueba lo que quedó."""
        key, value = norm(key), str(value)
        check = WRITABLE.get(key)
        if check is None:
            return Wrote(False, None, "key")
        if not check(value):
            return Wrote(False, self.read(key), "value")
        with self.lock:
            why = self.hold(key)
            if why is None:
                try:
                    os.pwrite(self.held[key], value.encode("ascii") + b"\n", 0)
                except OSError as e:
                    why = _why(e)
            now = self.read(key)
        if now == value:
            return Wrote(True, now)
        return Wrote(False, now, why or "kept")

    def close(self) -> None:
        with self.lock:
            for fd in [*self.held.values(), *([self.fd] if self.fd is not None else [])]:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.held, self.fd, self.own, self.opened = {}, None, False, False


def _text(raw: bytes) -> str:
    return raw.decode("ascii", "replace").strip()


def mount_detached(fs: str) -> int:
    """Un montaje nuevo de ese sistema de ficheros virtual (uno de `MOUNTABLE`), suelto (en ningún directorio): su
    descriptor. OSError con su errno si el núcleo no lo da; ValueError con otro sistema de ficheros."""
    if fs not in MOUNTABLE:
        raise ValueError(f"mount_detached: {fs}")
    if not sys.platform.startswith("linux") or platform.machine() not in MACHINES:
        raise OSError(errno.ENOSYS, "fsopen")
    ctx = _call(SYS_FSOPEN, ctypes.c_char_p(fs.encode()), ctypes.c_uint(FSOPEN_CLOEXEC))
    try:
        _call(SYS_FSCONFIG, ctypes.c_int(ctx), ctypes.c_uint(FSCONFIG_CMD_CREATE), None, None, ctypes.c_int(0))
        return _call(SYS_FSMOUNT, ctypes.c_int(ctx), ctypes.c_uint(FSMOUNT_CLOEXEC), ctypes.c_uint(MOUNT_ATTR))
    finally:
        os.close(ctx)


def _call(nr: int, *args) -> int:
    r = cgroupfs._lib().syscall(ctypes.c_long(nr), *args)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(r)


_mine: list[ProcSys | None] = [None]
_mine_lock = threading.Lock()


def mine() -> ProcSys:
    """El de este proceso (uno, abierto la primera vez que hace falta; un hijo de fork abre el suyo)."""
    with _mine_lock:
        got = _mine[0]
        if got is None or got.pid != os.getpid():
            got = _mine[0] = ProcSys()
        return got


def read(key: str) -> str | None:
    return mine().read(key)


def probe(key: str) -> tuple[str | None, str | None]:
    return mine().probe(key)


def write(key: str, value) -> Wrote:
    return mine().write(key, value)


def status() -> dict:
    """Para doctor y el estado: {own: ¿con su propio procfs?, why: el error si no}."""
    p = mine()
    p.open()
    return {"own": p.own, "why": p.why}

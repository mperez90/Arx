"""Pruebas con pids inventados (4242, 5150, 7001…): lo que el producto lee de /proc/<pid>/… para ellos no puede salir
del proceso que tenga ese pid en la máquina que corre la suite. En la CI, a veces era uno de verdad (un python con el
PATH de hostedtoolcache, un servicio del runner) y la prueba fallaba de vez en cuando.

`isolated` (decorador de clase) o `isolate(self)` (en setUp): mientras dura la prueba, /proc/<pid> de cualquier pid que
no sea este proceso, uno de sus hilos, uno de sus descendientes o el 1 no existe (ENOENT), como en macOS o con el pid
libre. Lo que una prueba quiera ver de un pid fingido lo sigue poniendo con sus dobles (que van por encima de esto).
Lo encontró un barrido de la suite que apunta cada acceso a /proc/<n> (DevelopDocs, revisión de tmpleak, tmpleak3).
"""
import builtins
import errno
import io
import os
import re
from unittest import mock

_PROC = re.compile(r"^/proc/(\d+)(?:/|$)")
_REAL = {name: getattr(os, name) for name in ("open", "stat", "lstat", "readlink", "listdir", "scandir", "access")}


def _pid_of(path) -> int | None:
    if isinstance(path, int):
        return None
    try:
        p = os.fsdecode(path)
    except TypeError:
        return None
    m = _PROC.match(p)
    return int(m.group(1)) if m else None


def _ppid(pid: int) -> int | None:
    try:
        fd = _REAL["open"](f"/proc/{pid}/stat", os.O_RDONLY)
    except OSError:
        return None
    try:
        raw = os.read(fd, 4096).decode("ascii", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        return int(raw.rsplit(")", 1)[1].split()[1])
    except (IndexError, ValueError):
        return None


def _ours(pid: int) -> bool:
    """¿Es de verdad de esta prueba? Este proceso, uno de sus hilos, un descendiente suyo (lo que la prueba lanzó), o
    el 1 (siempre init: lo que de él se lea es de la máquina, no de otro proceso que reutilice un pid)."""
    me = os.getpid()
    if pid in (me, 1):
        return True
    try:
        _REAL["stat"](f"/proc/self/task/{pid}")
        return True
    except OSError:
        pass
    cur = pid
    for _ in range(64):
        parent = _ppid(cur)
        if parent is None or parent <= 1:
            return False
        if parent == me:
            return True
        cur = parent
    return False


def _gone(path) -> bool:
    pid = _pid_of(path)
    return pid is not None and not _ours(pid)


def _deny(path):
    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.fsdecode(path))


def _wrap(name, real):
    def w(*a, **k):   # la ruta, como la reciba (posicional, por nombre o sin ella: os.listdir() es «.»)
        path = a[0] if a else k.get("file", k.get("path"))
        if path is not None and _gone(path):
            if name == "access":
                return False
            _deny(path)
        return real(*a, **k)
    return w


def isolate(test) -> None:
    """Para esta prueba (se quita sola al acabar). Envuelve lo que haya en ese momento: otros dobles se apilan."""
    if getattr(test, "_fakeproc_on", False):
        return
    test._fakeproc_on = True
    opener = _wrap("open", builtins.open)
    patches = [mock.patch.object(builtins, "open", opener), mock.patch.object(io, "open", opener)]
    patches += [mock.patch.object(os, name, _wrap(name, getattr(os, name))) for name in _REAL]
    for p in patches:
        p.start()
        test.addCleanup(p.stop)
    test.addCleanup(setattr, test, "_fakeproc_on", False)


def isolated(cls):
    """Decorador de clase: isolate() antes de su setUp (y del de sus clases de base)."""
    orig = cls.setUp

    def setUp(self, *a, **k):
        isolate(self)
        orig(self, *a, **k)
    setUp.__doc__ = orig.__doc__
    cls.setUp = setUp
    return cls

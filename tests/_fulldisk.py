"""Un disco lleno para las pruebas (revisión 0.1.2, robustez).

Sin root no se puede montar un sistema de ficheros pequeño en la suite (y el CI corre sin root), así que se intercepta
la frontera con el kernel: bajo `root`, crear un fichero nuevo da ENOSPC cuando ya no queda sitio, y `os.write` escribe
lo que quepa y da ENOSPC si no cabe nada (como `write(2)`: una escritura corta antes del error). `ftruncate` devuelve
el sitio. Se prueba el código de Arx tal cual: lo único simulado es lo que respondería el kernel con el disco lleno.
La prueba de verdad con un tmpfs de 1 MiB se hizo además a mano en un contenedor (ver las notas de la pista).
"""
from __future__ import annotations

import errno
import os
from unittest import mock


class FullDisk:
    def __init__(self, root: str, free: int = 0):
        self.root = os.path.realpath(root)
        self.free = free
        self.fds: dict[int, str] = {}
        self._real_open = os.open
        self._real_write = os.write
        self._real_ftruncate = os.ftruncate
        self._patches = []

    def _under(self, path) -> bool:
        try:
            p = os.path.realpath(os.fspath(path))
        except TypeError:
            return False
        return p == self.root or p.startswith(self.root + os.sep)

    def _open(self, path, flags, mode=0o777, *a, **kw):
        if self._under(path) and flags & os.O_CREAT and not os.path.exists(path) and self.free <= 0:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), os.fspath(path))
        fd = self._real_open(path, flags, mode, *a, **kw)
        if self._under(path):
            self.fds[fd] = os.fspath(path)
        return fd

    def _write(self, fd, data):
        if fd not in self.fds:
            return self._real_write(fd, data)
        if self.free <= 0:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        part = bytes(data[:self.free])
        n = self._real_write(fd, part)
        self.free -= n
        return n

    def _ftruncate(self, fd, length):
        if fd in self.fds:
            try:
                before = os.fstat(fd).st_size
            except OSError:
                before = length
            self._real_ftruncate(fd, length)
            self.free += max(0, before - length)
            return None
        return self._real_ftruncate(fd, length)

    def __enter__(self):
        for name, fn in (("open", self._open), ("write", self._write), ("ftruncate", self._ftruncate)):
            p = mock.patch.object(os, name, fn)
            p.start()
            self._patches.append(p)
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()
        self._patches.clear()
        return False

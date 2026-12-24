"""Arx · zonewalk: recorrer las carpetas de una zona por sus descriptores (0.1.2).

/tmp y /var/tmp (cuando están en el disco raíz) las cambian las cuentas mientras el gate las recorre. Aquí cada carpeta
se abre desde el descriptor de la que la contiene, sin seguir enlaces, y se entrega abierta: quien la marca, marca esa
carpeta y no lo que su ruta diga un momento después. Se entrega antes de leer lo que tiene dentro: lo que aparezca en
ella después de leerla ya da un evento.

Por anchura en cada raíz y por turnos entre raíces: llenar una de carpetas no deja las otras sin marca. Las rutas solo
sirven para decir cuál es: una carpeta puede estar a cualquier profundidad.
"""
from __future__ import annotations

import collections
import errno
import os

from arx.modules import fusefence, safepath

HOLD = 512          # carpetas abiertas a la vez (LimitNOFILE de arx-gate: 8192); las demás se vuelven a abrir a su turno
SAID = 1024         # lo que se guarda de una ruta, para decirla
GONE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)      # ya no está, o ya no es una carpeta
CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class Folder:
    """Una carpeta del recorrido, abierta en `fd` mientras se entrega."""
    __slots__ = ("up", "name", "path", "top", "fd", "key")

    def __init__(self, up, name: str, path: str, fd: int, st):
        self.up, self.name, self.path, self.fd = up, name, path, fd
        self.top = path if up is None else up.top
        self.key = (st.st_dev, st.st_ino)


def enter(name: str, up: int) -> tuple[int, os.stat_result]:
    """(descriptor para leerla, stat) de la carpeta `name` de la abierta en `up`. OSError si no está o no es una carpeta
    (un enlace no lo es); fusefence.Served si la sirve el FUSE de una cuenta: no se le pregunta."""
    at, st, to = fusefence.look(name, up)
    if at is None or to is not None:
        raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), name)
    if not getattr(os, "O_PATH", 0):
        return at, st
    try:
        return os.open(".", os.O_RDONLY | os.O_DIRECTORY | CLOEXEC, dir_fd=at), st
    finally:
        os.close(at)


def open_top(path: str) -> int:
    """La carpeta de una raíz, siguiendo solo los enlaces que puso root en carpetas de root. OSError: no está
    (FileNotFoundError) o a ella se llega por un enlace que pudo poner una cuenta (ELOOP)."""
    path = os.path.normpath(path)
    if fusefence.risky(path):
        raise fusefence.Served
    at: str | None = path
    for _ in range(safepath.MAX_LINKS):
        hit = safepath.open_parent(at) if at else None
        if hit is None:
            break
        up, name = hit
        try:
            return enter(name, up)[0]
        except OSError as err:
            if err.errno not in GONE:
                raise
        finally:
            os.close(up)
        at = safepath._trusted_target(at)
    why = fusefence.safe_stat(path) is None and fusefence.last_why()
    if why == "risky":
        raise fusefence.Served
    code = errno.ENOENT if why == "missing" else errno.ELOOP
    raise OSError(code, os.strerror(code), path)


def open_root(pid: int) -> int:
    """La raíz de ese proceso, abierta. /proc/<pid>/root no es un enlace que haya puesto nadie: lo resuelve el núcleo, y su
    texto dice poco («/» si está en otro espacio de montajes). fusefence.Served si la sirve el FUSE de una cuenta."""
    flags = (getattr(os, "O_PATH", 0) or os.O_RDONLY) | os.O_DIRECTORY | CLOEXEC
    at = os.open(f"{fusefence.PROC}/{int(pid)}/root", flags)
    try:
        if fusefence.fd_risky(at, pid):
            raise fusefence.Served
        return os.open(".", os.O_RDONLY | os.O_DIRECTORY | CLOEXEC, dir_fd=at)
    finally:
        os.close(at)


class Walk:
    """Las carpetas de `tops` ({ruta: descriptor}, que siguen siendo de quien llama), hasta `limit`; y sigue contando hasta
    `scan`. Al acabar: `total` (a cuántas se llegó), `seen` (cuántas se vieron), `owners` (de qué cuenta son, sin las
    raíces), `lost` ([(ruta, error)], las que no se pudieron mirar) y `moved` (alguna cambió de sitio entre medias).
    `beat`: se llama antes de cada paso."""

    def __init__(self, tops: dict[str, int], limit: int, scan: int, beat=None, hold: int = HOLD):
        self.tops, self.limit, self.scan, self.hold = tops, limit, max(limit, scan), hold
        self.beat = beat or (lambda path: None)
        self.owners: collections.Counter = collections.Counter()
        self.total, self.seen, self.open, self.moved = 0, len(tops), 0, False
        self.lost: list[tuple[str, Exception]] = []
        self.keys: set[tuple[int, int]] = set()

    def __iter__(self):
        trees = collections.deque(self._tree(path, fd) for path, fd in self.tops.items())
        given = 0
        try:
            while trees and self.total < self.scan:
                tree = trees.popleft()
                d = next(tree, None)
                if d is None:
                    continue
                trees.append(tree)
                self.total += 1
                if given < self.limit:
                    given += 1
                    yield d
        finally:
            for tree in trees:
                tree.close()

    def _tree(self, path: str, fd: int):
        st = os.fstat(fd)
        if not self._new(st):
            return
        queue = collections.deque([Folder(None, path, path, fd, st)])
        try:
            yield queue[0]
            while queue:
                d = queue[0]
                for name in self._names(d):
                    c = self._enter(d, name)
                    if c is not None:
                        queue.append(c)
                        yield c
                        if self.open > self.hold:
                            self._close(c)
                self._close(queue.popleft())
        finally:
            for d in queue:
                self._close(d)

    def _new(self, st) -> bool:
        """Una carpeta se entrega una vez, aunque se llegue a ella por dos raíces o cambie de sitio entre medias."""
        key = (st.st_dev, st.st_ino)
        if key in self.keys:
            return False
        self.keys.add(key)
        return True

    def _close(self, d: Folder) -> None:
        if d.fd >= 0 and d.up is not None:
            os.close(d.fd)
            d.fd, self.open = -1, self.open - 1

    def _enter(self, up: Folder, name: str) -> Folder | None:
        path = f"{up.path.rstrip('/')}/{name}" if len(up.path) < SAID else up.path
        self.beat(path)
        try:
            fd, st = enter(name, up.fd)
        except (OSError, fusefence.Served) as err:
            self._lose(path, err)
            return None
        if not self._new(st):
            os.close(fd)
            return None
        self.open += 1
        self.owners[st.st_uid] += 1
        return Folder(up, name, path, fd, st)

    def _lose(self, path: str, err: Exception) -> None:
        if getattr(err, "errno", None) not in GONE:
            self.lost.append((path, err))

    def _names(self, d: Folder) -> list[str]:
        """Las carpetas que tiene dentro (no los enlaces)."""
        self.beat(d.path)
        out: list[str] = []
        try:
            if d.fd < 0:
                self._again(d)
            with os.scandir(d.fd) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            self.seen += 1
                            if self.total + len(out) < self.scan:
                                out.append(e.name)
                    except OSError:      # se fue entre medias
                        continue
        except (OSError, fusefence.Served) as err:
            self._lose(d.path, err)
            return []
        return out

    def _again(self, d: Folder) -> None:
        """La vuelve a abrir, bajando desde la primera de las suyas que siga abierta (su raíz lo está siempre). OSError si
        ahí ya no está, o hay otra: `moved`."""
        chain, at = [], d
        while at.fd < 0:
            chain.append(at)
            at = at.up
        fd = own = at.fd
        try:
            for x in reversed(chain):
                below, st = enter(x.name, fd)
                if fd != own:
                    os.close(fd)
                fd = below
                if (st.st_dev, st.st_ino) != x.key:
                    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), x.path)
        except BaseException as err:
            if fd != own:
                os.close(fd)
            self.moved = self.moved or getattr(err, "errno", None) in GONE
            raise
        d.fd, self.open = fd, self.open + 1

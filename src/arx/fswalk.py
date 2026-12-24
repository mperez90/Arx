"""Arx · fswalk — recorrer un árbol de carpetas sin recursión.

os.walk se llama a sí mismo antes de Python 3.12 (y shutil.rmtree, también): un árbol muy hondo, que puede hacer
cualquier cuenta, daba RecursionError. Aquí, por niveles, sin seguir enlaces y con tope de carpetas: lo hondo y lo ancho
del árbol lo pone quien lo hace. En src/arx nadie usa os.walk (lo dice una guardiana).

  · `walk(top, limit)`: (carpeta, None) por cada carpeta y (carpeta, entrada de os.scandir) por lo demás.
  · `tree(top, limit, followlinks)`: con la forma de os.walk de arriba abajo, podable.
  · `rmtree(top)`: quitar un árbol (de Arx, con la forma de otro) sin recursión.
"""
from __future__ import annotations

import collections
import os


def walk(top: str, limit: int, unreadable: list | None = None):
    """(carpeta, None) por cada una de `top` hacia abajo (como mucho `limit`), por niveles y sin seguir enlaces, y (carpeta,
    entrada) por lo demás que tiene. `unreadable`: aquí van las que no se pudieron mirar (una de más de PATH_MAX, un error
    del disco), con su error; las que ya no están, no."""
    pending, n = collections.deque([top]), 0
    while pending:
        d = pending.popleft()
        try:
            with os.scandir(d) as it:
                n += 1
                yield d, None
                for e in it:
                    try:
                        inside = e.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if not inside:
                        yield d, e
                    elif n + len(pending) < limit:
                        pending.append(e.path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as err:
            if unreadable is not None:
                unreadable.append((d, err))

TREE_MAX = 100_000      # carpetas por recorrido, si quien llama no pone otro tope


def tree(top, limit: int = TREE_MAX, followlinks: bool = False, unreadable: list | None = None,
         left: list | None = None):
    """Como os.walk(top, followlinks=…): (carpeta, [subcarpetas], [lo demás]) de arriba abajo, y quitar nombres de la
    lista de subcarpetas evita bajar por ellas. Sin recursión (ver walk), por niveles y como mucho `limit` carpetas. Como
    os.walk, un enlace a una carpeta va entre las subcarpetas y, sin `followlinks`, no se baja por él. `unreadable`, como
    en walk: (carpeta, error) de las que no se pudieron listar (una de más de PATH_MAX, un error del disco); las que ya
    no están, no.
    `left`: las que el tope dejó sin recorrer (como va por niveles, lo más hondo): quien no puede quedarse a medias
    sin decirlo (una copia) las cuenta."""
    pending, n = collections.deque([os.fspath(top)]), 0
    while pending and n < limit:
        d = pending.popleft()
        dirs, files, links = [], [], set()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        isdir = e.is_dir()
                    except OSError:
                        isdir = False
                    if isdir:
                        dirs.append(e.name)
                        if not followlinks and e.is_symlink():
                            links.add(e.name)
                    else:
                        files.append(e.name)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as err:
            if unreadable is not None:
                unreadable.append((d, err))
            continue
        n += 1
        yield d, dirs, files
        for name in dirs:
            if name in links:
                continue
            if n + len(pending) >= limit:
                if left is not None:
                    left.append(os.path.join(d, name))
                continue
            pending.append(os.path.join(d, name))
    if left is not None:
        left.extend(pending)   # las que el tope dejó en la cola


def rmtree(top) -> bool:
    """Como shutil.rmtree(top, ignore_errors=True), sin recursión (shutil también se llama a sí mismo en un árbol hondo):
    se quita lo de dentro y las carpetas de abajo arriba, sin seguir enlaces. Para un árbol de Arx con la forma de otro
    (las copias de recovery). True si ya no está."""
    top = os.fspath(top)
    try:
        if os.path.islink(top) or not os.path.isdir(top):
            os.unlink(top)
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
    dirs = []
    for d, e in walk(top, 1 << 62):          # entero: es un árbol de Arx
        if e is None:
            dirs.append(d)
            continue
        try:
            os.unlink(e.path)                 # un enlace (también a una carpeta) se quita, no se sigue
        except OSError:
            pass
    for d in reversed(dirs):
        try:
            os.rmdir(d)
        except OSError:
            pass
    return not os.path.lexists(top)


class _Spool:
    """Una cola de rutas en un fichero (registros de longitud y bytes): lo pendiente de un recorrido no está en memoria."""

    def __init__(self, path):
        self.path = os.fspath(path)
        self.w = open(self.path, "wb")
        self.r = open(self.path, "rb")
        self.n = 0

    def put(self, p: str) -> None:
        b = os.fsencode(p)
        self.w.write(len(b).to_bytes(4, "little") + b)
        self.n += 1

    def get(self) -> str | None:
        if not self.n:
            return None
        self.w.flush()
        n = int.from_bytes(self.r.read(4), "little")
        self.n -= 1
        return os.fsdecode(self.r.read(n))

    def close(self) -> None:
        for f in (self.w, self.r):
            f.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


def spooled(top, spool, skip=(), unreadable: list | None = None):
    """(carpeta, entrada de os.scandir) por cada cosa de `top` hacia abajo que no es una carpeta, por niveles, sin seguir
    enlaces y con lo pendiente en el fichero `spool` (se borra al terminar): la memoria no crece con el árbol, ni con lo
    hondo ni con lo ancho. `skip`: nombres de carpeta por los que no se baja. `unreadable`: (carpeta, error) de las que
    no se pudieron listar; las que ya no están, no. Sin tope: lo hondo y lo ancho del árbol lo pone quien lo hace."""
    q = _Spool(spool)
    try:
        q.put(os.fspath(top))
        while (d := q.get()) is not None:
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            inside = e.is_dir(follow_symlinks=False)
                        except OSError:
                            continue
                        if inside:
                            if e.name not in skip:
                                q.put(e.path)
                        else:
                            yield d, e
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as err:
                if unreadable is not None:
                    unreadable.append((d, err))
    finally:
        q.close()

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


def walk(top, limit: int):
    """(carpeta, None) por cada carpeta de `top` hacia abajo (como mucho `limit`), por niveles y sin seguir enlaces, y
    (carpeta, entrada de os.scandir) por lo demás que tiene. Sin recursión y sin guardar las entradas."""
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
        except OSError:
            continue


TREE_MAX = 100_000      # carpetas por recorrido, si quien llama no pone otro tope


def tree(top, limit: int = TREE_MAX, followlinks: bool = False, unreadable: list | None = None):
    """Como os.walk(top, followlinks=…): (carpeta, [subcarpetas], [lo demás]) de arriba abajo, y quitar nombres de la
    lista de subcarpetas evita bajar por ellas. Sin recursión (ver walk), por niveles y como mucho `limit` carpetas. Como
    os.walk, un enlace a una carpeta va entre las subcarpetas y, sin `followlinks`, no se baja por él. `unreadable`: las
    carpetas que no se pudieron listar (una ruta de más de PATH_MAX, una que se fue), para quien tiene que contarlas."""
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
        except OSError:
            if unreadable is not None:
                unreadable.append(d)
            continue
        n += 1
        yield d, dirs, files
        for name in dirs:
            if name in links:
                continue
            if n + len(pending) >= limit:
                break
            pending.append(os.path.join(d, name))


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
    for d, subdirs, files in tree(top, limit=10 ** 9):
        dirs.append(d)
        for name in files + [n for n in subdirs if os.path.islink(os.path.join(d, n))]:
            try:
                os.unlink(os.path.join(d, name))
            except OSError:
                pass
    for d in reversed(dirs):
        try:
            os.rmdir(d)
        except OSError:
            pass
    return not os.path.lexists(top)

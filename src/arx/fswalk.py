"""Arx · fswalk — recorrer un árbol de carpetas sin recursión.

os.walk se llama a sí mismo antes de Python 3.12 (y shutil.rmtree, también): un árbol muy hondo, que puede hacer
cualquier cuenta, daba RecursionError. Aquí, por niveles, sin seguir enlaces y con tope de carpetas: lo hondo y lo ancho
del árbol lo pone quien lo hace. En src/arx nadie usa os.walk (lo dice una guardiana).

  · `walk(top, limit)`: (carpeta, None) por cada carpeta y (carpeta, entrada de os.scandir) por lo demás.
  · `tree(top, limit, followlinks)`: con la forma de os.walk de arriba abajo, podable.
  · `rmtree(top)`: quitar un árbol (de Arx, con la forma de otro) sin recursión y con la memoria acotada.
  · `spooled(top, spool)`: lo que no es carpeta, con lo pendiente en un fichero: la memoria acotada sea cual sea el árbol.
"""
from __future__ import annotations

import collections
import errno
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


RM_BATCH = 64           # subcarpetas que se apuntan por lectura de una carpeta al borrar (menos relecturas de una ancha)
RM_PASSES = 1000        # vueltas que quitan ficheros de una misma carpeta y aun así no queda vacía
RM_NAMES_MAX = 1 << 20  # bytes de nombres apuntados (y de lo que no se pudo quitar) en todo el borrado


def rmtree(top, unlink=None, rmdir=None) -> bool:
    """Como shutil.rmtree(top, ignore_errors=True), sin recursión (shutil también se llama a sí mismo en un árbol hondo)
    y con la memoria acotada sea cual sea el árbol: baja a una subcarpeta, quita sus ficheros y sube con rmdir. En
    memoria, la ruta de ahora y, por cada carpeta de ella, como mucho RM_BATCH subcarpetas por quitar y lo que no se
    pudo quitar (RM_NAMES_MAX bytes en total: más, y se deja). Quitar mientras se lista puede saltarse entradas (POSIX no
    dice cuáles se ven): una carpeta que no queda vacía se vuelve a listar mientras la última vuelta quitara algo, como
    mucho RM_PASSES. Sin seguir enlaces: un enlace se quita. Para un árbol de
    Arx con la forma de otro (las copias de recovery). True si ya no está. `unlink` y `rmdir`: cómo se quita cada cosa
    (los de treeops, en los árboles de Arx: lo que el núcleo niega se le pide al gate)."""
    unlink = unlink or os.unlink
    rmdir = rmdir or os.rmdir
    top = os.fspath(top)
    try:
        if os.path.islink(top) or not os.path.isdir(top):
            unlink(top)
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
    # por carpeta de la ruta: (subcarpetas por quitar, lo que no se pudo, [vueltas que quitaron algo y no la vaciaron])
    d, levels, held = top, [([], set(), [0])], 0
    while levels:
        todo, stuck, passes = levels[-1]
        took = False
        if not todo:
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if e.name in stuck:
                            continue
                        try:
                            inside = e.is_dir(follow_symlinks=False)
                        except OSError:
                            inside = False
                        if inside:
                            todo.append(e.name)
                            held += len(e.name)
                            if len(todo) >= RM_BATCH or held >= RM_NAMES_MAX:
                                break
                            continue
                        try:
                            unlink(e.path)
                            took = True
                        except FileNotFoundError:
                            pass
                        except OSError:
                            stuck.add(e.name)
                            held += len(e.name)
            except OSError:
                pass
        if held > 2 * RM_NAMES_MAX:
            return False                          # demasiado que no se deja quitar: se deja como está
        if todo:
            name = todo.pop()
            held -= len(name)
            d = os.path.join(d, name)
            levels.append(([], set(), [0]))
            continue
        try:
            rmdir(d)
            gone = True
        except FileNotFoundError:
            gone = True
        except OSError:
            if took and passes[0] < RM_PASSES:
                passes[0] += 1
                continue                          # la vuelta quitó algo: lo que queda puede ser lo que no se vio
            gone = False
        held -= sum(len(n) for n in levels.pop()[1])
        if levels and not gone:
            levels[-1][1].add(os.path.basename(d))
            held += len(os.path.basename(d))
        d = os.path.dirname(d)
    return not os.path.lexists(top)


SPOOL_MAX = 256 << 20    # bytes que escribe en su cola un recorrido: acota el disco y que termine (un árbol que crece)


class _Spool:
    """Una cola de rutas en un fichero (registros de longitud y bytes): lo pendiente de un recorrido no está en memoria.
    Sin nombre desde que se abre (si el proceso muere, no queda nada) y con `left` bytes como mucho."""

    def __init__(self, path, left: int):
        self.path = os.fspath(path)
        self.w = open(self.path, "wb")
        try:
            self.r = open(self.path, "rb")
        finally:
            try:
                os.unlink(self.path)
            except OSError:
                pass
        self.n, self.left = 0, left

    def put(self, p: str) -> bool:
        b = os.fsencode(p)
        if 4 + len(b) > self.left:
            return False
        self.w.write(len(b).to_bytes(4, "little") + b)
        self.left -= 4 + len(b)
        self.n += 1
        return True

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


def spooled(top, spool, skip=(), unreadable: list | None = None, skip_ids=(), max_bytes: int = SPOOL_MAX,
            enter=None):
    """(carpeta, entrada de os.scandir) por cada cosa de `top` hacia abajo que no es una carpeta, por niveles, sin seguir
    enlaces y con lo pendiente en el fichero `spool` (sin nombre desde que se abre): la memoria no crece con el árbol,
    ni con lo hondo ni con lo ancho. `skip`: nombres de carpeta por los que no se baja; `skip_ids`: (dispositivo, inodo)
    de las carpetas por las que no se baja, se llamen como se llamen. `unreadable`: (carpeta, error) de las que no se
    pudieron listar (las que ya no están, no) y de las que no cupieron en la cola: `max_bytes` acota lo que se escribe
    en ella, así que el recorrido termina aunque el árbol crezca mientras se recorre. `enter(carpeta)`: se pregunta justo
    antes de listar cada una, cuando ya se vio lo que hay en la de arriba; si dice que no, no se lista."""
    q = _Spool(spool, max_bytes)
    try:
        q.put(os.fspath(top))
        while (d := q.get()) is not None:
            if enter is not None and not enter(d):
                continue
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            inside = e.is_dir(follow_symlinks=False)
                        except OSError:
                            continue
                        if not inside:
                            yield d, e
                            continue
                        if e.name in skip:
                            continue
                        if skip_ids:
                            # stat de cada una, no e.inode(): en un punto de montaje, el listado da el inodo de la
                            # carpeta tapada, no el de lo montado
                            try:
                                st = e.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if (st.st_dev, st.st_ino) in skip_ids:
                                continue
                        if not q.put(e.path) and unreadable is not None:
                            unreadable.append((e.path, OSError(errno.EFBIG, "walk queue full")))
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as err:
                if unreadable is not None:
                    unreadable.append((d, err))
    finally:
        q.close()


def clean_path(p) -> str | None:
    """An absolute path without repeated bars, `.` or `..`. None: it is not one."""
    if not isinstance(p, str) or not p.startswith("/") or "\0" in p or len(p) > 4000:
        return None
    n = os.path.normpath(p)
    return "/" + n.lstrip("/")

"""Arx · exeid: si lo que se sabe de una ruta vale para lo que corre un proceso.

/proc/<pid>/exe da una ruta tal como la ve ese proceso, y Arx pregunta por ella en la suya: de qué paquete es y si sigue
como lo instaló. Las dos cosas hablan del mismo fichero casi siempre; no cuando el proceso tiene otra raíz u otros montajes
(un contenedor), cuando su fichero se borró al actualizar el paquete, o cuando en esa ruta hay ahora otro.

Aquí se mira por el propio fichero (el descriptor de /proc/<pid>/exe, no su ruta), y la respuesta es una de estas:
  · SAME: es el que Arx ve en esa ruta (el mismo dispositivo e inodo);
  · COPY: no es el mismo inodo, pero sí el mismo contenido (dos vistas de un overlay o de un btrfs, la copia de un
    contenedor de sistema): lo que se sabe del contenido vale igual;
  · UPDATED: el que había antes de actualizar su paquete, con el proceso en marcha desde entonces: borrado, de root, del
    mismo disco, y el paquete cambió de versión después de que el proceso empezara;
  · IMAGE: el que trae la imagen de su contenedor, sin tocar (no está en la capa escribible, ni en un montaje);
  · OTHER: ninguna de ellas. Lo que se sepa de esa ruta no dice nada de lo que corre;
  · None: no se sabe (el proceso ya no está o hizo otro exec, el gestor de paquetes a medias).
"""
from __future__ import annotations

import collections
import os
import stat
import threading

from arx.i18n import tr
from arx.modules import statsig

SAME, COPY, UPDATED, IMAGE, OTHER = "same", "copy", "updated", "image", "other"
KEEP = 256
_sums: collections.OrderedDict = collections.OrderedDict()
_lock = threading.Lock()


def of(pid: int, path: str | None = None, proc: str = "/proc") -> str | None:
    """De qué fichero es lo que corre ese proceso, respecto a la ruta que da el núcleo. Con `path`, None si ya corre otra."""
    from arx.modules import fusefence
    link = f"{proc}/{int(pid)}/exe"
    seen = _link(link)
    if not seen:
        return None
    there = seen.removesuffix(" (deleted)")
    if path is not None and there != path.removesuffix(" (deleted)"):
        return None
    runs = fusefence.stat_proc_exe(pid) if proc == fusefence.PROC else fusefence.safe_stat(link)
    found = fusefence.safe_stat(there) if there.startswith("/") else None
    if runs is None:                       # en un FUSE que no es de fiar, o el proceso acaba de terminar
        got = OTHER
    elif found and there == seen and (runs.st_dev, runs.st_ino) == (found.st_dev, found.st_ino):
        got = SAME
    elif found and _alike(link, runs, there, found):
        got = COPY
    elif there != seen:
        got = _updated(pid, link, there)
    else:
        got = IMAGE if _shipped(pid, there, proc) else OTHER
    return got if _link(link) == seen else None


def another(pid, path: str | None = None, proc: str = "/proc") -> bool:
    """¿Corre otra cosa que el fichero de esa ruta? Entonces lo que se sepa de ella no vale. Sin pid, o con un proceso que
    ya no está, no se puede decir: cuenta lo que diga la ruta."""
    return isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and of(pid, path, proc) == OTHER


def swapped(link: str, path: str) -> bool:
    """¿Lleva ese enlace de /proc (el de una biblioteca cargada, en map_files) a otra cosa que el fichero de esa ruta? Si no se
    puede leer no dice nada."""
    from arx.modules import fusefence
    runs, found = fusefence.safe_stat(link), fusefence.safe_stat(path)
    return bool(runs) and not (found and ((runs.st_dev, runs.st_ino) == (found.st_dev, found.st_ino) or
                                          _alike(link, runs, path, found)))


def package(pid, path: str, proc: str = "/proc") -> str | None:
    """El paquete de lo que corre ese proceso; None si no es de ninguno. NoAnswer si el gestor no contesta."""
    from arx.modules import provenance
    return None if another(pid, path, proc) else provenance.package_of(path.removesuffix(" (deleted)"))


def verify(pid, path: str, deep: bool = False, proc: str = "/proc") -> dict:
    """provenance.verify_file de lo que corre ese proceso."""
    from arx.modules import provenance
    if another(pid, path, proc):
        return {"verified": False, "reason": tr("what it runs is not the file this server has at {path}", path=path)}
    return provenance.verify_file(path.removesuffix(" (deleted)"), deep=deep)


def _link(path: str) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def _stat(path: str, follow: bool = True) -> os.stat_result | None:
    try:
        return os.stat(path, follow_symlinks=follow)
    except OSError:
        return None


def _alike(link: str, runs: os.stat_result, path: str, found: os.stat_result) -> bool:
    """¿El mismo contenido? Con el mismo tamaño, por su resumen (guardado mientras el fichero no cambie)."""
    if not (stat.S_ISREG(runs.st_mode) and stat.S_ISREG(found.st_mode)) or runs.st_size != found.st_size:
        return False
    mine = _sum(link, runs)
    return mine is not None and mine == _sum(path, found)


def _sum(path: str, st: os.stat_result) -> str | None:
    from arx.modules import fsworker
    key = statsig.sig(st)
    with _lock:
        if key in _sums:
            _sums.move_to_end(key)
            return _sums[key]
    got = fsworker.file_hash(path)
    if not got or not got.get("hex") or (got["st"]["dev"], got["st"]["ino"]) != (st.st_dev, st.st_ino):
        return None
    if not statsig.racy(key):
        with _lock:
            _sums[key] = got["hex"]
            while len(_sums) > KEEP:
                _sums.popitem(last=False)
    return got["hex"]


def _updated(pid: int, link: str, path: str) -> str | None:
    """El fichero que corre se borró. UPDATED si fue al actualizar su paquete después de que el proceso empezara; None si
    hay una transacción a medias o el gestor no contesta; OTHER si no."""
    from arx.modules import pkgtx, procid, provenance
    started = procid.started_at(pid)
    if started is None or not procid._replaced_ok(link, path, started, in_sysdir=False):
        return OTHER
    try:
        pkg = provenance.package_of(path)
        if not pkg:
            return OTHER
        changed = changed_since(pkg, started)
    except provenance.NoAnswer:
        return None
    if not changed and pkgtx.open_now():
        return None
    return UPDATED if changed else OTHER


def changed_since(pkg: str, at: float) -> bool:
    """¿Cambió de versión ese paquete después de ese instante? Por el registro del gestor o, si su línea ya no está (se
    rotó), por cuándo se instaló lo de ahora."""
    from arx.modules import pkgdb, pkgtx
    changed = pkgtx.changed_since(pkg, at)
    if changed is None:
        when = pkgdb.installed_at(pkg)
        changed = when is not None and when > at
    return changed


def _shipped(pid: int, path: str, proc: str) -> bool:
    """¿Es de la imagen de un contenedor del sistema, sin tocar? Con el espacio de usuarios de siempre (sus montajes los
    hizo root), en el overlay que es su raíz y no en otro montaje, y sin estar en la capa donde se escribe."""
    from arx.modules import containers, fusefence, kshield
    if _link(f"{proc}/{pid}/ns/user") is None or _link(f"{proc}/{pid}/ns/user") != _link(f"{proc}/1/ns/user"):
        return False
    box = containers.of_process(pid)
    upper = kshield._root_overlay_upper(pid, proc) if box and not box.get("rootless") else None
    if not upper or not os.path.isdir(upper) or os.path.lexists(upper + path):
        return False
    try:
        fd = os.open(f"{proc}/{pid}/exe", getattr(os, "O_PATH", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        mount = fusefence.mount_of_fd(fd, pid)
    finally:
        os.close(fd)
    return bool(mount) and mount.get("point") == "/" and mount.get("fstype") == "overlay"

"""Arx · cgnames — de qué servicio es cada cgroup, también cuando ya terminó (0.1.2).

Las reglas de salida anotan cada conexión con el id del cgroup (nivel 2) de quien la abre, y un servicio estrena cgroup en
cada arranque: un trabajo de temporizador tiene uno por vuelta, y al leer lo anotado puede haber terminado. Aquí se guarda el
nombre de cada cgroup al nacer (inotify en los slices: un aviso por cgroup nuevo, nada en reposo) y se recuerda después.
`same` da a todos los cgroups de una misma ruta el id del primero: sus conexiones son las de un solo servicio.

Sin inotify, los nombres se leen al preguntar por uno que no se conoce, cada RESCAN_S como mucho.
"""
from __future__ import annotations

import os
import select
import struct
import threading
import time

from arx.modules import vitals

ROOT = "/sys/fs/cgroup"
RESCAN_S = 30.0
KEEP = 8192                 # cgroups recordados; al pasar, la mitad más vieja fuera (menos los que siguen en marcha)
WAIT_MS = 5000
_EVENT = struct.Struct("iIII")
_names: dict[int, str] = {}
_first: dict[str, int] = {}
_lock = threading.Lock()
_state: dict = {"at": None, "thread": None}
_stop = threading.Event()


def note(path: str, ino: int) -> None:
    """Ese cgroup tiene ese nombre (el id de un cgroup es el inodo de su directorio, y no se repite)."""
    with _lock:
        if ino in _names:
            return
        _names[ino] = path
        _first.setdefault(path, ino)
        if len(_names) > KEEP:
            _prune()


def _prune() -> None:
    global _names, _first
    items = list(_names.items())
    old, new = items[:len(items) // 2], items[len(items) // 2:]
    recent = {p for _i, p in new}
    kept = dict([(i, p) for i, p in old if _first.get(p) == i and (p in recent or os.path.isdir(f"{ROOT}/{p}"))] + new)
    # enteros y de una vez: quien pregunta mientras tanto ve los de antes o los de después
    _names, _first = kept, {p: i for p, i in _first.items() if i in kept}


def _dirs(rel: str) -> list[tuple[str, int]]:
    """[(ruta, id)] de lo que cuelga de un cgroup."""
    try:
        with os.scandir(f"{ROOT}/{rel}" if rel else ROOT) as it:
            return [(f"{rel}/{e.name}" if rel else e.name, e.stat(follow_symlinks=False).st_ino)
                    for e in it if e.is_dir(follow_symlinks=False)]
    except OSError:   # terminó entre medias
        return []


def scan(now: float | None = None) -> None:
    """Todos los de nivel 2 que hay ahora."""
    _state["at"] = time.monotonic() if now is None else now
    for top, _ino in _dirs(""):
        for path, ino in _dirs(top):
            note(path, ino)


def path(cg_id: int | None, now: float | None = None) -> str | None:
    """La ruta (nivel 2) de un id de cgroup v2, exista aún o no. None si nunca se supo."""
    if cg_id is None:
        return None
    hit = _names.get(cg_id)
    if hit:
        return hit
    now = time.monotonic() if now is None else now
    if _state["at"] is not None and now - _state["at"] < RESCAN_S:
        return None
    scan(now)
    return _names.get(cg_id)


def same(cg_id: int | None, now: float | None = None) -> int | None:
    """El id con el que se cuenta lo de ese cgroup: el del primero que tuvo su misma ruta."""
    got = path(cg_id, now)
    return _first.get(got, cg_id) if got else cg_id


# ── el aviso de cada cgroup nuevo ────────────────────────────────────────────
class _Watch:
    """Un inotify en la raíz de los cgroups y en cada slice de primer nivel."""

    def __init__(self, libc):
        self.libc, self.dirs = libc, {}
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)

    def add(self, rel: str) -> bool:
        from arx.modules import events
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(f"{ROOT}/{rel}" if rel else ROOT),
                                         events.IN_CREATE | events.IN_ONLYDIR | events.IN_DONT_FOLLOW)
        if wd >= 0:
            self.dirs[wd] = rel
        return wd >= 0

    def arm(self) -> bool:
        """La vigilancia de todo lo que hay; después, los nombres de lo que ya estaba."""
        ok = self.add("")
        for top, _ino in _dirs(""):
            self.add(top)
        scan()
        return ok

    def handle(self, data: bytes) -> None:
        from arx.modules import events
        off = 0
        while off + _EVENT.size <= len(data):
            wd, mask, _cookie, ln = _EVENT.unpack_from(data, off)
            name = os.fsdecode(data[off + _EVENT.size:off + _EVENT.size + ln].split(b"\0", 1)[0])
            off += _EVENT.size + ln
            if mask & events.IN_Q_OVERFLOW:
                self.arm()
            elif mask & events.IN_IGNORED:
                self.dirs.pop(wd, None)
            elif name and wd in self.dirs:
                self.born(self.dirs[wd], name)

    def born(self, parent: str, name: str) -> None:
        if not parent:   # un slice nuevo de primer nivel: se vigila, y lo que ya tenga dentro
            if self.add(name):
                for path_, ino in _dirs(name):
                    note(path_, ino)
            return
        try:
            note(f"{parent}/{name}", os.stat(f"{ROOT}/{parent}/{name}").st_ino)
        except OSError:
            return   # terminó antes de poder mirarlo


def _loop(watch: _Watch) -> None:
    try:
        poll = select.poll()
        poll.register(watch.fd, select.POLLIN)
        while not _stop.is_set():
            if poll.poll(WAIT_MS):
                watch.handle(os.read(watch.fd, 64 * 1024))
    except Exception as err:  # noqa: BLE001 - sin el aviso, los nombres se leen al preguntar
        vitals.swallowed("cgnames._loop", err)
    finally:
        os.close(watch.fd)
        _state["thread"] = None


def start() -> bool:
    """Desde netcover, una vez. False si no hay inotify."""
    from arx.modules import events
    if _state["thread"] is not None:
        return True
    libc = events._libc()
    if libc is None:
        return False
    watch = _Watch(libc)
    if watch.fd < 0:
        return False
    if not watch.arm():
        os.close(watch.fd)
        return False
    _stop.clear()
    _state["thread"] = threading.Thread(target=_loop, args=(watch,), name="arx-cgnames", daemon=True)
    _state["thread"].start()
    return True


def stop() -> None:
    _stop.set()

"""Arx · cgnames — de qué servicio es cada cgroup, también cuando ya terminó (0.1.2).

Las reglas de salida anotan cada conexión con el id del cgroup (nivel 2) de quien la abre, y un servicio estrena cgroup en
cada arranque: un trabajo de temporizador tiene uno por vuelta, y al leer lo anotado puede haber terminado. Aquí se guarda el
nombre de cada cgroup al nacer (inotify en los slices: un aviso por cgroup nuevo, nada en reposo) y se recuerda después.
`same` da a todos los cgroups de una misma ruta el id del primero: sus conexiones son las de un solo servicio.

Las instancias de una plantilla (`x@1.service`, `x@2.service`) comparten el nivel 2, el slice que systemd les pone
(`system.slice/system-x.slice`). De esos slices (`nests`) se guarda también lo que tienen dentro, y se avisa a quien monta las
reglas para que cuenten por el nivel 3: cada instancia, lo suyo. Salvo las de una plantilla que estrena nombre en cada vuelta
(una por conexión): cada una habla una vez y termina, y solo juntas dicen algo. `same` les da a todas el id de su slice.

Sin inotify, los nombres se leen al preguntar por uno que no se conoce, cada RESCAN_S como mucho.
"""
from __future__ import annotations

import os
import re
import select
import struct
import threading
import time

from arx.modules import vitals

ROOT = "/sys/fs/cgroup"
RESCAN_S = 30.0
KEEP = 8192                 # cgroups recordados; al pasar, la mitad más vieja fuera (menos los que siguen en marcha)
WAIT_MS = 5000
AGAIN_S = 1.0               # tras un fallo del aviso, antes de seguir
_EVENT = struct.Struct("iIII")
_names: dict[int, str] = {}
_first: dict[str, int] = {}
ONE_SHOTS = 12              # instancias de una plantilla que ya terminaron, cada una con su nombre: es de las de una por conexión
_inside: dict[str, int] = {}    # instancias distintas que se han visto en cada slice de `nests`
_together: dict[str, int] = {}  # {slice: su id} de las plantillas de una por conexión
_lock = threading.Lock()
_state: dict = {"at": None, "thread": None, "tell": None, "born": None}
# los que no cuelgan servicios de una plantilla: las cuentas y sus sesiones, y los pods (que ya tienen su nivel 3 en `beacon`)
_NOT_NESTS = frozenset({"user.slice", "kubepods.slice"})
_USERS = re.compile(r"user\.slice(?:/user-\d+\.slice(?:/user@\d+\.service(?:/(?:user|app)\.slice)?)?)?")
_stop = threading.Event()


def note(path: str, ino: int) -> None:
    """Ese cgroup tiene ese nombre (el id de un cgroup es el inodo de su directorio, y no se repite)."""
    with _lock:
        if ino in _names:
            return
        new = path not in _first
        _names[ino] = path
        _first.setdefault(path, ino)
        if len(_names) > KEEP:
            _prune()
    if new and nests(up := path.rpartition("/")[0]) and up not in _together:
        _inside[up] = _inside.get(up, 0) + 1
        if _inside[up] % ONE_SHOTS == 0 and _inside[up] - len(_dirs(up)) >= ONE_SHOTS and up in _first:
            _together[up] = _first[up]


def _prune() -> None:
    global _names, _first
    items = list(_names.items())
    old, new = items[:len(items) // 2], items[len(items) // 2:]
    recent = {p for _i, p in new}
    from arx.modules import selfprotect
    kept = dict([(i, p) for i, p in old if _first.get(p) == i and (p in recent or selfprotect._cg_isdir(f"{ROOT}/{p}"))]
                + new)
    # enteros y de una vez: quien pregunta mientras tanto ve los de antes o los de después
    _names, _first = kept, {p: i for p, i in _first.items() if i in kept}


def _dirs(rel: str) -> list[tuple[str, int]]:
    """[(ruta, id)] de lo que cuelga de un cgroup, desde la copia del árbol (selfprotect._cg_entries)."""
    from arx.modules import selfprotect
    try:
        return [(f"{rel}/{name}" if rel else name, ino)
                for name, isdir, ino in selfprotect._cg_entries(f"{ROOT}/{rel}" if rel else ROOT) if isdir]
    except OSError:   # terminó entre medias
        return []


def nests(rel: str) -> bool:
    """¿Es un slice de nivel 2, con los servicios un nivel más abajo?"""
    top, _, name = rel.partition("/")
    return name.endswith(".slice") and "/" not in name and top not in _NOT_NESTS


def nested() -> list[str]:
    """Los slices de `nests` que hay ahora."""
    return [p for top, _ino in _dirs("") for p, _i in _dirs(top) if nests(p)]


def scan(now: float | None = None) -> None:
    """Todos los de nivel 2 que hay ahora, y lo que hay dentro de los de `nests`."""
    _state["at"] = time.monotonic() if now is None else now
    for top, _ino in _dirs(""):
        for path, ino in _dirs(top):
            note(path, ino)
            for inner, i in _dirs(path) if nests(path) else ():
                note(inner, i)


def path(cg_id: int | None, now: float | None = None) -> str | None:
    """La ruta de un id de cgroup v2 (de nivel 2, o de una instancia), exista aún o no. None si nunca se supo."""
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
    """El id con el que se cuenta lo de ese cgroup: el del primero que tuvo su misma ruta, o el de su slice si es de una
    plantilla de una instancia por conexión."""
    got = path(cg_id, now)
    if not got:
        return cg_id
    return _together.get(got.rpartition("/")[0]) or _first.get(got, cg_id)


# ── el aviso de cada cgroup nuevo ────────────────────────────────────────────
class _Watch:
    """Un inotify en la raíz de los cgroups, en cada slice de primer nivel y en los de `nests`."""

    def __init__(self, libc):
        self.libc, self.dirs = libc, {}
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)

    def add(self, rel: str) -> bool:
        from arx.modules import events, selfprotect
        # por la copia del árbol (cg_tree_dir: el mismo inodo, sin lo montado encima). Sin copia (un núcleo sin
        # open_tree), por la ruta de la raíz abierta (en un árbol híbrido, la de su unified/): el aviso solo despierta, el
        # id sale de la copia o de esa raíz (_cg_stat). Un árbol de prueba, donde está. Con la barra final también para la
        # raíz: /proc/self/fd/N es un enlace, y con IN_DONT_FOLLOW el último tramo no se seguiría
        base = ROOT
        if ROOT == selfprotect.CGROUP_ROOT:
            if (tree := selfprotect.cg_tree_dir()) != selfprotect._NO_TREE:
                base = tree
            elif (root := selfprotect._cg_root()) is not None:
                base = root.path
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(f"{base}/{rel}"),
                                         events.IN_CREATE | events.IN_ONLYDIR | events.IN_DONT_FOLLOW)
        if wd >= 0:
            self.dirs[wd] = rel
        return wd >= 0

    def arm(self) -> bool:
        """La vigilancia de todo lo que hay; después, los nombres de lo que ya estaba."""
        ok = self.add("")
        for top, _ino in _dirs(""):
            if top == "user.slice":
                self.users(top)
            else:
                self.add(top)
        inside = nested()
        for rel in inside:
            self.add(rel)
        scan()
        _tell(inside)
        _heard("")
        return ok

    def users(self, rel: str) -> None:
        """Los contenedores sin root nacen dentro del gestor de cada cuenta. Solo despiertan: sus nombres no se guardan."""
        if not _USERS.fullmatch(rel) or not self.add(rel):
            return
        for path_, _ino in _dirs(rel):
            _heard(path_)
            self.users(path_)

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
        rel = f"{parent}/{name}" if parent else name
        if parent != "user.slice" and _USERS.fullmatch(parent):
            _heard(rel)
            self.users(rel)
            return
        if parent:
            from arx.modules import selfprotect
            try:   # el aviso solo despierta: el id sale de la copia del árbol
                note(rel, selfprotect._cg_stat(f"{ROOT}/{rel}").st_ino)
            except OSError:
                return   # terminó antes de poder mirarlo
            _heard(rel)
            self.users(rel)
        if parent and not nests(rel) or not self.add(rel):
            return
        if parent:
            _tell([rel])
        for path_, _ino in _dirs(rel):   # un slice nuevo: se vigila, y lo que ya tenga dentro
            self.born(rel, path_.rsplit("/", 1)[-1])


def _heard(rel: str) -> None:
    """Ha nacido ese cgroup; "": puede haberse perdido algún aviso."""
    try:
        if _state["born"]:
            _state["born"](rel)
    except Exception as err:  # noqa: BLE001 - quien escucha también mira por su cuenta
        vitals.swallowed("cgnames._heard", err)


def _tell(slices: list[str]) -> None:
    try:
        if slices and _state["tell"]:
            _state["tell"](slices)
    except Exception as err:  # noqa: BLE001 - los nombres siguen valiendo; lo de ese slice se cuenta junto hasta montar las reglas
        vitals.swallowed("cgnames._tell", err)


def _loop(watch: _Watch) -> None:
    try:
        poll = select.poll()
        poll.register(watch.fd, select.POLLIN)
        lost = False
        while not _stop.is_set():
            try:
                if lost:   # lo que trajera el aviso que falló: se mira otra vez todo lo que hay
                    watch.arm()
                    lost = False
                if poll.poll(WAIT_MS):
                    watch.handle(os.read(watch.fd, 64 * 1024))
            except Exception as err:  # noqa: BLE001 - se cuenta y se sigue; mientras, los nombres se leen al preguntar
                vitals.counted("cgnames._loop", err)
                lost = True
                _stop.wait(AGAIN_S)
    finally:
        os.close(watch.fd)
        _state["thread"] = None


def start(tell=None, born=None) -> bool:
    """Desde netcover, una vez. `tell`: a quién se le dicen los slices de `nests`, los que hay y cada uno que nace; `born`, cada cgroup
    que nace. False si no hay inotify."""
    from arx.modules import events
    if _state["thread"] is not None:
        return True
    libc = events._libc()
    if libc is None:
        return False
    _state.update(tell=tell, born=born)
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

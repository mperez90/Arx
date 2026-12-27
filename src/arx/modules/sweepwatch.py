"""Arx · sweepwatch: qué partes del barrido hace falta repetir

El barrido mira muchas cosas que casi nunca cambian. Aquí están las piezas para no volver a mirarlas enteras:

  · `Paths`: un conjunto de rutas vigilado con inotify. Preguntar si algo cambió es una lectura, no un stat por ruta.
  · `run`: una fase del barrido con su firma. Con la misma firma que la vez anterior se devuelve lo que dijo entonces.

  · `Bell`: para los hilos que solo esperan a que cambie un fichero.

Las reglas son las mismas en todas:

  · Lo que decide es una señal que quien cambia el fichero no elige: el ctime y el inodo, un aviso del núcleo o la tabla
    de montajes.
  · Una señal que no se puede leer, que se perdió (la cola desbordada) o que es de hace un instante (statsig) cuenta
    como un cambio.
  · Todo se repite entero como mucho cada EVERY_S, cambie o no la señal; cada parte en su momento, no todas a la vez.
"""
from __future__ import annotations

import copy
import os
import select
import stat
import struct
import time
import zlib

from arx import config
from arx.modules import events, statsig

EVERY_S = 300.0
SLICES = 10             # en cuántos barridos se repasa entero lo que vigila inotify (de 30 s: 5 minutos)
WATCHES_SHARE = 4       # como mucho, una de cada tantas de las vigilancias que el sistema da a root: no son solo de Arx
LINKS_MAX = 40          # los enlaces que sigue el núcleo en una ruta
NOISY = 3               # con tantas miradas seguidas con cambios, durante NOISY_REST no se vuelve a vigilar: se mira
NOISY_REST = 10
BELL_AGAIN_S = 60.0     # donde no se pudo esperar un aviso, se intenta otra vez cada esto

# donde el núcleo avisa de todo lo que cambia: lo que no pasa por él (un disco de red, un FUSE, las capas de abajo de un
# overlay) se mira siempre
LOCAL_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "f2fs", "zfs", "vfat", "jfs", "reiserfs"})

_EVENT = struct.Struct("iIII")
_NAMES = events.IN_CREATE | events.IN_DELETE | events.IN_MOVED_FROM | events.IN_MOVED_TO
_SELF = events.IN_DELETE_SELF | events.IN_MOVE_SELF
_GONE = events.IN_IGNORED | 0x2000      # IN_UNMOUNT: el sistema de ficheros de lo vigilado se fue
IN_MASK_ADD = 0x20000000
# lo de los contenedores: lo que ellos escriben por su overlay en la capa de encima no avisa aquí
STORES = ("/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/run/containerd", "/run/containers")
_DIR_MASK = _NAMES | _SELF | events.IN_ATTRIB | events.IN_ONLYDIR | events.IN_DONT_FOLLOW | IN_MASK_ADD
_FILE_MASK = events.IN_MODIFY | events.IN_CLOSE_WRITE | events.IN_ATTRIB | _SELF | events.IN_DONT_FOLLOW | IN_MASK_ADD


def _watch_limit() -> int:
    try:
        with open("/proc/sys/fs/inotify/max_user_watches", encoding="ascii", newline="\n") as f:
            return int(f.read())
    except (OSError, ValueError):
        return 0


def _layers(table) -> tuple:
    """Las capas de encima de los overlay montados, y donde las guardan los motores de contenedores."""
    out = list(STORES)
    if any(m["fstype"] == "overlay" for m in table):
        with open(config.MOUNTINFO, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            for line in f:
                if " - overlay " in line:
                    out += [config._unescape(o[9:]) for o in line.rsplit(" ", 1)[-1].strip().split(",")
                            if o.startswith("upperdir=")]
    return tuple(p.rstrip("/") + "/" for p in out if p.startswith("/"))


class Paths:
    """¿Pudo cambiar algo de unas rutas desde que se empezó a vigilarlas? Cada clave lleva delante «S» (sigue enlaces) o
    «L». Se vigila cada ruta y las carpetas por las que se llega a ella: un cambio de contenido, de permisos o de dueño,
    uno que aparece, se va o se sustituye, y un enlace o una carpeta del camino que pasa a ser otra. `always`: las que
    hay que mirar siempre, porque el núcleo no avisa de todo lo suyo. `blind`: no se puede vigilar nada."""

    def __init__(self, keys, libc=None):
        self.libc = events._libc() if libc is None else libc
        self.fd, self.blind, self.dirty = -1, False, False
        self.always: list[int] = []
        self.wds: dict[int, set | None] = {}     # vigilancia → los nombres que importan en esa carpeta (None: todos)
        self._dirs: dict[str, int | None] = {}   # carpeta ya vigilada
        self.table = config.mount_table()
        if self.libc is None or not self.table:
            self.blind = True
            return
        self._points = {m["point"]: m["fstype"] for m in self.table}
        self._fs: dict[str, str] = {}
        self._known: dict[str, str | None] = {}  # carpeta o enlace del camino ya mirado (el enlace, a dónde lleva)
        try:
            self._under = _layers(self.table)
        except OSError:
            self.blind = True
            return
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            self.blind = True
            return
        self._left = _watch_limit() // WATCHES_SHARE
        for i, key in enumerate(keys):
            if not self._add(key[1:], key[0] == "S"):
                self.always.append(i)
            if self.blind:
                self.close()
                return

    def _fstype(self, real: str) -> str:
        got = self._fs.get(real)
        if got is None:
            got = self._points.get(real)
            if got is None:
                parent = os.path.dirname(real)
                got = self._fstype(parent) if parent != real else ""
            self._fs[real] = got
        return got

    def _wd(self, path: str, mask: int) -> int | None:
        if self._left <= 0:
            self.blind = True
            return None
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), mask)
        if wd < 0:
            return None
        if wd not in self.wds:
            self._left -= 1
        return wd

    def _dir(self, real: str, name: str | None) -> bool:
        """Vigila en esa carpeta `name` (o todo lo que haya, con None)."""
        wd = self._dirs.get(real, -1)
        if wd == -1:
            wd = self._dirs[real] = self._wd(real, _DIR_MASK) if self._fstype(real) in LOCAL_FS else None
        if wd is None:
            return False
        names = self.wds.setdefault(wd, set())
        if name is None:
            self.wds[wd] = None
        elif names is not None:
            names.add(name)
        return True

    def _add(self, path: str, follow: bool) -> bool:
        """Vigila la ruta y su camino. False: hay que mirarla siempre."""
        todo = [c for c in path.split("/") if c and c != "."][::-1]
        real, links = "/", 0
        while todo:
            name = todo.pop()
            if name == "..":
                real = os.path.dirname(real)
                continue
            if not self._dir(real, name):
                return False
            at = os.path.join(real, name)
            if todo and at in self._known:        # su carpeta ya se vigilaba al mirarlo: si cambia, avisa
                to = self._known[at]
                if to is None:
                    real = at
                    continue
                links += 1
                if links > LINKS_MAX:
                    return False
                real = "/" if to.startswith("/") else real
                todo += [c for c in to.split("/") if c and c != "."][::-1]
                continue
            try:
                st = os.lstat(at)
            except FileNotFoundError:
                return True          # lo que falta aparece en la carpeta que ya se vigila
            except OSError:
                return False
            if stat.S_ISLNK(st.st_mode) and (todo or follow):
                links += 1
                if links > LINKS_MAX:
                    return False
                try:
                    to = os.readlink(at)
                except OSError:
                    return False
                self._known[at] = to
                real = "/" if to.startswith("/") else real
                todo += [c for c in to.split("/") if c and c != "."][::-1]
                continue
            if stat.S_ISDIR(st.st_mode):
                self._known[at] = None
                real = at
                continue
            if todo:
                return False         # un fichero en medio del camino
            if self._fstype(at) not in LOCAL_FS or not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
                return False
            if at.startswith(self._under):
                return False
            wd = self._wd(at, _FILE_MASK)
            if wd is None:
                return False
            self.wds[wd] = None
            # quien lo tiene proyectado en memoria escribe sin aviso hasta que lo suelta: lo que no es solo de root se
            # mira siempre
            return stat.S_ISLNK(st.st_mode) or st.st_uid == 0 and not st.st_mode & 0o022
        return self._dir(real, None)

    def changed(self) -> bool:
        """¿Pudo cambiar algo desde que se empezó a vigilar? Una vez que sí, sí siempre: se vigila de nuevo con otro."""
        if self.blind or self.dirty:
            return True
        if config.mount_table() is not self.table:
            self.dirty = True
        while not self.dirty:
            try:
                buf = os.read(self.fd, 1 << 16)
            except BlockingIOError:
                break
            except OSError:
                buf = b""
            if not buf:
                self.dirty = True
            off = 0
            while off + _EVENT.size <= len(buf) and not self.dirty:
                wd, mask, _cookie, n = _EVENT.unpack_from(buf, off)
                name = buf[off + _EVENT.size:off + _EVENT.size + n].split(b"\0", 1)[0]
                off += _EVENT.size + n
                self.dirty = self._matters(wd, mask, os.fsdecode(name))
        return self.dirty

    def _matters(self, wd: int, mask: int, name: str) -> bool:
        if mask & events.IN_Q_OVERFLOW or mask & _GONE or wd not in self.wds:
            return True
        names = self.wds[wd]
        if not name:
            # de la carpeta o del fichero mismo; los permisos de una carpeta que solo es camino no cambian lo de dentro
            return names is None or bool(mask & _SELF)
        return bool(mask & _NAMES) and (names is None or name in names)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __del__(self):
        try:
            self.close()
        except Exception:  # noqa: BLE001 - al cerrar el intérprete
            pass


class Bell:
    """Esperar a que pueda haber cambiado alguno de unos ficheros (o carpetas), en vez de mirarlos cada poco. Se vigila
    el inodo de cada uno: sustituirlo por otro (rename), escribirlo, borrarlo o cambiarle los permisos avisa. Primero
    `arm()`, después se mira, y después `wait()`: lo que cambie entre medias ya está avisado. Si alguno falta o no está
    en un sistema de ficheros local, `wait` dice False y quien espera sigue mirando a su ritmo."""

    def __init__(self, paths, libc=None):
        self.paths, self.libc = paths, events._libc() if libc is None else libc     # `paths()`: las de ahora
        self.fd, self._again = -1, 0.0

    def arm(self) -> bool:
        if self.fd >= 0:
            return True
        now = time.monotonic()
        if now < self._again:
            return False
        self._again = now + BELL_AGAIN_S      # si no se puede, no se intenta en cada vuelta
        table = config.mount_table()
        if self.libc is None or not table:
            return False
        fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            return False
        for path in self.paths():
            path = os.path.realpath(path)
            on = max((m for m in table if m["point"] == "/" or path == m["point"]
                      or path.startswith(m["point"].rstrip("/") + "/")), key=lambda m: len(m["point"]), default=None)
            mask = _FILE_MASK | (_NAMES if os.path.isdir(path) else 0)
            if on is None or on["fstype"] not in LOCAL_FS or path.startswith(STORES) \
                    or self.libc.inotify_add_watch(fd, os.fsencode(path), mask) < 0:
                os.close(fd)
                return False
        self.fd, self._again = fd, 0.0
        return True

    def wait(self, seconds: float) -> bool:
        """True: hubo aviso o pasaron `seconds`. False, sin esperar: no se puede vigilar."""
        if self.fd < 0:
            return False
        p = select.poll()
        p.register(self.fd, select.POLLIN)
        if p.poll(max(0, int(seconds * 1000))):
            self.close()        # el que avisó puede ser ya otro inodo: se vigila de nuevo
        return True

    def close(self) -> None:
        fd, self.fd = self.fd, -1
        if fd >= 0:
            os.close(fd)


class Watched:
    """La firma de muchas rutas, sin tomarla entera cada vez. `sign(claves)` da un valor por ruta; `same()` dice si
    siguen como cuando se tomó. Sin aviso de cambio se miran las que el núcleo no cubre y una de cada SLICES de las
    demás: en SLICES miradas, todas. Con aviso (o sin poder vigilar), todas."""

    def __init__(self, keys, sign, paths=Paths):
        self.keys, self.sign, self._paths = tuple(keys), sign, paths
        self.turn, self.noisy, self.rest = 0, 0, 0
        self.watch = paths(self.keys)        # primero se vigila y después se mira: lo que cambie entre medias avisa
        self.sig = tuple(sign(self.keys))
        self.last = 0                        # cuántas miró la última vez (para las pruebas y el perfil)

    def _some(self, idx) -> bool:
        idx = list(idx)
        self.last = len(idx)
        got = self.sign([self.keys[i] for i in idx])
        return all(self.sig[i] == v for i, v in zip(idx, got))

    def same(self) -> bool:
        if self.watch.changed():
            self.noisy += 1       # vigilar de nuevo cuesta: lo que cambia sin parar se mira entero, y a otra cosa
            if self.rest > 0:
                self.rest -= 1
            else:
                if self.noisy >= NOISY:
                    self.noisy, self.rest = 0, NOISY_REST
                self.watch.close()
                self.watch = self._paths(self.keys)
            return self._some(range(len(self.keys)))
        self.noisy = self.rest = 0
        self.turn = (self.turn + 1) % SLICES
        return self._some(sorted({*self.watch.always, *range(self.turn, len(self.keys), SLICES)}))

    def close(self) -> None:
        self.watch.close()


# ── las fases del barrido ────────────────────────────────────────────────────
_phases: dict[str, dict] = {}
stats = {"ran": 0, "skipped": 0}


def files(*paths) -> tuple:
    """La firma de unas rutas: sin seguir enlaces, y None la que falta. Una que cambió hace un instante no se parece a
    nada, y la fase corre."""
    out = []
    for p in paths:
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            out.append(None)
            continue
        out.append((statsig.sig(st), st.st_mode, st.st_uid, st.st_gid))
    return tuple(out)


_mounts = {"table": None, "gen": 0}


def mounts() -> int:
    """Un número que cambia con la tabla de montajes. OSError si no se puede leer."""
    table = config.mount_table()
    if table is None:
        raise OSError("mountinfo")
    if table is not _mounts["table"]:
        _mounts.update(table=table, gen=_mounts["gen"] + 1)
    return _mounts["gen"]


def run(name: str, sign, fn, every: float = EVERY_S):
    """Lo que devuelve `fn()`, o lo que devolvió la última vez si `sign()` dice que nada de lo suyo cambió y no hace más
    de `every`. La firma se toma antes de mirar: lo que cambie mientras tanto se ve en el siguiente. Sin firma (None, un
    error, algo de hace un instante) corre siempre. Lo que lanza `fn` sale tal cual, y no se guarda nada."""
    now = time.monotonic()
    try:
        sig = sign()
    except Exception:  # noqa: BLE001 - una señal que no se puede leer cuenta como un cambio
        sig = None
    if sig is not None and statsig.racy(sig):
        sig = None
    kept = _phases.get(name)
    if kept is not None and sig is not None and kept["sig"] == sig and 0 <= now - kept["at"] < kept["every"]:
        stats["skipped"] += 1
        return copy.deepcopy(kept["value"])
    _phases.pop(name, None)
    value = fn()
    stats["ran"] += 1
    if sig is not None:
        # la primera vez vence antes, cada una en su momento: así no caen todas en el mismo barrido
        first = kept is None
        part = (zlib.crc32(name.encode("utf-8", "surrogateescape")) % 1000) / 1000 if first else 1.0
        _phases[name] = {"sig": sig, "at": now, "every": every * (0.2 + 0.8 * part), "value": copy.deepcopy(value)}
    return value


def forget(name: str | None = None) -> None:
    """Olvida lo guardado de una fase (de todas sin nombre): la siguiente vez corre."""
    if name is None:
        _phases.clear()
    else:
        _phases.pop(name, None)

"""Arx · privcontent — el contenido de un programa privilegiado, comprobado en cada ejecución (0.1.2).

Un set-uid, un set-gid o un fichero con capacidades da a quien lo ejecuta poderes que no tiene. Arx resume su contenido
cada vez que alguien lo ejecuta, leído como lo lee el núcleo al ejecutarlo (una lectura normal, por la caché de
páginas), y lo compara con el contenido comprobado de ese fichero. La firma de `stat` no ahorra ninguna lectura: solo
dice de qué fichero, y de qué versión suya, es el resumen comprobado.

De dónde sale el contenido comprobado, la primera vez que se ve cada versión de un fichero (al arrancar, en el barrido
siguiente a una actualización o en su primera ejecución):
  · el resumen de su paquete (el `.md5sums` que selló pkgseal, o la cabecera firmada de rpm);
  · si no casa o no es de ningún paquete, el disco, leído sin pasar por la caché (O_DIRECT). Donde el sistema de
    ficheros no lo admite (btrfs, ZFS), se saca el fichero de la caché y se lee otra vez.

Los veredictos:
  · «ok»: es el comprobado.
  · «memory»: el sistema de ficheros no apuntó ningún cambio y el contenido es otro, o no es el que hay en el disco. Lo
    que corre no es el programa instalado: crítico. A quien no administra se le para el proceso y lo que lanzó (como a
    una escalada sin razón, privwatch); a quien administra y a root, aviso. Y el fichero se saca de la caché: la
    ejecución siguiente lee el del disco. Si algún proceso lo tiene cargado y no sale, se reintenta en cada barrido.
  · «package»: no es el de su paquete, y no se puede leer el disco sin la caché (tmpfs, o cargado por alguien donde no
    hay O_DIRECT). Crítico, aviso.
  · «wait»: se está escribiendo o hay una transacción de paquetes a medias: se vuelve a mirar en el barrido siguiente.
  · «disk»: el disco tiene ese mismo contenido y no es el del paquete (un programa compilado aquí, uno cambiado): lo
    juzgan, como siempre, privwatch.verify_pending y el repaso de binarios críticos.

De dónde salen las ejecuciones: el aviso de fanotify de cada exec (execfanwatch), que trae el fichero abierto aunque el
proceso ya haya terminado, y el del conector cuando el proceso se hace root (privwatch), que llega con el programa ya
cargado, y otra vez cuando pasa a serlo del todo (uid real 0). En modo «prevent», además, el gate compara antes de que
corra (privgate) con lo comprobado aquí.

Coste: un resumen por ejecución de esos programas, en un hilo propio: ni el exec ni los lectores del núcleo esperan. Las
ejecuciones del mismo fichero que llegan mientras se resume otro comparten el resumen siguiente, que siempre empieza
DESPUÉS de la última de ellas: no hay ningún intervalo sin comprobar. Cada cuenta tiene un cupo de lo que se resume por
ella (Budget): pasado, sus ejecuciones de un programa de root esperan al resumen siguiente, que nunca se salta, y las de
un set-uid suyo (que no da root) dejan de mirarse un rato, con un aviso. Lo comprobado de root va aparte de lo de los demás.
"""
from __future__ import annotations

import collections
import ctypes
import errno
import functools
import glob
import hashlib
import mmap
import os
import re
import stat
import threading
import time

from arx.i18n import tr
from arx.modules import statsig, vitals

CHUNK = 1 << 20
MAX_BYTES = 1 << 30
# lo de un dueño que no es root (un set-uid de otra cuenta): con tope de tamaño y de cuántos a la vez, para que nadie
# retrase lo de root con ficheros propios
OTHERS_MAX_BYTES = 16 << 20
OTHERS_MAX = 32
RUNS_MAX = 4096            # ejecuciones de un mismo fichero esperando el mismo resumen: al llegar aquí ya no espera más
KNOWN_MAX = 1024
OTHERS_KNOWN_MAX = 64      # lo comprobado de otros dueños, en su propia lista: no saca a nada de root de la suya
BUDGET_RATE = 32 << 20     # lo que se resume por cada cuenta, en bytes por segundo…
BUDGET_BURST = 128 << 20   # …y de golpe
BUDGET_MAX = 1024
SKIPPED_TOLD_S = 86400.0   # de cada cuenta, un aviso al día
CHANGING_S = 1800.0        # con una transacción de paquetes en curso, lo cambiado hace menos que esto espera
CHANGED_S = 120.0          # y lo cambiado hace un instante, también sin ella (dpkg escribe su resumen al final)
REFS_MAX = 256
RAN_MAX = 1024
RAN_CHAIN = 4              # y cuántos seguidos en el mismo proceso (`doas su -`)
RAN_S = 10.0               # lo que se recuerda qué ejecutó un proceso (el conector lo pregunta en milisegundos)

_SHA_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_cond = threading.Condition()
_queue: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → {fd, st, runs}
_later: collections.OrderedDict = collections.OrderedDict()   # lo mismo, de quien pasó su cupo; `due`: cuándo le toca
_ran: collections.OrderedDict = collections.OrderedDict()     # pid → {birth, at, ns, path, st, applies, then, prev} de lo último con poderes que ejecutó; `then`: cuándo ejecutó otra cosa; `prev`: lo anterior
_known: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → {stamp, sha256, path, how}: lo que da root
_theirs: collections.OrderedDict = collections.OrderedDict()  # lo mismo, de lo que da otra cuenta
_stuck: dict = {}                                             # (dev, ino) → ruta: cambiado en memoria y no sale de ella
_told: dict = {}                                              # cuenta → cuándo se dijo que se dejó de mirar lo suyo
_thread: list = [None]
_state = {"runs": 0, "digests": 0, "ok": 0, "memory": 0, "package": 0, "disk": 0, "wait": 0, "unread": 0, "dropped": 0,
          "cleaned": 0, "delayed": 0, "skipped": 0, "last_ms": None}


class Budget:
    """El cupo de cada cuenta: bytes que se pueden resumir por ella. Root no tiene."""
    def __init__(self, rate: int = BUDGET_RATE, burst: int = BUDGET_BURST):
        self.rate, self.burst = rate, burst
        self.left: collections.OrderedDict = collections.OrderedDict()   # cuenta → (lo que le queda, cuándo)

    def _now(self, account, now: float) -> float:
        left, at = self.left.get(account, (self.burst, now))
        return min(self.burst, left + max(0.0, now - at) * self.rate)

    def wait(self, account: int | None, size: int, now: float) -> float:
        """Los segundos que faltan para que a esa cuenta le quepa; 0.0 si ya le cabe (a root, siempre: no gasta)."""
        return max(0.0, (min(size, self.burst) - self._now(account, now)) / self.rate)

    def spend(self, account: int | None, size: float, now: float) -> None:
        if account == 0:
            return
        self.left[account] = (max(0.0, self._now(account, now) - size), now)
        self.left.move_to_end(account)
        while len(self.left) > BUDGET_MAX:
            self.left.popitem(last=False)

    def share(self, accounts, size: int, now: float) -> None:
        """Un resumen que sirve a varias cuentas, entre todas."""
        for a in accounts:
            self.spend(a, size / len(accounts), now)


_budget = Budget()


def account_of(pid: int, uid: int | None) -> int | None:
    """A qué cuenta se le apunta lo que pide un proceso: la que inició la sesión (no la puede cambiar), aunque corra con
    los números de otra (los de un contenedor suyo); sin sesión, su uid. Root, a nadie."""
    if uid == 0:
        return 0
    from arx.modules import privwatch
    login = privwatch._loginuid(pid, "/proc")
    return login if login not in (None, 0) else uid


# ── qué es un programa privilegiado ──────────────────────────────────────────
def privileged(st: os.stat_result, fd) -> bool:
    """¿Da poderes a quien lo ejecuta? (set-uid, set-gid ejecutable por su grupo, o capacidades de fichero)"""
    if not stat.S_ISREG(st.st_mode):
        return False
    if st.st_mode & stat.S_ISUID or (st.st_mode & stat.S_ISGID and st.st_mode & stat.S_IXGRP):
        return True
    try:
        return bool(os.getxattr(fd, "security.capability"))
    except (OSError, AttributeError):
        return False


# ── leerlo ───────────────────────────────────────────────────────────────────
def digest(fd: int, algos=("sha256",), limit: int = MAX_BYTES, tick=None) -> dict[str, str] | None:
    """{algoritmo: resumen} del fichero abierto, leído por la caché y de una sola pasada: todos son de los mismos bytes.
    None si no se puede leer entero. `tick`: se llama entre trozo y trozo (quien espera tiene un plazo)."""
    hs = {a: hashlib.new(a, usedforsecurity=False) for a in algos}
    off = 0
    try:
        while True:
            data = os.pread(fd, CHUNK, off)
            if not data:
                break
            off += len(data)
            if off > limit:
                return None
            for h in hs.values():
                h.update(data)
            if tick is not None:
                tick()
    except OSError:
        return None
    return {a: h.hexdigest() for a, h in hs.items()}


class DiskError(OSError):
    """El disco no dio el fichero entero: no se sabe qué tiene de él."""


def disk_digest(fd: int, size: int) -> str | None:
    """El sha256 de lo que hay en el DISCO (disk_read); None si ese sistema de ficheros no lo garantiza. DiskError."""
    h = hashlib.sha256()
    read = disk_read(fd, size, h.update)
    if read is None:
        raise DiskError(errno.EIO, os.strerror(errno.EIO))
    return h.hexdigest() if read else None


def disk_read(fd: int, size: int, sink) -> bool | None:
    """Pasa a `sink`, por trozos, lo que hay en el DISCO, sin la caché (O_DIRECT). False si ese sistema de ficheros no lo
    garantiza; None si el disco no lo dio entero. Se comprueba antes: una lectura desalineada tiene que fallar por serlo;
    donde sale bien, O_DIRECT se atiende desde la caché (btrfs, tmpfs, ZFS) y no diría nada."""
    flag = getattr(os, "O_DIRECT", None)
    if flag is None or not size:
        return False
    try:
        dfd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | flag | os.O_CLOEXEC)
    except OSError as e:
        return False if e.errno in _NOT_HERE else None
    buf, off = mmap.mmap(-1, CHUNK), 0   # alineado a página, como pide O_DIRECT
    try:
        try:
            if os.preadv(dfd, [memoryview(buf)[:512]], 1) >= 0:
                return False
        except OSError as e:
            if e.errno not in _NOT_HERE:   # antes de mirar la alineación se escribe lo pendiente: es lo que falló
                raise
        while off < size:
            n = os.preadv(dfd, [buf], off)
            if n <= 0:
                return None   # ahora es más corto
            sink(memoryview(buf)[:n])
            off += n
        return True if off == size else None
    except OSError as e:
        if not off and e.errno in _NOT_HERE:
            return False
        _mark_failed(os.fstat(fd))
        return None
    finally:
        os.close(dfd)


_NOT_HERE = (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS)
_failed: collections.OrderedDict = collections.OrderedDict()   # versiones de ficheros con los que el disco dio un error
FAILED_MAX = 1024
_DISK_ERROR = re.compile(r"(?i)\b(?:I/O|writeback|offline|timeout|medium|target|allocation|nexus|protection) error\b"
                         r"|\berrs: wr |\blost (?:a?sync )?page write|\bI/O failure\b")
# lo que falla sin que se pierda nada escrito: leer, y pedirle al disco que olvide o ponga a cero (muchos discos virtuales
# no lo admiten). btrfs repite sus cuentas en cada montaje, también a cero
_NOT_A_WRITE = re.compile(r"(?i)\bop 0x[0-9a-f]+:\((?!(?:WRITE|FLUSH|ZONE_APPEND)\))|\bpage read\b"
                          r"|\berrs: wr 0, rd \d+, flush 0\b")
_kmsg_lock = threading.Lock()
_kmsg: dict = {"fd": None, "bad": set()}


def _version(st: os.stat_result) -> tuple:
    return st.st_dev, st.st_ino, st.st_ctime_ns


def _mark_failed(st: os.stat_result) -> None:
    with _cond:
        _failed[_version(st)] = True
        while len(_failed) > FAILED_MAX:
            _failed.popitem(last=False)


def _bad_devices() -> set:
    """Los nombres que acompañan a los errores de disco que ha apuntado el núcleo desde que arrancó: la primera vez, su
    registro entero; después, solo lo nuevo."""
    with _kmsg_lock:
        try:
            if _kmsg["fd"] is None:
                _kmsg["fd"] = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
            while True:
                try:
                    rec = os.read(_kmsg["fd"], 8192).decode("utf-8", "replace")
                except OSError as e:
                    if e.errno == errno.EPIPE:   # el registro dio la vuelta: se sigue por lo que queda
                        continue
                    break
                if not rec:
                    break
                head, _sep, text = rec.partition(";")
                text = text.partition("\n")[0]
                # lo que escribe un programa en ese registro lleva otro origen (8 en adelante)
                if head.partition(",")[0].isdigit() and int(head.partition(",")[0]) < 8 and _DISK_ERROR.search(text) \
                        and not _NOT_A_WRITE.search(text) and len(_kmsg["bad"]) < 8192:
                    _kmsg["bad"].update(re.findall(r"[\w!-]+", text))
        except OSError:   # sin ese registro, lo que digan el fichero y fsync
            pass
        return set(_kmsg["bad"])


def _devices(dev: int) -> set:
    """Cómo llama el núcleo a los discos de ese sistema de ficheros: el suyo y los que tiene debajo. Donde no lo dice
    (btrfs, overlay), todos los que hay."""
    names, todo = set(), [os.path.realpath(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}")]
    while todo:
        cur = todo.pop()
        name = os.path.basename(cur)
        if name in names or not os.path.isdir(cur):
            continue
        names.add(name)
        if os.path.exists(cur + "/partition"):
            todo.append(os.path.dirname(cur))
        todo += [os.path.realpath(p) for p in glob.glob(cur + "/slaves/*")]
    if not names:
        try:
            names = {n for n in os.listdir("/sys/class/block") if not n.startswith(("sr", "fd"))}
        except OSError:
            pass
    return names


def write_failed(fd: int, st: os.stat_result) -> bool:
    """¿Pudo no llegar al disco algo de lo escrito en ese fichero? Cuando falla la escritura, el núcleo deja en la caché
    lo nuevo como si estuviera guardado, y es la única copia: quien la saca de ahí la pierde."""
    with _cond:
        if _version(st) in _failed:
            return True
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno not in _NOT_HERE:
            _mark_failed(st)
            return True
    return not _bad_devices().isdisjoint(_devices(st.st_dev))


def droppable(fd: int, st: os.stat_result, sha: str, tick=None) -> bool:
    """¿Se puede sacar de la caché lo que hay sin perder nada? `sha`: lo comprobado de esa misma versión. Sí si es lo que
    da el disco; si no, solo donde el disco se deja leer y no se perdió ninguna escritura."""
    h = hashlib.sha256()

    def sink(data) -> None:
        h.update(data)
        if tick is not None:
            tick()
    read = disk_read(fd, st.st_size, sink)
    if read is None:
        return False
    return (read and h.hexdigest() == sha) or not write_failed(fd, st)


_LOW_BIT = bytes(i & 1 for i in range(256))


@functools.lru_cache(maxsize=1)
def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    return libc


def _resident(fd: int, size: int) -> int | None:
    """Cuántas páginas del fichero hay en la caché del núcleo; None si no se puede saber."""
    pages = resident(fd, size)
    return None if pages is None else sum(pages)


def resident(fd: int, size: int) -> bytes | None:
    """Un 1 por cada página del fichero que está en la caché del núcleo y un 0 por las demás (mincore); None si no se
    puede saber."""
    try:
        libc = _libc()
        addr = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    except (OSError, AttributeError):
        return None
    if addr in (None, ctypes.c_void_p(-1).value):
        return None
    try:
        vec = (ctypes.c_ubyte * ((size + mmap.PAGESIZE - 1) // mmap.PAGESIZE))()
        return bytes(vec).translate(_LOW_BIT) if libc.mincore(addr, size, vec) == 0 else None
    finally:
        libc.munmap(addr, size)


def evict(fd: int, size: int) -> bool:
    """Saca de la caché de páginas lo que haya de ese fichero: lo siguiente que se lea viene del disco. Lo que alguien
    tiene cargado no sale. ¿Salió todo?"""
    drop = getattr(os, "posix_fadvise", None)
    if drop is None or not size:
        return False
    try:
        drop(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        return False
    return _resident(fd, size) == 0


def _unchanged(fd: int, st: os.stat_result) -> bool:
    """¿Sigue siendo la misma versión de ese fichero? Se abre otra vez: en uno de red, eso pregunta al servidor en vez
    de contestar con los atributos guardados."""
    try:
        again = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        now = os.fstat(fd)
    else:
        try:
            now = os.fstat(again)
        finally:
            os.close(again)
    return (now.st_size, now.st_mtime_ns, now.st_ctime_ns) == (st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def compare(fd: int, st: os.stat_result, sha: str, limit: int = MAX_BYTES, tick=None,
            differs=None) -> tuple[str, str | None]:
    """El contenido de ahora de un fichero abierto (`st`, su versión comprobada) contra su resumen. («ok», él); («clean»,
    el que tenía): era otro, y fuera de la caché ya es el comprobado; («memory», el que tiene): sigue siendo otro;
    («other», None): es otra versión del fichero, o no se puede leer. `differs()`: se sabe que es otro, y falta mirar el
    disco."""
    got = digest(fd, limit=limit, tick=tick)
    if got is None:
        return "other", None
    if got["sha256"] == sha:
        return "ok", sha
    if not _unchanged(fd, st):
        return "other", None   # lo reescribieron mientras se leía, o en el servidor
    if differs is not None:
        differs()
    if not droppable(fd, st, sha, tick):
        return "memory", got["sha256"]   # el disco falla: puede ser la única copia, y se queda donde está
    evict(fd, st.st_size)
    again = digest(fd, limit=limit, tick=tick)
    return ("clean" if again is not None and again["sha256"] == sha else "memory"), got["sha256"]


def _path(fd: int) -> str:
    try:
        return os.readlink(f"/proc/self/fd/{fd}").removesuffix(" (deleted)")
    except OSError:
        return "?"


def _stat_at(path: str) -> os.stat_result | None:
    """Lo que hay en esa ruta del host. Fuera de los directorios del sistema, sin entrar en un FUSE de una cuenta: el hilo
    que comprueba no espera a su demonio."""
    from arx.modules import fusefence, privwatch
    if not path.startswith(privwatch.SYSTEM_DIRS):
        return fusefence.safe_stat(path)
    try:
        return os.stat(path)
    except OSError:
        return None


def _here(path: str, st: os.stat_result) -> bool:
    """¿Es ese fichero el que hay en esa ruta del host? (el de un contenedor, o uno ya sustituido, no)"""
    cur = _stat_at(path)
    return cur is not None and (cur.st_dev, cur.st_ino) == (st.st_dev, st.st_ino)


# ── el juicio ────────────────────────────────────────────────────────────────
def _reference(path: str, st: os.stat_result) -> tuple[str | None, set | None]:
    """(paquete, {(algoritmo, resumen)} que ese paquete dice de ese fichero); None donde no lo hay o no se puede
    probar."""
    if not _here(path, st):
        return None, None
    from arx.modules import provenance
    try:
        pkg = provenance.package_of(path)
        return pkg, (provenance.expected_digests(path, pkg) or None) if pkg else None
    except (provenance.NoAnswer, OSError):
        return None, None


def _changing(st: os.stat_result) -> bool:
    """¿Se acaba de cambiar ese fichero? La base de paquetes se escribe después que él: hasta entonces no se juzga."""
    age = time.time() - st.st_ctime
    if age < CHANGED_S:
        return True
    if age >= CHANGING_S:
        return False
    from arx.modules import response
    return bool(response._package_manager_running())


def _remember(st: os.stat_result, stamp: str | None, sha: str, path: str, how: str, applies: bool = True) -> None:
    """`applies`: lo que da el fichero vale en su montaje (en uno nosuid, el de una imagen que montó una cuenta, no)."""
    if stamp is None:
        return   # recién cambiado: su firma aún no distingue dos versiones (statsig)
    key, root = (st.st_dev, st.st_ino), st.st_uid == 0 and applies
    book, cap = (_known, KNOWN_MAX) if root else (_theirs, OTHERS_KNOWN_MAX)
    with _cond:
        (_theirs if root else _known).pop(key, None)
        book[key] = {"stamp": stamp, "sha256": sha, "path": path, "how": how, "root": root}
        book.move_to_end(key)
        while len(book) > cap:
            book.popitem(last=False)


def _checked(st: os.stat_result) -> dict | None:
    """Lo comprobado de ese fichero, sea de quien sea."""
    key = (st.st_dev, st.st_ino)
    with _cond:
        return _known.get(key) or _theirs.get(key)


def judge(fd: int) -> dict:
    """{verdict, path, sha256, package, want} de lo que ese fichero abierto tiene ahora mismo."""
    st = os.fstat(fd)
    stamp = statsig.stamp(st)
    known = _checked(st)
    limit = MAX_BYTES if st.st_uid == 0 else OTHERS_MAX_BYTES
    _state["digests"] += 1
    if known is not None and stamp is not None and known["stamp"] == stamp:
        how, sha = compare(fd, st, known["sha256"], limit)
        out = {"path": known["path"], "sha256": sha}
        if how == "ok":
            return {**out, "verdict": "ok"}
        if how == "other":
            return {"path": _path(fd), "verdict": "wait"}
        # el sistema de ficheros no apuntó ningún cambio desde que se comprobó, y el contenido es otro
        return {**out, "verdict": "memory", "want": known["sha256"], "clean": how == "clean"}
    got = digest(fd, ("sha256", "md5"), limit)
    if got is None:
        return {"verdict": "unread", "path": _path(fd)}
    sha, path = got["sha256"], _path(fd)
    out = {"path": path, "sha256": sha}
    from arx.modules import privwatch
    applies = path.startswith(privwatch.SYSTEM_DIRS) or privwatch.suid_applies_fd(fd)
    pkg, want = _reference(path, st)
    out["package"] = pkg
    if want and any(got.get(algo) == value for algo, value in want):
        _remember(st, stamp, sha, path, "package", applies)
        return {**out, "verdict": "ok"}
    if not _unchanged(fd, st):   # se escribió entre su `stat` y la lectura: lo leído no es de esa versión
        return {**out, "verdict": "wait"}
    try:
        disk = disk_digest(fd, st.st_size)
    except DiskError:   # y no se toca lo que haya en la caché, que puede ser la única copia
        return {**out, "verdict": "unread" if _unchanged(fd, st) else "wait"}
    if disk is not None and disk != sha:
        # las dos lecturas no son del mismo instante: solo cuenta si nadie lo está escribiendo (O_DIRECT lleva antes al
        # disco lo que esté pendiente de escribir)
        again = digest(fd)
        if again is None or again["sha256"] != sha or not _unchanged(fd, st):
            return {**out, "verdict": "wait"}
        if write_failed(fd, st):
            return {**out, "verdict": "memory", "want": disk, "clean": False, "lost": True}
        evict(fd, st.st_size)
        return {**out, "verdict": "memory", "want": disk, "clean": (digest(fd) or {}).get("sha256") == disk}
    if want and _changing(st):
        return {**out, "verdict": "wait"}
    if disk is None and not write_failed(fd, st):   # sin O_DIRECT: fuera de la caché y otra lectura, que si no quedó nada en ella es la del disco
        gone, again = evict(fd, st.st_size), digest(fd, limit=limit)
        if again is None or not _unchanged(fd, st):
            return {**out, "verdict": "wait"}
        if again["sha256"] != sha:
            return {**out, "verdict": "memory", "want": again["sha256"], "clean": True}
        disk = sha if gone else None
    if want and disk is None:
        return {**out, "verdict": "package"}
    _remember(st, stamp, sha, path, "disk" if disk is not None else "seen", applies)
    return {**out, "verdict": "disk" if want else "ok"}


def holders_of(path: str, limit: int = 5) -> list[int]:
    """Los procesos que lo están ejecutando: mientras sigan, no sale de la caché."""
    from arx.modules import fusefence
    out, st = [], _stat_at(path)
    try:
        pids = [int(x) for x in os.listdir("/proc") if x.isdigit()] if st is not None else []
    except OSError:
        return []
    for pid in sorted(pids):
        cur = fusefence.stat_proc_exe(pid)
        if cur is not None and (cur.st_dev, cur.st_ino) == (st.st_dev, st.st_ino):
            out.append(pid)
            if len(out) >= limit:
                break
    return out


def lost_words(path: str) -> tuple[str, str]:
    """(qué, por qué) de un fichero que en la caché es otro que en un disco que ha dado errores."""
    return (tr("what the kernel gives to whoever reads {path} is not what is on the disk, and that disk has given errors: "
               "the last change may not have been saved", path=path) +
            tr(" · Arx leaves it in memory, because it may be the only good copy"),
            tr("if somebody changed this file, the change is only in memory and a reboot loses it: copy the file to another "
               "disk and check this one (its errors are in the kernel log). If nobody changed it, do not trust it: check it "
               "with your package manager and update the kernel"))


def finding(got: dict, who: str | None = None, denied: bool = False) -> dict:
    """El aviso del FICHERO (el de cada proceso lo da privwatch.content_elevation)."""
    path, pkg = got["path"], got.get("package")
    memory = got["verdict"] == "memory"
    if memory and got.get("lost"):
        detail, why = lost_words(path)
    elif memory:
        detail = tr("{path} is not the program that was checked: the content the kernel runs changed and the file "
                    "system recorded no change", path=path)
        if got.get("clean"):
            detail += tr(" · Arx dropped it from memory and the kernel reads the one on the disk again")
        elif got.get("clean") is False:
            held = ", ".join(map(str, got.get("held") or []))
            detail += tr(" · it is still in memory because a process has it loaded (pid {pids})", pids=held) if held \
                else tr(" · it is still in memory")
        why = tr("this program gives root (or part of it) to whoever runs it, and nobody changes it that way for a "
                 "good reason: only a kernel bug allows it. Update the kernel and reboot, and check the program with "
                 "your package manager (reinstall it if it does not match)")
    else:
        detail = tr("{path} no longer matches what its package ({pkg}) installed", path=path, pkg=pkg)
        why = tr("this program gives root (or part of it) to whoever runs it; reinstall the package from your "
                 "distribution and find out who changed it")
    if denied:
        detail += tr(" · Arx denies it to every account, also to root, until it matches again: end the processes that "
                     "have it loaded or reboot, and reinstall its package if it still does not match (first refused to "
                     "{who})", who=who or "?")
    return {"kind": "system_binary_modified", "sev": "crit", "detail": detail, "why": why,
            "target": {"path": path, "package": pkg, "sha256": got.get("sha256"), "how": got["verdict"],
                       **({"expected": got["want"]} if got.get("want") else {}), **({"denied": True} if denied else {}),
                       **({"cleaned": bool(got["clean"])} if got.get("clean") is not None else {})},
            "fp_key": f"system_binary_modified|{path}" + ("|memory" if memory else "")}


# ── las ejecuciones ──────────────────────────────────────────────────────────
def _submit(fd: int, st: os.stat_result, run: dict | None) -> bool:
    """A la cola del hilo que resume (se queda con `fd`). Las del mismo fichero que aún no empezó se juntan."""
    key = (st.st_dev, st.st_ino)
    keep = False
    with _cond:
        job = _queue.get(key)
        if job is None:
            if st.st_uid != 0 and sum(1 for j in _queue.values() if j["st"].st_uid != 0) >= OTHERS_MAX:
                _state["dropped"] += 1
            else:
                job = _queue[key] = {"fd": fd, "st": st, "runs": []}
                keep = True
        if job is not None and run is not None:
            if len(job["runs"]) < RUNS_MAX:
                job["runs"].append(run)
            else:
                _state["dropped"] += 1
        _cond.notify()
    if not keep:
        os.close(fd)
    _start()
    return job is not None


def offer(fd: int, pid: int) -> bool:
    """Del aviso de fanotify de un exec, con el fichero abierto (sigue siendo de quien llama). ¿Era privilegiado?"""
    st = os.fstat(fd)
    if not privileged(st, fd):
        if pid in _ran:
            _ran_other(fd, st, pid)
        return False
    from arx.modules import privwatch
    path = _path(fd)
    if st.st_uid == 0 and (path if _here(path, st) else _known_path(st)):
        applies = path.startswith(privwatch.SYSTEM_DIRS) or (privwatch.suid_applies_fd(fd) and
                                                             privwatch._local_system_fs(pid, path, "/proc"))
        with _cond:
            ns = time.monotonic_ns()
            _ran[pid] = {"birth": None, "at": time.monotonic(), "ns": ns, "path": path, "st": st,
                         "applies": applies, "then": None, "prev": _before(_ran.get(pid), ns)}
            _ran.move_to_end(pid)
            while len(_ran) > RAN_MAX:
                _ran.popitem(last=False)
    born, status = privwatch._stat(pid), privwatch._status(pid)
    if born and pid in _ran:
        r = _ran[pid]
        r["birth"] = born[1]
        if r.get("prev") and r["prev"]["birth"] not in (None, born[1]):
            r["prev"] = None               # el pid era de otro proceso
    _state["runs"] += 1
    uid = status["uid"][0] if status else None
    _submit(os.dup(fd), st, {"pid": pid, "birth": born[1] if born else None, "uid": uid, "ts": time.monotonic_ns(),
                             "account": account_of(pid, uid)})
    return True


def _before(r: dict | None, ns: int) -> dict | None:
    """Lo que ese proceso ejecutó antes de abrir (`ns`) otro programa que da poderes: los RAN_CHAIN - 1 últimos."""
    if r is None:
        return None
    if r["then"] is None:
        r["then"] = ns
    last = r
    for _ in range(RAN_CHAIN - 2):
        if last.get("prev") is None:
            return r
        last = last["prev"]
    last["prev"] = None
    return r


def _ran_other(fd: int, st: os.stat_result, pid: int) -> None:
    """Ese proceso ejecuta ahora otra cosa: lo que ejecutó antes ya no dice nada de él. El cargador del sistema va con
    el programa: su aviso llega detrás del suyo."""
    from arx.modules import execfanwatch
    path = _path(fd)
    if not (st.st_uid == 0 and execfanwatch.is_loader(path) and _here(path, st)):
        with _cond:
            r = _ran.get(pid)
            if r is not None and r["then"] is None:
                r["then"] = time.monotonic_ns()


def _known_path(st: os.stat_result) -> str | None:
    """La ruta en la que se comprobó ese inodo: una actualización acaba de poner otro fichero en ella."""
    with _cond:
        known = _known.get((st.st_dev, st.st_ino))
    return known["path"] if known else None


def ran(pid: int, birth: int, exe: str, wait: float = 0.1) -> os.stat_result | None:
    """El fichero de root, con poderes y en su ruta del host, que ejecutó ese proceso, según el aviso de fanotify: vale
    aunque el proceso ya haya terminado o una actualización acabe de sustituirlo. None si no fue así o `exe` es otro.
    Espera, como mucho `wait`, a que se haya leído lo que el núcleo ya encoló."""
    for again in (False, True):
        with _cond:
            r = _ran.get(pid)
        if r is not None and r["then"] is None and r["birth"] in (None, birth) and time.monotonic() - r["at"] <= RAN_S:
            return r["st"] if r["path"] == exe else None
        if not again:
            from arx.modules import execfanwatch
            execfanwatch.caught_up(wait, since=time.monotonic())
    return None


def gave(pid: int, birth: int, wait: float = 0.1, since: float | None = None) -> tuple[list[dict], bool]:
    """Los programas con poderes que ejecutó ese proceso, por orden y también si ya ejecuta otra cosa: los apuntes de
    `_ran`. `ns` y `then` (CLOCK_MONOTONIC, el de los avisos del conector) son de cuando se leyó cada aviso, nunca antes
    de que se abriera el fichero. Espera, como mucho `wait`, a que se haya leído lo que el núcleo encoló hasta `since`
    (ahora, si no se dice): lo segundo que devuelve es si se leyó."""
    from arx.modules import execfanwatch
    read, runs = execfanwatch.caught_up(wait, since=time.monotonic() if since is None else since), []
    with _cond:
        r = _ran.get(pid)
        while r is not None and r["birth"] in (None, birth) and time.monotonic() - r["at"] <= RAN_S:
            runs.append(dict(r))
            r = r.get("prev")
    return runs[::-1], read


def ran_applies(pid: int) -> bool:
    """¿Vale en su montaje lo que da el fichero que ejecutó ese proceso? (no en uno nosuid, de la red o extraíble)"""
    with _cond:
        r = _ran.get(pid)
    return r is not None and r["then"] is None and bool(r["applies"])


def note(pid: int, birth: int, uid: int | None, ts: int, proc: str = "/proc") -> bool:
    """Del conector: ese proceso acaba de tomar los poderes de su programa, que ya está cargado."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(f"{proc}/{pid}/exe")   # nunca espera al demonio de un FUSE ajeno
    if fd is None:
        return False
    st = os.fstat(fd)
    if not privileged(st, fd):   # ya ejecutó otra cosa: su aviso de exec trae el fichero
        os.close(fd)
        return False
    return _submit(fd, st, {"pid": pid, "birth": birth, "uid": uid, "ts": ts or time.monotonic_ns(),
                            "account": account_of(pid, uid)})


def prime(paths) -> int:
    """Desde el barrido: lo privilegiado que se conoce aquí, comprobado antes de que alguien lo ejecute. Solo se resume
    la versión de un fichero que aún no se ha comprobado, y lo que se quedó cambiado en memoria."""
    from arx.modules import fusefence, privwatch
    n = 0
    for path in list(dict.fromkeys(paths))[:KNOWN_MAX]:
        ours, fd = path.startswith(privwatch.SYSTEM_DIRS), None
        try:
            if ours:
                st = os.lstat(path)
            else:                              # la ruta la puede cambiar una cuenta: abierta sin entrar en un FUSE suyo
                fd = fusefence.safe_open(path, follow=False)
                if fd is None:
                    continue
                st = os.fstat(fd)
            if not privileged(st, path if fd is None else fd):
                continue
            known = _checked(st)
            if known is not None and known["stamp"] == statsig.stamp(st) and (st.st_dev, st.st_ino) not in _stuck:
                continue
            if fd is None:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_NONBLOCK", 0))
            now, mine, fd = os.fstat(fd), fd, None
            n += _submit(mine, now, None)
        except OSError:
            continue
        finally:
            if fd is not None:
                os.close(fd)
    return n


def refs() -> list[list]:
    """[ruta, firma, sha256] de lo comprobado que es de root y está en su ruta del host: con esto el gate compara antes
    de que corra."""
    with _cond:
        rows = [(k, dict(v)) for k, v in _known.items()]
    out = []
    for (dev, ino), v in rows:
        st = _stat_at(v["path"])
        if st is not None and (st.st_dev, st.st_ino) == (dev, ino) and statsig.stamp(st) == v["stamp"]:
            out.append([v["path"], v["stamp"], v["sha256"]])
    return sorted(out)[:REFS_MAX]


def parse_refs(rows) -> dict[str, tuple[str, str]]:
    """{ruta: (firma, sha256)} de lo que mandó el guardián; lo que no tenga esa forma no entra."""
    out = {}
    for r in rows[:REFS_MAX]:
        if isinstance(r, list) and len(r) == 3 and all(isinstance(x, str) for x in r) and r[0].startswith("/") \
                and _SHA_RE.match(r[2]):
            out[r[0]] = (r[1], r[2])
    return out


# ── el hilo ──────────────────────────────────────────────────────────────────
def _start() -> None:
    t = _thread[0]
    if t is not None and t.is_alive():
        return
    with _cond:
        t = _thread[0]
        if t is not None and t.is_alive():
            return
        t = _thread[0] = threading.Thread(target=vitals.keep, args=(_loop,), name="arx-privcontent", daemon=True)
        try:
            t.start()
        except RuntimeError as _err:   # sin hilos libres: lo encolado espera, y se reintenta con el siguiente
            _thread[0] = None
            vitals.swallowed("privcontent._start", _err)


def _urgent() -> bool:
    return bool(_queue)


def _loop() -> None:
    while True:
        with _cond:
            while not _queue:
                wait = min((j["due"] for j in _later.values()), default=None)
                if wait is not None and wait <= time.monotonic():
                    break
                _cond.wait(None if wait is None else wait - time.monotonic())
        _drain()


def _payers(job: dict) -> set:
    return {r.get("account", r.get("uid")) for r in job["runs"]}


def _over_budget(job: dict, now: float) -> float:
    """Los segundos que faltan para que le quepa a alguna de las cuentas que lo ejecutaron; 0.0: se resume ahora, a cuenta
    de las que tienen cupo. Lo del barrido y lo de root no esperan, ni una lista de ejecuciones ya llena."""
    payers = _payers(job)
    if not payers or 0 in payers or len(job["runs"]) >= RUNS_MAX:
        return 0.0
    size = min(job["st"].st_size, MAX_BYTES if job["st"].st_uid == 0 else OTHERS_MAX_BYTES)
    waits = {a: _budget.wait(a, size, now) for a in payers}
    ready = [a for a, w in waits.items() if not w]
    if not ready:
        return min(waits.values())
    _budget.share(ready, size, now)
    return 0.0


def _put_off(job: dict, wait: float, now: float) -> bool:
    """Quien pasó su cupo: lo de root espera a que le quepa (con todas sus ejecuciones, y las que lleguen); lo de otro
    dueño no da root, y se deja. False: ya esperan demasiados ficheros, y este se resume ahora."""
    key = (job["st"].st_dev, job["st"].st_ino)
    if job["st"].st_uid == 0:
        with _cond:
            if len(_later) >= KNOWN_MAX:
                return False
            job["due"] = now + wait
            _later[key] = job
        _state["delayed"] += 1
        return True
    os.close(job["fd"])
    _state["skipped"] += len(job["runs"])
    for account in _payers(job):
        if now - _told.get(account, -SKIPPED_TOLD_S) >= SKIPPED_TOLD_S:
            if len(_told) >= BUDGET_MAX:
                _told.clear()
            _told[account] = now
            from arx.modules import privwatch
            privwatch._push(_skipped_finding(account, _path_of(job)))
    return True


def _path_of(job: dict) -> str:
    known = _checked(job["st"])
    return known["path"] if known else "?"


def unchecked_finding(why: str | None, accounts: list[tuple[str, int]]) -> dict:
    """Del gate: lo que contestó sin comparar porque no dio tiempo («load»), o que negó por cupo («quota»)."""
    n, by = sum(k for _, k in accounts), ", ".join(f"{who} ({k})" for who, k in accounts[:5])
    if why == "quota":
        detail = tr("Arx denied {n} runs of programs that give root or part of it: the account asked for more than what "
                    "can be read again for one account: {accounts}", n=n, accounts=by)
        reason = tr("nothing legitimate runs them that fast: look at what that account is running")
    else:
        detail = tr("{n} runs of programs that give root or part of it went ahead before Arx could compare them, "
                    "because the server was too busy: {accounts}", n=n, accounts=by)
        reason = tr("Arx compares them just the same while they run. If it repeats, look at what is using the disk or "
                    "the processor (arx doctor counts it)")
    return {"kind": "privileged_unchecked", "sev": "med", "detail": detail, "why": reason,
            "target": {"why": why, "n": n, "accounts": dict(accounts[:5])}, "fp_key": f"privileged_unchecked|{why}"}


def _skipped_finding(account: int | None, path: str) -> dict:
    from arx.modules import privwatch
    who = privwatch._name(account) if account is not None else None
    who = who or (str(account) if account is not None else "?")
    return {"kind": "privileged_unchecked", "sev": "low",
            "detail": tr("account {who} runs its own set-uid programs so often that Arx is not reading all of them again "
                         "({path})", who=who, path=path),
            "why": tr("those programs do not give root: they only give the powers of their owner"),
            "target": {"account": who, "path": path}, "fp_key": f"privileged_unchecked|own|{who}"}


def _drain() -> int:
    """Lo encolado hasta ahora. Lo que llegue mientras se resume, aunque sea el mismo fichero, es de la vuelta
    siguiente: su resumen empieza después de su ejecución."""
    now = time.monotonic()
    with _cond:
        for key, job in _queue.items():
            late = _later.pop(key, None)
            if late is not None:
                job["runs"] = late["runs"] + job["runs"]
                os.close(late["fd"])
        batch = list(_queue.values())
        _queue.clear()
        for key in [k for k, j in _later.items() if j["due"] <= now]:
            batch.append(_later.pop(key))
    # lo ejecutado antes que lo del barrido; lo de root primero, y de menor a mayor: un fichero enorme no retrasa a sudo
    batch.sort(key=lambda j: (not j["runs"], j["st"].st_uid != 0, j["st"].st_size))
    swept = [j for j in batch if not j["runs"]]
    for job in batch:
        if len(swept) > 1 and job is swept[0]:
            _ask_owners(swept)
        now = time.monotonic()
        wait = _over_budget(job, now)
        if wait and _put_off(job, wait, now):
            continue
        try:
            _check(job)
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin comprobar los demás
            vitals.swallowed("privcontent._drain", _err)
        finally:
            os.close(job["fd"])
    return len(batch)


def _ask_owners(jobs: list[dict]) -> None:
    """De qué paquete es cada uno, en una sola pregunta (pkgdb la guarda): al arrancar son decenas de ficheros."""
    from arx.modules import pkgdb
    try:
        pkgdb.owners([_path(j["fd"]) for j in jobs])
    except Exception as _err:  # noqa: BLE001 - sin respuesta ahora, cada uno preguntará por el suyo
        vitals.swallowed("privcontent._ask_owners", _err)


def _check(job: dict) -> dict:
    start = time.monotonic_ns()
    got = judge(job["fd"])
    verdict, key = got["verdict"], (job["st"].st_dev, job["st"].st_ino)
    _state[verdict] += 1
    _state["last_ms"] = round((time.monotonic_ns() - start) / 1e6, 3)
    if verdict == "memory" and not got["clean"] and not got.get("lost"):
        _stuck[key] = got["path"]
    elif verdict != "unread":
        _stuck.pop(key, None)
    if job["runs"] and job["st"].st_uid == 0:   # y lo que ese programa lee y carga
        from arx.modules import keptcontent
        keptcontent.ran(got["path"], job["runs"])
    if verdict not in ("memory", "package"):
        return got
    from arx.modules import privwatch
    if verdict == "memory":   # primero, parar; contarlo, después (con un disco que falla no se sabe: solo se cuenta)
        for run in [] if got.get("lost") else job["runs"]:
            try:
                privwatch.content_elevation(run["pid"], run["birth"], got["path"], run["uid"], run["ts"])
            except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin parar a los demás
                vitals.swallowed("privcontent._check", _err)
        _state["cleaned"] += got["clean"]
        if not got["clean"]:
            got["held"] = holders_of(got["path"])
    privwatch._push(finding(got))
    return got


def status() -> dict:
    with _cond:
        return {**_state, "known": len(_known), "waiting": len(_queue) + len(_later), "stuck": sorted(_stuck.values())}


def reset() -> None:
    """Para las pruebas: todo a cero."""
    with _kmsg_lock:
        if _kmsg["fd"] is not None:
            os.close(_kmsg["fd"])
        _kmsg.update(fd=None, bad=set())
    with _cond:
        for job in (*_queue.values(), *_later.values()):
            os.close(job["fd"])
        for kept in (_queue, _later, _known, _theirs, _ran, _stuck, _told, _failed, _budget.left):
            kept.clear()
        for k in _state:
            _state[k] = None if k == "last_ms" else 0

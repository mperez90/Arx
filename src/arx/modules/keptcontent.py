"""0.1.3 · lo que el núcleo da al leer los ficheros de los que depende quién entra y qué ejecuta root, frente al disco.

Lo que lee un proceso sale de la caché de páginas. privcontent comprueba ahí los programas que dan poderes cada vez que
se ejecutan; aquí, lo que se lee o se carga sin ejecutarse:

  · las cuentas y los permisos (passwd, shadow, group, sudoers, PAM, sshd, cron, el cargador, las llaves de quien
    administra): enteros en cada barrido, y también después de cada programa que da poderes;
  · las bibliotecas (las de los procesos de root, las de los programas que dan poderes, el cargador, PAM y NSS), y lo que
    systemd, cron y los paquetes ejecutan como root: por turnos, todas en ROUND_S; las del programa que se acaba de
    ejecutar, en cuanto termina la comprobación del propio programa;
  · los programas que tienen en marcha root y sus servicios, que son lo que más ocupa, y los guiones de los paquetes,
    que son cientos y solo corren al instalar: en PROGRAMS_S.

La firma del `stat` dice de qué versión es lo comprobado; nunca ahorra la lectura. Lo que sí ahorra: de un fichero ya
comprobado solo se leen los trozos que están en la caché (los demás vendrán del disco).

El juicio es el de privcontent: «ok», «memory» (la caché no da lo que hay en el disco), «package» (no es lo que instaló su
paquete), «disk» (lo mismo, pero ya se dijo), «wait» (se está cambiando) y «unread»; y «silent»: caché y disco dicen lo
mismo, distinto de lo comprobado, y el sistema de ficheros no apuntó ningún cambio. Una escritura normal cambia el ctime,
y leer con O_DIRECT lleva antes al disco lo que esté pendiente: nunca es «memory».

Corre en su propio hilo, y cede el paso a privcontent. Cada lectura dice dónde está: si una no vuelve (un NFS sin
servidor), otro hilo sigue con todo lo que no depende de ella, y lo que queda sin comprobar se cuenta y se repite. Si el
disco da errores, lo que hay en la memoria no se toca: puede ser la única copia.
"""
from __future__ import annotations

import base64
import difflib
import errno
import glob
import hashlib
import mmap
import os
import re
import stat
import struct
import sys
import threading
import time

from arx.i18n import tr
from arx.modules import privcontent as pc, statsig, vitals
from arx.textio import textlines

ROUND_S = 290.0            # lo más que pasa una biblioteca sin leerse
PROGRAMS_S = 1200.0        # y un programa de un servicio (dockerd solo, 65 MB); los que dejan entrar, en ROUND_S
LIST_S = 240.0             # cada cuánto se mira qué tienen cargado los procesos de root: lo nuevo se lee en el acto
UNITS_S = 1800.0           # y qué ejecutan systemd, cron y los paquetes, si no cambia nada; si cambia, en ese barrido
BLOCK = 64 << 10
FIRST_BYTES = 8 << 20      # lo mínimo por barrido, para que la primera vuelta (que resume entero cada fichero) no se alargue
GAP_S = 30.0               # lo que puede tardar el barrido siguiente
FILE_COST = 64 << 10       # lo que cuesta abrir uno, en bytes leídos
SWEEP_BYTES = 128 << 20    # y nunca más de esto en un barrido; un cuarto se guarda para los turnos largos
ACCOUNT_MAX = 32 << 20     # lo que se guarda entero para enseñar qué cambia; lo mayor, por resumen, como una biblioteca
ACCOUNTS_MAX = 2048
FILES_MAX = 16384
AGAIN_S = 2.0              # tras un programa que da poderes: las cuentas, como mucho cada tanto…
LIBS_AGAIN_S = 10.0        # …y sus bibliotecas; lo que no toca aún se hace al cumplirse, no se salta
RETRY_S = 30.0             # lo que no se pudo comprobar se repite en el barrido siguiente, y cada vez más espaciado…
RETRY_MAX_S = 960.0        # …hasta esto
VIAS_MAX = 16              # procesos por los que se puede llegar a un fichero de otra raíz
STEP_S = 20.0              # sin avanzar en una lectura: sigue otro hilo
ASK_STEP_S = 75.0          # y en una pregunta al gestor de paquetes, que ya tiene sus plazos
SLOW_S = 10.0              # si contesta tan tarde, se deja de preguntar un rato
SLOW_OFF_S = 300.0
TRAPPED_MAX = 4            # hilos esperando a la vez; con 8 en todo Arx, hangguard lo reinicia
ASKED_MAX = 32
LINES_MAX = 20
SINCE_MAX = 8

ACCOUNT_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudo.conf",
                 "/etc/doas.conf", "/etc/pam.conf", "/etc/nsswitch.conf", "/etc/ld.so.preload", "/etc/ld.so.cache",
                 "/etc/ld.so.conf", "/etc/login.defs", "/etc/securetty", "/etc/ssh/sshd_config", "/etc/crontab",
                 "/etc/anacrontab")
ACCOUNT_DIRS = ("/etc/sudoers.d", "/etc/pam.d", "/usr/lib/pam.d", "/etc/ld.so.conf.d", "/etc/ssh/sshd_config.d",
                "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
                "/var/spool/cron", "/var/spool/cron/crontabs")
# lo demás que root ejecuta o que decide qué ejecuta (los grupos de integrity), por turnos
RUN_GROUPS = ("systemd", "rc_local", "rc_local_rhel", "shell_init", "shell_init_rhel", "motd", "udev", "kmod_conf",
              "apt_conf", "dnf_conf", "dnf_plugins", "audit_conf", "logrotate", "net_hooks", "initramfs")
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
             "/lib/systemd/system")
PKG_HOOKS = "/var/lib/dpkg/info"
HOOK_ENDS = (".preinst", ".postinst", ".prerm", ".postrm", ".config")
LIB_GLOBS = ("/lib/ld-*.so*", "/lib64/ld-*.so*", "/lib/*/ld-*.so*", "/usr/libexec/sudo/*.so", "/usr/lib/sudo/*.so")
LD_CACHE = "/etc/ld.so.cache"
AUTH_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/openssh",
             "/usr/libexec", "/usr/libexec/openssh", "/usr/libexec/sssd", "/usr/lib/sssd", "/usr/lib/systemd",
             "/lib/systemd", "/usr/lib/polkit-1", "/usr/lib/cockpit", "/usr/lib/gdm3")

ACCOUNT, LIBRARY, RUN = "account", "library", "run"
# donde solo root pone directorios: se abre sin mirar antes si hay un FUSE de un usuario en el camino
ROOTS_OWN = ("/etc/", "/usr/", "/lib", "/bin/", "/sbin/", "/run/systemd/", "/var/lib/dpkg/", "/var/spool/cron/")

_lock = threading.RLock()
_cond = threading.Condition(_lock)
_known: dict[str, dict] = {}       # quién es (ruta, o el objeto cargado) → lo comprobado de su versión
_by_id: dict[tuple, dict] = {}     # (dev, ino) → lo mismo, para quien pregunta con un `stat`
_files: dict[str, dict] = {}       # lo que va por turnos: {path, kind, via: (pid, rango) | None, vias, pids, at, size, round}
_loaded: dict[int, tuple] = {}     # proceso de root → (cuándo nació y cuánto ocupa, lo que tiene cargado)
_programs: dict[str, tuple] = {}   # programa → (su versión, la de ld.so.cache, sus bibliotecas)
_elfs: dict[str, tuple] = {}       # programa o biblioteca → (su versión, lo que pide al cargarse)
_ran: dict[str, set] = {}          # programas ejecutados con las bibliotecas por mirar → sus procesos
_told: dict[str, tuple] = {}       # ruta → el contenido que ya se avisó
_libs_at: dict[str, float] = {}
_asked: list[dict] = []            # avisos ya enviados de los que falta buscar quién entró entre tanto
_when: dict = {}
_admins: set[int] = {0}
_state: dict = {}
_worker: dict = {"thread": None, "gen": 0, "asking": None}
_step: dict = {"name": None, "path": None, "dev": None, "at": None, "limit": STEP_S}   # dónde está el hilo, y desde cuándo
_trapped: list[dict] = []          # los hilos que no han vuelto, y de qué
_mine = threading.local()          # de cada hilo: su número, su sitio para leer, y si lo último que abrió no existe


def _zero() -> None:
    _when.update(sweep=None, turn=None, listed=None, units=None, slow=None, accounts_at=None, accounts=False, sig=None)
    _state.clear()
    _state.update(sweeps=0, bytes=0, last_bytes=0, checks=0, ok=0, memory=0, package=0, disk=0, wait=0, unread=0,
                  silent=0, cleaned=0, account_paths=[], units=[], said={}, late=0, last_ms=None, omitted=0,
                  pending_accounts=[], replaced=0)


_zero()


# ── por dónde va ─────────────────────────────────────────────────────────────
class _Replaced(BaseException):
    """Este hilo volvió de una espera larga y ya hay otro en su lugar: lo suyo termina aquí."""


def _beat(name: str | None = None, path: str | None = None, dev: str | None = None,
          limit: float | None = None) -> None:
    """El hilo propio dice por dónde va; sin argumentos, que avanza. Nunca con `_lock` cogido."""
    gen = getattr(_mine, "gen", None)
    if gen is None:
        return
    if gen != _worker["gen"]:
        raise _Replaced
    if name is not None:
        _step.update(name=name, path=path, dev=dev, limit=limit or STEP_S)
    _step["at"] = time.monotonic()


def _place() -> dict:
    """Por dónde va, para volver a decirlo después de otra cosa."""
    return {k: _step[k] for k in ("name", "path", "dev", "limit")}


def _blocked(name: str, path: str | None = None, dev: str | None = None) -> bool:
    """¿Espera ya un hilo por eso mismo, o por algo del mismo sistema de ficheros de red?"""
    if not _trapped:
        return False
    from arx.modules import fusefence
    with _lock:
        _trapped[:] = [t for t in _trapped if t["thread"].is_alive()]
        held = list(_trapped)
    return any(t["name"] == name or (dev is not None and t["dev"] == dev)
               or (path is not None and t["point"] is not None and fusefence.under(path, t["point"])) for t in held)


# ── leer ─────────────────────────────────────────────────────────────────────
def _count(n: int) -> None:
    _beat()
    _state["bytes"] += n
    _state["last_bytes"] += n


def from_cache(fd: int, limit: int) -> bytes | None:
    """El fichero entero como lo da el núcleo a cualquiera; None si no se puede leer o pasa del tope."""
    parts, off = [], 0
    try:
        while True:
            data = os.pread(fd, pc.CHUNK, off)
            if not data:
                break
            parts.append(data)
            off += len(data)
            if off > limit:
                return None
    except OSError:
        return None
    _count(off)
    return b"".join(parts)


def from_disk(fd: int, size: int) -> bytes | None:
    """El fichero entero, del disco (O_DIRECT); None donde el sistema de ficheros no lo garantiza. pc.DiskError."""
    parts: list[bytes] = []
    return b"".join(parts) if _disk(fd, size, lambda b: parts.append(bytes(b))) else None


def _disk(fd: int, size: int, sink) -> bool:
    def one(data) -> None:
        _beat()   # cada trozo que llega es avanzar: un disco lento no es uno que no contesta
        _aside()
        sink(data)
    _beat()
    read = pc.disk_read(fd, size, one)
    if read is None:
        raise pc.DiskError(errno.EIO, os.strerror(errno.EIO))
    return read


def _disk_sha(fd: int, size: int) -> str | None:
    h = hashlib.sha256()
    return h.hexdigest() if _disk(fd, size, h.update) else None


def _fast(data) -> int | bytes:
    """El resumen de un trozo ya comprobado, para compararlo consigo mismo: con una clave que solo tiene este proceso."""
    return hash(data) if _KEYED else hashlib.blake2b(data, digest_size=16).digest()


_KEYED = sys.hash_info.algorithm.startswith("siphash") and bool(sys.flags.hash_randomization)


def _block(fd: int, i: int) -> memoryview:
    """El trozo `i` como lo da la caché; vale hasta el siguiente. Leer siempre en el mismo sitio cuesta un tercio que
    pedir memoria cada vez."""
    buf = getattr(_mine, "buffer", None)
    if buf is None:
        buf = _mine.buffer = mmap.mmap(-1, BLOCK)
    n = os.preadv(fd, [buf], i * BLOCK)
    _count(n)
    return memoryview(buf)[:n].toreadonly()


def _in_cache(fd: int, size: int) -> list[bool] | None:
    """Qué trozos tienen alguna página en la caché; None si no se puede saber, o si es uno solo y leerlo cuesta menos."""
    if size <= BLOCK:
        return None
    pages, per = pc.resident(fd, size), BLOCK // mmap.PAGESIZE
    if pages is None:
        return None
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)   # que leer un trozo no traiga los de al lado
    except (AttributeError, OSError):
        pass
    return [1 in pages[at:at + per] for at in range(0, len(pages), per)]


def _same_blocks(fd: int, size: int, blocks: list) -> bool | None:
    """¿Es lo que hay ahora en la caché lo comprobado? Solo los trozos con alguna página en ella. None: no se pudo leer."""
    there = _in_cache(fd, size)
    try:
        for i, want in enumerate(blocks):
            _aside()
            if (there is None or there[i]) and _fast(_block(fd, i)) != want:
                return False
    except OSError:
        return None
    return True


def _put_back(fd: int, there: list[bool] | None) -> None:
    """Fuera de la caché los trozos que ha traído la primera lectura: no se quita sitio a lo que usa el servidor, ni hay
    que leerlos en cada vuelta."""
    i = 0
    while there and i < len(there):
        j = i
        while j < len(there) and not there[j]:
            j += 1
        if j > i:
            try:
                os.posix_fadvise(fd, i * BLOCK, (j - i) * BLOCK, os.POSIX_FADV_DONTNEED)
            except (AttributeError, OSError):
                return
        i = j + 1


def _open(item: dict) -> int | None:
    """None si no se pudo; `_mine.missing` dice si es que no existe."""
    from arx.modules import fusefence
    path, dev = item["path"], item.get("dev")
    _mine.missing = False
    if item.get("via"):
        _mine.missing = True
        for pid, rng in item.get("vias") or [item["via"]]:   # el mismo fichero, por cualquiera de los que lo tienen
            if _blocked(f"pid:{pid}", dev=dev):
                _mine.missing = False
                continue
            _beat(f"pid:{pid}", dev=dev)
            fd = fusefence.safe_open(f"/proc/{pid}/map_files/{rng}")
            if fd is not None:
                return fd
            _mine.missing = _mine.missing and fusefence.last_why() == "missing"
        return None
    if _blocked(path, path):
        return None
    _beat(path, path)
    if path.startswith(ROOTS_OWN):
        try:
            return fusefence.quiet(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW |
                                           getattr(os, "O_CLOEXEC", 0)))
        except OSError as e:
            if e.errno != errno.ELOOP:
                _mine.missing = e.errno in (errno.ENOENT, errno.ENOTDIR)
                return None
    fd = fusefence.safe_open(path)   # un enlace, o el directorio de una cuenta: sin esperar al demonio de un FUSE suyo
    _mine.missing = fd is None and fusefence.last_why() == "missing"
    return fd


def _regular(path: str) -> tuple[str, os.stat_result] | None:
    """(la ruta sin enlaces, su stat) si es un fichero normal; con el mismo cuidado que `_open`."""
    from arx.modules import fusefence
    if _blocked(path, path):
        return None
    _beat(path, path)
    try:
        st = os.lstat(path) if path.startswith(ROOTS_OWN) else None
    except (OSError, ValueError):
        return None
    if st is None or stat.S_ISLNK(st.st_mode):
        st = fusefence.safe_stat(path)
    return (os.path.realpath(path), st) if st is not None and stat.S_ISREG(st.st_mode) else None


# ── el juicio ────────────────────────────────────────────────────────────────
def _look(fd: int, small: bool) -> tuple[dict | None, bytes | None, list | None]:
    """(resúmenes, contenido si es de los que se enseñan, resumen de cada trozo si no) de lo que da la caché, en una
    sola lectura."""
    if small:
        data = from_cache(fd, ACCOUNT_MAX)
        if data is None:
            return None, None, None
        view = memoryview(data)
        return ({"sha256": hashlib.sha256(data).hexdigest()}, data,
                [_fast(view[at:at + BLOCK]) for at in range(0, len(data), BLOCK)] if len(data) > BLOCK else None)
    sha, md5, blocks = hashlib.sha256(), hashlib.new("md5", usedforsecurity=False), []
    size = os.fstat(fd).st_size
    if size > pc.MAX_BYTES:
        return None, None, None
    there = _in_cache(fd, size)
    try:
        for i in range((size + BLOCK - 1) // BLOCK):
            _aside()
            data = _block(fd, i)
            sha.update(data)
            md5.update(data)
            blocks.append(_fast(data))
    except OSError:
        return None, None, None
    _put_back(fd, there)
    return {"sha256": sha.hexdigest(), "md5": md5.hexdigest()}, None, blocks


def _keep(key: str, st: os.stat_result, stamp: str | None, sha: str, how: str, blocks: list | None,
          gen=None) -> None:
    now = time.time()
    # escrito hace un instante: quien lo tuviera abierto en memoria (mmap) puede cambiarlo aún con la misma fecha
    rec = {"stamp": stamp, "sha256": sha, "how": how, "good_at": now, "blocks": blocks,
           "fresh": now - st.st_ctime < pc.CHANGED_S, "id": (st.st_dev, st.st_ino)}
    if how == "package":
        from arx.modules import pkgdb
        rec["gen"] = pkgdb.generation() if gen is None else gen
    with _lock:
        old = _known.get(key)
        if old is not None and _by_id.get(old["id"]) is old:
            del _by_id[old["id"]]
        _known[key] = _by_id[rec["id"]] = rec


def _forget(key: str) -> None:
    with _lock:
        rec = _known.pop(key, None)
        if rec is not None and _by_id.get(rec["id"]) is rec:
            del _by_id[rec["id"]]


def _ref(path: str, st: os.stat_result) -> tuple[str | None, set | None] | None:
    """Lo que dice de ese fichero su paquete; None si ahora no hay quien conteste a tiempo."""
    now = time.monotonic()
    if _blocked("owners") or (_when["slow"] is not None and now - _when["slow"] < SLOW_OFF_S):
        return None
    step = _place()
    _beat("owners", limit=ASK_STEP_S)
    out = pc._reference(path, st)
    _beat(**step)
    if time.monotonic() - now > SLOW_S:
        _when["slow"] = time.monotonic()
        return None
    return out


def _still(rec: dict, st: os.stat_result) -> None:
    """Se acaba de leer y es lo comprobado."""
    rec["good_at"] = time.time()
    rec["fresh"] = rec["fresh"] and rec["good_at"] - st.st_ctime < pc.CHANGED_S


def judge(fd: int, key: str, path: str, kind: str) -> dict:
    """{verdict, path, sha256, package, want, clean, lines} de lo que da ahora la caché de ese fichero abierto."""
    st = os.fstat(fd)
    stamp, known, small = statsig.stamp(st), _known.get(key), kind == ACCOUNT and st.st_size <= ACCOUNT_MAX
    same = known is not None and stamp is not None and known["stamp"] == stamp
    out = {"path": path, "kind": kind, "since": known["good_at"] if known else None}
    _state["checks"] += 1
    if same and known["blocks"] is not None:
        fine = _same_blocks(fd, st.st_size, known["blocks"])
        if fine is not False:
            if fine:
                _still(known, st)
            return {**out, "verdict": "ok" if fine else "unread"}
    if not st.st_size:
        if not same:
            _keep(key, st, stamp, hashlib.sha256(b"").hexdigest(), "disk", None)
        return {**out, "verdict": "ok"}
    got, data, blocks = _look(fd, small)
    if got is None:
        return {**out, "verdict": "unread"}
    sha = got["sha256"]
    out["sha256"] = sha
    if known is not None and known["sha256"] == sha:   # lo comprobado, con la misma versión o con otra fecha
        if same and (small or known["blocks"] is not None):
            _still(known, st)
        else:
            _keep(key, st, stamp, sha, known["how"], blocks, known.get("gen"))   # con la base de paquetes de entonces
        return {**out, "verdict": "ok"}
    if not pc._unchanged(fd, st):   # se escribió entre su `stat` y la lectura: lo leído no es de esa versión
        return {**out, "verdict": "wait"}
    ref = _ref(path, st) if kind == LIBRARY else (None, None)
    pkg, want = ref or (None, None)
    out["package"] = pkg
    if want and any(got.get(algo) == value for algo, value in want):
        _keep(key, st, stamp, sha, "package", blocks)
        return {**out, "verdict": "ok"}
    disk_data = None
    try:
        if small:
            disk_data = from_disk(fd, st.st_size)
            disk = hashlib.sha256(disk_data).hexdigest() if disk_data is not None else None
        else:
            disk = _disk_sha(fd, st.st_size)
    except pc.DiskError:   # no se sabe qué hay en el disco, y lo de la caché puede ser la única copia: no se toca
        if not pc._unchanged(fd, st):
            return {**out, "verdict": "wait"}
        if same and not known["fresh"]:   # esto no depende del disco: la misma versión tenía otro contenido
            return {**out, "verdict": "memory", "want": known["sha256"], "clean": False, "kept": True}
        return {**out, "verdict": "unread"}
    if disk is not None and disk != sha:
        # dos lecturas de instantes distintos: solo cuenta si nadie lo está escribiendo
        again = _look(fd, small)[0]
        if stamp is None or again is None or again["sha256"] != sha or not pc._unchanged(fd, st):
            return {**out, "verdict": "wait"}
        # lo que da el disco es lo comprobado: no se pierde nada. Si no, solo si no se perdió ninguna escritura
        if not (same and disk == known["sha256"]) and pc.write_failed(fd, st):
            return {**out, "verdict": "memory", "want": disk, "clean": False, "kept": True, "lost": not same,
                    "lines": changes(path, disk_data, data)}
        pc.evict(fd, st.st_size)
        now = _look(fd, small)[0]
        return {**out, "verdict": "memory", "want": disk, "clean": bool(now) and now["sha256"] == disk,
                "lines": changes(path, disk_data, data)}
    if disk is None and not pc.write_failed(fd, st):   # sin O_DIRECT: fuera de la caché y otra lectura, que si no quedó nada en ella es la del disco
        gone = pc.evict(fd, st.st_size)
        again, there, _b = _look(fd, small)
        if again is None or not pc._unchanged(fd, st):
            return {**out, "verdict": "wait"}
        if again["sha256"] != sha:
            if stamp is None:
                return {**out, "verdict": "wait"}
            return {**out, "verdict": "memory", "want": again["sha256"], "clean": True,
                    "lines": changes(path, there, data)}
        if gone:
            disk = sha
    if same and not known["fresh"]:
        if disk is None:   # no hay con qué comparar, o no sale de la caché: otro contenido y ningún cambio apuntado
            return {**out, "verdict": "memory", "want": known["sha256"], "clean": False}
        _keep(key, st, stamp, sha, "disk", blocks)
        return {**out, "verdict": "silent", "want": known["sha256"]}
    if ref is None or (want and pc._changing(st)):
        return {**out, "verdict": "wait"}
    _keep(key, st, stamp, sha, "disk" if disk is not None else "seen", blocks)
    if not want:
        return {**out, "verdict": "ok"}
    # la primera vez que se mira ya era así: eso lo dicen memint (de lo cargado) y la revisión de cada hora
    return {**out, "verdict": "package" if known is not None else "disk"}


def packaged(st: os.stat_result) -> bool:
    """¿Se comprobó ya que esa versión de ese fichero es la de su paquete? Para memint: no lo lee otra vez."""
    with _lock:
        rec = _by_id.get((st.st_dev, st.st_ino))
    if rec is None or rec["how"] != "package" or rec["stamp"] is None or rec["stamp"] != statsig.stamp(st):
        return False
    from arx.modules import pkgdb
    return rec["gen"] is not None and rec["gen"] == pkgdb.generation()


# ── qué cambia ───────────────────────────────────────────────────────────────
def _rows(data: bytes) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in textlines(data.decode("utf-8", "replace")):
        if line.strip() and not line.startswith("#"):
            out.setdefault(line.partition(":")[0], line.split(":"))
    return out


_FIELDS = {"passwd": {2: "uid", 3: "gid", 5: "home", 6: "shell"}, "group": {2: "gid", 3: "members"},
           "gshadow": {2: "administrators", 3: "members"}, "shadow": {}}
_TABLES = {f"/etc/{name}": name for name in _FIELDS}   # por su ruta: /etc/pam.d/passwd es otra cosa


def _account_changes(name: str, disk: bytes, seen: bytes) -> list[str]:
    old, new, out = _rows(disk), _rows(seen), []
    for who in dict.fromkeys((*old, *new)):
        a, b = old.get(who), new.get(who)
        if a == b:
            continue
        if a is None or b is None:
            ident = f" ({_FIELDS[name][2]} {(a or b)[2]})" if name in ("passwd", "group") and len(a or b) > 2 else ""
            out.append((tr("{name} added", name=who) if a is None else tr("{name} removed", name=who)) + ident)
            continue
        size = max(len(a), len(b))
        a, b = a + [""] * (size - len(a)), b + [""] * (size - len(b))
        for i in range(1, size):
            if a[i] == b[i]:
                continue
            field = _FIELDS[name].get(i)
            if i == 1:   # nunca el valor: es (o puede ser) el resumen de una contraseña
                out.append(tr("{name}: no password needed", name=who) if not b[i]
                           else tr("{name}: another password", name=who))
            elif field:
                out.append(f"{who}: {field} {a[i] or '-'} → {b[i] or '-'}")
            elif name == "shadow":
                out.append(tr("{name}: other password dates", name=who))
            else:
                out.append(tr("{name}: other details", name=who))
    return list(dict.fromkeys(out))


_KEY_RE = re.compile(r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/=]{16,})\s*(.*)$")


def _key_line(line: str) -> str:
    m = _KEY_RE.search(line)
    if not m:
        return line
    try:
        print_ = base64.b64encode(hashlib.sha256(base64.b64decode(m.group(2))).digest()).decode().rstrip("=")
    except ValueError:
        return line
    return " ".join(x for x in (line[:m.start(1)].strip(), m.group(1), f"SHA256:{print_}", m.group(3)) if x)


def changes(path: str, disk: bytes | None, seen: bytes | None) -> list[str]:
    """Qué dice la caché que no dice el disco: de las cuentas, qué campo; de lo demás, las líneas, sin secretos."""
    if disk is None or seen is None:
        return []
    from arx import redact
    if path in _TABLES:
        out = _account_changes(_TABLES[path], disk, seen)
    elif path == LD_CACHE:
        a, b = ld_cache(disk), ld_cache(seen)
        out = [f"{n}: {', '.join(a.get(n) or ['-'])} → {', '.join(b.get(n) or ['-'])}"
               for n in dict.fromkeys((*a, *b)) if a.get(n) != b.get(n)]
    else:
        old, new = (textlines(x.decode("utf-8", "replace")) for x in (disk, seen))
        if os.path.basename(path).startswith("authorized_keys"):
            old, new = [_key_line(x) for x in old], [_key_line(x) for x in new]
        out = [x for x in difflib.unified_diff(old, new, lineterm="", n=0) if not x.startswith(("---", "+++", "@@"))]
    out = ["".join(c if c.isprintable() else "?" for c in redact.scrub(x))[:200] for x in out]
    return out if len(out) <= LINES_MAX else [*out[:LINES_MAX], tr("… ({n} more lines)", n=len(out) - LINES_MAX)]


def _since(at: float | None) -> list[str]:
    """Quién entró o se hizo root desde la última vez que el fichero estaba bien."""
    from arx.modules import users
    at = at if at is not None else time.time() - 86400
    out: list[tuple[float, str]] = []
    for source in (lambda: users.journal_logins(1), users.wtmp_logins):
        try:
            found = source() or {}
        except Exception as _err:  # noqa: BLE001 - sin esa fuente, la otra
            vitals.swallowed("keptcontent._since", _err)
            continue
        for user, rows in found.items():
            for r in rows:
                if r["t"] >= at - 1:
                    out.append((r["t"], tr("{user} logged in from {origin}", user=user, origin=r["origin"])))
        if out:
            break
    return _told_since([*out, *_became_root(at)])


def _became_root(at: float) -> list[tuple[float, str]]:
    """Lo que ya sabe Arx, sin preguntar a nadie."""
    from arx.modules import privwatch
    with privwatch._lock:
        why = list(privwatch._why.values())
    return [(r["at"], tr("{user} became root with {exe}", user=r.get("user") or r["uid"], exe=r.get("exe") or "?"))
            for r in why if r.get("at", 0) >= at - 1 and r.get("uid")]


def _told_since(rows: list[tuple[float, str]]) -> list[str]:
    told = [f"{time.strftime('%H:%M:%S', time.localtime(t))} {what}" for t, what in sorted(rows)]
    return list(dict.fromkeys(told))[-SINCE_MAX:]


def _tell_since() -> None:
    """De lo ya avisado, quién entró entre tanto: el diario y wtmp pueden tardar minutos, y el aviso no los espera."""
    from arx.modules import privwatch
    while True:
        with _lock:
            if not _asked:
                return
            got = _asked.pop(0)
        try:
            who = _since(got["since"])
            if set(who) - set(got["who"]):
                more = finding({**got, "who": who})
                privwatch._push({**more, "fp_key": more["fp_key"] + "|who"})
        except Exception as _err:  # noqa: BLE001 - el aviso ya salió; el siguiente, igual
            vitals.swallowed("keptcontent._tell_since", _err)


def _ask_since() -> None:
    with _lock:
        t = _worker["asking"]
        if not _asked or (t is not None and t.is_alive()):
            return
        t = _worker["asking"] = threading.Thread(target=_tell_since, name="arx-keptcontent-who", daemon=True)
        try:
            t.start()
        except RuntimeError as _err:   # sin hilos libres: con el siguiente barrido
            _worker["asking"] = None
            vitals.swallowed("keptcontent._ask_since", _err)


def finding(got: dict) -> dict:
    path, verdict, kind = got["path"], got["verdict"], got["kind"]
    if verdict == "package":
        return pc.finding(got)
    target = {"path": path, "package": got.get("package"), "sha256": got.get("sha256"), "how": verdict,
              "expected": got.get("want")}
    lost = pc.lost_words(path) if got.get("lost") else None
    if verdict == "silent":
        detail = tr("{path} changed on the disk and the file system recorded no change", path=path)
    else:
        detail = lost[0] if lost else \
            tr("what the kernel gives to whoever reads {path} is not what is on the disk, and the file system "
               "recorded no change", path=path)
        target["cleaned"] = bool(got.get("clean"))
    if got.get("lines"):
        detail += tr(" · what changes: {lines}", lines=" | ".join(got["lines"]))
        target["lines"] = got["lines"]
    if verdict == "memory" and not lost:
        if got.get("clean"):
            detail += tr(" · Arx dropped it from memory and the kernel reads the one on the disk again")
        elif got.get("kept"):
            detail += tr(" · the disk gives errors, and Arx leaves in memory what there is")
        else:
            held = ", ".join(map(str, got.get("held") or []))
            detail += tr(" · it is still in memory because a process has it loaded (pid {pids})", pids=held) if held \
                else tr(" · it is still in memory")
    if kind == ACCOUNT:
        who = got.get("who") or []
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(got["since"])) if got.get("since") else None
        target["since"], target["who"] = when, who
        if who:
            detail += tr(" · since it was last right ({when}): {who}", when=when or "?", who="; ".join(who))
        elif when:
            detail += tr(" · it was last right on {when}", when=when)
        why = tr("this file decides who gets in or who is root, and nobody changes it that way for a good reason. The "
                 "sessions opened meanwhile may not be who they say: end the ones you do not know, update the kernel "
                 "and reboot, and review what they did")
    elif kind == LIBRARY:
        why = tr("root's programs run the code of this file, and nobody changes it that way for a good reason: only a "
                 "kernel bug allows it. Update the kernel, reboot so that no process keeps it loaded, and check the "
                 "file with your package manager")
    else:
        why = tr("root runs this file or what it says, and nobody changes it that way for a good reason: only a kernel "
                 "bug allows it. Update the kernel and reboot, and check what ran as root meanwhile")
    if lost:
        why = lost[1]
    return {"kind": "system_binary_modified", "sev": "crit", "detail": detail, "why": why, "target": target,
            "fp_key": f"system_binary_modified|{path}|memory"}


def _check(key: str, item: dict) -> dict | None:
    """Comprueba uno; None si ya no está. Uno que está y no se pudo abrir es «unread»."""
    path, kind = item["path"], item["kind"]
    fd = _open(item)
    if fd is None:
        if _mine.missing:
            return None
        _state["unread"] += 1
        return {"path": path, "kind": kind, "verdict": "unread"}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        got = judge(fd, key, path, kind)
    finally:
        os.close(fd)
    verdict = got["verdict"]
    _state[verdict] += 1
    if verdict not in ("memory", "silent", "package"):
        if verdict == "ok":
            _told.pop(key, None)
        return got
    if _told.get(key) == (verdict, got.get("sha256")) and not got.get("clean"):
        return got   # ya se dijo de ese mismo contenido
    _told[key] = (verdict, got.get("sha256"))
    _state["cleaned"] += bool(got.get("clean"))
    if verdict == "memory" and not got.get("clean"):
        got["held"] = sorted(item.get("pids") or ())[:5]
    from arx.modules import privwatch
    if kind == ACCOUNT:
        got["who"] = _told_since(_became_root(got["since"] if got["since"] is not None else time.time() - 86400))
    privwatch._push(finding(got))
    if kind == ACCOUNT:   # el aviso, ya; quién entró entre tanto, aparte
        with _lock:
            _asked[:] = [a for a in _asked if a["path"] != path][-ASKED_MAX + 1:] + [got]
    return got


# ── qué se mira ──────────────────────────────────────────────────────────────
def _mtime(path: str) -> int | None:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _list_dir(d: str) -> list[str]:
    try:
        return sorted(e.path for e in os.scandir(d) if not e.name.startswith(".") and not e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def account_paths() -> list[str]:
    """Los ficheros de cuentas y permisos de ahora. Los que no existen también van: que aparezcan es otra versión."""
    from arx.modules import integrity, users
    out = [*ACCOUNT_FILES]
    for d in ACCOUNT_DIRS:
        out += _list_dir(d)
    out += users.sudoers_files() or []
    out += integrity._sshd_conf_files()
    pats = " ".join(v for k, v in integrity._directives(integrity.SSHD_CONFIG) if k == "authorizedkeysfile")
    homes = [{"name": p.pw_name, "uid": p.pw_uid, "home": p.pw_dir} for p in integrity.local_accounts()
             if p.pw_uid in _admins and p.pw_dir not in ("", "/", "/nonexistent")]
    for acc in homes:
        out += users.key_files(acc, {"authorizedkeysfile": pats} if pats else None)
    return list(dict.fromkeys(out))[:ACCOUNTS_MAX]


def _account_sig() -> tuple:
    return (*(_mtime(p) for p in (*ACCOUNT_DIRS, "/etc/passwd", "/etc/sudoers", "/etc/ssh/sshd_config")),
            tuple(sorted(_admins)))


def check_accounts() -> None:
    nested, _mine.accounts = getattr(_mine, "accounts", False), True
    try:
        _check_accounts()
    finally:
        _mine.accounts = nested


def _check_accounts() -> None:
    try:
        sig = _account_sig()
        if (sig != _when["sig"] or not _state["account_paths"]) and not _blocked("accounts"):
            _beat("accounts")
            _state["account_paths"], _when["sig"] = account_paths(), sig
    except Exception as _err:  # noqa: BLE001 - la lista de antes sigue valiendo, y la próxima vez se intenta otra vez
        vitals.swallowed("keptcontent.account_paths", _err)
    pending = []
    for path in _state["account_paths"] or [*ACCOUNT_FILES, *(p for d in ACCOUNT_DIRS for p in _list_dir(d))]:
        try:
            got = _check(path, {"path": path, "kind": ACCOUNT})
            if got is None:
                _forget(path)
            elif got["verdict"] == "wait":   # se estaba escribiendo: otra vez en cuanto se asiente
                _when["accounts"] = True
            if got is not None and got["verdict"] in ("wait", "unread"):
                pending.append(path)
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin comprobar los demás
            pending.append(path)
            vitals.swallowed("keptcontent.check_accounts", _err)
    _state["pending_accounts"] = pending


def _aside() -> None:
    """Entre dos trozos de un fichero largo: las cuentas, si les toca, no esperan a que acabe."""
    if getattr(_mine, "gen", None) is None or getattr(_mine, "accounts", False):
        return
    due, now = _accounts_due(), time.monotonic()
    if due is None or due > now:
        return
    step = _place()
    with _lock:
        _when["accounts"], _when["accounts_at"] = False, now
    check_accounts()
    _beat(**step)


def ld_cache(data: bytes) -> dict[str, list[str]]:
    """{nombre: [rutas]} de un ld.so.cache (el formato de glibc 2.2 en adelante, solo o detrás del antiguo)."""
    magic, out = b"glibc-ld.so.cache1.1", {}
    at = data.find(magic)
    if at < 0 or len(data) < at + 48:
        return out
    count = struct.unpack_from("=I", data, at + 20)[0]
    for i in range(min(count, (len(data) - at - 48) // 24)):
        _flags, k, v = struct.unpack_from("=III", data, at + 48 + 24 * i)
        name, path = (data[at + o:data.find(b"\0", at + o)].decode("utf-8", "replace") for o in (k, v))
        if path not in out.setdefault(name, []):
            out[name].append(path)
    return out


def elf_needs(read) -> tuple[str | None, list[str], list[str]]:
    """(cargador, bibliotecas que pide, directorios donde las busca) de un ELF. ValueError si no lo es."""
    head = read(0, 64)
    if len(head) < 52 or head[:4] != b"\x7fELF" or head[5] != 1:
        raise ValueError("not a little-endian ELF")
    wide = head[4] == 2
    phoff, = struct.unpack_from("<Q", head, 32) if wide else struct.unpack_from("<I", head, 28)
    phsize, phnum = struct.unpack_from("<HH", head, 54 if wide else 42)
    if phsize != (56 if wide else 32) or phnum > 128:
        raise ValueError("unsupported ELF")
    loads, dyn, interp = [], [], None
    for i in range(phnum):
        raw = read(phoff + i * phsize, phsize)
        if len(raw) < phsize:
            raise ValueError("truncated ELF")
        if wide:
            kind, _fl, off, va, _pa, fsz = struct.unpack_from("<IIQQQQ", raw)
        else:
            kind, off, va, _pa, fsz = struct.unpack_from("<IIIII", raw)
        if kind == 1:
            loads.append((va, off, fsz))
        elif kind == 2:
            table = read(off, min(fsz, 1 << 16))
            unit = 16 if wide else 8
            dyn = list(struct.iter_unpack("<qQ" if wide else "<iI", table[:len(table) - len(table) % unit]))
        elif kind == 3:
            interp = read(off, min(fsz, 4096)).split(b"\0")[0].decode("utf-8", "replace")
    strtab = next((v for t, v in dyn if t == 5), None)
    base = next((strtab - va + off for va, off, fsz in loads if strtab is not None and va <= strtab < va + fsz), None)
    if base is None:
        return interp, [], []

    def text(v: int) -> str:
        return read(base + v, 4096).split(b"\0")[0].decode("utf-8", "replace")
    needed, dirs = [], []
    for tag, value in dyn:
        if tag == 0:
            break
        if tag == 1:
            needed.append(text(value))
        elif tag in (15, 29):   # RPATH, RUNPATH
            dirs += [d for d in text(value).split(":") if d]
    return interp, needed, dirs


def _cache_now() -> tuple[str | None, dict[str, list[str]]]:
    try:
        with open(LD_CACHE, "rb") as f:
            stamp = statsig.stamp(os.fstat(f.fileno()))
            if stamp is not None and _state.get("ld_stamp") == stamp:
                return stamp, _state["ld"]
            table = ld_cache(f.read(ACCOUNT_MAX * 4))
    except (OSError, struct.error):
        return None, {}
    _state["ld_stamp"], _state["ld"] = stamp, table
    return stamp, table


def _elf(path: str, stamp) -> tuple[str | None, list[str], list[str]] | None:
    """Lo que pide ese fichero al cargarse; de una versión ya leída, sin abrirlo."""
    hit = _elfs.get(path)
    if hit is not None and stamp is not None and hit[0] == stamp:
        return hit[1]
    fd = _open({"path": path})
    if fd is None:
        _mine.unread = True
        return None
    try:
        out = elf_needs(lambda at, n: os.pread(fd, n, at))
    except (ValueError, struct.error, OverflowError):
        out = None
    except OSError:
        _mine.unread = True
        return None
    finally:
        os.close(fd)
    _elfs[path] = stamp, out
    while len(_elfs) > 4096:
        _elfs.pop(next(iter(_elfs)))
    return out


def needs(*paths: str) -> list[str]:
    """Las bibliotecas que cargan esos programas al arrancar (y las de ellas), y su cargador. Cada una se mira una vez
    aunque la pidan todos."""
    ld_stamp, table = _cache_now()
    todo, mark = [], None
    for path in dict.fromkeys(paths):
        if _blocked(path, path):
            continue
        _beat(path, path)
        st = pc._stat_at(path)
        if st is not None:
            todo.append((path, statsig.stamp(st)))
    if len(paths) == 1 and todo:   # el de un programa suelto se pregunta cada vez que se ejecuta
        mark = todo[0][1], ld_stamp
        hit = _programs.get(paths[0])
        if hit is not None and None not in mark and hit[0] == mark:
            return hit[1]
    found, tried = {}, set()
    _mine.unread = False
    while todo and len(found) < FILES_MAX:
        cur, stamp = todo.pop()
        elf = _elf(cur, stamp)
        if elf is None:
            continue
        interp, names, dirs = elf
        here = os.path.dirname(cur)
        for name in ([interp] if interp else []) + names:
            tries = [name] if name.startswith("/") else \
                [os.path.join(d.replace("${ORIGIN}", here).replace("$ORIGIN", here), name) for d in dirs] + \
                table.get(name, [])
            for lib in tries:
                if lib in tried:
                    continue
                tried.add(lib)
                there = _regular(lib)
                if there is not None and there[0] not in found:
                    found[there[0]] = True
                    todo.append((there[0], statsig.stamp(there[1])))
    if mark is not None and not _mine.unread:   # con algo sin leer puede faltar alguna: no se guarda
        _programs[paths[0]] = mark, list(found)
        while len(_programs) > 1024:
            _programs.pop(next(iter(_programs)))
    return list(found)


def _lets_in(path: str) -> bool:
    """¿Es de los que comprueban quién entra? A esos les toca el turno corto."""
    from arx.modules import memint
    return os.path.basename(path) in memint.AUTH_NAMES


def _ctime(path: str) -> int | None:
    try:
        return os.stat(path).st_ctime_ns
    except OSError:
        return None


def _say_dirs() -> list[str]:
    units = list(dict.fromkeys(os.path.realpath(d) for d in UNIT_DIRS))
    return [*units, *(d for u in units for d in sorted(glob.glob(glob.escape(u) + "/*.d"))),
            *(d for d in ACCOUNT_DIRS if "cron" in d)]


def loaded(pid: int) -> dict[str, dict]:
    """Lo que ese proceso tiene cargado como código, de sus ficheros: {quién es: {path, kind, via, pids, round}}."""
    from arx.modules import containers, fusefence, memint, proctable
    out: dict[str, dict] = {}
    if _blocked(f"pid:{pid}"):
        return out
    _beat(f"pid:{pid}")
    try:
        maps = memint.mappings(pid)
        root = fusefence.proc_stat(f"/proc/{pid}/root")
        host = os.stat("/")
    except (OSError, ValueError):
        return out
    exe = proctable.exe_link(pid)
    other = (root.st_dev, root.st_ino) != (host.st_dev, host.st_ino)
    layered = other and bool(containers._root_overlay(pid))
    for m in maps:
        if m.key is None or "x" not in m.perms or not m.path.startswith("/"):
            continue
        gone = m.path.endswith(" (deleted)")
        path = m.path.removesuffix(" (deleted)")
        turn = PROGRAMS_S if m.path == exe and not _lets_in(path) else ROUND_S
        if other or gone:
            via, dev = (pid, f"{m.lo:x}-{m.hi:x}"), str(m.key[0])
            key = f"{m.key[0]}:{m.key[1]}|{path}"
            if key in out or _blocked(f"pid:{pid}", dev=dev):
                continue
            _beat(f"pid:{pid}", dev=dev)
            try:   # en overlay, el mismo fichero de la imagen tiene en cada contenedor otro dispositivo y una sola
                # caché: se lee una vez. Donde cada contenedor tiene su copia (btrfs, devicemapper), cada una la suya
                st = fusefence.proc_stat(f"/proc/{pid}/map_files/{via[1]}")
                key = f"{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}|{path}"
                key, size = key if layered else f"{st.st_dev}:{key}", st.st_size
            except OSError:
                size = 0
            out.setdefault(key, {"path": path, "kind": LIBRARY, "via": via, "dev": dev, "pids": {pid}, "round": turn,
                                 "size": size})
        else:
            out.setdefault(path, {"path": path, "kind": LIBRARY, "via": None, "pids": {pid}, "round": turn})
    return out


_EXEC_RE = re.compile(r"^\s*Exec\w+\s*=\s*[-@:+!|]*(\S.*)$")
_WORD_RE = re.compile(r"(?:^|[\s\"'=;&|(])(/[\w./+@-]+)")


def _words(path: str, unit: bool) -> list[str]:
    fd = _open({"path": path})
    if fd is None:
        return []
    try:
        with os.fdopen(fd, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        return []
    out = []
    for line in textlines(text):
        if unit:
            m = _EXEC_RE.match(line)
            line = m.group(1) if m else ""
        elif line.lstrip().startswith("#"):
            continue
        out += _WORD_RE.findall(line)
    return out


def run_paths() -> list[str]:
    """Lo que systemd, cron y los paquetes ejecutan como root, y los ficheros que lo dicen."""
    from arx.modules import integrity
    dirs = _say_dirs()
    said_at = {d: _ctime(d) for d in dirs}   # antes de leer: lo que cambie mientras tanto se ve en el barrido siguiente
    groups = integrity.groups()
    units = [p for d in UNIT_DIRS for p in _list_dir(d) if p.endswith(".service")]
    units += [p for d in dirs if d.endswith(".d") and "/systemd/" in d for p in _list_dir(d) if p.endswith(".conf")]
    said = [p for g in RUN_GROUPS for p in groups.get(g) or ()]
    hooks = [p for p in _list_dir(PKG_HOOKS) if p.endswith(HOOK_ENDS)]
    says = list(dict.fromkeys(os.path.realpath(u) for u in (*units, *(groups.get("systemd") or ()))))
    crons = [p for d in ACCOUNT_DIRS if "cron" in d for p in _list_dir(d)] + ["/etc/crontab", "/etc/anacrontab"]
    said_at.update({p: _ctime(p) for p in (*says, *crons)})
    programs = [w for p in says for w in _words(p, True)] + [w for p in crons for w in _words(p, False)]
    _state["saying"] = said_at
    out: dict[str, None] = {}
    said_there = {*units, *said}
    for p in dict.fromkeys((*units, *said, *programs)):
        there = _regular(p)
        if there is None:
            continue
        real, st = there
        if real.startswith(("/proc/", "/sys/", "/dev/", "/run/user/")):
            continue
        # de lo que nombra una orden, lo que se ejecuta: no los registros ni los datos que se le pasan
        if p in said_there or st.st_mode & 0o111 or _starts(real, b"#!"):
            out[real] = None
    return [*out, *hooks]


def _starts(path: str, magic: bytes) -> bool:
    fd = _open({"path": path})
    if fd is None:
        return False
    try:
        return os.pread(fd, len(magic), 0) == magic
    except OSError:
        return False
    finally:
        os.close(fd)


def _units_changed() -> bool:
    """¿Hay una unidad o una tarea nueva o distinta desde la última lista?"""
    if _blocked("units"):
        return False
    _beat("units")
    return any(_ctime(p) != at for p, at in _state["said"].items())


def _units(now: float) -> None:
    """Lo que root ejecuta aunque ahora no esté en marcha. La lista de antes vale hasta que esta esté entera."""
    from arx.modules import integrity, kcover, memint
    if _blocked("units"):
        return
    _beat("units")
    paths = run_paths()
    doors = [t[0] for d in AUTH_DIRS for name in memint.AUTH_NAMES
             if (t := _regular(f"{d}/{name}")) is not None]
    programs = [p for p in paths if not p.startswith(PKG_HOOKS) and _starts(p, b"\x7fELF")]
    elfs = {*programs, *doors}
    rows = [(p, LIBRARY if p in elfs else RUN,
             PROGRAMS_S if (p in elfs or p.startswith(PKG_HOOKS)) and not _lets_in(p) else ROUND_S)
            for p in dict.fromkeys((*doors, *paths))]
    privileged = [p for p in kcover.privileged_paths(_state.get("sets") or {}) if p.startswith("/")]
    _beat("units")
    _, table = _cache_now()
    nss = [p for name, ps in table.items() if name.startswith("libnss_") for p in ps]
    pam = integrity._pam_modules()
    fixed = [*pam, *integrity._pam_modules_local(pam), *nss, *(p for g in LIB_GLOBS for p in glob.glob(g))]
    libs = {os.path.realpath(p) for p in fixed}
    libs.update(needs(*doors, *programs, *privileged, *sorted(libs)))
    # en este orden entran en la lista si no caben todos: lo que deja entrar y sus bibliotecas, delante
    _state["units"] = [*(x for x in rows if x[2] == ROUND_S), *((p, LIBRARY, ROUND_S) for p in sorted(libs)),
                       *(x for x in rows if x[2] != ROUND_S)]
    _state["said"], _when["units"] = _state.get("saying") or {}, now


def refresh(now: float) -> None:
    """La lista de lo que va por turnos."""
    from arx.modules import fusefence, proctable
    want: dict[str, dict] = {}
    again = _when["units"] is None or now - _when["units"] >= UNITS_S
    first = not _files
    if again or _units_changed():   # una unidad nueva no cambia lo que tienen cargado los procesos
        try:
            _units(now)
        except Exception as _err:  # noqa: BLE001 - con la lista de antes; en el barrido siguiente se intenta otra vez
            _when["listed"] = None
            vitals.swallowed("keptcontent._units", _err)
    for path, kind, turn in _state["units"]:
        have = want.setdefault(path, {"path": path, "kind": kind, "via": None, "pids": set(), "round": turn})
        have["round"] = min(have["round"], turn)
    alive = set(proctable.pids())
    for pid in [p for p in _loaded if again or p not in alive]:
        del _loaded[pid]
    for pid in sorted(alive):
        try:
            if os.stat(f"/proc/{pid}").st_uid != 0:
                continue
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
                fields = f.read().rpartition(")")[2].split()
            size = fields[19], fields[20]   # cuándo nació y su memoria virtual: cargar algo la cambia
        except (OSError, IndexError):
            continue
        if size[1] == "0":   # un hilo del núcleo
            continue
        if _loaded.get(pid, (None,))[0] != size:
            _loaded[pid] = None if _trapped else size, loaded(pid)   # con algo sin contestar puede faltar: no se guarda
        for key, item in _loaded[pid][1].items():
            have = want.get(key)
            if have is None:
                want[key] = {**item, "pids": {pid}, "vias": [item["via"]] if item["via"] else []}
            else:
                have["pids"].add(pid)
                have["round"] = min(have["round"], item["round"])
                if item["via"] and len(have["vias"]) < VIAS_MAX:
                    have["vias"].append(item["via"])
    accounts = set(_state["account_paths"])
    keys = [k for k in want if k not in accounts]
    sizes: dict[str, int] = {}
    for key in keys[:FILES_MAX]:   # sin `_lock`: un disco puede tardar
        item, old = want[key], _files.get(key)
        if old is not None:
            sizes[key] = old["size"]
        elif item["via"]:
            sizes[key] = item.get("size", 0)
        elif not _blocked(key, key):
            _beat(key, key)
            try:
                sizes[key] = (os.stat(key) if key.startswith(ROOTS_OWN) else fusefence.proc_stat(key)).st_size
            except OSError:
                continue
    with _lock:
        _state["omitted"] = max(0, len(keys) - FILES_MAX)
        for key in [k for k in _files if k not in sizes]:
            _files.pop(key)
            _told.pop(key, None)
        for key, size in sizes.items():
            item, old = want[key], _files.get(key)
            # lo que aparece después se lee en el acto; lo del principio se reparte en su vuelta
            born = old["born"] if old else now if first else now - item["round"]
            _files[key] = {**item, "at": old["at"] if old else None, "born": born, "size": size,
                           **({k: old[k] for k in ("again", "tries") if k in old} if old else {})}
        # de lo que ya no está en ninguna lista no se guarda nada
        for key in [k for k in _known if k not in _files and k not in accounts]:
            _forget(key)


# ── los turnos ───────────────────────────────────────────────────────────────
def _batch(now: float, gap: float) -> list[str]:
    """Los que tocan en este barrido, por orden de vencimiento y cada turno por su cuenta. Lo que muchos vencen a la vez
    (los leyó una racha de programas) se adelanta: de cada tramo de la cola, la parte que cabe en el tiempo que le queda.
    Y como el próximo barrido puede tardar GAP_S aunque este haya venido seguido, lo que vencería antes se lee ya."""
    ahead, turns, out, all_used = max(gap, GAP_S), {}, [], 0
    kept = SWEEP_BYTES // 4   # cuatro grupos: aunque los otros no quepan, cada uno avanza
    with _lock:
        for key, f in _files.items():
            again = f.get("again")
            if again is not None and again > now + GAP_S / 3:   # no se pudo comprobar hace poco
                continue
            due = (f["born"] if f["at"] is None else f["at"]) + f["round"]
            group = f["round"], f["via"] is not None   # y los de los contenedores no retrasan los del equipo
            turns.setdefault(group, []).append((due if again is None else min(due, now), key))
        plan = []
        for _group, order in sorted(turns.items()):   # primero lo que menos puede esperar
            order.sort()
            need, total = 0.0, 0
            for due, key in order:
                total += _files[key]["size"] + FILE_COST
                left = due - now - ahead
                need = max(need, total if left <= 0 else total * gap / (left + gap))
            plan.append((need, order))
        for i, (need, order) in enumerate(plan):
            used, room = 0, SWEEP_BYTES - all_used - sum(min(n, kept) for n, _o in plan[i + 1:])
            for _due, key in order:
                f = _files[key]
                cost = f["size"] + FILE_COST
                # uno grande entra si la mayor parte cabe; si no, espera a que le toque más (al vencer, `need` lo cubre)
                if used >= room or (used + cost / 2 > need and (f["at"] is not None or all_used >= FIRST_BYTES)):
                    break
                out.append(key)
                used += cost
                all_used += cost
    return out


def _owners(items: list[dict]) -> None:
    """De qué paquete es cada uno de los que no se conocen, en una sola pregunta."""
    from arx.modules import pkgdb
    paths = [i["path"] for i in items if i["kind"] == LIBRARY and not i["via"] and i["path"] not in _known]
    if paths and not _blocked("owners") and (_when["slow"] is None or time.monotonic() - _when["slow"] >= SLOW_OFF_S):
        _beat("owners", limit=ASK_STEP_S)
        try:
            pkgdb.owners(paths)
        except Exception as _err:  # noqa: BLE001 - sin respuesta ahora, cada uno preguntará por el suyo
            vitals.swallowed("keptcontent._owners", _err)


def _turn(keys: list[str], busy) -> list[str]:
    """Comprueba esos; devuelve los que quedan si hay algo más urgente (`busy`)."""
    _owners([_files[k] for k in keys if k in _files])
    done = False
    for i, key in enumerate(keys):
        if done and busy():   # al menos uno por llamada: con ejecuciones sin parar, también se avanza
            return keys[i:]
        item = _files.get(key)
        if item is None:
            continue
        done, got = True, {"verdict": "unread"}
        try:
            got = _check(key, item)
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin comprobar los demás
            vitals.swallowed("keptcontent._turn", _err)
        now = time.monotonic()
        if got is None and item["via"]:   # ya no lo tiene cargado ninguno de esos; si otro sí, vuelve con la lista
            with _lock:
                _files.pop(key, None)
                for pid, _rng in item.get("vias") or [item["via"]]:
                    _loaded.pop(pid, None)
        elif got is not None and got["verdict"] in ("wait", "unread"):   # sin comprobar: no cuenta como su turno
            item["tries"] = item.get("tries", 0) + 1
            item["again"] = now + min(RETRY_S * 2 ** (min(item["tries"], 9) - 1), RETRY_MAX_S)
        else:
            item["at"] = now
            item.pop("again", None)
            item.pop("tries", None)
            rec = _known.get(key)
            if rec is not None and rec["blocks"] is not None:
                item["size"] = len(rec["blocks"]) * BLOCK
    return []


def _ran_libs(now: float, busy) -> None:
    """Las bibliotecas de los programas que dan poderes que se acaban de ejecutar."""
    with _lock:
        programs = {p: set(pids) for p, pids in _ran.items()}
        _ran.clear()
    done = False
    for i, (program, pids) in enumerate(programs.items()):
        items = {p: {"path": p, "kind": LIBRARY, "via": None, "pids": set()} for p in needs(program)}
        for pid in pids:
            for key, item in loaded(pid).items():
                items.setdefault(key, item)["pids"].add(pid)
        items.pop(program, None)
        for key, item in items.items():
            if done and busy():
                with _lock:
                    _when["libs"] = None
                    for p in list(programs)[i:]:
                        _ran.setdefault(p, set()).update(programs[p])
                return
            last = _libs_at.get(key)
            if last is not None and now - last < LIBS_AGAIN_S:
                continue
            _libs_at[key], done, got = now, True, None
            try:
                got = _check(key, item)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("keptcontent._ran_libs", _err)
            turn = _files.get(key)
            if turn is not None and got is not None and got["verdict"] not in ("wait", "unread"):
                turn["at"] = now
                turn.pop("again", None)
                turn.pop("tries", None)
    for key in [k for k, at in _libs_at.items() if now - at > LIBS_AGAIN_S * 6]:
        del _libs_at[key]


def ran(path: str, runs: list[dict]) -> None:
    """De privcontent: se ejecutó ese programa, que da poderes, y ya se comprobó."""
    with _cond:
        _when["accounts"] = True
        if len(_ran) < 256:
            pids = _ran.setdefault(path, set())
            if len(pids) < 16:
                pids.update(r["pid"] for r in runs[-4:])
        _cond.notify_all()


def _accounts_due() -> float | None:
    if not _when["accounts"]:
        return None
    return 0.0 if _when["accounts_at"] is None else _when["accounts_at"] + AGAIN_S


def _libs_due() -> float | None:
    if not _ran:
        return None
    return 0.0 if _when.get("libs") is None else _when["libs"] + LIBS_AGAIN_S


def next_due() -> float | None:
    """Cuándo hay algo que hacer (reloj monótono); None si nada."""
    with _lock:
        if _when["sweep"] is not None or _when.get("left"):
            return 0.0
        return min((t for t in (_accounts_due(), _libs_due()) if t is not None), default=None)


def work(busy=lambda: False) -> None:
    """Lo que toque ahora; `busy`: si hay algo más urgente, de cada cosa una."""
    try:
        _work(busy)
    except Exception as _err:  # noqa: BLE001 - lo siguiente no se para por esto
        vitals.swallowed("keptcontent.work", _err)
        with _lock:
            _when["left"] = []
            _ran.clear()


def _work(busy) -> None:
    now = time.monotonic()
    with _lock:
        swept, _when["sweep"] = _when["sweep"], None
        due = _accounts_due()
        accounts = swept is not None or (due is not None and due <= now)
        if accounts:
            _when["accounts"], _when["accounts_at"] = False, now
        due = _libs_due()
        libs = due is not None and due <= now
        if libs:
            _when["libs"] = now
    if swept is not None:
        _state["sweeps"] += 1
        _state["last_bytes"] = 0
        _state["cpu0"] = time.thread_time()
    if accounts:
        check_accounts()
    if libs:
        _ran_libs(now, busy)
    left = _when.get("left") or []
    if swept is not None:
        if _when["listed"] is None or now - _when["listed"] >= LIST_S or _units_changed():
            _when["listed"] = now
            refresh(now)
        gap = 0.0 if _when["turn"] is None else now - _when["turn"]   # el primero empieza la vuelta: lo mínimo
        _when["turn"] = now
        left = list(dict.fromkeys((*left, *_batch(now, gap))))
    _when["left"] = _turn(left, busy) if left else []
    if swept is not None:
        _state["last_ms"] = round((time.thread_time() - _state["cpu0"]) * 1e3, 3)
        _state["cpu_ms"] = round(_state.get("cpu_ms", 0) + _state["last_ms"], 3)


def _loop(gen: int) -> None:
    _mine.gen = gen
    while gen == _worker["gen"]:
        try:
            with _cond:
                while gen == _worker["gen"]:
                    due, now = next_due(), time.monotonic()
                    if due is not None and due <= now:
                        _step.update(name=None, path=None, dev=None, limit=STEP_S, at=now)
                        break
                    _step["at"] = None   # sin nada que hacer
                    _cond.wait(None if due is None else due - now)
            work(pc._urgent)
            _ask_since()
            if pc._urgent():   # los programas que se están ejecutando, delante
                time.sleep(0.05)
        except _Replaced:
            return
        except Exception as _err:  # noqa: BLE001 - se cuenta, y sigue
            vitals.swallowed("keptcontent._loop", _err)
            time.sleep(1.0)


def wake() -> None:
    """Que trabaje el hilo. Si lleva demasiado en una sola lectura, otro toma su lugar y deja aparte eso mismo."""
    from arx.modules import fusefence
    with _cond:
        t, at = _worker["thread"], _step["at"]
        alive = t is not None and t.is_alive()
        stuck = alive and at is not None and time.monotonic() - at > _step["limit"]
        seen = dict(_step)
    where = fusefence.mount_for(seen["path"]) if stuck and seen["path"] else None
    with _cond:
        _trapped[:] = [x for x in _trapped if x["thread"].is_alive()]
        if stuck and _step == seen and len(_trapped) < TRAPPED_MAX:
            _trapped.append({"thread": t, "name": seen["name"], "dev": seen["dev"],
                             "point": where["point"] if fusefence.markable(where) else None})
            _state["replaced"] += 1
            alive = False
        if not alive:
            _worker["gen"] += 1
            _step.update(name=None, path=None, dev=None, limit=STEP_S, at=time.monotonic())
            t = _worker["thread"] = threading.Thread(target=_loop, args=(_worker["gen"],), name="arx-keptcontent",
                                                     daemon=True)
            try:
                t.start()
            except RuntimeError as _err:   # sin hilos libres: con el siguiente barrido
                _worker["thread"], _step["at"] = None, None
                vitals.swallowed("keptcontent.wake", _err)
        _cond.notify_all()


def sweep(sets: dict | None = None, now: float | None = None, admins=None) -> list[dict]:
    """Desde el barrido del guardián: encarga la vuelta de este barrido. Los hallazgos llegan por privwatch."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return []
    if admins is None:
        from arx.modules import kcover
        admins = kcover._state.get("admins")
    with _lock:
        if admins:
            _admins.clear()
            _admins.update({0, *admins})
        _state["sets"] = sets or {}
        if _when["sweep"] is not None:
            _state["late"] += 1   # el anterior aún no ha empezado
        _when["sweep"] = time.monotonic() if now is None else now
    wake()
    return []


def status() -> dict:
    with _lock:
        now = time.monotonic()
        ages = [f["at"] for f in _files.values()]

        def oldest(slow: bool) -> float:
            return round(max((now - f["at"] for f in _files.values() if f["at"] is not None
                              and (f["round"] > ROUND_S) is slow), default=0.0), 1)
        t, at = _worker["thread"], _step["at"]
        return {**{k: _state.get(k) for k in ("sweeps", "bytes", "last_bytes", "checks", "ok", "memory", "package", "disk",
                                              "wait", "unread", "silent", "cleaned", "late", "last_ms", "cpu_ms", "omitted",
                                              "replaced")},
                "pending": sum("again" in f for f in _files.values()) + len(_state["pending_accounts"]),
                "waiting_for": sorted({t["point"] or t["name"] or "?" for t in _trapped if t["thread"].is_alive()}),
                # con todos los huecos ocupados no hay otro hilo que siga: hasta que conteste algo, no se comprueba nada
                "stalled": t is not None and t.is_alive() and at is not None and now - at > _step["limit"]
                and sum(x["thread"].is_alive() for x in _trapped) >= TRAPPED_MAX,
                "accounts": len(_state["account_paths"]), "files": len(_files),
                "size": sum(f["size"] for f in _files.values()), "unseen": sum(a is None for a in ages),
                "oldest_s": oldest(False), "oldest_program_s": oldest(True)}


def reset() -> None:
    """Para las pruebas: todo a cero."""
    with _lock:
        for kept in (_known, _by_id, _files, _loaded, _programs, _elfs, _ran, _told, _libs_at, _asked, _trapped, _when):
            kept.clear()
        _admins.clear()
        _admins.add(0)
        _zero()

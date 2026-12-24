"""Arx · opwrites: lo que escribe una persona de Arx con la ventana de su cuenta abierta (revisión 0.1.2, B101).

Un servicio que ejecuta un script escrito hace unos minutos que ningún paquete instaló se para y se queda sin red
(execwatch.fresh_unowned_script). Lo que despliega una persona de Arx no se para si lo escribió con la ventana de su
cuenta abierta (`arx protect unlock`, o la que abre el permiso de quitar Arx) y desde la misma sesión que la abrió.

Quién lo escribió lo dice el kernel, en el momento de abrirlo. Mientras hay una ventana de cuenta abierta, el gate
(arx-gate) recibe un evento de permiso (FAN_OPEN_PERM) por cada apertura en las carpetas de los scripts de los servicios
(las de sus programas y scripts en ExecStart y su WorkingDirectory, y /usr/local/bin y /usr/local/sbin). Con el proceso
retenido en esa apertura, lee su loginuid y su sesión de auditoría (/proc/<pid>/loginuid y /sessionid, con un pidfd
que asegura que siguen siendo de ese proceso) y la apertura que está pidiendo (/proc/<pid>/syscall y la ruta que nombra:
para escribirlo entero, en ese mismo inodo: con O_TRUNC, creat, o un fichero vacío al abrirlo). Si es la sesión que
abrió la ventana, ese inodo queda pendiente de su cierre y se marca para ver cualquier otra escritura en él
(FAN_CLOSE_WRITE y FAN_MODIFY).

El cierre tras escribir de ese mismo proceso lo confirma si nadie más lo tiene abierto para escribir (una lease de
lectura del kernel, que solo se concede así) y nadie más escribió en él entretanto: se guarda su contenido (sha256 y
tamaño) por (dispositivo, inodo), una vez leída la cola de eventos hasta ese momento. Un temporal renombrado encima
(rsync, `sed -i`, un `install`) conserva el inodo y su contenido: cuenta igual. Otro inodo no. Lo confirmado sigue
marcado mientras cuenta: una escritura de cualquier otro proceso lo anula, aunque el contenido vuelva a ser el mismo.

Cuando un servicio va a ejecutar un script recién escrito, el guardián pregunta al gate por ese inodo (el gate contesta
con su cola leída y atendida hasta ese momento) y lee el contenido que hay ahora: cuenta como de esa cuenta si es el
mismo inodo, con el mismo contenido. Sin ventana, otra sesión, una ventana ya cerrada, otro contenido u otro inodo: se
para como siempre. Las ventanas se miden con el reloj desde el arranque.
"""
from __future__ import annotations

import collections
import errno
import fcntl
import hashlib
import os
import re
import select
import stat as statmod
import threading
import time

KEEP_S = 900 + 60       # lo confirmado cuenta lo que dura «recién escrito» (execwatch.FRESH_SCRIPT_S) y un margen
AUTHORED_MAX = 256       # cada inodo confirmado lleva su marca (un descriptor en el gate) mientras cuenta
PENDING_MAX = 256
HASH_MAX_BYTES = 8 * 1024 * 1024   # un script; lo que pase de aquí no es un script que lea un intérprete
OPEN_BUDGET_S = 0.05    # lo que puede retener el gate una apertura para anotarla; pasado, se permite sin anotarla
CANDIDATE_WAIT_S = 0.5  # una pregunta por un inodo recién cerrado espera a que el gate haya leído su cola hasta ahí
NOT_SESSION_TTL_S = 2.0   # un proceso que no es la sesión de ninguna ventana no se vuelve a leer en este tiempo
QUIET_S = 5.0           # tras quitar las marcas, lo que aún quede en la cola es de ellas
VERDICT_TTL_S = 2.0     # el guardián recuerda la respuesta por inodo y estado (dev, ino, tamaño, mtime, ctime)
DIRS_EVERY_S = 120      # las carpetas de los scripts de los servicios se releen como mucho cada tanto
DIRS_MAX = 256
UNSET = 4294967295      # loginuid y sessionid sin asignar (un proceso que no viene de un inicio de sesión)

FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_ONLYDIR = 0x1, 0x2, 0x8
FAN_OPEN_PERM, FAN_CLOSE_WRITE, FAN_EVENT_ON_CHILD = 0x00010000, 0x00000008, 0x08000000
FAN_MODIFY = 0x00000002
INODE_MASK = FAN_CLOSE_WRITE | FAN_MODIFY   # lo pendiente y lo confirmado: cualquier escritura de otro lo anula
DIR_MASK = FAN_OPEN_PERM | FAN_EVENT_ON_CHILD
F_SETLEASE = getattr(fcntl, "F_SETLEASE", 1024)
O_ACCMODE, O_TRUNC = 0o3, 0o1000

# ── las carpetas de los scripts de los servicios ─────────────────────────────
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system")
ALWAYS_DIRS = ("/usr/local/bin", "/usr/local/sbin")
_EXEC_LINE = re.compile(r"^[ \t]*(Exec[A-Za-z]+|WorkingDirectory)[ \t]*=[ \t]*(.+?)[ \t]*$", re.M)
# lo de los paquetes y del sistema (lo instala un gestor de paquetes: nunca es «recién escrito sin dueño»), lo
# escribible (/tmp y compañía: un script ahí se trata siempre aparte) y lo de Arx y de systemd
_SYSTEM_TOPS = ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libx32", "/usr/libexec",
                "/usr/share", "/usr/include", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/proc",
                "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/log", "/var/cache", "/var/spool", "/etc/systemd",
                "/usr/local/lib/systemd", "/etc/arx", "/var/lib/arx", "/snap", "/nix")
# carpetas con mucho movimiento propio: ninguna lleva los scripts de un servicio en su primer nivel
_BUSY = frozenset({"/", "/etc", "/usr", "/usr/local", "/var", "/var/lib", "/home", "/mnt", "/media", "/srv", "/opt"})
_dirs_cache: list = [0.0, []]


def _system_path(d: str) -> bool:
    return d in _BUSY or any(d == t or d.startswith(t + "/") for t in _SYSTEM_TOPS)


def _unit_texts(roots=UNIT_DIRS, limit: int = 4096):
    n = 0
    for root in roots:
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            path = os.path.join(root, name)
            files = []
            if name.endswith(".service"):
                files = [path]
            elif name.endswith(".service.d"):
                try:
                    files = [os.path.join(path, c) for c in sorted(os.listdir(path)) if c.endswith(".conf")]
                except OSError:
                    files = []
            for f in files:
                n += 1
                if n > limit:
                    return
                try:
                    with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                        yield fh.read(65536)
                except OSError:
                    continue


def script_dirs(now: float | None = None, roots=UNIT_DIRS, always=ALWAYS_DIRS) -> list[str]:
    """Las carpetas donde viven los scripts de los servicios del administrador: la de cada ruta absoluta de sus líneas
    Exec* y su WorkingDirectory (unidades de /etc, /run y /usr/local), y /usr/local/bin y /usr/local/sbin. Sin las del
    sistema ni las de paquetes."""
    now = time.monotonic() if now is None else now
    if roots is UNIT_DIRS and _dirs_cache[0] and 0 <= now - _dirs_cache[0] < DIRS_EVERY_S:
        return list(_dirs_cache[1])
    found: list[str] = []
    seen: set[str] = set()

    def add(d: str) -> None:
        try:
            real = os.path.realpath(d)
        except (OSError, ValueError):
            return
        if real in seen or len(found) >= DIRS_MAX or _system_path(real) or not os.path.isdir(real):
            return
        seen.add(real)
        found.append(real)

    for d in always:
        add(d)
    for text in _unit_texts(roots):
        for m in _EXEC_LINE.finditer(text):
            for tok in m.group(2).split():
                tok = tok.strip("'\"").lstrip("@-:+!|")
                if not tok.startswith("/") or "%" in tok or "$" in tok:
                    continue
                tok = os.path.normpath(tok)
                add(tok if m.group(1) == "WorkingDirectory" or os.path.isdir(tok) else os.path.dirname(tok))
    if roots is UNIT_DIRS:
        _dirs_cache[:] = [now, list(found)]
    return found


# ── quién abre, y para qué ───────────────────────────────────────────────────
def audit_ids(pid: int, proc: str = "/proc") -> tuple[int, int] | None:
    """(loginuid, sesión de auditoría) de un proceso, del kernel; None si no viene de un inicio de sesión (sin asignar,
    4294967295, o negativo) o no se puede leer."""
    out = []
    for name in ("loginuid", "sessionid"):
        try:
            with open(f"{proc}/{int(pid)}/{name}", "rb") as f:
                v = int(f.read(32).strip() or b"-1")
        except (OSError, ValueError):
            return None
        if v < 0 or v >= UNSET:
            return None
        out.append(v)
    return out[0], out[1]


# nr → (tipo, índice del dirfd o None, índice de la ruta, índice de los flags o None) de las llamadas que abren por ruta
_OPEN_CALLS = {
    "x86_64": {2: ("open", None, 0, 1), 257: ("open", 0, 1, 2), 85: ("creat", None, 0, None)},
    "aarch64": {56: ("open", 0, 1, 2)},
    "riscv64": {56: ("open", 0, 1, 2)},
}
AT_FDCWD_U32 = 0xFFFFFF9C


def _calls() -> dict:
    return _OPEN_CALLS.get(os.uname().machine, {})


RUNNING = "running"
SETTLE_S = 0.004        # = gate.INTENT_SETTLE_S: quien abre aún no duerme en la espera del permiso (otro núcleo)


def _syscall(path: str):
    """[nr, a0…a5] de la llamada en la que duerme el hilo; RUNNING si no duerme en una (aún, o ya no); None si no se
    puede leer."""
    try:
        with open(path, "rb") as f:
            parts = f.read(512).split()
    except OSError:
        return None
    if len(parts) < 7:
        return RUNNING
    try:
        return [int(parts[0])] + [int(p, 16) for p in parts[1:7]]
    except ValueError:
        return None


def _mem_string(pid: int, tid: int, addr: int, proc: str) -> str | None:
    try:
        fd = os.open(f"{proc}/{pid}/task/{tid}/mem", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        data = os.pread(fd, 4096, addr)
    except (OSError, OverflowError, ValueError):
        return None
    finally:
        os.close(fd)
    end = data.find(b"\0")
    if end <= 0:
        return None
    return os.fsdecode(data[:end])


def _resolves_to(pid: int, dirfd: int | None, name: str, key: tuple[int, int], proc: str) -> bool:
    d32 = None if dirfd is None else dirfd & 0xFFFFFFFF   # el kernel lee el dirfd como int
    if name.startswith("/") or d32 is None or d32 == AT_FDCWD_U32:
        start = f"{proc}/{pid}/cwd"
    elif d32 < 1 << 31:
        start = f"{proc}/{pid}/fd/{d32}"
    else:
        return False
    # como lo resuelve él: sus enlaces absolutos empiezan en su raíz, no en la de Arx
    from arx.modules import safepath
    got = safepath.stat_as(f"{proc}/{pid}/root", name, start)
    return got is not None and (got[0].st_dev, got[0].st_ino) == key


def open_mode(pid: int, key: tuple[int, int], proc: str = "/proc", calls: dict | None = None,
              settle_s: float = SETTLE_S) -> str | None:
    """mode_of de la apertura que el proceso, retenido, está pidiendo sobre ese inodo; None si no se puede saber con
    exactitud (ningún hilo, o más de uno, abriendo ese
    mismo inodo, o una llamada que no nombra una ruta)."""
    calls = _calls() if calls is None else calls
    if not calls:
        return None
    deadline = time.monotonic() + settle_s
    while True:
        modes, running = _open_modes(pid, key, proc, calls)
        if modes or not running or time.monotonic() >= deadline:
            return modes[0] if modes is not None and len(modes) == 1 else None
        time.sleep(0.0002)


def _open_modes(pid: int, key: tuple[int, int], proc: str, calls: dict) -> tuple[list[str] | None, bool]:
    """(los modos de los hilos que abren ese inodo, ¿algún hilo aún no duerme en su llamada?)."""
    try:
        tids = os.listdir(f"{proc}/{pid}/task")
    except OSError:
        return None, False
    if len(tids) > 64:
        return None, False
    modes, running = [], False
    for tid in tids:
        sc = _syscall(f"{proc}/{pid}/task/{tid}/syscall")
        if sc is RUNNING:
            running = True
            continue
        if sc is None or sc[0] not in calls:
            continue
        kind, dir_i, path_i, flags_i = calls[sc[0]]
        name = _mem_string(pid, int(tid), sc[1 + path_i], proc)
        if not name or not _resolves_to(pid, sc[1 + dir_i] if dir_i is not None else None, name, key, proc):
            continue
        modes.append(mode_of(kind, sc[1 + flags_i] if flags_i is not None else 0))
    return modes, running


def mode_of(kind: str, flags: int) -> str:
    """«replace»: la apertura deja el contenido entero en manos de quien abre (creat, o para escribir con O_TRUNC);
    «write»: para escribir sin vaciarlo (añadir, escribir en el sitio, touch); «read»."""
    if kind == "creat" or ((flags & O_ACCMODE) in (1, 2) and flags & O_TRUNC):
        return "replace"
    return "write" if (flags & O_ACCMODE) in (1, 2) else "read"


def fd_cap() -> int:
    """Cuántos inodos puede tener marcados el gate: PENDING_MAX + AUTHORED_MAX, y nunca más de lo que deja su
    RLIMIT_NOFILE con margen (LimitNOFILE de arx-gate.service) para lo demás."""
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, OSError, ValueError):
        soft = 1024
    if soft == getattr(__import__("resource"), "RLIM_INFINITY", -1) or soft < 0:
        soft = 1 << 20
    return max(0, min(PENDING_MAX + AUTHORED_MAX, soft - 256))


def boot_now() -> float:
    """El reloj de las ventanas: desde el arranque, sin saltos de la hora del sistema (CLOCK_BOOTTIME)."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.clock_gettime(clock) if clock is not None else time.monotonic()


def plainly_reading(pid: int, proc: str = "/proc", calls: dict | None = None) -> bool:
    """El hilo principal está en una apertura solo para leer: no queda nada pendiente (lo que solo puede evitar que algo
    cuente, nunca hacer que cuente), sin leer más."""
    calls = _calls() if calls is None else calls
    sc = _syscall(f"{proc}/{pid}/syscall")
    if not isinstance(sc, list) or sc[0] not in calls:
        return False
    kind, _dir_i, _path_i, flags_i = calls[sc[0]]
    if kind != "open" or flags_i is None:
        return False
    flags = sc[1 + flags_i]
    return (flags & O_ACCMODE) == 0 and not flags & O_TRUNC


def _pidfd(pid: int) -> int | None:
    """Un pidfd del proceso (lo que se lea de /proc después es suyo si sigue ahí al terminar); -1 si este kernel no los
    tiene (el proceso sigue retenido por el kernel en la apertura); None si ya no existe."""
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        return -1
    try:
        return opener(pid)
    except OSError as e:
        return -1 if e.errno in (errno.ENOSYS, errno.EPERM) else None


def _still_there(pidfd: int) -> bool:
    if pidfd < 0:
        return True
    import signal
    try:
        signal.pidfd_send_signal(pidfd, 0)
        return True
    except (OSError, AttributeError):
        return False
    finally:
        os.close(pidfd)


def _lease(fd: int, on: bool) -> bool:
    """Una lease de lectura sobre el fichero (o quitarla). El kernel solo la concede si nadie lo tiene abierto para
    escribir; mientras está puesta, quien lo abra para escribir espera a que se quite."""
    try:
        fcntl.fcntl(fd, F_SETLEASE, fcntl.F_RDLCK if on else fcntl.F_UNLCK)
        return True
    except OSError:
        return False


def _snapshot(efd: int, size: int) -> tuple[str, int] | None:
    """(sha256, tamaño) del contenido, leído del descriptor del evento con una lease de lectura puesta: nadie lo tiene
    abierto para escribir mientras se lee. None si no se concede o no se puede leer entero."""
    if size > HASH_MAX_BYTES or not _lease(efd, True):
        return None
    try:
        h, off = hashlib.sha256(), 0
        while True:
            chunk = os.pread(efd, 1 << 20, off)
            if not chunk:
                break
            h.update(chunk)
            off += len(chunk)
            if off > HASH_MAX_BYTES:
                return None
        return h.hexdigest(), off
    except OSError:
        return None
    finally:
        _lease(efd, False)


class Tracker:
    """En el gate: quién escribe en las carpetas de los scripts de los servicios mientras hay una ventana de cuenta
    abierta. Lo llama el bucle del gate (las aperturas, con el proceso retenido, y los cierres tras escribir) y la
    autoprotección (al abrirse o cerrarse una ventana, y al preguntar el guardián por un inodo)."""

    def __init__(self, fd: int, libc, own_pid: int | None = None):
        self.fd, self.libc = fd, libc
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.keeper = None
        self.lock = threading.Lock()
        self.marked: list[str] = []                       # carpetas marcadas (mientras hay una ventana abierta)
        self.pending: dict[tuple[int, int, int], dict] = {}   # (pid, dev, ino) → quién lo abrió para escribir
        self.inode_fds: dict[tuple[int, int], int] = {}   # (dev, ino) marcado en su cierre → descriptor para quitarlo
        self.candidates: dict[tuple[int, int], dict] = {}   # cerrado y leído; falta leer la cola hasta ese momento
        self.authored: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → lo confirmado
        self.not_session: dict[int, float] = {}   # pid → cuándo se vio que no es la sesión de ninguna ventana abierta
        self.unmarked_at = 0.0
        self.busy = False          # el bucle del gate tiene eventos leídos sin atender
        self.counts = collections.Counter()
        self.failed: list[str] = []         # carpetas que no se pudieron tratar, con su motivo

    # las ventanas, de la autoprotección (mismo proceso)
    def windows(self, now: float) -> list[dict]:
        """Las abiertas ahora, por su reloj desde el arranque (b_since, b_until) si lo traen."""
        ws = list(getattr(self.keeper, "windows", None) or []) if self.keeper is not None else []
        nb = boot_now()
        return [w for w in ws if isinstance(w, dict) and (
            w["b_since"] <= nb < w["b_until"] if isinstance(w.get("b_until"), (int, float))
            and isinstance(w.get("b_since"), (int, float)) else w.get("since", 0) <= now < w.get("until", 0))]

    def _window_of(self, ident, now: float) -> dict | None:
        return next((w for w in self.windows(now) if (w.get("loginuid"), w.get("ses")) == tuple(ident)), None)

    def active(self) -> bool:
        return bool(self.marked or self.inode_fds)

    def recent(self) -> bool:
        """Con marcas, o quitadas hace nada: un evento puede venir de ellas."""
        return self.active() or time.monotonic() - self.unmarked_at < QUIET_S

    # marcas
    def sync(self, now: float | None = None) -> None:
        """Con una ventana de cuenta abierta, las carpetas marcadas; sin ninguna, sin marcas y sin nada pendiente. Y lo
        confirmado caduca a los KEEP_S."""
        now = time.time() if now is None else now
        open_now = bool(self.windows(now))
        dirs = script_dirs() if open_now else []   # fuera del cerrojo: lee las unidades
        self.not_session = {}   # una ventana nueva (o cerrada): nadie queda descartado de antes
        with self.lock:
            if open_now:
                for d in dirs:
                    if d not in self.marked and self._mark_dir(FAN_MARK_ADD, d):
                        self.marked.append(d)
            else:
                for d in self.marked:
                    self._mark_dir(FAN_MARK_REMOVE, d)
                if self.marked:
                    self.unmarked_at = time.monotonic()
                self.marked = []
                for pk in list(self.pending):
                    self._drop_pending(pk)
            for key in [k for k, r in self.authored.items() if not 0 <= now - r["at"] <= KEEP_S]:
                self.authored.pop(key, None)
                self._unmark_inode(key)

    def _mark_dir(self, how: int, d: str) -> bool:
        """La ruta, en los bytes del sistema de ficheros. Una que falla, sea por lo que sea, no para las demás: se cuenta
        y sale en el estado del gate."""
        try:
            return self.libc.fanotify_mark(self.fd, how | FAN_MARK_ONLYDIR, DIR_MASK, -100, os.fsencode(d)) == 0
        except Exception as _err:  # noqa: BLE001
            from arx.modules import vitals
            vitals.swallowed("opwrites.Tracker._mark_dir", _err)
            self.counts["path_errors"] += 1
            line = f"{d}: {type(_err).__name__}"
            if len(self.failed) < 20 and line not in self.failed:
                self.failed.append(line)
            return False

    def _mark_inode(self, efd: int, key: tuple[int, int]) -> bool:
        if key in self.inode_fds:
            return True
        if len(self.inode_fds) >= fd_cap():   # los descriptores del gate, acotados por su límite real
            return False
        try:
            fd2 = os.dup(efd)
        except OSError:
            return False
        if self.libc.fanotify_mark(self.fd, FAN_MARK_ADD, INODE_MASK, fd2, None) != 0:
            os.close(fd2)
            return False
        self.inode_fds[key] = fd2
        return True

    def _unmark_inode(self, key: tuple[int, int]) -> None:
        if any(k[1:] == key for k in self.pending) or key in self.candidates or key in self.authored:
            return   # revisión global (B101-2): lo confirmado sigue vigilado mientras cuenta
        fd2 = self.inode_fds.pop(key, None)
        if fd2 is not None:
            self.libc.fanotify_mark(self.fd, FAN_MARK_REMOVE, INODE_MASK, fd2, None)
            os.close(fd2)

    def _drop_pending(self, pk: tuple[int, int, int]) -> None:
        self.pending.pop(pk, None)
        self._unmark_inode(pk[1:])

    def _taint(self, key: tuple[int, int]) -> None:
        """Otro proceso escribió en ese inodo: nada de lo pendiente ni de lo confirmado en él cuenta, aunque el contenido
        vuelva a ser el de antes."""
        for pk in [k for k in self.pending if k[1:] == key]:
            self.pending.pop(pk, None)
        self.candidates.pop(key, None)
        self.authored.pop(key, None)
        self._unmark_inode(key)
        self.counts["tainted"] += 1

    def clear(self) -> None:
        """La cola de eventos se desbordó: lo que no se vio no se sabe. Nada pendiente ni confirmado."""
        with self.lock:
            self.pending.clear()
            self.candidates.clear()
            self.authored.clear()
            self.busy = False
            for key in list(self.inode_fds):
                self._unmark_inode(key)
            self.counts["cleared"] += 1

    # eventos (el bucle del gate)
    def on_open(self, efd: int, pid: int, now: float | None = None, proc: str = "/proc", st=None) -> None:
        """Una apertura en una carpeta marcada, con el proceso retenido. Quien llama contesta «permitir» siempre."""
        t0 = time.monotonic()
        now = time.time() if now is None else now
        if pid == self.own_pid:
            return
        seen = self.not_session.get(pid)
        if seen is not None and 0 <= t0 - seen < NOT_SESSION_TTL_S:
            return   # solo se recuerda lo que NO autoriza: nunca se da por buena una sesión sin leerla
        st = os.fstat(efd) if st is None else st
        if not statmod.S_ISREG(st.st_mode):
            return
        ident = audit_ids(pid, proc)
        if ident is None or self._window_of(ident, now) is None:
            if len(self.not_session) >= 4096:
                self.not_session = {}
            self.not_session[pid] = t0
            return
        if plainly_reading(pid, proc):
            return
        key = (st.st_dev, st.st_ino)
        pidfd = _pidfd(pid)
        if pidfd is None:
            return
        mode, again = None, None
        try:
            again = audit_ids(pid, proc)
            if time.monotonic() - t0 <= OPEN_BUDGET_S:
                mode = open_mode(pid, key, proc)
        finally:
            alive = _still_there(pidfd)
        win = self._window_of(ident, now)
        # revisión global (B101-1): solo una apertura que deja el contenido entero en manos de la sesión (O_TRUNC,
        # creat, o un fichero vacío al abrirlo); abrir para añadir o escribir en el sitio confirmaría lo que ya había
        whole = mode == "replace" or (mode == "write" and st.st_size == 0)
        if not alive or again != ident or not whole or win is None or time.monotonic() - t0 > OPEN_BUDGET_S:
            return
        with self.lock:
            pk = (pid, *key)
            if pk in self.pending:   # el mismo proceso lo abre dos veces para escribir: no se sabe cuál cierra cuándo
                self.pending[pk]["contested"] = True
                return
            newly = key not in self.inode_fds
            if len(self.pending) >= PENDING_MAX or not self._mark_inode(efd, key):
                self.counts["pending_skipped"] += 1
                return
            if mode != "replace":   # R2: vacío también con la marca ya puesta (nadie escribió entre medias sin verse)
                try:
                    empty = os.fstat(efd).st_size == 0
                except OSError:
                    empty = False
                if not empty:
                    if newly:
                        self._unmark_inode(key)
                    self.counts["pending_skipped"] += 1
                    return
            self.pending[pk] = {"account": win["account"], "loginuid": ident[0], "ses": ident[1],
                                "since": win["since"], "opened": now, "contested": False}
            self.counts["pending"] += 1

    def on_close(self, efd: int, pid: int, now: float | None = None, mask: int = FAN_CLOSE_WRITE) -> None:
        """Un cierre tras escribir (o una escritura, FAN_MODIFY) de un inodo marcado."""
        now = time.time() if now is None else now
        with self.lock:
            if not self.inode_fds:
                return
            try:
                st = os.fstat(efd)
            except OSError:
                return
            key = (st.st_dev, st.st_ino)
            if key not in self.inode_fds:
                return
            if not mask & FAN_CLOSE_WRITE:   # una escritura: de quien lo abrió en la sesión, sigue; de otro, lo anula
                if (pid, *key) not in self.pending:
                    self._taint(key)
                return
            p = self.pending.pop((pid, *key), None)
            if p is None:
                self._taint(key)
                return
            win = self._window_of((p["loginuid"], p["ses"]), now)
            snap = None
            if not p["contested"] and win is not None:
                snap = _snapshot(efd, st.st_size)
            if snap is None:
                self.counts["not_confirmed"] += 1
                self.authored.pop(key, None)   # escrito otra vez y sin confirmar: lo de antes ya no es lo que hay
                self._unmark_inode(key)
                return
            self.candidates[key] = {"account": win["account"], "loginuid": p["loginuid"], "ses": p["ses"],
                                    "since": p["since"], "at": now, "sha256": snap[0], "size": snap[1],
                                    "t": time.monotonic()}

    def drained(self, before: float | None = None) -> None:
        """La cola de eventos se leyó hasta vaciarla después de cerrarse lo candidato: todo cierre anterior ya se
        vio. Con `before`, solo lo candidato desde antes de esa lectura (monotonic)."""
        with self.lock:
            for key, rec in list(self.candidates.items()):
                if before is not None and rec["t"] >= before:
                    continue
                self.candidates.pop(key, None)
                rec.pop("t", None)
                self.authored.pop(key, None)
                self.authored[key] = rec
                while len(self.authored) > AUTHORED_MAX:
                    old, _rec = self.authored.popitem(last=False)
                    self._unmark_inode(old)
                self.counts["authored"] += 1

    # la pregunta del guardián (hilo de la autoprotección)
    def lookup(self, dev, ino, now: float | None = None) -> dict | None:
        if not isinstance(dev, int) or not isinstance(ino, int):
            return None
        key = (dev, ino)
        deadline = time.monotonic() + CANDIDATE_WAIT_S
        now = time.time() if now is None else now
        while True:
            # revisión global (B101-2): se contesta con la cola del gate leída y atendida hasta ahora (una escritura de
            # otro en ese inodo, justo antes del exec, ya lo anuló); si no da tiempo, no cuenta
            while key in self.candidates or not self.settled():
                if time.monotonic() >= deadline:
                    return None
                time.sleep(0.002)
            with self.lock:
                rec = self.authored.get(key)
                if rec is None or not 0 <= now - rec["at"] <= KEEP_S:
                    return None
                # R1: una escritura por un mapeo compartido no da eventos hasta soltarlo. Una lease de lectura sobre el
                # inodo solo se concede si nadie lo tiene abierto para escribir (ni mapeado con escritura): si no se
                # concede, no cuenta y queda anulado
                fd2 = self.inode_fds.get(key)
                if fd2 is None or not _lease(fd2, True):
                    self.counts["writer_open"] += 1
                    self._void(key)
                    return None
                try:
                    # N1: con la lease puesta, otra vez la cola: un cierre encolado justo antes de concederse (el núcleo
                    # encola el cierre y después deja de contarlo como abierto para escribir) ya se habrá atendido
                    if self.settled():
                        return dict(rec)
                finally:
                    _lease(fd2, False)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.002)

    def _void(self, key: tuple[int, int]) -> None:
        """Lo confirmado de ese inodo deja de contar. Si la propia sesión de la ventana lo tiene abierto (lo está
        reescribiendo), lo pendiente sigue: su cierre ya exige la lease (N2); si no, se anula todo."""
        if any(k[1:] == key for k in self.pending):
            self.authored.pop(key, None)
            self.counts["voided"] += 1
        else:
            self._taint(key)

    def settled(self) -> bool:
        """¿Todo lo que el núcleo encoló hasta ahora está leído y atendido? La cola vacía y, después, ningún lote a
        medias (el bucle marca `busy` antes de leer y lo quita al acabar el lote)."""
        try:
            pending_events = self.fd >= 0 and bool(select.select([self.fd], [], [], 0)[0])
        except (OSError, ValueError):
            pending_events = False
        return not pending_events and not self.busy

    def status(self) -> dict:
        with self.lock:
            return {"dirs": len(self.marked), "pending": len(self.pending), "authored": len(self.authored),
                    **dict(self.counts)}


# ── en el guardián ───────────────────────────────────────────────────────────
_vlock = threading.Lock()
_verdicts: dict[tuple, tuple[float, dict | None]] = {}


def _ask(dev: int, ino: int) -> dict | None:
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "authored", "dev": dev, "ino": ino}) or {}
    except Exception as _err:  # noqa: BLE001
        from arx.modules import vitals
        vitals.swallowed("opwrites._ask", _err)
        return None
    rec = r.get("authored")
    if isinstance(rec, dict) and isinstance(rec.get("account"), str) and rec["account"] \
            and isinstance(rec.get("sha256"), str) and isinstance(rec.get("size"), int) \
            and all(isinstance(rec.get(k), int) for k in ("loginuid", "ses")) \
            and all(isinstance(rec.get(k), (int, float)) for k in ("since", "at")):
        return rec
    return None


def _content(path: str) -> dict | None:
    from arx.modules import fsworker
    h = fsworker.file_hash(path, limit=HASH_MAX_BYTES)
    if not h or h.get("too_big") or not isinstance(h.get("st"), dict):
        return None
    return h


def authorized(path: str, root: str = "", now: float | None = None) -> dict | None:
    """Si el fichero que hay en `path` (visto desde `root`) es el inodo que escribió una sesión de Arx con la ventana de
    su cuenta abierta, con el mismo contenido que dejó al cerrarlo: {account, loginuid, ses, since, at, dev, ino}."""
    now = time.time() if now is None else now
    try:
        st = os.stat(f"{root}{path}")
    except (OSError, ValueError):
        return None
    if not statmod.S_ISREG(st.st_mode):
        return None
    vkey = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    with _vlock:
        hit = _verdicts.get(vkey)
    if hit and 0 <= now - hit[0] < VERDICT_TTL_S:
        return dict(hit[1]) if hit[1] else None
    verdict = None
    rec = _ask(st.st_dev, st.st_ino)
    if rec is not None and rec["size"] == st.st_size:
        h = _content(f"{root}{path}")
        if h and (h["st"].get("dev"), h["st"].get("ino")) == (st.st_dev, st.st_ino) \
                and h.get("hex") == rec["sha256"] and h.get("size") == rec["size"]:
            verdict = {k: rec[k] for k in ("account", "loginuid", "ses", "since", "at")}
            verdict.update(dev=st.st_dev, ino=st.st_ino)
    with _vlock:
        if len(_verdicts) > 1024:
            _verdicts.clear()
        _verdicts[vkey] = (now, verdict)
    return dict(verdict) if verdict else None


def clear() -> None:
    with _vlock:
        _verdicts.clear()


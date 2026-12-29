"""Arx · filewatch — quién abre los ficheros que valen oro (F18.4/B59).

Desde 0.1.0 el guardián NUNCA retiene una apertura. Con `FAN_OPEN_PERM` en este proceso, un guardián congelado
(SIGSTOP, o ahogado por su tope de CPU) dejaba esperando cada `sudo`, cada inicio de sesión y cada conexión SSH (leen
/etc/shadow, /etc/sudoers y las llaves de host): VM locales, 2026-12-08, sudo colgado hasta que systemd lo mató.

Ahora la identidad fuerte `(pid, nacimiento)` la captura `arx-gate` (gate.py), un proceso aparte, sin tope de CPU,
con un vigía de 2 s y WatchdogSec=10 s: lo peor que puede pasar es que una apertura sensible espere 10 s. El guardián
lee lo capturado de gate_files.jsonl. Si el gate no está, el guardián usa NOTIFICACIÓN (`FAN_OPEN`): nada espera
nunca a Arx; de un lector que termina antes de leer su aviso solo queda lo que aún diga /proc.

`PERMISSION = True` (solo pruebas) recupera el modo de permiso dentro del guardián.
"""
from __future__ import annotations

import collections
import ctypes
import os
import select
import stat
import struct
import threading
import time

from arx.modules import evcursor, fanfd
from arx.statelock import serialized

FAN_CLASS_CONTENT, FAN_CLOEXEC, FAN_NONBLOCK = 0x4, 0x1, 0x2
FAN_CLASS_NOTIF = 0x0
FAN_OPEN_PERM = 0x00010000
FAN_OPEN = 0x00000020
PERMISSION = False  # ver el docstring: el guardián no retiene aperturas; la identidad fuerte la captura arx-gate
FAN_Q_OVERFLOW = 0x00004000
FAN_ALLOW = 0x01
FANOTIFY_METADATA_VERSION = 3
FAN_MARK_ADD = 0x1
AT_FDCWD = -100
MARK_EVERY_S = 600
POLL_MS = 500
WATCHDOG_STALL_S = 5
MAX_EVENTS = 4000
SENSITIVE = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/ssh_host_*_key", "/root/.ssh/id_*",
             "/home/*/.ssh/id_*", "/root/.aws/credentials", "/home/*/.aws/credentials", "/root/.kube/config",
             "/home/*/.kube/config", "/root/.docker/config.json", "/home/*/.docker/config.json", "/etc/ssl/private/*",
             "/root/.gnupg/private-keys-v1.d/*", "/home/*/.gnupg/private-keys-v1.d/*", "/home/*/.bitcoin/wallet.dat",
             "/home/*/.ethereum/keystore/*")

_events: collections.deque = collections.deque(maxlen=MAX_EVENTS)
_pending: collections.deque = collections.deque(maxlen=MAX_EVENTS)  # identidad mínima; se atribuye fuera del listener
_state = {"running": False, "mode": "off", "fd": -1, "marks": [], "failed": [],
          "overflow": 0, "late": 0, "errors": 0, "responses": 0, "last_progress": 0.0}
_lock = threading.Lock()
_EVENT = struct.Struct("=IBBHQii")  # fanotify_event_metadata
_RESPONSE = struct.Struct("=iI")    # fanotify_response


def sensitive_files() -> list[str]:
    """Los que hay ahora. Varios están en la casa de una cuenta: se buscan con fsworker, que no entra en lo que sirva el
    sistema de ficheros de un usuario y contesta en un plazo."""
    return [p for p in matching(SENSITIVE, "filewatch.sensitive_files") if not p.endswith(".pub")]


def matching(patterns, where: str, kind=stat.S_ISREG) -> list[str]:
    """Lo que casa con esos patrones y es de ese tipo (ficheros, o carpetas): primero lo de root, porque quien no lo
    puede vigilar todo corta por el final. Si hay demasiado, queda dicho en el estado de Arx (vitals)."""
    from arx.modules import fsworker, vitals
    out: dict[str, bool] = {}
    for pattern in patterns:
        hits = fsworker.glob_all(pattern)
        for p in hits or ():
            st = fsworker.stat(p) or {}
            if kind(st.get("mode") or 0):
                out[p] = bool(st.get("uid"))
        if fsworker.was_cut(hits) and hits is not None:
            vitals.counted(where, OverflowError(f"{pattern}: {len(hits)}+"))
    return sorted(out, key=lambda p: (out[p], p))


def parse(data: bytes) -> list[tuple[int, int, int]]:
    """(máscara, fd, pid) de cada evento de un bloque leído de fanotify."""
    out, off = [], 0
    while off + _EVENT.size <= len(data):
        length, version, _, metadata_len, mask, fd, pid = _EVENT.unpack_from(data, off)
        if (version != FANOTIFY_METADATA_VERSION or metadata_len < _EVENT.size or length < metadata_len
                or off + length > len(data)):
            break
        out.append((mask, fd, pid))
        off += length
    return out


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    return libc


def _mark(libc, fd: int) -> None:
    marked, failed = [], []
    for path in sensitive_files():  # un fichero reescrito (passwd) es otro inodo: se vuelve a marcar
        ctypes.set_errno(0)
        rc = libc.fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN_PERM if PERMISSION else FAN_OPEN, AT_FDCWD,
                                os.fsencode(path))
        if rc == 0:
            marked.append(path)
        else:
            failed.append({"path": path, "errno": ctypes.get_errno()})
    if _state["running"] and _state["fd"] == fd:
        _state["marks"], _state["failed"] = marked, failed


def _record(pid: int, start: int, path: str, root: str) -> dict | None:
    from arx.modules import execwatch
    if pid == os.getpid() or not path or not isinstance(start, int):
        return None
    ev = execwatch.describe(pid, root)  # solo procesos de un servicio; las sesiones no cuentan
    if ev and ev.get("start") != start:
        ev = None  # el pid cambió de proceso entre el permiso y describe()
    if not ev:
        # el lector efímero ya murió: solo el exec con el MISMO nacimiento puede nombrarlo
        ev = execwatch.recent_exec(pid, start)
    if not ev:
        return None
    ev["file"] = path
    _events.append(ev)
    return ev


def _respond(fd: int, efd: int) -> bool:
    failed = False
    with _lock:
        if not _state["running"] or _state["fd"] != fd:
            _state["late"] += 1
            return False
        try:
            ok = os.write(fd, _RESPONSE.pack(efd, FAN_ALLOW)) == _RESPONSE.size
        except OSError:
            ok = False
        if ok:
            _state["responses"] += 1
        else:
            _state["late"] += 1
            failed = True
    if failed:
        _close(fd)
    return ok


def _permission(fd: int, efd: int, pid: int, path: str, start: int | None, root: str) -> None:
    """Solo memoria antes de FAN_ALLOW: describe()/recent_exec() esperan al bucle del guardián."""
    if isinstance(start, int):
        _pending.append((pid, start, path, root))
    try:
        _respond(fd, efd)
    finally:
        try:
            os.close(efd)
        except OSError:
            pass


def _event(fd: int, efd: int, pid: int, root: str) -> None:
    """Todo lo necesario para la atribución se captura antes de responder FAN_ALLOW."""
    try:
        path = os.readlink(f"/proc/self/fd/{efd}")
    except OSError:
        path = ""
    from arx.modules import execwatch
    st = execwatch._stat(pid)
    start = st[1] if st else None
    _permission(fd, efd, pid, path, start, root)


def _notified(efd: int, pid: int, root: str) -> None:
    """Notificación: nada espera. La identidad se lee ya; si el proceso terminó, la atribución lo dirá (o no)."""
    try:
        path = os.readlink(f"/proc/self/fd/{efd}")
    except OSError:
        path = ""
    finally:
        try:
            os.close(efd)
        except OSError:
            pass
    from arx.modules import execwatch
    st = execwatch._stat(pid)
    if st and path:
        _pending.append((pid, st[1], path, root))
    _state["responses"] += 1


def _close(fd: int) -> None:
    with _lock:
        if _state["fd"] != fd:
            return
        # Invalida antes de entrar al kernel: ningún write nuevo usará este fd, y un close lento
        # no deja al listener esperando el mutex que necesita para liberar otros permisos.
        _state.update(running=False, fd=-1, mode="degraded")
    # el kernel contesta cualquier apertura que estuviera esperando; el número sigue ocupado hasta que el lector
    # salga, para que no lea los permisos de otro grupo que lo reciba (fanfd)
    fanfd.retire(fd)


def _watchdog(fd: int) -> None:
    while _state["running"] and _state["fd"] == fd:
        if time.monotonic() - _state["last_progress"] > WATCHDOG_STALL_S:
            _state["mode"] = "degraded"
            _close(fd)
            return
        time.sleep(0.5)


def _listen(libc, fd: int, root: str, ready: threading.Event) -> None:
    try:
        # Marcar activa permisos de inmediato: nunca se hace antes de tener listener y watchdog.
        _mark(libc, fd)
        if not _state["marks"] or not _state["running"] or _state["fd"] != fd:
            return
        _state["mode"] = "partial" if _state["failed"] else "full"
        _state["last_progress"] = time.monotonic()
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        marked_at = time.monotonic()
        ready.set()
        while _state["running"] and _state["fd"] == fd:
            _state["last_progress"] = time.monotonic()
            try:
                ready_events = poll.poll(POLL_MS)
            except OSError:
                if not _state["running"]:
                    break
                _state["errors"] += 1
                time.sleep(0.1)
                continue
            _state["last_progress"] = time.monotonic()
            if time.monotonic() - marked_at > MARK_EVERY_S:
                _mark(libc, fd)
                marked_at = time.monotonic()
            if not ready_events:
                continue
            if not _state["running"] or _state["fd"] != fd:
                break  # parado mientras esperaba: lo que haya en ese número ya no es nuestro
            try:
                data, _emptied = fanfd.read(fd)
            except BlockingIOError:
                continue  # poll puede quedar desactualizado al drenar o cerrar desde otro hilo
            except OSError:
                if not _state["running"]:
                    break
                _state["errors"] += 1
                time.sleep(0.1)
                continue
            for mask, efd, pid in parse(data):
                if mask & FAN_Q_OVERFLOW:
                    _state["overflow"] += 1
                if efd < 0:
                    continue
                if mask & FAN_OPEN_PERM:
                    _event(fd, efd, pid, root)
                elif mask & FAN_OPEN:
                    _notified(efd, pid, root)
                else:
                    try:
                        os.close(efd)
                    except OSError:
                        pass
    finally:
        ready.set()
        _close(fd)
        fanfd.release(fd)  # solo el lector libera el número, cuando ya no va a leerlo


GATE_WORD_S = 5.0


_gate_word: dict = {"at": None, "mode": None}


def gate_word() -> str | None:
    """Qué hace arx-gate con las aperturas sensibles, dicho por él en su socket: «full», «partial», «off», «unavailable», o ""
    si contesta sin decirlo. None si no contesta. En un mismo barrido se le pregunta una vez."""
    from arx.modules import selfprotect
    now = time.monotonic()
    if _gate_word["at"] is None or not 0 <= now - _gate_word["at"] < GATE_WORD_S:
        st = selfprotect.gate_status(2.0)
        opens = st.get("opens") if isinstance(st, dict) else None
        _gate_word.update(at=now, mode=None if not isinstance(st, dict) else
                          str(opens.get("mode") or "") if isinstance(opens, dict) else "")
    return _gate_word["mode"]


def gate_active() -> bool:
    """¿Captura arx-gate las aperturas sensibles (con permiso, fuera de este proceso)? Solo si lo dice él; si no, las mira
    también el guardián."""
    return gate_word() in ("full", "partial")


def refresh() -> str:
    """Cada barrido: si arx-gate se encarga, este proceso no abre su grupo; si el gate desaparece, se abre el de
    notificación; si vuelve, se cierra. Devuelve el modo."""
    if gate_active():
        if _state["running"]:
            stop()
        _state["mode"] = "gate"
        return "gate"
    if _state["mode"] in ("gate", "off", "degraded", "unavailable") and not _state["running"]:
        start(delegate=False)
    return _state["mode"]


def start(delegate: bool = True) -> bool:
    if delegate and gate_active():
        _state["mode"] = "gate"
        return True
    if _state["running"]:
        return True
    for key in ("marks", "failed"):
        _state[key] = []
    for key in ("overflow", "late", "errors", "responses"):
        _state[key] = 0
    try:
        libc = _libc()
        fd = libc.fanotify_init((FAN_CLASS_CONTENT if PERMISSION else FAN_CLASS_NOTIF) | FAN_CLOEXEC | FAN_NONBLOCK,
                                os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
    except (OSError, AttributeError):
        _state["mode"] = "unavailable"
        return False
    if fd < 0:
        _state["mode"] = "unavailable"
        return False
    _state.update(running=True, fd=fd, mode="full", last_progress=time.monotonic())
    from arx.modules import provenance
    ready = threading.Event()
    try:
        threading.Thread(target=_listen, args=(libc, fd, provenance.system_root(), ready),
                         name="arx-files", daemon=True).start()
    except (OSError, RuntimeError):
        _close(fd)
        fanfd.release(fd)  # sin lector, nadie más lo liberaría
        _state["mode"] = "unavailable"
        return False
    try:
        threading.Thread(target=_watchdog, args=(fd,), name="arx-files-wd", daemon=True).start()
    except (OSError, RuntimeError):
        _close(fd)  # el lector sale y libera el número
        _state["mode"] = "unavailable"
        return False
    deadline = time.monotonic() + WATCHDOG_STALL_S + 1
    while not ready.wait(0.05):
        if not _state["running"] or time.monotonic() >= deadline:
            break
    if not _state["running"] or not _state["marks"]:
        _close(fd)
        _state["mode"] = "unavailable"
        return False
    return True


def stop() -> None:
    fd = _state["fd"]
    if fd >= 0:
        _close(fd)
    _state["mode"] = "off"


def status() -> dict:
    with _lock:
        return {key: (list(value) if isinstance(value, list) else value) for key, value in _state.items()
                if key != "fd"}


def _gate_cursor_path():
    from arx import config
    return config.state_dir() / "gate_files_cursor.json"


_notes = evcursor.Reader()
_given: list[dict] = []      # lo capturado aquí que ya dio `drain` y nadie ha dado por atendido
_repeats = [0]


@serialized("gate_files_cursor", soft=True)
def _gate_events(limit_bytes: int = 1 << 20) -> list[dict]:
    """Lo que arx-gate capturó (identidad tomada con el lector retenido) y nadie ha dado aún por atendido."""
    from arx import config
    events, mark = _notes.take(config.state_dir() / "gate_files.jsonl", config.read_json(_gate_cursor_path(), {}) or {},
                               limit_bytes)
    if mark:
        config.write_json(_gate_cursor_path(), mark, soft=True)
    return [e for e in events if e.get("file") and e.get("unit") and e.get("pid") != os.getpid()]


@serialized("gate_files_cursor", soft=True)
def events_done() -> None:
    """Lo que dio `drain` está atendido."""
    from arx import config
    _given.clear()
    _repeats[0] = 0
    mark = _notes.done(config.read_json(_gate_cursor_path(), {}) or {})
    if mark:
        config.write_json(_gate_cursor_path(), mark, soft=True)


def events_again() -> None:
    """Lo que dio `drain` y nadie dio por atendido se vuelve a dar: lo del gate, de su registro; lo de aquí, a la cola,
    delante, lo que quepa y como mucho las veces que se repite lo otro."""
    _notes.again()
    _repeats[0] = _repeats[0] + 1 if _given else 0
    if 0 < _repeats[0] < evcursor.TRIES_MAX:
        room = max(0, MAX_EVENTS - len(_events))
        _events.extendleft(reversed(_given[len(_given) - min(room, len(_given)):]))
    else:
        _repeats[0] = 0
    _given.clear()


def drain() -> list[dict]:
    out = []
    try:
        out = _gate_events()      # sin pasar por la cola: lo que no cabe en ella se perdería
    except OSError:
        _state["errors"] += 1
    while _pending:
        pid, start, path, root = _pending.popleft()
        try:
            _record(pid, start, path, root)
        except Exception:
            _state["errors"] += 1
    while _events:
        e = _events.popleft()
        _given.append(e)
        out.append(e)
    return out

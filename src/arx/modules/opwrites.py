"""Arx · opwrites: los ficheros que escribió un operador con la ventana de su cuenta abierta (revisión 0.1.2, B101).

Un servicio que ejecuta un script escrito hace unos minutos que ningún paquete instaló se para y se queda sin red
(execwatch.fresh_unowned_script). Lo que despliega una persona de Arx no se para si lo escribió con la ventana de su
cuenta abierta (`arx protect unlock`, o la que abre el permiso de quitar Arx) y desde la misma sesión que la abrió.

Quién escribió cada fichero lo dice el kernel: el vigía de escrituras (ransomware.py, fanotify FAN_CLOSE_WRITE sobre los
sistemas de ficheros que vigila) pasa aquí el pid de quien lo cerró tras escribir, y de ese proceso se leen su loginuid y
su sesión de auditoría (/proc/<pid>/loginuid y /sessionid: los pone el kernel al iniciar la sesión y no los cambia un
proceso sin privilegios). Si el proceso ya terminó cuando llega el aviso (un `cp` vive milisegundos), cuenta la sesión de
su exec, que el vigía de exec (execfanwatch) apuntó de su cgroup al empezar. Se anota lo último que escribió una sesión
en cada fichero; lo que escriba después cualquier otro proceso (un servicio, o alguien cuyo origen no se puede leer) lo
borra.

Cuando un servicio va a ejecutar un script recién escrito, se pregunta al gate por las ventanas de cuenta recientes:
cuenta como de esa cuenta si la escritura fue desde la sesión que abrió una ventana y mientras estaba abierta, y si el
fichero no cambió después (su fecha de modificación). Una ventana ya caducada, otra sesión o sin ventana: se para como
siempre.
"""
from __future__ import annotations

import os
import threading
import time

KEEP_S = 900 + 60       # lo escrito cuenta lo que dura «recién escrito» (execwatch.FRESH_SCRIPT_S) y un margen
MAX = 4096
MTIME_SLACK_S = 2.0     # la fecha de modificación de lo escrito puede ir un poco por delante del aviso del kernel
SINCE_SLACK_S = 1.0     # el reloj de la ventana (el gate) y el del aviso (el guardián) son el mismo; un margen mínimo
IDENT_TTL_S = 2.0       # quién es cada pid, en caché: los demonios escriben a menudo y desde el mismo proceso
UNSET = 4294967295      # loginuid y sessionid sin asignar (un proceso que no viene de un inicio de sesión)

_lock = threading.Lock()
_writes: dict[str, dict] = {}            # ruta → {"at", "loginuid", "ses"}: lo último, si lo escribió una sesión
_idents: dict[int, tuple] = {}           # pid → (cuándo, (loginuid, sesión) o None)


_GONE = object()   # el proceso ya no está en /proc (terminó antes de leer el aviso)


def _proc_id(pid: int, name: str, proc: str = "/proc"):
    try:
        with open(f"{proc}/{int(pid)}/{name}", "rb") as f:
            v = int(f.read(32).strip() or b"-1")
    except FileNotFoundError:
        return _GONE
    except (OSError, ValueError):
        return None
    return None if v < 0 or v == UNSET else v


def _read_identity(pid: int, proc: str = "/proc"):
    """(loginuid, sesión) del proceso; None si no viene de un inicio de sesión (o no se pudo leer); _GONE si ya
    terminó."""
    lu = _proc_id(pid, "loginuid", proc)
    ses = _proc_id(pid, "sessionid", proc) if lu is not _GONE else _GONE
    if lu is _GONE or ses is _GONE:
        return _GONE
    return (lu, ses) if lu is not None and ses is not None else None


def identity(pid: int, proc: str = "/proc") -> tuple[int, int] | None:
    """(loginuid, sesión) de un proceso, del kernel; None si no viene de un inicio de sesión o ya no se puede leer."""
    ident = _read_identity(pid, proc)
    return None if ident is _GONE else ident


def _identity_cached(pid: int, now: float, proc: str) -> tuple[int, int] | None:
    hit = _idents.get(pid)
    if hit and 0 <= now - hit[0] < IDENT_TTL_S:
        return hit[1]
    ident = _read_identity(pid, proc)
    if ident is _GONE:   # terminó: la sesión de su exec, si el vigía de exec la vio (un `cp` vive milisegundos)
        ident = _exec_session(pid)
    if len(_idents) > MAX:
        _idents.clear()
    _idents[pid] = (now, ident)
    return ident


def _exec_session(pid: int) -> tuple[int, int] | None:
    try:
        from arx.modules import execfanwatch
        return execfanwatch.session_of(pid)
    except Exception as _err:  # noqa: BLE001
        from arx.modules import vitals
        vitals.swallowed("opwrites._exec_session", _err)
        return None


def note_write(pid: int, path: str, now: float | None = None, proc: str = "/proc") -> None:
    """Alguien cerró `path` tras escribirlo (FAN_CLOSE_WRITE)."""
    if pid == os.getpid():
        return
    now = time.time() if now is None else now
    ident = _identity_cached(pid, now, proc)
    with _lock:
        if ident is not None:
            _writes.pop(path, None)   # al final: lo más viejo es lo primero que se poda
            _writes[path] = {"at": now, "loginuid": ident[0], "ses": ident[1]}
            if len(_writes) > MAX:
                for k in list(_writes)[:MAX // 4]:
                    _writes.pop(k, None)
        elif path in _writes:
            _writes.pop(path, None)   # escrito después por otro (o sin saber por quién): ya no cuenta


def _windows() -> list[dict]:
    """Las ventanas de cuenta recientes y la sesión que abrió cada una, según el gate (sin gate, ninguna)."""
    try:
        from arx.modules import selfprotect
        st = selfprotect.ask_gate({"op": "status"}) or {}
    except Exception as _err:  # noqa: BLE001
        from arx.modules import vitals
        vitals.swallowed("opwrites._windows", _err)
        return []
    out = []
    for w in st.get("windows") or []:
        if isinstance(w, dict) and isinstance(w.get("account"), str) and w["account"] \
                and all(isinstance(w.get(k), int) for k in ("loginuid", "ses")) \
                and all(isinstance(w.get(k), (int, float)) for k in ("since", "until")):
            out.append(w)
    return out


def authorized(path: str, now: float | None = None, root: str = "") -> dict | None:
    """Si lo último que se escribió en `path` lo escribió una sesión de Arx con la ventana de su cuenta abierta (la
    sesión que la abrió, mientras estaba abierta), y desde entonces no cambió: {at, account, loginuid, ses}."""
    now = time.time() if now is None else now
    with _lock:
        rec = _writes.get(path)
        rec = dict(rec) if rec else None
    if rec is None or not 0 <= now - rec["at"] <= KEEP_S:
        return None
    try:
        st = os.stat(f"{root}{path}")
    except OSError:
        return None
    if st.st_mtime > rec["at"] + MTIME_SLACK_S:
        return None
    for w in _windows():
        if (w["loginuid"], w["ses"]) == (rec["loginuid"], rec["ses"]) \
                and w["since"] - SINCE_SLACK_S <= rec["at"] <= w["until"]:
            return {**rec, "account": w["account"]}
    return None


def clear() -> None:
    with _lock:
        _writes.clear()
        _idents.clear()

"""Arx · execfanwatch — la identidad de cada exec, aunque el proceso termine antes que netlink (B59).

Netlink confirma que un `exec` ocurrió, pero su aviso puede llegar cuando el proceso ya terminó.
Por defecto, un grupo fanotify de NOTIFICACIÓN (`FAN_OPEN_EXEC`) apunta el ejecutable aportado por el fd y la
identidad de `/proc` en cuanto el kernel encola el aviso. Nunca retiene un exec: el kernel no espera a Arx.

El modo de permiso (`FAN_OPEN_EXEC_PERM`, PERMISSION = True) retenía cada exec hasta haber guardado su identidad, y
así no se perdía ni el más breve. En ubuntu-24.04 x64 (núcleo 7.0 azure) dejaba el host sin comunicación: 5 de 7
arranques del guardián con el grupo, 0 de 4 sin él, 1 de 3 contestando al instante sin leer nada (field-diag
46790517308). Un agente de seguridad no puede colgar un host: la notificación es el modo por defecto y el permiso
queda solo para pruebas. No lee contenido, no calcula hashes, no consulta perfiles
ni ejecuta ningún auxiliar en ese camino.

Sin `FAN_UNLIMITED_QUEUE`: el desbordamiento y toda pérdida quedan contados. Si el lector se bloquea,
el watchdog cierra el grupo y la cobertura queda explícitamente degradada (se avisa).
"""
from __future__ import annotations

import collections
import ctypes
import os
import re
import select
import struct
import subprocess
import sys
import threading
import time

from arx import config
from arx.modules import fanfd, piprun, sessexec
from arx.textio import textlines

FAN_CLASS_NOTIF, FAN_CLASS_CONTENT, FAN_CLOEXEC, FAN_NONBLOCK = 0x0, 0x4, 0x1, 0x2
FAN_OPEN_EXEC = 0x00001000
FAN_OPEN_EXEC_PERM = 0x00040000
PERMISSION = False  # ver el docstring: el permiso puede colgar un host; solo para pruebas
FAN_Q_OVERFLOW = 0x00004000
FAN_ALLOW = 0x01
FANOTIFY_METADATA_VERSION = 3
FAN_MARK_ADD, FAN_MARK_FILESYSTEM = 0x1, 0x100
AT_FDCWD = -100
MAX_SNAPSHOTS = 4096
SNAPSHOT_TTL_S = 120
MARK_EVERY_S = 300
MARK_AGAIN_S = 2.0  # al montarse algo se marca en el acto; en una ráfaga de montajes, cada esto
POLL_MS = 500
WATCHDOG_STALL_S = 5
MOUNTINFO = "/proc/self/mountinfo"
_EVENT = struct.Struct("=IBBHQii")  # fanotify_event_metadata
_RESPONSE = struct.Struct("=iI")    # fanotify_response

# No son ejecutables locales: pseudo-fs del kernel y montajes de red. Un tipo desconocido se intenta
# marcar; si el kernel no lo admite, queda en `failed` y la cobertura es parcial, nunca «completa».
_IGNORED_FILESYSTEMS = {
    "autofs", "bpf", "cgroup", "cgroup2", "configfs", "debugfs", "devpts", "efivarfs", "fusectl",
    "hugetlbfs", "mqueue", "proc", "pstore", "securityfs", "sysfs", "tracefs", "binfmt_misc",
    "nfs", "nfs4", "cifs", "smb3", "sshfs", "9p", "ceph", "glusterfs", "afs", "ncpfs",
}

_state = {
    "running": False, "mode": "off", "fd": -1, "marks": [], "failed": [],
    "captured": 0, "dropped": 0, "expired": 0, "superseded": 0,
    "overflow": 0, "late": 0, "errors": 0, "responses": 0, "last_progress": 0.0,
    "inherited": 0, "vanished": 0,  # avisos de un proceso que ya no estaba en /proc: con identidad heredada / sin ella
    "drained_at": -1.0, "behind_until": 0.0, "behind": 0,
    "whole_from": float("inf"),  # desde cuándo (monotonic) no falta ningún aviso
}
_marked_at: dict[str, float] = {}  # dispositivo (mayor:menor) → desde cuándo (monotonic) está marcado
_lock = threading.Lock()
_snapshots: collections.OrderedDict = collections.OrderedDict()  # secuencia → snapshot; cota estricta
_by_pid: dict[int, list[int]] = {}  # pid → sus secuencias: reclamar no recorre los MAX_SNAPSHOTS (tormenta de exec)
_sequence = 0
_service_re = None
REJECTED_MAX = 4096
_rejected: collections.OrderedDict = collections.OrderedDict()  # pid → cuándo se leyó y no era de un servicio
_outside: collections.OrderedDict = collections.OrderedDict()   # pid → (cuándo, cgroup) de esos mismos: quién es si termina enseguida
REJECTED_TTL_S = 2.0  # pasado esto, un pid podría ser ya otro proceso: no se da por descartado
UNITS_MAX = 1024
_exec_units: dict[str, int] = {}  # cuántos exec lanzó cada usuario, contenedor o unidad desde la última lectura
IDENTITY_TTL_S = 2.0  # como REJECTED_TTL_S: pasado esto, el pid podría ser ya otro proceso
IDENTITY_MAX = 4096
_identities: collections.OrderedDict = collections.OrderedDict()  # pid → (cuándo, identidad del exec de un servicio)
# 0.1.2: el exec de una shell o un intérprete en CUALQUIER proceso, con lo que dice el aviso (no /proc): `sh -c «un
# comando»` se convierte enseguida en ese comando en el mismo pid (bash, y dash en algunas distribuciones) o termina
# antes de que se mire, y /proc ya no dice que fue una shell
SHELLS_MAX = 2048
SHELL_TTL_S = 10.0
BEHIND_S = 1.0     # tras una espera entera al lector, lo que dura mirar lo apuntado sin esperar
_shells: collections.OrderedDict = collections.OrderedDict()  # pid → (cuándo, shell, inicio, padre, uid)
AGAIN_S = 60.0                       # entre un intento y otro de volver a abrir una captura que se cerró sola
_last: list = [None, 0.0]            # con qué raíz se arrancó, y cuándo
_progress = threading.Condition()   # el lector avisa al acabar cada tanda (caught_up espera aquí)
PROGRESS_WAIT_S = 0.02
_command_re: list = [None]


def _expire(table: collections.OrderedDict, ttl: float, now: float, stamp=lambda v: v[0]) -> None:
    """Lo que ya no vale (más viejo que su plazo) se olvida, no solo al llegar al tope: en orden de llegada, lo
    caducado está al principio. Sin esto, estas tablas se quedaban llenas para siempre tras una ráfaga de exec."""
    while table:
        v = next(iter(table.values()))
        if now - stamp(v) <= ttl:
            break
        table.popitem(last=False)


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


def _disable_gil_holding_spawn() -> None:
    """Evita el ciclo posix_spawn → FAN_OPEN_EXEC_PERM → listener → GIL.

    En CPython, ``os.posix_spawn`` retiene el GIL hasta que el hijo completa
    ``exec``. Si ese exec espera el permiso de este mismo proceso, ni el listener
    ni su watchdog pueden avanzar. La ruta ``_posixsubprocess`` sí libera el GIL
    alrededor de ``vfork`` desde 3.12 (gh-104372); 3.10 y 3.11 llaman a ``vfork``
    con el GIL retenido, el mismo ciclo, así que ahí se usa ``fork``: el padre
    espera el resultado del exec leyendo un pipe sin el GIL. CPython 3.10–3.14 no
    ofrece un selector público: este ajuste debe preceder a la primera marca y se
    mantiene durante la vida del guardián.
    """
    subprocess._USE_POSIX_SPAWN = False
    if sys.version_info < (3, 12):
        subprocess._USE_VFORK = False  # Ubuntu 22.04 (3.10) y Debian 12 (3.11) son plataformas soportadas


def _read(path: str, limit: int = 4096) -> str:
    """Sin la pila de io de Python: en una tormenta de exec, este hilo lee dos ficheros de /proc por aviso."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        return os.read(fd, limit).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _service_match(cg: str):
    global _service_re
    if _service_re is None:
        from arx.modules import execwatch  # ya cargado cuando el hilo corre; solo su regex
        _service_re = execwatch._SERVICE_RE
    return _service_re.match(cg)


def _stat(pid: int) -> tuple[int, int] | None:
    raw = _read(f"/proc/{pid}/stat")
    try:
        fields = raw.rsplit(")", 1)[1].split()
        return int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        return None


def _uid(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def _snapshot(efd: int, pid: int, root: str) -> dict | None:
    """Solo identidad, antes de FAN_ALLOW. En particular, nunca copia cmdline/environ: son pre-exec.

    Primero el cgroup: solo los exec de un servicio se guardan, y lo demás (sesiones, contenedores, ámbitos) se
    descarta con una sola lectura. En la tormenta de exec del laboratorio de saturación, leer antes stat, exe y padre
    de cada aviso descartado llevaba este hilo al techo de CPU de Arx."""
    raw = _read(f"/proc/{pid}/cgroup")
    if not raw:  # ya no está en /proc: terminó (y se recogió) antes de leer su aviso
        return _inherited(efd, pid, root)
    cg = next((line[3:].strip().strip("/") for line in textlines(raw) if line.startswith("0::")), "")
    root = root.strip("/")
    if root:
        if not cg.startswith(root + "/"):
            return None
        cg = cg[len(root) + 1:]
    if cg:
        _count_unit(cg)
    match = _service_match(cg)
    if not match:
        if cg:  # leído y no es de un servicio: netlink no tiene que esperar un aviso que nunca se guardará
            now = time.monotonic()
            with _lock:   # rejected() lo consume desde el hilo de netlink
                _rejected.pop(pid, None)
                _rejected[pid] = now
                _expire(_rejected, REJECTED_TTL_S, now, stamp=lambda v: v)
                if len(_rejected) > REJECTED_MAX:
                    _rejected.popitem(last=False)
                _outside.pop(pid, None)
                _outside[pid] = (now, cg)
                _expire(_outside, REJECTED_TTL_S, now)
                if len(_outside) > REJECTED_MAX:
                    _outside.popitem(last=False)
            if "session-" in cg:   # 0.1.3 (F2): what a login session runs that changes the system
                sessexec.note(efd, pid, cg)
        return None
    st = _stat(pid)
    if not st:
        return None
    ppid, start = st
    try:
        exe = os.readlink(f"/proc/self/fd/{efd}").removesuffix(" (deleted)")
    except OSError:
        return None
    if not exe.startswith("/"):
        return None
    try:
        parent_exe = os.readlink(f"/proc/{ppid}/exe").removesuffix(" (deleted)")
    except OSError:
        parent_exe = ""
    ev = {
        "pid": pid, "start": start, "ppid": ppid, "exe": exe, "unit": match.group(1),
        "uid": _uid(pid), "parent_uid": _uid(ppid), "parent_exe": parent_exe,
        "_captured_ns": time.monotonic_ns(), "_root": root,
    }
    _identities.pop(pid, None)
    now = time.monotonic()
    _identities[pid] = (now, {k: v for k, v in ev.items() if k not in ("exe", "_captured_ns")})
    _expire(_identities, IDENTITY_TTL_S, now)
    while len(_identities) > IDENTITY_MAX:
        _identities.popitem(last=False)
    return ev


def _inherited(efd: int, pid: int, root: str) -> dict | None:
    """El exec de un proceso que ya no está en /proc, con la identidad que dio su exec anterior (el mismo proceso,
    hace un instante): una cadena breve, script → `exec` del programa final, que termina enseguida. El ejecutable
    es el del aviso, no el heredado. Sin un exec anterior reciente de un servicio, nada (como antes).
    ephemeral-exec-lab (0.0.9.1): el programa final de 1-2 de cada 10 cadenas se perdía así, sin contarse."""
    hit = _identities.get(pid)
    if not hit or time.monotonic() - hit[0] > IDENTITY_TTL_S or hit[1].get("_root") != root.strip("/"):
        _state["vanished"] += 1
        return None
    try:
        exe = os.readlink(f"/proc/self/fd/{efd}").removesuffix(" (deleted)")
    except OSError:
        return None
    if not exe.startswith("/"):
        return None
    _state["inherited"] += 1
    return {**hit[1], "exe": exe, "inherited": True, "_captured_ns": time.monotonic_ns()}


def recent(pid: int) -> str | None:
    """El cgroup donde ese proceso hizo su último exec, si fue hace un instante: vale también si ya terminó."""
    own = _identities.get(pid)
    with _lock:
        hits = [h for h in (_outside.get(pid), own and (own[0], own[1]["unit"])) if h]
    at, cg = max(hits, default=(0.0, ""))
    return cg if cg and time.monotonic() - at <= IDENTITY_TTL_S else None


LOADER_PREFIXES = ("ld-linux", "ld-musl", "ld.so", "ld64.so")


def is_loader(exe: str | None) -> bool:
    """El cargador ELF (ld-linux, ld-musl, ld.so) lo abre el kernel por el binario: no es otro programa."""
    return os.path.basename(exe or "").startswith(LOADER_PREFIXES)


def _is_later(ev: dict, start, captured: int) -> bool:
    """¿Este snapshot es de un exec POSTERIOR del mismo nacimiento? El cargador ELF de un exec llega después de su binario,
    y con avisos de notificación puede llegar después de que netlink reclamase el binario: por sí solo no es un exec
    nuevo (un re-exec de verdad trae antes el aviso de su propio binario). Tomarlo por uno dejaba el exec sin contener:
    xz-lab, 0.0.9.1 (la orden de una puerta trasera en sshd, viva, salía como «ya terminó» y no se congelaba)."""
    return ev.get("start") == start and ev.get("_captured_ns", 0) > captured and not is_loader(ev.get("exe"))


def _count_unit(cg: str) -> None:
    """Quién lanza los programas: el slice entero de un usuario, o la unidad de primer nivel (pressure.unit_of)."""
    parts = cg.split("/", 3)
    unit = "/".join(parts[:2])
    _exec_units[unit] = _exec_units.get(unit, 0) + 1
    if len(_exec_units) > UNITS_MAX:
        _exec_units.clear()


def take_exec_counts() -> dict[str, int]:
    """Lo contado desde la llamada anterior, y se empieza de cero."""
    global _exec_units
    counts, _exec_units = _exec_units, {}
    return counts


def rejected(pid: int) -> bool:
    """¿El hilo de fanotify acaba de leer este exec y no era de un servicio? Se consume al preguntar. Solo vale lo
    reciente (REJECTED_TTL_S): un descarte viejo pudo ser de otro proceso con el mismo pid."""
    with _lock:
        at = _rejected.pop(pid, None)
    return at is not None and time.monotonic() - at <= REJECTED_TTL_S


def _drop_locked(key: int) -> dict | None:
    ev = _snapshots.pop(key, None)
    if ev is not None:
        keys = _by_pid.get(ev.get("pid"))
        if keys is not None:
            try:
                keys.remove(key)
            except ValueError:
                pass
            if not keys:
                _by_pid.pop(ev.get("pid"), None)
    return ev


def _of_pid_locked(pid: int) -> list[tuple[int, dict]]:
    """(secuencia, snapshot) de un pid, en orden de llegada."""
    keys = _by_pid.get(pid) or []
    out = [(key, _snapshots[key]) for key in keys if key in _snapshots]
    if len(out) != len(keys):  # alguien vació `_snapshots` por fuera (las pruebas): el índice se pone al día
        if out:
            _by_pid[pid] = [key for key, _ in out]
        else:
            _by_pid.pop(pid, None)
    return out


def _prune_locked() -> None:
    """Se guardan en orden de llegada: lo caducado está siempre al principio (coste: lo que caduca, no el total)."""
    cutoff = time.monotonic_ns() - SNAPSHOT_TTL_S * 1_000_000_000
    while _snapshots:
        key, ev = next(iter(_snapshots.items()))
        if ev.get("_stored_ns", 0) >= cutoff:
            break
        _drop_locked(key)
        _state["expired"] += 1


def _store(ev: dict) -> None:
    global _sequence
    with _lock:
        _prune_locked()
        while len(_snapshots) >= MAX_SNAPSHOTS:
            _drop_locked(next(iter(_snapshots)))
            _state["dropped"] += 1
        _sequence += 1
        saved = dict(ev)
        saved["_stored_ns"] = time.monotonic_ns()
        _snapshots[_sequence] = saved
        _by_pid.setdefault(saved.get("pid"), []).append(_sequence)
        _state["captured"] += 1


def claim(pid: int, root: str, ts: int | None = None) -> tuple[dict | None, bool]:
    """Toma el ejecutable de ESTE timestamp y avisa si ya existe otro exec posterior del mismo PID.

    Un exec dinámico genera varios permisos antes de su único EXEC netlink: primero el binario o script
    solicitado y después su intérprete/cargador ELF. El timestamp separa execs; dentro de esa frontera,
    el primer snapshot es la identidad solicitada y los demás pertenecen a la misma operación. Retirar
    el grupo completo evita tanto llamar «cargador» al exec como confundirlo con un re-exec posterior.

    `_captured_ns` queda en el snapshot para que `has_later()` repita la comprobación después de leer
    `/proc`. Sin un timestamp válido no hay una frontera fiable y se conserva el último snapshot, como
    antes; el conector de los kernels soportados sí lo aporta.
    """
    with _lock:
        _prune_locked()
        root = root.strip("/")
        eligible, later = [], False
        timed = isinstance(ts, int) and ts > 0
        for key, ev in _of_pid_locked(pid):
            if ev.get("_root", "") != root:
                continue
            if timed and ev.get("_captured_ns", 0) > ts:
                later = True
                continue
            eligible.append((key, ev))
        if not eligible:
            return None, later
        start = eligible[-1][1].get("start")
        # Con timestamp, todo lo ya confirmado de este nacimiento pertenece al mismo exec. Esto incluye
        # binario/script + intérprete + cargador. Sin timestamp solo puede reclamarse el último.
        # Con notificación tampoco hay frontera, pero los avisos llegan en el orden del kernel: el mismo nacimiento
        # es el mismo exec (binario, intérprete y cargador), salvo un re-exec que no se puede separar sin ella.
        group = [pair for pair in eligible if pair[1].get("start") == start] \
            if timed or asynchronous() else [eligible[-1]]
        # La identidad es el primer programa del grupo, nunca un cargador ELF: con notificación, el del exec anterior
        # puede llegar tarde y encabezarlo (sshd-config-lab, 0.0.9.1: el exec salía como «ld-linux»)
        selected = next((ev for _, ev in group if not is_loader(ev.get("exe"))), group[0][1])
        for key, _ in group:
            _drop_locked(key)
        ev = dict(selected)
        # Todo el grupo, en orden: script e intérprete, binario y cargador, y también un exec que falló tras
        # su permiso (no emite EXEC) justo antes del bueno. Quien lo use no puede dejar que uno tape a otro.
        ev["chain"] = [pair[1].get("exe") for pair in group if pair[1].get("exe")]
        captured = ev.get("_captured_ns", 0)
        later = any(_is_later(other, start, captured) for _, other in _of_pid_locked(pid))
    ev.pop("_stored_ns", None)
    ev.pop("_root", None)
    return ev, later


def has_later(snapshot: dict) -> bool:
    """Descarta enriquecer con `/proc` si hubo otro exec mientras se leía el proceso."""
    captured = snapshot.get("_captured_ns")
    if not isinstance(captured, int):
        return True
    with _lock:
        return any(_is_later(ev, snapshot.get("start"), captured) for _, ev in _of_pid_locked(snapshot.get("pid")))


def has_pending(pid: int, root: str) -> bool:
    """Sin snapshot previo, uno concurrente impide confiar en una identidad leída a posteriori."""
    with _lock:
        return any(ev.get("_root", "") == root.strip("/") for _, ev in _of_pid_locked(pid))


def recover(pid: int, root: str, ts: int | None = None) -> dict | None:
    """Recupera evidencia forense de un exec cuyo proceso ya no puede describirse."""
    ev, _ = claim(pid, root, ts)
    if ev is None:
        return None
    ev.pop("_captured_ns", None)
    ev.update(argv=[], parent_title="", partial=True, gone=True)
    return ev


def discard_through(pid: int, start: int, ts: int | None) -> None:
    """Una descripción viva sustituye los snapshots que netlink ya ha superado."""
    with _lock:
        for key, ev in _of_pid_locked(pid):
            if ev.get("start") != start:
                continue
            if isinstance(ts, int) and ts > 0 and ev.get("_captured_ns", 0) > ts:
                continue
            _drop_locked(key)
            _state["superseded"] += 1


def _respond(fd: int, efd: int) -> bool:
    """El lock impide que un close concurrente reutilice el fd para escribir en otro objeto."""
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
        _close(fd)  # una respuesta corta/fallida no debe dejar este open ni los siguientes esperando
    return ok


def _permission(fd: int, efd: int, pid: int, root: str) -> None:
    """Ni una excepción de captura puede dejar un exec esperando permiso."""
    try:
        _note_shell(efd, pid)
        snapshot = _snapshot(efd, pid, root)
        if snapshot:
            _store(snapshot)
    except Exception:
        _state["errors"] += 1
    finally:
        try:
            _respond(fd, efd)
        finally:
            try:
                os.close(efd)
            except OSError:
                pass


def _fd_path(efd: int) -> str | None:
    try:
        return os.readlink(f"/proc/self/fd/{efd}").removesuffix(" (deleted)")
    except OSError:
        return None


def _note_shell(efd: int, pid: int) -> None:
    """Si lo que ejecuta este aviso es una shell o un intérprete, se apunta para su pid, con su padre y su inicio (el
    proceso está a mitad de su exec: /proc aún lo tiene). Sin su inicio no se apunta: es lo que lo distingue de otro
    proceso que reciba luego el mismo pid."""
    exe = _fd_path(efd)
    if not exe:
        return
    piprun.note(pid, exe)                  # ¿un instalador de paquetes de Python?
    if _command_re[0] is None:
        from arx.modules import flowwatch
        _command_re[0] = flowwatch._CMD_RE
    base = os.path.basename(exe)
    if not _command_re[0].match(base):
        return
    st = _stat(pid)
    if st is None:
        return
    rec = (time.monotonic(), base, st[1], st[0], _uid(pid))
    with _lock:
        _shells.pop(pid, None)
        _shells[pid] = rec
        _expire(_shells, SHELL_TTL_S, rec[0])
        while len(_shells) > SHELLS_MAX:
            _shells.popitem(last=False)


def caught_up(timeout: float = 0.2, since: float | None = None) -> bool:
    """¿Ha leído y apuntado el lector todo lo que el núcleo encoló hasta ahora (o hasta `since`, en monotonic)? Espera
    hasta `timeout` (el lector avisa al acabar cada tanda; entre aviso y aviso se mira la cola del grupo). El aviso de un exec se encola al abrir el ejecutable, antes de que
    netlink diga que el exec terminó: quien atiende el de netlink, tras esto, ya tiene el de fanotify. Con `since`, basta
    una lectura que empezó después y vació la cola, aunque sigan llegando avisos."""
    import fcntl
    import termios
    fd = _state["fd"]
    if fd < 0 or not _state["running"]:
        return True
    end = time.monotonic() + timeout
    buf = bytearray(4)
    while True:
        try:
            fcntl.ioctl(fd, termios.FIONREAD, buf)
        except OSError:
            return True
        if since is not None and _state.get("drained_at", -1.0) >= since:
            return True
        # primero la cola y después el lector: vacía y el lector sin una tanda a medias = todo lo de antes, apuntado
        if struct.unpack("=i", bytes(buf))[0] == 0 and not _state.get("busy"):
            return True
        left = end - time.monotonic()
        if left <= 0:
            return False
        with _progress:
            _progress.wait(min(left, PROGRESS_WAIT_S))


def missed(since: float, dirs) -> bool:
    """¿Pudo dar poderes desde `since` (monotonic) un programa de esas carpetas sin que quedara el aviso de que se
    ejecutó? Sin lector, con avisos perdidos después, o si el montaje de una de ellas, o uno que tiene dentro, no estaba
    marcado (de red, FUSE, recién montado). Uno con nosuid o noexec no los da."""
    if not _state["running"] or _state["whole_from"] > since:
        return True
    table = config.mount_table()
    if not table:
        return True
    with _lock:
        at = dict(_marked_at)
    out = [not {"nosuid", "noexec"}.isdisjoint(m["opts"].split(",")) or
           at.get(f"{os.major(m['dev'])}:{os.minor(m['dev'])}", float("inf")) <= since for m in table]
    for d in dirs:
        over = [(len(m["point"]), i) for i, m in enumerate(table) if d.startswith(m["point"].rstrip("/") + "/")]
        if not over or not out[max(over)[1]] or \
                any(not ok and m["point"].startswith(d) for ok, m in zip(out, table)):
            return True
    return False


def _shell_rec(pid: int, start: int | None) -> tuple | None:
    with _lock:
        rec = _shells.get(pid)
    if not rec or time.monotonic() - rec[0] > SHELL_TTL_S:
        return None
    if start is not None and rec[2] != start:
        return None   # otro proceso con el mismo pid
    return rec


def shell_exec(pid: int, start: int | None = None, wait: float = 0.2,
               since: float | None = None) -> tuple[str, int | None, int | None] | None:
    """(shell, padre, uid) del exec de una shell o un intérprete que hizo `pid` en los últimos SHELL_TTL_S, o None.
    Si aún no está apuntado, espera (como mucho `wait`) a que el lector haya leído lo encolado hasta `since`; tras una
    espera entera, durante BEHIND_S mira lo apuntado sin esperar: el hilo de netlink, que pregunta, sigue a su ritmo."""
    if not _state["running"]:
        return None
    rec = _shell_rec(pid, start)
    if rec is None:
        now = time.monotonic()
        if now >= _state.get("behind_until", 0.0) and not caught_up(wait, since):
            _state["behind_until"] = time.monotonic() + BEHIND_S
            _state["behind"] = _state.get("behind", 0) + 1
        rec = _shell_rec(pid, start)
    return (rec[1], rec[3], rec[4]) if rec else None


def _privileged(efd: int, pid: int) -> None:
    """Un programa que da poderes: su contenido se resume en otro hilo (privcontent); aquí, un fstat y un xattr."""
    from arx.modules import privcontent
    try:
        privcontent.offer(efd, pid)
    except Exception as _err:  # noqa: BLE001 - la identidad del exec se apunta igual
        from arx.modules import vitals
        vitals.swallowed("execfanwatch._privileged", _err)
        _state["whole_from"] = time.monotonic()


def _notified(efd: int, pid: int, root: str) -> None:
    """Un aviso (no un permiso): el exec ya siguió su curso; se apunta lo que `/proc` todavía diga."""
    try:
        _privileged(efd, pid)
        _note_shell(efd, pid)
        snapshot = _snapshot(efd, pid, root)
        if snapshot:
            snapshot["_async"] = True
            _store(snapshot)
    except Exception:
        _state["errors"] += 1
        _state["whole_from"] = time.monotonic()
    finally:
        try:
            os.close(efd)
        except OSError:
            pass


def asynchronous() -> bool:
    """¿Los snapshots llegan después del exec (notificación)? Entonces no marcan una frontera de tiempo."""
    return not PERMISSION


def _unescape(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def discover_mounts(text: str) -> list[tuple[str, str, str]]:
    """(dispositivo, montaje, tipo) locales donde un exec es posible; uno por filesystem."""
    rows, seen = [], set()
    for line in textlines(text):
        fields = line.split()
        try:
            sep = fields.index("-")
            dev, path, options, fstype = fields[2], _unescape(fields[4]), fields[5], fields[sep + 1]
        except (ValueError, IndexError):
            continue
        # FUSE (fuse.sshfs, fuse.glusterfs, fuseblk…): marcar o leer su evento entra en el demonio de usuario;
        # uno colgado retendría al lector dentro de la syscall, donde el watchdog no puede soltar los permisos.
        if "noexec" in options.split(",") or fstype in _IGNORED_FILESYSTEMS or fstype.startswith("fuse") \
                or dev in seen:
            continue
        seen.add(dev)
        rows.append((dev, path, fstype))
    return rows


def _mounts() -> list[tuple[str, str, str]]:
    try:
        with open(MOUNTINFO, encoding="utf-8", errors="replace", newline="\n") as fh:
            return discover_mounts(fh.read())
    except OSError:
        return []


def _mounts_notice() -> int:
    """Un descriptor que avisa cuando se monta o desmonta algo (POLLPRI, proc(5)); -1 si no hay."""
    try:
        return os.open(MOUNTINFO, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return -1


def _mark_mounts(libc, fd: int) -> tuple[list[str], list[dict]]:
    marked, failed, at = [], [], {}
    for dev, path, _ in _mounts():
        kept = fanfd.held(libc, fd, FAN_MARK_FILESYSTEM, path)   # desmontado y vuelto a montar: desde ahora
        ctypes.set_errno(0)
        rc = libc.fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                                FAN_OPEN_EXEC_PERM if PERMISSION else FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(path))
        if rc == 0:
            marked.append(path)
            at[dev] = _marked_at[dev] if kept and dev in _marked_at else time.monotonic()
        else:
            failed.append({"path": path, "errno": ctypes.get_errno()})
    if _state["running"] and _state["fd"] == fd:
        _state["marks"], _state["failed"] = marked, failed
        with _lock:
            _marked_at.clear()
            _marked_at.update(at)
    return marked, failed


def _close(fd: int) -> None:
    with _lock:
        if _state["fd"] != fd:
            return
        # Invalida antes de entrar al kernel: ningún write nuevo usará este fd, y un close lento
        # no deja al listener esperando el mutex que necesita para liberar otros permisos.
        _state.update(running=False, fd=-1, mode="degraded")
    # el kernel contesta por nosotros todos los permisos pendientes; el número sigue ocupado hasta que el lector
    # salga: si no, el grupo que filewatch crea justo después lo recibe y este lector le roba los permisos (fanfd)
    fanfd.retire(fd)


def _watchdog(fd: int) -> None:
    while _state["running"] and _state["fd"] == fd:
        if time.monotonic() - _state["last_progress"] > WATCHDOG_STALL_S:
            _state["mode"] = "degraded"
            _close(fd)
            return
        time.sleep(0.5)


def _listen(libc, fd: int, root: str, ready: threading.Event) -> None:
    mounts, changed = _mounts_notice(), False
    try:
        # Marcar activa permisos de inmediato: nunca se hace antes de tener listener y watchdog.
        marked, failed = _mark_mounts(libc, fd)
        if not marked or not _state["running"] or _state["fd"] != fd:
            return
        _state["mode"] = "partial" if failed else "full"
        _state["last_progress"] = _state["whole_from"] = time.monotonic()
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        if mounts >= 0:
            poll.register(mounts, select.POLLPRI | select.POLLERR)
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
            if any(n == mounts for n, _ in ready_events):
                changed, ready_events = True, [e for e in ready_events if e[0] != mounts]
            if time.monotonic() - marked_at >= (MARK_AGAIN_S if changed else MARK_EVERY_S):
                _mark_mounts(libc, fd)  # montajes nuevos e inodos reemplazados; ADD es idempotente
                marked_at, changed = time.monotonic(), False
            if not ready_events:
                continue
            if not _state["running"] or _state["fd"] != fd:
                break  # parado mientras esperaba: lo que haya en ese número ya no es nuestro
            _state["busy"] = True   # desde antes de leer hasta haber apuntado la tanda (caught_up)
            read_at = time.monotonic()
            try:
                try:
                    data, emptied = fanfd.read(fd)
                except BlockingIOError:
                    continue  # poll puede quedar desactualizado al drenar o cerrar desde otro hilo
                except OSError:
                    if not _state["running"]:
                        break
                    _state["errors"] += 1
                    _state["whole_from"] = time.monotonic()
                    time.sleep(0.1)
                    continue
                for mask, efd, pid in parse(data):
                    if mask & FAN_Q_OVERFLOW:
                        _state["overflow"] += 1
                        _state["whole_from"] = time.monotonic()
                    if efd < 0:
                        continue
                    if mask & FAN_OPEN_EXEC_PERM:
                        _permission(fd, efd, pid, root)
                    elif mask & FAN_OPEN_EXEC:
                        _notified(efd, pid, root)
                    else:
                        try:
                            os.close(efd)
                        except OSError:
                            pass
                if emptied:   # lo encolado antes de empezar la lectura ya está apuntado
                    _state["drained_at"] = read_at
            finally:
                _state["busy"] = False
                with _progress:
                    _progress.notify_all()
    finally:
        if mounts >= 0:
            os.close(mounts)
        ready.set()
        _close(fd)  # también si una excepción inesperada mata al hilo
        fanfd.release(fd)  # solo el lector libera el número, cuando ya no va a leerlo


def start(root: str) -> str:
    """full / partial / unavailable. Netlink sigue siendo la confirmación del exec."""
    if _state["running"]:
        return _state["mode"]
    _last[:] = [root, time.monotonic()]
    for key in ("marks", "failed"):
        _state[key] = []
    for key in ("captured", "dropped", "expired", "superseded", "overflow", "late", "errors", "responses"):
        _state[key] = 0
    _state.update(drained_at=-1.0, behind_until=0.0, behind=0)
    if PERMISSION:
        _disable_gil_holding_spawn()  # solo hace falta si un exec puede esperar a este proceso
    try:
        libc = _libc()
        fd = libc.fanotify_init((FAN_CLASS_CONTENT if PERMISSION else FAN_CLASS_NOTIF) | FAN_CLOEXEC | FAN_NONBLOCK,
                                os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
    except (OSError, AttributeError):
        _state["mode"] = "unavailable"
        return "unavailable"
    if fd < 0:
        _state["mode"] = "unavailable"
        return "unavailable"
    with _lock:
        _marked_at.clear()
    _state.update(running=True, fd=fd, mode="full", last_progress=time.monotonic(), whole_from=float("inf"))
    ready = threading.Event()
    try:
        threading.Thread(target=_listen, args=(libc, fd, root, ready), name="arx-exec-fan", daemon=True).start()
    except (OSError, RuntimeError):
        _close(fd)
        fanfd.release(fd)  # sin lector, nadie más lo liberaría
        _state["mode"] = "unavailable"
        return "unavailable"
    try:
        if PERMISSION:  # una notificación no deja a nadie esperando: no hay nada que liberar
            threading.Thread(target=_watchdog, args=(fd,), name="arx-exec-fan-wd", daemon=True).start()
    except (OSError, RuntimeError):
        _close(fd)  # el lector sale y libera el número
        _state["mode"] = "unavailable"
        return "unavailable"
    deadline = time.monotonic() + WATCHDOG_STALL_S + 1
    while not ready.wait(0.05):
        if not _state["running"] or time.monotonic() >= deadline:
            break
    if not _state["running"] or not _state["marks"]:
        _close(fd)
        _state["mode"] = "unavailable"
    return _state["mode"]


def refresh() -> None:
    """Cada barrido: una captura que se cerró sola (su hilo falló, o se quedó parado) se vuelve a abrir."""
    if _state["mode"] == "degraded" and not _state["running"] and _last[0] and time.monotonic() - _last[1] >= AGAIN_S:
        start(_last[0])


def stop() -> None:
    fd = _state["fd"]
    if fd >= 0:
        _close(fd)
    _state["mode"] = "off"


def status() -> dict:
    with _lock:
        return {key: (list(value) if isinstance(value, list) else value) for key, value in _state.items()
                if key not in ("fd", "whole_from")} | {"snapshots": len(_snapshots),
                                   "kind": "permission" if PERMISSION else "notification"}

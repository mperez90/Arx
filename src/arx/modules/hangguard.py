"""Arx · hangguard: un hilo de Arx colgado en el núcleo se ve, se dice dónde y se le saca (0.1.2 · límites, L4-8).

El límite. Un hilo de Python no se puede matar: ni `PyThreadState_SetAsyncExc` (solo actúa al volver a ejecutar
bytecode) ni una señal al hilo (Python reintenta la llamada tras EINTR, PEP 475; y la espera de una petición FUSE, de
NFS o de un disco que no responde solo la corta una señal FATAL, que es del proceso entero). Hasta ahora vitals
arrancaba otro hilo con una generación nueva y el viejo se quedaba dormido para siempre: si la causa seguía (un FUSE de
un usuario que no contesta, un NFS caído), cada relanzado dejaba otro hilo atrapado, con sus descriptores y, si lo tenía,
el cerrojo de estado; y el bucle principal, si era él, esperaba al watchdog de systemd (15 min) para volver a colgarse en
el mismo sitio.

Lo que hace esto (un hilo propio, cada SCAN_S):
  1. VER: por cada hilo de Arx, su estado y su espera en el núcleo sin pedir nada a nadie: /proc/self/task/<tid>/stat
     (estado, CPU), wchan y, como root, su pila del núcleo (`stack`). Un hilo está colgado si lleva HANG_S en la misma
     espera de sistema de ficheros (FUSE, NFS/RPC, E/S de bloque) sin gastar CPU. Esperar en un select, un futex o un
     sleep no cuenta: es lo normal de un hilo ocioso.
  2. DECIR DÓNDE: su pila de Python (`sys._current_frames`) da la función y, si la hay, la ruta que tocaba; el montaje de
     esa ruta (fusefence) dice de quién es.
  3. SACARLO, de raíz y sin matar el proceso:
     · si espera a un FUSE que no es de fiar (de un usuario, con allow_other) y esa conexión tiene peticiones sin
       respuesta, se aborta la conexión (fusectl `abort`, el remedio que da el núcleo): el hilo vuelve con ENOTCONN, el
       montaje queda en su sitio y su dueño lo vuelve a montar (`fusermount -u`); nada se borra. Aviso alto;
     · en cualquier caso el montaje queda marcado (`fusefence.note_hung`) y nadie de Arx vuelve a entrar en él: lo que
       pregunta a fusefence (safepath, procid, el análisis, la evidencia) lo da por «desconocido»;
     · si el hilo no vuelve (un NFS o un disco: no hay nada que abortar) y lleva RESTART_S, o ya hay LEAK_MAX hilos
       atrapados, el guardián se reinicia de forma ordenada (systemd lo arranca a los 10 s): solo así se libera un hilo
       atrapado, y lo que lo atrapó queda apuntado en /run/arx/hung.json para no volver a entrar tras el reinicio.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time

PROC_TASK = "/proc/self/task"
SCAN_S = 20.0
HANG_S = 60.0          # misma espera de sistema de ficheros, sin CPU, tanto tiempo: colgado
HOLD_S = 10.0          # esperando a que un grupo de fanotify de otro diga si un fichero se abre, tanto tiempo: se dice
RESTART_S = 15 * 60.0  # colgado y sin remedio tanto tiempo: reinicio ordenado
LEAK_MAX = 8           # hilos atrapados a la vez: reinicio ordenado
RESTART_EXIT = 75      # EX_TEMPFAIL: systemd (Restart=always) lo vuelve a arrancar
LEDGER = "/run/arx/hung.json"
# lo que se puede dejar de leer si cuelga a Arx (lo sirve otro proceso u otra máquina); un disco local, nunca
REMOTE_FS = ("fuse", "nfs", "cifs", "smb", "9p", "ceph", "glusterfs", "afs", "lustre", "gfs2", "ocfs2", "beegfs")
KILLABLE_WAITS = frozenset({"nfs", "cifs", "smb", "9p", "p9_client", "ceph", "afs"})
# lo que en la espera del núcleo dice «sistema de ficheros que no contesta»
_FS_WAITS = ("request_wait_answer", "fuse_", "nfs", "rpc_wait", "rpc_", "__rpc", "io_schedule", "folio_wait",
             "wait_on_page", "wait_on_buffer", "cifs", "smb", "9p", "p9_client", "ceph", "afs_")
_FANOTIFY_WAITS = ("fanotify_handle_event", "fanotify_get_response")   # y no fanotify_read: el grupo propio, ocioso
_PATH_LOCALS = ("path", "p", "exe", "source", "where", "src", "dst", "name", "target", "full", "cand")
_lock = threading.Lock()
_seen: dict[int, dict] = {}     # tid → {"key", "since", "cpu", "name", "acted"}
_gate_seen: dict[tuple, dict] = {}      # (pid, tid) del gate → {"since", "cpu", "told"}
_events: list[dict] = []        # hallazgos para el barrido (los recoge `take_findings`)
_started = [False]


def _task(tid: int, tasks: str | None = None) -> dict | None:
    """Estado, CPU y espera del núcleo de un hilo de este proceso (o del de `tasks`); None si ya no existe."""
    base = f"{tasks or PROC_TASK}/{tid}"
    try:
        with open(f"{base}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            rest = f.read().rsplit(")", 1)[1].split()
        state, cpu = rest[0], int(rest[11]) + int(rest[12])
    except (OSError, IndexError, ValueError):
        return None
    wchan = stack = ""
    try:
        with open(f"{base}/wchan", encoding="ascii", errors="replace", newline="\n") as f:
            wchan = f.read(128).strip()
    except OSError:
        pass
    try:
        with open(f"{base}/stack", encoding="ascii", errors="replace", newline="\n") as f:
            stack = f.read(4096)
    except OSError:
        pass
    return {"state": state, "cpu": cpu, "wchan": wchan, "stack": stack}


def fs_wait(info: dict) -> str | None:
    """La espera de sistema de ficheros en la que está el hilo («fuse», «nfs», «io»…), o None."""
    text = f"{info.get('wchan', '')}\n{info.get('stack', '')}".lower()
    if "fuse_dev_" in text:
        return None   # el lado del demonio (leer /dev/fuse esperando peticiones), no el de quien espera una respuesta
    if any(marker in text for marker in _FANOTIFY_WAITS):
        return "fanotify"
    for marker in _FS_WAITS:
        if marker in text:
            if "fuse" in marker or marker == "request_wait_answer":
                return "fuse"
            if marker.startswith(("nfs", "rpc", "__rpc")):
                return "nfs"
            return marker.strip("_")
    return None


# La llamada al sistema en la que espera un hilo (/proc/self/task/<tid>/syscall: número y argumentos) dice qué toca:
# una ruta (se lee de la memoria de este mismo proceso por /proc/self/mem, sin riesgo de un puntero malo) o un
# descriptor (su montaje sale de fdinfo, sin tocar el sistema de ficheros). Números de x86_64 y de la tabla genérica
# (aarch64, riscv64): asm/unistd_64.h y asm-generic/unistd.h.
_AT, _PATH0, _FD0, _FD1 = "at", "path0", "fd0", "fd1"
_SYSCALLS = {
    "x86_64": {257: _AT, 262: _AT, 332: _AT, 437: _AT, 267: _AT, 269: _AT, 439: _AT, 258: _AT, 263: _AT, 268: _AT,
               280: _AT, 2: _PATH0, 4: _PATH0, 6: _PATH0, 21: _PATH0, 89: _PATH0, 137: _PATH0, 76: _PATH0,
               191: _PATH0, 192: _PATH0, 194: _PATH0, 195: _PATH0, 80: _PATH0,
               0: _FD0, 5: _FD0, 17: _FD0, 19: _FD0, 217: _FD0, 78: _FD0, 138: _FD0, 193: _FD0, 196: _FD0, 77: _FD0,
               8: _FD0, 16: _FD0, 326: _FD0, 40: _FD1},
    "generic": {56: _AT, 79: _AT, 291: _AT, 437: _AT, 78: _AT, 48: _AT, 439: _AT, 34: _AT, 35: _AT, 53: _AT, 54: _AT,
                88: _AT, 43: _PATH0, 45: _PATH0, 8: _PATH0, 9: _PATH0, 11: _PATH0, 12: _PATH0, 49: _PATH0,
                63: _FD0, 80: _FD0, 67: _FD0, 65: _FD0, 69: _FD0, 61: _FD0, 44: _FD0, 10: _FD0, 13: _FD0, 46: _FD0,
                62: _FD0, 29: _FD0, 285: _FD0, 71: _FD1},
}
AT_FDCWD = -100


def _read_cstr(addr: int, limit: int = 4096) -> str | None:
    try:
        fd = os.open("/proc/self/mem", os.O_RDONLY)
    except OSError:
        return None
    try:
        raw = os.pread(fd, limit, addr)
    except (OSError, OverflowError, ValueError):
        return None
    finally:
        os.close(fd)
    end = raw.find(b"\0")
    return os.fsdecode(raw[:end if end >= 0 else len(raw)])


def syscall_target(tid: int) -> tuple[str | None, int | None]:
    """(ruta, descriptor) de lo que toca la llamada al sistema en la que espera el hilo; (None, None) si no se sabe."""
    import platform
    try:
        with open(f"{PROC_TASK}/{tid}/syscall", encoding="ascii", newline="\n") as f:
            words = f.read().split()
        nr = int(words[0])
        args = [int(w, 16) for w in words[1:7]]
    except (OSError, ValueError, IndexError):
        return None, None
    machine = platform.machine()
    table = _SYSCALLS["x86_64"] if machine == "x86_64" else _SYSCALLS["generic"] \
        if machine in ("aarch64", "arm64", "riscv64") else {}
    how = table.get(nr)
    if how is None:
        return None, None
    if how in (_FD0, _FD1):
        return None, args[0 if how == _FD0 else 1] & 0xFFFFFFFF
    path = _read_cstr(args[1] if how == _AT else args[0])
    if path is None:
        return None, None
    if how == _AT and not path.startswith("/"):
        dirfd = args[0] if args[0] < (1 << 63) else args[0] - (1 << 64)
        try:
            base = os.getcwd() if dirfd == AT_FDCWD else os.readlink(f"/proc/self/fd/{dirfd}")
        except OSError:
            return None, None
        path = os.path.join(base, path)
    return path, None


def python_where(ident: int) -> tuple[str, str | None]:
    """(«función (fichero:línea)», ruta que tocaba o None) del hilo, de su pila de Python."""
    frame = sys._current_frames().get(ident)
    where, path = "?", None
    depth = 0
    while frame is not None and depth < 12:
        code = frame.f_code
        if depth == 0:
            where = f"{code.co_name} ({os.path.basename(code.co_filename)}:{frame.f_lineno})"
        if path is None:
            for name in _PATH_LOCALS:
                v = frame.f_locals.get(name)
                if isinstance(v, str) and v.startswith("/") and len(v) < 4096:
                    path = v
                    break
        frame = frame.f_back
        depth += 1
    return where, path


def scan(now: float | None = None) -> list[dict]:
    """Una vuelta: qué hilos están colgados ahora y qué se hizo. Devuelve los hallazgos nuevos de esta vuelta."""
    now = time.monotonic() if now is None else now
    alive = {t.native_id: t for t in threading.enumerate() if getattr(t, "native_id", None)}
    out = []
    with _lock:
        for tid in list(_seen):
            if tid not in alive:
                _seen.pop(tid, None)
    killable = 0
    for tid, th in alive.items():
        if th is threading.current_thread():
            continue
        info = _task(tid)
        if info is None:
            continue
        kind = fs_wait(info)
        key = (kind, info["wchan"])
        with _lock:
            s = _seen.get(tid)
            if kind is None or s is None or s["key"] != key or info["cpu"] != s["cpu"]:
                _seen[tid] = {"key": key, "since": now, "cpu": info["cpu"], "name": th.name, "acted": False}
                continue
            blocked = now - s["since"]
        if blocked < (HOLD_S if kind == "fanotify" else HANG_S):
            continue
        where, _py_path = python_where(th.ident)   # solo para decir dónde; nunca para atribuir (revisión L4, A1)
        path, mount = _attribute(tid, kind)
        if s["acted"] and blocked < RESTART_S:
            continue
        ev = _held(th.name, where, path, blocked) if kind == "fanotify" else \
            _remedy(th.name, kind, where, path, mount, blocked)
        with _lock:
            if tid in _seen:
                _seen[tid]["acted"] = True
        if ev:
            out.append(ev)
            _emit(ev)
        if blocked >= RESTART_S and kind in KILLABLE_WAITS:
            # Solo las esperas de red (NFS, CIFS, 9p, Ceph) las corta una señal fatal: ahí reiniciar libera el hilo.
            # Una espera FUSE cuya petición ya leyó el demonio no la corta ni SIGKILL (el lab lo demuestra), ni una
            # E/S de un disco local: salir dejaría el proceso a medio morir y systemd sin poder rearrancarlo. Para FUSE
            # el remedio es abortar la conexión (arriba); para un disco, solo avisar
            _restart(th.name, kind, where, path, mount, blocked)
        if kind in KILLABLE_WAITS:
            killable += 1
    for ev in _gate_held(now):
        out.append(ev)
        _emit(ev)
    if killable >= LEAK_MAX:
        _restart("*", "leak", f"{killable} threads", None, None, 0.0)
    with _lock:
        _events.extend(out)
        del _events[:-64]
    return out


def _gate_held(now: float) -> list[dict]:
    """Los hilos del gate que esperan lo mismo (HOLD_S): él no puede decirlo mientras espera. Una vez por espera."""
    from arx.modules import selfprotect
    out: list[dict] = []
    try:
        pid = selfprotect._main_pid("arx-gate.service")
        tids = os.listdir(f"/proc/{pid}/task") if pid else []
    except OSError:
        tids = []
    waiting = {}
    for tid in tids:
        info = _task(int(tid), f"/proc/{pid}/task")
        if info is None or fs_wait(info) != "fanotify":
            continue
        s = _gate_seen.get((pid, tid))
        s = s if s is not None and s["cpu"] == info["cpu"] else {"since": now, "cpu": info["cpu"], "told": False}
        waiting[(pid, tid)] = s
        if now - s["since"] >= HOLD_S and not s["told"]:
            s["told"] = True
            out.append(_held("arx-gate", f"tid {tid}", None, now - s["since"]))
    _gate_seen.clear()
    _gate_seen.update(waiting)
    return out


def _held(name: str, where: str, path: str | None, blocked: float) -> dict:
    """Un hilo que espera a que otro programa diga si un fichero se abre, y quién puede ser."""
    from arx.i18n import tr
    from arx.modules import procguard
    who = [h for h in procguard.permission_holders() if h["pid"] != os.getpid()]
    names = ", ".join(f"{h['comm']} (pid {h['pid']})" for h in who[:8]) or "?"
    return {"sev": "high", "kind": "sensor_hung", "item": path or name,
            "detail": tr("Arx's {name} thread has been waiting for {s} s for another program to say whether a file opens "
                         "({where}{at}). Programs that decide it here: {who}", name=name, s=int(blocked), where=where,
                         at=f", {path}" if path else "", who=names),
            "why": tr("an antivirus or application control that stops answering holds every program that opens a file; "
                      "restart it"),
            "target": {"thread": name, "wait": "fanotify", "where": where, "path": path, "holders": who[:8]},
            "fp_key": "sensor_hung|fanotify"}


def _attribute(tid: int, kind: str | None) -> tuple[str | None, dict | None]:
    """(ruta, montaje) de lo que espera el hilo, por su llamada al sistema y sin tocar el sistema de ficheros: un
    descriptor por su mnt_id; una ruta, siguiendo a mano sus enlaces (también un enlace mágico de /proc) hasta donde
    empieza un FUSE. Si espera a un FUSE y aun así no se sabe cuál, el único FUSE con peticiones sin respuesta."""
    from arx.modules import fusefence
    path, fd = syscall_target(tid)
    mount = None
    try:
        if fd is not None:
            mount = fusefence.mount_of_fd(fd)
            try:
                path = path or os.readlink(f"/proc/self/fd/{fd}")   # un enlace mágico: no toca el sistema de ficheros
            except OSError:
                pass
        if path and (mount is None or (kind == "fuse" and not fusefence.is_fuse(mount))):
            mount = fusefence.resolve_mount(path) or mount
        if kind == "fuse" and (mount is None or not fusefence.is_fuse(mount)):
            busy = [m for m in fusefence._table()["mounts"] if fusefence.is_fuse(m) and (fusefence.waiting(m) or 0) > 0]
            mount = busy[0] if len(busy) == 1 else mount
    except Exception:  # noqa: BLE001 - atribuir nunca tumba a quien vigila
        pass
    return path, mount


def _emit(ev: dict) -> None:
    """Revisión L4 (M7): se dice en el acto, sin esperar al barrido (que puede ser el colgado): al diario, a systemd
    (STATUS) y al registro desde un hilo propio con plazo (el registro puede tener el cerrojo de quien está colgado)."""
    try:
        sys.stderr.write("<2>arx hangguard: " + str(ev.get("detail"))[:500] + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass
    sock = os.environ.get("NOTIFY_SOCKET")
    if sock:
        try:
            import socket as _socket
            with _socket.socket(_socket.AF_UNIX, _socket.SOCK_DGRAM) as so:
                so.connect("\0" + sock[1:] if sock.startswith("@") else sock)
                so.send(("STATUS=" + str(ev.get("detail"))[:200]).encode("utf-8", "replace"))
        except OSError:
            pass

    def rec() -> None:
        try:
            from arx.modules import response
            response.record({"kind": ev["kind"], "sev": ev["sev"], "detail": ev["detail"], "target": ev["target"]})
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=rec, name="arx-hangguard-rec", daemon=True).start()


def note_worker_hang(at: str, mount: dict) -> None:
    """fsworker: su trabajador no contestó tocando `at` y se tiró; el montaje ya quedó fuera. Se dice."""
    from arx.i18n import tr
    from arx.modules import fusefence
    point = mount.get("point")
    aborted = False
    if fusefence.is_fuse(mount) and fusefence.untrusted({**mount, "point": None}) \
            and (fusefence.waiting(mount) or 0) > 0:
        aborted = fusefence.abort(mount)   # el trabajador desechable también vuelve (o muere) al abortar
    _ledger(point, "worker", at)
    ev = {"sev": "high", "kind": "sensor_hung", "item": point,
          "detail": tr("reading {path} as root did not finish in time ({mount}, {fstype}): the helper process was "
                       "discarded and Arx will not read that filesystem again{aborted}", path=at, mount=point,
                       fstype=mount.get("fstype"), aborted=tr("; its FUSE connection was aborted") if aborted else ""),
          "why": tr("a read that never finishes is set aside so the rest of Arx keeps working"),
          "target": {"thread": "fsworker", "wait": "worker", "path": at, "mount": point,
                     "uid": fusefence.owner_of(mount), "aborted": aborted},
          "fp_key": f"sensor_hung|{point}|worker"}
    with _lock:
        _events.append(ev)
        del _events[:-64]
    _emit(ev)


def _remedy(name: str, kind: str, where: str, path: str | None, mount: dict | None, blocked: float) -> dict:
    """Lo que se hace con un hilo colgado (ver arriba) y el hallazgo que lo cuenta."""
    from arx.i18n import tr
    from arx.modules import fusefence
    aborted = False
    point = mount["point"] if mount else None
    # Solo se marca un FUSE o un sistema de ficheros de red: un disco local lento (o saturado a propósito) nunca, ni
    # la raíz
    user_fuse = mount is not None and fusefence.is_fuse(mount) and fusefence.untrusted({**mount, "point": None})
    # ronda 2 (N6): un FUSE de root que deja colgado a Arx también se marca (no se aborta: solo se avisa)
    remote = mount is not None and point not in ("/", None) and (user_fuse or fusefence.markable(mount))
    waiting = (fusefence.waiting(mount) or 0) if mount is not None and fusefence.is_fuse(mount) else 0
    # revisión L4 ronda 2 (N6): solo el FUSE de un usuario se aborta. El de root o un fuseblk (lxcfs, ntfs-3g) es del
    # sistema: se avisa y no se vuelve a leer; lo que Arx lee de rutas de otros ya va por el trabajador desechable
    if user_fuse and waiting > 0:
        aborted = fusefence.abort(mount)
    if remote or aborted:
        fusefence.note_hung(point, dev=mount.get("dev"))
        _ledger(point, kind, path)
        remote = True
    owner = fusefence.owner_of(mount) if mount else None
    if mount is not None and not remote and not fusefence.is_fuse(mount):
        detail = tr("Arx's {name} thread has been waiting for {s} s on the local filesystem at {mount} ({where}{at}): a "
                    "slow or saturated disk; Arx keeps reading it and the thread goes on when the disk answers",
                    name=name, s=int(blocked), mount=point, where=where, at=f", {path}" if path else "")
    elif aborted:
        detail = tr("the FUSE filesystem at {point} (served by uid {uid}) left Arx's {name} thread waiting for {s} s: "
                    "Arx aborted its connection, the thread came back, and Arx will not read it again (its owner can "
                    "mount it again: fusermount -u {point})", point=point, uid=owner, name=name, s=int(blocked))
    elif kind == "fuse":
        detail = tr("Arx's {name} thread has been stuck for {s} s waiting for the FUSE filesystem {mount} ({where}{at}): "
                    "Arx will not read it again; it is not an account's filesystem Arx may abort, so the thread "
                    "stays there until it answers or someone unmounts it", name=name, s=int(blocked), where=where,
                    at=f", {path}" if path else "", mount=point or tr("that filesystem"))
    else:
        detail = tr("Arx's {name} thread has been stuck for {s} s in a {kind} wait ({where}{at}): Arx will not read "
                    "{mount} again until it answers; if the thread does not come back, the guard restarts itself",
                    name=name, s=int(blocked), kind=kind, where=where,
                    at=f", {path}" if path else "", mount=point or tr("that filesystem"))
    return {"sev": "med" if mount is not None and not remote else "high", "kind": "sensor_hung",
            "item": point or name, "detail": detail,
            "why": tr("a read that never finishes is set aside so the rest of Arx keeps working"),
            "target": {"thread": name, "wait": kind, "where": where, "path": path, "mount": point, "uid": owner,
                       "aborted": aborted},
            "fp_key": f"sensor_hung|{point or name}|{kind}"}


def _ledger(point: str | None, kind: str, path: str | None) -> None:
    """Lo que colgó a Arx, en /run (sobrevive al reinicio ordenado, no al del equipo): tras arrancar, no se vuelve a entrar."""
    if not point:
        return
    try:
        os.makedirs(os.path.dirname(LEDGER), mode=0o700, exist_ok=True)
        try:
            with open(LEDGER, encoding="utf-8", newline="\n") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        data[point] = {"kind": kind, "path": path, "at": time.time()}
        data = dict(list(data.items())[-64:])
        tmp = f"{LEDGER}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, LEDGER)
    except OSError:
        pass


def load_ledger() -> None:
    """Al arrancar: lo que colgó a Arx antes del reinicio vuelve a quedar fuera (hasta 24 h)."""
    from arx.modules import fusefence
    try:
        with open(LEDGER, encoding="utf-8", newline="\n") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return
    for point, e in (data or {}).items():
        try:
            age = time.time() - float(e.get("at") or 0)
        except (TypeError, ValueError, AttributeError):
            continue
        if isinstance(point, str) and point.startswith("/") and 0 <= age < fusefence.HUNG_TTL_S:
            fusefence.note_hung(point, fusefence.HUNG_TTL_S - age)


def _restart(name: str, kind: str, where: str, path: str | None, mount: dict | None, blocked: float) -> None:
    """Reinicio ordenado: lo único que libera un hilo atrapado en el núcleo. Se anota y se sale con EX_TEMPFAIL
    (systemd lo vuelve a arrancar). Fuera del servicio (pruebas, la CLI) no se sale nunca."""
    _ledger(mount["point"] if mount else None, kind, path)
    if os.environ.get("INVOCATION_ID") is None or not _started[0]:
        return
    try:
        from arx.modules import response
        response.record({"kind": "guard_restart_hung", "sev": "high", "thread": name, "wait": kind, "where": where,
                         "path": path, "blocked_s": int(blocked)})
    except Exception:  # noqa: BLE001 - reiniciar no depende de poder escribirlo
        pass
    os._exit(RESTART_EXIT)


def take_findings() -> list[dict]:
    with _lock:
        out, _events[:] = list(_events), []
    return out


def in_service() -> bool:
    """¿Corre como el servicio (systemd, root, Linux)? Solo ahí tiene sentido (y permiso) vigilar /proc/self/task y
    abortar una conexión de fusectl."""
    return sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0 \
        and bool(os.environ.get("INVOCATION_ID")) and os.path.isdir(PROC_TASK)


def start() -> None:
    """El hilo que vigila a los demás (lo arranca el guardián una vez)."""
    if _started[0]:
        return
    _started[0] = True
    load_ledger()

    def loop() -> None:
        while True:
            time.sleep(SCAN_S)
            try:
                scan()
            except Exception:  # noqa: BLE001 - vigilar nunca tumba a nadie
                pass
    threading.Thread(target=loop, name="arx-hangguard", daemon=True).start()

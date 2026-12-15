#!/usr/bin/env python3
"""Arx · parar un arx-gate ANTERIOR a 0.1.2 sin que se cuelgue (revisión 0.1.2, gatefix, segunda pasada).

Lo ejecutan el preinst del .deb y el %pre del .rpm del paquete NUEVO, solo si se actualiza desde una versión anterior a
0.1.2 (el código va dentro del script, en base64: el paquete nuevo aún no está en el disco). Python 3.6+, sin nada de
Arx (el Arx instalado es el viejo).

Por qué: un gate anterior a 0.1.2 abría su grupo de PERMISO de fanotify con el número de descriptor más bajo y no
atendía SIGTERM. Al pararlo, el núcleo soltaba antes su grupo de notificación (marca de todo el disco de datos), y
soltarlo espera a cada tarea que aguarda un permiso con una marca suya fijada: quien abriera /etc/shadow, un cebo o un
fichero sensible en ese instante dejaba el gate en D para siempre (fsnotify_destroy_group), y detrás sudo, systemctl…
El gate nuevo ya sale limpio; el viejo hay que pararlo desde fuera:

  A) pidfd_getfd: una copia del grupo de permiso del gate viejo. Con ella, sus marcas fuera (FAN_MARK_FLUSH: no entra
     ningún permiso nuevo) y «permitir» a todo lo que espere, también a lo que el gate leyó y no llegó a contestar
     (la respuesta va por número de descriptor: se prueban todos), hasta que el gate termine de salir. Nadie queda
     esperando, así que soltar sus grupos no espera a nadie.
  B) Si A no puede (EPERM con la autoprotección de 0.1.1.1, que niega adjuntarse al gate; un núcleo < 5.6): se para
     sin esperar y se vigila. Si un hilo del gate se queda más de STUCK_S en fsnotify_destroy_group, las tareas que
     llevan ese tiempo esperando un permiso de fanotify reciben SIGKILL (su espera se puede matar: eso suelta al gate),
     nunca pid 1, ni un hilo del núcleo, ni este proceso ni sus padres (dpkg, apt). Se anota a quién y qué abría.

Lo hecho va a la salida de errores (dpkg/rpm lo muestran) y, si existe /var/lib/arx, a /var/lib/arx/gate-upgrade.jsonl.
Sale 0 con el gate parado (o sin gate que parar) y 1 si no pudo; quien lo llama entonces hace `systemctl stop`.

  python3 gate-rescue.py            (en los scripts: python3 -c '…exec(base64…)' <b64>)
"""
import ctypes
import json
import os
import signal
import struct
import subprocess
import sys
import time

UNIT = "arx-gate.service"
LOG = "/var/lib/arx/gate-upgrade.jsonl"
FAN_CLASS_CONTENT = 0x4
FAN_MARK_FLUSH, FAN_MARK_MOUNT, FAN_MARK_FILESYSTEM = 0x80, 0x10, 0x100
FAN_ALLOW = 0x01
FAN_PERM_EVENTS = 0x00010000 | 0x00020000 | 0x00040000   # OPEN_PERM, ACCESS_PERM, OPEN_EXEC_PERM
AT_FDCWD = -100
SYS_PIDFD_OPEN, SYS_PIDFD_GETFD = 434, 438   # iguales en x86_64 y aarch64 (y el resto desde 5.1/5.6)
EVENT = struct.Struct("=IBBHQii")
RESPONSE = struct.Struct("=iI")
EXIT_S = 90.0        # lo que se espera a que el gate viejo termine de salir
STUCK_S = 1.0        # en fsnotify_destroy_group más que esto no es un paso normal: alguien lo retiene
SWEEP_FDS = 1024     # números de descriptor que se prueban para lo leído y no contestado


def log(msg, **rec):
    sys.stderr.write("arx: %s\n" % msg)
    sys.stderr.flush()
    if os.path.isdir(os.path.dirname(LOG)):
        try:
            with open(LOG, "a") as f:
                f.write(json.dumps(dict(rec, at=time.time(), msg=msg)) + "\n")
        except OSError:
            pass


def _read(path, limit=65536):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def task_state(pid, tid):
    s = _read("/proc/%d/task/%d/stat" % (pid, tid), 4096)
    try:
        return s.rsplit(")", 1)[1].split()[0]
    except IndexError:
        return "gone"


def tasks(pid):
    try:
        return [int(t) for t in os.listdir("/proc/%d/task" % pid)]
    except OSError:
        return []


def start_of(pid):
    try:
        return int(_read("/proc/%d/stat" % pid, 4096).rsplit(")", 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def exited(pid, start=None):
    """Del todo: sin /proc/<pid>, solo hilos zombis (el bloqueo se queda en el último hilo, dentro de do_exit) u otro
    proceso con ese número (`start`: el arranque del de antes)."""
    if start is not None and start_of(pid) not in (start, None):
        return True
    return all(task_state(pid, t) in ("Z", "X", "gone") for t in tasks(pid))


def stack(pid, tid):
    """Las funciones de la pila del núcleo de esa tarea (o su wchan si no hay /proc/<pid>/stack)."""
    text = _read("/proc/%d/task/%d/stack" % (pid, tid))
    if text:
        return [ln.split()[1].split("+")[0] for ln in text.splitlines() if len(ln.split()) > 1]
    w = _read("/proc/%d/task/%d/wchan" % (pid, tid), 256).strip()
    return [w] if w and w != "0" else []


def main_pid():
    try:
        out = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", UNIT], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=20).stdout.decode().strip()
        return int(out or 0)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def perm_fd(pid):
    """El descriptor del grupo de PERMISO de fanotify del proceso (clase CONTENT o PRE_CONTENT)."""
    try:
        fds = os.listdir("/proc/%d/fd" % pid)
    except OSError:
        return None
    for fd in fds:
        try:
            if "fanotify" not in os.readlink("/proc/%d/fd/%s" % (pid, fd)):
                continue
        except OSError:
            continue
        for line in _read("/proc/%d/fdinfo/%s" % (pid, fd)).splitlines():
            if line.startswith("fanotify flags:"):
                try:
                    flags = int(line.split()[1].split(":")[1], 16)
                except (IndexError, ValueError):
                    continue
                if flags & 0xC:
                    return int(fd)
    return None


def _libc():
    lc = ctypes.CDLL(None, use_errno=True)
    lc.syscall.restype = ctypes.c_long
    lc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    return lc


def getfd(pid, fd):
    """Una copia del descriptor `fd` del proceso (pidfd_getfd), o (None, errno)."""
    lc = _libc()
    pidfd = lc.syscall(SYS_PIDFD_OPEN, pid, 0)
    if pidfd < 0:
        return None, ctypes.get_errno()
    try:
        got = lc.syscall(SYS_PIDFD_GETFD, pidfd, fd, 0)
        return (int(got), 0) if got >= 0 else (None, ctypes.get_errno())
    finally:
        os.close(pidfd)


def flush(group):
    lc = _libc()
    for how in (0, FAN_MARK_MOUNT, FAN_MARK_FILESYSTEM):
        lc.fanotify_mark(group, FAN_MARK_FLUSH | how, 0, AT_FDCWD, None)


def allow_queued(group):
    """«Permitir» a lo que espera en la cola del grupo (no bloqueante). Cuántos."""
    n = 0
    while True:
        try:
            data = os.read(group, 65536)
        except OSError:
            return n
        if not data:
            return n
        off = 0
        while off + EVENT.size <= len(data):
            length, _v, _r, _ml, mask, efd, _pid = EVENT.unpack_from(data, off)
            if length < EVENT.size:
                break
            off += length
            if efd < 0:
                continue
            try:
                if mask & FAN_PERM_EVENTS:
                    os.write(group, RESPONSE.pack(efd, FAN_ALLOW))
                    n += 1
            except OSError:
                pass
            finally:
                try:
                    os.close(efd)
                except OSError:
                    pass


def allow_read(group, fds=SWEEP_FDS):
    """«Permitir» a lo que el gate leyó y no contestó: el núcleo busca la respuesta por número de descriptor en la
    lista de lo leído; los que no estén dan ENOENT y no cambian nada. Cuántos casaron."""
    n = 0
    for fd in range(fds):
        try:
            os.write(group, RESPONSE.pack(fd, FAN_ALLOW))
            n += 1
        except OSError:
            continue
    return n


def ancestors(pid=None):
    out, pid = set(), os.getpid() if pid is None else pid
    while pid > 1 and pid not in out:
        out.add(pid)
        try:
            pid = int(_read("/proc/%d/stat" % pid, 4096).rsplit(")", 1)[1].split()[1])
        except (IndexError, ValueError):
            break
    return out


def _kthread(pid):
    try:
        flags = int(_read("/proc/%d/stat" % pid, 4096).rsplit(")", 1)[1].split()[6])
    except (IndexError, ValueError):
        return True
    return bool(flags & 0x00200000)   # PF_KTHREAD


def fanotify_waiters(skip):
    """{(pid, tid): {…}} de las tareas en D esperando una respuesta de permiso de fanotify."""
    out = {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        pid = int(p)
        if pid in skip or pid <= 2:
            continue
        for tid in tasks(pid):
            if task_state(pid, tid) != "D":
                continue
            st = stack(pid, tid)
            if any(f in ("fanotify_get_response", "fanotify_handle_event") for f in st):
                out[(pid, tid)] = {"pid": pid, "tid": tid, "stack": st[:4]}
    return out


def _who(pid):
    return {"comm": _read("/proc/%d/comm" % pid, 64).strip(),
            "cmd": _read("/proc/%d/cmdline" % pid, 300).replace("\0", " ").strip(),
            "cgroup": _read("/proc/%d/cgroup" % pid, 300).strip().rsplit(":", 1)[-1]}


def _stop(no_block=True):
    try:
        subprocess.run(["systemctl", "stop"] + (["--no-block"] if no_block else []) + [UNIT],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    except (OSError, subprocess.SubprocessError):
        pass


def rescue(pid, stop, use_getfd=True, exit_s=EXIT_S, stuck_s=STUCK_S, kill=os.kill, now=time.monotonic):
    """Para el gate `pid` con `stop()` sin que se cuelgue. Devuelve un resumen ({"exited", "how", "allowed",
    "killed"}). Separado de systemd para el lab (lab/fanotify-order.py lo usa con un gate viejo de mentira)."""
    res = {"exited": False, "how": None, "allowed": 0, "killed": []}
    group, err = (None, None)
    start = start_of(pid)
    fd = perm_fd(pid)
    if use_getfd and fd is not None:
        group, err = getfd(pid, fd)
    if group is not None:
        res["how"] = "A"
        try:
            os.set_blocking(group, False)    # el gate viejo tolera EAGAIN si nos llevamos su evento
            flush(group)
            res["allowed"] += allow_queued(group) + allow_read(group)
            stop()
            until = now() + exit_s
            last_sweep = 0.0
            while now() < until and not exited(pid, start):
                res["allowed"] += allow_queued(group)
                if now() - last_sweep > 0.2:
                    last_sweep = now()
                    res["allowed"] += allow_read(group)
                time.sleep(0.01)
            res["allowed"] += allow_queued(group) + allow_read(group)
        finally:
            os.close(group)              # ya sin el gate: el núcleo suelta el grupo y contesta lo que quedara
        res["exited"] = exited(pid, start)
        if res["exited"]:
            return res
    else:
        res["how"] = "B"
        res["getfd_errno"] = err
        stop()
    # B (o A sin salir a tiempo): vigilar y, si se queda en fsnotify_destroy_group, matar a quien lo retiene
    skip = ancestors() | {pid}
    until, stuck_since, seen = now() + exit_s, None, {}
    while now() < until and not exited(pid, start):
        destroying = any("fsnotify_destroy_group" in stack(pid, t) for t in tasks(pid))
        stuck_since = (stuck_since or now()) if destroying else None
        waiting = fanotify_waiters(skip) if destroying else {}
        for k in list(seen):
            if k not in waiting:
                seen.pop(k)
        for k in waiting:
            seen.setdefault(k, now())
        if stuck_since is not None and now() - stuck_since >= stuck_s:
            for (wpid, wtid), since in list(seen.items()):
                if now() - since < stuck_s or wpid in skip or _kthread(wpid):
                    continue
                who = dict(waiting[(wpid, wtid)], **_who(wpid))
                try:
                    kill(wpid, signal.SIGKILL)
                    res["killed"].append(who)
                    log("the old arx-gate was stuck letting go of fanotify; killed pid %d (%s) waiting for its answer"
                        % (wpid, who["comm"]), action="killed_waiter", **who)
                except OSError:
                    pass
                seen.pop((wpid, wtid), None)
        time.sleep(0.1)
    res["exited"] = exited(pid, start)
    return res


def main(argv=None):
    if not sys.platform.startswith("linux"):
        return 1
    pid = main_pid()
    if not pid:
        _stop(no_block=False)            # sin proceso: lo que quede de la unidad (activating, auto-restart)
        return 0
    res = rescue(pid, _stop)
    if res["exited"]:
        _stop(no_block=False)            # la unidad, ya sin proceso, queda parada del todo
    log("old arx-gate stopped for the upgrade (%s): %s" % (
        res["how"], "clean" if res["exited"] and not res["killed"] else
        "%d waiter(s) killed" % len(res["killed"]) if res["exited"] else "it did NOT exit"),
        action="gate_upgrade_stop", pid=pid, how=res["how"], allowed=res["allowed"], killed=len(res["killed"]),
        exited=res["exited"], getfd_errno=res.get("getfd_errno"))
    return 0 if res["exited"] else 1


if __name__ == "__main__":
    sys.exit(main())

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
  B) Si A no puede (EPERM con la autoprotección de 0.1.1.1, que niega adjuntarse al gate; un núcleo < 5.6; un RHEL
     con deny_ptrace): se para sin esperar y se vigila. Si un hilo del gate se queda en fsnotify_destroy_group, puede
     haber que matar a quien espera (su espera se puede matar: eso suelta al gate). Pero solo a quien espera AL GATE
     (revisión: otro producto con grupo de permiso, fapolicyd, un antivirus en acceso, puede tardar en contestar y quien
     le espera también fija la marca del gate un rato). Antes de pararlo se guardan las marcas de su grupo de permiso
     (fdinfo, que la autoprotección deja leer) y las de los demás grupos de permiso del host; de cada tarea que espera
     se mira qué abre o ejecuta (/proc/<pid>/syscall y su memoria):
       · solo lo marca el gate (o no hay otro grupo de permiso en el host): SIGKILL a los STUCK_S;
       · lo marcan el gate y otro, o no se sabe qué abre: a los AMBIGUOUS_S (el otro producto ya habrá contestado);
       · lo marca otro y no el gate: nunca;
       · el init de un contenedor: solo con la certeza del primer caso.
     Se mata por pidfd (pidfd_open y pidfd_send_signal), comprobando otra vez arranque, estado D y pila: nunca a otro
     proceso que herede el número. Ni pid 1, ni hilos del núcleo, ni este proceso ni sus padres (dpkg, apt).

Durante la ventana de la actualización, lo que el gate viejo estaba decidiendo se permite (A contesta «permitir»; en B,
el núcleo lo permite al soltar el grupo): es la misma regla de fallo abierto del gate.

Lo hecho va a la salida de errores (dpkg/rpm lo muestran) y, si existe /var/lib/arx, a /var/lib/arx/gate-upgrade.jsonl
(de quien se mató, solo su nombre de proceso, pid y cgroup).
Sale 0 con el gate parado (o sin gate que parar) y 1 si no pudo; quien lo llama entonces hace `systemctl stop`.

  python3 gate-rescue.py            (en los scripts: python3 -c '…exec(base64…)' <b64>)
"""
import ctypes
import json
import os
import platform
import re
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
AMBIGUOUS_S = 30.0   # quien quizá espera a otro producto: ese ya habrá contestado
SYS_PIDFD_SEND_SIGNAL = 424
WAIT_FRAMES = ("fanotify_get_response", "fanotify_handle_event")   # el marco de arriba de quien espera un permiso
DESTROY_FRAME = "fsnotify_destroy_group"
FAN_OPEN_PERM, FAN_OPEN_EXEC_PERM, FAN_EVENT_ON_CHILD = 0x00010000, 0x00040000, 0x08000000
# las llamadas que esperan un permiso al abrir o ejecutar: número → (argumento del dirfd o None, argumento de la ruta,
# ¿ejecuta?)
OPEN_CALLS = {
    "x86_64": {2: (None, 0, False), 85: (None, 0, False), 257: (0, 1, False), 437: (0, 1, False),
               59: (None, 0, True), 322: (0, 1, True)},
    "aarch64": {56: (0, 1, False), 437: (0, 1, False), 221: (None, 0, True), 281: (0, 1, True)},
}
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


def boot_ticks():
    """Ahora, en las mismas unidades que el arranque de /proc/<pid>/stat (tics de reloj desde el arranque)."""
    try:
        return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK"))
    except (AttributeError, OSError, ValueError):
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


def group_marks(pid, fd):
    """Las marcas de un grupo de fanotify (de su fdinfo): {"ino": {(sdev, ino): máscara}, "sb": {sdev: máscara},
    "mnt": {mnt_id: máscara}}. sdev es el número de dispositivo del núcleo (major << 20 | minor)."""
    out = {"ino": {}, "sb": {}, "mnt": {}}
    for line in _read("/proc/%d/fdinfo/%d" % (pid, fd), 1 << 20).splitlines():
        if not line.startswith("fanotify ") or line.startswith("fanotify flags:"):
            continue
        f = dict(kv.split(":", 1) for kv in line[9:].split() if ":" in kv)
        try:
            mask = int(f.get("mask", "0"), 16)
            if "ino" in f:
                key, kind = (int(f["sdev"], 16), int(f["ino"], 16)), "ino"
            elif "mnt_id" in f:
                key, kind = int(f["mnt_id"], 16), "mnt"
            elif "sdev" in f:
                key, kind = int(f["sdev"], 16), "sb"
            else:
                continue
        except (KeyError, ValueError):
            continue
        out[kind][key] = out[kind].get(key, 0) | mask
    return out


def perm_groups(skip):
    """[(pid, fd)] de cada grupo de PERMISO de fanotify del host, salvo los de los procesos de `skip`."""
    out = []
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) in skip:
            continue
        fd = perm_fd(int(p))
        if fd is not None:
            out.append((int(p), fd))
    return out


def merge_marks(groups):
    out = {"ino": {}, "sb": {}, "mnt": {}}
    for pid, fd in groups:
        for kind, marks in group_marks(pid, fd).items():
            for k, m in marks.items():
                out[kind][k] = out[kind].get(k, 0) | m
    return out


def _kdev(st_dev):
    return os.major(st_dev) << 20 | os.minor(st_dev)


def _identity(path):
    """(dispositivo, inodo) del fichero, de su carpeta y su montaje, sin abrirlo de verdad (O_PATH no pasa por
    fanotify: ni el gate ni otro producto retienen esto)."""
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        m = re.search(r"^mnt_id:\s*(\d+)", _read("/proc/self/fdinfo/%d" % fd), re.M)
        mnt = int(m.group(1)) if m else None
    finally:
        os.close(fd)
    try:
        pst = os.stat(os.path.dirname(path.rstrip("/")) or "/")
        parent = (_kdev(pst.st_dev), pst.st_ino)
    except OSError:
        parent = None
    return {"file": (_kdev(st.st_dev), st.st_ino), "parent": parent, "mnt": mnt}


def _read_cstr(pid, addr, limit=4096):
    """Una cadena C de la memoria del proceso, página a página: leer de un golpe más allá del final de su pila (donde
    están argv y el entorno) fallaba entero (EIO) y la tarea quedaba «sin saber qué abre»."""
    out = b""
    try:
        with open("/proc/%d/mem" % pid, "rb", buffering=0) as m:
            while len(out) < limit:
                m.seek(addr + len(out))
                chunk = m.read(4096 - (addr + len(out)) % 4096)
                if not chunk:
                    break
                if b"\0" in chunk:
                    return (out + chunk.split(b"\0", 1)[0]).decode("utf-8", "surrogateescape")
                out += chunk
    except (OSError, ValueError, OverflowError):
        pass
    return out.decode("utf-8", "surrogateescape") if out and len(out) < limit else None


def target_of(pid, tid):
    """Lo que abre o ejecuta la tarea, parada a mitad de la llamada: {"file", "parent", "mnt", "exec"} o None si no se
    sabe (otra llamada, memoria ilegible, un fichero que ya no está)."""
    parts = _read("/proc/%d/task/%d/syscall" % (pid, tid), 512).split()
    try:
        nr, args = int(parts[0]), [int(a, 16) for a in parts[1:7]]
    except (IndexError, ValueError):
        return None
    spec = OPEN_CALLS.get(platform.machine(), {}).get(nr)
    if spec is None:
        return None
    dirarg, patharg, is_exec = spec
    path = _read_cstr(pid, args[patharg])
    if not path:
        return None
    if path.startswith("/"):
        full = "/proc/%d/root%s" % (pid, path)          # su raíz: la de un contenedor, también
    else:
        dirfd = ctypes.c_int32(args[dirarg] & 0xffffffff).value if dirarg is not None else AT_FDCWD
        full = ("/proc/%d/cwd/" % pid if dirfd == AT_FDCWD else "/proc/%d/fd/%d/" % (pid, dirfd)) + path
    ident = _identity(full)
    if ident is not None:
        ident["exec"] = is_exec
    return ident


def _hits(t, marks):
    """¿Hay en `marks` una marca que pide un permiso para lo que hace `t`?"""
    want = FAN_OPEN_PERM | (FAN_OPEN_EXEC_PERM if t.get("exec") else 0)
    if marks["ino"].get(t["file"], 0) & want:
        return True
    pm = marks["ino"].get(t["parent"], 0) if t.get("parent") else 0
    if pm & want and pm & FAN_EVENT_ON_CHILD:
        return True
    if marks["sb"].get(t["file"][0], 0) & want:
        return True
    return t.get("mnt") is not None and bool(marks["mnt"].get(t["mnt"], 0) & want)


def verdict(t, gate_marks, other_marks, others):
    """«gate» (espera al gate con certeza), «maybe» (no se sabe) u «other» (espera a otro producto)."""
    if not others:
        return "gate"        # no hay más grupos de permiso en el host: solo puede esperar al gate
    if t is None:
        return "maybe"
    g, o = _hits(t, gate_marks), _hits(t, other_marks)
    if g and not o:
        return "gate"
    if o and not g:
        return "other"
    return "maybe"


def container_init(pid):
    m = re.search(r"^NSpid:\s*(.*)$", _read("/proc/%d/status" % pid), re.M)
    ids = m.group(1).split() if m else []
    return len(ids) > 1 and ids[-1] == "1"


def kill_exact(pid, tid, start):
    """SIGKILL a ESE proceso: por pidfd y comprobado otra vez después de abrirlo (mismo arranque, en D, esperando a
    fanotify en lo alto de su pila). Nunca a otro que herede el número. ¿Se mandó?"""
    lc = _libc()
    pidfd = lc.syscall(SYS_PIDFD_OPEN, pid, 0)
    if pidfd < 0:
        return False
    try:
        if start is None or start_of(pid) != start or task_state(pid, tid) != "D":
            return False
        if stack(pid, tid)[:1] not in [[f] for f in WAIT_FRAMES]:
            return False
        return lc.syscall(SYS_PIDFD_SEND_SIGNAL, pidfd, signal.SIGKILL, None, 0) == 0
    finally:
        os.close(int(pidfd))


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
            if st[:1] and st[0] in WAIT_FRAMES:
                out[(pid, tid)] = {"pid": pid, "tid": tid}
    return out


def _who(pid):
    """Lo que se anota de quien se mató: nombre de proceso, pid y cgroup (sin su línea de órdenes)."""
    return {"pid": pid, "comm": _read("/proc/%d/comm" % pid, 64).strip(),
            "cgroup": _read("/proc/%d/cgroup" % pid, 300).strip().rsplit(":", 1)[-1]}


def _stop(no_block=True):
    try:
        subprocess.run(["systemctl", "stop"] + (["--no-block"] if no_block else []) + [UNIT],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    except (OSError, subprocess.SubprocessError):
        pass


def rescue(pid, stop, use_getfd=True, exit_s=EXIT_S, stuck_s=STUCK_S, ambiguous_s=AMBIGUOUS_S, kill=kill_exact,
           now=time.monotonic):
    """Para el gate `pid` con `stop()` sin que se cuelgue. Devuelve un resumen ({"exited", "how", "allowed",
    "killed", "spared"}). Separado de systemd para el lab (lab/fanotify-order.py lo usa con un gate viejo de
    mentira)."""
    res = {"exited": False, "how": None, "allowed": 0, "killed": [], "spared": 0}
    group, err = (None, None)
    start = start_of(pid)
    fd = perm_fd(pid)
    skip = ancestors() | {pid}
    # antes de pararlo (y antes de A, que quita sus marcas): las marcas de su grupo de permiso y las de los demás
    gate_marks = group_marks(pid, fd) if fd is not None else {"ino": {}, "sb": {}, "mnt": {}}
    others = perm_groups(skip)
    other_marks = merge_marks(others)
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
    # B (o A sin salir a tiempo): vigilar y, si se queda en fsnotify_destroy_group, matar a quien lo retiene a ÉL
    until, stuck_since, seen, stuck_ticks = now() + exit_s, None, {}, None
    while now() < until and not exited(pid, start):
        destroying = any(stack(pid, t)[:1] == [DESTROY_FRAME] for t in tasks(pid))
        if destroying and stuck_since is None:
            stuck_ticks = boot_ticks()   # quien arranque después no pudo fijar sus marcas: no lo retiene él
        stuck_since = (stuck_since or now()) if destroying else None
        waiting = fanotify_waiters(skip) if destroying else {}
        for k in list(seen):
            if k not in waiting:
                seen.pop(k)
        for k in waiting:
            if k not in seen:
                v = verdict(target_of(*k), gate_marks, other_marks, bool(others))
                wstart = start_of(k[0])
                if v == "gate" and stuck_ticks is not None and wstart is not None and wstart > stuck_ticks:
                    v = "late"   # espera al gate, pero empezó cuando ya se estaba soltando: el gate saldrá y pasará
                seen[k] = {"since": now(), "start": wstart, "verdict": v, "init": container_init(k[0])}
                if v != "gate":
                    res["spared"] += 1
        if stuck_since is not None and now() - stuck_since >= stuck_s:
            for (wpid, wtid), w in list(seen.items()):
                wait = {"gate": stuck_s, "maybe": ambiguous_s}.get(w["verdict"])
                if wait is None or (w["init"] and w["verdict"] != "gate"):
                    continue             # espera a otro producto, o el init de un contenedor sin certeza: nunca
                if now() - w["since"] < wait or wpid in skip or _kthread(wpid):
                    continue
                who = dict(_who(wpid), why=w["verdict"])
                if kill(wpid, wtid, w["start"]):
                    res["killed"].append(who)
                    log("the old arx-gate was stuck letting go of fanotify; killed pid %d (%s) waiting for its answer"
                        % (wpid, who["comm"]), action="killed_waiter", **who)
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
        spared=res["spared"], exited=res["exited"], getfd_errno=res.get("getfd_errno"))
    return 0 if res["exited"] else 1


if __name__ == "__main__":
    sys.exit(main())

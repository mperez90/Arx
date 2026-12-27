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
     le espera también fija la marca del gate un rato):
       · candidatos, solo quien ya esperaba en el primer barrido tras verlo en fsnotify_destroy_group (~100 ms): quien
         llega después no pudo fijar sus marcas y pasa solo en cuanto muere quien sí lo retiene. Si una tarea despierta
         (cambian sus voluntary_ctxt_switches), lo de ahora es otra espera y deja de ser candidata;
       · de cada una se mira qué abre o ejecuta (/proc/<pid>/task/<tid>/syscall y su memoria) y se resuelve como lo
         resuelve ELLA (su raíz, su cwd o su dirfd y sus montajes: openat2 con RESOLVE_IN_ROOT o RESOLVE_BENEATH si no
         ve lo mismo que este proceso), con el dispositivo del superbloque de su montaje (mountinfo), y se compara
         con las marcas de los grupos de permiso del gate (guardadas antes de pararlo) y de los demás del host (leídas
         otra vez justo antes de matar): solo las del gate, o no hay otro grupo de permiso → SIGKILL a STUCK_S; las del
         gate y otro, o no se puede asegurar (un ejecutable con otro grupo, openat2 con su propio «resolve», otra raíz
         sin openat2, overlayfs, algo ilegible) → a AMBIGUOUS_S; solo las de otro → nunca; el init de un contenedor,
         solo con la certeza del primer caso;
       · cualquier error leyendo /proc que no sea «ya no está» (EACCES, EPERM, un fdinfo que no se entiende) es
         «no se sabe», nunca «no hay otro producto»;
       · se mata por pidfd (pidfd_open y pidfd_send_signal), comprobando otra vez arranque, estado D, pila y que no ha
         despertado: nunca a otro proceso que herede el número. Ni pid 1, ni hilos del núcleo, ni este proceso ni sus
         padres (dpkg, apt).

Lo hecho va a la salida de errores (dpkg/rpm lo muestran) y, si existe /var/lib/arx, a /var/lib/arx/gate-upgrade.jsonl
(de quien se mató, solo su nombre de proceso, pid y cgroup).
Sale 0 con el gate parado (o sin gate que parar) y 1 si no pudo; quien lo llama entonces hace `systemctl stop`.

  python3 gate-rescue.py            (en los scripts: python3 -c '…exec(base64…)' <b64>)
"""
import ctypes
import errno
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
# argumento de las flags o None, clase: open, openat2 o exec)
OPEN_CALLS = {
    "x86_64": {2: (None, 0, 1, "open"), 85: (None, 0, None, "open"), 257: (0, 1, 2, "open"),
               437: (0, 1, None, "openat2"), 59: (None, 0, None, "exec"), 322: (0, 1, None, "exec")},
    "aarch64": {56: (0, 1, 2, "open"), 437: (0, 1, None, "openat2"), 221: (None, 0, None, "exec"),
                281: (0, 1, None, "exec")},
}
SYS_OPENAT2 = 437
RESOLVE_NO_MAGICLINKS, RESOLVE_BENEATH, RESOLVE_IN_ROOT = 0x02, 0x08, 0x10
CANDIDATE_S = 0.1    # quien retiene al gate ya esperaba al empezar a soltarse: solo los del primer barrido (y ~100 ms)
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


class Unknown(Exception):
    """No se pudo leer algo que hace falta para decidir (un error que no es «ya no está»): nunca se da por sabido."""


def _read_all(path):
    """El fichero entero (fdinfo, mountinfo: sin tope, para no decidir con una lista cortada). None si ya no está
    (el proceso o el descriptor se fueron); Unknown con cualquier otro error (EACCES, EPERM, EIO…)."""
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "surrogateescape")
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise Unknown("%s: %s" % (path, os.strerror(e.errno or 0)))


def _listdir(path):
    try:
        return os.listdir(path)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise Unknown("%s: %s" % (path, os.strerror(e.errno or 0)))


def fanotify_groups(pid):
    """[(fd, flags, fdinfo)] de TODOS los grupos de fanotify del proceso; None si ya no está; Unknown si algo no se
    puede leer (o su fdinfo no dice qué grupo es)."""
    fds = _listdir("/proc/%d/fd" % pid)
    if fds is None:
        return None
    out = []
    for fd in fds:
        try:
            link = os.readlink("/proc/%d/fd/%s" % (pid, fd))
        except OSError as e:
            if e.errno in (errno.ENOENT, errno.ESRCH):
                continue                         # se cerró entre medias
            raise Unknown("/proc/%d/fd/%s: %s" % (pid, fd, os.strerror(e.errno or 0)))
        if link != "anon_inode:[fanotify]":
            continue                             # (un fichero cuya ruta diga «fanotify» no es un grupo)
        info = _read_all("/proc/%d/fdinfo/%s" % (pid, fd))
        if info is None:
            continue
        m = re.search(r"^fanotify flags:([0-9a-f]+)", info, re.M)
        if not m:
            raise Unknown("fanotify fdinfo of %d/%s unreadable" % (pid, fd))
        out.append((int(fd), int(m.group(1), 16), info))
    return out


def perm_fd(pid):
    """El descriptor del (primer) grupo de PERMISO de fanotify del proceso (clase CONTENT o PRE_CONTENT), o None."""
    try:
        groups = fanotify_groups(pid) or []
    except Unknown:
        return None
    return next((fd for fd, flags, _info in groups if flags & 0xC), None)


def parse_marks(info):
    """Las marcas de un grupo, de su fdinfo entero: {"ino": {(sdev, ino): máscara}, "sb": {sdev: máscara},
    "mnt": {mnt_id: máscara}} (sdev, el dispositivo del superbloque en el núcleo: major << 20 | minor). Una línea
    que no se entiende (cortada, un formato nuevo): Unknown."""
    out = {"ino": {}, "sb": {}, "mnt": {}}
    for line in info.splitlines():
        if not line.startswith("fanotify ") or line.startswith("fanotify flags:"):
            continue
        f = dict(kv.split(":", 1) for kv in line[9:].split() if ":" in kv)
        try:
            mask = int(f["mask"], 16)
            if "ino" in f:
                key, kind = (int(f["sdev"], 16), int(f["ino"], 16)), "ino"
            elif "mnt_id" in f:
                key, kind = int(f["mnt_id"], 16), "mnt"
            elif "sdev" in f:
                key, kind = int(f["sdev"], 16), "sb"
            else:
                raise KeyError("kind")
        except (KeyError, ValueError):
            raise Unknown("fanotify mark not understood: %r" % line[:120])
        out[kind][key] = out[kind].get(key, 0) | mask
    return out


def _empty_marks():
    return {"ino": {}, "sb": {}, "mnt": {}}


def _merge(into, marks):
    for kind, ms in marks.items():
        for k, m in ms.items():
            into[kind][k] = into[kind].get(k, 0) | m
    return into


def process_marks(pid):
    """(las marcas de todos sus grupos de permiso, ¿tiene alguno?, ¿todo legible?)."""
    try:
        groups = fanotify_groups(pid)
        marks, any_perm = _empty_marks(), False
        for _fd, flags, info in groups or []:
            if flags & 0xC:
                any_perm = True
                _merge(marks, parse_marks(info))
        return marks, any_perm, True
    except Unknown:
        return _empty_marks(), False, False


def other_groups(skip):
    """Los grupos de permiso del host fuera de `skip`: (marcas de todos, ¿hay alguno?, ¿no se pudo leer alguno?).
    Con un error que no sea «ya no está» no se sabe si hay otro producto: «desconocido», nunca «no hay»."""
    marks, any_perm, unknown = _empty_marks(), False, False
    try:
        pids = [int(p) for p in (_listdir("/proc") or []) if p.isdigit()]
    except Unknown:
        return marks, False, True
    for pid in pids:
        if pid in skip:
            continue
        m, has, ok = process_marks(pid)
        if not ok:
            unknown = True
            continue
        if has:
            any_perm = True
            _merge(marks, m)
    return marks, any_perm, unknown


def _openat2(dirfd, path, flags, resolve):
    """openat2(2) (5.6+): `resolve` con RESOLVE_IN_ROOT/RESOLVE_BENEATH, para resolver una ruta como la ve otro
    proceso (su raíz, sin salirse). Un descriptor, u OSError."""
    how = struct.pack("=QQQ", flags, 0, resolve)
    buf = ctypes.create_string_buffer(how, len(how))
    lc = _libc()
    fd = lc.syscall(SYS_OPENAT2, dirfd, os.fsencode(path), buf, len(how))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(fd)


def _same_root(task):
    """¿Ve la tarea los ficheros como este proceso (misma raíz y mismo espacio de montajes)?"""
    try:
        r, me = os.stat(task + "/root"), os.stat("/")
        return (r.st_dev, r.st_ino) == (me.st_dev, me.st_ino) and \
            os.readlink(task + "/ns/mnt") == os.readlink("/proc/self/ns/mnt")
    except OSError:
        return False


def _resolve(task, base, path, nofollow, same):
    """Un O_PATH (no pasa por fanotify) a `path` como lo resuelve la tarea, o None si no se puede asegurar."""
    flags = os.O_PATH | os.O_CLOEXEC | (os.O_NOFOLLOW if nofollow else 0)
    try:
        if path.startswith("/"):
            if same:
                return os.open(path, flags)
            root = os.open(task + "/root", os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY)
            try:
                return _openat2(root, path, flags, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)
            finally:
                os.close(root)
        bfd = os.open(base, os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY)
        try:
            if same:
                return os.open(path, flags, dir_fd=bfd)
            return _openat2(bfd, path, flags, RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)
        finally:
            os.close(bfd)
    except OSError:
        return None


def _mounts(task):
    """{mnt_id: (sdev, tipo)} de lo que ve la tarea (su mountinfo); Unknown si no se puede leer."""
    text = _read_all(task + "/mountinfo")
    if text is None:
        raise Unknown(task + "/mountinfo")
    out = {}
    for line in text.splitlines():
        pre, _, post = line.partition(" - ")
        f = pre.split()
        try:
            major, minor = f[2].split(":")
            out[int(f[0])] = (int(major) << 20 | int(minor), post.split()[0] if post else "")
        except (IndexError, ValueError):
            continue
    return out


def _key(fd, mounts):
    """(sdev del superbloque, inodo) de un O_PATH, o None. sdev de la línea de su montaje (mnt_id), no de st_dev:
    btrfs da a cada subvolumen otro st_dev y overlayfs sin xino el de la capa de abajo; en overlayfs, el inodo del
    stat tampoco es el que marca fanotify: None."""
    try:
        st = os.fstat(fd)
        m = re.search(r"^mnt_id:\s*(\d+)", _read("/proc/self/fdinfo/%d" % fd), re.M)
    except OSError:
        return None
    mnt = mounts.get(int(m.group(1))) if m else None
    if mnt is None or mnt[1] == "overlay":
        return None
    return (mnt[0], st.st_ino), int(m.group(1))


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
    return None


def _read_mem(pid, addr, size):
    try:
        with open("/proc/%d/mem" % pid, "rb", buffering=0) as m:
            m.seek(addr)
            data = m.read(size)
            return data if len(data) == size else None
    except (OSError, ValueError, OverflowError):
        return None


def target_of(pid, tid):
    """Lo que abre o ejecuta la tarea, parada a mitad de la llamada, resuelto como lo resuelve ELLA (su raíz, su
    cwd o su dirfd, sus montajes): {"file", "parent", "mnt", "exec"}, o {"uncertain": True} si no se puede
    asegurar (otra llamada, memoria ilegible, openat2 con su propio «resolve», otra raíz sin openat2, overlayfs…)."""
    task = "/proc/%d/task/%d" % (pid, tid)
    parts = _read(task + "/syscall", 512).split()
    try:
        nr, args = int(parts[0]), [int(a, 16) for a in parts[1:7]]
    except (IndexError, ValueError):
        return {"uncertain": True}
    spec = OPEN_CALLS.get(platform.machine(), {}).get(nr)
    if spec is None:
        return {"uncertain": True}
    dirarg, patharg, flagsarg, kind = spec
    path = _read_cstr(pid, args[patharg])
    if not path:
        return {"uncertain": True}
    flags = args[flagsarg] if flagsarg is not None else 0
    if kind == "openat2":
        how = _read_mem(pid, args[2], 24)
        if how is None:
            return {"uncertain": True}
        flags, _mode, resolve = struct.unpack("=QQQ", how)
        if resolve:
            return {"uncertain": True}            # resuelve con sus propias reglas: no se reproduce
    dirfd = ctypes.c_int32(args[dirarg] & 0xffffffff).value if dirarg is not None else AT_FDCWD
    base = task + "/cwd" if dirfd == AT_FDCWD else task + "/fd/%d" % dirfd
    same = _same_root(task)
    try:
        mounts = _mounts(task)
    except Unknown:
        return {"uncertain": True}
    nofollow = bool(flags & os.O_NOFOLLOW) and kind != "exec"
    fd = _resolve(task, base, path, nofollow, same)
    if fd is None:
        return {"uncertain": True}
    try:
        got = _key(fd, mounts)
    finally:
        os.close(fd)
    if got is None:
        return {"uncertain": True}
    parent = None
    pdir = os.path.dirname(path.rstrip("/")) or ("/" if path.startswith("/") else ".")
    pfd = _resolve(task, base, pdir, False, same)
    if pfd is not None:
        try:
            pk = _key(pfd, mounts)
            parent = pk[0] if pk else None
        finally:
            os.close(pfd)
    return {"file": got[0], "parent": parent, "mnt": got[1], "exec": kind == "exec"}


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


def verdict(t, gate, others):
    """«gate» (espera al gate con certeza), «maybe» (no se sabe) u «other» (espera a otro producto).
    gate = (marcas, ¿legibles?); others = (marcas, ¿hay alguno?, ¿alguno ilegible?)."""
    gate_marks, gate_ok = gate
    other_marks, any_other, other_unknown = others
    if not any_other and not other_unknown:
        return "gate"        # no hay otro grupo de permiso en el host, seguro: solo puede esperar al gate
    if not gate_ok or t is None or t.get("uncertain") or t.get("exec"):
        return "maybe"       # ejecutar pasa por más de un permiso (el intérprete, binfmt): con otro grupo, sin certeza
    if not _hits(t, gate_marks):
        return "other"       # lo del gate se conoce entero: no le espera a él
    if other_unknown or _hits(t, other_marks):
        return "maybe"
    return "gate"


def container_init(pid):
    m = re.search(r"^NSpid:\s*(.*)$", _read("/proc/%d/status" % pid), re.M)
    ids = m.group(1).split() if m else []
    return len(ids) > 1 and ids[-1] == "1"


def ctx_switches(pid, tid):
    """Las veces que la tarea se durmió por su cuenta: si cambia, despertó (la contestaron, o su grupo contesta a
    otros) y lo de ahora es otra espera."""
    m = re.search(r"^voluntary_ctxt_switches:\s*(\d+)", _read("/proc/%d/task/%d/status" % (pid, tid)), re.M)
    return int(m.group(1)) if m else None


def kill_exact(pid, tid, start, switches):
    """SIGKILL a ESE proceso: por pidfd y comprobado otra vez después de abrirlo (mismo arranque, en D, esperando a
    fanotify en lo alto de su pila y en la MISMA espera: sin despertar desde que se vio). ¿Se mandó?"""
    lc = _libc()
    pidfd = lc.syscall(SYS_PIDFD_OPEN, pid, 0)
    if pidfd < 0:
        return False
    try:
        if start is None or start_of(pid) != start or task_state(pid, tid) != "D":
            return False
        if stack(pid, tid)[:1] not in [[f] for f in WAIT_FRAMES]:
            return False
        if switches is None or ctx_switches(pid, tid) != switches:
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
    # antes de pararlo (y antes de A, que quita sus marcas): las marcas de sus grupos de permiso. Las de los demás se
    # leen otra vez justo antes de matar a nadie
    gm, _has, gate_ok = process_marks(pid)
    gate = (gm, gate_ok)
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
    # B (o A sin salir a tiempo): vigilar y, si se queda en fsnotify_destroy_group, matar a quien lo retiene a ÉL.
    # Candidatos: solo quien ya esperaba en el primer barrido tras verlo ahí (+CANDIDATE_S): quien llega después no
    # pudo fijar sus marcas (ya se estaban quitando) y pasa solo en cuanto muere quien sí lo retiene
    others = other_groups(skip)
    until, stuck_since, seen = now() + exit_s, None, {}
    while now() < until and not exited(pid, start):
        destroying = any(stack(pid, t)[:1] == [DESTROY_FRAME] for t in tasks(pid))
        if not destroying:
            stuck_since, seen = None, {}      # otra vez en marcha: lo visto ya no vale
            time.sleep(0.1)
            continue
        if stuck_since is None:
            stuck_since = now()
        waiting = fanotify_waiters(skip)
        for k in list(seen):
            sw = ctx_switches(*k)
            if k not in waiting or sw != seen[k]["switches"]:
                seen.pop(k)                   # se fue, o despertó: lo de ahora es otra espera
        for k in waiting:
            if k in seen:
                continue
            fresh = now() - stuck_since <= CANDIDATE_S
            v = verdict(target_of(*k), gate, others) if fresh else "late"
            seen[k] = {"since": now(), "start": start_of(k[0]), "switches": ctx_switches(*k), "verdict": v,
                       "init": container_init(k[0])}
            if v != "gate":
                res["spared"] += 1
        if now() - stuck_since >= stuck_s:
            due = [(k, w) for k, w in seen.items() if w["verdict"] in ("gate", "maybe")
                   and now() - w["since"] >= (stuck_s if w["verdict"] == "gate" else ambiguous_s)
                   and not (w["init"] and w["verdict"] != "gate") and k[0] not in skip and not _kthread(k[0])]
            if due:
                others = other_groups(skip)   # otra vez, justo antes de matar: un producto que arrancó entretanto
            for (wpid, wtid), w in due:
                v = verdict(target_of(wpid, wtid), gate, others)
                if v != w["verdict"]:
                    w.update(verdict=v, since=now())   # cambió lo que se sabe: se vuelve a contar (o nunca)
                    continue
                who = dict(_who(wpid), why=v)
                if kill(wpid, wtid, w["start"], w["switches"]):
                    res["killed"].append(who)
                    log("the old arx-gate was stuck letting go of fanotify; killed pid %d (%s) waiting for its answer"
                        % (wpid, who["comm"]), action="killed_waiter", **who)
                seen.pop((wpid, wtid), None)
        time.sleep(0.1)
    res["exited"] = exited(pid, start)
    return res


SET_GLOB = "/sys/fs/bpf/arx-sec-*"
RC1_SET = "/sys/fs/bpf/progs/who"     # where 0.1.3rc1 pinned its set


def has_arx_set():
    """¿Hay un conjunto fijado de Arx? Solo los pone un gate de 0.1.2 o posterior: ese sale limpio con SIGTERM y lo
    guarda el núcleo (leer su pila o su memoria, o pedirle un descriptor, desde aquí se negaría y se apuntaría como un
    intento de trazar a Arx). Entonces no se toca: lo para quien llama, con systemctl."""
    import glob
    return bool(glob.glob(SET_GLOB)) or os.path.lexists(RC1_SET)


def main(argv=None):
    if not sys.platform.startswith("linux"):
        return 1
    pid = main_pid()
    if not pid:
        _stop(no_block=False)            # sin proceso: lo que quede de la unidad (activating, auto-restart)
        return 0
    if has_arx_set():
        return 1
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

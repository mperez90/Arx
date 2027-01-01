"""Arx · authorwatch — quién escribe lo que vigila la integridad, donde no hay auditd (B62).

Con auditd manda auditd, y esto no corre. Sin él, un grupo de fanotify de NOTIFICACIÓN (nadie espera a Arx) sobre las
carpetas de esos ficheros: el núcleo dice qué se escribió (la carpeta y el nombre) y qué proceso, con un pidfd suyo, y
de ese proceso se leen su programa, sus cuentas y la sesión con la que entró. Lo apuntado va al mismo libro que
escribe auditd (`sensors.writers_of`), así que lo leen los mismos: la integridad, el registro de acciones y las raíces
de confianza.

Lee el hilo que ya espera los anillos (`bpfring`); sin él, cada barrido. La cola del núcleo es la acotada de siempre: si
se desborda, el núcleo lo dice y se cuenta. El programa es el que corría en el momento del cambio, y solo si le consta a
`origin`; si no, se dice «?», con lo demás que se sepa del proceso.
"""
from __future__ import annotations

import collections
import ctypes
import errno
import os
import re
import stat
import struct
import threading
import time

from arx import fswalk
from arx.modules import vitals

# <linux/fanotify.h>
FAN_CLOEXEC, FAN_NONBLOCK, FAN_REPORT_PIDFD, FAN_REPORT_DFID_NAME = 0x1, 0x2, 0x80, 0xC00
FAN_MARK_ADD, FAN_MARK_ONLYDIR = 0x1, 0x8
FAN_MODIFY, FAN_ATTRIB, FAN_CLOSE_WRITE = 0x2, 0x4, 0x8
FAN_MOVED_FROM, FAN_MOVED_TO, FAN_CREATE, FAN_DELETE = 0x40, 0x80, 0x100, 0x200
FAN_Q_OVERFLOW, FAN_EVENT_ON_CHILD, FAN_ONDIR = 0x4000, 0x08000000, 0x40000000
INFO_DFID_NAME, INFO_PIDFD = 2, 4
AT_FDCWD = -100
EVENT = struct.Struct("=IBBHQii")
INFO = struct.Struct("=BBH")

GONE = FAN_MOVED_FROM | FAN_DELETE
# en la carpeta de una cuenta no se pide cada escritura (allí se escribe de todo): basta con que cierre lo que escribió
MASK_HOME = FAN_ATTRIB | FAN_CLOSE_WRITE | FAN_MOVED_TO | FAN_CREATE | GONE | FAN_EVENT_ON_CHILD | FAN_ONDIR
MASK = MASK_HOME | FAN_MODIFY

DIRS_MAX = 3000
NEW_DIRS = 64
MARK_EVERY_S = 300.0       # las carpetas se repasan cada tanto; una nueva dentro de las vigiladas, en cuanto se crea
READ_BYTES = 16 * 1024
EVENT_MIN = 64             # lo menos que ocupa un aviso con la carpeta, el nombre y su pidfd
READ_LEAST = 512           # en una lectura cabe un aviso con el nombre más largo
BATCH = 64                 # avisos por vuelta del hilo de los anillos: lo urgente no espera a esto
PER_SECOND = 500           # más que esto, y lo que quede se lee en el barrido
SWEEP_EVENTS = 20000
QUEUE_MAX = 4096
GONE_RECENT_S = 60.0       # de un pid que ya no está solo vale lo que ejecutó hace poco: después puede ser de otro
SAME_S, SAME_LATE_S = 2.0, 60.0     # lo de auditd y lo de aquí: el mismo cambio, si hay esto entre los dos (o si no se supo cuándo fue)
HOME = re.compile(r"^(/root|/home/[^/]+)(?:/(.*))?$")
HOME_TREES = (".config/systemd/user/",)
KERNEL_FS = ("/proc", "/sys")   # lo que hay ahí lo da el núcleo: no lo escribe ningún programa, y no admite la marca


def _fresh() -> dict:
    return {"fd": None, "disp": None, "why": None, "pidfd": False, "dirs": {}, "handles": {}, "wanted": frozenset(),
            "trees": (), "home": frozenset(), "marked_at": None, "tried_at": None, "overflow": 0, "dropped": 0, "unmarked": 0, "drained": 0, "offset": 0,
            "second": [0, 0], "paused": False}


_lock = threading.RLock()
_state = _fresh()
_queue: collections.deque = collections.deque()


# ── qué se vigila ────────────────────────────────────────────────────────────
def _targets() -> tuple[frozenset, tuple, list[str]]:
    """(rutas de ficheros sueltos, árboles enteros, carpetas que hay que marcar)."""
    from arx.modules import integrity, sensors
    wanted, trees = set(), set()
    for paths in integrity.groups().values():
        wanted.update(os.path.normpath(p) for p in paths)
    for p in (*sensors.IDENT_WATCH, *sensors.CFG_WATCH):
        (trees if os.path.isdir(p) else wanted).add(os.path.normpath(p))
    trees.discard("/")
    dirs = dict.fromkeys(["/home", *sorted({os.path.dirname(p) for p in wanted})])
    for t in sorted(trees):
        dirs[os.path.dirname(t)] = None
        for d, _subs, _files in fswalk.tree(t, DIRS_MAX + 1):
            dirs[d] = None
            if len(dirs) > DIRS_MAX:
                break
    return frozenset(wanted), tuple(sorted(trees)), \
        [d for d in dirs if d and d != "/" and not d.startswith(KERNEL_FS)][:DIRS_MAX]


def _home_names() -> frozenset:
    """Lo que se vigila dentro de una cuenta, relativo a su carpeta."""
    return frozenset(m.group(2) for p in _state["wanted"] if (m := HOME.match(p)) and m.group(2))


def _is_wanted(path: str) -> bool:
    if path in _state["wanted"] or any(path == t or path.startswith(t + "/") for t in _state["trees"]):
        return True
    m = HOME.match(path)
    rel = m.group(2) if m else None
    return bool(rel) and (rel in _state["home"] or rel.startswith(HOME_TREES))


def _wanted_dir(path: str) -> bool:
    """¿Puede haber dentro de esa carpeta algo que se vigila?"""
    if os.path.dirname(path) == "/home" or any(path == t or path.startswith(t + "/") for t in _state["trees"]):
        return True
    m = HOME.match(path)
    rel = m.group(2) if m else None
    return bool(rel) and any(w.startswith(rel + "/") for w in (*_state["home"], *HOME_TREES)) or \
        bool(rel) and rel.startswith(HOME_TREES) or any(w.startswith(path + "/") for w in _state["wanted"])


# ── el grupo y sus marcas ────────────────────────────────────────────────────
def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    libc.name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
    return libc


def _open_group(libc) -> tuple[int, bool]:
    """(el grupo, si cada aviso trae su pidfd). El pidfd llegó en Linux 5.15; sin él se abre uno al leer el aviso."""
    base = FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME
    for flags in (base | FAN_REPORT_PIDFD, base):
        fd = libc.fanotify_init(flags, os.O_RDONLY | os.O_CLOEXEC)
        if fd >= 0:
            return fd, bool(flags & FAN_REPORT_PIDFD)
        err = ctypes.get_errno()
        if err != errno.EINVAL:
            break
    raise OSError(err, os.strerror(err))


def _handle(libc, path: str) -> tuple[int, bytes]:
    """Cómo nombra el núcleo esa carpeta en sus avisos: (tipo, bytes)."""
    buf, mount = ctypes.create_string_buffer(8 + 128), ctypes.c_int()
    struct.pack_into("=I", buf, 0, 128)
    if libc.name_to_handle_at(AT_FDCWD, os.fsencode(path), buf, ctypes.byref(mount), 0x400) != 0:   # AT_SYMLINK_FOLLOW
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    n, kind = struct.unpack_from("=Ii", buf, 0)
    return kind, buf.raw[8:8 + n]


def _mark(libc, path: str) -> bool:
    """Vigila esa carpeta. Volver a marcarla no cuesta nada, y si es otra con el mismo nombre, es otra marca. También
    la que ya lo estaba: si su disco se desmontó y volvió, el núcleo le quitó la marca."""
    st = _state
    try:
        key = _handle(libc, path)
        fsid = os.statvfs(path).f_fsid
    except OSError:
        return False
    home = HOME.match(path)
    mask = MASK_HOME if home and not any(path == t or path.startswith(t + "/") for t in st["trees"]) else MASK
    if libc.fanotify_mark(st["fd"], FAN_MARK_ADD | FAN_MARK_ONLYDIR, mask, AT_FDCWD, os.fsencode(path)) != 0:
        return False
    if st["dirs"].get(path) == (key, fsid):
        return True
    st["dirs"][path] = (key, fsid)
    st["handles"].setdefault(key, {}).setdefault(fsid, set()).add(path)
    return True


def _mark_all(libc, targets: tuple) -> None:
    st = _state
    st["wanted"], st["trees"], dirs = targets
    st["home"], had = _home_names(), set(st["dirs"])
    st["unmarked"] = sum(1 for d in dirs if os.path.isdir(d) and not _mark(libc, d))
    keep = {p: v for p, v in st["dirs"].items() if os.path.isdir(p)}
    st["dirs"], st["handles"] = keep, {}
    for p, (key, fsid) in keep.items():
        st["handles"].setdefault(key, {}).setdefault(fsid, set()).add(p)
    # lo que nació dentro de una carpeta entre listarla y marcarla se ve en el repaso siguiente, que entonces no espera
    st["marked_at"] = time.monotonic() if set(keep) <= had else float("-inf")


def _new_dir(path: str) -> None:
    if len(_state["dirs"]) >= DIRS_MAX or not _wanted_dir(path):
        return
    libc, n = _libc(), 1
    _mark(libc, path)                                      # cada una, antes de mirar qué tiene: lo que nazca después ya avisa
    for d, subs, _files in fswalk.tree(path, NEW_DIRS + 1):   # `mkdir -p` crea lo de dentro antes de este aviso
        subs[:] = [s for s in subs if _wanted_dir(os.path.join(d, s)) and not os.path.islink(os.path.join(d, s))]
        for s in subs:
            if n >= NEW_DIRS or len(_state["dirs"]) >= DIRS_MAX:
                _state["marked_at"] = float("-inf")        # lo demás, en el barrido
                return
            _mark(libc, os.path.join(d, s))
            n += 1


# ── arrancar y parar ─────────────────────────────────────────────────────────
def auditd_leads() -> bool:
    from arx.modules import sensors
    w = sensors._audit_watch
    return bool(w.get("seen")) and not w.get("disabled") and not w.get("down_n")


def refresh() -> str:
    """Cada barrido: con auditd en marcha no hace falta; sin él, el grupo abierto y sus carpetas al día."""
    if auditd_leads():
        stop()
    elif _state["fd"] is None:
        if _state["tried_at"] is None or time.monotonic() - _state["tried_at"] >= MARK_EVERY_S:
            start()                                        # lo que faltó una vez (memoria, descriptores) puede estar ahora
    elif time.monotonic() - _state["marked_at"] >= MARK_EVERY_S:
        targets = _targets()                               # sin el cerrojo: el hilo de los anillos no espera a esto
        with _lock:
            if _state["fd"] is not None:
                _mark_all(_libc(), targets)
    return status()["mode"]


def start() -> bool:
    from arx.modules import bpfring, origin, selfprotect
    targets = _targets()
    with _lock:
        if _state["fd"] is not None:
            return True
        try:
            libc = _libc()
            _state["fd"], _state["pidfd"] = _open_group(libc)
            _state.update(drained=origin.dates_now(), offset=origin.dates_offset())
            _mark_all(libc, targets)
            if not _state["dirs"]:
                raise OSError("no directory could be watched")
        except (OSError, AttributeError) as e:      # AttributeError: un sistema sin fanotify
            why = (str(e) or type(e).__name__)[:160]
            stop()
            _state.update(why=why, tried_at=time.monotonic())
            return False
        with selfprotect.creating_bpf():
            _state["disp"] = bpfring.urgent()[1]
        if _state["disp"] is not None:
            _state["disp"].watch(_state["fd"], _ready)
        return True


def stop() -> None:
    with _lock:
        fd, disp = _state["fd"], _state["disp"]
        lost = _state["overflow"], _state["dropped"]
        if disp is not None:
            disp.unwatch(fd)
        if fd is not None:
            os.close(fd)
        _state.clear()
        _state.update(_fresh(), overflow=lost[0], dropped=lost[1])


def running() -> bool:
    return _state["fd"] is not None


def status() -> dict:
    """`mode`: «auditd» (manda auditd), «on», «swept» (lo lee cada barrido: aquí no hay hilo que espere los anillos),
    «off» (no se ha arrancado) o por qué no se puede."""
    s = _state
    mode = ("auditd" if auditd_leads() and s["fd"] is None else s["why"] or "off") if s["fd"] is None else \
        "on" if s["disp"] is not None else "swept"
    return {"mode": mode, "dirs": len(s["dirs"]), "unmarked": s["unmarked"], "overflow": s["overflow"],
            "dropped": s["dropped"]}


# ── leer ─────────────────────────────────────────────────────────────────────
def parse(data: bytes) -> list[dict]:
    """Los avisos de una lectura: {mask, pid, pidfd|None, key, fsid, name}."""
    out, off = [], 0
    while off + EVENT.size <= len(data):
        size, _vers, _res, meta, mask, _fd, pid = EVENT.unpack_from(data, off)
        if size < EVENT.size or off + size > len(data):
            break
        ev = {"mask": mask, "pid": pid, "pidfd": None, "key": None, "fsid": 0, "name": ""}
        at, end = off + meta, off + size
        while at + INFO.size <= end:
            kind, _pad, n = INFO.unpack_from(data, at)
            if n < INFO.size or at + n > end:
                break
            if kind == INFO_PIDFD:
                ev["pidfd"] = struct.unpack_from("=i", data, at + INFO.size)[0]
            elif kind == INFO_DFID_NAME:
                fsid = at + INFO.size
                size_h, kind_h = struct.unpack_from("=Ii", data, fsid + 8)
                name = fsid + 16 + size_h
                ev["fsid"] = int.from_bytes(data[fsid:fsid + 8], "little")
                ev["key"] = (kind_h, bytes(data[fsid + 16:name]))
                ev["name"] = os.fsdecode(bytes(data[name:at + n]).split(b"\0", 1)[0])
            at += n
        out.append(ev)
        off += size
    return out


def _paths(ev: dict) -> list[str]:
    """Las rutas de un aviso (una carpeta puede tener dos nombres, por un enlace)."""
    by_fs = _state["handles"].get(ev["key"]) or {}
    dirs = by_fs.get(ev["fsid"]) or (next(iter(by_fs.values())) if len(by_fs) == 1 else ())
    if not ev["name"] or ev["name"] == ".":
        return []
    return [os.path.join(d, ev["name"]) for d in sorted(dirs)]


def _ready(fd: int) -> None:
    """Lo llama el hilo de los anillos: unos cuantos avisos por vuelta, y si llegan demasiados, los lee el barrido."""
    with _lock:
        if _state["fd"] != fd:
            return
        got, now = _read(BATCH), int(time.monotonic())
        second = _state["second"]
        if second[0] != now:
            second[:] = [now, 0]
        second[1] += got
        if second[1] > PER_SECOND and _state["disp"] is not None:
            _state["disp"].unwatch(fd)
            _state["paused"] = True


def _read(most: int) -> int:
    from arx.modules import fanfd, origin
    seen, whos = 0, {}
    while seen < most:
        before = origin.dates_now()                        # lo que cambie después de esto no lleva una fecha anterior
        try:
            data, empty = fanfd.read(_state["fd"], size=EVENT_MIN, events=READ_BYTES // EVENT_MIN, least=READ_LEAST)
        except BlockingIOError:
            data, empty = b"", True
        if not data and not empty:                         # uno de un fichero que no se puede abrir: detrás puede haber más
            seen += 1
            continue
        if not data:
            _state.update(drained=before, offset=origin.dates_offset())
            break
        events = parse(data)
        seen += len(events)
        for i, ev in enumerate(events):
            try:
                _take(ev, whos)
            except Exception as e:  # noqa: BLE001 - un aviso raro no se lleva a los demás
                vitals.swallowed("authorwatch._read", e)
            finally:
                if ev["pidfd"] is not None and ev["pidfd"] >= 0:
                    os.close(ev["pidfd"])
    return seen


def _take(ev: dict, whos: dict) -> None:
    if ev["mask"] & FAN_Q_OVERFLOW:
        _state["overflow"] += 1
        _lost_some()
        return
    if ev["pid"] == os.getpid():
        return                                             # lo que escribe Arx no tiene que contárselo
    paths = _paths(ev)
    if ev["mask"] & FAN_ONDIR:
        if ev["mask"] & (FAN_CREATE | FAN_MOVED_TO):
            for p in paths:
                _new_dir(p)
        return
    paths = [p for p in paths if _is_wanted(p)]
    if not paths:
        return
    gone = not ev["mask"] & ~(GONE | FAN_EVENT_ON_CHILD)
    if ev["pid"] not in whos:
        whos[ev["pid"]] = identity(ev["pid"], ev["pidfd"])
    if whos[ev["pid"]]["ppid"] == str(os.getpid()):
        return                                             # una orden que lanzó Arx
    for p in paths:
        note(p, whos[ev["pid"]], gone)


def _lost_some() -> None:
    from arx.modules import origin
    origin.CHANGES_LOST["at"] = time.time()


def note(path: str, who: dict, gone: bool) -> None:
    """A la cola, con cuándo fue y qué fichero quedó. Lo pasa al libro de autores quien lo lee (`poll`)."""
    from arx.modules import origin
    st = None
    try:
        st = os.lstat(path)
    except OSError:
        pass                                               # ya no está: su borrado viene detrás
    now = time.time_ns()
    stamp = _folder_changed(path) if gone else st.st_ctime_ns if st is not None else 0
    when = _moment(stamp)
    if who.get("_by_number") and who.get("_start") is not None and not origin.had_number(int(who["pid"]), who["_start"], when):
        who = identity(int(who["pid"]), -1)                # ese número ya es de otro proceso
    e = {k: v for k, v in who.items() if not k.startswith("_")}
    dated = when.hi is not None
    e.update(at=(stamp if dated else now) / 1e9, serial=None, via="fanotify", op="delete" if gone else "write")
    if not gone and st is not None and stat.S_ISREG(st.st_mode):
        e["ino"] = str(st.st_ino)
    if not gone:
        e["ctime"] = stamp                                 # con otra, lo ha cambiado alguien después (`origin.is_about`)
    if not dated:
        e["late"] = True                                   # `at` es cuándo se leyó
    _program_then(e, who, when)
    last = _queue[-1] if _queue else None
    if last is not None and last[0] == path and all(last[1].get(k) == e.get(k) for k in ("pid", "op", "exe", "ino")):
        _queue[-1] = (path, e)                             # crear, escribir y cerrar son un solo cambio
        return
    if len(_queue) >= QUEUE_MAX:
        _state["dropped"] += 1
        _lost_some()
        return
    _queue.append((path, e))


def _folder_changed(path: str) -> int:
    """Cuándo cambió por última vez la carpeta de lo que se borró (o la primera que quede de las de encima)."""
    while path not in ("/", ""):
        path = os.path.dirname(path)
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            continue
    return 0


def _moment(stamp: int):
    """Cuándo pudo ser el cambio que se acaba de leer: lo que diga su fecha; o, si es de antes de que se leyera lo anterior o
    han puesto el sistema en hora entretanto, desde que se leyó lo anterior."""
    from arx.modules import origin
    read, offset = time.monotonic_ns(), origin.dates_offset()
    lo = stamp - offset
    hi = lo + origin.grain(stamp) - 1
    if offset == _state["offset"] and _state["drained"] <= hi and lo <= read:
        return origin.When(lo, hi, read)
    return origin.When(_state["drained"], None, read)


def _program_then(e: dict, who: dict, when) -> None:
    """El programa que corría ese proceso cuando hizo el cambio. Si justo entonces ejecutó otro, se dicen los dos."""
    from arx.modules import origin
    if who.get("_start") is None:
        return
    ran = origin.programs_at(int(who["pid"]), who["_start"], when, who.get("_seen"))
    names = list(dict.fromkeys(reversed(ran)))
    exe = names[0] if 1 <= len(names) <= 2 else "?"
    if exe != e["exe"]:
        e.update(exe=exe, comm=os.path.basename(exe)[:15])
        e.pop("cg", None)
    if len(names) == 2:
        e["or_exe"] = names[1]


# ── quién es ese proceso ─────────────────────────────────────────────────────
def _alive(pid: int, pidfd: int | None) -> int | None:
    """Un pidfd de ese proceso para comprobar al final que lo leído era suyo; None si ya no está."""
    from arx.modules import opwrites
    if pidfd is None:
        return opwrites._pidfd(pid)                        # este núcleo no lo manda: se abre al leer el aviso
    return os.dup(pidfd) if pidfd >= 0 else None


def _birth(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return int(f.read(4096).rpartition(b")")[2].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _status(pid: int) -> dict:
    out = {}
    with open(f"/proc/{pid}/status", "rb") as f:
        for line in f.read(16384).split(b"\n"):
            key, _, value = line.partition(b":")
            if key in (b"Name", b"PPid", b"Uid"):
                out[key.decode()] = value.strip().decode("utf-8", "replace")
    return out


def _audit_id(pid: int, name: str) -> str:
    try:
        with open(f"/proc/{pid}/{name}", "rb") as f:
            return f.read(32).strip().decode("ascii", "replace") or "?"
    except OSError:
        return "?"


def identity(pid: int, pidfd: int | None) -> dict:
    """Programa, cuentas, padre y sesión del proceso, como los escribe auditd. `gone`: ya no estaba al mirarlo.
    `_start` y `_seen`: cuándo nació, y su programa y cuándo se leyó; con eso se sabe cuál corría en otro momento."""
    from arx.modules import opwrites, origin, sensors
    who = {"boot": sensors._boot_id(), "pid": str(pid), **dict.fromkeys(("exe", "comm", "ppid", "uid", "auid", "ses", "euid"), "?")}
    mine, birth, seen, held = {}, None, None, _alive(pid, pidfd)
    if held is not None:
        birth = _birth(pid)
        try:
            st = _status(pid)
            uids = st.get("Uid", "").split()
            mine = {"comm": st.get("Name", "?"), "ppid": st.get("PPid", "?"), "uid": uids[0], "euid": uids[1],
                    "auid": _audit_id(pid, "loginuid"), "ses": _audit_id(pid, "sessionid")}
            mine["exe"] = os.readlink(f"/proc/{pid}/exe")
            seen = mine["exe"], time.monotonic_ns()
        except (OSError, IndexError):
            pass                                           # terminó, o está terminando: queda lo que dio tiempo a leer
        if mine.get("auid") in ("4294967295", "-1") and mine.get("exe"):
            cg = sensors._writer_cgroup(pid, mine["exe"])
            if cg:
                mine["cg"] = cg
        if not opwrites._still_there(held):
            mine, birth, seen = {}, None, None             # lo leído puede ser de otro con el mismo número
    origin.pump()
    who.update(mine)
    if "exe" not in mine:
        who["gone"] = True
        last = _last_with(pid, birth)
        if last is not None:
            birth = last["start"]
            exe = origin.program_of(pid, birth, time.monotonic_ns()) or "?"
            who.update({"exe": exe, "comm": os.path.basename(exe)[:15], "ppid": str(last["ppid"]), "uid": str(last["uid"]),
                        **{k: str(4294967295 if last[k] is None else last[k]) for k in ("auid", "ses")}})
    who.update(_start=birth, _seen=seen, _by_number=pidfd is None)
    return who


def _last_with(pid: int, birth: int | None) -> dict | None:
    """Lo apuntado del último proceso que tuvo ese número: lo último que ejecutó o, si nada, su nacimiento. None si ha
    habido otro después, si no se sabe, o si es de hace demasiado."""
    from arx.modules import origin
    if not origin.watching("fork"):
        return None
    born, now = origin.born_of(pid), _birth(pid)
    if birth is None and born is not None and born["start"] == now:
        return None                                        # el número ya es de otro
    runs = origin.execs_of(pid, birth if birth is not None else born["start"] if born is not None else None)
    last = runs[-1] if runs else born
    if last is None or last["ago_s"] >= GONE_RECENT_S or (birth is None and last["start"] == now) or \
            (birth is not None and last["start"] != birth):
        return None
    return last


# ── al libro de autores ──────────────────────────────────────────────────────
def poll() -> int:
    """Lo escrito hasta ahora, al libro que comparten la integridad y el registro de acciones. Cuántos apuntes."""
    from arx.modules import sensors
    with _lock:
        if _state["fd"] is None and not _queue:
            return 0
        if _state["fd"] is not None:
            _read(SWEEP_EVENTS)
            if _state["paused"]:
                _state["paused"] = False
                _state["disp"].watch(_state["fd"], _ready)
        got = list(_queue)
        _queue.clear()
    told = 0
    if got:
        data = sensors._writers_load()
        for path, e in got:
            if any(same_change(w, e) for w in data.get(path, ())):
                continue                                   # lo contó auditd, que paraba o empezaba entonces
            data.setdefault(path, []).append(e)
            del data[path][:-sensors.WRITERS_PER_PATH]
            told += 1
        sensors._writers_save()
    return told


def same_change(a: dict, b: dict) -> bool:
    """¿Son el mismo cambio, contado por auditd y por aquí? Manda lo de auditd."""
    if (a.get("via") == "fanotify") == (b.get("via") == "fanotify"):
        return False
    audit, mine = (b, a) if a.get("via") == "fanotify" else (a, b)
    if audit.get("serial") is None or any(audit.get(k) != mine.get(k) for k in ("pid", "boot")):
        return False
    if (audit.get("op") == "delete") != (mine.get("op") == "delete") or \
            (audit.get("ino") and mine.get("ino") and audit["ino"] != mine["ino"]):
        return False
    after = float(mine.get("at", 0)) - float(audit.get("at", 0))
    return -SAME_S <= after <= (SAME_LATE_S if mine.get("late") else SAME_S)

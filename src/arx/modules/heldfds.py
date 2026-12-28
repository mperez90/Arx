"""Arx · heldfds: quién tiene ya abierto algo de lo que abrir pide una ventana.

Los programas de coreguard y procguard deciden al abrirse cada cosa. Cuando el gate los pone, cuando se cierra una ventana y
una vez por hora, el gate mira los descriptores de cada proceso y dice cuáles tienen ya abierto:

  · la memoria del núcleo (/proc/kcore), la física (/dev/mem, /dev/port), el swap o uno de los discos de rawdisk;
  · los ficheros de tracefs que ponen sondas, para escribir;
  · /proc/sysrq-trigger y los que retiran una página de memoria, para escribir;
  · la memoria de un proceso de Arx (/proc/<pid>/mem).

Cada cosa se reconoce por lo que es (su número en su sistema de ficheros, o de qué dispositivo es el nodo), se llame como se
llame ahí donde está, y sin preguntar a quien sirva un sistema de ficheros en red o en FUSE. Lo que un ejecutable puede abrir
sin ventana, lo puede tener abierto: no se dice.

systemd también abre ficheros para sus unidades y se los da ya abiertos (`ListenSpecial=` y `OpenFile=`): cuando es él quien
lo pide o quien lo tiene, se busca qué unidad lo declara y se dice cuál es.
"""
from __future__ import annotations

import ctypes
import os
import re
import stat
import struct
import time

from arx import cgroupfs, redact, textio
from arx.i18n import tr
from arx.modules import coreguard as cg
from arx.modules import fusefence, procguard, rawdisk, vitals

EVERY_S = 3600.0
PAUSE_S = 0.001                 # entre un proceso y el siguiente
MAX_HELD, MAX_TABLES = 32, 64
KCMP_VM = 1
KCMP, KCMP_FILES = {"x86_64": 312, "aarch64": 272}, 2
READ, WRITE, ANY, IOCTL = 1, 2, 3, 4            # IOCTL: abierto solo para eso, ni para leer ni para escribir
O_PATH_FLAG = 0o10000000        # en fdinfo: un descriptor que no sirve para leer ni para escribir
NOT_FILES = ("socket:[", "pipe:[", "anon_inode:")
KERNEL_NODES = ((1, 1), (1, 2), (1, 4))         # /dev/mem, /dev/kmem y /dev/port
MEM_FILE = re.compile(r"/(\d+)/mem(?: \(deleted\))?\Z")
TRACEFS_DIRS = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
SYSRQ, PAGE, ARX, OWN = "sysrq", "page", "arx", "arx-proc"       # lo que no es un código de coreguard
CODES = {cg.NAMES[c]: c for c in (cg.KCORE, cg.DEVMEM, cg.SWAP, cg.PROBE, cg.DISK)}
KFILES = {code: SYSRQ if code == procguard.SYSRQ_FILE else PAGE for code, _deny in procguard.KERNEL_FILES.values()}
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient", "/run/systemd/generator.early",
             "/run/systemd/generator", "/run/systemd/generator.late", "/usr/local/lib/systemd/system",
             "/usr/lib/systemd/system", "/lib/systemd/system")
UNIT_KEYS = ("ListenSpecial", "OpenFile")
UNITS_TTL_S = 60.0


# ── qué es cada fichero ──────────────────────────────────────────────────────
class Watched:
    """Lo que se busca, como está ahora en este servidor. `arx`: los procesos cuya memoria se mira; `nodes`: los dispositivos de
    swap y los discos (coreguard.CoreGuard.nodes)."""

    def __init__(self, arx=(), proc: str = "/proc", nodes: dict[int, int] | None = None):
        self.proc = proc
        # número de inodo → [(sistema de ficheros, qué es, en qué modo)]
        self.files: dict[int, list[tuple[int, str, int]]] = {}
        self._add(f"{proc}/kcore", procguard.PROC_MAGIC, cg.NAMES[cg.KCORE], READ)
        for path, (code, _deny) in procguard.KERNEL_FILES.items():
            self._add(path, procguard.PROC_MAGIC if path.startswith("/proc/") else procguard.SYSFS_MAGIC, KFILES[code], WRITE)
        for d in TRACEFS_DIRS:
            for name in cg.PROBE_FILES:
                self._add(f"{d}/{name}", cg.TRACEFS_MAGIC, cg.NAMES[cg.PROBE], WRITE)
        self.nodes, self.swap_files = dict(nodes or {}), swap_files()
        self.threads: set[int] = set()
        for pid in arx:
            try:
                self.threads |= {int(t) for t in os.listdir(f"{proc}/{pid}/task")}
            except OSError:
                continue                        # se fue
        self.mems = {i for t in self.threads for p in (f"{proc}/{t}/mem", f"{proc}/{t}/task/{t}/mem") if (i := _id(p))}

    def _add(self, path: str, fs: int, what: str, mode: int) -> None:
        ino = _entry(path)
        if ino is not None and (fs, what, mode) not in self.files.setdefault(ino, []):
            self.files[ino].append((fs, what, mode))

    def what(self, fd: int, text: str, here=lambda: True) -> tuple[str, int] | None:
        """(qué es, en qué modo cuenta) el fichero de un descriptor O_PATH, o None si no es nada de esto. `text`: su ruta, como
        la dice el núcleo; `here()`: ¿son los pid de esa ruta los de Arx?"""
        got = fusefence.attributes(fd)
        if got is None:
            return None
        mode, ino, dev, node = got
        if stat.S_ISCHR(mode):
            if (os.major(node), os.minor(node)) in KERNEL_NODES:
                return cg.NAMES[cg.DEVMEM], ANY
        if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            code = self.nodes.get(os.major(node) << 20 | os.minor(node) | (rawdisk.CHAR if stat.S_ISCHR(mode) else 0))
            return (cg.NAMES[code], READ if code == cg.SWAP else ANY | IOCTL) if code else None
        if not stat.S_ISREG(mode):
            return None
        if (dev, ino) in self.swap_files:
            return cg.NAMES[cg.SWAP], READ
        mem = MEM_FILE.search(text)
        ours = (dev, ino) in self.mems or mem is not None and int(mem.group(1)) in self.threads and here()
        if not ours and ino not in self.files:
            return None
        fs = cgroupfs.fstype(fd)
        if ours:
            return (ARX, ANY) if fs == procguard.PROC_MAGIC else None
        return next(((what, wanted) for where, what, wanted in self.files[ino] if where == fs), None)


def _entry(path: str) -> int | None:
    """El número de inodo de ese nombre en su directorio, aunque en la unidad del gate haya otra cosa montada encima."""
    d, name = os.path.split(path)
    try:
        with os.scandir(d) as it:
            return next((e.inode() for e in it if e.name == name), None)
    except OSError:
        return None                     # este núcleo no lo tiene


def _id(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def swap_files() -> set[tuple[int, int]]:
    """Los ficheros en uso como swap, por (dispositivo, inodo)."""
    try:
        text = textio.textread("/proc/swaps", "utf-8", "surrogateescape")
    except OSError:
        return set()                    # un núcleo sin swap
    rows = [line.split() for line in textio.textlines(text)[1:]]
    seen = [fusefence.safe_stat(fusefence._unescape(r[0])) for r in rows if len(r) >= 2 and r[1] == "file"]
    return {(st.st_dev, st.st_ino) for st in seen if st is not None}


# ── quién lo tiene ───────────────────────────────────────────────────────────
def _started(proc: str, pid: int) -> int | None:
    try:
        return int(cg._text(f"{proc}/{pid}/stat").rsplit(")", 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def _namespace(proc: str, pid) -> str | None:
    try:
        return os.readlink(f"{proc}/{pid}/ns/pid")
    except OSError:
        return None


def same_memory(a: int, b: int) -> bool | None:
    """¿Son esos dos procesos la misma memoria? (un hijo de vfork o posix_spawn antes de su exec). None: no se sabe."""
    return _same_table(a, b, KCMP_VM)


def _same_table(a: int, b: int, what: int = KCMP_FILES) -> bool | None:
    """¿Usan esos dos hilos la misma tabla de descriptores? None si el núcleo no lo dice (kcmp)."""
    nr = KCMP.get(os.uname().machine)
    try:
        got = -1 if nr is None else fusefence._libc().syscall(*(ctypes.c_long(x) for x in (nr, a, b, what, 0, 0)))
    except (OSError, AttributeError):
        return None
    return None if got < 0 else got == 0


def _tables(proc: str, pid: int) -> list[tuple[str, list[str]]]:
    """[(dónde están, sus números)] de cada tabla de descriptores de un proceso: casi siempre una, la de todos sus hilos."""
    base = f"{proc}/{pid}"
    out, first = [(base, os.listdir(f"{base}/fd"))], [pid]
    for t in sorted(int(t) for t in os.listdir(f"{base}/task")):
        if t == pid or len(first) > MAX_TABLES:
            continue
        same = [_same_table(f, t) for f in first]
        if True in same:
            continue
        try:
            fds = os.listdir(f"{base}/task/{t}/fd")
        except OSError:
            continue                    # ese hilo acabó
        if None in same and any(sorted(fds) == sorted(have) for _b, have in out):
            continue
        out.append((f"{base}/task/{t}", fds))
        first.append(t)
    return out


def _held(watched: Watched, base: str, n: str, here) -> tuple[str, str] | None:
    """(qué, su ruta) si ese descriptor es algo de lo que se busca, abierto en un modo que cuenta."""
    text = os.readlink(f"{base}/fd/{n}")
    if text.startswith(NOT_FILES):
        return None
    fd = os.open(f"{base}/fd/{n}", getattr(os, "O_PATH", 0) | os.O_CLOEXEC)       # un enlace de estos se sigue sin abrir nada
    try:
        got = watched.what(fd, text, here)
    finally:
        os.close(fd)
    if got is None:
        return None
    try:
        flags = int(cg._fdinfo(f"{base}/fdinfo/{n}").get("flags", ""), 8)
    except ValueError:
        return None                     # lo cerró mientras tanto
    mode = {os.O_RDONLY: READ, os.O_WRONLY: WRITE, os.O_RDWR: ANY}.get(flags & os.O_ACCMODE, IOCTL)
    return (got[0], text) if mode & got[1] and not flags & O_PATH_FLAG else None


def scan(watched: Watched, skip=(), pause_s: float = PAUSE_S) -> tuple[list[dict], int]:
    """([{pid, start, what, path}] de los procesos que tienen abierto algo de lo que se busca, a cuántos no se pudo mirar)."""
    proc, out, unread = watched.proc, [], 0
    ours = _namespace(proc, "self")
    for pid in sorted(int(p) for p in os.listdir(proc) if p.isdigit()):
        if pid in skip:
            continue
        start = _started(proc, pid)
        try:
            fds = [(base, n) for base, each in _tables(proc, pid) for n in each]
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError as e:
            vitals.swallowed("heldfds.scan", e)
            unread += 1
            continue
        spaces: list[bool] = []

        def here(pid=pid, spaces=spaces) -> bool:
            if not spaces:
                spaces.append(_namespace(proc, pid) == ours)
            return spaces[0]
        seen: dict[str, str] = {}
        for base, n in fds:
            try:
                got = _held(watched, base, n, here)
            except OSError:
                continue                        # lo cerró mientras tanto
            if got is not None:
                seen.setdefault(*got)
        if seen and _started(proc, pid) == start:
            out += [{"pid": pid, "start": start, "what": what, "path": redact.printable(path)[:200]}
                    for what, path in sorted(seen.items())]
        time.sleep(pause_s)
    return out, unread


def _who(proc: str, pid: int) -> dict:
    """Quién es: su programa, su cuenta y si nació de un inicio de sesión."""
    status, login = cg._fdinfo(f"{proc}/{pid}/status"), cg._text(f"{proc}/{pid}/loginuid").strip()
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        exe = None
    uid = status.get("Uid", "").split()
    return {"comm": redact.printable(status.get("Name") or "?")[:32], "exe": exe, "uid": int(uid[0]) if uid else None,
            "session": login not in ("", cg.NO_LOGIN),
            **({"loginuid": int(login)} if login.isdigit() and login != cg.NO_LOGIN else {})}


def _exe_key(proc: str, pid: int, exe: str | None) -> bytes | None:
    """La clave de su ejecutable en los mapas de coreguard, si en esa ruta sigue estando el que corre."""
    both = [fusefence.safe_stat(p) for p in (exe, f"{proc}/{pid}/exe")] if exe else [None]
    if None in both or (both[0].st_dev, both[0].st_ino) != (both[1].st_dev, both[1].st_ino):
        return None
    return cg.file_ids([exe]).get(exe)


def _process(proc: str, pid: int) -> tuple[int, int | None]:
    """(pid, cuándo empezó en ticks)."""
    rest = cg._text(f"{proc}/{pid}/stat").rpartition(")")[2].split()
    return pid, int(rest[19]) if len(rest) > 19 and rest[19].isdigit() else None


class Rules:
    """Lo que llevan los programas en este momento, para usarlo desde otro hilo. `core`: el CoreGuard; `guard`: el ProcGuard."""

    def __init__(self, core, guard):
        self.flags = core.flags()
        self.ok = {k: struct.unpack("<I", v)[0] for k, v in (core.have.get("coreok") or {}).items()}
        # los procesos que son el guion de un paquete comprobado (corevouch), en la primera semana
        self.scripts = {(pid, at) for pid, kind, at in map(cg.PROC.unpack, core.have.get("corepid") or ()) if kind == cg.SCRIPT}
        self.usual, self.met, self.serves, self.nodes = core.usual, core.met, core.serves, dict(core.nodes)
        self.kfiles = {what for code, what in KFILES.items() if guard is not None and guard.denies(code)}
        self.daemons = guard.daemons if guard is not None else frozenset()

    def allow(self, item: dict, proc: str = "/proc") -> bool:
        """¿Puede abrirlo ahora sin una ventana? `item`: lo de scan() y lo de _who()."""
        if item["what"] == ARX:
            return False
        key = lambda: _exe_key(proc, item["pid"], item["exe"])  # noqa: E731
        if item["what"] not in CODES:
            return item["what"] not in self.kfiles or item["what"] == PAGE and not item["session"] and key() in self.daemons
        code = CODES[item["what"]]
        flags = self.flags.get(code, 0)
        if not flags & (cg.SESSIONS if item["session"] else cg.OTHERS):
            return True
        if not item["session"] and flags & cg.CONTAINERS and self.usual(item.get("box"), code):
            return True
        bits = self.ok.get(key(), 0) if not item["session"] or flags & cg.TOOLS else 0
        if cg.lets(bits, code, item["session"]):
            return True
        if bits & cg.VOUCHED and flags & cg.VOUCH and not item["session"] and not item.get("box"):
            return self.serves(code, item["exe"])
        if flags & cg.VOUCH and not item["session"] and _process(proc, item["pid"]) in self.scripts:
            return True
        if flags & cg.LEARN and not item["session"]:        # quien ya lo tenía abierto se apunta como quien lo abre
            self.met(item["exe"], item.get("box"))
        return bool(flags & cg.LEARN)


# ── qué unidad lo pide ───────────────────────────────────────────────────────
_units: dict = {"at": None, "sig": None, "got": []}


def _unit_files(dirs):
    """(unidad, ruta) de cada fichero de unidad y de cada uno de sus añadidos, una vez cada directorio."""
    for d in {os.path.realpath(d): d for d in reversed(dirs)}.values():
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if name.endswith((".socket", ".service")):
                yield name, f"{d}/{name}"
            elif name.endswith((".socket.d", ".service.d")) or name in ("socket.d", "service.d"):
                try:
                    more = sorted(os.listdir(f"{d}/{name}"))
                except OSError:
                    continue
                yield from ((name[:-2], f"{d}/{name}/{f}") for f in more if f.endswith(".conf"))


def _opens(text: str) -> list[str]:
    """Las rutas que ese fichero de unidad pide abrir."""
    out = []
    for line in textio.textlines(re.sub(r"\\\n", " ", text)):
        key, _, value = line.partition("=")
        if key.strip() in UNIT_KEYS and value.strip():
            value = value.strip()
            out.append(value.split(":", 1)[0].strip("\"'") if key.strip() == "OpenFile" else value)
    return [v.replace("%%", "%") for v in out if v.startswith("/")]


def unit_opens(dirs=UNIT_DIRS, now: float | None = None) -> list[tuple[str, str]]:
    """[(unidad, lo que pide abrir)] de lo instalado. Se lee otra vez si cambia un directorio y, como mucho, cada UNITS_TTL_S."""
    now, sig = time.monotonic() if now is None else now, []
    for d in dirs:
        try:
            sig.append((d, os.stat(d).st_mtime_ns))
        except OSError:
            continue
    if _units["at"] is None or sig != _units["sig"] or now - _units["at"] >= UNITS_TTL_S:
        got = [(unit, path) for unit, f in _unit_files(dirs) for path in _opens(cg._text(f))]
        _units.update(at=now, sig=sig, got=list(dict.fromkeys(got)))
    return _units["got"]


def asked_by(what: str, arx=(), nodes: dict[int, int] | None = None) -> list[str]:
    """Las unidades que piden a systemd que les abra algo de esa clase: con ARX, la memoria de esos procesos; con OWN, otro
    fichero de su /proc/<pid>. `nodes`: como en Watched."""
    opens = unit_opens()
    if what == OWN:
        return sorted({unit for unit, path in opens for pid in arx if os.path.normpath(path).startswith(f"/proc/{pid}/")})
    if not opens:
        return []
    watched, out = Watched(arx, nodes=nodes), set()
    for unit, path in opens:
        fd = fusefence.safe_open(path, getattr(os, "O_PATH", 0))
        if fd is None:
            continue
        try:
            if (got := watched.what(fd, path)) is not None and got[0] == what:
                out.add(unit)
        finally:
            os.close(fd)
    return sorted(out)


def denied_to_init(sig: int, target: int, nodes: dict[int, int] | None = None) -> dict:
    """Lo que se sabe de un intento del PID 1 que apuntaron coreguard o procguard: {"units": las que lo piden}."""
    if sig == cg.CORE_MARK:
        name = cg.NAMES.get(cg.code_of(target))
        units = asked_by(name, nodes=nodes) if name in CODES else []
    elif sig == procguard.KFILE_MARK:
        units = asked_by(KFILES[target]) if target in KFILES else []
    else:
        units = asked_by(OWN, (target,)) if sig == procguard.PROCF_MARK else []
    return {"units": units[:4]} if units else {}


# ── el del gate ──────────────────────────────────────────────────────────────
class Held:
    """Cuándo se mira, y lo que se vio."""

    def __init__(self):
        self.at: float | None = None
        self.window = self.looking = False
        self.arx: tuple = ()                    # el gate y el guardián
        self.now: list[dict] = []               # los de la última vez
        self.told: set[tuple] = set()
        self.unread = self.more = 0

    def due(self, now: float, window: bool, arx: tuple) -> bool:
        """Al empezar, al cerrarse una ventana, cuando el gate o el guardián son otros y cada EVERY_S. Con una abierta, no: se
        mira cuando se cierre."""
        self.window = self.window or window
        if window or self.looking or self.at is not None and not self.window and arx == self.arx and now - self.at < EVERY_S:
            return False
        self.at, self.window, self.looking, self.arx = now, False, True, arx
        return True

    def look(self, arx, rules: Rules, proc: str = "/proc") -> list[dict]:
        """Mira otra vez, y devuelve lo que no se había dicho aún."""
        (got, self.unread), out = scan(Watched(arx, proc, rules.nodes), skip=arx), []
        for item in got:
            item.update(_who(proc, item["pid"]))
            if item["what"] in CODES and CODES[item["what"]] in cg.BOXED:
                item["box"] = cg.box_of(item["pid"], proc)
            if rules.allow(item, proc):
                continue
            if (units := asked_by(item["what"], arx, rules.nodes)):
                item["units"] = units[:4]
            out.append(item)
        key = lambda i: (i["pid"], i["start"], i["what"])  # noqa: E731
        new = [i for i in out if key(i) not in self.told][:MAX_HELD]
        self.told = (self.told | {key(i) for i in new}) & {key(i) for i in out}
        self.now, self.more, self.looking = out[:MAX_HELD], max(0, len(out) - MAX_HELD), False
        return new

    def status(self) -> dict:
        return {"unread": self.unread, "more": self.more,
                "held": [{k: i.get(k) for k in ("pid", "comm", "path", "units")} for i in self.now]}


# ── lo que ve la persona ─────────────────────────────────────────────────────
def units_text(e: dict) -> str | None:
    """Qué unidad lo pide, si se sabe."""
    names = ", ".join(str(u) for u in e.get("units") or ())
    return tr("{units} asks systemd to open it and hand it over", units=names) if names else None


def finding(item: dict) -> dict:
    """El hallazgo de uno que ya lo tenía abierto (`self_held_open`)."""
    sev = "crit" if item.get("what") == ARX else "high" if cg._outsider(item) else "med"
    who = {"comm": item.get("comm") or "?", "pid": item.get("pid"), "uid": "?" if item.get("uid") is None else item["uid"]}
    how = tr("to close it, stop that unit; if it is yours, nothing to do") if item.get("units") else \
        tr("to close it, end that program or restart its service; if it is yours, nothing to do")
    return {"kind": "self_tamper", "sev": sev,
            "detail": tr("{comm} (pid {pid}, uid {uid}) has had {path} open since before; opening it now waits for a window",
                         comm=who["comm"], pid=who["pid"], uid=who["uid"], path=item.get("path") or "?"),
            "why": "; ".join(t for t in (units_text(item), how) if t),
            "target": {"pid": item.get("pid"), "exe": item.get("exe"), "comm": item.get("comm"), "uid": item.get("uid")},
            "fp_key": f"self_tamper|held|{item.get('what')}|{item.get('exe')}"}


def status_lines(st: dict | None) -> list[str]:
    """Para `arx protect status`."""
    got = (st or {}).get("heldfds")
    if not isinstance(got, dict):
        return []
    out = [tr("  already open   ⚠ {comm} (pid {pid}) has had {path} open since before", comm=i.get("comm") or "?",
              pid=i.get("pid"), path=i.get("path") or "?") for i in got.get("held") or ()]
    return out + ([tr("  already open   ⚠ and {n} more", n=got["more"])] if got.get("more") else [])

"""Arx · knownunits: qué unidades de systemd conoce Arx (0.1.2).

Una unidad es conocida si su fichero y todos sus drop-ins son de un paquete comprobado o están aceptados en la línea base, y
systemd los leyó así. Lo que no decide qué código corre (topes, orden, reinicios: unitcheck) no cuenta. Una unidad efímera
(systemd-run) o escrita en /run no lo es.

`look` juzga los ficheros con lo que Arx ya sabe: la base de paquetes y pkgseal (kdumpid.trust), y lo que manda el guardián
(`Teller`): lo aceptado en la línea base y las unidades que trae un .deb firmado que dpkg está instalando.

`Units`, un hilo del gate, pone en el núcleo (unithome.Homes) los cgroups de las conocidas:
  · el de una unidad ya comprobada cuyos ficheros siguen igual, al nacer (inotify), antes de que corra su programa;
  · una unidad cuyo fichero aparece o cambia se comprueba entonces, sin esperar a que arranque; lo que arrancó hasta el cambio
    sigue valiendo, y lo de después cuando se comprueba;
  · lo que no se pudo decidir se vuelve a mirar en el acto cuando esa unidad pide algo, y si no, cada vez más despacio;
  · systemd relee sus unidades: los ficheros se comparan con los de antes mientras lo hace, y se pregunta otra vez por todas.
"""
from __future__ import annotations

import functools
import glob
import hashlib
import os
import re
import select
import struct
import threading
import time
from collections import namedtuple

from arx import sdbus
from arx.i18n import tr
from arx.modules import unitcheck, vitals

ROOT = "/sys/fs/cgroup"
RUNTIME = "/run/systemd"
RELOADED = ("generator", "generator.early", "generator.late", "systemd-units-load")     # lo que systemd rehace al releer
KINDS = (".service", ".mount", ".swap", ".socket")
# por si systemd no dice sus carpetas (UnitPath)
UNIT_PATH = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
             "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system",
             "/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system",
             "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/generator.late")
PROPS = ("FragmentPath", "DropInPaths", "Transient", "NeedDaemonReload", "DelegateSubgroup")
CONTROL = ".control"             # donde systemd pone ExecStartPre, ExecReload… de un servicio con Delegate=
FOREVER = (1 << 64) - 1
ASK_MAX = 48                     # unidades por pregunta
FIRST_S = 90.0                   # lo que espera la primera pasada a lo que no se sabe aún
SLOW_S, AGAIN_S, FIRST_AGAIN_S, TRIES_MAX = 30.0, 1.0, 0.05, 12
ROUND_S, ALL_S = 60.0, 600.0
COMING_S = 3600.0
ACCEPTED_MAX, FILE_MAX = 4096, unitcheck.FILE_MAX
RESTART_S = 1800.0               # lo que se tardó en saber que una unidad era conocida, para volver a arrancarla
RESTART_EVERY_S = 600.0
# lo que recorre todos los programas, los mapas y los enlaces del núcleo, los de Arx también
LISTERS = ("/usr/sbin/bpftool", "/usr/bin/bpftool", "/usr/bin/perf", "/usr/lib/linux-tools/*/bpftool",
           "/usr/lib/linux-tools/*/perf", "/usr/lib/linux-tools-*/bpftool", "/usr/lib/linux-tools-*/perf")
_EVENT = struct.Struct("iIII")
_MOUNT_WORDS = frozenset(("What", "Where", "Type", "Options", "SloppyOptions", "LazyUnmount", "ReadWriteOnly",
                          "ForceUnmount", "DirectoryMode", "Priority"))
_SYSV = re.compile(r"(/etc/(?:rc\.d/)?init\.d/[A-Za-z0-9_.+-]+) (?:start|stop|restart|reload|force-reload)")


# ── los ficheros ─────────────────────────────────────────────────────────────
def signature(path: str) -> tuple | None:
    """Qué fichero es y cuándo cambió, siguiendo enlaces. None si no está."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _bytes(path: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            raw = f.read(FILE_MAX + 1)
    except OSError:
        return None
    return raw if len(raw) <= FILE_MAX else None


def sums(raw: bytes) -> tuple[str, str]:
    return hashlib.sha256(raw).hexdigest(), hashlib.md5(raw, usedforsecurity=False).hexdigest()


def _codeless(path: str, text: str) -> bool:
    """¿No decide qué código corre? De un montaje, tampoco qué se monta y dónde."""
    unit = os.path.dirname(path) if path.endswith(".conf") else path
    mount = unit.removesuffix(".d").endswith((".mount", ".swap"))
    return not any(unitcheck.decides_code(s, k, v) and not (mount and k in _MOUNT_WORDS)
                   for s, k, v in unitcheck.directives(text))


def _script_of(text: str) -> str | None:
    """El guion de /etc/init.d que envuelve una unidad que genera systemd, si no lanza otra cosa."""
    own = [(k, v) for s, k, v in unitcheck.directives(text) if unitcheck.decides_code(s, k, v)
           and k not in ("Type", "RemainAfterExit", "GuessMainPID", "SourcePath", "PIDFile", "IgnoreSIGPIPE")]
    got = {m.group(1) if (m := _SYSV.fullmatch(v)) and k in ("ExecStart", "ExecStop", "ExecReload") else None for k, v in own}
    return got.pop() if len(got) == 1 else None


def packages(paths, fresh: bool = False) -> dict[str, tuple[bool | None, str]]:
    """{ruta: (¿es de un paquete comprobado, y está como lo instaló?, por qué no)}. None: aún no se sabe. `fresh`: se lee el
    fichero ahora, no vale lo que se supiera; y con dpkg a medias, un sí es un sí."""
    from arx.modules import kdumpid, pkgdb, pkgseal, provenance
    intact = provenance._intact_uncached if fresh else provenance.intact
    paths = list(dict.fromkeys(paths))
    if not paths:
        return {}
    dpkg = pkgdb.backend() == "dpkg"
    if dpkg and not fresh and pkgseal.dpkg_busy():            # una transacción a medias: la base aún no dice lo que ya está en el disco
        return {p: (None, "pending") for p in paths}
    try:
        owners = pkgdb.owners(paths)
    except provenance.NoAnswer:
        return {p: (None, "pending") for p in paths}
    out, of = {}, {}
    for p in paths:
        pkg = owners.get(p)
        if pkg and (intact(p, pkg) is True or kdumpid._conffile_ok(p, pkg)):
            of.setdefault(pkg, []).append(p)
        else:
            out[p] = (False, "changed" if pkg else "unpackaged")
    bad, unknown = kdumpid.trust(kdumpid.ids_of(of), {}) if of else ([], [])
    for pkg, mine in of.items():
        out.update({p: (False, "unsigned") if pkg in bad else (None, "pending") if pkg in unknown else (True, "")
                    for p in mine})
    if dpkg and any(ok is False for ok, _w in out.values()) and pkgseal.dpkg_busy():     # empezó mientras se miraba
        out = {p: (None, "pending") if ok is False else (ok, why) for p, (ok, why) in out.items()}
    return out


Piece = namedtuple("Piece", "names sums asks why", defaults=("", ""))
#                   `names`: las rutas con que se aceptó; `sums()`: (sha256, md5); `asks`: por cuál se pregunta a los paquetes,
#                   y si por ninguna, `why` no se conoce


def origin(pieces: dict[str, Piece], accepted: dict, coming: dict[str, str], fresh: bool = False) -> dict[str, tuple[bool | None, str]]:
    """Lo único que decide si un fichero de un servicio se conoce, sea de su unidad o de lo que ejecuta: {clave: (¿sí?, por qué
    no)}. Se conoce lo que se aceptó (`accepted`: {ruta: sha256, o varios}), lo que trae un .deb comprobado que se está
    instalando (`coming`: {ruta: md5}) y lo que es de un paquete comprobado. Un origen nuevo se añade aquí."""
    def told(one: Piece) -> bool:
        sha, md5 = one.sums()
        have = [accepted.get(n) or () for n in one.names]
        return bool(sha) and any(sha == h if isinstance(h, str) else sha in h for h in have) or \
            bool(md5) and md5 in [coming.get(n) for n in one.names]

    out = {} if fresh else {k: (True, "") for k, one in pieces.items() if told(one)}
    left = {k: one for k, one in pieces.items() if k not in out}
    asks = list(dict.fromkeys(one.asks for one in left.values() if one.asks))
    got = {} if not asks else packages(asks, fresh=True) if fresh else packages(asks)
    for k, one in left.items():
        ok, why = got[one.asks] if one.asks else (False, one.why)
        out[k] = (True, "") if ok or fresh and told(one) else (ok, why)      # `fresh`: la suma cuesta otra lectura, al final
    return out


def look(paths, accepted: dict[str, str], coming: dict[str, str]) -> dict[str, tuple[bool | None, str]]:
    """{fichero de una unidad: (¿se conoce?, por qué no)}. `accepted`: {ruta: sha256}; `coming`: {ruta: md5}."""
    from arx.modules import provenance
    out: dict[str, tuple[bool | None, str]] = {}
    pieces: dict[str, Piece] = {}
    for p in dict.fromkeys(paths):
        raw = _bytes(p)
        if raw is None:
            out[p] = (False, "gone")
            continue
        real, text = os.path.realpath(p), raw.decode("utf-8", "replace")
        if _codeless(p, text) or provenance._is_arx_dropin(p, text):
            out[p] = (True, "")
            continue
        one = Piece((p, real), functools.partial(sums, raw), real)
        if p.startswith(f"{RUNTIME}/transient/"):
            one = one._replace(asks="", why="transient")
        elif p.startswith("/run/"):
            script = _script_of(text) if p.startswith(f"{RUNTIME}/generator") else None
            one = one._replace(asks=script or "", why="runtime")
        pieces[p] = one
    out.update(origin(pieces, accepted, coming))
    return out


# ── una unidad ───────────────────────────────────────────────────────────────
class Unit:
    """Lo que se sabe de una unidad. `touched` y `good`, del reloj monotónico (s); `settled` y `mark`, ns desde el arranque."""
    __slots__ = ("name", "ids", "sub", "subs", "files", "sig", "dirty", "good_now", "good", "touched", "ok", "why", "file", "settled",
                 "settled_good", "mark", "due", "tries", "asked", "again")

    def __init__(self, name: str):
        self.name = name
        self.ids: set[int] = set()              # sus cgroups de ahora
        self.sub: str | None = None             # la carpeta de dentro donde systemd pone sus procesos (DelegateSubgroup)
        self.subs: dict[int, str] = {}          # las que nacieron antes de saber cuál es
        self.files: tuple = ()                  # lo que systemd leyó
        self.sig: tuple = ()                    # y cómo estaba la última vez que se miró
        self.dirty = True                       # hay que mirarlos
        self.good_now: bool | None = None       # lo que se decidió de su contenido de ahora
        self.good: float | None = None          # desde cuándo su contenido ha sido bueno, sin otro por medio
        self.touched: float | None = None       # el último cambio visto
        self.ok: bool | None = None
        self.why, self.file = "pending", ""
        self.settled: tuple[int, int] | None = None     # vale lo arrancado (hasta, desde); 0 y 0, todo
        self.settled_good: float | None = None  # el `good` de entonces
        self.mark: int | None = None            # el primer cambio desde entonces
        self.due: float | None = 0.0
        self.tries = 0
        self.asked: float | None = None         # cuándo se le negó algo sin saber aún qué era
        self.again = -1e9                       # cuándo se arrancó otra vez por eso


def _boot(mono: float) -> int:
    """Un instante del reloj monotónico (s), en ns desde el arranque (con lo que durmió el servidor)."""
    from arx.modules import kshield
    return max(0, kshield.boottime_ns() - int((time.monotonic() - mono) * 1e9))


def loaded_at() -> float | None:
    """Cuándo empezó systemd a leer sus unidades por última vez (s, monotónico). None: no lo dice (antes de la 250)."""
    last = sdbus.manager_property("UnitsLoadTimestampMonotonic")
    if not isinstance(last, int):
        return None
    first = sdbus.manager_property("UnitsLoadStartTimestampMonotonic")
    return max(last, first if isinstance(first, int) else 0) / 1e6


def template_of(name: str) -> str | None:
    head, at, tail = name.partition("@")
    return f"{head}@{tail[tail.rindex('.'):]}" if at and "." in tail else None


def concerns(what: str, unit: str) -> bool:
    """¿Vale para esa unidad la carpeta `<what>.d`, o el fichero `<what>`? (la suya, la de su plantilla, la de su prefijo o la
    de su tipo)."""
    if what in (unit, template_of(unit), unit.rpartition(".")[2]):
        return True
    head, dot, kind = what.rpartition(".")
    return bool(dot) and head.endswith("-") and unit.startswith(head) and unit.endswith("." + kind)


# ── en el gate ───────────────────────────────────────────────────────────────
class Units:
    def __init__(self, homes, tell=None):
        """`homes`: unithome.Homes. `tell(aviso, **datos)`: lo que hay que decir."""
        self.homes, self.tell = homes, tell
        self.units: dict[str, Unit] = {}
        self.names: dict[int, str] = {}         # id de cgroup → unidad, también de las que terminaron
        self.accepted: dict[str, str] = {}
        self.coming: dict[str, str] = {}
        self.heard = False                      # ¿dijo ya el guardián qué hay aceptado?
        self.began = time.monotonic()
        # lo que dejó puesto el gate anterior vale mientras tanto
        self.ready = bool(getattr(homes, "reused", False) and homes.known())
        self.lock = threading.Lock()
        # lo que piden otros hilos: ("told", aceptado, en camino) o ("asked", unidad, ¿vale lo que arrancó entonces?)
        self.news: list = []
        self.dirs: dict[int, tuple[str, str]] = {}      # vigilancia → («cg», ruta) | («unit», carpeta) | («drop», unidad) | («run», «»)
        self.fd = self.rfd = self.wfd = -1
        self.libc = None
        self.next_round = self.next_all = 0.0
        self.executor: tuple | None = None
        self.rearm = False
        self.kept = homes.known() if self.ready else {}
        self.tools: frozenset[bytes] = frozenset()      # los de LISTERS que son de un paquete comprobado (bpflsm.file_key)
        self.tools_at: tuple | None = None
        self.stop_ev = threading.Event()
        self.thread: threading.Thread | None = None

    # ── lo que piden los demás ──
    def told(self, accepted, coming) -> None:
        """Del guardián: lo aceptado {ruta: sha256} y lo que trae un paquete comprobado que se está instalando {ruta: md5}."""
        def clean(d, n):
            return {str(p): str(h) for p, h in list(d.items())[:ACCEPTED_MAX] if str(p).startswith("/") and len(str(h)) == n} \
                if isinstance(d, dict) else None
        with self.lock:
            self.news.append(("told", clean(accepted, 64), clean(coming, 32)))
        self._wake()

    def denied(self, cg_id: int | None, name: str = "", launch: int | None = None) -> dict:
        """Se negó algo a lo que systemd arrancó en ese cgroup en el instante `launch` (ns desde el arranque): qué unidad es
        (`name`, si se sabe por otro lado) y por qué no se conocía. Si no se sabía aún, se mira ya."""
        name = self.names.get(cg_id or 0) or name
        u = self.units.get(name)
        if u is None:
            return {"unit": name, "unit_why": "", "unit_file": ""}
        until, since = u.settled or (0, 0)
        fine = u.ok is True and (since == 0 or (launch is not None and (launch <= until or launch >= since)))
        with self.lock:
            self.news.append(("asked", u.name, fine))
        self._wake()
        return {"unit": u.name, "unit_why": u.why if u.ok is not True else "late" if fine else "before",
                "unit_file": u.file if u.ok is not True else ""}

    def standing(self, cg_id: int, launch: int, ask: bool = True) -> bool | None:
        """¿Se conoce la unidad de ese cgroup, para lo que systemd arrancó en ese instante? None: aún se está mirando (con
        `ask`, ya)."""
        u, now = self.units.get(self.names.get(cg_id, "")), self.homes.known_as(cg_id)
        if now is not None and (launch <= now[0] or launch >= now[1]):
            return True
        if u is not None and u.ok is not None and u.mark is None:
            return False
        if not ask:
            return None
        with self.lock:
            self.news.append(("asked", u.name if u is not None else "", False))
        self._wake()
        return None

    def status(self) -> dict:
        """Cuántas unidades en marcha se conocen y cuáles no: [(unidad, por qué, su fichero)]."""
        there = [u for u in list(self.units.values()) if u.ids]
        return {"known": sum(u.ok is True for u in there),
                "unknown": sorted((u.name, u.why, u.file) for u in there if u.ok is not True)[:32]}

    def _wake(self) -> None:
        with self.lock:
            if self.wfd < 0:
                return
            try:
                os.write(self.wfd, b"1")
            except OSError:                     # llena: ya hay algo que mirar
                pass

    # ── el hilo ──
    def start(self) -> bool:
        from arx.modules import events
        self.libc = events._libc()
        if self.libc is None:
            return False
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            return False
        self.rfd, self.wfd = os.pipe()
        os.set_blocking(self.rfd, False)
        os.set_blocking(self.wfd, False)
        self.thread = threading.Thread(target=self._run, name="arx-units", daemon=True)
        self.thread.start()
        return True

    def stop(self, wait: float = 0.5) -> None:
        """Antes de cerrar `homes`: después no se toca."""
        self.stop_ev.set()
        self._wake()
        if self.thread is not None:
            self.thread.join(wait)
        self.homes = None

    def _run(self) -> None:
        lost = True
        poll = select.poll()
        poll.register(self.fd, select.POLLIN)
        poll.register(self.rfd, select.POLLIN)
        try:
            while not self.stop_ev.is_set():
                try:
                    if lost:                    # al empezar, o si se perdió algún aviso: todo lo que hay
                        self.arm()
                        lost = False
                    self.turn()
                    if poll.poll(self._wait() * 1000):
                        lost = self._drain()
                except Exception as err:  # noqa: BLE001 - se cuenta y se vuelve a mirar todo
                    if self.stop_ev.is_set():
                        break
                    vitals.counted("knownunits.Units", err)
                    lost = True
                    self.stop_ev.wait(AGAIN_S)
        finally:
            with self.lock:
                fds, self.fd, self.rfd, self.wfd = (self.fd, self.rfd, self.wfd), -1, -1, -1
            for fd in fds:
                os.close(fd)

    def _wait(self) -> float:
        now = time.monotonic()
        return max(0.0, min([self.next_round, *(u.due for u in self.units.values() if u.due is not None)]) - now)

    def _drain(self) -> bool:
        """Lo que trajo inotify, en su orden. ¿Se perdió algo?"""
        try:
            os.read(self.rfd, 4096)
        except OSError:
            pass
        try:
            data = os.read(self.fd, 256 * 1024)
        except BlockingIOError:
            return False
        return self.handle(data)

    # ── las vigilancias ──
    def _watch(self, path: str, mask: int, what: tuple[str, str]) -> bool:
        from arx.modules import events
        if self.libc is None:
            return False
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), mask | events.IN_ONLYDIR)
        if wd >= 0:
            self.dirs[wd] = what
        return wd >= 0

    def _cg_base(self) -> str:
        """Por la copia del árbol (cg_tree_dir), como cgnames: lo montado encima no cuenta. El aviso solo despierta; el id
        sale siempre de la copia. Sin ella, por la ruta de la raíz abierta: en un árbol híbrido, la de su unified/."""
        from arx.modules import selfprotect
        if ROOT != selfprotect.CGROUP_ROOT:
            return ROOT
        if (tree := selfprotect.cg_tree_dir()) != selfprotect._NO_TREE:
            return tree
        root = selfprotect._cg_root()
        return root.path if root is not None else ROOT

    def _watch_cg(self, rel: str) -> None:
        from arx.modules import events
        self._watch(f"{self._cg_base()}/{rel}", events.IN_CREATE | events.IN_DONT_FOLLOW, ("cg", rel))

    def _watch_files(self) -> None:
        from arx.modules import events
        dirs = sdbus.manager_property("UnitPath")
        for d in dirs if isinstance(dirs, list) and dirs else UNIT_PATH:
            d = str(d)
            if d.endswith("/transient") or not self._watch(d, self._file_mask(), ("unit", d)):
                continue
            try:
                subs = [n for n in os.listdir(d) if n.endswith(".d")]
            except OSError:
                continue
            for n in subs:
                self._watch(f"{d}/{n}", self._file_mask(), ("drop", n[:-2]))
        self._watch(RUNTIME, events.IN_CREATE | events.IN_DELETE | events.IN_MOVED_TO | events.IN_CLOSE_WRITE, ("run", ""))
        self._watch("/usr/lib/systemd", events.IN_MOVED_TO | events.IN_CLOSE_WRITE, ("exec", ""))

    @staticmethod
    def _file_mask() -> int:
        from arx.modules import events
        return (events.IN_CREATE | events.IN_MODIFY | events.IN_CLOSE_WRITE | events.IN_MOVED_FROM | events.IN_MOVED_TO
                | events.IN_DELETE)

    def arm(self) -> None:
        """Las vigilancias, y después lo que ya hay."""
        self._find_tools()
        self._watch_files()
        self._walk("")
        for u in self.units.values():
            u.dirty, u.due, u.tries = True, 0.0, 0

    def _walk(self, rel: str) -> None:
        """Las unidades en marcha debajo de esa carpeta: las suyas y las de sus slices. Lo de user.slice es de las cuentas."""
        from arx.modules import selfprotect
        self._watch_cg(rel)
        try:
            there = selfprotect._cg_entries(f"{ROOT}/{rel}" if rel else ROOT)
        except OSError:                         # terminó entre medias
            return
        for name, isdir, ino in there:
            if isdir:
                self._born(rel, name, ino)

    # ── los avisos ──
    def handle(self, data: bytes) -> bool:
        from arx.modules import events, selfprotect
        off = 0
        while off + _EVENT.size <= len(data):
            wd, mask, _cookie, ln = _EVENT.unpack_from(data, off)
            name = os.fsdecode(data[off + _EVENT.size:off + _EVENT.size + ln].split(b"\0", 1)[0])
            off += _EVENT.size + ln
            if mask & events.IN_Q_OVERFLOW:
                return True
            if mask & events.IN_IGNORED:
                self.dirs.pop(wd, None)
                continue
            kind, where = self.dirs.get(wd, ("", ""))
            if kind == "cg":
                rel = f"{where}/{name}" if where else name
                try:
                    self._born(where, name, selfprotect._cg_stat(f"{ROOT}/{rel}", ns=False).st_ino)
                except OSError:                 # terminó antes de poder mirarlo
                    continue
            elif kind == "unit":
                if name.endswith(".d") and mask & (events.IN_CREATE | events.IN_MOVED_TO):
                    self._watch(f"{where}/{name}", self._file_mask(), ("drop", name[:-2]))
                self._touched(name[:-2] if name.endswith(".d") else name)
            elif kind == "drop" and name.endswith(".conf"):
                self._touched(where)
            elif kind == "run" and name in RELOADED:
                self._reloading()
            elif kind == "exec" and name == "systemd-executor":
                self.homes.executors()
        return False

    def _born(self, parent: str, name: str, ino: int) -> None:
        """Un cgroup: un slice (y lo que tenga dentro), una unidad, o la carpeta que systemd pone dentro de la unidad para sus
        procesos."""
        rel = f"{parent}/{name}" if parent else name
        if rel in ("user.slice", "machine.slice"):
            return
        inside = parent.rpartition("/")[2]
        if inside.endswith(KINDS):
            name = inside
        elif name.endswith(".slice"):
            self._walk(rel)
            return
        elif not name.endswith(KINDS):
            return
        else:
            self._watch_cg(rel)
        unit = name[1:] if name.startswith("_") else name          # systemd escapa así los que chocarían con los del núcleo
        u = self.units.get(unit) or self.units.setdefault(unit, Unit(unit))
        self.names[ino] = unit
        sub = rel.rpartition("/")[2] if inside.endswith(KINDS) else None
        if sub is not None and sub != CONTROL and sub != u.sub:
            if u.sub is None:
                u.subs[ino] = sub                                  # aún no se sabe cuál usa systemd
            return
        if ino not in u.ids:
            u.ids.add(ino)
            if u.ok and not u.dirty and u.settled and self._same(u):
                self._know(ino, *u.settled)
            else:
                u.due, u.tries = 0.0, 0
        if parent.endswith(".slice") or not parent:
            for one in self._inside(rel):
                self._born(rel, *one)

    def _know(self, ino: int, until: int, since: int) -> None:
        try:
            self.homes.know(ino, until, since)
        except OSError as err:                  # el mapa, lleno: esa unidad pide la ventana, y las demás siguen
            vitals.counted("knownunits.Units._know", err)

    def _inside(self, rel: str) -> list[tuple[str, int]]:
        from arx.modules import selfprotect
        try:
            return [(n, i) for n, isdir, i in selfprotect._cg_entries(f"{ROOT}/{rel}") if isdir]
        except OSError:
            return []

    @staticmethod
    def _same(u: Unit) -> bool:
        return tuple(signature(p) for p in u.files) == u.sig

    def _touched(self, what: str) -> None:
        """Cambió el fichero o la carpeta de drop-ins `what`."""
        for u in list(self.units.values()):
            if concerns(what, u.name):
                self.touch(u)
        if what.endswith(KINDS) and "@." not in what and what not in self.units:       # una que nunca ha corrido
            self.units[what] = Unit(what)

    def touch(self, u: Unit) -> None:
        """Sus ficheros cambiaron: lo que systemd arranque desde ahora espera a que se comprueben. Si lo de antes no se había
        dado por bueno, systemd pudo leerlo: hará falta que los lea otra vez."""
        if u.good_now is not True:
            u.good = None
        u.good_now, u.touched = None, time.monotonic()
        u.sig = tuple(signature(p) for p in u.files)
        u.dirty, u.due, u.tries = True, 0.0, 0
        if u.settled and u.mark is None:
            u.mark = _boot(u.touched)
            until, since = u.settled
            for ino in u.ids:
                self._know(ino, until if since else u.mark, FOREVER)

    def _reloading(self) -> None:
        """systemd relee sus unidades: lo que cambió sin aviso (un montaje encima) se ve ahora, y se pregunta por todas."""
        for u in self.units.values():
            if u.files and not self._same(u):
                self.touch(u)
            u.dirty, u.due, u.tries = True, 0.0, 0
        self.rearm = True

    # ── la decisión ──
    def turn(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self.lock:
            news, self.news = self.news, []
        for what, a, coming in news:
            if what == "asked":
                u = self.units.get(a)
                if u is not None and u.ok:
                    if coming:                  # se supo justo después de que pidiera
                        self._again(u)
                elif u is not None:
                    u.due, u.tries, u.asked = 0.0, 0, u.asked or (now if u.ok is None else None)
                continue
            if a is not None:
                self.accepted, self.heard = a, True
            self.coming = self.coming if coming is None else coming
            for u in self.units.values():
                if u.ok is not True:
                    u.due, u.tries = 0.0, 0
        if self.rearm:
            self.rearm = False
            self._watch_files()
        if now >= self.next_round:
            self._round(now)
        due = [u for u in self.units.values() if u.due is not None and u.due <= now]
        for i in range(0, len(due), ASK_MAX):
            self.judge(due[i:i + ASK_MAX])
        if not self.ready and (now - self.began >= FIRST_S or
                               all(u.ok is not None or not u.ids for u in self.units.values())):
            self.ready = True

    def _round(self, now: float) -> None:
        """Cada minuto: con qué prepara systemd los servicios, lo que ya no está, y lo que no se dio por bueno."""
        self.homes.executors()
        self._find_tools()
        whole = now >= self.next_all
        self.next_round, self.next_all = now + ROUND_S, now + ALL_S if whole else self.next_all
        for u in self.units.values():
            if whole or u.ok is False:
                u.due = 0.0
        self._prune()

    def _prune(self) -> None:
        """Los cgroups que ya no están, salvo los que aún nombre algún proceso (lo que el servicio dejó en otro)."""
        from arx.modules import selfprotect
        alive: set[int] = set()

        def walk(rel: str, depth: int) -> None:
            for name, ino in self._inside(rel) if rel else [(n, i) for n, d, i in selfprotect._cg_entries(ROOT) if d]:
                alive.add(ino)
                if depth < 6 and name not in ("user.slice", "machine.slice"):
                    walk(f"{rel}/{name}" if rel else name, depth + 1)
        try:
            walk("", 0)
        except OSError:                         # sin el árbol, nada se da por ido
            return
        gone = {ino for u in self.units.values() for ino in u.ids} - alive
        if gone:
            gone -= self.homes.used()
        for ino in gone:
            self.homes.forget(ino)
        for name, u in list(self.units.items()):
            u.ids -= gone
            if not u.ids and (u.ok is False or (u.ok is None and u.tries >= TRIES_MAX)):    # si arranca, se mira entonces
                self.units.pop(name)
        for ino in list(self.names)[:max(0, len(self.names) - 8192)]:
            self.names.pop(ino)

    def judge(self, units: list[Unit]) -> None:
        shown = sdbus.show_many([u.name for u in units], PROPS)
        if shown is None:
            for u in units:
                self._later(u)
            return
        files = {u.name: tuple(p for p in [(shown.get(u.name) or {}).get("FragmentPath") or "",
                                           *((shown.get(u.name) or {}).get("DropInPaths") or "").split()] if p)
                 for u in units}
        every = [p for fs in files.values() for p in fs]
        sigs = {p: signature(p) for p in dict.fromkeys(every)}
        seen = look(every, self.accepted, self.coming)
        read, ready = loaded_at(), self._executor()
        for u in units:
            was, now = dict(zip(u.files, u.sig)), files[u.name]
            if any(was[p] != sigs[p] for p in now if p in was):
                self.touch(u)                   # cambió, y no lo dijo inotify
            elif now != u.files and u.good_now is not True:
                u.good = None                   # systemd ha leído otros ficheros
            u.files, u.sig, u.dirty = now, tuple(sigs[p] for p in now), False
            u.sub = (shown.get(u.name) or {}).get("DelegateSubgroup") or ""
            u.ids |= {ino for ino, n in u.subs.items() if n == u.sub}
            u.subs = {}
            u.good_now, u.why, u.file = self._content(u, shown.get(u.name) or {}, seen)
            ok = u.good_now
            if ok:
                if u.good is None:
                    u.good = u.touched if u.touched is not None else _changed(u.sig)
                if not (read >= u.good if read is not None else shown[u.name].get("NeedDaemonReload") != "yes"):
                    ok, u.why, u.file = None, "reload", now[0] if now else ""
                elif not ready:
                    ok, u.why, u.file = None, "pending", "systemd-executor"
            self._settle(u, ok, read)

    def _content(self, u: Unit, shown: dict, seen: dict) -> tuple[bool | None, str, str]:
        from arx.modules import arxprog, selfprotect
        if shown.get("Transient") == "yes":
            return False, "transient", u.files[0] if u.files else ""
        if not u.files:
            return False, "gone", ""
        if u.name in selfprotect.UNIT_WORDS:            # las de Arx, por lo que Arx puso en ellas
            code = selfprotect._unit_code(u.name)
            return (True, "", "") if not code else (None if code == [arxprog.PENDING] else False, "changed", u.files[0])
        for want in (False, None):
            for p in u.files:
                if seen[p][0] is want:
                    if want is False and seen[p][1] in ACCEPT and not self.heard:
                        return None, "pending", p       # puede estar aceptado: falta que lo diga el guardián
                    return want, seen[p][1], p
        return True, "", ""

    def _executor(self) -> bool:
        """¿Es de su paquete el programa con que systemd prepara cada servicio?"""
        from arx.modules import unithome
        path = next((p for p in unithome.EXECUTORS if os.path.exists(p)), None)
        if path is None:                        # antes de systemd 254: lo prepara el propio systemd
            return True
        sig = signature(path)
        if self.executor is None or self.executor[0] != sig or not self.executor[1]:
            self.executor = (sig, origin({path: Piece((path,), lambda: ("", _md5(path) or ""), path)}, {}, self.coming)[path][0] is True)
        return self.executor[1]

    def _find_tools(self) -> None:
        from arx.modules import unithome
        there = tuple((p, signature(p)) for g in LISTERS for p in sorted(glob.glob(g)))
        if there == self.tools_at:
            return
        got = packages([os.path.realpath(p) for p, _sig in there])
        self.tools = frozenset(k for p, (ok, _why) in got.items() if ok and (k := unithome.exec_key(p)) is not None)
        self.tools_at = None if any(ok is None for ok, _why in got.values()) else there     # sin respuesta: en otra ronda

    def _later(self, u: Unit) -> None:
        """Lo que no se sabe aún: enseguida al principio, y cada vez más despacio."""
        u.due = time.monotonic() + min(SLOW_S, FIRST_AGAIN_S * 2 ** u.tries)
        u.tries = min(u.tries + 1, TRIES_MAX)

    def _settle(self, u: Unit, ok: bool | None, read: float | None) -> None:
        u.ok = ok
        if ok is None:
            self._later(u)
            return
        u.due, u.tries = None, 0
        if not ok:
            u.asked = None
            if u.mark is None:                  # sin haber cambiado: lo que arrancó con ese contenido tampoco vale
                u.settled = None
                for ino in u.ids:
                    self.kept.pop(ino, None)
                    self.homes.forget(ino)
            return
        since = _boot(u.good if read is None else max(u.good, read))
        if u.settled is None:
            before = next((self.kept[i] for i in u.ids if i in self.kept), None)
            if before is not None:              # lo que dejó dicho el gate anterior
                u.settled = before if before[1] != FOREVER else (before[0], since)
            else:                               # lo que Arx no vio cambiar vale entero
                u.settled = (0, 0 if u.touched is None else since)
        elif u.good != u.settled_good:          # entre medias hubo otro contenido: vale lo de antes y lo que arranca con este
            u.settled = (u.settled[0] if u.settled[1] else u.mark or 0, since)
        u.settled_good, u.mark = u.good, None
        for ino in u.ids:
            self._know(ino, *u.settled)
        if u.asked is not None:
            waited, u.asked = time.monotonic() - u.asked, None
            if waited <= RESTART_S:
                self._again(u)

    def _again(self, u: Unit) -> None:
        """Se le negó algo antes de saber que era conocida: si por eso terminó, se arranca otra vez."""
        if time.monotonic() - u.again < RESTART_EVERY_S:
            return
        u.again = time.monotonic()
        got = sdbus.show(u.name, ("ActiveState",)) or {}
        started = got.get("ActiveState") == "failed" and sdbus.start_unit(u.name)
        if self.tell is not None:
            self.tell("self_unit_known", unit=u.name, started=bool(started))


def _changed(sig) -> float:
    """Cuándo cambió por última vez alguno de esos ficheros, en el reloj monotónico."""
    last = max((s[4] for s in sig if s), default=0)
    return time.monotonic() - (time.time_ns() - last) / 1e9


def _md5(path: str) -> str | None:
    h = hashlib.md5(usedforsecurity=False)
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


# ── en el guardián ───────────────────────────────────────────────────────────
GROUPS = ("systemd", "unit_files")              # los de integrity con unidades de systemd
SPOOL_S, TELL_S = 0.5, 60.0
FREE_S = 10.0                    # cada cuánto se mira si alguien espera a un gate que ya no contesta
DEBS_MAX = 512
_OF_UNITS = re.compile(r"(?:usr/(?:local/)?)?lib/systemd/(?:system/.+|systemd-executor)|etc/systemd/system/.+")


def _placed(name: str) -> str:
    """Dónde deja dpkg ese fichero de un .deb: por su carpeta de verdad (/lib puede ser un enlace a /usr/lib)."""
    return os.path.join(os.path.realpath(os.path.dirname("/" + name)), os.path.basename(name))


def _pairs(items, sep: str) -> dict[str, list[str]]:
    """«ruta sha256:…» o «repositorio digest» → {ruta: [sha256]}, {repositorio: [digest]}."""
    out: dict[str, list[str]] = {}
    for it in sorted(str(i) for i in items or ())[:ACCEPTED_MAX]:
        what, there, value = it.rpartition(sep)
        if there and what and value:
            out.setdefault(what, []).append(value)
    return out


class Teller:
    """Lo que el gate no puede saber solo: las unidades aceptadas en la línea base, en cada barrido (`accept`), y las que trae
    un .deb que dpkg está instalando (`debs`, en su hilo), si un índice firmado por una llave fijada dice que es ese."""

    def __init__(self):
        self.accepted: dict[str, str] | None = None                 # None: aún no hubo barrido
        self.gate: tuple | None = None                              # el socket del gate al que se le dijo
        self.seen: dict[str, tuple[float, dict[str, str]]] = {}     # .deb guardado → (cuándo, {ruta: md5} de sus unidades)
        self.lock = threading.Lock()
        self.sent: tuple | None = None
        self.sent_at = -1e9
        self.dir_sig: tuple | None = None
        self.programs: dict[str, list[str]] | None = None           # {ruta: [sha256]} y {repositorio: [digest]} aceptados
        self.images: dict[str, list[str]] | None = None
        self.latest: dict[str, str] = {}                            # {ruta: sha256} de lo último aceptado, en su orden
        self.mature = False                                         # ¿está madura la línea base?
        self.want: set[str] = set()                                 # programas de los que el gate pregunta qué .deb los trae
        self.looked: set[str] = set()                               # y los que ya se buscaron en lo guardado
        self.found: dict[str, dict[str, str]] = {}                  # .deb guardado → {ruta: md5} de esos
        self.free_at = 0.0

    def accept(self, base: dict | None) -> None:
        from arx.modules import baseline
        sets = (base or {}).get("sets") or {}
        self.programs = _pairs(sets.get("unit_programs"), " sha256:")
        self.images = _pairs(sets.get("unit_images"), " ")
        self.latest = {}
        for path, _, sha in (str(i).rpartition(" sha256:") for i in sets.get("unit_programs") or ()):
            self.latest.pop(path, None)
            self.latest[path] = sha
        self.mature = bool(((base or {}).get("meta") or {}).get("sealed")) and not baseline.in_maturation(base)
        files = (base or {}).get("integrity_files")
        self.accepted = {p: s["sha"] for p, s in (files if isinstance(files, dict) else {}).items()
                         if s.get("g") in GROUPS and s.get("sha") and "link" not in s}
        self.send()

    def coming(self) -> dict[str, str]:
        return {p: md5 for _at, files in sorted(list(self.seen.values()), key=lambda v: v[0]) for p, md5 in files.items()}

    def send(self) -> bool:
        """Al gate, cuando cambia (lo que se le dice, o él) y cada minuto."""
        from arx.modules import selfprotect
        with self.lock:
            now, gate = time.monotonic(), selfprotect._sock_print()
            brought = {p: md5 for files in list(self.found.values()) for p, md5 in files.items()}
            what = (self.accepted, self.coming(), self.programs, self.images, brought, self.mature)
            if what == self.sent and gate == self.gate and now - self.sent_at < TELL_S:
                return True
            got = selfprotect.ask_gate({"op": "units_state", "accepted": what[0], "coming": what[1], "programs": what[2],
                                        "images": what[3], "programs_coming": what[4],
                                        **({"mature": what[5]} if self.accepted is not None else {})}, timeout=2.0)
            if not (got or {}).get("ok"):
                return False
            if isinstance(want := got.get("want"), list):
                self.want = {str(p) for p in want}
            self.sent, self.sent_at, self.gate = what, now, gate
            return True

    def debs(self) -> bool:
        """Los .deb que guardó el gancho de dpkg y aún no se han mirado. ¿Trae alguno unidades comprobadas?"""
        from arx.modules import aptchain, pkgseal
        d = str(pkgseal.spool_dir())
        try:
            st = os.stat(d)
            fresh = self.want - self.looked
            if (sig := (st.st_ino, st.st_mtime_ns)) == self.dir_sig and not fresh:
                return False
            names = sorted(n for n in os.listdir(d) if n.endswith(".deb"))
        except OSError:
            return False
        self.dir_sig = sig
        now = time.monotonic()
        for n in [n for n, (at, _files) in self.seen.items() if now - at > COMING_S and n not in names]:
            del self.seen[n]
            self.found.pop(n, None)
        self.looked, wanted = set(self.want), {os.path.basename(p) for p in self.want}
        got = {}
        for n in [n for n in names if fresh or n not in self.seen][-DEBS_MAX:]:
            self.seen.setdefault(n, (now, {}))
            if any(_OF_UNITS.fullmatch(f) or os.path.basename(f) in wanted and _placed(f) in self.want
                   for f in aptchain.deb_files(f"{d}/{n}") or ()):
                m = aptchain.deb_manifest(f"{d}/{n}")
                if m is not None:
                    got[n] = m
        if not got:
            return False
        key = {n: (m.get("package"), m.get("architecture"), m.get("version")) for n, m in got.items()}
        signed = aptchain.signed_records(pkgseal.anchor_certs(pkgseal.load()), set(key.values()))
        for n, m in got.items():
            if any(r.get("sha256") == m["sha256"] for r in signed.get(key[n], ())):
                files = {**m["md5sums"], **m["conffiles"]}
                self.seen[n] = (now, {_placed(f): md5 for f, md5 in files.items() if _OF_UNITS.fullmatch(f)})
                self.found[n] = {p: md5 for f, md5 in files.items()
                                 if os.path.basename(f) in wanted and (p := _placed(f)) in self.want}
        return any(self.seen[n][1] or self.found.get(n) for n in got)

    def run(self, stop=None, sleep=time.sleep) -> None:
        from arx.modules import selfprotect, unithome
        while not (stop is not None and stop.is_set()):
            if (now := time.monotonic()) >= self.free_at:
                self.free_at = now + FREE_S
                try:
                    unithome.let_go(late=True)     # quien esperaba a un gate que ya no contesta
                except Exception as err:  # noqa: BLE001
                    vitals.swallowed("knownunits.Teller.run", err)
            try:
                if self.debs() or (self.accepted is not None and selfprotect._sock_print() != self.gate):
                    self.send()
            except Exception as err:  # noqa: BLE001 - se cuenta, y lo juzga pkgseal al terminar dpkg
                vitals.swallowed("knownunits.Teller", err)
            sleep(SPOOL_S)


teller = Teller()


# ── los avisos ───────────────────────────────────────────────────────────────
CHECKING = ("pending", "late")                  # Arx aún lo miraba: se arregla solo
ACCEPT = ("unpackaged", "changed")              # se acepta su fichero


def _why(code: str, path: str) -> str:
    texts = {"transient": tr("it was started on the fly (systemd-run, or a program that asked for it), not from an installed "
                             "file"),
             "runtime": tr("a program wrote its file in /run ({file})", file=path),
             "unpackaged": tr("{file} is neither from a package nor in the baseline", file=path),
             "changed": tr("{file} is not as its package installed it, and it is not in the baseline", file=path),
             "unsigned": tr("{file} is from a package that Arx could not tie to a trusted repository", file=path),
             "reload": tr("{file} changed and systemd has not read it again", file=path),
             "gone": tr("it has no installed file: it was started on the fly, or its file was removed"),
             "before": tr("it started with files that Arx did not know"),
             "pending": tr("Arx was still checking its files"),
             "late": tr("Arx had just finished checking its files")}
    return texts.get(code) or tr("it had already ended when Arx looked")


def _why_chain(code: str, path: str) -> str:
    """Por qué no vale lo que ha ejecutado un servicio de una unidad conocida (unitprogs.CODES)."""
    file = path or tr("one of its files")
    texts = {"unpackaged": tr("{file} is neither from a package nor accepted", file=file),
             "changed": tr("{file} is not as its package installed it, and it is not accepted", file=file),
             "unsigned": tr("{file} is from a package that Arx could not tie to a trusted repository", file=file),
             "replaced": tr("{file} was replaced or removed while it ran", file=file),
             "swapped": tr("the script it was started with ({file}) is not the one its interpreter opened", file=file),
             "inline": tr("it ran code given on the command line, not from a file"),
             "stdin": tr("it ran code it read from its input, not from a file"),
             "args": tr("{file} does what its arguments say, and they come neither from the unit nor from a script Arx knows",
                        file=file),
             "touched": tr("another program attached to it (ptrace)"),
             "edited": tr("{file} was written while it was loaded", file=file),
             "moved": tr("it is no longer in the cgroup of its unit"),
             "entered": tr("it entered a container from outside"),
             "image": tr("the image of its container is not accepted ({file})", file=path or "?"),
             "drift": tr("{file} is not from the image of its container: it was mounted in it, or changed later", file=file),
             "env": tr("its environment loads code the unit does not set ({file})", file=path or "?"),
             "pending": tr("Arx was still checking what it had run")}
    return texts.get(code) or tr("Arx did not see everything it had run")


def _order_chain(e: dict, unit: str) -> str:
    code = str(e.get("unit_why") or "")
    if e.get("unit_item"):
        return tr("if it is yours, accept it (sudo arx accept  lists this notice with its id) and start it again:  sudo systemctl "
                  "restart {unit}", unit=unit)
    if code == "touched":
        return tr("to debug that service open a window first (sudo arx protect modules unlock --minutes 10); when you finish:  "
                  "sudo systemctl restart {unit}", unit=unit)
    if code in ("replaced", "edited", "lost", "unknown", "pending", ""):
        return tr("if you updated it, start it again:  sudo systemctl restart {unit}", unit=unit)
    if code in ("inline", "stdin", "args", "swapped"):
        return tr("put what it runs in a script of root, name it in the unit's ExecStart, and accept that file:  sudo arx accept")
    return tr("if it was you, do it from your own session with a window open:  sudo arx protect modules unlock --minutes 10")


def _order(code: str, unit: str) -> str:
    """Qué hacer si es de uno, con la orden exacta."""
    if code in CHECKING:
        return tr("nothing to do: if that made it fail, Arx starts it again as soon as it has checked it")
    if code == "reload":
        return tr("if it is yours:  sudo systemctl daemon-reload  and then  sudo systemctl restart {unit}", unit=unit)
    if code in ACCEPT:
        return tr("if it is yours, accept that file (sudo arx accept  lists this notice with its id) and start it again:  sudo "
                  "systemctl restart {unit}", unit=unit)
    if code == "before":
        return tr("its files are the known ones now:  sudo systemctl restart {unit}", unit=unit)
    if code == "unsigned":
        return tr("if that package is yours, accept its own notice (sudo arx accept  lists it) and start it again:  sudo "
                  "systemctl restart {unit}", unit=unit)
    return tr("if it was you, run it from your own session with a window open:  sudo arx protect modules unlock --minutes 10 .  "
              "If the server always needs it, install its unit in /etc/systemd/system and accept it:  sudo arx accept")


_VERSION = re.compile(r"\d+(?:[.+~_-]\d+)*")


def _before(path: str, sha: str, had: dict[str, str]) -> tuple[str, str] | None:
    """(ruta, sha256) de lo último que se aceptó en el sitio de este fichero, si es otro contenido: en su misma ruta, o en la de
    otra versión (/opt/agente-1.2/bin/agente). None: es la primera vez que se ve."""
    shape = _VERSION.sub("#", path)
    old = path if path in had else next((p for p in reversed(had) if _VERSION.sub("#", p) == shape), None)
    return None if old is None or had[old] == sha else (old, had[old])


def _updated(e: dict) -> tuple[str, str] | None:
    """(qué cambió desde que se aceptó, qué versión es), si lo que no se conoce es otra versión de lo aceptado."""
    from arx.modules import integrity
    code, path, had = str(e.get("unit_why") or ""), str(e.get("unit_file") or ""), teller.accepted or {}
    if e.get("unit_chain"):
        path, _, sha = str(e.get("unit_item") or "").rpartition(" sha256:")
        had = teller.latest if code != "image" else {}
    else:
        sha = str((integrity.state(path, "unit_files") or {}).get("sha") or "") if code in ACCEPT and path and had else ""
    old = _before(path, sha, had) if path and sha else None
    if old is None:
        return None
    return (tr("{file} changed (sha256 {old} → {new})", file=path, old=old[1][:12], new=sha[:12]) if old[0] == path else
            tr("it now uses {file}, and the accepted one is {old}", file=path, old=old[0])), f"{path}|{sha[:16]}"


def _of_update(e: dict, kind: str, who: str, what: str, target: dict, unit: str, change: str, version: str) -> dict:
    """Un servicio que estaba aceptado y se actualizó: qué cambió y la orden exacta. Uno por versión, pida lo que pida."""
    from arx.modules import response
    would, path = bool(e.get("would")), str(e.get("unit_file") or "")
    key = f"unit_update|{'would' if would else 'denied'}|{e.get('unit') or ''}|{version}"
    order = tr("if you updated it, accept this version (sudo arx accept {id}) and start it again:  sudo systemctl restart {unit}",
               id=response.fingerprint({"fp_key": key}), unit=unit)
    return {"sev": "med" if would else "high", "kind": kind,
            "detail": tr("{who} did this in {unit}, and Arx will refuse it later: {what} (it is not as it was accepted: {change})",
                         who=who, unit=unit, what=what, change=change) if would else
            tr("the kernel refused {who} {what}: {unit} is not as it was accepted: {change}", who=who, what=what, unit=unit,
               change=change),
            "why": tr("with self-protection on, only what was accepted, or belongs to a verified package, reads the kernel's memory or "
                      "loads code into it; {order}", order=order),
            **({"set": "unit_programs", "item": e["unit_item"]} if e.get("unit_chain") else {"set": "integrity", "item": path}),
            "target": {**target, "session": "service" if would else "unit", "unit": e.get("unit") or None,
                       **({"path": path} if path else {}), **({"would": True} if would else {})},
            "fp_key": key}


def _launcher(e: dict) -> str | None:
    """La cuenta desde cuya sesión se lanzó, si se vio."""
    from arx.modules import kexec, selfprotect
    got = kexec.requester_of(str(e.get("unit") or ""), float(e.get("unit_at") or e.get("at") or 0) or None)
    lu = (got or {}).get("loginuid")
    return selfprotect._user(lu) or str(lu) if isinstance(lu, int) and lu != 0xFFFFFFFF else None


def finding(e: dict, kind: str, who: str, what: str, target: dict) -> dict:
    """Lo que el núcleo negó a algo que systemd arrancó desde una unidad que Arx no conoce. `what`, detrás de «negó a X»."""
    unit, code, path = str(e.get("unit") or ""), str(e.get("unit_why") or ""), str(e.get("unit_file") or "")
    by, named = _launcher(e), unit or tr("a systemd unit")
    if update := _updated(e):
        return _of_update(e, kind, who, what, target, named, *update)
    if e.get("would") or e.get("unit_chain"):
        return _of_chain(e, kind, who, what, target, named)
    detail = tr("the kernel refused {who} {what}: it comes from {unit}, a systemd unit Arx does not know ({why})", who=who,
                what=what, unit=named, why=_why(code, path))
    return {"sev": "info" if code in CHECKING else "high", "kind": kind,
            "detail": detail + (tr("; it was started from a session of {user}", user=by) if by else ""),
            "why": tr("with self-protection on, what systemd starts from a unit Arx does not know follows the same rule as a "
                      "session; {order}", order=_order(code, named)),
            **({"set": "integrity", "item": path} if code in ACCEPT and path else {}),
            "target": {**target, "session": "unit", "unit": unit or None, **({"path": path} if path else {}),
                       **({"by": by} if by else {})},
            "fp_key": f"{kind}|unit|{path or code or unit}|{what}|{e.get('exe') or e.get('comm')}"}


def _of_chain(e: dict, kind: str, who: str, what: str, target: dict, unit: str) -> dict:
    """Lo mismo por lo que ha ejecutado un servicio de una unidad conocida, o lo que se habría negado mientras Arx solo mira."""
    code, path, item = (str(e.get(k) or "") for k in ("unit_why", "unit_file", "unit_item"))
    chain, would = bool(e.get("unit_chain")), bool(e.get("would"))
    why = _why_chain(code, path) if chain else _why(code, path)
    if would:
        detail = tr("{who} did this in {unit}, and Arx will refuse it later: {what} ({why})",
                    who=who, unit=unit, what=what, why=why)
    else:
        detail = tr("the kernel refused {who} {what}: {unit} is a unit Arx knows, but not all it has run ({why})",
                    who=who, what=what, unit=unit, why=why)
    named = {"set": "unit_images" if code == "image" else "unit_programs", "item": item} if chain and item else \
        {"set": "integrity", "item": path} if not chain and code in ACCEPT and path else {}
    checking = code in CHECKING
    return {"sev": "info" if checking or would and not named else "med" if would else "high", "kind": kind, "detail": detail,
            "why": (tr("Arx is still learning which services do this and lets it through for now; {order}",
                       order=_order_chain(e, unit) if chain else _order(code, unit)) if would else
                    tr("with self-protection on, a service only reads the kernel's memory or loads code into it if Arx knows "
                       "everything it has run; {order}", order=_order_chain(e, unit))),
            **named,
            "target": {**target, "session": "unit" if not would else "service", "unit": e.get("unit") or None,
                       **({"path": path} if path else {}), **({"would": True} if would else {})},
            "fp_key": f"{kind}|{'would' if would else 'chain'}|{path or code or unit}|{what}|{e.get('exe') or e.get('comm')}" +
                      (f"|{item[-64:]}" if chain and item else "")}

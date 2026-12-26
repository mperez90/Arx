"""Code that an application server runs without a file of its own.

Nothing is put in the process and nothing it was asked is read. What is looked at is what the kernel says of it: what it has
mapped and open that is no longer on the disk, an agent or a debugger it was not started with, the shared counters that every
JVM keeps, a PHP worker that never goes back to wait for work; and what it does next: a program it never started, a
destination it never spoke to. One trace alone is a warning; a trace followed by new behaviour is serious. Native libraries
that a known package unpacks, loads and deletes are its normal way of working and count only together with the rest.
"""
from __future__ import annotations

import os
import re
import struct
import time

from arx import fsname
from arx.modules import vitals, webapps, webworkers

LOOK_EVERY_S = 120.0         # one process is not read more often than this
PER_SWEEP = 16
WORKERS_MAX = 256
RECENT_S = 600.0             # a trace and the behaviour that follows it
TRACE_TTL_S = 86400.0
STEADY_S = 3600.0            # a JVM that had not loaded a class for this long
STUCK_S = 600.0              # and a PHP worker with the same connection for this long
STUCK_LOOKS = 5
BOX_LEARN_S = 7 * 86400.0     # an image is known after running for this long
SETTLED_S = 86400.0          # a file seen in /tmp for this long was not put there to be hidden
TELL_EVERY_S = 86400.0
ARGS_MAX = 256 << 10
PERF_MAX = 1 << 20
KIDS_MAX = 32

_TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
_LOADED = re.compile(r"\.(?:jar|war|class|so(?:\.[\d.]+)?|node|php\d?|phtml|phar|[cm]?js|py|pyc|rb)$", re.I)
# lo que el propio núcleo o el intérprete llama «borrado» sin que haya habido un fichero
_NOT_FILES = re.compile(r"^/(?:dev/zero|SYSV[0-9a-f]+|\[aio\]|\.ZendSem\.\w+|memfd:(?:doublemapper|java_heap))")
_UNPACKED = re.compile(r"(?:netty|jna|jffi|snappy|zstd|lz4|sqlite|conscrypt|rocksdb|jansi|leveldb|tcnative|brotli|awscrt|"
                       r"aws-crt|onnxruntime|librdkafka|bridj|libffi|jline|epoll|quiche)", re.I)
_AGENT = re.compile(r"^-(?:javaagent|agentlib|agentpath)\b|^@")
_ENV = re.compile(rb"^(?:JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|NODE_OPTIONS|CATALINA_OPTS|JAVA_OPTS)=")
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "nc", "ncat", "netcat", "socat", "curl", "wget"})
_PERF = re.compile(r"^(?:/[^/]+)*/hsperfdata_[^/]+/\d+$")
_CLASSES = ("java.cls.loadedClasses", "java.cls.sharedLoadedClasses")
_INSPECTOR = 9229

_procs: dict[tuple, dict] = {}
_stuck: dict[tuple, dict] = {}
_told: dict[str, float] = {}


def reset() -> None:
    _procs.clear()
    _stuck.clear()
    _told.clear()


def _read(path: str, size: int) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(size)
    except OSError:
        return b""


def _options(pid: int) -> list[str]:
    """Con qué opciones arrancó: su línea de órdenes y, del entorno, solo las variables que llevan opciones."""
    out = [os.fsdecode(w) for w in _read(f"{webapps.PROC}/{pid}/cmdline", ARGS_MAX).split(b"\0") if w]
    for var in _read(f"{webapps.PROC}/{pid}/environ", ARGS_MAX).split(b"\0"):
        if _ENV.match(var):
            out += os.fsdecode(var.split(b"=", 1)[1]).split()
    return out


def _mapped(pid: int) -> list[tuple[str, bool]]:
    """[(ruta, ejecutable)] de lo que tiene proyectado con nombre."""
    seen: dict[str, bool] = {}
    for line in _read(f"{webapps.PROC}/{pid}/maps", webapps.MAPS_MAX).split(b"\n"):
        part = line.split(None, 5)
        if len(part) == 6 and part[5].startswith(b"/"):
            path = os.fsdecode(part[5])
            seen[path] = seen.get(path, False) or part[1][2:3] == b"x"
    return list(seen.items())


def _gone(pid: int, path: str) -> bool:
    from arx.modules import safepath
    return safepath.gone_as(f"{webapps.PROC}/{pid}/root", path)


def _family(path: str) -> str:
    """El nombre sin lo que cambia cada vez, para que lo aceptado siga aceptado tras reiniciar."""
    return re.sub(r"[0-9a-f]{6,}|\d+", "*", path, flags=re.I)


def perf_counters(data: bytes, names=_CLASSES) -> dict[str, int]:
    """Los contadores enteros de un fichero hsperfdata (el formato del JDK: jdk.internal.perf, versión 2)."""
    out: dict[str, int] = {}
    if len(data) < 32 or data[:4] != b"\xca\xfe\xc0\xc0":
        return out
    e = "<" if data[4] == 1 else ">"
    at, count = struct.unpack_from(e + "ii", data, 24)
    for _i in range(min(max(count, 0), 4096)):
        if at < 32 or at + 20 > len(data):
            break
        size, name, vector, kind, _flags, _units, _var, value = struct.unpack_from(e + "iii4Bi", data, at)
        if size < 20:
            break
        start = at + name
        end = data.find(b"\0", start, start + 256) if 0 <= start < len(data) else -1
        if end > 0 and kind == ord("J") and vector == 0 and 0 <= at + value <= len(data) - 8:
            word = data[start:end].decode("ascii", "replace")
            if word in names:
                out[word] = struct.unpack_from(e + "q", data, at + value)[0]
        at += size
    return out


def _classes(pid: int, path: str) -> int | None:
    from arx.modules import fusefence
    fd = fusefence.safe_open(f"{webapps.PROC}/{pid}/root{path}", os.O_RDONLY, follow=False)
    if fd is None:
        return None
    try:
        got = perf_counters(os.read(fd, PERF_MAX))
    except OSError:
        return None
    finally:
        os.close(fd)
    return sum(got.values()) if got else None


# ── lo que se ve en un proceso ───────────────────────────────────────────────
def _written_by_web(path: str, app: dict | None = None) -> bool:
    from arx.modules import boxapps, webbook
    path = boxapps.where(app or {}, path) or ""
    return (webbook.story(path) or {}).get("writer") == "web"


def traces(app: dict, ports=(), there: dict | None = None, now: float = 0.0) -> list[tuple[str, str, bool]]:
    """[(qué, detalle, ¿basta por sí solo?)] de un proceso, ahora. `there`: desde cuándo se ve en el disco lo que tiene
    abierto de un directorio temporal (la limpieza del sistema borra ahí lo que nadie toca, también lo que está en uso)."""
    pid, out = app["pid"], []
    mapped = _mapped(pid)
    names = {p: x for p, x in mapped if p.endswith(" (deleted)")}
    opened = webapps._open_files(pid)
    names.update({p: False for p in opened if p.endswith(" (deleted)") and p not in names})
    there = {} if there is None else there
    held = {p.removesuffix(" (deleted)") for p in (*(p for p, _x in mapped), *opened) if p.startswith(_TEMP)}
    for p in [p for p in there if p not in held]:
        there.pop(p)
    for p in sorted(held - set(there)):
        if p + " (deleted)" not in names and len(there) < webapps.FDS_MAX:
            there[p] = now
    for full, runs in sorted(names.items()):
        path = full.removesuffix(" (deleted)")
        if _NOT_FILES.match(path) or not (runs or _LOADED.search(path)):
            continue
        if path.startswith("/memfd:"):
            if runs:
                out.append(("anonymous", path[1:], not _UNPACKED.search(path)))
            continue
        # fuera de lo temporal, un fichero que ya no está es casi siempre una versión anterior: solo si lo escribió la web
        if path in there and now - there[path] >= SETTLED_S:
            continue
        if not (path.startswith(_TEMP) or _written_by_web(path, app)) or not _gone(pid, path):
            continue
        out.append(("deleted", path, not _UNPACKED.search(os.path.basename(path))))
    if app["runtime"] == "java" and any(p.endswith("/libinstrument.so") for p, _x in mapped) and \
            not any(_AGENT.match(w) for w in _options(pid)):
        out.append(("agent", "libinstrument.so", True))
    if app["runtime"] == "node" and _INSPECTOR in ports and not any("inspect" in w or str(_INSPECTOR) in w for w in _options(pid)):
        out.append(("inspector", str(_INSPECTOR), True))
    return out


def _late_classes(app: dict, st: dict, now: float) -> None:
    """Una JVM que llevaba tiempo sin cargar nada y carga clases ahora."""
    path = next((p for p, _x in _mapped(app["pid"]) if _PERF.match(p)), None) if st.get("perf") is None else st["perf"]
    st["perf"] = path or ""
    count = _classes(app["pid"], path) if path else None
    if count is None:
        return
    if count != st.get("classes"):
        if st.get("classes") is not None and now - st["steady"] >= STEADY_S:
            st["late"] = now
        st.update(classes=count, steady=now)


def _name(app: dict) -> str:
    return app.get("name") or app["unit"].rsplit("/", 1)[-1] or app["exe"]


def _new_programs(app: dict, st: dict, now: float, sets: dict | None = None, images: dict | None = None) -> None:
    """Lo que lanzó y no se le conocía. Mientras no se sabe qué ejecuta, solo una shell o una herramienta de red."""
    from arx.modules import boxapps, execwatch, noexec
    kids = execwatch.children(app["pid"], app["start"])
    if not kids:
        return
    known = boxapps.known_programs(app, sets or {}, images or {}, now) if app.get("box") else \
        noexec._execs_of(app["unit"].rsplit("/", 1)[-1])
    st["learning"] = known is None
    for exe in kids:
        if (os.path.basename(exe) in _SHELLS) if known is None else (exe not in known):
            if exe in st["kids"] or len(st["kids"]) < KIDS_MAX:
                st["kids"][exe] = now
    st["kids"] = {k: t for k, t in st["kids"].items() if 0 <= now - t < RECENT_S}


def _new_destination(unit: str, now: float) -> bool:
    from arx.modules import egressbook
    who = unit if unit.startswith("image:") else "unit:" + unit.rsplit("/", 1)[-1]
    return not egressbook.settling("web_apps", now) and "user@" not in unit and \
        egressbook.newcomers(who, now - RECENT_S) > 0


# ── un trabajador de PHP que no vuelve ───────────────────────────────────────
def _sockets(pid: int) -> set[str]:
    out = set()
    try:
        with os.scandir(f"{webapps.PROC}/{pid}/fd") as it:
            for _i, e in zip(range(webapps.FDS_MAX), it):
                try:
                    if (to := os.readlink(e.path)).startswith("socket:"):
                        out.add(to)
                except OSError:
                    continue
    except OSError:
        pass
    return out


def _waits_on(pid: int) -> str | None:
    """El socket en el que está parado ese proceso (el primer argumento de su llamada al núcleo); None si no es uno."""
    word = _read(f"{webapps.PROC}/{pid}/syscall", 256).split()
    try:
        to = _link_fd(pid, int(word[1], 16)) if len(word) > 1 else None
    except ValueError:
        return None
    return to if to and to.startswith("socket:") else None


def _link_fd(pid: int, fd: int) -> str | None:
    return webapps._link(pid, f"fd/{fd}") if 0 <= fd < 1 << 20 else None


def _from_listener(pid: int, sock: str, listening: set[str]) -> bool:
    """¿Es una conexión aceptada en uno de esos sockets? Tiene su misma ruta (unix) o su mismo puerto (TCP)."""
    want, there = sock[8:-1].encode(), {s[8:-1].encode() for s in listening}
    for name, inode, where in (("unix", 6, 7), ("tcp", 9, 1), ("tcp6", 9, 1)):
        mine, theirs = None, set()
        for line in _read(f"{webapps.PROC}/{pid}/net/{name}", webapps.MAPS_MAX).split(b"\n")[1:]:
            part = line.split()
            if len(part) <= max(inode, where):
                continue
            at = part[where] if name == "unix" else part[where].rpartition(b":")[2]
            if part[inode] == want:
                mine = at
            elif part[inode] in there:
                theirs.add(at)
        if mine is not None:
            return mine in theirs
    return False


def stuck_workers(apps, now: float) -> list[dict]:
    """Los trabajadores de PHP-FPM que atienden la misma petición desde hace STUCK_S: en ninguna mirada esperaban otra, y
    tienen abierta la misma conexión (las que comparte con su maestro son las de escuchar)."""
    from arx.modules import proctable
    masters: dict[int, dict] = {}
    for a in apps:
        if a["runtime"] == "php" and a["exe"].startswith("php-fpm"):
            st = proctable.stat_fields(a["pid"])
            up = int(st[1]) if st else 0
            theirs = os.path.basename((proctable.exe_link(up) or "").removesuffix(" (deleted)")) if up > 1 else ""
            masters[up if theirs == a["exe"] else a["pid"]] = a
    out: list[dict] = []
    alive: set[tuple] = set()
    if masters:
        shared: dict[int, set[str]] = {}
        looked = 0
        for pid in proctable.pids():
            st = proctable.stat_fields(pid)
            if not st or len(st) < 20 or int(st[1]) not in masters:
                continue
            looked += 1
            if looked > WORKERS_MAX:
                break
            up, key = int(st[1]), (pid, st[19])
            if up not in shared:
                shared[up] = _sockets(up)
            on = _waits_on(pid)
            if on in shared[up]:
                continue        # espera la siguiente petición
            if on is None and re.search(rb"accept|^__skb_wait_for_more_packets$", _read(f"{webapps.PROC}/{pid}/wchan", 128)):
                continue
            held = _sockets(pid) - shared[up]
            old = _stuck.get(key)
            same = (old["held"] & held) if old else held
            if not same:
                if not held:
                    continue
                old, same = None, held
            alive.add(key)
            mine = _stuck[key] = {"since": old["since"] if old else now, "looks": (old["looks"] if old else 0) + 1, "held": same}
            if mine["looks"] >= STUCK_LOOKS and now - mine["since"] >= STUCK_S:
                # el servidor web puede dejar abierta la conexión y pedir otra cosa por ella: entonces lee, no trabaja
                out.append({"pid": pid, "start": st[19], "app": masters[up], "since": mine["since"],
                            "reading": on is not None and _from_listener(pid, on, shared[up])})
    for k in [k for k in _stuck if k not in alive]:
        _stuck.pop(k)
    return out


# ── el juicio ────────────────────────────────────────────────────────────────
def _finding(sev: str, detail: str, app: dict, item: str, what: list[str], **more) -> dict:
    from arx.i18n import tr
    from arx.modules import webrce
    return {"sev": sev, "kind": "web_memory_code", "set": "web_memory_code", "item": item, "detail": detail,
            "why": tr("code that lives only in the memory of the process answers visitors and leaves no file to find; it goes "
                      "away with a restart, and so does the evidence. Keep a copy of the process before restarting the service, "
                      "then look for how it got in. If it is a tool of yours (monitoring, a library): arx accept"),
            "target": {"unit": app["unit"], "pid": app["pid"], "start": app["start"], "exe": app["exe"],
                       "user": webrce._user_of(app["uid"]) if app["uid"] is not None else None, "traces": what, **more,
                       **({"container": app["box"], "image": app["name"]} if app.get("box") else {})},
            "fp_key": f"web_memory_code|{item}|{sev}"}


def _say(kind: str, what: str, unit: str) -> str:
    from arx.i18n import tr
    shown = fsname.shown(what)
    if kind == "agent":
        return tr("{unit}: an agent was loaded into the running Java process, which was not started with one", unit=unit)
    if kind == "inspector":
        return tr("{unit}: the Node debugger is open on port {port}, and the process was not started with it", unit=unit, port=what)
    if kind == "anonymous":
        return tr("{unit}: the application runs native code from memory, with no file: {path}", unit=unit, path=shown)
    return tr("{unit}: the application is using code that was deleted after loading it: {path}", unit=unit, path=shown)


def _judge(app: dict, st: dict, now: float) -> dict | None:
    from arx.i18n import tr
    unit = _name(app)
    kids = sorted(st["kids"])
    dest = _new_destination(app["unit"], now)
    seen = {k: v for k, v in st["traces"].items() if now - v["at"] < TRACE_TTL_S}
    strong = sorted(k for k, v in seen.items() if v["strong"])
    late = st.get("late") is not None and now - st["late"] < RECENT_S
    learning = st.get("learning", False)      # sin saber qué ejecuta de normal, no se puede decir que sea nuevo
    did = ([tr("it started {exe}", exe=fsname.shown(kids[0])) if learning else
            tr("it started {exe}, which it had never run", exe=fsname.shown(kids[0]))] if kids else []) + \
          ([tr("it connected to an address it had never used")] if dest else [])
    names = [f"{k}:{w}" for k, w in sorted(seen)] + (["classes"] if late else [])
    if strong:
        kind, what = strong[0]
        text, item = _say(kind, what, unit), f"{unit}|{kind}|{_family(what)}"
        if did:
            # un agente de monitorización se carga en caliente y habla con su servidor: eso solo no es más grave
            enough = {k for k, _w in strong} != {"agent"} or any(os.path.basename(k) in _SHELLS for k in kids)
            return _finding("high" if enough else "med", text + "; " + "; ".join(did), app, item, names, children=kids[:5])
        return _finding("med", text, app, item, names)
    if len(did) == 2 and not learning:
        item = f"{unit}|behaviour|{kids[0]}"
        text = tr("{unit}: the application began to do what it never did: {what}", unit=unit, what="; ".join(did))
        if seen or late:
            return _finding("high", text + "; " + (_say(*min(seen), unit) if seen else
                                                  tr("and it had just loaded new code after a long time without any")),
                            app, item, names, children=kids[:5])
        return _finding("med", text, app, item, names, children=kids[:5])
    return None


def _php(worker: dict, st: dict, now: float, sets: dict | None = None, images: dict | None = None) -> dict | None:
    """Un trabajador que no vuelve, con el script que lo puso a trabajar ya borrado, o haciendo algo nuevo."""
    from arx.i18n import tr
    from arx.modules import webbook
    app = {**worker["app"], "pid": worker["pid"], "start": worker["start"]}
    unit = _name(app)
    minutes = int((now - worker["since"]) // 60)
    _new_programs(app, st, now, sets, images)
    roots = set(app["roots"])
    gone = [g for g in webbook.vanished(worker["since"] - RECENT_S)
            if g["first_request"] <= worker["since"] + RECENT_S and (not roots or g["root"] in roots)]
    if gone:
        path = gone[-1]["path"]
        return _finding("high", tr("{unit}: a PHP worker has been on the same request for {m} min, and a script that the web server "
                                   "wrote and someone called then was deleted: {path}", unit=unit, m=minutes, path=fsname.shown(path)),
                        app, f"{unit}|worker|{path}", ["worker"], path=path, minutes=minutes)
    if st["kids"] and not worker.get("reading"):
        kid = sorted(st["kids"])[0]
        return _finding("med", tr("{unit}: a PHP worker has been on the same request for {m} min and started {exe}", unit=unit,
                                  m=minutes, exe=fsname.shown(kid)) if st.get("learning") else tr("{unit}: a PHP worker has been on the same request for {m} min and started {exe}, which the service "
                                  "had never run", unit=unit, m=minutes, exe=fsname.shown(kid)),
                        app, f"{unit}|worker|{kid}", ["worker"], minutes=minutes)
    return None


def _state(app: dict) -> dict:
    return _procs.setdefault((app["pid"], app["start"]), {"at": None, "traces": {}, "kids": {}})


def sweep(sets: dict, now: float | None = None, apps=None, images: dict | None = None) -> list[dict]:
    now = time.time() if now is None else now
    apps = [a for a in (webworkers._state["live"].get("apps", ()) if apps is None else apps) if a["start"] is not None]
    if not apps and not _procs:
        return []
    out: list[dict] = []
    workers = stuck_workers(apps, now)
    alive = {(a["pid"], a["start"]) for a in apps} | {(w["pid"], w["start"]) for w in workers}
    for k in [k for k in _procs if k not in alive]:
        _procs.pop(k)
    for k in [k for k, t in _told.items() if not 0 <= now - t < TELL_EVERY_S]:
        _told.pop(k)
    turn = sorted(apps, key=lambda a: _state(a)["at"] or 0.0)
    left = PER_SWEEP
    for app in turn:
        st = _state(app)
        try:
            _new_programs(app, st, now, sets, images)
            if left > 0 and (st["at"] is None or not 0 <= now - st["at"] < LOOK_EVERY_S):
                left -= 1
                st["at"] = now
                from_now = {(k, w): strong for k, w, strong in traces(app, webworkers._listening["any"].get(app["pid"], ()),
                                                                 st.setdefault("there", {}), now)}
                st["traces"] = {t: {"at": st["traces"].get(t, {}).get("at", now), "strong": s} for t, s in from_now.items()}
                if app["runtime"] == "java":
                    _late_classes(app, st, now)
            if (f := _judge(app, st, now)):
                out.append(f)
        except (OSError, ValueError, KeyError, struct.error) as _err:
            vitals.swallowed("webinproc.sweep", _err)
    for w in workers:
        if (f := _php(w, _state({"pid": w["pid"], "start": w["start"]}), now, sets, images)):
            out.append(f)
    accepted = set(sets.get("web_memory_code") or ())
    fresh: dict[str, dict] = {}
    for f in out:
        if f["item"] not in accepted and f["fp_key"] not in _told:
            fresh.setdefault(f["fp_key"], f)
    for k in fresh:
        _told[k] = now
    return list(fresh.values())

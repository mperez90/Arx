"""The application servers of this host and where they serve from, by what each process does: its root directory and its working
directory, the directories it was started with, and the files it holds open. Tomcat, Node, Python, Ruby and PHP-FPM in a chroot
often declare their roots nowhere else.

A directory counts only if it holds something that can be served or run (a page, a script, an application) and it is not part
of the system, a whole home or a top-level directory. What was found is remembered while the service is stopped, so the
root's own history is not lost with a restart.
"""
from __future__ import annotations

import glob
import os
import re
import stat
import struct
import sys
import time
import zipfile
import zlib

from arx import config
from arx.modules import fusefence, statsig, vitals, webworkers

APPS_MAX = 64                # processes looked at, over all the services
APPS_EACH = 8                # and of one service
ROOTS_MAX = 64
ROOTS_EACH = 8
KEEP_S = 30 * 86400          # a root that no process has used for this long is dropped
TOUCH_S = 86400
FDS_MAX = 256
MAPS_MAX = 8 << 20
ENTRIES_MAX = 2000
WAR_ENTRIES = 50000
PROC = "/proc"

RUNTIMES = (("java", re.compile(r"^java$")), ("node", re.compile(r"^(?:node(?:js)?|deno|bun)$")),
            ("python", re.compile(r"^(?:python[\d.]*|pypy[\d.]*)$")), ("ruby", re.compile(r"^ruby[\d.]*$")),
            ("php", re.compile(r"^(?:php-fpm[\d.]*|php[\d.]*|lsphp[\d.]*|php-cgi[\d.]*)$")))
# lo que ejecuta cada uno: quien sirve la aplicación no suele escribirlo
CODE = {"java": re.compile(r"\.(?:jsp[xf]?|class|jar|war|ear)$", re.I), "node": re.compile(r"\.(?:[cm]?jsx?|tsx?|node)$", re.I),
        "python": re.compile(r"\.(?:py|so|pth)$", re.I), "ruby": re.compile(r"\.(?:rb|erb|so)$", re.I)}
# y lo que escribe él mismo al trabajar
BUILT = re.compile(r"/(?:__pycache__|\.next|\.nuxt|\.svelte-kit|\.output|node_modules/\.(?:cache|vite)|\.cache|\.parcel-cache|"
                   r"work|logs?|tmp|temp|cache)(?:/|$)")
_SERVED = re.compile(r"\.(?:html?|xhtml|php\d?|phtml|jspx?|[cm]?js|jsx|ts|py|rb|ru|war|jar|cgi|pl)$", re.I)
_SERVED_DIRS = frozenset({"public", "static", "templates", "www", "html", "htdocs", "public_html", "views", "webapps", "WEB-INF",
                          "node_modules", "dist", "web"})
_NEVER = ("/proc", "/sys", "/dev", "/etc", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/run", "/root", "/tmp", "/var/tmp",
          "/var/log", "/var/cache", "/var/spool", "/var/run", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64",
          "/usr/libexec", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/snap", "/nix/store", "/lost+found")
_WHOLE = re.compile(r"^/(?:[^/]*|var/(?:lib|www|opt)|usr/(?:share|local|src)|home/[^/]+|srv/(?:www|http))$")
_OPTION = re.compile(r"^--?(?:directory|chdir|root|static(?:-map)?|docroot|public|app-dir|pythonpath|working-directory|dir|cwd|prefix)"
                     r"(?:=(.*))?$")
_SHORT = frozenset({"-t", "-d", "-C"})
_JAVA_BASE = re.compile(r"^-D(catalina\.base|catalina\.home|jetty\.base|jboss\.server\.base\.dir|jboss\.home\.dir)=(.+)$")
_APPS_IN = {"catalina.base": "webapps", "catalina.home": "webapps", "jetty.base": "webapps",
            "jboss.server.base.dir": "deployments", "jboss.home.dir": "standalone/deployments"}
_XML_BASE = re.compile(r"\b(?:appBase|docBase)\s*=\s*[\"']([^\"'$]{1,4096})[\"']")
_DEPLOYERS = re.compile(rb"(?:^|/|\0)(?:npm|npx|yarn|pnpm|corepack|pip3?|poetry|pipenv|uv|bundle|gem|composer|git|rsync|"
                        rb"mvn|gradle|capistrano)(?:-cli\.js|\.c?js|\.phar)?(?:\0|$)")

_kept: dict = {"sig": None, "roots": {}}


def _path():
    return config.state_dir() / "webapps.json"


def reset() -> None:
    _kept.update(sig=None, roots={})


def runtime(base: str) -> str | None:
    return next((name for name, rx in RUNTIMES if rx.match(base)), None)


# ── lo que consta ────────────────────────────────────────────────────────────
def found() -> dict:
    """{raíz: {runtime, unit, at}} de lo que se vio servir. Solo para leer."""
    path = _path()
    k = (str(path), config._file_sig(path))
    if k[1] is None or _kept["sig"] != k:
        got = config.read_json(path, {})
        _kept.update(sig=k, roots={r: e for r, e in (got.items() if isinstance(got, dict) else ())
                                   if isinstance(e, dict) and isinstance(e.get("at"), (int, float))})
    return _kept["roots"]


def _is(path: str, kind) -> bool:
    """¿Hay ahí algo de ese tipo? Sin entrar en un montaje que no es de fiar, tampoco por un enlace."""
    st = fusefence.safe_stat(path)
    return st is not None and kind(st.st_mode)


def roots() -> list[str]:
    """Las raíces de las aplicaciones que existen: las del servidor y luego las de los contenedores, las usadas hace menos
    primero. En la de un contenedor manda él: si un tramo es un enlace, lleva a otro sitio y no es la suya."""
    its = found()
    return [r for r in sorted(its, key=lambda r: ("box" in its[r], -its[r]["at"], r))
            if _is(r, stat.S_ISDIR) and ("box" not in its[r] or os.path.realpath(r) == r)][:ROOTS_MAX]


def of_box(root: str) -> dict | None:
    """Lo apuntado de una raíz que sirve un contenedor: {box, layer, uid, absent}."""
    e = found().get(root)
    return e if e and "box" in e else None


def in_layer(root: str) -> bool:
    """¿Está en la capa de un contenedor? Lo que cambie ahí el servidor, el contenedor puede no verlo."""
    return bool((of_box(root) or {}).get("layer"))


def _app_of(path: str) -> tuple[str, str] | None:
    """(raíz, con qué se ejecuta) de la aplicación que contiene esa ruta."""
    its = found()
    d = path
    while d not in ("", "/"):
        if d in its:
            return d, its[d].get("runtime") or ""
        d = os.path.dirname(d)
    return None


def _code_rx(runtime: str) -> tuple:
    """Lo que ejecutan los lenguajes con los que se vio servir esa raíz."""
    return tuple(CODE[r] for r in runtime.split() if r in CODE)


def code(path: str) -> bool:
    """¿Es código de la aplicación que hay en su raíz (y no lo que ella misma compila o guarda al trabajar)?"""
    its = _app_of(path)
    return bool(its) and any(rx.search(path) for rx in _code_rx(its[1])) and not BUILT.search(path[len(its[0]):])    # dentro de ella: dónde está no cuenta


def code_in(d: str):
    """`code` para los ficheros de una misma carpeta: la aplicación que la contiene se busca una vez."""
    its = _app_of(d + "/x")
    rxs = _code_rx(its[1]) if its and not BUILT.search(d[len(its[0]):] + "/") else ()
    return lambda name: any(rx.search(name) for rx in rxs)


_wars: dict = {}
_END = struct.Struct("<4s4H2LH")      # el final de un zip: cuántas entradas tiene y cuánto ocupa su índice


def _contents(war: str) -> dict:
    """{nombre: (tamaño, CRC)} de lo que trae un .war. Uno con más entradas o más índice de la cuenta no se abre."""
    fd = fusefence.safe_open(war, os.O_RDONLY | os.O_NONBLOCK)
    if fd is None:
        return {}
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {}
        fh.seek(max(0, st.st_size - 65557))
        tail = fh.read(65557)
        at = tail.rfind(b"PK\5\6")
        if at < 0 or len(tail) - at < _END.size:
            return {}
        _sig, _disk, _start, _here, count, size, _at, _note = _END.unpack_from(tail, at)
        if count > WAR_ENTRIES or size > MAPS_MAX:
            return {}
        with zipfile.ZipFile(fh) as z:
            return {i.filename: (i.file_size, i.CRC) for i in z.infolist()}


def unpacked(path: str, root: str) -> bool:
    """¿Es una copia exacta de lo que trae el .war desplegado al lado (<aplicación>.war), que el servidor extrae él mismo?"""
    rel = path[len(root.rstrip("/")) + 1:]
    ctx, sep, name = rel.partition("/")
    if not sep:
        return False
    war = os.path.join(root, ctx + ".war")
    try:
        st = fusefence.safe_stat(war)
        if st is None or not stat.S_ISREG(st.st_mode):
            return False
        key = (war, statsig.sig(st))
        if key not in _wars:
            while len(_wars) >= 8:
                _wars.pop(next(iter(_wars)))
            _wars[key] = {}      # si no se entiende, tampoco se vuelve a leer mientras sea el mismo
            _wars[key] = _contents(war)
        size, crc = _wars[key].get(name, (None, None))
        if size is None or size > MAPS_MAX:
            return False
        fd = fusefence.safe_open(path, os.O_RDONLY | os.O_NONBLOCK, follow=False)
        if fd is None:
            return False
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fd)
            return stat.S_ISREG(st.st_mode) and st.st_size == size and zlib.crc32(fh.read(size + 1)) == crc
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError):
        return False


def note(apps, now: float | None = None) -> None:
    """Apunta las raíces de los procesos que sirven ahora. Escribe solo si aparece una, sale otra o pasó un día."""
    now = time.time() if now is None else now
    its = {r: dict(e) for r, e in found().items()}
    was = {r: dict(e) for r, e in its.items()}
    each: dict[str, int] = {}
    boxed: dict[str, dict] = {}
    using: dict[str, tuple[str, set]] = {}      # una raíz la puede servir más de un lenguaje (Node delante y Python detrás)
    for app in apps:
        for r in app.get("roots") or ():
            using.setdefault(r, (app.get("unit") or "", set()))[1].add(app["runtime"])
            if app.get("box") and using[r][0] == app["unit"]:      # la que también sirve el servidor es del servidor
                boxed[r] = {"box": app["box"], "layer": (app.get("layers") or {}).get(r), "uid": app.get("uid")}
    # al quitar un contenedor se va su capa: sus raíces no esperan a que caduquen
    its = {r: e for r, e in its.items() if not e.get("layer") or r in using or _is(e["layer"], stat.S_ISDIR)}
    for r, (unit, langs) in using.items():
        if r not in its:
            each.setdefault(unit, sum(1 for e in its.values() if e.get("unit") == unit))
            if each[unit] >= ROOTS_EACH or len(its) >= ROOTS_MAX * 2:
                continue
            each[unit] += 1
        elif 0 <= now - its[r]["at"] < TOUCH_S:
            langs |= set((its[r].get("runtime") or "").split())
            if langs == set((its[r].get("runtime") or "").split()):
                continue
        old = its.get(r) or {}
        its[r] = {"runtime": " ".join(sorted(langs)), "unit": unit, "at": round(now), **boxed.get(r, {})}
        if r in boxed and ("absent" in old or not _is(r, stat.S_ISDIR)):
            its[r]["absent"] = old.get("absent") or time.time_ns()     # la imagen la trae: en la capa aún no hay nada
    its = {r: e for r, e in its.items() if now - e["at"] <= KEEP_S}
    if its != was:
        config.write_json(_path(), its, soft=True)
    if set(its) != set(was):
        _tell()


def _tell() -> None:
    """Las raíces ya no son las de antes: quien las recuerda unos minutos las vuelve a leer ahora."""
    for name, memo in (("webroots", "_roots_seen"), ("webrce", "_roots_cache")):
        if (mod := sys.modules.get(f"arx.modules.{name}")) is not None and hasattr(mod, memo):
            getattr(mod, memo).expire()


# ── de un proceso ────────────────────────────────────────────────────────────
def _link(pid: int, name: str) -> str | None:
    try:
        return os.readlink(f"{PROC}/{pid}/{name}")
    except OSError:
        return None


def words(pid: int) -> list[str]:
    return [os.fsdecode(w) for w in webworkers._cmdline(pid).split(b"\0")]


def deploying(cmdline: bytes) -> bool:
    """¿Es un gestor de paquetes o de despliegues (también cuando lo arranca el propio servicio)?"""
    return _DEPLOYERS.search(b"\0".join(cmdline.split(b"\0")[:3])) is not None


def _inside(path: str, tops) -> bool:
    return any(path == t or path.startswith(t.rstrip("/") + "/") for t in tops)


def _holds_apps(real: str, names: list[str]) -> bool:
    """¿Tiene aplicaciones desplegadas dentro, una por carpeta (el appBase de un Tomcat)?"""
    return any(fusefence.safe_stat(os.path.join(real, n, x)) is not None for n in names[:ROOTS_MAX] for x in ("WEB-INF", "index.jsp", "index.html"))


def usable(path: str, apps: bool = False) -> str | None:
    """La ruta real de un directorio que puede ser la raíz de una aplicación; None si es del sistema, demasiado amplio, de un
    FUSE que no es de fiar o no tiene nada que servir."""
    if not path.startswith("/") or "\0" in path or not _is(path, stat.S_ISDIR):
        return None
    real = os.path.realpath(path)
    if fusefence.risky(real) or any(_inside(p, _NEVER) for p in (os.path.normpath(path), real)):
        return None
    try:
        with os.scandir(real) as it:
            names = [e.name for _i, e in zip(range(ENTRIES_MAX), it)]
    except OSError:
        return None
    serves = any(_SERVED.search(n) for n in names)
    if _WHOLE.match(real) and not (serves and real.startswith("/home/")):
        return None
    return real if serves or not _SERVED_DIRS.isdisjoint(names) or (apps and _holds_apps(real, names)) else None


class _Host:
    """Los ficheros del servidor (los de un contenedor, boxapps.Inside)."""

    @staticmethod
    def usable(path: str) -> str | None:
        return usable(path)

    @staticmethod
    def is_(path: str, kind) -> bool:
        return _is(path, kind)

    @staticmethod
    def whole(path: str) -> bool:
        return _WHOLE.match(path) is not None

    @staticmethod
    def read(path: str) -> str:
        return webworkers.read_conf(path)

    @staticmethod
    def catalina(base: str) -> list[str]:
        return sorted(glob.glob(os.path.join(glob.escape(base), "conf/Catalina/localhost/*.xml")))[:64]


def _own(path: str, see=_Host) -> str:
    """La aplicación a la que pertenece un fichero servido: la carpeta más alta, por debajo de lo que es de todos, que tiene
    algo que servir."""
    best, d = "", os.path.dirname(path)
    while d not in ("", "/") and not see.whole(d):
        if see.usable(d):
            best = d
        elif best:
            break
        d = os.path.dirname(d)
    return best


def _open_files(pid: int) -> list[str]:
    out = []
    try:
        with os.scandir(f"{PROC}/{pid}/fd") as it:
            for _i, e in zip(range(FDS_MAX), it):
                try:
                    out.append(os.readlink(e.path))
                except OSError:
                    continue
    except OSError:
        pass
    return [p for p in out if p.startswith("/")]


def _java(pid: int, args: list[str], open_files: list[str], see=_Host) -> list[str]:
    out: list[str] = []
    for a in args:
        if (m := _JAVA_BASE.match(a)):
            base = m.group(2)
            out.append(os.path.join(base, _APPS_IN[m.group(1)]))
            for conf in [os.path.join(base, "conf/server.xml"), *see.catalina(base)]:
                out += [d if d.startswith("/") else os.path.join(base, d) for d in _XML_BASE.findall(see.read(conf))
                        if ".." not in d.split("/")]
    for p in open_files:
        head, sep, _tail = p.partition("/WEB-INF/")
        if sep:
            out.append(head)
    for flag, value in zip(args, args[1:]):
        if flag == "-jar":
            out.append(os.path.dirname(value) if value.startswith("/") else ".")
    return out


def _script(args: list[str]) -> str | None:
    """El programa que ejecuta un intérprete: su primer argumento que no es una opción."""
    for a in args[1:]:
        if a and not a.startswith("-") and ("/" in a or _SERVED.search(a)):
            return a
    return None


def _interpreted(pid: int, args: list[str], open_files: list[str], see=_Host) -> list[str]:
    out = ["."]
    script = _script(args)
    if script:
        out.append(os.path.dirname(script) or ".")
        venv = os.path.dirname(os.path.dirname(script))    # …/venv/bin/gunicorn: la aplicación está al lado
        if os.path.basename(os.path.dirname(script)) == "bin" and see.is_(os.path.join(venv, "pyvenv.cfg"), stat.S_ISREG):
            out.append(os.path.dirname(venv))
    for i, a in enumerate(args):
        value = m.group(1) if (m := _OPTION.match(a)) else None
        if value is None and (m or a in _SHORT) and i + 1 < len(args):
            value = args[i + 1]
        if value:
            out.append(value.rpartition("=")[2])     # --static-map /static=/srv/app/static
    return out + [d for p in open_files if _SERVED.search(p) and "/node_modules/" not in p and (d := _own(p, see))]


def jail_roots(jail: str, cwd: str | None = None) -> list[str]:
    """Lo que se sirve dentro de un chroot: donde trabaja el proceso o, si es su raíz, lo que tenga una carpeta con páginas."""
    if jail in ("", "/") or not _is(jail, stat.S_ISDIR):
        return []
    out = [os.path.join(jail, cwd.lstrip("/"))] if cwd and cwd not in ("/", jail) and not cwd.startswith("(") else []
    try:
        with os.scandir(jail) as it:
            out += sorted(e.path for _i, e in zip(range(ENTRIES_MAX), it)
                          if e.is_dir(follow_symlinks=False) and e.name in _SERVED_DIRS | {"site", "sites", "app", "htdocs"})
    except OSError:
        return []
    return out or [jail]


def roots_of(pid: int, base: str, args: list[str] | None = None) -> list[str]:
    """De dónde sirve ese proceso, por su raíz, su directorio, cómo se arrancó y lo que tiene abierto."""
    kind = runtime(base)
    jail, cwd = _link(pid, "root") or "/", _link(pid, "cwd") or "/"
    args = words(pid) if args is None else args
    cands: list[str] = []
    if jail != "/":
        cands += jail_roots(jail, cwd[len(jail):] or "/" if _inside(cwd, (jail,)) else cwd)
    elif kind == "java":
        cands += _java(pid, args, _open_files(pid))
    elif kind and kind != "php":
        cands += _interpreted(pid, args, _open_files(pid))
    out: list[str] = []
    for c in cands:
        real = usable(os.path.normpath(c if c.startswith("/") else os.path.join(cwd, c)), kind == "java")
        if real and not _inside(real, out):
            out = [o for o in out if not _inside(o, (real,))] + [real]
    return out[:ROOTS_EACH]


def app(pid: int, base: str, unit: str, uid: int | None) -> dict | None:
    """La ficha de un proceso que sirve una aplicación."""
    from arx.modules import proctable
    kind = runtime(base) or ("server" if _link(pid, "root") not in (None, "/") else None)
    if kind is None:
        return None
    line = webworkers._cmdline(pid)
    if deploying(line):
        return None
    st = proctable.stat_fields(pid)
    try:
        its = roots_of(pid, base, [os.fsdecode(w) for w in line.split(b"\0")])
    except (OSError, ValueError) as _err:
        vitals.swallowed("webapps.app", _err)
        its = []
    return {"pid": pid, "start": st[19] if st and len(st) > 19 else None, "exe": base, "runtime": kind, "unit": unit,
            "uid": uid, "roots": tuple(its)}


# ── los chroot de PHP-FPM ────────────────────────────────────────────────────
_CHROOT = re.compile(r"^\s*(chroot|chdir)\s*=\s*[\"']?([^\"'\s;]+)", re.M)


def pool_roots(conf_root: str = "") -> list[str]:
    """Lo que sirve cada pool de PHP-FPM con `chroot` declarado (aunque ahora no tenga ningún proceso)."""
    paths = [p for pat in webworkers.POOLS for p in sorted(glob.glob(conf_root + pat))[:webworkers.CONF_FILES_MAX]]
    out: list[str] = []
    for path in paths:
        pool, seen = "", {}
        for line in webworkers.textlines(webworkers.read_conf(path)) + ["[]"]:
            if (m := webworkers._POOL.match(line)) or line == "[]":
                if (jail := seen.get("chroot", "")).startswith("/"):
                    out += jail_roots(jail.rstrip("/"), seen.get("chdir"))
                pool, seen = m.group(1) if m else "", {}
            elif (m := _CHROOT.match(line)):
                seen[m.group(1)] = m.group(2).replace("$pool", pool)
    return [r for r in dict.fromkeys(out) if usable(r)]


def member(pid: int, apps=None) -> dict | None:
    """La aplicación a la que pertenece ese proceso (su unidad) cuando es ella quien trabaja, no algo que la despliega."""
    from arx.modules import containers, proctable
    apps = webworkers._state["live"].get("apps", ()) if apps is None else apps
    if not apps:
        return None
    text = proctable._read_cgroup(pid)
    g = webworkers.group_of(webworkers._v2(text))
    its = [a for a in apps if a["unit"] == g] if g else []
    if not its and any(a.get("box") for a in apps) and (box := containers.identify(text or "")):
        its = [a for a in apps if a.get("box") == box["id"]]
    if not its or deploying(webworkers._cmdline(pid)):
        return None
    base = os.path.basename((_link(pid, "exe") or "").removesuffix(" (deleted)"))
    kind = runtime(base) or ("server" if webworkers.SERVERS.match(base) else None)
    return next((a for a in its if a["runtime"] == kind and (kind != "server" or a.get("box"))), None)

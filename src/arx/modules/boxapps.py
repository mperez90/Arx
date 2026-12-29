"""The applications that containers serve, seen from the host.

webapps finds where a service of the host serves its application from by looking at the process that listens. This does the
same for a process that listens inside a container: its paths are followed inside its own root (/proc/<pid>/root), one step at
a time and with the limits of fusefence, and what is kept is where that directory is on the host: the writable layer of the
container, or the volume mounted there. Nothing runs in the container, and nothing enters it.
"""
from __future__ import annotations

import fnmatch
import os
import re
import stat

from arx.modules import containers, ctrescape, fusefence, vitals, webapps, webworkers
from arx.textio import textlines

APPS_MAX = 64                # processes looked at, over all the containers
APPS_EACH = 4                # and of one container
CONFS_MAX = 32
_UNDER = re.compile(r"^/(?:|usr|var|home|opt|srv|mnt|media|data|var/(?:lib|opt)|usr/(?:share|local|src)|home/[^/]+)$")

_SYSTEM = ("/etc", "/proc", "/sys", "/dev", "/boot", "/usr", "/run")

_listen: dict[tuple, frozenset] = {}     # (pid, arranque) → los puertos que atiende: no cambian mientras vive


def reset() -> None:
    _listen.clear()


# ── lo de dentro ─────────────────────────────────────────────────────────────
class Inside:
    """Los ficheros de un contenedor como los ve ese proceso: lo mismo que webapps pregunta de los del servidor."""

    def __init__(self, pid: int):
        self.pid, self.top = pid, f"{webapps.PROC}/{pid}/root"

    def real(self, path: str) -> tuple[str, os.stat_result] | None:
        """(la ruta de dentro ya sin enlaces, su stat)."""
        got = fusefence.resolve(self.top, path, pid=self.pid) if path.startswith("/") else None
        if got is None:
            return None
        fd, st, parts = got
        if fd is not None:
            os.close(fd)
        return "/" + "/".join(parts or ()), st

    def is_(self, path: str, kind) -> bool:
        got = self.real(path)
        return got is not None and kind(got[1].st_mode)

    def _open(self, path: str, flags: int, kind) -> int | None:
        """Lo que hay en esa ruta, abierto por el mismo descriptor con el que se resolvió: un solo camino."""
        got = fusefence.resolve(self.top, path, pid=self.pid) if path.startswith("/") else None
        if got is None:
            return None
        fd, st, parts = got
        if fd is not None and getattr(os, "O_PATH", 0):
            if kind(st.st_mode):
                return fusefence.open_resolved(fd, flags, self.pid)
            os.close(fd)
            return None
        if fd is not None:
            os.close(fd)
        return fusefence.safe_open(self.top + "/" + "/".join(parts or ()), flags, follow=False) if kind(st.st_mode) else None

    def names(self, path: str) -> list[str]:
        fd = self._open(path, os.O_RDONLY | os.O_DIRECTORY, stat.S_ISDIR)
        if fd is None:
            return []
        try:
            with os.scandir(fd) as it:
                return [e.name for _i, e in zip(range(webapps.ENTRIES_MAX), it)]
        except OSError:
            return []
        finally:
            os.close(fd)

    def read(self, path: str) -> str:
        fd = self._open(path, os.O_RDONLY, stat.S_ISREG)
        if fd is None:
            return ""
        with os.fdopen(fd, "rb") as fh:
            try:
                return fh.read(1 << 20).decode("utf-8", "surrogateescape")
            except OSError:
                return ""

    def glob(self, pattern: str) -> list[str]:
        """Los que casan con ese patrón (comodines en cualquier tramo), sin salir del contenedor."""
        out = [""]
        for part in pattern.strip("/").split("/"):
            if any(c in part for c in "*?["):
                out = [f"{d}/{n}" for d in out[:CONFS_MAX] for n in sorted(fnmatch.filter(self.names(d or "/"), part))]
            else:
                out = [f"{d}/{part}" for d in out]
        return out[:CONFS_MAX]

    def usable(self, path: str, apps: bool = False) -> str | None:
        """`webapps.usable` para un contenedor: una carpeta de primer nivel (/app) sí puede ser una aplicación entera."""
        got = self.real(os.path.normpath(path)) if path.startswith("/") and "\0" not in path else None
        if got is None or not stat.S_ISDIR(got[1].st_mode):
            return None
        real, names = got[0], self.names(got[0])
        if real == "/" or any(webapps._inside(p, webapps._NEVER) for p in (os.path.normpath(path), real)):
            return None
        serves = any(webapps._SERVED.search(n) for n in names)
        if _UNDER.match(real) and not serves:
            return None
        holds = apps and any(self.real(f"{real}/{n}/{x}") for n in names[:webapps.ROOTS_MAX]
                             for x in ("WEB-INF", "index.jsp", "index.html"))
        return real if serves or holds or not webapps._SERVED_DIRS.isdisjoint(names) else None

    def whole(self, path: str) -> bool:
        return _UNDER.match(path) is not None

    def catalina(self, base: str) -> list[str]:
        return self.glob(base + "/conf/Catalina/localhost/*.xml")


def _declared(see: Inside, base: str) -> list[str]:
    """Las raíces que declara la configuración de su servidor web."""
    from arx.modules import webroots
    kind = next((k for k, names in (("nginx", ("nginx", "openresty")), ("apache", ("apache2", "httpd")), ("caddy", ("caddy",)),
                                    ("litespeed", ("litespeed", "openlitespeed", "lshttpd"))) if base in names), None)
    if kind is None:
        return []
    more = {"apache": ("/usr/local/apache2/conf/httpd.conf",), "nginx": ("/usr/local/openresty/nginx/conf/nginx.conf",)}
    out: list[str] = []
    for pat in (*webroots._CONF_GLOBS[kind], *more.get(kind, ())):
        for conf in see.glob(pat):
            out += [r for r in webroots._ROOT_RES[kind].findall(see.read(conf)) if r.startswith("/") and "$" not in r]
    return out or ["/usr/share/nginx/html", "/var/www/html", "/usr/local/apache2/htdocs"]


def _roots_in(pid: int, base: str, args: list[str]) -> list[str]:
    """De dónde sirve ese proceso, en rutas de dentro."""
    see, kind, cwd = Inside(pid), webapps.runtime(base), webapps._link(pid, "cwd") or "/"
    if kind == "java":
        cands = webapps._java(pid, args, webapps._open_files(pid), see)
    elif kind == "php":
        cands = [cwd, "/var/www/html"]
    elif kind:
        cands = webapps._interpreted(pid, args, webapps._open_files(pid), see)
    else:
        cands = _declared(see, base)
    out: list[str] = []
    for c in cands:
        real = see.usable(c if c.startswith("/") else os.path.join(cwd, c), kind == "java")
        if real and not webapps._inside(real, out):
            out = [o for o in out if not webapps._inside(o, (real,))] + [real]
    return out[:webapps.ROOTS_EACH]


# ── y dónde está en el servidor ──────────────────────────────────────────────
def mounts(pid: int) -> list[tuple[str, str, str, str, dict]]:
    """[(dispositivo, su raíz en él, punto, tipo, opciones)] de lo que ese proceso tiene montado."""
    out = []
    for line in textlines(ctrescape._read(f"{webapps.PROC}/{pid}/mountinfo", 1 << 20) or ""):
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) >= 5 and t:
            opts = dict(o.split("=", 1) for o in t[2].split(",") if "=" in o) if len(t) > 2 else {}
            out.append((f[2], ctrescape._unescape(f[3]), ctrescape._unescape(f[4]), t[0], opts))
    return out


def outside(path: str, mine: list, host: list, upper: str | None = None) -> tuple[str, str | None] | None:
    """(la ruta en el servidor de una de dentro, la capa del contenedor si está en ella) por los montajes de los dos lados.
    None si el servidor no la tiene en ningún sitio (un tmpfs del contenedor, un sistema de ficheros sin capa legible)."""
    hit = None
    for m in mine:
        if webapps._inside(path, (m[2],)) and (hit is None or len(m[2]) >= len(hit[2])):
            hit = m
    if hit is None:
        return None
    dev, inner, at, fs, opts = hit
    rest = path[len(at.rstrip("/")):]
    if fs == "overlay":
        layer = opts.get("upperdir") or (upper if at == "/" else None) or ""
        layer = ctrescape._unescape(layer)
        return (os.path.normpath(layer + rest), layer) if layer.startswith("/") else None
    there = ctrescape.host_path(dev, os.path.normpath(inner.rstrip("/") + rest), host)
    if there is None:
        return None
    return there, ctrescape.host_path(dev, inner, host) if at == "/" else None


def host_mounts() -> list:
    return ctrescape._host_mounts(webapps.PROC)


def where(app: dict, path: str) -> str | None:
    """La ruta en el servidor de una que usa esa aplicación."""
    if not app.get("box"):
        return path
    got = outside(path, mounts(app["pid"]), host_mounts(), app.get("layer"))
    return got[0] if got else None


# ── quién escucha ────────────────────────────────────────────────────────────
def _ports_in(pid: int) -> dict[str, int]:
    """{socket: puerto} de lo que se atiende por TCP en la red de ese proceso."""
    out: dict[str, int] = {}
    for name in ("tcp", "tcp6"):
        for line in (ctrescape._read(f"{webapps.PROC}/{pid}/net/{name}", webapps.MAPS_MAX) or "").split("\n")[1:]:
            f = line.split()
            if len(f) > 9 and f[3] == "0A":
                out[f"socket:[{f[9]}]"] = int(f[1].rpartition(":")[2], 16)
    return out


def ports_of(pid: int, start, nets: dict) -> frozenset:
    """Los puertos que atiende un proceso en su propia red. `nets`: las que ya se han leído en esta vuelta."""
    from arx.modules import webinproc
    if (pid, start) in _listen:
        return _listen[(pid, start)]
    net = webapps._link(pid, "ns/net")
    if net not in nets:
        nets[net] = _ports_in(pid)
    held = webinproc._sockets(pid) if nets[net] else set()
    out = frozenset(p for s, p in nets[net].items() if s in held)
    if out:      # uno que aún no escucha se vuelve a mirar
        _listen[(pid, start)] = out
    return out


def ours(base: str) -> bool:
    """¿Puede ser quien sirve una aplicación o una web? Solo a esos se les mira la red."""
    return webapps.runtime(base) is not None or webworkers.SERVERS.match(base) is not None


def _view(pid: int, base: str) -> tuple | None:
    """Lo que hace iguales las rutas de dos procesos de un mismo servidor web: sus montajes, su raíz y qué programa es. Lo
    que declara la configuración no depende de más; una aplicación sí (sus argumentos, su carpeta, sus ficheros). None si
    no se puede saber."""
    if webapps.runtime(base) is not None:
        return None
    ns, st = webapps._link(pid, "ns/mnt"), fusefence.safe_stat(f"{webapps.PROC}/{pid}/root")
    return (ns, st.st_dev, st.st_ino, base) if ns and st else None


def _served(pid: int, base: str, line: bytes, seen: dict) -> tuple[list[str], list]:
    """(las raíces de dentro, los montajes) de ese proceso. `seen`: lo ya leído en esta vuelta, por vista (_view): el maestro
    y los trabajadores de un servidor web dan lo mismo."""
    key = _view(pid, base)
    if key is None or key not in seen:
        roots = _roots_in(pid, base, [os.fsdecode(w) for w in line.split(b"\0")])
        got = roots, mounts(pid) if roots else []
        if key is None or key != _view(pid, base):
            return got
        seen[key] = got
    return seen[key]


def app(pid: int, base: str, uid: int | None, box: dict, start, host: list, seen: dict | None = None) -> dict | None:
    """La ficha, como la de webapps.app, de un proceso que sirve desde un contenedor."""
    from arx.modules import netcover
    line = webworkers._cmdline(pid)
    if webapps.deploying(line):
        return None
    image = netcover.image_of(box)
    layer, key = containers.layers(pid, box)
    where_ = {}
    try:
        roots, mine = _served(pid, base, line, {} if seen is None else seen)
        for r in roots:
            got = outside(r, mine, host, layer)
            # un volumen del servidor demasiado amplio, o del sistema, no es una aplicación
            if got and (got[1] or not webapps._WHOLE.match(got[0])) and not webapps._inside(got[0], _SYSTEM):
                where_[got[0]] = got[1]
    except (OSError, ValueError) as _err:
        vitals.swallowed("boxapps.app", _err)
    name = image or box["id"][:12]
    return {"pid": pid, "start": start, "exe": base, "runtime": webapps.runtime(base) or "server", "unit": f"image:{name}",
            "uid": uid, "roots": tuple(where_), "box": box["id"], "name": name, "image": key, "layer": layer, "layers": where_}


def _start(pid: int) -> str | None:
    """Cuándo arrancó el que tiene ahora ese pid (no el de la foto del barrido)."""
    f = (ctrescape._read(f"{webapps.PROC}/{pid}/stat") or "").rpartition(")")[2].split()
    return f[19] if len(f) > 19 else None


def scan(cands: list[tuple], listening: dict) -> list[dict]:
    """Las fichas de [(pid, programa, contenedor)]; `listening`, los puertos por proceso, se completa con los suyos."""
    from arx.modules import proctable
    out: list[dict] = []
    each: dict[str, int] = {}
    nets: dict = {}
    seen: dict = {}
    host, alive = None, set()
    for pid, base, box in cands:
        if box.get("runtime") in containers.SYSTEM_CONTAINERS or len(out) >= APPS_MAX or each.get(box["id"], 0) >= APPS_EACH:
            continue
        st = proctable.stat_fields(pid)
        start = st[19] if st and len(st) > 19 else None
        alive.add((pid, start))
        ports = listening.get(pid) or ports_of(pid, start, nets)
        if not ports and base != "php-fpm":
            continue
        if ports:
            listening.setdefault(pid, set()).update(ports)
        host = host_mounts() if host is None else host
        one = app(pid, base, webworkers._uid(pid), box, start, host, seen)
        if one and _start(pid) == start:     # si no, lo leído puede ser de otro proceso con ese pid
            each[box["id"]] = each.get(box["id"], 0) + 1
            out.append(one)
    for k in [k for k in _listen if k not in alive]:
        _listen.pop(k)
    return out


def known_programs(app: dict, sets: dict, images: dict, now: float) -> set[str] | None:
    """Lo que esa imagen ejecuta de normal; None mientras hace poco que se la conoce."""
    from arx.modules import webinproc
    first = _epoch(images.get(app["image"]))
    if first is None or now - first < webinproc.BOX_LEARN_S:
        return None
    mine = app["image"] + "|"
    return {i[len(mine):] for i in sets.get("container_exec") or () if isinstance(i, str) and i.startswith(mine)}


def _epoch(text) -> float | None:
    from datetime import datetime
    try:
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        return None

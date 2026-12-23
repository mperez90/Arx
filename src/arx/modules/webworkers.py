"""Arx · webworkers — quién sirve la web en este servidor, por lo que corre, y quién escribe en ella (0.1.2).

En un alojamiento cada sitio tiene su cuenta: PHP-FPM con un pool por sitio, cPanel, Plesk, un servicio con su `User=`.
Esa cuenta es la del proceso web y, a la vez, la de la persona que sube su web por SFTP: ni el nombre de la cuenta ni el
dueño de un fichero dicen quién lo escribió. Lo dice el proceso, y de él el núcleo: su cgroup y su sesión de entrada.

  · Los servidores: las unidades y contenedores en los que corre ahora un servidor web o de PHP, por su programa (nginx,
    Apache, PHP-FPM, LiteSpeed, uWSGI, Tomcat…). Todo lo que sale de un trabajador web (el PHP de un sitio, el `sh` que
    lanza, el `cp` de ese `sh`) sigue en su cgroup: un proceso sin privilegios no se cambia de unidad.
  · Las cuentas con las que corre la web: las de esos procesos, las de las aplicaciones que atienden un puerto web
    (Gunicorn, Node…) y las que declaran los pools de PHP-FPM y Apache (con `ondemand` no hay trabajador hasta que llega
    una visita).
  · `writer(pid)`: «web» (sale de un servidor web), «session» (una sesión de entrada o un servidor de ficheros: SFTP,
    FTP, Samba) u «other» (cron, una tarea, un panel, una aplicación que despliega).
  · La configuración de verdad de nginx y Apache: desde el fichero con el que corren, siguiendo sus `include` (los paneles
    los reparten por medio disco).
  · Un `cp`, un `git` o un `sftp-server` terminan antes de que llegue el aviso de lo que escribieron. De quién era cada
    proceso se sigue desde que nace, con los avisos del núcleo que ya lee privwatch (nacer, cambiar de cuenta, terminar):
    un hijo es de donde era su padre. Solo si algún sitio corre con su propia cuenta; si no, no hace falta.

Lo refresca el barrido, cada REFRESH_S como mucho; el hilo de fanotify solo lee lo último que se supo.
"""
from __future__ import annotations

import collections
import glob
import os
import re
import stat
import threading
import time

from arx.modules import vitals
from arx.textio import textlines

REFRESH_S = 60.0
DECLARED_S = 300.0        # las cuentas de los pools, de la configuración
WRITER_TTL_S = 2.0        # quién es un proceso que escribe muchos ficheros seguidos (una caché) que no son scripts
NOTES_MAX = 20000         # inodos escritos en las raíces web de los que se recuerda quién los escribió
FAMILY_MAX = 8192         # procesos de una sesión o de un servidor web de los que se sigue de quién son
FAMILY_KEEP_S = 120.0     # y cuánto se recuerdan después de terminar
ENDED_SLACK_S = 10.0      # lo que puede tardar en atenderse el aviso de lo que escribió uno que ya terminó
CONF_FILES_MAX = 4000
CONF_DEPTH = 6
CONF_READ_MAX = 1 << 20
WEB_PORTS = frozenset({80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000, 9000})
# servidores web y de PHP: su unidad es un grupo web solo por correr en ella
SERVERS = re.compile(r"^(?:nginx|openresty|angie|freenginx|apache2|httpd(?:[-.](?:worker|event|prefork))?|caddy|lighttpd|"
                     r"litespeed|lshttpd(?:\.\S+)?|openlitespeed|lsphp[\d.]*|php-fpm[\d.]*|php[\d.]*-fpm|php-cgi[\d.]*|"
                     r"frankenphp|unitd|h2o|uwsgi(?:-core)?|fcgiwrap|tomcat\d*)$")
# lenguajes: solo si su línea de órdenes dice que es un servidor de aplicaciones, o si atiende un puerto web
_RUNTIMES = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|ruby[\d.]*|node(?:js)?|deno|bun|java|perl[\d.]*|dotnet)$")
_APP_SERVERS = re.compile(rb"gunicorn|uwsgi|uvicorn|hypercorn|daphne|waitress|granian|puma|unicorn|passenger|starman|"
                          rb"plackup", re.I)
_JAVA_SERVERS = re.compile(rb"catalina|jetty|jboss|wildfly|undertow", re.I)   # sirven JSP: servidores, como PHP-FPM
FILE_SERVERS = re.compile(r"^(?:sshd(?:-session)?|sftp-server|vsftpd|proftpd|in\.proftpd|pure-ftpd|smbd)$")
_UNIT = re.compile(r"^((?:.+/)?([^/]+\.service))(?:/|$)")
_NOT_WEB_UNITS = re.compile(r"^(?:user@\d+|ssh|sshd|sshd@.*|cron|crond|atd|docker|containerd|podman|crio|"
                            r"arx[\w-]*)\.service$")
_SESSION = re.compile(r"(?:^|/)user\.slice/user-\d+\.slice/session-[^/]+\.scope(?:/|$)")
_PORT_PIDS = re.compile(r"pid=(\d+)")
_EMPTY = {"servers": frozenset(), "boxes": frozenset(), "uids": frozenset(), "confs": ()}

_lock = threading.Lock()
_state: dict = {"at": None, "live": _EMPTY, "declared": frozenset(), "declared_at": None, "track": False}
_notes: "collections.OrderedDict[tuple, object]" = collections.OrderedDict()   # (dispositivo, inodo) → quién lo escribió, o (pid, cuándo)
_family: "collections.OrderedDict[int, list]" = collections.OrderedDict()   # pid → [de quién es, nació, terminó] (ns, reloj monotónico)
_recent: dict[int, tuple[float, str | None]] = {}   # pid → (cuándo, quién es)


def reset() -> None:
    with _lock:
        _state.update(at=None, live=_EMPTY, declared=frozenset(), declared_at=None, track=False)
        _notes.clear()
        _family.clear()
        _recent.clear()


# ── lo que corre ─────────────────────────────────────────────────────────────
def _v2(text: str | None) -> str:
    return next((ln[3:].strip().strip("/") for ln in textlines(text or "") if ln.startswith("0::")), "")


def group_of(cgroup: str) -> str | None:
    """La unidad de servicio (del sistema o de un gestor de usuario) a la que pertenece un cgroup; None si es una sesión
    o algo que no sirve webs."""
    m = _UNIT.match(cgroup or "")
    return m.group(1) if m and not _NOT_WEB_UNITS.match(m.group(2)) else None


def _cmdline(pid: int) -> bytes:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read(4096)
    except OSError:
        return b""


def _uid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            return next((int(line.split()[1]) for line in f if line.startswith("Uid:")), None)
    except (OSError, ValueError, IndexError):
        return None


def _listeners() -> set[int]:
    """Los procesos que atienden un puerto web, sea cual sea su programa."""
    from arx.modules import recon
    out: set[int] = set()
    for p in recon.collect_ports():
        port = str(p.get("local") or "").rsplit(":", 1)[-1]
        if str(p.get("proto") or "").startswith("tcp") and port.isdigit() and int(port) in WEB_PORTS:
            out |= {int(x) for x in _PORT_PIDS.findall(str(p.get("process") or ""))}
    return out


def scan() -> dict:
    """{servers, boxes, uids, confs}: las unidades y los contenedores con un servidor web o de PHP, las cuentas de todo lo
    que sirve webs y los ficheros de configuración con los que corren nginx y Apache."""
    from arx.modules import containers, proctable
    try:
        listening = _listeners()
    except Exception as _err:  # noqa: BLE001 - sin los puertos quedan los programas conocidos
        vitals.swallowed("webworkers.scan", _err)
        listening = set()
    servers, boxes, uids, confs = set(), set(), set(), []
    for pid in proctable.pids():
        exe = (proctable.exe_link(pid) or "").removesuffix(" (deleted)")
        base = os.path.basename(exe)
        server = bool(base) and SERVERS.match(base) is not None
        words = _cmdline(pid).replace(b"\0", b" ") if not server and _RUNTIMES.match(base) else b""
        server = server or (base == "java" and _JAVA_SERVERS.search(words) is not None)
        if not server and pid not in listening and not _APP_SERVERS.search(words):
            continue
        text = proctable.cgroup_text(pid) or ""
        box = containers.identify(text)
        if box:
            if server:
                boxes.add(box["id"])
        elif (g := group_of(_v2(text))):
            if server:
                servers.add(g)
        elif _v2(text):
            continue   # en una sesión (`php -S`, `npm run dev`): es de quien trabaja en ella
        uid = _uid(pid)
        if uid and not box:
            uids.add(uid)
        if uid == 0 and server and not box:
            confs += [c for c in _conf_of(exe, _cmdline(pid)) if c not in confs]
    return {"servers": frozenset(servers), "boxes": frozenset(boxes), "uids": frozenset(uids), "confs": tuple(confs[:16])}


def refresh(now: float | None = None, force: bool = False) -> dict:
    """Lo que hay ahora, desde el barrido (cada REFRESH_S). Lo que no se pudo leer deja lo anterior."""
    now = time.monotonic() if now is None else now
    if not force and _state["at"] is not None and 0 <= now - _state["at"] < REFRESH_S:
        return _state["live"]
    try:
        got = scan()
        fresh = _state["declared_at"] is not None and 0 <= now - _state["declared_at"] < DECLARED_S
        declared = _state["declared"] if fresh and not force else declared_accounts()
    except Exception as _err:  # noqa: BLE001 - quién sirve la web no puede parar un barrido
        vitals.swallowed("webworkers.refresh", _err)
        return _state["live"]
    with _lock:
        _state.update(at=now, live=got, declared=declared, declared_at=_state["declared_at"] if fresh and not force else now)
    try:
        _follow()
    except Exception as _err:  # noqa: BLE001 - sin seguirlos, lo de uno que ya terminó queda sin autor
        vitals.swallowed("webworkers.follow", _err)
    return got


def site_uids() -> frozenset:
    """Las cuentas con las que corre la web en este servidor (nunca root), las de verdad y las declaradas."""
    return frozenset(_state["live"]["uids"] | _state["declared"])


def serves(cgroup: str | None) -> bool:
    """¿Es de la unidad de un servidor web o de PHP?"""
    g = group_of(str(cgroup or "").strip("/"))
    # quien pregunta puede traer la ruta desde la raíz de este sistema (Arx en un contenedor que ve el árbol del host)
    return bool(g) and any(s == g or s.endswith("/" + g) for s in _state["live"]["servers"])


# ── quién escribe ────────────────────────────────────────────────────────────
def writer_soon(pid: int) -> str | None:
    """`writer`, recordado un momento por pid: para lo que no es un script (una caché escribe miles seguidos)."""
    now = time.monotonic()
    hit = _recent.get(pid)
    if hit is None or not 0 <= now - hit[0] < WRITER_TTL_S:
        if len(_recent) >= 256:
            _recent.clear()
        hit = (now, writer(pid))
        if hit[1] is not None:
            _recent[pid] = hit
    return hit[1]


def writer(pid: int) -> str | None:
    """«web», «session», «other», o None si ya terminó y no se sabe de quién era."""
    return _writer_now(pid) or who_was(pid)


def _writer_now(pid: int) -> str | None:
    from arx.modules import containers
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read()
    except OSError:
        return None
    live, cg = _state["live"], _v2(text)
    box = containers.identify(text)
    if box:
        return "web" if box["id"] in live["boxes"] else "other"
    if (g := group_of(cg)) and g in live["servers"]:
        return "web"
    if _SESSION.search(cg):
        return "session"
    chain = _ancestors(pid)
    if any(FILE_SERVERS.match(b) for b in chain):
        return "session"
    if not g and any(SERVERS.match(b) for b in chain):   # fuera de una unidad (sin cgroup v2, un LVE): por sus padres
        return "web"
    return "other" if chain else None


def _ancestors(pid: int, depth: int = 8) -> list[str]:
    from arx.modules import procsig
    out = []
    for _ in range(depth):
        if not isinstance(pid, int) or pid <= 1:
            break
        exe = procsig.exe_of(pid)
        if exe is None:
            break
        out.append(os.path.basename(exe))
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                pid = int(f.read().rpartition(b")")[2].split()[1])
        except (OSError, IndexError, ValueError):
            break
    return out


# ── de quién es cada proceso, desde que nace ─────────────────────────────────
def tracking() -> bool:
    return _state["track"]


def _follow() -> None:
    """Desde el barrido: si hace falta seguirlos, los que ya estaban (una sesión abierta antes que Arx) y sin los que
    terminaron hace rato."""
    from arx.modules import proctable, webroots
    _state["track"] = bool(site_uids() - webroots.named_uids())
    if not _state["track"]:
        with _lock:
            _family.clear()
        return
    servers, found = _state["live"]["servers"], {}
    for pid in proctable.pids():
        if pid not in _family:
            cg = _v2(proctable.cgroup_text(pid))
            who = "web" if group_of(cg) in servers else "session" if _SESSION.search(cg) else None
            if who:
                found[pid] = who
    old = time.monotonic_ns() - int(FAMILY_KEEP_S * 1e9)
    with _lock:
        for pid in [p for p, e in _family.items() if e[2] is not None and e[2] < old]:
            del _family[pid]
        for pid, who in found.items():
            _family.setdefault(pid, [who, 0, None])
        _trim()


def _trim() -> None:
    """Con `_lock`: si no caben, primero la mitad más antigua de los que ya terminaron."""
    if len(_family) <= FAMILY_MAX:
        return
    ended = [p for p, e in _family.items() if e[2] is not None]
    for pid in ended[:len(ended) // 2 + 1]:
        del _family[pid]
    while len(_family) > FAMILY_MAX:
        _family.popitem(last=False)


def saw(what: str, pid: int, child: int, ts: int) -> None:
    """Un aviso del núcleo sobre `pid`, del hilo que los lee (privwatch), en su orden: «fork» (nació `child`), «uid»
    (cambió de cuenta: una sesión que se abre, el trabajador de un sitio) o «exit»."""
    if what == "uid":
        who = _writer_now(pid)
        with _lock:
            old = _family.pop(pid, None)
            if who in ("web", "session"):
                _family[pid] = [who, old[1] if old else ts, None]
                _trim()
            elif who is None and old:   # ya no se puede leer: sigue siendo de quien era
                _family[pid] = old
        return
    with _lock:
        if what == "exit":
            if (e := _family.get(pid)):
                e[2] = ts
            return
        _family.pop(child, None)   # un pid que se repite no hereda nada
        if (e := _family.get(pid)):
            _family[child] = [e[0], ts, None]
            _trim()


def lost() -> None:
    """El núcleo tiró avisos: lo que se seguía ya no es seguro. El barrido siguiente vuelve a empezar."""
    with _lock:
        _family.clear()


def who_was(pid: int, at: int | None = None) -> str | None:
    """De quién era ese proceso cuando se atendió lo que escribió (`at`, ns del reloj monotónico; sin ella, ahora)."""
    at = time.monotonic_ns() if at is None else at
    with _lock:
        e = _family.get(pid)
    if e is None or e[1] > at or (e[2] is not None and e[2] < at - int(ENDED_SLACK_S * 1e9)):
        return None
    return e[0]


def note(st: os.stat_result, who: str | None, pid: int | None = None) -> None:
    """Quién acaba de escribir ese inodo: un cambio de nombre posterior (rsync, un editor) lo conserva. Si aún no se sabe
    (`pid` terminó y el aviso de que nació no se ha leído), se mira cuando haga falta."""
    if who is None and pid is None:
        return
    k = (st.st_dev, st.st_ino)
    with _lock:
        _notes.pop(k, None)
        _notes[k] = who or (pid, time.monotonic_ns())
        while len(_notes) > NOTES_MAX:
            _notes.popitem(last=False)


def writer_of(st: os.stat_result) -> str | None:
    k = (st.st_dev, st.st_ino)
    with _lock:
        who = _notes.get(k)
    if not isinstance(who, tuple):
        return who
    known = who_was(*who)
    if known:
        with _lock:
            if _notes.get(k) == who:
                _notes[k] = known
    return known


# ── la configuración con la que corren ───────────────────────────────────────
_NGINX_INCLUDE = re.compile(r"^\s*include\s+[\"']?([^;\"']+)[\"']?\s*;", re.M)
_APACHE_INCLUDE = re.compile(r"^\s*Include(?:Optional)?\s+[\"']?([^\"'\n]+?)[\"']?\s*$", re.M | re.I)
_SERVER_ROOT = re.compile(r"^\s*ServerRoot\s+[\"']?([^\"'\n]+?)[\"']?\s*$", re.M | re.I)
MAINS = {"nginx": ("/etc/nginx/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf"),
         "apache": ("/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/etc/apache2/conf/httpd.conf")}
POOLS = ("/etc/php/*/fpm/pool.d/*.conf", "/etc/php-fpm.d/*.conf", "/etc/php-fpm.conf", "/etc/php*/fpm/pool.d/*.conf",
         "/etc/opt/remi/php*/php-fpm.d/*.conf", "/opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf",
         "/opt/plesk/php/*/etc/php-fpm.d/*.conf", "/usr/local/etc/php-fpm.d/*.conf")
_POOL = re.compile(r"^\s*\[([^\]\n]+)\]", re.M)
_POOL_USER = re.compile(r"^\s*user\s*=\s*[\"']?([^\"'\s;]+)", re.M)
_APACHE_USER = re.compile(r"^\s*(?:SuexecUserGroup|AssignUserID|RUidGid)\s+[\"']?#?([^\"'\s]+)", re.M | re.I)


def read_conf(path: str) -> str:
    """Un fichero de configuración, solo si es un fichero normal (un include puede ser de quien lleva un sitio: un FIFO
    ahí no deja a Arx esperando)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        return os.read(fd, CONF_READ_MAX).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _conf_of(exe: str, cmdline: bytes) -> list[tuple[str, str]]:
    """El fichero principal con el que se arrancó un nginx o un Apache que no usa el de siempre."""
    argv = [a.decode("utf-8", "replace") for a in cmdline.split(b"\0") if a]
    words = " ".join(argv).split()   # nginx reescribe su título: «nginx: master process /…/nginx -c /…/nginx.conf»
    base = os.path.basename(exe)
    nginx = re.match(r"^(?:nginx|openresty|angie|freenginx)$", base) is not None
    if not nginx and not base.startswith(("apache2", "httpd")):
        return []
    kind, flag = ("nginx", "-c") if nginx else ("apache", "-f")
    path = next((words[i + 1] for i, w in enumerate(words[:-1]) if w == flag), "")
    home = os.path.dirname(os.path.dirname(exe))
    if not path:
        path = os.path.join(home, "conf", "nginx.conf" if nginx else "httpd.conf")
    elif not path.startswith("/"):
        path = os.path.join(home, path)
    return [(kind, os.path.normpath(path))] if os.path.isfile(path) else []


def conf_files(conf_root: str = "") -> dict[str, list[str]]:
    """{nginx: […], apache: […]}: el fichero principal de cada servidor y todo lo que incluye."""
    mains = [(k, conf_root + p) for k, ps in MAINS.items() for p in ps]
    if not conf_root:
        mains += [c for c in _state["live"]["confs"] if c not in mains]
    out: dict[str, list[str]] = {"nginx": [], "apache": []}
    seen: set[str] = set()
    for kind, main in mains:
        if not os.path.isfile(main):
            continue
        rx = _NGINX_INCLUDE if kind == "nginx" else _APACHE_INCLUDE
        base = os.path.dirname(main)
        todo = [(main, 0)]
        while todo and len(seen) < CONF_FILES_MAX:
            path, depth = todo.pop()
            real = os.path.realpath(path)
            if real in seen:
                continue
            seen.add(real)
            out[kind].append(path)
            text = read_conf(path)
            if kind == "apache" and depth == 0 and (m := _SERVER_ROOT.search(text)) and "$" not in m.group(1):
                base = conf_root + m.group(1)
            if depth >= CONF_DEPTH:
                continue
            for m in rx.finditer(text):
                pat = m.group(1).strip()
                if "$" in pat:
                    continue
                pat = conf_root + pat if pat.startswith("/") else os.path.join(base, pat)
                if os.path.isdir(pat):
                    pat = os.path.join(pat, "*")
                todo += [(p, depth + 1) for p in sorted(glob.glob(pat))[:CONF_FILES_MAX] if os.path.isfile(p)]
    return out


def declared_accounts(conf_root: str = "") -> frozenset:
    """Las cuentas de los pools de PHP-FPM y de los sitios de Apache con cuenta propia (nunca root)."""
    import pwd
    names: set[str] = set()
    for pat in POOLS:
        for path in sorted(glob.glob(conf_root + pat))[:CONF_FILES_MAX]:
            text = read_conf(path)
            pool = ""
            for line in textlines(text):
                if (m := _POOL.match(line)):
                    pool = m.group(1)
                elif (m := _POOL_USER.match(line)):
                    names.add(m.group(1).replace("$pool", pool))
    for path in conf_files(conf_root)["apache"]:
        names |= {m.group(1) for m in _APACHE_USER.finditer(read_conf(path))}
    uids = set()
    for name in names:
        try:
            uids.add(int(name) if name.isdigit() else pwd.getpwnam(name).pw_uid)
        except KeyError:
            continue
    return frozenset(uids - {0})


def status() -> dict:
    live = _state["live"]
    return {"units": len(live["servers"]), "containers": len(live["boxes"]), "accounts": len(site_uids())}

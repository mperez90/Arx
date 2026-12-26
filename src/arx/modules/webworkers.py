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
  · `writer(pid)`: «web» (sale de un servidor web), «session» (alguien que entró: una sesión de logind que abrió uno de los
    servicios por los que se entra, o lo que le escribe el servidor de ficheros del sistema, SFTP, FTP o Samba) u «other»
    (cron, `at`, un temporizador, un cambio de cuenta fuera de una sesión, un panel, una aplicación que despliega). Ningún
    nombre de programa da nada: la sesión la dice logind (y quién la abrió), y el servidor de ficheros es el binario que
    instaló su paquete, el mismo inodo, en su unidad. La prueba del paquete, que tarda, la hace el barrido (`_prove`): hasta
    entonces vale lo demás, y si resulta falsa se corrige lo apuntado.
  · Un directorio que llega ya hecho (un despliegue que lo prepara fuera y lo cambia de sitio) es de quien lo trajo, con
    todo lo que traía (`arrived`): el núcleo pone la hora del cambio, y lo que llegó o cambió después no es suyo.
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

from arx import memo
from arx.modules import statsig, vitals
from arx.textio import textlines

REFRESH_S = 60.0
DECLARED_S = 300.0        # las cuentas de los pools, de la configuración
WRITER_TTL_S = 2.0        # quién es un proceso que escribe muchos ficheros seguidos (una caché) que no son scripts
NOTES_MAX = 20000         # inodos escritos en las raíces web de los que se recuerda quién los escribió
NOTES_EACH = 5000         # y como mucho los de cada uno (quién, cuenta, si es un script): una avalancha es de quien la hace
ARRIVED_MAX, ARRIVED_EACH = 4000, 1000   # directorios que llegaron ya hechos, y como mucho los de cada uno
ARRIVED_LATE_NS = 60_000_000_000         # un aviso que tarda más que esto no dice cuándo llegó
FAMILY_MAX = 8192         # procesos de una sesión o de un servidor web de los que se sigue de quién son
FAMILY_KEEP_S = 120.0     # y cuánto se recuerdan después de terminar
PROVE_AGAIN_S = 3600.0    # si el gestor de paquetes no contesta por un programa, cuánto se tarda como mucho en volver a preguntar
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
# los servidores de ficheros que escriben ellos mismos lo que alguien sube: la unidad de cada uno (la suya, o la del
# superservidor que lo arranca) y dónde lo instala su paquete. SFTP va aparte: lo atiende sshd (_from_sshd)
_SUPER = r"xinetd|inetd|openbsd-inetd"
FILE_SERVERS = tuple((re.compile(rf"^(?:{unit}|{_SUPER})(?:@[^/]*)?\.service$"), frozenset(paths)) for unit, paths in (
    ("vsftpd", ("/usr/sbin/vsftpd",)),
    ("proftpd", ("/usr/sbin/proftpd", "/usr/sbin/in.proftpd")),
    (r"pure-ftpd(?:-[a-z]+)?", ("/usr/sbin/pure-ftpd", "/usr/sbin/pure-ftpd-mysql", "/usr/sbin/pure-ftpd-ldap",
                                "/usr/sbin/pure-ftpd-postgresql")),
    ("smbd?", ("/usr/sbin/smbd",))))
_SSH_UNIT = re.compile(r"^sshd?(?:@[^/]*)?\.service$")
# la unidad es el PRIMER tramo .service (en un gestor de usuario, el primero de dentro): lo que cuelga de ella lo nombra
# quien corre en ella, y no la cambia
_UNIT = re.compile(r"^((?:(?!user@\d+\.service/)[^/]+/)*?(?:(user@\d+\.service)/(?:[^/]+\.slice/)*)?([^/]+\.service))(?:/|$)")
_NOT_WEB_UNITS = re.compile(r"^(?:user@\d+|ssh|sshd|sshd@.*|cron|crond|atd|docker|containerd|podman|crio|"
                            r"arx[\w-]*)\.service$")
# el scope que abre logind. Por delante, nada que un usuario pueda crear (dentro de una unidad o de otro scope)
_SESSION = re.compile(r"^(?:[^/]+(?<!\.service)(?<!\.scope)/)*?user\.slice/user-\d+\.slice/session-([\w-]+)\.scope(?:/|$)")
LOGIND_SESSIONS = "/run/systemd/sessions"
_SESSIONS_OWNER = 0       # logind corre como root: una ficha de otro no es suya
# los servicios de PAM por los que se entra en un servidor (los apunta logind, y solo root le registra una sesión). Cambiar
# de cuenta (su, runuser, doas, pkexec, run0), una tarea (cron, at) o lo que no está aquí no es entrar
_ENTRY = frozenset({"sshd", "login", "remote", "cockpit", "xrdp-sesman", "xdm", "kdm", "lxdm", "lightdm", "lightdm-autologin",
                    "sddm", "sddm-autologin", "greetd", "gdm-password", "gdm-autologin", "gdm-fingerprint",
                    "gdm-smartcard"})
_UPLOADERS = frozenset({"vsftpd", "ftp", "proftpd", "pure-ftpd", "samba"})   # sus sesiones pueden no tener terminal
HOSTS, RESOLV = "/etc/hosts", "/etc/resolv.conf"
_PORT_PIDS = re.compile(r"pid=(\d+)")
_EMPTY = {"servers": frozenset(), "boxes": frozenset(), "uids": frozenset(), "confs": (), "apps": ()}

_lock = threading.Lock()
_state: dict = {"at": None, "live": _EMPTY, "declared": frozenset(), "declared_at": None, "track": False}
_family: "collections.OrderedDict[int, list]" = collections.OrderedDict()   # pid → [de quién es, nació, terminó] (ns, reloj monotónico)
_recent: dict[int, tuple[float, str | None]] = {}   # pid → (cuándo, quién es)


class Shares:
    """Un registro acotado que se reparte entre quienes lo llenan: cada uno, hasta `each`; y sin sitio para todos, sale lo
    más antiguo de quien más ocupa. Lo que haga uno no borra lo de otro. Sin candado propio."""

    def __init__(self, total: int, each: int | None = None):
        self.total, self.each = total, each or total
        self._by: dict[object, collections.OrderedDict] = {}
        self._who: dict[object, object] = {}

    def put(self, key, value, who=None) -> int:
        """Lo guarda (si ya estaba, pasa a ser lo último) y devuelve cuántos salieron para hacerle sitio."""
        self.pop(key)
        mine = self._by.setdefault(who, collections.OrderedDict())
        mine[key] = value
        self._who[key] = who
        out = 0
        while len(mine) > self.each:
            self.pop(next(iter(mine)))
            out += 1
        while len(self._who) > self.total:
            self.pop(next(iter(max(self._by.values(), key=len))))
            out += 1
        return out

    def get(self, key, default=None):
        return self._by[self._who[key]].get(key, default) if key in self._who else default

    def pop(self, key, default=None):
        if key not in self._who:
            return default
        who = self._who.pop(key)
        value = self._by[who].pop(key)
        if not self._by[who]:
            del self._by[who]
        return value

    def clear(self) -> None:
        self._by.clear()
        self._who.clear()

    def __len__(self) -> int:
        return len(self._who)


class FairQueue:
    """Una cola acotada en la que lo que sobra sale de quien más metió (`who(x)`), no de lo más antiguo de todos. Un hilo
    mete y otro saca."""

    def __init__(self, total: int, who, lost=None):
        self._all, self._of, self._lost, self._n, self._lock = Shares(total), who, lost, 0, threading.Lock()

    def append(self, x) -> None:
        with self._lock:
            self._n += 1
            out = self._all.put(self._n, x, self._of(x))
        if out and self._lost:
            self._lost()

    def popleft(self):
        with self._lock:
            if not len(self._all):
                raise IndexError("empty")
            return self._all.pop(min(next(iter(mine)) for mine in self._all._by.values()))

    def clear(self) -> None:
        with self._lock:
            self._all.clear()

    def __len__(self) -> int:
        return len(self._all)


class _Said(str):
    """«session», dicho por un servidor de ficheros cuyo paquete está por comprobar: `by` es la clave de su fichero."""
    by: tuple = ()


def _settle(who: str | None) -> str | None:
    """Lo apuntado, con lo que haya dicho después la prueba del paquete."""
    return "other" if isinstance(who, _Said) and _judged.get(who.by) is False else who


_notes = Shares(NOTES_MAX, NOTES_EACH)   # (dispositivo, inodo) → quién lo escribió, o (pid, cuándo, ¿es un script?)
_arrived = Shares(ARRIVED_MAX, ARRIVED_EACH)   # (dispositivo, inodo) de un directorio que llegó hecho → (quién, cuándo, hora)


def reset() -> None:
    with _lock:
        _state.update(at=None, live=_EMPTY, declared=frozenset(), declared_at=None, track=False)
        for memory in (_notes, _arrived, _family, _recent, _sessions, _judged, _sshd, _names, _proofs):
            memory.clear()


# ── lo que corre ─────────────────────────────────────────────────────────────
def _v2(text: str | None) -> str:
    return next((ln[3:].strip().strip("/") for ln in textlines(text or "") if ln.startswith("0::")), "")


def group_of(cgroup: str) -> str | None:
    """La unidad de servicio (del sistema o de un gestor de usuario) a la que pertenece un cgroup; None si es una sesión
    o algo que no sirve webs."""
    m = _UNIT.match(cgroup or "")
    if not m or m.group(3).startswith("user@"):
        return None
    # dentro de un gestor de usuario los nombres los pone la cuenta: «cron.service» ahí no es el del sistema
    return m.group(1) if m.group(2) or not _NOT_WEB_UNITS.match(m.group(3)) else None


def _system_unit(cgroup: str) -> str | None:
    """El nombre de la unidad del sistema de un cgroup (nunca una de un gestor de usuario)."""
    m = _UNIT.match(cgroup or "")
    return m.group(3) if m and not m.group(2) else None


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


_listening: dict = {"any": {}}   # pid → los puertos TCP que atiende, de la última vez que se miró


def _listeners() -> set[int]:
    """Los procesos que atienden un puerto web, sea cual sea su programa."""
    from arx.modules import recon
    out: set[int] = set()
    every: dict[int, set[int]] = {}
    for p in recon.collect_ports():
        port = str(p.get("local") or "").rsplit(":", 1)[-1]
        if str(p.get("proto") or "").startswith("tcp") and port.isdigit():
            its = {int(x) for x in _PORT_PIDS.findall(str(p.get("process") or ""))}
            for x in its:
                every.setdefault(x, set()).add(int(port))
            if int(port) in WEB_PORTS:
                out |= its
    _listening["any"] = every
    return out


def scan() -> dict:
    """{servers, boxes, uids, confs, apps}: las unidades y los contenedores con un servidor web o de PHP, las cuentas de todo
    lo que sirve webs, los ficheros de configuración con los que corren nginx y Apache y los procesos que sirven una
    aplicación, con sus raíces (webapps)."""
    from arx.modules import boxapps, containers, egress, proctable, webapps
    _listening["any"] = {}
    try:
        listening = _listeners()
    except Exception as _err:  # noqa: BLE001 - sin los puertos quedan los programas conocidos
        vitals.swallowed("webworkers.scan", _err)
        listening = set()
    servers, boxes, uids, confs = set(), set(), set(), []
    apps: list[dict] = []
    each: collections.Counter = collections.Counter()
    boxed: list[tuple] = []      # los de un contenedor, después: no gastan el sitio de los del servidor

    def serving(pid: int, base: str, text: str, uid: int | None) -> None:
        unit = group_of(_v2(text)) or ""
        if len(apps) < webapps.APPS_MAX and each[unit] < webapps.APPS_EACH and pid != os.getpid() and \
                not egress.own(_v2(text)) and (one := webapps.app(pid, base, unit, uid)):
            each[unit] += 1
            apps.append(one)
    for pid in proctable.pids():
        exe = (proctable.exe_link(pid) or "").removesuffix(" (deleted)")
        base = os.path.basename(exe)
        if boxapps.ours(base) and (its := containers.identify(proctable.cgroup_text(pid) or "")):
            boxed.append((pid, base, its))
        server = bool(base) and SERVERS.match(base) is not None
        words = _cmdline(pid).replace(b"\0", b" ") if not server and _RUNTIMES.match(base) else b""
        server = server or (base == "java" and _JAVA_SERVERS.search(words) is not None)
        if not server and pid not in listening and not _APP_SERVERS.search(words):
            if words and pid in _listening["any"]:   # atiende otro puerto: una aplicación detrás de un proxy
                text = proctable.cgroup_text(pid) or ""
                if not containers.identify(text) and (group_of(_v2(text)) or not _v2(text)):
                    serving(pid, base, text, _uid(pid))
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
        if not box:
            serving(pid, base, text, uid)
        if uid == 0 and server and not box:
            confs += [c for c in _conf_of(exe, _cmdline(pid)) if c not in confs]
    try:
        apps += boxapps.scan(boxed, _listening["any"])
    except Exception as _err:  # noqa: BLE001 - quedan las del servidor
        vitals.swallowed("webworkers.boxes", _err)
    return {"servers": frozenset(servers), "boxes": frozenset(boxes), "uids": frozenset(uids), "confs": tuple(confs[:16]),
            "apps": tuple(apps)}


def refresh(now: float | None = None, force: bool = False) -> dict:
    """Lo que hay ahora, desde el barrido (cada REFRESH_S). Lo que no se pudo leer deja lo anterior."""
    _prove()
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
        from arx.modules import webapps
        webapps.note(got.get("apps") or ())
    except Exception as _err:  # noqa: BLE001 - quedan las raíces de antes
        vitals.swallowed("webworkers.apps", _err)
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
    if _person_session(cg):
        return "session"
    chain = _ancestors(pid)
    if not _SESSION.match(cg) and chain and (said := _from_sshd(pid, cg, chain) or _file_server(pid, cg)):
        return said
    # fuera de una unidad (sin cgroup v2, un LVE): por sus padres. Este nombre no da nada: se mira más, no menos
    if not g and any(SERVERS.match(b) for _p, b in chain):
        return "web"
    return "other" if chain else None


def _ancestors(pid: int, depth: int = 8) -> list[tuple[int, str]]:
    """[(pid, programa)] de un proceso y de los que lo lanzaron."""
    from arx.modules import procsig
    out = []
    for _ in range(depth):
        if not isinstance(pid, int) or pid <= 1:
            break
        exe = procsig.exe_of(pid)
        if exe is None:
            break
        out.append((pid, os.path.basename(exe)))
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                pid = int(f.read().rpartition(b")")[2].split()[1])
        except (OSError, IndexError, ValueError):
            break
    return out


def _person_session(cgroup: str) -> bool:
    """¿El scope de una sesión que abrió alguien al entrar? Lo dice logind, que es quien crea el scope, en su ficha (de
    root). No lo es la que abre otra cosa (con pam_systemd, cron, `at` y cambiar de cuenta abren una) ni la que abre una
    cuenta desde este mismo servidor. Sin poder leerla, no se da por hecho."""
    m = _SESSION.match(cgroup or "")
    if not m:
        return False
    path = f"{LOGIND_SESSIONS}/{m.group(1)}"
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            st = os.fstat(f.fileno())
            if st.st_uid != _SESSIONS_OWNER:
                return False
            sig = (st.st_ino, st.st_mtime_ns)
            hit = _sessions.get(path)
            if hit is None or hit[0] != sig:
                hit = (sig, _entered(dict(ln.split("=", 1) for ln in textlines(f.read(8192)) if "=" in ln)))
                if len(_sessions) >= 1024:
                    _sessions.clear()
                _sessions[path] = hit
    except OSError:
        return False
    return hit[1]


def _entered(said: dict) -> bool:
    kind, service, host = said.get("CLASS", ""), said.get("SERVICE", ""), said.get("REMOTE_HOST", "")
    person = service in _ENTRY | _UPLOADERS and kind.startswith("user")
    if not (person or (service in _UPLOADERS and kind.startswith("background"))):
        return False
    return not (host and _this_host(host))


def _this_host(host: str) -> bool:
    """¿Es este mismo servidor? Por su dirección o, si sshd apunta nombres (`UseDNS yes`), por el suyo. Si lo es, esa sesión no
    cuenta como de una persona (`_entered`): quita confianza a lo que escriba, nunca deja de mirar nada."""
    import ipaddress

    from arx.modules import recon
    try:
        ip = ipaddress.ip_address(host.partition("%")[0].removeprefix("::ffff:"))
    except ValueError:
        return host.rstrip(".").lower() in _own_names()
    return ip.is_loopback or str(ip) in recon.local_ips() or _comes_back(str(ip))


def _comes_back(ip: str) -> bool:
    """¿Es la dirección con la que se ve a este servidor desde fuera? En muchas nubes la traduce la red y no está en ninguna
    interfaz. Una conexión suya a esa dirección tiene aquí los dos extremos, con los puertos cruzados."""
    from arx.modules import recon
    ends = {(c["local_port"], c["remote_port"]) for c in recon.collect_connections()
            if c["remote_ip"] == ip and c["state"] == "ESTABLISHED"}
    return any((there, here) in ends for here, there in ends if here != there)


def _own_names() -> frozenset:
    """Los nombres de este servidor: el suyo, con los dominios de resolv.conf, y los que /etc/hosts da a sus direcciones."""
    import ipaddress
    import socket

    from arx.modules import recon
    name = socket.gethostname().rstrip(".").lower()
    k = (name, statsig.settling_at(HOSTS), statsig.settling_at(RESOLV))
    if _names.get("sig") != k:
        own, out = recon.local_ips(), {"localhost", name}
        hosts, resolv = read_conf(HOSTS), read_conf(RESOLV)
        for line in textlines(hosts):
            words = line.partition("#")[0].split()
            try:
                ip = ipaddress.ip_address(words[0].partition("%")[0]) if words else None
            except ValueError:
                continue
            if ip is not None and (ip.is_loopback or str(ip) in own):
                out |= {w.rstrip(".").lower() for w in words[1:]}
        for line in textlines(resolv):
            words = line.split()
            if words and words[0] in ("domain", "search"):
                out |= {f"{name}.{d.strip('.').lower()}" for d in words[1:]}
        names = frozenset(out - {""})
        if not all(text or _empty(path) for text, path in ((hosts, HOSTS), (resolv, RESOLV))):
            return names                         # alguno no se pudo leer: vale para ahora, no se recuerda
        _names.update(sig=k, names=names)
    return _names["names"]


def _empty(path: str) -> bool:
    """¿No tiene nada que leer? (no está, o está vacío)"""
    try:
        return os.stat(path).st_size == 0
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _logged_in(pid: int) -> bool:
    """¿Tiene puesta la cuenta con la que se entró (loginuid)?"""
    try:
        with open(f"/proc/{pid}/loginuid", encoding="ascii", newline="\n") as f:
            return int(f.read().strip()) != 0xFFFFFFFF
    except (OSError, ValueError):
        return False


def _from_sshd(pid: int, cgroup: str, chain: list[tuple[int, str]]) -> str | None:
    """Sin una sesión de logind (sin pam_systemd): «session» para lo que sale del sshd del sistema para alguien que entró. En
    su unidad (o en un sistema sin unidades), con la cuenta de entrada puesta y con el sshd de root de verdad (procid: de
    root, en su sitio, el mismo inodo que corre) entre los que lo lanzaron. Un sshd que arranca otra cuenta no lo es."""
    from arx.modules import procid
    if cgroup and not _SSH_UNIT.match(_system_unit(cgroup) or "") or not _logged_in(pid):
        return None
    for p, _b in chain:
        if _uid(p) != 0:
            continue
        k = (p, procid.started_at(p))
        if k not in _sshd:
            its = procid.protected(None, p, verify_package=False) in procid.SSHD_FAMILY
            if not its and (k[1] is None or procid.running_exe(p) is None):
                continue                         # terminó o no se pudo leer: eso no se recuerda
            if len(_sshd) >= 256:
                _sshd.clear()
            _sshd[k] = its
        if _sshd[k]:   # en su unidad, la unidad lo acredita; sin unidades, además su paquete
            return "session" if cgroup else _vouched(p, None)
    return None


def _file_server(pid: int, cgroup: str) -> str | None:
    """«session» si es él mismo un servidor de ficheros del sistema: en su unidad, y el binario que instaló su paquete ahí (de
    root, en su sitio, el mismo inodo que corre). Lo que ese servidor lance (un guion al terminar) no."""
    unit = _system_unit(cgroup)
    paths = {p for rx, ps in FILE_SERVERS if unit and rx.match(unit) for p in ps}
    return _vouched(pid, paths) if paths else None


_sessions: dict[str, tuple] = {}   # ficha de logind → (firma, ¿entró alguien?)
_sshd: dict[tuple, bool] = {}      # (pid, nacimiento) → ¿es el sshd del sistema?
_judged: dict[tuple, bool | None] = {}   # (ruta, dispositivo, inodo, ctime) → ¿es de su paquete, intacto? (None: por comprobar)
_proofs = memo.Memo(ttl=PROVE_AGAIN_S, retry=PROVE_AGAIN_S / 60, retry_max=PROVE_AGAIN_S, size=256)   # eso mismo, a quien lo sabe
_names: dict = {}


def _vouched(pid: int, paths) -> str | None:
    """«session» si corre un fichero del sistema (de root, en su sitio, ese mismo inodo). Los hilos que leen los avisos del
    núcleo no esperan al gestor de paquetes: eso lo comprueba el barrido."""
    from arx.modules import procid
    path = procid.running_exe(pid)
    st = procid.system_file(path) if path and (paths is None or path in paths) else None
    if st is None or not procid._same_inode(pid, st):
        return None
    k = (path, st.st_dev, st.st_ino, st.st_ctime_ns)
    if _judged.setdefault(k, None) is False:
        return None
    said = _Said("session")
    said.by = k
    return said


def _prove() -> None:
    """Desde el barrido: ¿son de su paquete los servidores de ficheros que se dieron por buenos?"""
    from arx.modules import procid
    for k in [k for k, v in list(_judged.items()) if v is None]:
        try:
            st = os.stat(k[0])
            same = (st.st_dev, st.st_ino, st.st_ctime_ns) == k[1:]
        except OSError:
            same = False
        # uno que ya se sustituyó (una actualización), o por el que el gestor de paquetes no contesta, queda como estaba
        said = _proofs.get(k, lambda path=k[0]: procid.package_state(path) or memo.UNKNOWN) if same else None
        if said is not None:
            _judged[k] = said not in ("foreign", "modified")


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
            who = "web" if group_of(cg) in servers else "session" if _person_session(cg) else None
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
    missed()


_misses = [0]


def missed() -> None:
    """Algo de lo que se escribió no se vio (el núcleo tiró avisos, o no cupo): hasta el barrido siguiente, no saber quién
    escribió un script deja de ser lo normal."""
    _misses[0] += 1


def misses() -> int:
    return _misses[0]


def who_was(pid: int, at: int | None = None) -> str | None:
    """De quién era ese proceso cuando se atendió lo que escribió (`at`, ns del reloj monotónico; sin ella, ahora)."""
    at = time.monotonic_ns() if at is None else at
    with _lock:
        e = _family.get(pid)
    if e is None or e[1] > at or (e[2] is not None and e[2] < at - int(ENDED_SLACK_S * 1e9)):
        return None
    return _settle(e[0])


def note(st: os.stat_result, who: str | None, pid: int | None = None, script: bool = True) -> None:
    """Quién acaba de escribir ese inodo: un cambio de nombre posterior (rsync, un editor) lo conserva. Si aún no se sabe
    (`pid` terminó y el aviso de que nació no se ha leído), se mira cuando haga falta. Cada uno tiene su sitio: por quién
    escribe, de qué cuenta es el fichero y si es un script (una caché de miles no saca los scripts, ni los de otro)."""
    if who is None and pid is None:
        return
    with _lock:
        out = _notes.put((st.st_dev, st.st_ino), who or (pid, time.monotonic_ns(), script), (who, st.st_uid, script))
    if out and script:
        missed()


def arrived(st: os.stat_result, who: str | None, pid: int) -> bool:
    """Un directorio que alguien acaba de traer con lo que tuviera dentro: lo que no tenga autor propio es de quien lo trajo.
    El cambio de sitio pone su ctime; si además cambió por dentro (mtime), ya no dice cuándo llegó y no se da por hecho.
    Donde el sistema de ficheros no lo apunte, la hora del aviso."""
    now = time.time_ns()
    at = st.st_ctime_ns if 0 <= now - st.st_ctime_ns < ARRIVED_LATE_NS else now
    if at == st.st_ctime_ns and st.st_mtime_ns >= at:
        return False
    with _lock:
        _arrived.put((st.st_dev, st.st_ino), (at, who or (pid, time.monotonic_ns())), (who, st.st_uid))
    return True


def _brought(st: os.stat_result, path: str, root: str) -> str | None:
    """Quién trajo el directorio con el que llegó ese fichero, si vino dentro: nada suyo ni de por medio cambió después."""
    if not len(_arrived) or not path.startswith(root.rstrip("/") + "/"):
        return None
    newest, d = st.st_ctime_ns, os.path.dirname(path)
    while len(d) >= len(root) and d != "/":
        try:
            up = os.lstat(d)
        except OSError:
            return None
        with _lock:
            hit = _arrived.get((up.st_dev, up.st_ino))
        if hit and newest <= hit[0]:
            return _settle(hit[1]) if isinstance(hit[1], str) else who_was(*hit[1])
        newest, d = max(newest, up.st_ctime_ns), os.path.dirname(d)
    return None


def writer_of(st: os.stat_result, path: str | None = None, root: str | None = None) -> str | None:
    """Quién escribió ese fichero; sin aviso suyo, con `path` y `root`, quien trajo el directorio en el que llegó."""
    k = (st.st_dev, st.st_ino)
    with _lock:
        who = _notes.get(k)
    if who is None:
        return _brought(st, path, root) if path and root else None
    if not isinstance(who, tuple):
        return _settle(who)
    pid, at, script = who
    known = who_was(pid, at)
    if known:
        with _lock:
            out = _notes.put(k, known, (known, st.st_uid, script)) if _notes.get(k) == who else 0
        if out and script:
            missed()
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

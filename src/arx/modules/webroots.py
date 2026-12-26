"""Arx · webroots: un script nuevo en la raíz de una web, escrito por el propio servidor web (W3, 0.1.0)

Un webshell casi siempre llega igual: una subida o una vulnerabilidad hace que el servidor web escriba un
`.php`/`.jsp` en su propia raíz, y después se le llama por HTTP. Lo que una persona despliega (rsync, git, un CI, SFTP)
no lo escribe el servidor web: eso no se mira.

Quién es el servidor web:
  · las cuentas que solo son suyas (www-data, nginx, apache…): lo que es de ellas lo escribió él;
  · la cuenta de cada sitio (un pool de PHP-FPM por sitio, cPanel, Plesk, un servicio con su `User=`), que es también la
    de quien sube su web. Ahí el dueño del fichero no dice nada: cuenta quién lo escribió, según el núcleo (webworkers,
    por el aviso de fanotify de webrce). Si no se vio quién y lleva la firma de un webshell, se avisa sin moverlo.

Lo que se mira, en las raíces que declara la configuración con la que corren nginx, Apache, Caddy y LiteSpeed (y
/var/www):
  · un script nuevo con firmas de webshell (eval de base64, system($_GET…), Runtime.exec(request…)) → crit;
  · un script nuevo en un directorio de subidas (uploads, images, media, files) → high: ahí no va código;
  · en las cachés de los frameworks (que el servidor web regenera con PHP) solo cuenta la firma;
  · cualquier otro script nuevo del servidor web (un plugin instalado desde el panel) → low.

Coste: los directorios se recorren con su ctime (un fichero nuevo cambia el de su directorio) y solo se listan los que
cambiaron. Cada barrido gasta SWEEP_LOOKS como mucho, repartido entre las raíces, y el siguiente sigue por donde iba hasta
completar la vuelta (webwalk). La primera vuelta solo siembra el estado. Un script que ya existía y cambia (código
inyectado en index.php) lo ve `webrce` cuando se escribe; si el núcleo tiró avisos, la vuelta en curso y la siguiente miran
también los que cambiaron sin que se viera quién.
"""
from __future__ import annotations

import glob
import hashlib
import os
import re
import stat
import sys
import threading
import time

from arx import config, fsname, memo
from arx.i18n import tr
from arx.modules import safepath, statsig, vitals, webwalk, webworkers
from arx.textio import textlines
from arx.statelock import serialized

ROOTS_MAX = 512
DIRS_MAX = 20000          # directorios por raíz de los que se guarda la firma; los demás se listan en cada vuelta
DIRS_ALL = 320000         # y entre todas las raíces
FILES_LOOSE = 100000      # scripts que se recuerdan de los directorios sin firma guardada, entre todas las raíces
SWEEP_LOOKS = 40000       # lo que se mira por barrido (webwalk); el siguiente sigue por donde iba
SHARE_MIN = 64            # y de ello, como poco, para cada raíz
LAP_SAY_S = 3600          # una vuelta que tarda más se dice en `arx status`
SIGNED_MAX, SIGNED_EACH = 5000, 1000    # scripts con firma de los que se recuerda qué líneas la llevaban, y por raíz
SIGNED_LINES = 32
ROOTS_TTL_S = 120.0       # cada cuánto se vuelve a leer la configuración de los servidores
READ_MAX = 256 * 1024     # lo que se lee de un script para buscar firmas
NEW_PER_SWEEP_MAX = 50    # hallazgos sin firma por barrido como mucho (una restauración masiva no inunda); con firma, todos
# 0.1.2 · cobertura-red (revisión 0.1.2, S7): también los PHP de Drupal (.module, .theme, .install) y lo que hace que
# PHP cargue otro fichero en cada petición (.user.ini y .htaccess con auto_prepend_file, o un manejador PHP para .jpg)
SCRIPT_EXT = re.compile(r"(?:\.(?:php\d?|phtml|pht|phar|inc|jspx?|aspx?|ashx|cgi|pl|module|theme|install)|"
                        r"(?:^|/)\.user\.ini|(?:^|/)\.htaccess)$", re.I)
# Revisión 0.1.2 (S5): «subidas» solo donde un CMS guarda lo que suben sus usuarios, nunca dentro de un plugin, un tema o
# vendor (vendor/intervention/image/… o core/media/… son código del plugin, no subidas)
UPLOAD_DIRS = re.compile(r"^/(?:wp-content/uploads|sites/[^/]+/files|storage/app/public|pub/media|images|uploads|"
                         r"media/uploads|files|attachments)/(?!.*/(?:plugins|themes|vendor|node_modules)/)", re.I)
# Cachés de frameworks que el propio servidor web regenera con código PHP (Laravel bootstrap/cache y storage/framework,
# Symfony var/cache, Twig de Drupal en files/php/twig, Smarty templates_c): ahí solo cuenta un fichero con firma.
CACHE_DIRS = re.compile(r"/(?:cache|caches|tmp|temp|templates_c|compiled|twig|storage/framework|var/cache)(?:/|$)",
                        re.I)
WEB_USERS = {"www-data", "nginx", "apache", "http", "httpd", "caddy", "lighttpd", "nobody", "wwwrun", "tomcat"}
SIGNATURES = (
    re.compile(rb"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(", re.I),
    re.compile(rb"(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|"
               rb"SERVER)", re.I),
    re.compile(rb"assert\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I),
    re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(", re.I),
    re.compile(rb"preg_replace\s*\(\s*['\"].{0,40}/e['\"]", re.I),
    re.compile(rb"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\.getParameter", re.I),
    re.compile(rb"eval\s*\(\s*Request(?:\.Form|\.QueryString|\.Item)?\s*[\(\[]", re.I),
)
# Ronda 3 (O-N1): .user.ini y .htaccess se leen con su significado, no con una expresión: el WAF de Wordfence escribe
# `auto_prepend_file = '/var/www/html/wordfence-waf.php'` y cPanel MultiPHP `AddHandler application/x-httpd-ea-php81
# .php`, y con la firma de antes los dos acababan en cuarentena (el WAF apagado). Firma solo si:
#   · auto_prepend_file/auto_append_file apunta a las subidas, a un temporal o fuera de la raíz (y no es un WAF conocido);
#   · AddHandler/AddType/SetHandler convierten en PHP (o CGI) extensiones que no lo son (.jpg, .png, .txt…), o un
#     SetHandler de PHP sin restringir a qué ficheros;
#   · AddHandler cgi-script (S7): ejecutar como CGI lo que se sube.
CONFIG_NAMES = re.compile(r"(?:^|/)(?:\.user\.ini|\.htaccess)$", re.I)
# verificación final (nuevo 4): el WAF por su ruta exacta bajo la raíz del sitio, no solo por su nombre (un
# /tmp/wordfence-waf.php o uno con ese nombre en las subidas quedaban exentos)
KNOWN_WAF_PATHS = frozenset({"wordfence-waf.php", ".htninja", "wp-content/plugins/ninjafirewall/lib/firewall.php",
                             "wp-content/nfwlog/ninjafirewall.php"})
_INCLUDE_PATH = re.compile(r"^\s*(?:php_(?:admin_)?value\s+)?include_path\s*[=\s]\s*[\"']?([^\"'\n;]*)", re.I | re.M)
_PHP_EXT = re.compile(r"^\.?(?:php\d*|phtml|pht|phar)$", re.I)
_PREPEND = re.compile(r"^\s*(?:php_(?:admin_)?value\s+)?auto_(?:prepend|append)_file\s*[=\s]\s*[\"']?([^\"'\s;]*)",
                      re.I | re.M)
_HANDLER = re.compile(r"^\s*(AddHandler|AddType|SetHandler)\s+(\S+)\s*([^\n#]*)", re.I | re.M)
_FILESMATCH = re.compile(r"<\s*Files(?:Match)?\s+([^>]+)>", re.I)


def config_signature(path: str, data: bytes, root: str | None = None) -> bool:
    """¿Este .user.ini o .htaccess hace que el servidor ejecute lo que no debe? (ver arriba)"""
    text = data.decode("utf-8", "replace")
    root = (root or os.path.dirname(path)).rstrip("/")
    here = os.path.dirname(path)
    # un auto_prepend_file relativo PHP lo busca en include_path (el de este mismo fichero, si lo pone; si no, «.»)
    inc = [x.strip() for m in _INCLUDE_PATH.finditer(text) for x in m.group(1).split(":") if x.strip()] or ["."]
    for m in _PREPEND.finditer(text):
        target = m.group(1).strip()
        if not target or target.lower() == "none":
            continue
        cands = [target] if target.startswith("/") else \
            [os.path.normpath(os.path.join(here if d == "." else d if d.startswith("/") else os.path.join(here, d),
                                           target)) for d in inc]
        for full in cands:
            rel = full[len(root):] if full.startswith(root + "/") else None
            if rel is not None and rel.lstrip("/") in KNOWN_WAF_PATHS:
                continue
            if rel is None or full.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or UPLOAD_DIRS.match(rel or ""):
                return True
    context = None
    for line in textlines(text):
        fm = _FILESMATCH.search(line)
        if fm:
            context = fm.group(1)
        elif re.match(r"\s*</\s*Files", line, re.I):
            context = None
        h = _HANDLER.match(line)
        if not h:
            continue
        what, handler, exts = h.group(1).lower(), h.group(2).lower(), h.group(3).split()
        runs = "php" in handler or "x-httpd" in handler or handler == "cgi-script"
        if not runs:
            continue
        if handler == "cgi-script" and what == "addhandler":
            return True
        if what == "sethandler":
            if context is None or re.search(r"jpe?g|png|gif|txt|ico|svg|css|js|html?|webp|bmp|pdf|zip", context, re.I):
                return True
            continue
        if any(not _PHP_EXT.match(e) for e in exts):
            return True
    return False


def has_signature(path: str, data: bytes, root: str | None = None) -> bool:
    """La firma de un fichero escrito por el servidor web: el código de un webshell, o la configuración que convierte
    otra cosa en PHP o la carga en cada petición."""
    if CONFIG_NAMES.search(path or ""):
        return config_signature(path, data, root)
    return any(rx.search(data) for rx in SIGNATURES)


def signed_lines(path: str, data: bytes, root: str | None = None) -> tuple[str, ...]:
    """Un resumen de cada línea que lleva la firma (vacío si no la lleva): lo que distingue código añadido de un fichero que
    ya la llevaba y se vuelve a escribir."""
    if not has_signature(path, data, root):
        return ()
    if CONFIG_NAMES.search(path or ""):
        text = data.decode("utf-8", "replace")
        found = [m.group(0).strip().encode() for rx in (_PREPEND, _HANDLER, _FILESMATCH) for m in rx.finditer(text)]
        return (_digest(b"\n".join(found)),)
    out = set()
    for rx in SIGNATURES:
        for m in rx.finditer(data):
            a = max(data.rfind(b"\n", 0, m.start()) + 1, m.start() - 2048)
            b = data.find(b"\n", m.end())
            out.add(_digest(data[a:min(len(data) if b < 0 else b, m.end() + 2048)].strip()))
    lines = sorted(out)
    return tuple(lines if len(lines) <= SIGNED_LINES else [*lines[:SIGNED_LINES], _digest("".join(lines).encode())])


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


_CONF_GLOBS = {
    "nginx": ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"),
    "apache": ("/etc/apache2/sites-enabled/*", "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf",
               "/etc/httpd/conf.d/*.conf"),
    "caddy": ("/etc/caddy/Caddyfile",),
    "litespeed": ("/usr/local/lsws/conf/vhosts/*/vhconf.conf", "/usr/local/lsws/conf/vhosts/*/vhost.conf"),
}
_ROOT_RES = {
    "nginx": re.compile(r"^\s*root\s+([^;\s]+)\s*;", re.M),
    "apache": re.compile(r"^\s*DocumentRoot\s+\"?([^\"\s]+)\"?", re.M | re.I),
    "caddy": re.compile(r"^\s*root\s+(?:\*\s+)?(/\S+)", re.M),
    "litespeed": re.compile(r"^\s*docRoot\s+(/\S+)", re.M),
}
_SYSTEM_PREFIXES = ("/proc", "/sys", "/dev", "/etc", "/boot", "/bin", "/sbin", "/lib", "/usr/bin", "/usr/sbin",
                    "/usr/lib", "/run", "/root")


def roots(conf_root: str = "") -> list[str]:
    """Las raíces web: las declaradas y las de lo que sirve una aplicación, por lo que hace su proceso (webapps)."""
    out = declared(conf_root)
    if conf_root:
        return out
    from arx.modules import webapps
    try:
        more = webapps.roots()
    except Exception as _err:  # noqa: BLE001 - quedan las declaradas
        vitals.swallowed("webroots.roots", _err)
        return out
    # una aplicación que contiene una raíz declarada (su `public`) no la sustituye: la historia de esa raíz sigue donde está
    boxed = {r for r in more if webapps.of_box(r)}
    for r in more:
        if not any(r == o or r.startswith(o + "/") or o.startswith(r + "/") for o in out):
            out.append(r)
    return sorted(sorted(out, key=lambda r: r in boxed)[:ROOTS_MAX])      # las de contenedores, en lo que quede


def known_roots() -> list[str]:
    return _roots_now()


def declared(conf_root: str = "") -> list[str]:
    """Las raíces web declaradas (y /var/www/*), existentes, sin anidadas ni rutas del sistema: lo que se sirve tal cual."""
    files = {k: list(v) for k, v in webworkers.conf_files(conf_root).items()}
    for server, patterns in _CONF_GLOBS.items():
        known = set(files.setdefault(server, []))
        files[server] += [p for pattern in patterns for p in sorted(glob.glob(conf_root + pattern))[:200] if p not in known]
    found: list[str] = []
    for server, paths in files.items():
        for path in paths:
            for m in _ROOT_RES[server].finditer(webworkers.read_conf(path)):
                found.append(m.group(1).rstrip("/") or "/")
    from arx.modules import webapps
    found = list(dict.fromkeys(found + webapps.pool_roots(conf_root)))
    for top in sorted(glob.glob(conf_root + "/var/www/*")):
        inside = [r for r in found if r.startswith(top + "/")]
        # un directorio que reúne varios sitios (/var/www/vhosts): cada sitio, su raíz y su cupo de directorios
        sites = {top + "/" + r[len(top) + 1:].split("/", 1)[0] for r in inside}
        found += sorted(sites) if len(sites) > 1 else [top]
    out: list[str] = []
    for raw in found:
        if not raw.startswith("/") or "$" in raw:
            continue  # una variable de nginx ($document_root): no es una ruta
        r = os.path.realpath(raw)  # /var/www/html → /srv/sitio: se recorre el real
        if r == "/" or any(x == p or x.startswith(p + "/") for x in (os.path.normpath(raw), r) for p in _SYSTEM_PREFIXES):
            continue  # la raíz o una ruta del sistema no es una raíz web que recorrer
        if not os.path.isdir(r) or any(r == o or r.startswith(o + "/") for o in out):
            continue
        out = [o for o in out if not o.startswith(r + "/")] + [r]
    return sorted(out)[:ROOTS_MAX]


def _state_path():
    return config.state_dir() / "webroots.json"


PASSWD = "/etc/passwd"
UIDS_TTL_S = 600.0
_uids_cache: dict = {"sig": None, "uids": frozenset(), "at": 0.0}


def _web_uids(now: float | None = None) -> set[int]:
    """Todas las cuentas con las que corre la web: las que son solo suyas y las de cada sitio (webworkers)."""
    return named_uids(now) | webworkers.site_uids()


def named_uids(now: float | None = None) -> set[int]:
    """Las cuentas que son solo del servidor web (WEB_USERS): lo suyo lo escribió él. rc12: getpwnam de cada una en cada
    barrido costaba ~10 ms en Debian 13 (las que no existen llegan hasta systemd-userdb): se guardan mientras /etc/passwd no
    cambie (firma con ctime, statsig) y como mucho UIDS_TTL_S (una de otra fuente, LDAP o userdb, se ve a los 10 min)."""
    import pwd
    import time
    now = time.monotonic() if now is None else now
    try:
        sig = statsig.sig(os.stat(PASSWD))
    except OSError:
        sig = None
    c = _uids_cache
    if sig is not None and sig == c["sig"] and now - c["at"] < UIDS_TTL_S:
        return set(c["uids"])
    out = set()
    for name in WEB_USERS:
        try:
            out.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            continue
    c.update(sig=sig, uids=frozenset(out), at=now)
    return out


def signature(path: str, root: str | None = None) -> bool:
    return bool(signed_at(path, root))


def signed_at(path: str, root: str | None = None) -> tuple[str, ...]:
    """`signed_lines` de lo que hay ahora en ese fichero."""
    # W2: se sujeta primero sin abrirlo (safepath) y, con su raíz web, sin seguir ningún enlace dentro de ella; solo
    # un fichero regular se reabre para leerlo
    got = safepath.open_regular(path, beneath=root) if root else safepath.open_regular(path)
    if got is None:
        return ()
    fd = got[0]
    try:
        data = os.read(fd, READ_MAX)
    except OSError:
        return ()
    finally:
        os.close(fd)
    return signed_lines(path, data, root)


# ── los scripts con firma que ya se conocen ──────────────────────────────────
_signed = webworkers.Shares(SIGNED_MAX, SIGNED_EACH)   # ruta → resumen de sus líneas con firma, repartido por raíz
_signed_lock = threading.Lock()
_signed_file: dict = {"path": None, "dirty": False}


def _signed_load() -> None:
    path = config.state_dir() / "webroots-signed.json"
    if _signed_file["path"] == path:
        return
    _signed.clear()
    for root, files in (config.read_json(path, {}) or {}).items():
        for p, lines in (files.items() if isinstance(files, dict) else ()):
            _signed.put(p, tuple(map(str, lines or ())), root)
    _signed_file.update(path=path, dirty=False)


def news(path: str, root: str, lines) -> bool:
    """¿Lleva ese script alguna línea con firma que no se le conocía? Queda apuntado con las que lleva."""
    with _signed_lock:
        _signed_load()
        old = _signed.get(path) or ()
        if tuple(lines) != tuple(old):
            _signed.put(path, tuple(lines), root)
            _signed_file["dirty"] = True
    return not set(lines) <= set(old)


def forget(path: str) -> None:
    """Ya no la lleva, o la puso quien lo gestiona: si vuelve a aparecer, es noticia."""
    with _signed_lock:
        _signed_load()
        if _signed.pop(path) is not None:
            _signed_file["dirty"] = True


def _signed_save() -> None:
    with _signed_lock:
        _signed_load()
        if not _signed_file["dirty"]:
            return
        out = {str(root): {p: list(v) for p, v in mine.items()} for root, mine in _signed._by.items()}
        _signed_file["dirty"] = False
    config.write_json(_signed_file["path"], out, soft=True)


# ── el estado ────────────────────────────────────────────────────────────────
_known: dict = {"of": None, "paths": frozenset()}


def state() -> dict:
    """Lo que se sabe de cada raíz: {raíz: {dirs, files, seeded}}. Solo para leer; se vuelve a leer del disco si cambió."""
    path = _state_path()
    k = (str(path), config._file_sig(path))
    if k[1] is None or _kept["sig"] != k:
        _kept.update(sig=k, state=config.read_json(path, {}) or {})
    return _kept["state"]


def known(path: str) -> bool:
    """¿Estaba ya ese script en el último barrido?"""
    return path in known_files()


def known_files() -> frozenset:
    """Todos los scripts del último barrido, de todas las raíces: se junta una vez por estado."""
    its = state()
    if _known["of"] is not its:
        _known.update(of=its, paths=frozenset(p for s in its.values() if isinstance(s, dict) for p in s.get("files") or ()))
    return _known["paths"]


def _laps_path():
    return config.state_dir() / "webroots-lap.json"


def _laps_now() -> dict:
    path = _laps_path()
    if _laps["path"] != path:
        _laps.update(path=path, laps=config.read_json(path, {}) or {})
    return _laps["laps"]


def slow_laps(now: float | None = None) -> list[tuple[str, int]]:
    """[(raíz, segundos)] de las raíces en las que una vuelta completa tarda más de LAP_SAY_S."""
    now = time.time() if now is None else now
    out = []
    for root, lap in (config.read_json(_laps_path(), {}) or {}).items():
        if isinstance(lap, dict):
            busy = lap.get("top") is not None and lap.get("start") and root not in (lap.get("gone") or {})
            running = now - lap["start"] / 1e9 if busy else 0
            took = int(max(running, lap.get("took") or 0))
            if took > LAP_SAY_S:
                out.append((root, took))
    return out


_roots_seen = memo.Memo(ttl=ROOTS_TTL_S, retry=5.0, retry_max=ROOTS_TTL_S, size=1, stale=True)
_turn = [""]              # la raíz por la que empieza el barrido siguiente
_lost: dict[str, list] = {}   # raíz → avisos perdidos que se contaban al empezar la vuelta anterior y esta
_kept: dict = {"sig": None, "state": None}   # lo último que se leyó o se guardó del estado
_laps: dict = {"path": None, "laps": {}}     # raíz → por dónde va su vuelta y cuándo empezaron esta y la anterior
_waiting: dict[str, tuple] = {}   # script con firma del que no se sabe aún quién lo escribió → (inodo, raíz, ¿nuevo?, ¿el mismo?)


def _roots_now() -> list[str]:
    """Las raíces web para el barrido. Si al renovarlas no se pueden leer, siguen las de antes y se reintenta al poco."""
    return list(_roots_seen.get(None, roots, []))


def _file_clock() -> int:
    """La hora que el núcleo le pondría ahora a un fichero (ns): en Linux va detrás del reloj, hasta un tic."""
    try:
        return time.clock_gettime_ns(5) if sys.platform == "linux" else time.time_ns()     # CLOCK_REALTIME_COARSE
    except OSError:
        return time.time_ns()


def _by_turns(web_roots: list[str]) -> list[str]:
    i = web_roots.index(_turn[0]) if _turn[0] in web_roots else 0
    return web_roots[i:] + web_roots[:i]


def _author(st: os.stat_result, uids: set[int], sites, path: str | None = None, root: str | None = None) -> str | None:
    """«web» si lo escribió el servidor web; de la cuenta de un sitio, «other» si fue otro programa suyo (una tarea
    programada, un despliegue) y «unknown» si no se vio quién; None si no toca mirarlo (lo subió una persona que entró, o
    es de otra cuenta)."""
    from arx.modules import webapps
    if st.st_uid in uids:
        return "web"
    who = webworkers.writer_of(st, path, root)
    if who == "web":
        return "web"
    if root is not None and (box := webapps.of_box(root)):
        if box.get("uid") and st.st_uid == box["uid"]:
            return who or "web"      # la cuenta con la que corre esa aplicación
        if box.get("layer"):
            return who or "unknown"       # en la capa solo está lo que cambió después de crear el contenedor
    if st.st_uid not in sites or who == "session":
        return None
    return who or "unknown"


class _Site:
    """Una raíz en este barrido: lo que se sabe de ella y su vuelta."""

    def __init__(self, root: str, prev: dict, lap: dict, room: int, loose: int):
        self.root, self.lap, self.loose_max, self._loose = root, lap, loose, None
        self.dirs, self.files = prev.get("dirs") or {}, prev.get("files") or {}
        # la primera vuelta siembra: lo que ya estaba no es noticia. Un estado de antes que se quedó corto no la terminó
        self.seeded = bool(prev.get("seeded", self.dirs and not prev.get("truncated")))
        self.dirty, self.done = "seeded" not in prev, False
        self._by_dir: dict[str, set] | None = None
        self._moved: dict[str, bool] = {}
        lost = webworkers.misses()
        if lap.get("top") is None:
            lap.update(prev=lap.get("since"), start=time.time_ns(), since=_file_clock())
            _lost[root] = [_lost.get(root, [lost, lost])[1], lost]
        self.lost = _lost.setdefault(root, [lost, lost])[0]
        self.since = lap.get("prev") or lap["since"]
        self.walk = webwalk.Walk(root, self.dirs, lap, room, SCRIPT_EXT.search, deep=self.blind())

    def blind(self) -> bool:
        """¿Se perdieron avisos desde que empezó la vuelta anterior? Entonces no saber quién escribió algo no es lo normal."""
        return webworkers.misses() > self.lost

    def of_dir(self, d: str) -> set:
        if self._by_dir is None:
            self._by_dir = {}
            for p in self.files:
                self._by_dir.setdefault(p.rpartition("/")[0], set()).add(p)
        return self._by_dir.get(d) or set()

    def _fits(self) -> bool:
        """¿Cabe otro script de un directorio sin firma guardada?"""
        if self._loose is None:
            self.of_dir("")
            self._loose = sum(len(v) for d, v in self._by_dir.items() if d not in self.dirs)
        self._loose += 1
        return self._loose <= self.loose_max

    def remember(self, path: str, st: os.stat_result, loose: bool = False) -> None:
        now, d = [st.st_uid, st.st_ino], path.rpartition("/")[0]
        if self.files.get(path) == now:
            return
        mine = self.of_dir(d)
        if path not in self.files:
            if loose and not self._fits():
                return
            self._by_dir.setdefault(d, mine).add(path)
        self.files[path], self.dirty = now, True

    def drop(self, path: str) -> None:
        self.of_dir(path.rpartition("/")[0]).discard(path)
        self.dirty |= self.files.pop(path, None) is not None
        forget(path)

    def drop_dir(self, d: str) -> None:
        for p in list(self.of_dir(d)):
            self.drop(p)

    def came_since(self, st: os.stat_result, d: str) -> bool:
        """¿Cambió o llegó después de empezar la vuelta anterior, él o un directorio en el que vino? Para lo que no cupo en
        la memoria. Con el reloj atrasado no se puede decir: sí."""
        if st.st_ctime_ns >= self.since or time.time_ns() < self.since:
            return True
        chain = []
        while d not in self._moved and len(d) > len(self.root):
            chain.append(d)
            d = d.rpartition("/")[0]
        moved = self._moved.get(d, False)
        for x in reversed(chain):
            try:
                up = os.lstat(x)
                moved = moved or (up.st_ctime_ns >= self.since and up.st_ctime_ns > up.st_mtime_ns)
            except OSError:
                moved = True
            self._moved[x] = moved
        return moved

    def finish(self) -> None:
        """La vuelta ha terminado."""
        self.done = True
        self.lap["took"] = max(0, (time.time_ns() - self.lap["start"]) // 10**9)
        self.dirty |= not self.seeded
        self.seeded = True
        if self.walk.room > 0:
            return
        self.of_dir("")
        for d in [d for d in self._by_dir if d not in self.dirs and not os.path.isdir(d)]:
            self.drop_dir(d)


class _Sweep:
    """Un barrido: las cuentas de la web, lo que se va encontrando y su tope."""

    def __init__(self, uids: set[int], sites):
        self.uids, self.sites, self.out, self.low = uids, sites, [], 0

    def waited(self, by_root: dict) -> None:
        """Lo que en el barrido anterior podía estar subiéndose todavía."""
        for path, (ino, root, new, same) in list(_waiting.items()):
            _waiting.pop(path)
            site = by_root.get(root)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if site is None or not stat.S_ISREG(st.st_mode):
                continue
            if st.st_ino != ino:
                _waiting[path] = (st.st_ino, root, new, False)
                _note_new(path, st, root)
                continue
            self.script(site, path, st, new, same, path.rpartition("/")[0] not in site.dirs, waited=True)

    def look(self, site: _Site, d: str, entries: list, fresh: bool) -> None:
        """Los scripts de un directorio que se acaba de listar."""
        loose, present = d not in site.dirs, set()
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            present.add(e.path)
            had = site.files.get(e.path)
            if e.path in _waiting:
                continue
            if had is None:
                if (st.st_ctime_ns <= site.lap["start"] if not site.seeded and fresh else
                        site.seeded and loose and not site.came_since(st, d)):
                    site.remember(e.path, st, loose)   # la siembra, o uno que ya estaba y no cupo en la memoria
                    continue
            # renombrar encima (index.txt → index.php: otro inodo en la misma ruta) es escribir un script nuevo (S7). Con
            # avisos perdidos, también el que cambió sin que se sepa quién
            elif (not isinstance(had, list) or len(had) < 2 or had[1] == st.st_ino) and \
                    not (site.blind() and st.st_ctime_ns >= site.since):
                site.remember(e.path, st, loose)
                continue
            same = isinstance(had, list) and len(had) > 1 and had[1] == st.st_ino
            if site.seeded and not same:   # 0.1.3 (F2): a new script in a web root, whoever wrote it, for the action log
                _note_new(e.path, st, site.root)
            self.script(site, e.path, st, new=had is None, same=same, loose=loose)
        for gone in site.of_dir(d) - present:   # si vuelve, es nuevo otra vez
            site.drop(gone)

    def script(self, site: _Site, path: str, st: os.stat_result, new: bool, same: bool = False, loose: bool = False,
               waited: bool = False) -> None:
        """Un script nuevo (`new`), otro fichero en la misma ruta, o el mismo (`same`) cambiado sin que se viera quién."""
        from arx.modules import webapps
        root, author = site.root, _author(st, self.uids, self.sites, path, site.root)
        if author is None:
            site.remember(path, st, loose)
            return
        lines = signed_at(path, root)
        if author in ("unknown", "other"):
            if lines and not waited:
                # puede estar subiéndose todavía (el aviso llega al cerrarlo): se decide en el barrido siguiente
                _waiting[path] = (st.st_ino, root, new, same)
                if (d := path.rpartition("/")[0]) in site.dirs:
                    site.dirs[d], site.walk.changed = None, True
                return
            site.remember(path, st, loose)
            if lines:
                if news(path, root, lines) or new:
                    self.out.append(_unseen(path, root, author, changed=not new))
            elif new and author == "unknown" and (site.blind() or (loose and _watching())) and \
                    self.low < NEW_PER_SWEEP_MAX and (f := _blind(path, root)):
                self.low += 1
                self.out.append(f)
            return
        site.remember(path, st, loose)
        if same:   # su aviso se perdió
            if lines and news(path, root, lines):
                self.out.append(injected(path, root, st.st_uid))
            return
        if not lines and webapps.unpacked(path, root):
            return   # el servidor de aplicaciones extrajo el .war que alguien desplegó
        _fresh(path, bool(lines))   # 0.1.2 · cobertura-red (06-H10): si se llama por HTTP en 24 h; sin firma no se actúa (S5)
        if lines:
            news(path, root, lines)
        elif self.low >= NEW_PER_SWEEP_MAX:
            return
        if (f := _finding(path, root, bool(lines))) is not None:
            self.low += not lines
            self.out.append(f)

    def advance(self, site: _Site, share: int) -> int:
        """Avanza la vuelta de una raíz; lo que gastó."""
        budget = [share]
        for d, entries, fresh in site.walk.run(budget):
            self.look(site, d, entries, fresh)
        for d in site.walk.gone:
            site.drop_dir(d)
        site.walk.gone.clear()
        if site.lap["top"] is None:
            site.finish()
        return share - budget[0]


def _missing(was: dict, laps: dict, web_roots: list[str], now: float) -> tuple[list[str], dict]:
    """Las raíces conocidas que ya no están en la lista: (las que no existen, las que han vuelto y aún no están en ella). Se
    recuerdan el mismo tiempo que una vacía, y al volver se comparan con lo que se sabía. De una que existe y ya no se sirve,
    nada."""
    away, back = [], {}
    if sum(len(s.get("dirs") or {}) for s in was.values() if isinstance(s, dict)) >= DIRS_ALL * 0.9:
        return away, back       # el sitio, para las que se sirven
    for root, s in was.items():
        if root in web_roots or not isinstance(s, dict) or not s.get("dirs"):
            continue
        lap = laps.get(root)
        since = _gone(lap).get(root)
        if not os.path.isdir(root):
            away.append(root)
        elif since is not None and 0 <= now - since < webwalk.AWAY_S:
            back[root] = (s, lap)
    return away, back


def _gone(lap) -> dict:
    """Desde cuándo falta cada directorio de esa vuelta."""
    gone = lap.get("gone") if isinstance(lap, dict) else None
    return {d: t for d, t in gone.items() if isinstance(t, (int, float))} if isinstance(gone, dict) else {}


@serialized("webroots", soft=True)
def scan(web_roots: list[str] | None = None, uids: set[int] | None = None, sites=None) -> list[dict]:
    """Hallazgos de scripts nuevos escritos por el servidor web. La primera vuelta de cada raíz solo siembra."""
    from arx.modules import webapps
    if web_roots is None:
        webworkers.refresh()
        web_roots = _roots_now()
    if uids is None:
        uids = named_uids()
        sites = webworkers.site_uids() if sites is None else sites
    was, laps = state(), _laps_now()
    gone = {r: g for r, lap in laps.items() if (g := _gone(lap))}
    away, back = _missing(was, laps, web_roots, time.time())
    web_roots = [*web_roots, *away]
    _kept.update(sig=None, state=None)   # lo que sigue lo cambia: si algo falla, se vuelve a leer del disco
    sweep = _Sweep(set(uids), frozenset(sites or ()) - set(uids))
    total, all_sites = sum(len(s.get("dirs") or {}) for s in was.values() if isinstance(s, dict)), []
    for root in _by_turns(web_roots):
        prev = was.get(root) if isinstance(was.get(root), dict) else {}
        lap = {**laps[root], "gone": dict(gone.get(root, {}))} if isinstance(laps.get(root), dict) else {}
        if not prev and (absent := (webapps.of_box(root) or {}).get("absent")):
            prev, lap = {"seeded": True}, {"since": absent}       # al apuntarla no había nada: lo que hay es posterior
        n = len(prev.get("dirs") or {})
        all_sites.append(_Site(root, prev, lap, min(DIRS_MAX, n + DIRS_ALL - total) - n,
                               max(1000, FILES_LOOSE // len(web_roots))))
    sweep.waited({s.root: s for s in all_sites})
    left, todo, i = SWEEP_LOOKS, list(all_sites), 0
    while todo and left > 0:
        for i, site in enumerate(todo):
            if left <= 0:
                break
            left -= sweep.advance(site, max(SHARE_MIN, left // (len(todo) - i)))
        else:
            i = 0
        todo = [s for s in todo[i:] + todo[:i] if not s.done]   # a quien no le llegó, el primero la vez siguiente
    _turn[0] = todo[0].root if todo else ""
    if set(was) != {*web_roots, *back} or any(s.dirty or s.walk.changed for s in all_sites):
        now = {s.root: {"dirs": s.dirs, "files": s.files, "seeded": s.seeded}
               for s in sorted(all_sites, key=lambda s: s.root in away)}      # las que se sirven, primero
        now.update((r, s) for r, (s, _lap) in back.items())
        config.write_json(_state_path(), now, soft=True)
        was = now
    path = _state_path()
    _kept.update(sig=(str(path), config._file_sig(path)), state=was)
    _laps["laps"] = {**{s.root: s.lap for s in all_sites}, **{r: lap for r, (_s, lap) in back.items()}}
    # en el disco, solo si alguna no cabe en un barrido (por dónde va, para seguir ahí tras un reinicio) o si cambió lo que falta
    if todo or gone != {r: g for r, lap in _laps["laps"].items() if (g := _gone(lap))} or any(
            isinstance(v, dict) and v.get("top") is not None for v in laps.values()):
        config.write_json(_laps["path"], _laps["laps"], soft=True)
    _signed_save()
    return sweep.out


def _watching() -> bool:
    from arx.modules import webrce
    return webrce._state["mode"] == "on"


NEW_MAX = 256
_new: list[dict] = []


def _note_new(path: str, st: os.stat_result, root: str = "") -> None:
    from arx.modules import webbook
    try:
        if root and not webbook.known(path):   # nadie avisó de su escritura (llegó con otro nombre, o de otro sitio)
            webbook.wrote(path, root, webworkers.writer_of(st, path, root), st.st_uid, None, st.st_ctime)
    except Exception as _err:  # noqa: BLE001 - el libro es un apunte
        vitals.swallowed("webroots._note_new", _err)
    _new.append({"path": path, "uid": st.st_uid, "ino": st.st_ino, "dev": st.st_dev, "t": st.st_mtime})
    del _new[:-NEW_MAX]


def take_new() -> list[dict]:
    """0.1.3 (F2): the scripts that appeared in a web root since the last call (the action log takes them)."""
    out, _new[:] = list(_new), []
    return out


def _fresh(path: str, risky: bool) -> None:
    from arx.modules import webrce
    try:
        webrce.note_fresh(path, risky=risky)
    except Exception:  # noqa: BLE001
        pass


def _blind(path: str, root: str) -> dict | None:
    """Un script nuevo sin firma, cuando se perdieron avisos de lo que se escribía o su directorio no se vigila: no saber de
    quién es ya no es lo normal, y se dice."""
    f = _finding(path, root, False)
    if f is None:
        return None
    if f["sev"] == "low":
        f["why"] = tr("it belongs to the account that serves that site; a deployment looks the same. If it is not yours, "
                      "take it out")
    return {**f, "detail": tr("a new script appeared in {root}, and it was not seen who wrote it: {path}", root=root, path=fsname.shown(path)),
            "target": {**f["target"], "writer": "unknown"}}


def _unseen(path: str, root: str, author: str = "unknown", changed: bool = False) -> dict:
    """Un script con firma de la cuenta de un sitio que no escribió su servidor web, o que no se vio quién lo escribió: se
    avisa y no se mueve. `changed`: ya estaba, y la firma no."""
    return {"sev": "high", "kind": "webshell_file",
            "detail": tr("a script that was already in {root} now carries the signature of a webshell: {path}", root=root,
                         path=fsname.shown(path)) if changed else
            tr("a new script with the signature of a webshell appeared in {root}: {path}", root=root, path=fsname.shown(path)),
            "why": tr("another program wrote it (a scheduled task, a deployment), not the web server nor someone who logged "
                      "in: nothing is moved. If it is not yours, take it out and look at what that account has scheduled "
                      "(crontab, at, timers)") if author == "other" else
            tr("it belongs to the account that serves that site, and it was not seen who wrote it: an upload by "
               "SFTP or FTP looks the same, so nothing is moved. If it is not yours, take it out and change the "
               "passwords of the site"),
            "target": {"path": path, "root": root, "signature": True, "writer": author, **({"modified": True} if changed else {})},
            "fp_key": f"webshell_file|{path}"}


def _finding(path: str, root: str, sig: bool | None = None) -> dict | None:
    sig = signature(path, root) if sig is None else sig
    rel = path[len(root):]
    if not sig and CONFIG_NAMES.search(path):
        return None   # ronda 3 (O-N1): un .htaccess de WordPress o el .user.ini de un WAF, sin nada peligroso
    if not sig and CACHE_DIRS.search(rel):
        return None  # una caché que el framework regenera: sin firma no es noticia
    upload = bool(UPLOAD_DIRS.search(rel))
    sev = "crit" if sig else "high" if upload else "low"
    why = (tr("it carries the signature of a webshell (code that runs what the request sends)") if sig else
           tr("a script in an upload directory: code does not go there") if upload else
           tr("written by the web server itself; a plugin installed from the panel does this too"))
    return {"sev": sev, "kind": "webshell_file",
            "detail": tr("the web server wrote a new script in {root}: {path}", root=root, path=fsname.shown(path)),
            "why": why, "target": {"path": path, "root": root, "signature": sig},
            "fp_key": f"webshell_file|{path}"}


def injected(path: str, root: str, uid: int, **more) -> dict:
    """Código de un webshell metido por el servidor web en un script que ya estaba."""
    from arx.modules import webrce
    return {"sev": "crit", "kind": "web_script_modified",
            "detail": tr("the web server injected webshell code into an existing script: {path}", path=fsname.shown(path)),
            "why": tr("it carries the signature of a webshell (code that runs what the request sends)") + " · " +
            tr("an existing page of the site: moving it to quarantine would take that page down, so that is your call "
               "(arx authorize)"),
            "target": {"path": path, "root": root, "signature": True, "user": webrce._user_of(uid), **more, "modified": True},
            "fp_key": f"web_script_modified|{path}"}

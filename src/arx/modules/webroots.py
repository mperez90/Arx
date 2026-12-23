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

Coste: los directorios se recorren con su mtime (un fichero nuevo cambia el de su directorio) y solo se listan los
que cambiaron; con tope de directorios y de lectura por fichero. Con muchos sitios, por turnos: cada barrido recorre
SWEEP_DIRS directorios y el siguiente sigue por donde iba. El primer recorrido solo siembra el estado. Un script que ya
existía y cambia (código inyectado en index.php) lo ve `webrce` cuando se escribe.
"""
from __future__ import annotations

import glob
import os
import re
import stat

from arx import config
from arx.i18n import tr
from arx.modules import safepath, statsig, webworkers
from arx.textio import textlines
from arx.statelock import serialized

ROOTS_MAX = 512
DIRS_MAX = 20000          # directorios por raíz que se siguen; más (un sitio enorme) se dice y se recorta
DIRS_ALL = 320000         # y entre todas las raíces
SWEEP_DIRS = 40000        # directorios que se miran por barrido (un lstat cada uno); el siguiente sigue por donde iba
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
    """Las raíces web declaradas (y /var/www/*), existentes, sin anidadas ni rutas del sistema."""
    files = {k: list(v) for k, v in webworkers.conf_files(conf_root).items()}
    for server, patterns in _CONF_GLOBS.items():
        known = set(files.setdefault(server, []))
        files[server] += [p for pattern in patterns for p in sorted(glob.glob(conf_root + pattern))[:200] if p not in known]
    found: list[str] = []
    for server, paths in files.items():
        for path in paths:
            for m in _ROOT_RES[server].finditer(webworkers.read_conf(path)):
                found.append(m.group(1).rstrip("/") or "/")
    found = list(dict.fromkeys(found))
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
    """Las cuentas que son solo del servidor web (WEB_USERS): lo suyo lo escribió él. rc12: getpwnam de cada una en cada barrido costaba ~10 ms en Debian 13 (las que
    no existen llegan hasta systemd-userdb): se guardan mientras /etc/passwd no cambie (firma con ctime, statsig) y
    como mucho UIDS_TTL_S (una cuenta de otra fuente, LDAP o userdb, se ve igual a los 10 min)."""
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
    # W2: se sujeta primero sin abrirlo (safepath) y, con su raíz web, sin seguir ningún enlace dentro de ella; solo
    # un fichero regular se reabre para leerlo
    got = safepath.open_regular(path, beneath=root) if root else safepath.open_regular(path)
    if got is None:
        return False
    fd = got[0]
    try:
        data = os.read(fd, READ_MAX)
    except OSError:
        return False
    finally:
        os.close(fd)
    return has_signature(path, data, root)


def _walk(root: str, dirs: dict, budget: list) -> list[str]:
    """Recorre `root` sin seguir enlaces. `dirs`: ruta → firma (se actualiza). Solo se LISTA un directorio cuya firma
    cambió (o nuevo); de los demás bastan sus subdirectorios ya conocidos: un lstat por directorio y barrido.
    La firma lleva el ctime (statsig): www-data es dueño de estos directorios y con `touch -d` devolvería el mtime tras
    dejar un script; y lo recién cambiado no se da por visto (dos cambios en el mismo tic del reloj del kernel).
    Devuelve los directorios que cambiaron."""
    children: dict[str, list[str]] = {}
    for d in dirs:
        children.setdefault(os.path.dirname(d), []).append(d)
    changed, seen, stack = [], set(), [root]
    while stack and budget[0] > 0:
        d = stack.pop()
        budget[0] -= 1
        try:
            st = os.lstat(d)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        seen.add(d)
        cur = statsig.stamp(st)
        if cur is not None and dirs.get(d) == cur:
            stack.extend(children.get(d, ()))
            continue
        dirs[d] = cur  # None mientras sea reciente: el barrido siguiente lo vuelve a listar
        changed.append(d)
        try:
            with os.scandir(d) as it:
                stack.extend(e.path for e in it if e.is_dir(follow_symlinks=False))
        except OSError:
            continue
    if not stack:  # recorrido completo: lo que no se vio ya no existe
        for d in [d for d in dirs if d not in seen]:
            dirs.pop(d, None)
    return changed


_roots_seen: dict = {"at": None, "roots": []}
_turn = [""]              # la raíz por la que empieza el barrido siguiente
_misses_seen: dict[str, int] = {}   # raíz → avisos perdidos que se contaban en su último barrido
_waiting: dict[str, int] = {}   # scripts con firma de los que aún no se sabe quién los escribió → inodo


def _roots_now() -> list[str]:
    import time
    now = time.monotonic()
    if _roots_seen["at"] is None or not 0 <= now - _roots_seen["at"] < ROOTS_TTL_S:
        _roots_seen.update(at=now, roots=roots())
    return list(_roots_seen["roots"])


def _by_turns(web_roots: list[str]) -> list[str]:
    i = web_roots.index(_turn[0]) if _turn[0] in web_roots else 0
    return web_roots[i:] + web_roots[:i]


def _author(st: os.stat_result, uids: set[int], sites) -> str | None:
    """«web» si lo escribió el servidor web; de la cuenta de un sitio, «other» si fue otro programa suyo (una tarea
    programada, un despliegue) y «unknown» si no se vio quién; None si no toca mirarlo (lo subió una persona que entró, o
    es de otra cuenta)."""
    if st.st_uid in uids:
        return "web"
    who = webworkers.writer_of(st)
    if who == "web":
        return "web"
    if st.st_uid not in sites or who == "session":
        return None
    return who or "unknown"


@serialized("webroots", soft=True)
def scan(web_roots: list[str] | None = None, uids: set[int] | None = None, sites=None) -> list[dict]:
    """Hallazgos de scripts nuevos escritos por el servidor web. El primer recorrido de cada raíz solo siembra."""
    if web_roots is None:
        webworkers.refresh()
        web_roots = _roots_now()
    if uids is None:
        uids = named_uids()
        sites = webworkers.site_uids() if sites is None else sites
    sites = frozenset(sites or ()) - set(uids)
    state = config.read_json(_state_path(), {}) or {}
    out: list[dict] = []
    new_state: dict = {}
    dirty = set(state) != set(web_roots)
    total = sum(len(s.get("dirs") or {}) for s in state.values() if isinstance(s, dict))
    looked, low, turn = 0, 0, ""
    for root in _by_turns(web_roots):
        if looked >= SWEEP_DIRS:   # el resto, en el barrido siguiente
            turn = turn or root
            if root in state:
                new_state[root] = state[root]
            continue
        prev = state.get(root) or {}
        seeded = bool(prev.get("dirs"))
        lost = webworkers.misses()   # avisos perdidos hasta aquí: si son más que en su barrido anterior, no se vio todo
        blind, _misses_seen[root] = lost > _misses_seen.get(root, lost), lost
        dirs: dict = dict(prev.get("dirs") or {})
        files: dict = dict(prev.get("files") or {})
        room = max(0, min(DIRS_MAX, len(dirs) + DIRS_ALL - total))
        budget = [room]
        changed = _walk(root, dirs, budget)
        looked += room - budget[0]
        total += len(dirs) - len(prev.get("dirs") or {})
        for d in changed:
            try:
                with os.scandir(d) as it:
                    entries = [e for e in it if SCRIPT_EXT.search(e.name)]
            except OSError:
                continue
            present = set()
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                present.add(e.path)
                known = files.get(e.path)
                author = _author(st, uids, sites)
                if known is not None:
                    # renombrar encima (index.txt → index.php: otro inodo en la misma ruta) es escribir un script nuevo
                    # (S7); antes, una ruta conocida no se miraba más
                    if not isinstance(known, list) or len(known) < 2 or known[1] == st.st_ino or author is None:
                        files[e.path] = [st.st_uid, st.st_ino]
                        continue
                doubt = author in ("unknown", "other")
                if seeded and doubt and signature(e.path, root) and _waiting.get(e.path) != st.st_ino:
                    # puede estar subiéndose todavía (el aviso llega al cerrarlo): se decide en el barrido siguiente
                    _waiting[e.path] = st.st_ino
                    dirs[d] = None
                    continue
                files[e.path] = [st.st_uid, st.st_ino]
                waited = _waiting.pop(e.path, None) is not None
                if not seeded or author is None:
                    continue
                if doubt:
                    if waited:
                        out.append(_unseen(e.path, root, author))
                    elif author == "unknown" and blind and low < NEW_PER_SWEEP_MAX and (f := _blind(e.path, root)):
                        low += 1
                        out.append(f)
                    continue
                sig = signature(e.path, root)
                _fresh(e.path, sig)   # 0.1.2 · cobertura-red (06-H10): si se llama por HTTP en 24 h; sin firma no se actúa (S5)
                if not sig and low >= NEW_PER_SWEEP_MAX:
                    continue
                if (f := _finding(e.path, root, sig)) is not None:
                    low += not sig
                    out.append(f)
            # lo que se borró de este directorio sale del estado (si vuelve, es nuevo otra vez)
            for gone in [f for f in files if os.path.dirname(f) == d and f not in present]:
                files.pop(gone, None)
        files = {f: u for f, u in files.items() if os.path.dirname(f) in dirs}
        new_state[root] = {"dirs": dirs, "files": files, "truncated": budget[0] <= 0}
        dirty = dirty or bool(changed) or len(dirs) != len(prev.get("dirs") or {})
    _turn[0] = turn
    for path in [p for p in _waiting if not os.path.lexists(p)]:
        _waiting.pop(path, None)
    if dirty:
        config.write_json(_state_path(), new_state, soft=True)
    return out


def _fresh(path: str, risky: bool) -> None:
    from arx.modules import webrce
    try:
        webrce.note_fresh(path, risky=risky)
    except Exception:  # noqa: BLE001
        pass


def _blind(path: str, root: str) -> dict | None:
    """Un script nuevo sin firma, cuando se perdieron avisos de lo que se escribía: no saber de quién es ya no es lo
    normal, y se dice."""
    f = _finding(path, root, False)
    if f is None:
        return None
    if f["sev"] == "low":
        f["why"] = tr("it belongs to the account that serves that site; a deployment looks the same. If it is not yours, "
                      "take it out")
    return {**f, "detail": tr("a new script appeared in {root} while the kernel was dropping notices, and it was not seen "
                              "who wrote it: {path}", root=root, path=path),
            "target": {**f["target"], "writer": "unknown"}}


def _unseen(path: str, root: str, author: str = "unknown") -> dict:
    """Un script con firma de la cuenta de un sitio que no escribió su servidor web, o que no se vio quién lo escribió: se
    avisa y no se mueve."""
    return {"sev": "high", "kind": "webshell_file",
            "detail": tr("a new script with the signature of a webshell appeared in {root}: {path}", root=root, path=path),
            "why": tr("another program of the account that serves that site wrote it (a scheduled task, a deployment), "
                      "not someone who logged in: nothing is moved. If it is not yours, take it out and look at what that "
                      "account has scheduled (crontab, at, timers)") if author == "other" else
            tr("it belongs to the account that serves that site, and it was not seen who wrote it: an upload by "
               "SFTP or FTP looks the same, so nothing is moved. If it is not yours, take it out and change the "
               "passwords of the site"),
            "target": {"path": path, "root": root, "signature": True, "writer": author},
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
            "detail": tr("the web server wrote a new script in {root}: {path}", root=root, path=path),
            "why": why, "target": {"path": path, "root": root, "signature": sig},
            "fp_key": f"webshell_file|{path}"}

"""Arx · webrce — la web por dentro: scripts que el servidor web reescribe y webshells que ya se están usando (0.1.2,
revisión 0.1.2, 06-H10 a y b).

`webroots.py` ve un script NUEVO en la raíz web por el mtime de su directorio. Aquí se ve además un script que ya
existía y al que se le inyecta código (`index.php` con un `eval` al principio), quién escribió cada uno y si un webshell
recién soltado ya se está llamando. Dos piezas:

  · un grupo de fanotify de notificación (`FAN_CLOSE_WRITE`, nunca retiene a nadie) con una marca por directorio de cada
    raíz web (las que ya recorre webroots, con `FAN_EVENT_ON_CHILD`): cada vez que alguien cierra un script tras
    escribirlo, se sabe quién (su uid, su programa, su unidad y su sesión) y se lee lo escrito por el propio descriptor
    del aviso (sin carrera con un cambio de nombre). El servidor web es una cuenta que solo es suya (www-data…) o un
    proceso que sale de un trabajador web, sea cual sea su cuenta (webworkers): el PHP de un sitio con cuenta propia, sí;
    quien sube su web por SFTP con esa misma cuenta, no. Si lo escribió el servidor web:
      - con firma de webshell: crítico. Si el script era nuevo, `webshell_file` (a la cuarentena, como siempre); si ya
        existía (código inyectado en un fichero de la web), `web_script_modified` crítico y la cuarentena queda como
        propuesta: quitar `index.php` tumbaría la web, y eso lo decides tú;
      - sin firma, un script que ya existía y que el servidor web reescribe: medio (un plugin que se actualiza desde el
        panel hace lo mismo; muchos a la vez se dicen en un solo aviso).
    Si a un script de la cuenta de un sitio le pone la firma otro programa (una tarea programada, un despliegue) o no se vio
    quién: alto, sin mover nada, y una vez por cada línea que no la llevaba antes;
  · el registro de acceso (las mismas líneas que ya lee authsvc, sin releerlas):
      - una petición a un script que el servidor web escribió hace menos de 24 h, o la primera que recibe por mucho que
        lleve ahí (el libro de rutas, webbook), es `webshell_invoked` (crítico con firma): el script a la cuarentena y la IP que lo llama, bloqueada (salvo una IP propia o interna: detrás de
        un proxy inverso todas llegan desde él);
      - una ráfaga de 404 (≥ BURST_404 en un minuto) de una IP es `web_scan` (medio) y los patrones de ataque (Log4Shell,
        recorrer directorios, /etc/passwd, inyección SQL, `<?php` en la URL, escáneres por su agente) son `web_attack`
        (leve): se registran por IP sin actuar; sirven a la historia de esa IP y a quien investigue.
Coste: nada en reposo (fanotify duerme; las líneas ya se leían). Lo que se lee de un script, acotado (READ_MAX).
"""
from __future__ import annotations

import collections
import ctypes
import os
import re
import select
import stat
import struct
import threading
import time
import urllib.parse

from arx import fsname, memo
from arx.modules import fanfd, vitals, webapps, webbook, webpages, webroots, webworkers

FAN_CLASS_NOTIF, FAN_CLOEXEC, FAN_NONBLOCK, FAN_UNLIMITED_MARKS = 0x0, 0x1, 0x2, 0x20
FAN_CLOSE_WRITE, FAN_EVENT_ON_CHILD, FAN_Q_OVERFLOW = 0x8, 0x08000000, 0x4000
FAN_MARK_ADD, FAN_MARK_DONT_FOLLOW, FAN_MARK_ONLYDIR = 0x1, 0x4, 0x8
FAN_MOVED_TO, FAN_CREATE, FAN_ONDIR, FAN_REPORT_DFID_NAME = 0x80, 0x100, 0x40000000, 0xC00
AT_FDCWD = -100
_EVENT = struct.Struct("=IBBHQii")
FANOTIFY_METADATA_VERSION = 3
MARKS_MAX = 50000
MARKS_EACH = 20000            # y de ellos, como mucho, los de una raíz: la de un sitio no deja sin vigilar las demás
INSIDE_MAX = 2000             # lo que se mira dentro de un directorio recién creado; lo demás, el barrido
MARK_NOW_MAX = 2000           # directorios de dentro de uno que llegó hecho que se vigilan en el momento…
LOOK_NOW_MAX = 50000          # …y entradas que se miran para encontrarlos
EVENTS_MAX = 1024
FRESH_TTL_S = webbook.FRESH_TTL_S
BURST_404 = 60
BULK_REWRITE = 20             # scripts reescritos en BULK_WINDOW_S por el servidor web: una actualización
BULK_WINDOW_S = 300
IPS_MAX = 4096
TELL_EVERY_S = 3600

PROXY_MIN_LINES = 50          # con tantas líneas en el minuto, una IP que trae…
PROXY_SHARE = 0.3             # …esta parte del tráfico parece un proxy: se dice (ronda 3: ya no exime, un atacante
                              # se ganaba la exención con 60 peticiones propias en un sitio con poco tráfico)
_DEEP = re.compile(r"/(?:node_modules|\.git|\.svn|site-packages|gems)(?:/|$)")
CONNTRACK = "/proc/net/nf_conntrack"
SEEN_TRUSTED_LOG, SEEN_WEB_LOG = 1, 2   # conexiones TCP establecidas que se exigen según quién puede escribir el log
_traffic = {"t0": 0.0, "n": 0}
# lo que sobra de una cola llena es de quien más metió, y cuenta como visto a medias (webworkers.missed)
_events = webworkers.FairQueue(EVENTS_MAX, lambda ev: (ev.get("uid"), bool(ev.get("signature"))), webworkers.missed)
_doubt = webworkers.FairQueue(EVENTS_MAX, lambda d: (d[0].get("uid"), bool(d[0].get("signature"))),
                              webworkers.missed)   # (aviso, pid, cuándo): aún no se sabe quién escribió
DOUBT_NS = 5_000_000_000
_fresh = webbook._files        # el libro de rutas: quién escribió cada script y cuándo se pidió por primera vez
_ips: "collections.OrderedDict[str, dict]" = collections.OrderedDict()
_hits = webworkers.FairQueue(256, lambda h: h.get("path"))
_by_handle: dict[bytes, set] = {}   # identificador del núcleo → los directorios que lo tienen (dos discos pueden repetirlo)
_lock = threading.Lock()
# marked: directorio → «dispositivo:inodo» (uno borrado y vuelto a crear con el mismo nombre es otro); followed: los que
# además avisan de sus directorios nuevos, por el identificador que da el núcleo
_state = {"mode": "off", "fd": -1, "dirfd": -1, "marked": {}, "each": {}, "followed": {}, "overflow": 0, "told": {}, "errors": 0}

ATTACK_PATTERNS = (
    ("log4shell", re.compile(r"\$\{(?:jndi|\$\{[^}]{0,20}\}|lower|upper|env|sys)[:}]", re.I)),
    ("traversal", re.compile(r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|/|%5c)|\.\.%2f|\.\.%5c)", re.I)),
    ("sensitive_file", re.compile(r"/etc/(?:passwd|shadow|hosts)\b|/proc/self/environ|win\.ini|"
                                  r"(?:^|/)\.(?:env|git/config|aws/credentials|ssh/id_rsa)\b", re.I)),
    ("sqli", re.compile(r"\bunion(?:\s|\+|/\*.*?\*/)+(?:all(?:\s|\+)+)?select\b|\bselect\b.{0,40}\bfrom\b.{0,40}"
                        r"information_schema|\bor\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1|\bsleep\(\s*\d+\s*\)|"
                        r"\bbenchmark\(\s*\d+", re.I)),
    ("code_injection", re.compile(r"<\?php|\bphp://(?:input|filter)|\bdata://text|\bexpect://|"
                                  r"\b(?:system|passthru|shell_exec|exec)\s*\(|;\s*(?:wget|curl)\s+https?://", re.I)),
)
# lo que tiene que aparecer (en crudo o codificado) para que merezca decodificar y mirar los patrones
_SUSPECT = re.compile(r"\$|%|\.\.|passwd|shadow|environ|win\.ini|/\.(?:env|git|aws|ssh)|union|select|sleep|benchmark|"
                      r"<|php:|data:|expect:|system|exec|wget|curl|'", re.I)
SCANNER_UA = re.compile(r"sqlmap|nikto|nuclei|wpscan|masscan|zgrab|nmap scripting engine|acunetix|dirbuster|gobuster|"
                        r"\bffuf\b|feroxbuster|fuzz faster|hydra|jaeles|whatweb|openvas|nessus|w3af|arachni|"
                        r"commix|xsstrike", re.I)
_LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]{1,64})\] "([A-Z]{1,12}) (\S{1,8192}) [^"]{0,32}" (\d{3}) \S+'
                   r'(?: "(?:[^"\\]|\\.){0,4096}" "((?:[^"\\]|\\.){0,1024})")?')


# ── el registro de lo recién escrito por el servidor web ─────────────────────
def note_fresh(path: str, user: str | None = None, now: float | None = None, risky: bool = True) -> None:
    """Un script que el servidor web acaba de escribir (lo llaman webroots y el vigía de fanotify). `risky`: con firma
    de webshell o en un directorio de subidas, donde no va código (si no, un plugin instalado desde el panel y después
    usado se parecería a un webshell en uso)."""
    webbook.born(path, user, now, risky)


def fresh(path: str, now: float | None = None) -> tuple | None:
    return webbook.recent(path, now)


# ── el registro de acceso ────────────────────────────────────────────────────
def _decode(text: str) -> str:
    out = text
    for _ in range(2):   # una doble codificación (%252e) se ve igual
        nxt = urllib.parse.unquote_plus(out)
        if nxt == out:
            break
        out = nxt
    return out


def script_path(url: str) -> str | None:
    """La ruta del script que sirve esa URL: decodificada (/x%2ephp es /x.php) y sin PATH_INFO (/x.php/a la sirve
    /x.php, como el fastcgi-php.conf de Debian): la primera parte que es un script (revisión 0.1.2, S7)."""
    path = _decode(url.split("?", 1)[0].split("#", 1)[0])
    if not path.startswith("/") or "\0" in path:
        return None
    norm = os.path.normpath(path)
    if norm.startswith("/.."):
        return None
    parts = norm.split("/")
    for i in range(1, len(parts)):
        if webroots.SCRIPT_EXT.search(parts[i]):
            return "/".join(parts[:i + 1])
    return None


def _candidates(url: str, roots: list[str]) -> list[tuple[str, str]]:
    """(raíz, fichero) que puede servir esa URL dentro de cada raíz."""
    norm = script_path(url)
    return [(r, r.rstrip("/") + norm) for r in roots] if norm else []


def http_line(line: str, now: float | None = None, roots: list[str] | None = None, log: str | None = None) -> None:
    """Una línea del registro de acceso (formato común o combinado): lo urgente se anota para el barrido. Cualquier
    estado cuenta para avisar (un webshell puede contestar 404 o 500); bloquear exigirá un 2xx (S3). `log`: el fichero
    de donde sale (su dueño decide si de él se puede fiar un bloqueo)."""
    m = _LINE.match(line)
    if not m:
        return
    now = time.time() if now is None else now
    ip, method, url, status, ua = m.group(1), m.group(3), m.group(4), int(m.group(5)), m.group(6) or ""
    if webroots.SCRIPT_EXT.search(_decode(url.split("?", 1)[0])) or script_path(url):
        served, norm, ok, there = roots if roots is not None else _roots(), script_path(url), status < 400, webroots.known_files()
        since = webbook.puts()
        cands = [] if not norm or webbook.quiet(norm, ok, served, there) else _candidates(url, served)
        written = webbook.among([p for _r, p in cands]) if cands else ()
        for root, path in ((r, p) for r, p in cands if p in written or p in there):
            hit = webbook.asked(path, now)
            if hit:
                _hits.append({"ip": ip, "url": url[:300], "status": status, "path": path, "root": root,
                              "written": hit[0], "user": hit[1], "risky": hit[2], "late": hit[3],
                              "at": now, "method": method, "log": log})
                break
            if status < 400 and path not in written:
                webbook.seen_before(path, root, now)
        else:
            if cands:
                webbook.is_quiet(norm, ok, since)
    with _lock:
        _traffic["n"] = _traffic["n"] + 1 if now - _traffic["t0"] <= 60 else 1
        if now - _traffic["t0"] > 60:
            _traffic["t0"] = now
        w = _ips.get(ip)
        if w is None or now - w["t0"] > 60:
            if w is None and len(_ips) >= IPS_MAX:
                _ips.popitem(last=False)
            keep = (w or {}).get("attacks") or {}
            w = _ips[ip] = {"t0": now, "n404": 0, "n": 0, "attacks": keep, "share": 0.0}   # la cuota, por minuto
            _ips.move_to_end(ip)
        w["n"] = w.get("n", 0) + 1
        if _traffic["n"] >= PROXY_MIN_LINES:
            w["share"] = max(w.get("share", 0.0), w["n"] / _traffic["n"])
        if status == 404:
            w["n404"] += 1
            w["peak404"] = max(w.get("peak404", 0), w["n404"])
        if _SUSPECT.search(url):   # una expresión sobre la línea cruda: casi ninguna petición pasa de aquí
            text = _decode(url)
            for name, rx in ATTACK_PATTERNS:
                if rx.search(text):
                    w["attacks"][name] = w["attacks"].get(name, 0) + 1
                    w.setdefault("example", url[:160])
        if ua and SCANNER_UA.search(ua):
            w["attacks"]["scanner"] = w["attacks"].get("scanner", 0) + 1
            w.setdefault("ua", ua[:120])


_roots_cache = memo.Memo(ttl=300.0, retry=5.0, retry_max=120.0, size=1, stale=True)   # las raíces web


def _roots(now: float | None = None) -> list[str]:
    """Las raíces web, renovadas cada 5 min; si al renovarlas no se pueden leer, siguen las de antes y se reintenta
    al poco (nunca «ninguna» por un fallo)."""
    return list(_roots_cache.get(None, webroots.roots, []) or [])


# ── fanotify: lo que el servidor web escribe ─────────────────────────────────
def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    if hasattr(libc, "name_to_handle_at"):
        libc.name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p,
                                           ctypes.POINTER(ctypes.c_int), ctypes.c_int]
    return libc


def _web_dirs() -> dict[str, str | None]:
    """{directorio: «dispositivo:inodo»} de las raíces web, según el último barrido (None: cambió hace un momento)."""
    out: dict[str, str | None] = {}
    for root, s in webroots.state().items():
        dirs = sorted((s.get("dirs") or {}).items(), key=lambda x: _DEEP.search(x[0]) is not None)   # las dependencias, al final
        for d, sig in dirs[:MARKS_EACH]:
            out[d] = ":".join(sig.split(":", 2)[:2]) if isinstance(sig, str) else None
        out.setdefault(root, None)
        if len(out) >= MARKS_MAX:
            break
    return out


def _handle_of(d: str, libc) -> bytes | None:
    """El identificador con el que el núcleo nombra ese directorio en sus avisos."""
    buf, mount = ctypes.create_string_buffer(8 + 128), ctypes.c_int()
    struct.pack_into("=I", buf, 0, 128)
    try:
        if libc.name_to_handle_at(AT_FDCWD, os.fsencode(d), buf, ctypes.byref(mount), 0) != 0:
            return None
    except AttributeError:
        return None
    return buf.raw[:8 + struct.unpack_from("=I", buf, 0)[0]]


def _root_of(d: str) -> str:
    """La raíz web de un directorio (la más larga; él mismo si no es de ninguna)."""
    return max((r for r in _roots() if d == r or d.startswith(r.rstrip("/") + "/")), key=len, default=d)


def _room(d: str, root: str) -> bool:
    """¿Cabe otra marca? En total, y en la parte de su raíz."""
    if d in _state["marked"]:
        return True
    return len(_state["marked"]) < MARKS_MAX and _state["each"].get(root, 0) < MARKS_EACH


def _mark(d: str, libc) -> bool:
    """Vigila un directorio: lo que se escribe en él y, si hay sitios con su propia cuenta, los directorios que aparecen."""
    root = _root_of(d)
    if not _room(d, root):
        return False
    try:
        st = os.lstat(d)
    except OSError:
        return False
    flags = FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR
    if libc.fanotify_mark(_state["fd"], flags, FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD, AT_FDCWD, os.fsencode(d)) != 0:
        return False
    if d not in _state["marked"]:
        _state["each"][root] = _state["each"].get(root, 0) + 1
    _state["marked"][d] = f"{st.st_dev}:{st.st_ino}"
    _forget(d)
    if _state["dirfd"] >= 0 and webworkers.tracking() and (key := _handle_of(d, libc)):
        if libc.fanotify_mark(_state["dirfd"], flags, FAN_CREATE | FAN_MOVED_TO | FAN_ONDIR, AT_FDCWD, os.fsencode(d)) == 0:
            _state["followed"][d] = key
            _by_handle.setdefault(key, set()).add(d)
    return True


def mark_new(libc=None) -> int:
    """Marca los directorios de las raíces web que aún no lo estén (los nuevos los encuentra webroots en su barrido)."""
    fd = _state["fd"]
    if fd < 0:
        return 0
    libc = libc or _libc()
    n = 0
    now, follow = _web_dirs(), _state["dirfd"] >= 0 and webworkers.tracking() and not _state.get("nofollow")
    for d in [d for d in list(_state["marked"]) if d not in now and not os.path.isdir(d)]:
        _state["marked"].pop(d, None)
        _forget(d)
    _state["each"] = collections.Counter(map(_root_of, _state["marked"]))
    for d, ino in now.items():
        have = _state["marked"].get(d)
        if have is not None and ino in (None, have) and (not follow or d in _state["followed"]) \
                and fanfd.held(libc, fd, FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR, d):   # no, si su disco se desmontó
            continue
        n += _mark(d, libc)
    if follow and now and not _state["followed"]:
        _state["nofollow"] = True   # ni uno (el sistema de ficheros no da identificadores): no se intenta en cada barrido
    return n


def _forget(d: str) -> None:
    key = _state["followed"].pop(d, None)
    if key is not None and (same := _by_handle.get(key)):
        same.discard(d)
        if not same:
            _by_handle.pop(key, None)


def _new_dir(d: str, pid: int, libc, came: bool = False) -> None:
    """Un directorio que acaba de aparecer en una raíz web: se vigila desde ya, con los de dentro. Si llegó hecho (`came`: un
    despliegue que lo prepara fuera y lo cambia de sitio), lo que trae es de quien lo trajo, tenga lo que tenga
    (webworkers.arrived). Si se creó ahí (un `git clone`, un `rsync`), lo que ya haya dentro es de quien lo creó."""
    who, todo = webworkers.writer(pid), [d]
    try:
        came = came and webworkers.arrived(os.lstat(d), who, pid)
    except OSError:
        return
    left, marks = (LOOK_NOW_MAX if came else INSIDE_MAX), MARK_NOW_MAX
    while todo and left > 0 and marks > 0:
        d = todo.pop()
        marks -= 1
        if not _mark(d, libc):
            webworkers.missed()   # lo que se escriba ahí no se verá hasta el barrido
            continue
        try:
            with os.scandir(d) as it:
                for e in it:
                    left -= 1
                    if left <= 0:
                        break
                    if e.is_dir(follow_symlinks=False):
                        todo.append(e.path)
                    elif not came and e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        if webworkers.writer_of(st) != "web":
                            webworkers.note(st, who, pid, webroots.SCRIPT_EXT.search(e.name) is not None)
        except OSError:
            continue
    if todo or left <= 0:   # no se miró entero: lo que no tenga autor se dirá
        webworkers.missed()


def _overflowed() -> None:
    _state["overflow"] += 1
    webworkers.missed()


def _dir_events(data: bytes, libc) -> int:
    """Los avisos del grupo de directorios: cuántos aparecieron."""
    from arx.modules import ransomware
    n = 0
    for mask, pid, key, name in ransomware.parse_fid(data):
        if mask & FAN_Q_OVERFLOW:
            _overflowed()
        if not (mask & FAN_ONDIR and mask & (FAN_CREATE | FAN_MOVED_TO) and key and name):
            continue
        for parent in list(_by_handle.get(key[8:], ())):   # el identificador, sin el del sistema de ficheros
            d = os.path.join(parent, os.fsdecode(name))
            if os.path.isdir(d) and not os.path.islink(d):
                _new_dir(d, pid, libc, came=bool(mask & FAN_MOVED_TO))
                n += 1
    return n


def _writer(pid: int) -> tuple[int | None, str | None]:
    """(uid del sistema de ficheros, programa) de quien escribió, si sigue vivo."""
    uid = None
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[4])
                    break
    except (OSError, ValueError, IndexError):
        pass
    try:
        exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        exe = None
    return uid, exe


def handle(fd: int, pid: int, roots: list[str], web_uids: set[int], now: float | None = None,
           path: str | None = None) -> dict | None:
    """Un aviso de fanotify (su descriptor lo cierra quien llama): el evento si es un script de una raíz web escrito por
    el servidor web: con una de sus cuentas propias (`web_uids`) o desde uno de sus trabajadores. También si le puso una
    firma de webshell otro programa y es de la cuenta de un sitio (`who`). La ruta, la del propio descriptor (no la que se
    pudiera pasar después por un cambio de nombre)."""
    now = time.time() if now is None else now
    if path is None:
        try:
            path = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            return None
    script, sites = webroots.SCRIPT_EXT.search(path) is not None, webworkers.site_uids() - set(web_uids)
    root = next((r for r in roots if path.startswith(r.rstrip("/") + "/")), None)
    if root is None:
        return None
    code = webapps.code(path)      # lo que ejecuta una aplicación de Node, Python, Ruby o Java
    page = script or code or webpages.PAGE_EXT.search(path) is not None
    if not page and not sites:
        return None
    try:
        st = os.fstat(fd)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    who = webworkers.writer(pid) if script else webworkers.writer_soon(pid)
    at = time.monotonic_ns()
    webworkers.note(st, who, pid, script)   # también lo que aún no se llama script: un cambio de nombre lo convierte en uno
    if not page:
        return None
    uid, exe = _writer(pid)
    webpages.note(root, path, st, who, uid, exe, pid, at, now, web_uids, code)
    if not script:
        if code:
            webbook.wrote(path, root, who, uid, exe, now)
        return None
    webbook.wrote(path, root, "web" if uid in web_uids and who is None else who, uid, exe, now)
    if uid is None:
        uid = st.st_uid   # ya terminó: el dueño del fichero (lo que crea el servidor web es suyo)
    by_web = uid in web_uids or who == "web"
    later = who is None and not by_web and webworkers.tracking()   # aún no se sabe de quién era: lo dirá el barrido
    if not by_web and not later and not (who == "other" and st.st_uid in sites):
        webroots.forget(path)   # quien lo gestiona lo dejó así: si la firma vuelve a aparecer, es noticia
        return None
    try:
        data = os.pread(fd, webroots.READ_MAX, 0)
    except OSError:
        data = b""
    lines = webroots.signed_lines(path, data, root)
    if not lines:
        webroots.forget(path)
        if not by_web and not later:
            return None
    ev = {"path": path, "root": root, "uid": uid, "exe": exe, "pid": pid, "signature": bool(lines), "at": now,
          "size": st.st_size, "lines": lines, **({} if by_web else {"who": who or "unknown", "site": st.st_uid in sites})}
    if later:
        _doubt.append((ev, pid, at))
        return None
    _events.append(ev)
    return ev


def _settled() -> list[dict]:
    """Los avisos que esperaban a saber de quién era el proceso: los del servidor web y, con firma en un script de la cuenta
    de un sitio, los de otro programa suyo y los que se quedan sin autor."""
    out = []
    for _ in range(len(_doubt)):
        ev, pid, at = _doubt.popleft()
        who = webworkers.who_was(pid, at)
        if who is None and time.monotonic_ns() - at < DOUBT_NS:
            _doubt.append((ev, pid, at))
        elif who == "web":
            out.append({k: v for k, v in ev.items() if k != "who"})
        elif who == "session":
            webroots.forget(ev["path"])
        elif ev["signature"] and ev.get("site"):
            out.append({**ev, "who": who or "unknown"})
    return out


def _listen(fd: int, libc) -> None:
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    dirfd = _state["dirfd"]
    if dirfd >= 0:
        poller.register(dirfd, select.POLLIN)
    while _state["fd"] == fd:
        try:
            ready = poller.poll(1000)
        except OSError:
            continue
        if any(f == dirfd for f, _ev in ready):   # primero: lo que se escriba en uno nuevo se ve si ya está vigilado
            try:
                _dir_events(os.read(dirfd, 64 * 1024), libc)
            except BlockingIOError:
                pass
            except Exception:  # noqa: BLE001 - un aviso raro no para la escucha
                _state["errors"] += 1
        if not any(f == fd for f, _ev in ready):
            continue
        try:
            data, _emptied = fanfd.read(fd, events=fanfd.NOTICES)
        except BlockingIOError:
            continue
        except OSError:
            _state["errors"] += 1
            time.sleep(0.5)
            continue
        roots = _roots()
        web = webroots.named_uids()
        off = 0
        while off + _EVENT.size <= len(data):
            length, version, _r, mlen, mask, efd, pid = _EVENT.unpack_from(data, off)
            if version != FANOTIFY_METADATA_VERSION or mlen < _EVENT.size or length < mlen:
                break
            off += length
            if mask & FAN_Q_OVERFLOW:
                _overflowed()
            if efd < 0:
                continue
            try:
                handle(efd, pid, roots, web)
            except Exception:  # noqa: BLE001 - un aviso raro no para la escucha
                pass
            finally:
                try:
                    os.close(efd)
                except OSError:
                    pass


def start() -> bool:
    """Desde el guardián (root). False si no se puede (sin fanotify, un contenedor sin CAP_SYS_ADMIN)."""
    if _state["mode"] == "on":
        return True
    try:
        libc = _libc()
        flags = os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC   # O_NOFOLLOW no vale aquí: EINVAL
        fd = libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_MARKS, flags)
    except (OSError, AttributeError):
        _state["mode"] = "unavailable"
        return False
    if fd < 0:
        _state["mode"] = "unavailable"
        return False
    dirfd = libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_MARKS | FAN_REPORT_DFID_NAME,
                               os.O_RDONLY | os.O_CLOEXEC)   # núcleo ≥ 5.9; sin él, los directorios nuevos, en el barrido
    _state.update(fd=fd, dirfd=dirfd, mode="on", marked={}, each={}, followed={}, nofollow=False)
    _by_handle.clear()
    webworkers.refresh()   # quién sirve la web, antes del primer aviso
    mark_new(libc)
    threading.Thread(target=vitals.keep, args=(_listen, fd, libc), name="arx-webwrite", daemon=True).start()
    return True


# ── el barrido ───────────────────────────────────────────────────────────────
def _internal_ip(ip: str) -> bool:
    from arx.modules import authsvc, recon
    try:
        own = recon.local_ips()
    except Exception:  # noqa: BLE001
        own = set()
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.removeprefix("::ffff:"))
        if a.is_link_local:   # 169.254/16 (los metadatos de la nube) y fe80::/10: nunca se bloquean (S4)
            return True
        from arx.modules import imds   # ronda 3: los metadatos de Alibaba, de AWS por IPv6 y de Oracle C@C
        if str(a) in imds.ADDRS4 or str(a) in imds.ADDRS6:
            return True
    except ValueError:
        return True
    return authsvc._internal(ip, set(own))


def log_writable_by_web(path: str | None, uids=None) -> bool:
    """¿Puede escribir ese registro la cuenta del servidor web? (Debian/Ubuntu con nginx: www-data:adm 0640, el contexto
    de CVE-2016-1247). Entonces una línea falsa puede decir cualquier IP: de él no sale ningún bloqueo (S3)."""
    import grp
    import pwd
    if not path:
        return True   # sin saber de dónde, no se fía
    try:
        st = os.stat(path)
    except OSError:
        return True
    uids = webroots._web_uids() if uids is None else set(uids)
    if st.st_uid in uids or st.st_mode & 0o002:
        return True
    if st.st_mode & 0o020:
        gids = set()
        for uid in uids:
            try:
                pw = pwd.getpwuid(uid)
            except KeyError:
                continue
            gids.add(pw.pw_gid)
            gids |= {g.gr_gid for g in grp.getgrall() if pw.pw_name in g.gr_mem}
        if st.st_gid in gids:
            return True
    return False


_CT_LINE = re.compile(r"\btcp\s+6\s+\d+\s+([A-Z_]+)\s+src=(\S+)\s+dst=\S+\s+sport=\d+\s+dport=(\d+)")
_DONE_STATES = frozenset({"ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT"})   # CLOSE no: un SYN falso al que la víctima responde con RST


def established(ip: str, conntrack: str = CONNTRACK, conns=None) -> int:
    """Conexiones TCP de esa IP a los puertos web que completaron el saludo (conntrack: estado tras ESTABLISHED, o
    [ASSURED]; con un SYN falsificado se queda en SYN_RECV). Ronda 3 (S-N6): un SYN ya no basta. Sin conntrack, las del
    propio núcleo en /proc/net/tcp (ESTABLISHED o después)."""
    from arx.modules import webports
    want, web = ip.removeprefix("::ffff:"), webports.ports()
    n = 0
    try:
        with open(conntrack, encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if want not in line:
                    continue
                m = _CT_LINE.search(line)
                if m and m.group(2).removeprefix("::ffff:") == want and int(m.group(3)) in web and \
                        (m.group(1) in _DONE_STATES or "[ASSURED]" in line):
                    n += 1
        return n
    except OSError:
        pass
    # 0.1.2 · lim-red (L2-8): sin /proc/net/nf_conntrack (CONFIG_NF_CONNTRACK_PROCFS apagado), el mismo dato por
    # ctnetlink; solo si eso tampoco se puede, los sockets del propio núcleo
    if conntrack == CONNTRACK and conns is None:
        from arx.modules import ctdump
        flows = ctdump._dump_netlink() if hasattr(os, "geteuid") and os.geteuid() == 0 else None
        if flows:
            return sum(1 for f in flows if f.get("proto") == "tcp" and str(f.get("src")).removeprefix("::ffff:") == want
                       and f.get("dport") in web and (f.get("state") in _DONE_STATES or f.get("assured")))
    if conns is None:
        from arx.modules import recon
        try:
            conns = recon.collect_connections()
        except Exception:  # noqa: BLE001
            conns = []
    return sum(1 for c in conns if str(c.get("remote_ip") or "").removeprefix("::ffff:") == want
               and c.get("local_port") in web and str(c.get("state")) in _DONE_STATES)


# Revisión, punto 8: con código en el proceso del servidor web (mod_php, lua, njs…) ese código escribe en el registro
# como el servidor: puede inventar líneas con la IP de quien quiera, también la de un visitante real conectado. El
# núcleo pone un PRESUPUESTO: cada petición que el registro atribuye a una IP necesitó al menos un segmento de datos de
# esa IP hacia la web. Sus conexiones vivas dicen cuántos recibieron (tcpi_data_segs_in, sock_diag); de las ya
# cerradas que conntrack recuerda se cuenta uno por conexión (lo prudente: así se bloquea de menos, nunca de más). Más
# peticiones en el registro de las que caben: lo que sobra lo escribió el código, no la red.
def kernel_budget(ip: str, socks=None, flows=None) -> int:
    from arx.modules import ctdump, flowwatch, webports
    want, web = ip.removeprefix("::ffff:"), webports.ports()
    if socks is None:
        socks = flowwatch.dump_tcp(timeout=2.0) or []
    live, n = set(), 0
    for s in socks:
        if str(s.get("dst") or "").removeprefix("::ffff:") == want and s.get("sport") in web:
            n += max(1, int(s.get("data_segs_in") or 0))
            live.add((s.get("dport"), s.get("sport")))
    if flows is None:
        flows = ctdump.flows(limit=50000)
    for f in flows or ():
        if f.get("proto") == "tcp" and str(f.get("src") or "").removeprefix("::ffff:") == want and \
                f.get("dport") in web and (f.get("sport"), f.get("dport")) not in live and \
                (f.get("state") in _DONE_STATES or f.get("assured")):
            n += 1
    return n


def kernel_saw(ip: str, need: int = SEEN_TRUSTED_LOG, conntrack: str = CONNTRACK, conns=None) -> bool:
    """¿Vio el núcleo a esa IP hablar de verdad con la web (≥ `need` conexiones establecidas)? Lo que no, lo puso
    alguien en el registro (S3)."""
    return established(ip, conntrack, conns) >= need


_proxies: dict = {"at": 0.0, "nets": []}
_REAL_IP = re.compile(r"^\s*(?:set_real_ip_from|RemoteIPTrustedProxy|RemoteIPInternalProxy|RemoteIPTrustedProxyList)"
                      r"\s+([^;#\n]+)", re.I | re.M)


def trusted_proxies(now: float | None = None, files=None) -> list:
    """Los proxies que el servidor web tiene configurados como de confianza (nginx `set_real_ip_from`, Apache
    `RemoteIPTrustedProxy`/`RemoteIPInternalProxy`) y los de `web.trusted_proxies` en la configuración de Arx. Ronda 3:
    la exención de proxy solo vale para estos y para los rangos de CDN conocidos. Cada 10 min."""
    import glob
    import ipaddress
    now = time.time() if now is None else now
    if files is None and now - _proxies["at"] < 600 and _proxies["at"]:
        return _proxies["nets"]
    nets = []
    if files is None:
        files = []
        for pat in ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*",
                    "/etc/apache2/apache2.conf", "/etc/apache2/conf-enabled/*", "/etc/apache2/sites-enabled/*",
                    "/etc/apache2/mods-enabled/*.conf", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf"):
            files += glob.glob(pat)[:200]
        try:
            from arx import config
            nets += [str(x) for x in ((config.load_config().get("web") or {}).get("trusted_proxies") or [])]
        except Exception:  # noqa: BLE001
            pass
    for path in files[:400]:
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read(1 << 20)
        except OSError:
            continue
        for m in _REAL_IP.finditer(text):
            nets += m.group(1).split()
    out = []
    for n in nets:
        try:
            out.append(ipaddress.ip_network(n.strip(), strict=False))
        except ValueError:
            continue
    _proxies.update(at=now, nets=out)
    return out


def trusted_proxy(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.removeprefix("::ffff:"))
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in trusted_proxies())


def block_reason(ip: str, log: str | None, status: int | None = 200, share: float = 0.0, saw=None,
                 claimed: int = 1, budget=None) -> str | None:
    """Por qué NO se puede bloquear la IP que dice una línea del registro web (None: se puede). Lo usan webrce y la
    fuerza bruta 401 de authsvc. `claimed`: cuántas peticiones de esa IP dice el registro (las que se juzgan)."""
    from arx.modules import cdn
    if _internal_ip(ip):
        return "internal"
    if status is not None and not 200 <= int(status) < 300:
        return "not 2xx"
    if cdn.is_cdn(ip):
        return "cdn"
    if trusted_proxy(ip):
        return "proxy"
    # 0.1.2 · lim-red (L2-3): quién escribió de verdad el tramo del registro, según el núcleo (fanotify). Si escribió
    # alguien que no es root ni el servidor web, ninguna línea de ese tramo bloquea a nadie
    from arx.modules import weblog
    if weblog.trusted(log) is False:
        return "another process wrote into the log"
    # ronda 3 (S-N2): con el log escribible por la cuenta web (nginx en Debian, Ubuntu y RHEL tras logrotate) ya no se
    # renuncia a bloquear: se exige más al núcleo (conexiones TCP establecidas de esa IP a la web)
    need = SEEN_WEB_LOG if forgeable_log(log) else SEEN_TRUSTED_LOG
    if not (saw(ip) if saw else kernel_saw(ip, need)):
        return "not seen by the kernel"
    # revisión, punto 8: con código en el propio servidor, y (rev-caza-012d, W1) con algo sin atribuir en el tramo (un
    # proceso que salió antes de verlo, avisos perdidos), lo que dice el registro no pasa de lo que el núcleo vio
    if (weblog.inprocess() or weblog.doubtful(log)) and \
            (budget(ip) if budget else kernel_budget(ip)) < max(1, int(claimed or 1)):
        return "more requests in the log than the kernel saw from that address"
    return None


def inprocess_findings(now: float, told: dict) -> list[dict]:
    """Revisión, punto 8: el servidor web ejecuta código en su propio proceso. Lo que Arx no puede separar se dice una
    vez al día, con la salida de raíz: el código en su propio proceso (PHP-FPM), y entonces cada línea tiene autor."""
    from arx.i18n import tr
    from arx.modules import weblog
    last = _state.get("inproc_told")
    if not weblog.inprocess() or (last is not None and now - last < 86400):
        return []
    _state["inproc_told"] = now
    what = ", ".join((weblog._state.get("inproc") or (0, False, []))[2][:3]) or "?"
    return [{"sev": "low", "kind": "web_inprocess_code", "set": "web_inprocess_code", "item": what,
             "detail": tr("the web server runs code inside its own process ({what}): that code can write lines in its "
                          "access log as the server does", what=what),
             "why": tr("blocks that come from that log are limited (60 min, never a known login origin, never more "
                       "requests than the kernel saw from the address). With PHP-FPM (Apache: proxy_fcgi) the code runs "
                       "in its own process and Arx knows who writes each line. If it stays like this: arx accept"),
             "target": {"modules": what}, "fp_key": f"web_inprocess_code|{what}"}]


def _quiet_inprocess(now: float, told: dict) -> list[dict]:
    try:
        return inprocess_findings(now, told)
    except Exception:  # noqa: BLE001
        return []


def forgeable_log(path: str | None) -> bool:
    """0.1.2 · lim-red (L2-3): ¿puede una línea de este registro estar inventada por alguien que no es el servidor web?
    No, si el núcleo vigila quién lo escribe y en este tramo solo escribieron root o el servidor (weblog), salvo que el
    servidor ejecute código en su propio proceso (mod_php, lua, njs: se trata como escribible).
    Sin esa vigilancia, lo de antes: si la cuenta web puede escribirlo. Con True, un bloqueo que sale de él es de 60 min
    fijos, sin reincidencia, sin red y nunca contra un origen de inicio de sesión conocido."""
    from arx.modules import weblog
    if weblog.inprocess():
        return True
    t = weblog.trusted(path)
    if t is True and not weblog.doubtful(path):   # rev-caza-012d (W1): lo sin atribuir, en el régimen limitado
        return False
    return t is not None or log_writable_by_web(path)


def proxy_like(ip: str) -> bool:
    """Una IP que trae una parte grande del tráfico de este minuto: se dice en el aviso, no exime (ronda 3)."""
    return (_ips.get(ip) or {}).get("share", 0.0) >= PROXY_SHARE


def _user_of(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return None


def _news(ev: dict) -> bool:
    """¿Alguna línea con firma que ese script no llevaba? Si ya se quitó, no queda apuntada: volver a ponerla es noticia."""
    new = webroots.news(ev["path"], ev["root"], ev.get("lines") or ())
    if not webroots.signed_at(ev["path"], ev["root"]):
        webroots.forget(ev["path"])
    return new


def one_per_script(findings: list[dict]) -> list[dict]:
    """El mismo script, visto al escribirse (`sweep`) y en el recorrido de las raíces (webroots.scan), es una cosa: una
    respuesta, un registro y una acción del cupo de su cuenta. Queda el más grave y, a igual, el que dice quién lo escribió."""
    from arx.notify import SEV_RANK

    def order(f: dict) -> tuple:
        return SEV_RANK.get(f["sev"], 9), not f["target"].get("writer")
    best: dict[str, dict] = {}
    for f in findings:
        if f.get("kind") in ("webshell_file", "web_script_modified") and (k := f.get("fp_key")):
            if k not in best or order(f) < order(best[k]):
                best[k] = f
    return [f for f in findings if best.get(f.get("fp_key") or "", f) is f]


def sweep(learning: bool, sets: dict, now: float | None = None) -> list[dict]:
    from arx.i18n import tr
    now = time.time() if now is None else now
    if _state["mode"] == "on":
        try:
            mark_new()
        except Exception:  # noqa: BLE001
            pass
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    out: list[dict] = []
    # lo que escribió el servidor web
    evs = _settled()
    while _events:
        evs.append(_events.popleft())
    plain: dict[str, list[dict]] = {}
    for ev in evs:
        user = _user_of(ev["uid"])
        rel = ev["path"][len(ev["root"]):]
        existed = webroots.known(ev["path"])
        if ev.get("who"):   # no fue el servidor web; uno nuevo lo dice el barrido de las raíces
            if existed and _news(ev):
                out.append(webroots._unseen(ev["path"], ev["root"], ev["who"], changed=True))
            continue
        existed = existed and fresh(ev["path"], now) is None
        if not ev["signature"] and webapps.unpacked(ev["path"], ev["root"]):
            continue   # el servidor de aplicaciones extrajo el .war que alguien desplegó
        if not existed:   # nuevo: si alguien lo llama por HTTP en 24 h, es un webshell en uso
            note_fresh(ev["path"], user, now, risky=ev["signature"])   # sin firma de webshell no se actúa (S5)
        if ev["signature"]:
            _news(ev)
            more = {"user": user, "writer": ev.get("exe"), "pid": ev.get("pid")}
            out.append(webroots.injected(ev["path"], ev["root"], ev["uid"], **more) if existed else {
                "sev": "crit", "kind": "webshell_file",
                "detail": tr("the web server wrote a new script in {root}: {path}", root=ev["root"], path=ev["path"]),
                "why": tr("it carries the signature of a webshell (code that runs what the request sends)"),
                "target": {"path": ev["path"], "root": ev["root"], "signature": True, **more},
                "fp_key": f"webshell_file|{ev['path']}"})
            continue
        if existed and not webroots.CACHE_DIRS.search(rel) and not webroots.CONFIG_NAMES.search(ev["path"]):
            plain.setdefault(ev["root"], []).append(ev)   # ronda 3: un .htaccess reescrito sin nada peligroso, nada
    for root, items in plain.items():
        paths = sorted({e["path"] for e in items})
        user = _user_of(items[0]["uid"])
        if len(paths) >= BULK_REWRITE:
            key = f"bulk|{root}"
            if key in told:
                continue
            told[key] = now
            out.append({
                "sev": "low", "kind": "web_script_modified",
                "detail": tr("the web server rewrote {n} scripts of {root} (an update from the panel?)", n=len(paths),
                             root=root),
                "why": tr("a CMS that updates itself does this; none of them carries a webshell signature"),
                "target": {"root": root, "count": len(paths), "sample": paths[:5], "user": user},
                "fp_key": f"web_script_modified|bulk|{root}|{int(now // BULK_WINDOW_S)}"})
            continue
        for p in paths:
            out.append({
                "sev": "med", "kind": "web_script_modified", "set": "web_script_modified", "item": p,
                "detail": tr("the web server rewrote an existing script: {path}", path=fsname.shown(p)),
                "why": tr("code injected into a page of the site runs with every visit and leaves no new file; a "
                          "plugin updated from the panel looks the same. If it was an update: arx accept"),
                "target": {"path": p, "root": root, "signature": False, "user": user},
                "fp_key": f"web_script_modified|{p}"})
    out += [f for f in _quiet_inprocess(now, told) if f["item"] not in set(sets.get(f["set"]) or ())]
    # un webshell recién escrito, ya llamado por HTTP
    accepted = set(sets.get("webshell_invoked") or ())
    while _hits:
        h = _hits.popleft()
        key = f"invoked|{h['path']}"
        if key in told or h["path"] in accepted:
            continue
        told[key] = now
        risky = h.get("risky", True)
        why_not = block_reason(h["ip"], h.get("log"), h.get("status")) if risky else "no signature"
        internal = why_not is not None
        late = bool(h.get("late"))
        days = max(1, int((h["at"] - h["written"]) // 86400))
        busy = proxy_like(h["ip"])
        out.append({
            # sin firma y fuera de las subidas puede ser un plugin recién instalado desde el panel: alto, sin actuar
            # y la primera petición a uno sin firma de hace días, medio
            "sev": "crit" if risky else "med" if late else "high", "kind": "webshell_invoked",
            "detail": tr("{ip} called {url} ({status}): the first request for a script the web server itself wrote {d} "
                         "days ago", ip=h["ip"], url=h["url"], status=h["status"], d=days) if late else
            tr("{ip} called {url} ({status}): a script the web server itself wrote {m} min ago", ip=h["ip"],
               url=h["url"], status=h["status"], m=max(0, int((h["at"] - h["written"]) // 60))),
            "why": (tr("a page that the web server wrote and someone then calls is a webshell being used: code chosen by "
                       "the caller runs inside the server") if risky else
                    tr("a script the web server wrote and someone then calls: a web shell in use, or a plugin just "
                       "installed from the panel (it carries no webshell signature): look at it")) +
            (" · " + tr("the caller is not blocked ({why}): only a 2xx answer from an address that really "
                        "connected to the web (conntrack), never a CDN or a configured proxy, is trusted for that",
                        why=why_not)
             if internal and risky else "") +
            (" · " + tr("that address brings a large share of the traffic: if it is a proxy of yours, add it to "
                        "web.trusted_proxies") if busy and not internal else ""),
            "target": {"path": h["path"], "root": h["root"], "url": h["url"], "user": h.get("user"),
                       "status": h.get("status"),
                       **({"ip": h["ip"]} if not internal else {"via": h["ip"], "not_blocked": why_not}),
                       **({"web_log": True} if not internal and forgeable_log(h.get("log")) else {})},
            **({} if risky else {"set": "webshell_invoked", "item": h["path"]}),   # un plugin tuyo: arx accept
            "fp_key": f"webshell_invoked|{h['path']}"})
    # ráfagas de 404 y patrones de ataque, por IP
    with _lock:
        snap = [(ip, dict(w, attacks=dict(w.get("attacks") or {}))) for ip, w in _ips.items()]
        for ip, w in _ips.items():
            w["attacks"] = {}
            w.pop("example", None)
            w.pop("ua", None)
    from arx.modules import cdn
    for ip, w in snap:
        if w.get("peak404", 0) >= BURST_404 and f"scan|{ip}" not in told and not cdn.is_cdn(ip) and \
                not trusted_proxy(ip):   # ronda 3 (O9): ni una CDN ni un proxy configurado
            told[f"scan|{ip}"] = now
            out.append({
                "sev": "med", "kind": "web_scan",
                "detail": tr("{ip} got {n} 'not found' answers in a minute from the web server", ip=ip,
                             n=w["peak404"]),
                "why": tr("looking for files that do not exist, by the hundred, is a scanner mapping the site"),
                "target": {"ip": ip, "count": w["peak404"]}, "fp_key": f"web_scan|{ip}"})
        if w["attacks"] and f"attack|{ip}" not in told:
            told[f"attack|{ip}"] = now
            kinds = sorted(w["attacks"])
            out.append({
                "sev": "low", "kind": "web_attack",
                "detail": tr("{ip} sent attack requests to the web server ({kinds}): {example}", ip=ip,
                             kinds=", ".join(kinds), example=w.get("example") or w.get("ua") or ""),
                "why": tr("Log4Shell probes, directory traversal, SQL injection or a scanner's own name: logged for "
                          "this address's story; the web server's answer decides whether it worked"),
                "target": {"ip": ip, "patterns": kinds}, "fp_key": f"web_attack|{ip}"})
    webbook.check(now)
    webbook.flush(now)
    return out


def status() -> dict:
    return {"mode": _state["mode"], "marked": len(_state["marked"]), "overflow": _state["overflow"],
            "fresh": len(_fresh)}

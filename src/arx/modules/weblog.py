"""Arx · weblog — quién escribió de verdad cada tramo del registro de acceso web (0.1.2 · lim-red, L2-3).

nginx reabre sus registros y, si el dueño no es el usuario de sus workers, hace `chown` (ngx_reopen_files): el registro
de acceso ES escribible por www-data por diseño. Un webshell que corre como www-data podía escribir líneas con la IP
de un visitante conectado (`/proc/net/tcp`, legible por cualquiera, le da la IP y el puerto) y hacer que Arx lo
bloqueara. Ninguna IP ni puerto dentro de la línea prueba nada: lo que la escribió, sí, y eso lo dice el núcleo.

Un grupo fanotify de notificación con una marca por fichero de registro (`FAN_MODIFY | FAN_CLOSE_WRITE`): cada aviso
lleva el pid del proceso que escribió (los avisos solo se fusionan si son del mismo pid y del mismo fichero:
`fanotify_should_merge`, así que los workers del servidor no llenan la cola). No hay hilo: se drena al leer las líneas
y al decidir un bloqueo. Escritor de confianza:
  · root (logrotate, el administrador; root ya puede todo);
  · el propio servidor web por identidad: su ejecutable de sistema (no escribible por su cuenta), en el MISMO cgroup que
    el proceso que escucha en un puerto web. Un nginx lanzado por un webshell con una configuración suya (un
    `log_format` con texto fijo escribe la línea que quiera) vive en el cgroup de php-fpm, no en el del servidor.
Cualquier otro que escriba en el registro: aviso alto `web_log_forged` (una señal de la historia de esa cuenta: forjar
registros, T1685) y NINGUNA línea de ese tramo bloquea a nadie. Cola desbordada o pid ilegible: tramo sin confianza.

Imposible de verdad (dicho en el diseño): con código en el MISMO proceso que escribe el registro (mod_php, mod_perl,
mod_wsgi embebido, lua o njs en nginx), el pid, el descriptor, la cuenta y el cgroup son los del servidor, y la única
observación independiente, el flujo TCP cifrado, tiene metadatos que el atacante también ve (`ss -ti`). Se detecta
(`inprocess`) y su registro se trata como escribible por la web (bloqueo de 60 min fijos, sin reincidencia ni red,
nunca un origen de inicio de sesión conocido, dos conexiones establecidas en conntrack).
"""
from __future__ import annotations

import os
import re
import threading
import time

WEB_SERVERS = re.compile(r"^(?:nginx|openresty|angie|freenginx|apache2|httpd|httpd-worker|httpd-event|lighttpd|caddy|"
                         r"lshttpd|litespeed|openlitespeed|h2o|traefik|envoy|haproxy)$")
SYSTEM_DIRS = ("/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/local/sbin/", "/usr/local/bin/",
               "/usr/local/openresty/", "/usr/local/lsws/", "/opt/")
INPROCESS = re.compile(r"(?:libphp[0-9.]*\.so|mod_php[0-9]*\.so|mod_perl\.so|mod_wsgi[^/]*\.so|mod_lua\.so|"
                       r"mod_python\.so|ngx_http_lua_module\.so|ngx_http_js_module\.so|ngx_stream_js_module\.so|"
                       r"ngx_http_perl_module\.so|libluajit[^/]*\.so|mod_ruby\.so|mod_passenger\.so)")
WEB_PORTS = (80, 443, 8080, 8443)
FAN_MODIFY, FAN_CLOSE_WRITE, FAN_Q_OVERFLOW = 0x2, 0x8, 0x4000
FAN_MARK_ADD, FAN_MARK_DONT_FOLLOW = 0x1, 0x4
SETTLE_S = 0.3          # lo escrito justo antes de leer: su aviso ya está en la cola tras esto
FOREIGN_KEEP_S = 3600
MARKS_MAX = 256
TELL_EVERY_S = 3600

_lock = threading.Lock()
_state = {"mode": "off", "fd": -1, "marked": {}, "overflow": 0, "told": {}, "inproc": (0.0, False, [])}
_reads: dict[str, list[float]] = {}     # registro → [lectura anterior, última lectura]
_foreign: dict[str, list[float]] = {}   # registro → cuándo escribió alguien que no es de confianza
_pending: list[dict] = []               # los avisos que aún no ha recogido el barrido
_trusted_pids: dict[int, float] = {}    # pid de confianza ya visto → cuándo


# ── el grupo y sus marcas ────────────────────────────────────────────────────
def start(libc=None) -> bool:
    if _state["mode"] == "on":
        return True
    from arx.modules import webrce
    try:
        libc = libc or webrce._libc()
        flags = os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC
        fd = libc.fanotify_init(webrce.FAN_CLASS_NOTIF | webrce.FAN_CLOEXEC | webrce.FAN_NONBLOCK, flags)
    except (OSError, AttributeError):
        _state["mode"] = "unavailable"
        return False
    if fd < 0:
        _state["mode"] = "unavailable"
        return False
    _state.update(fd=fd, mode="on", marked={})
    return True


def watch(paths, libc=None) -> int:
    """Marca los registros que aún no lo estén (por inodo: tras logrotate, el fichero nuevo es otro)."""
    if _state["mode"] != "on":
        return 0
    from arx.modules import webrce
    libc = libc or webrce._libc()
    n = 0
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        ino = (st.st_dev, st.st_ino)
        if _state["marked"].get(path) == ino or len(_state["marked"]) >= MARKS_MAX:
            continue
        rc = libc.fanotify_mark(_state["fd"], FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW, FAN_MODIFY | FAN_CLOSE_WRITE,
                                webrce.AT_FDCWD, path.encode())
        if rc == 0:
            _state["marked"][path] = ino
            n += 1
    return n


def watched(path: str | None) -> bool:
    return bool(path) and _state["mode"] == "on" and path in _state["marked"]


# ── quién escribió ───────────────────────────────────────────────────────────
def _read(path: str, limit: int = 1 << 16) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _uid(pid: int, proc: str) -> int | None:
    for line in _read(f"{proc}/{pid}/status", 4096).splitlines():
        if line.startswith("Uid:"):
            try:
                return int(line.split()[2])   # el efectivo
            except (IndexError, ValueError):
                return None
    return None


def _cgroup(pid: int, proc: str) -> str | None:
    lines = _read(f"{proc}/{pid}/cgroup", 4096).splitlines()
    return lines[-1].split("::", 1)[-1].strip() if lines else None


def _listener_cgroups(proc: str = "/proc", owners=None) -> set[str]:
    """Los cgroups de los procesos que escuchan en un puerto web (el servidor de verdad)."""
    if owners is None:
        try:
            from arx.modules import recon
            owners = [p for p in recon.collect_ports() if str(p.get("local") or "").rsplit(":", 1)[-1].isdigit()
                      and int(str(p["local"]).rsplit(":", 1)[-1]) in WEB_PORTS]
        except Exception:  # noqa: BLE001
            owners = []
    out = set()
    for o in owners:
        pids = o.get("pids") or ([o["pid"]] if o.get("pid") else
                                 [int(x) for x in re.findall(r"pid=(\d+)", str(o.get("process") or ""))])
        for pid in pids:
            cg = _cgroup(int(pid), proc)
            if cg:
                out.add(cg)
    return out


def writer(pid: int, proc: str = "/proc", listeners=None, exe_stat=None) -> tuple[str, dict]:
    """(«trusted» | «foreign» | «unknown», datos del escritor)."""
    info: dict = {"pid": pid}
    if not isinstance(pid, int) or pid <= 0:
        return "unknown", info
    uid = _uid(pid, proc)
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        exe = None
    info.update(uid=uid, exe=exe, cgroup=_cgroup(pid, proc))
    if uid is None or exe is None:
        return "unknown", info   # ya no existe: no se sabe quién fue (no se fía el tramo)
    if uid == 0:
        return "trusted", info
    real = exe.removesuffix(" (deleted)")
    base = os.path.basename(real)
    if WEB_SERVERS.match(base) and real.startswith(SYSTEM_DIRS) and not exe.endswith(" (deleted)"):
        try:   # el fichero que corre de verdad (/proc/<pid>/exe), no lo que diga su ruta
            st = (exe_stat or os.stat)(f"{proc}/{pid}/exe")
            safe = st.st_uid == 0 and not st.st_mode & 0o022
        except OSError:
            safe = False
        cgs = _listener_cgroups(proc) if listeners is None else set(listeners)
        if safe and info["cgroup"] and info["cgroup"] in cgs:
            return "trusted", info
    return "foreign", info


def note_event(pid: int, path: str, now: float | None = None, proc: str = "/proc", listeners=None,
               exe_stat=None) -> str:
    """Un aviso de escritura en un registro. Devuelve el veredicto."""
    now = time.time() if now is None else now
    verdict, info = writer(pid, proc, listeners, exe_stat)
    if verdict == "trusted":
        _trusted_pids[pid] = now   # un worker que luego sale (una recarga de nginx) sigue siendo de fiar
        while len(_trusted_pids) > 512:
            _trusted_pids.pop(next(iter(_trusted_pids)))
    elif verdict == "unknown" and pid in _trusted_pids:
        return "trusted"
    if verdict != "trusted":
        with _lock:
            lst = _foreign.setdefault(path, [])
            lst.append(now)
            del lst[:-64]
        boxed = any(x in str(info.get("cgroup") or "") for x in ("/docker-", "containerd", "libpod-", "kubepods"))
        # «unknown»: salió antes de poder verlo (un `echo >>` dura un milisegundo). No es un worker del servidor, que
        # sigue vivo y ya se vio escribir: se avisa en medio, sin cuenta (no se puede atribuir)
        if (verdict == "foreign" and info.get("cgroup") and not boxed) or verdict == "unknown":
            key = f"{path}|{info.get('exe')}|{info.get('uid')}"
            if now - _state["told"].get(key, 0) >= TELL_EVERY_S:
                _state["told"][key] = now
                _pending.append({**info, "path": path, "at": now, "verdict": verdict})
    return verdict


def drain(now: float | None = None) -> int:
    """Lee la cola de fanotify (sin bloquear). Devuelve cuántos avisos."""
    from arx.modules import webrce
    fd = _state["fd"]
    if fd < 0:
        return 0
    now = time.time() if now is None else now
    n = 0
    while True:
        try:
            data = os.read(fd, 64 * 1024)
        except BlockingIOError:
            break
        except OSError:
            break
        if not data:
            break
        off = 0
        while off + webrce._EVENT.size <= len(data):
            length, version, _r, mlen, mask, efd, pid = webrce._EVENT.unpack_from(data, off)
            if version != webrce.FANOTIFY_METADATA_VERSION or mlen < webrce._EVENT.size or length < mlen:
                break
            off += length
            n += 1
            if mask & FAN_Q_OVERFLOW:
                _state["overflow"] += 1
                with _lock:
                    for p in list(_state["marked"]):
                        _foreign.setdefault(p, []).append(now)   # se perdieron avisos: nada de ese tramo se fía
                continue
            if efd < 0:
                continue
            try:
                path = os.readlink(f"/proc/self/fd/{efd}")
            except OSError:
                path = ""
            finally:
                try:
                    os.close(efd)
                except OSError:
                    pass
            for p, ino in list(_state["marked"].items()):
                if path == p or path.startswith(p + ".") or path.removesuffix(" (deleted)") == p:
                    note_event(pid, p, now)
                    break
    return n


# ── lo que preguntan authsvc y webrce ────────────────────────────────────────
def note_read(path: str, now: float | None = None) -> None:
    """authsvc va a leer las líneas nuevas de `path`: empieza un tramo."""
    now = time.time() if now is None else now
    with _lock:
        prev = _reads.get(path)
        _reads[path] = [prev[1] if prev else now - FOREIGN_KEEP_S, now]


def trusted(path: str | None, now: float | None = None, sleep=time.sleep) -> bool | None:
    """¿Lo escrito en el último tramo de `path` lo escribieron solo root o el servidor web? None si este registro no
    está vigilado (se sigue con las reglas de antes). Se drena DESPUÉS de leer, dejando SETTLE_S: un aviso se encola en
    la misma llamada `write` que deja los datos, así que lo que se leyó ya tiene su aviso."""
    if not watched(path):
        return None
    now = time.time() if now is None else now
    with _lock:
        span = _reads.get(path)
    if span is None:
        return None
    wait = span[1] + SETTLE_S - time.time()
    if wait > 0:
        sleep(min(wait, SETTLE_S))
    drain()
    with _lock:
        hits = [t for t in _foreign.get(path, []) if t >= span[0]]
        _foreign[path] = [t for t in _foreign.get(path, []) if now - t <= FOREIGN_KEEP_S]
    return not hits


def inprocess(proc: str = "/proc", now: float | None = None) -> bool:
    """¿Ejecuta el servidor web código en su propio proceso (mod_php, lua, njs…)? Cada 10 min."""
    now = time.time() if now is None else now
    at, val, _found = _state["inproc"]
    if now - at < 600 and at:
        return val
    found = []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        pids = []
    for p in pids:
        try:
            base = os.path.basename(os.readlink(f"{proc}/{p}/exe").removesuffix(" (deleted)"))
        except OSError:
            continue
        if not WEB_SERVERS.match(base):
            continue
        m = INPROCESS.search(_read(f"{proc}/{p}/maps", 1 << 20))
        if m:
            found.append(m.group(0))
            break
    _state["inproc"] = (now, bool(found), found)
    return bool(found)


def findings(now: float | None = None) -> list[dict]:
    """Los avisos `web_log_forged` pendientes (lo llama el barrido)."""
    from arx.i18n import tr
    import pwd
    drain(now)
    out = []
    while _pending:
        e = _pending.pop(0)
        if e.get("verdict") == "unknown":
            out.append({
                "sev": "med", "kind": "web_log_forged",
                "detail": tr("a short-lived process (pid {pid}) wrote into the web server's access log {path} and "
                             "exited before it could be identified", pid=e.get("pid"), path=e["path"]),
                "why": tr("only the web server writes its access log; nothing from that part of the log is acted upon"),
                "target": {"path": e["path"], "pid": e.get("pid")},
                "fp_key": f"web_log_forged|{e['path']}|exited"})
            continue
        try:
            user = pwd.getpwuid(int(e.get("uid"))).pw_name
        except (KeyError, TypeError, ValueError):
            user = str(e.get("uid"))
        out.append({
            "sev": "high", "kind": "web_log_forged",
            "detail": tr("{exe} (pid {pid}, account {user}) wrote into the web server's access log {path}",
                         exe=e.get("exe") or "?", pid=e.get("pid"), user=user, path=e["path"]),
            "why": tr("only the web server writes its access log; someone else writing in it is making up lines (to "
                      "get a visitor blocked or to hide its own requests). Nothing from that part of the log is acted "
                      "upon"),
            "target": {"path": e["path"], "pid": e.get("pid"), "exe": e.get("exe"), "user": user, "uid": e.get("uid"),
                       "cgroup": e.get("cgroup")},
            "fp_key": f"web_log_forged|{e['path']}|{e.get('exe')}|{user}"})
    return out


def status() -> dict:
    return {"mode": _state["mode"], "marked": len(_state["marked"]), "overflow": _state["overflow"],
            "inprocess": _state["inproc"][1]}

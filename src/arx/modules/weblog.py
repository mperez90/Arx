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

Código en el MISMO proceso que escribe el registro (mod_php, mod_perl, mod_wsgi embebido, lua o njs en nginx): se
detecta (`inprocess`) y su registro se trata como escribible por la web (bloqueo de 60 min fijos, sin reincidencia ni red,
nunca un origen de inicio de sesión conocido, dos conexiones establecidas en conntrack).
"""
from __future__ import annotations

import collections
import os
import re
import threading
import time

from arx import runcmd
from arx.modules import fanfd, fusefence
from arx.textio import textlines

WEB_SERVERS = re.compile(r"^(?:nginx|openresty|angie|freenginx|apache2|httpd|httpd-worker|httpd-event|lighttpd|caddy|"
                         r"lshttpd|litespeed|openlitespeed|h2o|traefik|envoy|haproxy)$")
SYSTEM_DIRS = ("/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/local/sbin/", "/usr/local/bin/",
               "/usr/local/openresty/", "/usr/local/lsws/", "/opt/")
INPROCESS = re.compile(r"(?:libphp[0-9.]*\.so|mod_php[0-9]*\.so|mod_perl\.so|mod_wsgi[^/]*\.so|mod_lua\.so|"
                       r"mod_python\.so|ngx_http_lua_module\.so|ngx_http_js_module\.so|ngx_stream_js_module\.so|"
                       r"ngx_http_perl_module\.so|libluajit[^/]*\.so|mod_ruby\.so|mod_passenger\.so)")
FAN_MODIFY, FAN_CLOSE_WRITE, FAN_OPEN, FAN_Q_OVERFLOW = 0x2, 0x8, 0x20, 0x4000
FAN_CLOSE_NOWRITE = 0x10   # H13 (campo rc3): quien lo abrió solo para leer lo cierra así
FAN_EVENT_ON_CHILD = 0x08000000
FAN_MARK_ADD, FAN_MARK_DONT_FOLLOW, FAN_MARK_ONLYDIR = 0x1, 0x4, 0x8
FAN_REPORT_PIDFD = 0x80          # Linux 5.15+: el aviso trae un pidfd del que escribió (o que ya no existe)
FAN_EVENT_INFO_TYPE_PIDFD = 4
TRUSTED_MAX = 512
TRUSTED_SEEN_S = 120             # un escritor de confianza se recuerda como mucho esto desde que se le vio vivo
REUSE_RATE = 200_000             # pids por segundo que puede crear una cuenta, como mucho: lo que tarda en dar la vuelta
SUSTAINED_S = 1800               # escribir en el registro ajeno tanto tiempo: el aviso sube a crítico (N1)
EXEC_KEEP_S = 10.0               # cuánto se recuerda un exec (y su salida) para atribuir lo que escribió
EXEC_MAX = 4096
WRITE_ACCMODE = os.O_WRONLY | os.O_RDWR
SETTLE_S = 0.3          # lo escrito justo antes de leer: su aviso ya está en la cola tras esto
FOREIGN_KEEP_S = 3600
MARKS_MAX = 256
TELL_EVERY_S = 3600

_lock = threading.Lock()
_state = {"mode": "off", "fd": -1, "marked": {}, "dirs": {}, "overflow": 0, "told": {}, "inproc": (0.0, False, []),
          "verdicts": {}}
_reads: dict[str, list[float]] = {}     # registro → [lectura anterior, última lectura]
_foreign: dict[str, list[float]] = {}   # registro → cuándo escribió alguien que no es de confianza
_unattributed: dict[str, list[float]] = {}   # registro → cuándo escribió algo que no se pudo atribuir
_pending: list[dict] = []               # los avisos que aún no ha recogido el barrido
_trusted_pids: dict[int, dict] = {}     # pid de confianza → {"start": arranque, "alive": cuándo se le vio vivo}
_starting: dict[int, int] = {}          # servidor web recién arrancado como root → su arranque, hasta verlo vivo
# pid → [(«exec», {"start", "ruid", "euid", "exe", "at"}) | («exit», cuándo)] de los últimos EXEC_KEEP_S (lo apunta
# el hilo del conector de procesos: un `nginx -s reload` o un `apache2 -k graceful` abre los registros y sale en ms)
_execs: "collections.OrderedDict[int, list]" = collections.OrderedDict()   # el más reciente, al final
_execs_lost = [0.0]


# ── el grupo y sus marcas ────────────────────────────────────────────────────
def start(libc=None) -> bool:
    if _state["mode"] == "on":
        return True
    from arx.modules import webrce
    try:
        libc = libc or webrce._libc()
        flags = os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC
        base = webrce.FAN_CLASS_NOTIF | webrce.FAN_CLOEXEC | webrce.FAN_NONBLOCK
        fd = libc.fanotify_init(base | FAN_REPORT_PIDFD, flags)   # rev-caza-012d (W1): quién era, aunque haya salido
        pidfd = fd >= 0
        if fd < 0:
            fd = libc.fanotify_init(base, flags)
    except (OSError, AttributeError):
        _state["mode"] = "unavailable"
        return False
    if fd < 0:
        _state["mode"] = "unavailable"
        return False
    _state.update(fd=fd, mode="on", marked={}, dirs={}, pidfd=pidfd)
    from arx.modules import webopen
    webopen.start()   # quién abre los registros, visto por el núcleo; sin él, el registro por exec
    return True


def watch(paths, libc=None, now: float | None = None) -> int:
    """Marca el DIRECTORIO de cada registro (revisión #3: con la marca en el fichero, tras logrotate el fichero nuevo
    quedaba sin vigilar hasta la siguiente lectura y lo escrito ahí salía «de fiar»). Con FAN_EVENT_ON_CHILD, cualquier
    fichero nuevo del directorio está cubierto desde que nace. Y FAN_OPEN: abrir el registro para escribir, aunque luego
    se escriba por mmap (que no da FAN_MODIFY), se ve al abrirlo."""
    if _state["mode"] != "on":
        return 0
    from arx.modules import webrce
    libc = libc or webrce._libc()
    now = time.time() if now is None else now
    n = 0
    for path in paths:
        d = os.path.dirname(path)
        if d in _state["dirs"] and not fanfd.held(libc, _state["fd"], FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR, d):
            del _state["dirs"][d]      # su disco se desmontó, o es otro directorio: lo escrito entretanto no se vio
            for p in [p for p in list(_state["marked"]) if os.path.dirname(p) == d]:
                _state["marked"][p] = None
        if path not in _state["marked"]:
            _state["marked"][path] = _state["dirs"].get(d, {}).get("since")
        if d in _state["dirs"] or len(_state["dirs"]) >= MARKS_MAX:
            continue
        rc = libc.fanotify_mark(_state["fd"], FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR,
                                FAN_MODIFY | FAN_CLOSE_WRITE | FAN_OPEN | FAN_CLOSE_NOWRITE | FAN_EVENT_ON_CHILD,
                                webrce.AT_FDCWD, os.fsencode(d))
        if rc == 0:
            _state["dirs"][d] = {"since": now}
            n += 1
    for path in paths:
        d = os.path.dirname(path)
        if _state["dirs"].get(d) and _state["marked"].get(path) is None:
            _state["marked"][path] = _state["dirs"][d]["since"]
    if n:
        from arx.modules import webopen
        webopen.set_dirs(list(_state["dirs"]))
    return n


def watched(path: str | None) -> bool:
    return bool(path) and _state["mode"] == "on" and _state["marked"].get(path) is not None


def watched_since(path: str | None) -> float | None:
    """Desde cuándo lo escrito en ese registro tiene autor (lo anterior a marcar su directorio no lo tiene)."""
    return _state["marked"].get(path) if path and _state["mode"] == "on" else None


# ── quién escribió ───────────────────────────────────────────────────────────
def _read(path: str, limit: int = 1 << 16) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit)
    except OSError:
        return ""


def _uids(pid: int, proc: str) -> tuple[int, int] | None:
    """(real, efectivo) de /proc/<pid>/status."""
    for line in textlines(_read(f"{proc}/{pid}/status", 4096)):
        if line.startswith("Uid:"):
            try:
                part = line.split()
                return int(part[1]), int(part[2])
            except (IndexError, ValueError):
                return None
    return None


def _uid(pid: int, proc: str) -> int | None:
    u = _uids(pid, proc)
    return u[1] if u else None   # el efectivo


def _root(pid: int, proc: str) -> bool:
    """¿Es root de verdad (real y efectivo)? Un programa setuid que lanza otra cuenta tiene el efectivo 0 y el real de
    quien lo lanzó: lo que escriba (por un descriptor heredado) es de esa cuenta."""
    return _uids(pid, proc) == (0, 0)


def _cgroup(pid: int, proc: str) -> str | None:
    lines = textlines(_read(f"{proc}/{pid}/cgroup", 4096))
    return lines[-1].split("::", 1)[-1].strip() if lines else None


def _ppid_start(pid: int, proc: str) -> tuple[int | None, int | None]:
    stat = _read(f"{proc}/{pid}/stat", 1024)
    try:
        rest = stat.rsplit(")", 1)[1].split()
        return int(rest[1]), int(rest[19])
    except (IndexError, ValueError):
        return None, None


def _server_binary(pid: int, proc: str, exe_stat=None) -> bool:
    """¿Corre el programa de sistema de un servidor web (de root, no escribible por otros, no borrado)?"""
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        return False
    real = exe.removesuffix(" (deleted)")
    if exe.endswith(" (deleted)") or not WEB_SERVERS.match(os.path.basename(real)) or not real.startswith(SYSTEM_DIRS):
        return False
    try:   # el fichero que corre de verdad (/proc/<pid>/exe), no lo que diga su ruta
        st = (exe_stat or fusefence.proc_stat)(f"{proc}/{pid}/exe")
    except OSError:
        return False
    return st.st_uid == 0 and not st.st_mode & 0o022


_UNIT_CG = re.compile(r"^/?(?:[^/]+\.slice/)*([A-Za-z0-9@_.:\\-]{1,200}\.service)$")
UNIT_MAIN_TTL_S = 60


def _unit_main(cgroup: str | None, show=None, now: float | None = None, proc: str = "/proc") -> int | None:
    """El proceso principal (MainPID de systemd) de la unidad cuyo cgroup es `cgroup`, con caché de 60 s."""
    m = _UNIT_CG.match(cgroup or "")
    if not m:
        return None
    unit = m.group(1)
    now = time.monotonic() if now is None else now
    hit = _state.setdefault("mains", {}).get(unit)
    # 0.1.3: solo mientras ese proceso siga siendo él: al reiniciar la unidad, el principal es otro desde ese momento
    if hit and now - hit[0] < UNIT_MAIN_TTL_S and (hit[1] is None or _ppid_start(hit[1], proc)[1] == hit[2]):
        return hit[1]
    pid = None
    try:
        if show is not None:
            pid = show(unit)
        else:
            r = runcmd.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True,
                               text=True, timeout=5)
            pid = int(r.stdout.strip() or 0) or None if r.returncode == 0 else None
    except Exception:  # noqa: BLE001 - sin systemd: no se sabe
        pid = None
    if len(_state["mains"]) > 64:
        _state["mains"].clear()
    _state["mains"][unit] = (now, pid, _ppid_start(pid, proc)[1] if pid else None)
    return pid


def _unit_family(pid: int, ppid: int | None, cgroup: str | None, proc: str, exe_stat=None, show=None) -> bool:
    """Revisión (ronda 2): el servidor web que no es un maestro de root con workers (lighttpd baja de root a su cuenta
    en el mismo proceso; Caddy corre con User=caddy desde el principio). Es de fiar si ES el proceso principal de su
    unidad (el MainPID que lleva systemd, no un proceso con ese programa que alguien lanzó dentro del cgroup, aunque
    haga doble fork) o hijo directo de él, con el programa de sistema del servidor."""
    main = _unit_main(cgroup, show, proc=proc)
    if not main:
        return False
    if pid == main:
        return True
    # revisión (ronda 3): un CGI hijo directo del MainPID de lighttpd que hace exec de OTRO servidor de la lista (caddy)
    # o del mismo con otra configuración salía de fiar. El hijo tiene que ejecutar el MISMO fichero que el principal
    # (dispositivo e inodo de /proc/<pid>/exe) con la MISMA línea de órdenes (un worker de lighttpd con max-worker); un
    # servidor de un solo proceso (Caddy) solo tiene su MainPID
    return ppid == main and _server_binary(main, proc, exe_stat) and _cgroup(main, proc) == cgroup and \
        _same_file(pid, main, proc, exe_stat) and _cmdline(pid, proc) == _cmdline(main, proc) != b""


def _same_file(a: int, b: int, proc: str, exe_stat=None) -> bool:
    """¿Ejecutan los dos procesos el mismo fichero (dispositivo e inodo, no el nombre)?"""
    try:
        sa, sb = ((exe_stat or fusefence.proc_stat)(f"{proc}/{p}/exe") for p in (a, b))
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _cmdline(pid: int, proc: str) -> bytes:
    try:
        with open(f"{proc}/{pid}/cmdline", "rb") as f:
            return f.read(8192)
    except OSError:
        return b""


def writer(pid: int, proc: str = "/proc", listeners=None, exe_stat=None) -> tuple[str, dict]:
    """(«trusted» | «foreign» | «unknown», datos del escritor). Revisión #4: el servidor web por su IDENTIDAD, no por
    los puertos en que escucha (otro puerto, un socket unix o un contenedor dejaban su propio registro «forjado»): su
    programa de sistema, y o es su maestro (root) o es hijo de un maestro con ese mismo programa, en el MISMO cgroup.
    Un nginx que lanza un webshell con su configuración es hijo de php-fpm: no lo es. En caché por (pid, arranque)."""
    info: dict = {"pid": pid}
    if not isinstance(pid, int) or pid <= 0:
        return "unknown", info
    ppid, start = _ppid_start(pid, proc)
    cached = _state["verdicts"].get((pid, start)) if start is not None else None
    if cached:
        return cached
    uid = _uid(pid, proc)
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        exe = None
    info.update(uid=uid, exe=exe, cgroup=_cgroup(pid, proc))
    if uid is None or exe is None:
        return "unknown", info   # ya no existe: no se sabe quién fue (no se fía el tramo)
    verdict = "foreign"
    if uid == 0 and _root(pid, proc):
        verdict = "trusted"
    elif _server_binary(pid, proc, exe_stat) and ppid and _server_binary(ppid, proc, exe_stat) and \
            _root(ppid, proc) and _cgroup(ppid, proc) == info["cgroup"] and \
            _same_file(pid, ppid, proc, exe_stat):   # ronda 3: el worker, con el MISMO fichero que su maestro
        verdict = "trusted"
    elif _server_binary(pid, proc, exe_stat) and _unit_family(pid, ppid, info["cgroup"], proc, exe_stat):
        verdict = "trusted"   # revisión (ronda 2): lighttpd (root que baja a su cuenta) y Caddy (User=caddy)
    elif listeners is not None and _server_binary(pid, proc, exe_stat) and info["cgroup"] in set(listeners):
        verdict = "trusted"   # (pruebas y compatibilidad: el cgroup de quien escucha)
    if start is not None:
        if len(_state["verdicts"]) > 2048:
            _state["verdicts"].clear()
        _state["verdicts"][(pid, start)] = (verdict, info)
    return verdict, info


def _opened_for_write(pid: int, path: str, proc: str = "/proc") -> bool | None:
    """¿Tiene ESE proceso el registro abierto para escribir o mapeado compartido y escribible? (FAN_OPEN no dice el
    modo). None si ya no existe."""
    try:
        fds = os.listdir(f"{proc}/{pid}/fd")
    except OSError:
        return None
    for fd in fds[:4096]:
        try:
            if os.readlink(f"{proc}/{pid}/fd/{fd}").removesuffix(" (deleted)") != path:
                continue
            flags = next((int(ln.split()[1], 8) for ln in textlines(_read(f"{proc}/{pid}/fdinfo/{fd}", 512))
                          if ln.startswith("flags:")), 0)
        except (OSError, ValueError):
            continue
        if flags & WRITE_ACCMODE:
            return True
    for line in textlines(_read(f"{proc}/{pid}/maps", 1 << 20)):
        part = line.split(None, 5)
        if len(part) == 6 and part[5].removesuffix(" (deleted)") == path and part[1][1] == "w" and part[1][3] == "s":
            return True
    return False


def _reuse_ttl(path: str = "/proc/sys/kernel/pid_max") -> float:
    """Cuánto puede tardar, como poco, un pid en volver a darse: el núcleo los da en orden y da la vuelta al llegar a
    pid_max. Con 4 millones (lo de systemd), segundos; con 32768, menos de uno."""
    try:
        pid_max = int(_read(path, 64).strip() or 0)
    except ValueError:
        pid_max = 0
    return max(0.5, min(5.0, pid_max / REUSE_RATE)) if pid_max > 0 else 0.5


def refresh_trusted(now: float | None = None, proc: str = "/proc") -> None:
    """Los escritores de confianza que siguen vivos (el mismo proceso: su arranque), con la hora en que se les vio. Lo
    llama drain, cada segundo: así, cuando un worker sale en una recarga, se sabe hasta cuándo vivió."""
    now = time.time() if now is None else now
    with _lock:
        starting = dict(_starting)
        _starting.clear()
    for pid, start in starting.items():
        try:
            exe = os.readlink(f"{proc}/{pid}/exe")
        except OSError:
            continue
        if _named_server(exe) and _root(pid, proc) and _ppid_start(pid, proc)[1] == start:
            _remember(pid, start, now)
    for pid, e in list(_trusted_pids.items()):
        if _ppid_start(pid, proc)[1] == e["start"]:
            e["alive"] = now
        elif now - e["alive"] > TRUSTED_SEEN_S:
            _trusted_pids.pop(pid, None)


def _remember(pid: int, start: int, now: float) -> None:
    with _lock:
        _trusted_pids[pid] = {"start": start, "alive": now}
        while len(_trusted_pids) > TRUSTED_MAX:   # sale el penúltimo en llegar: los primeros son los maestros
            newest = reversed(_trusted_pids)
            next(newest)
            _trusted_pids.pop(next(newest))


def _named_server(exe: str | None) -> bool:
    return bool(exe) and bool(WEB_SERVERS.match(os.path.basename(exe.removesuffix(" (deleted)"))))


def acquaint(now: float | None = None, proc: str = "/proc", pids=None, exe_link=None, exe_stat=None) -> int:
    """0.1.3: los procesos del servidor web, conocidos antes de que escriban nada. Uno que no ha recibido ninguna visita
    tiene el registro abierto desde que arrancó, y su primer aviso es el cierre al salir, cuando ya no se le puede
    mirar. Lo llama la lectura de los registros en cada barrido; quién es de fiar lo decide `writer`, como con quien
    escribe. Devuelve cuántos conoce."""
    if _state["mode"] != "on" or not _state["marked"]:
        return 0
    from arx.modules import proctable
    now = time.time() if now is None else now
    n = 0
    for pid in (proctable.pids() if pids is None else pids):
        if not _named_server((exe_link or proctable.exe_link)(pid)):
            continue
        start = _ppid_start(pid, proc)[1]
        if start is None:
            continue
        cached = (pid, start) in _state["verdicts"]
        if writer(pid, proc, None, exe_stat)[0] == "trusted":
            _remember(pid, start, now)
            n += 1
        elif not cached:
            _state["verdicts"].pop((pid, start), None)   # quien no escribe no queda juzgado: puede estar arrancando
    return n


def observe_exec(pid: int, now: float | None = None, proc: str = "/proc") -> None:
    """Un exec, visto por el conector de procesos (lo llama execwatch, antes de su trabajo lento): quién es, leído al
    momento. Solo mientras hay registros vigilados."""
    if _state.get("fd", -1) < 0:
        return
    now = time.time() if now is None else now
    _ppid, start = _ppid_start(pid, proc)
    uids = _uids(pid, proc)
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        exe = None
    rec = {"start": start, "ruid": uids[0] if uids else None, "euid": uids[1] if uids else None, "exe": exe,
           "at": now}
    with _lock:
        lst = _execs.setdefault(pid, [])
        lst.append(("exec", rec))
        del lst[:-8]
        _execs.move_to_end(pid)
        _prune_execs(now)
        _trusted_pids.pop(pid, None)   # corre otro programa: lo que se sabía de ese proceso era del anterior
        _state["verdicts"].pop((pid, start), None)
        _starting.pop(pid, None)
        if start is not None and uids is not None and tuple(uids[:2]) == (0, 0) and _named_server(exe):
            _starting[pid] = start     # el maestro de un servidor web: refresh_trusted lo apunta si lo ve vivo
            while len(_starting) > TRUSTED_MAX:
                _starting.pop(next(iter(_starting)))


def observe_exit(pid: int, now: float | None = None) -> None:
    """La salida de un proceso (no de un hilo suelto), vista por el conector de procesos."""
    if _state.get("fd", -1) < 0:
        return
    now = time.time() if now is None else now
    with _lock:
        lst = _execs.setdefault(pid, [])
        lst.append(("exit", now))
        _starting.pop(pid, None)
        del lst[:-8]
        _execs.move_to_end(pid)
        _prune_execs(now)


def execs_lost(now: float | None = None) -> None:
    """El conector tiró avisos: lo apuntado hasta ahora puede estar incompleto (un exec o una salida que no se vio)."""
    now = time.time() if now is None else now
    with _lock:
        _execs.clear()
        _starting.clear()
        _execs_lost[0] = now


def _prune_execs(now: float) -> None:
    """Lo de hace más de EXEC_KEEP_S sale por delante (el orden es el de su último aviso): cada aviso cuesta poco
    aunque haya miles de exec por segundo."""
    while _execs:
        pid, evs = next(iter(_execs.items()))
        if len(_execs) <= EXEC_MAX and evs and now - _when(evs[-1]) <= EXEC_KEEP_S:
            break
        del _execs[pid]


def _when(ev: tuple) -> float:
    return ev[1]["at"] if ev[0] == "exec" else ev[1]


def exec_of(pid: int, now: float | None = None) -> dict | None:
    """Quién era un proceso que ya salió, por su exec reciente: solo si en los últimos EXEC_KEEP_S ese número tuvo UN
    exec y, después, como mucho su salida (dos exec, o una salida antes, es que el número fue de otro proceso), y el
    conector no tiró avisos desde EXEC_KEEP_S antes de ese exec (la salida de otro proceso con ese número pudo ser de
    lo tirado)."""
    now = time.time() if now is None else now
    with _lock:
        evs = [e for e in _execs.get(pid, []) if now - _when(e) <= EXEC_KEEP_S]
    if [k for k, _v in evs] not in (["exec"], ["exec", "exit"]):
        return None
    rec = evs[0][1]
    if _execs_lost[0] and _execs_lost[0] >= rec["at"] - EXEC_KEEP_S:
        return None
    return dict(rec)


def opener_of(pid: int, now: float | None = None) -> dict | None:
    """Quién era un proceso que ya salió, por lo que el núcleo vio al abrir para escribir un registro (webopen): solo
    con UNA apertura de ese número en los últimos EXEC_KEEP_S, sin que el conector de procesos viera salir antes a
    otro con ese número (el que escribió pudo ser ese) y sin avisos perdidos del conector desde entonces."""
    from arx.modules import webopen
    now = time.time() if now is None else now
    recs = [r for r in webopen.openers_of(pid) if 0 <= now - r["at"] <= EXEC_KEEP_S]
    if len(recs) != 1:
        return None
    rec = recs[0]
    if _execs_lost[0] and _execs_lost[0] >= rec["at"] - EXEC_KEEP_S:
        return None
    with _lock:
        evs = list(_execs.get(pid, []))
    if any(k == "exit" and v < rec["at"] for k, v in evs):
        return None
    return {**rec, "exe": exe_by_inode(rec.get("exe_dev"), rec.get("exe_ino"))}


_exe_names: dict = {}   # (dispositivo del núcleo, inodo) → ruta del ejecutable (o None)
EXE_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin", "/usr/libexec")


def exe_by_inode(kdev: int | None, ino: int | None) -> str | None:
    """La ruta de un ejecutable por su inodo (lo que guarda el núcleo de quien abrió el registro), buscada entre los
    programas del sistema y recordada; «inodo dev:ino» si no está ahí."""
    if not ino:
        return None
    key = (kdev, ino)
    if key not in _exe_names:
        from arx.modules import bpflsm
        found = None
        for d in EXE_DIRS:
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_ino == ino and bpflsm.kernel_dev(st.st_dev) == kdev:
                            found = e.path
                            break
            except OSError:
                continue
            if found:
                break
        while len(_exe_names) >= 256:
            _exe_names.pop(next(iter(_exe_names)))
        _exe_names[key] = found
    return _exe_names[key] or f"inode {kdev}:{ino}"


def note_event(pid: int, path: str, now: float | None = None, proc: str = "/proc", listeners=None,
               exe_stat=None, opened: bool = False, exited: bool = False) -> str:
    """Un aviso de escritura (o de apertura, `opened`) en un registro. Devuelve el veredicto. `exited`: el núcleo dijo
    (FAN_REPORT_PIDFD) que quien escribió ya no existe: lo que haya ahora con ese número es otro proceso."""
    now = time.time() if now is None else now
    if pid == os.getpid():
        return "trusted"   # Arx leyendo
    if exited:
        verdict, info = "unknown", {"pid": pid}
    else:
        verdict, info = writer(pid, proc, listeners, exe_stat)
    if verdict == "unknown":
        # ya salió: quién era, por lo que vio el núcleo al abrirlo (webopen) o por su exec reciente. Root de verdad
        # (real y efectivo) escribe donde quiera; de otra cuenta, sin atribuir, pero el aviso dice lo que se sabe
        rec = opener_of(pid, now) or exec_of(pid, now)
        if rec and rec["ruid"] == 0 and rec["euid"] == 0:
            return "trusted"
        if rec:
            info.update(exe=rec.get("exe"), uid=rec.get("euid"), comm=rec.get("comm"))
    if opened and verdict != "trusted":
        w = _opened_for_write(pid, path, proc) if not exited else None
        if w is False:
            return "reader"   # lo abrió para leer: no cambia nada
        if w is None:
            verdict = "unknown"
    seen = _trusted_pids.get(pid)
    if verdict == "trusted":
        start = _ppid_start(pid, proc)[1]
        if start is not None:
            _remember(pid, start, now)
    elif verdict == "unknown" and seen and now - seen["alive"] <= _reuse_ttl() and \
            _ppid_start(pid, proc)[1] != seen["start"]:
        # rev-caza-012d (W1): el worker de confianza que salió en una recarga: ese mismo proceso (su arranque) se vio
        # vivo hace menos de lo que tarda su número en poder darse a otro. Pasado ese plazo, el número solo no da
        # confianza
        return "trusted"
    if verdict != "trusted":
        with _lock:   # lo de otro proceso anula el tramo; lo que no se pudo atribuir solo le baja la confianza
            lst = (_foreign if verdict == "foreign" else _unattributed).setdefault(path, [])
            lst.append(now)
            del lst[:-64]
        boxed = any(x in str(info.get("cgroup") or "") for x in ("/docker-", "containerd", "libpod-", "kubepods"))
        reload = verdict == "unknown" and seen is not None   # un worker de confianza de hace poco: una recarga
        # «unknown»: salió antes de poder verlo (un `echo >>` dura un milisegundo). No es un worker del servidor, que
        # sigue vivo y ya se vio escribir: se avisa en medio, sin cuenta (no se puede atribuir)
        if ((verdict == "foreign" and info.get("cgroup") and not boxed) or verdict == "unknown") and not reload:
            key = f"{path}|{info.get('exe')}|{info.get('uid')}"
            since, last = _state.setdefault("since", {}), _state.setdefault("last", {})
            if now - last.get(key, now) > FOREIGN_KEEP_S:
                since.pop(key, None)   # una hora sin escribir: lo de antes ya pasó
                _state.setdefault("told_sustained", {}).pop(key, None)
            last[key] = now
            first = since.setdefault(key, now)
            sustained = now - first >= SUSTAINED_S
            told_s = _state.setdefault("told_sustained", {})
            if now - _state["told"].get(key, 0) >= TELL_EVERY_S or (sustained and key not in told_s):
                _state["told"][key] = now
                if sustained:
                    told_s[key] = now
                _pending.append({**info, "path": path, "at": now, "verdict": verdict,
                                 "minutes": int((now - first) // 60) if sustained else 0})
            while len(last) > 256:
                k0 = next(iter(last))
                last.pop(k0, None)
                since.pop(k0, None)
    return verdict


def _pidfd_alive(pidfd: int) -> bool:
    """¿Sigue vivo el proceso de ese pidfd? (fdinfo da «Pid: -1» si ya salió)."""
    for line in textlines(_read(f"/proc/self/fdinfo/{pidfd}", 512)):
        if line.startswith("Pid:"):
            return line.split()[-1] != "-1"
    return False


def _exited(data: bytes, off: int, length: int, mlen: int) -> bool | None:
    """Con FAN_REPORT_PIDFD: ¿ya no existía quien escribió al leer el aviso? None si el aviso no trae pidfd."""
    import struct
    pos = off + mlen
    while pos + 8 <= off + length:
        itype, _pad, ilen = struct.unpack_from("=BBH", data, pos)
        if ilen < 4:
            break
        if itype == FAN_EVENT_INFO_TYPE_PIDFD:
            pidfd = struct.unpack_from("=i", data, pos + 4)[0]
            if pidfd < 0:
                return True   # FAN_NOPIDFD o FAN_EPIDFD: no se sabe quién era, y no es el que tenga ahora el número
            try:
                return not _pidfd_alive(pidfd)
            finally:
                try:
                    os.close(pidfd)
                except OSError:
                    pass
        pos += ilen
    return None


def drain(now: float | None = None) -> int:
    """Lee la cola de fanotify (sin bloquear). Devuelve cuántos avisos."""
    from arx.modules import webrce
    fd = _state["fd"]
    if fd < 0:
        return 0
    now = time.time() if now is None else now
    refresh_trusted(now)
    n = 0
    batch: list[tuple] = []
    while True:
        try:
            data, emptied = fanfd.read(fd, events=fanfd.NOTICES, **fanfd.PIDFD_EVENT)   # sin pidfd, caben de sobra
        except BlockingIOError:
            break
        except OSError:
            break
        if not data and not emptied:                 # uno de un fichero que no se puede abrir: detrás puede haber más
            continue
        if not data:
            break
        off = 0
        while off + webrce._EVENT.size <= len(data):
            length, version, _r, mlen, mask, efd, pid = webrce._EVENT.unpack_from(data, off)
            if version != webrce.FANOTIFY_METADATA_VERSION or mlen < webrce._EVENT.size or length < mlen:
                break
            gone = _exited(data, off, length, mlen) if length > mlen else None
            off += length
            n += 1
            if mask & FAN_Q_OVERFLOW:
                _state["overflow"] += 1
                with _lock:
                    for p in list(_state["marked"]):
                        _unattributed.setdefault(p, []).append(now)   # se perdieron avisos: sin atribuir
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
            real = path.removesuffix(" (deleted)")
            for p in list(_state["marked"]):
                if real == p or real.startswith(p + "."):   # también el rotado (access.log.1) mientras se escribe
                    batch.append((pid, p, mask, bool(gone)))
                    break
    judge_batch(batch, now)
    return n


def judge_batch(batch: list[tuple[int, str, int]], now: float) -> None:
    """H13 (campo rc3): los avisos de una lectura de la cola, juntos por (proceso, registro). Una apertura de un proceso
    que ya salió no se podía ver por /proc y contaba como «escribió»: el `awk` del informe, que solo lee, salía como
    registro falsificado. Ahora lo dice el resto de sus avisos de la misma lectura (el cierre de un proceso que sale
    se encola antes de que deje de existir): con FAN_MODIFY o FAN_CLOSE_WRITE escribió; con solo FAN_CLOSE_NOWRITE lo
    abrió para leer; sin cierre todavía y vivo, como siempre (/proc)."""
    masks: dict[tuple[int, str], int] = {}
    gone: dict[tuple[int, str], bool] = {}
    for pid, p, mask, *rest in batch:
        masks[(pid, p)] = masks.get((pid, p), 0) | mask
        gone[(pid, p)] = gone.get((pid, p), False) or bool(rest and rest[0])
    for (pid, p), mask in masks.items():
        if mask & (FAN_MODIFY | FAN_CLOSE_WRITE):
            note_event(pid, p, now, exited=gone[(pid, p)])
        elif mask & FAN_OPEN and mask & FAN_CLOSE_NOWRITE:
            continue   # abrir y cerrar sin escribir: un lector
        elif mask & FAN_OPEN:
            note_event(pid, p, now, opened=True, exited=gone[(pid, p)])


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
    since = watched_since(path)
    if since is None or since > span[0]:
        return None   # revisión #3: lo escrito antes de vigilar su directorio no tiene autor: no se fía ni se acusa
    wait = span[1] + SETTLE_S - time.time()
    if wait > 0:
        sleep(min(wait, SETTLE_S))
    drain()
    with _lock:
        hits = [t for t in _foreign.get(path, []) if t >= span[0]]
        for d in (_foreign, _unattributed):
            d[path] = [t for t in d.get(path, []) if now - t <= FOREIGN_KEEP_S]
    return not hits


def doubtful(path: str | None) -> bool:
    """¿Escribió en el último tramo de `path` algo que no se pudo atribuir (salió antes de verlo y el núcleo no dijo
    quién lo abrió, o se perdieron avisos)? No anula el tramo: le baja la confianza (webrce: el régimen limitado y la
    cuenta de lo que el núcleo vio de esa dirección). Llamar después de trusted(), que drena."""
    if not watched(path):
        return False
    with _lock:
        span = _reads.get(path)
        return bool(span) and any(t >= span[0] for t in _unattributed.get(path, []))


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
            from arx.redact import printable
            if e.get("exe") or e.get("comm"):   # rev-caza-012d (W1): lo que el núcleo vio al abrirlo
                try:
                    who = pwd.getpwuid(int(e.get("uid"))).pw_name
                except (KeyError, TypeError, ValueError):
                    who = str(e.get("uid"))
                detail = tr("{comm} ({exe}, pid {pid}, account {user}) opened or wrote the web server's access log "
                            "{path} and exited before Arx could check it", comm=printable(e.get("comm") or "?"),
                            exe=printable(e.get("exe") or "?"), pid=e.get("pid"), user=who, path=e["path"])
            else:
                detail = tr("a process that already exited (pid {pid}) opened or wrote the web server's access log "
                            "{path} and could not be identified", pid=e.get("pid"), path=e["path"])
            if e.get("minutes"):
                detail += tr(" · it has been happening for {m} min", m=e["minutes"])
            out.append({
                "sev": "crit" if e.get("minutes") else "med", "kind": "web_log_forged",
                "detail": detail,
                "why": tr("only the web server writes its access log; while this is not explained, blocks from that part "
                          "of the log are limited to what the kernel saw from each address"),
                "target": {"path": e["path"], "pid": e.get("pid"), **({"exe": e["exe"]} if e.get("exe") else {})},
                "fp_key": f"web_log_forged|{e['path']}|exited" + ("|sustained" if e.get("minutes") else "")})
            continue
        try:
            user = pwd.getpwuid(int(e.get("uid"))).pw_name
        except (KeyError, TypeError, ValueError):
            user = str(e.get("uid"))
        detail = tr("{exe} (pid {pid}, account {user}) wrote into the web server's access log {path}",
                    exe=e.get("exe") or "?", pid=e.get("pid"), user=user, path=e["path"])
        if e.get("minutes"):   # N1 (rev-caza-012d): lo sostenido deja sin efecto los bloqueos de ese registro
            detail += tr(" · it has been writing into it for {m} min: blocks from this log stay off while it does",
                         m=e["minutes"])
        out.append({
            "sev": "crit" if e.get("minutes") else "high", "kind": "web_log_forged",
            "detail": detail,
            "why": tr("only the web server writes its access log; someone else writing in it is making up lines (to "
                      "get a visitor blocked or to hide its own requests). Nothing from that part of the log is acted "
                      "upon"),
            "target": {"path": e["path"], "pid": e.get("pid"), "exe": e.get("exe"), "user": user, "uid": e.get("uid"),
                       "cgroup": e.get("cgroup")},
            "fp_key": f"web_log_forged|{e['path']}|{e.get('exe')}|{user}" + ("|sustained" if e.get("minutes") else "")})
    return out


def status() -> dict:
    return {"mode": _state["mode"], "marked": len(_state["marked"]), "overflow": _state["overflow"],
            "inprocess": _state["inproc"][1]}

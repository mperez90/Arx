"""Arx · execwatch — lo que lanzan los servicios, en el momento (F18.2).

El conector de procesos del kernel (netlink, biblioteca estándar) avisa de cada `exec` al instante y
sin coste para el programa. Tres reglas:

  · sshd, antes de autenticar, no lanza nada que no sea suyo (sshd, sshd-session, sshd-auth) o que su
    configuración declare (AuthorizedKeysCommand, AuthorizedPrincipalsCommand, pam_exec). Lo demás es
    el patrón de la puerta trasera de xz: se congela en el acto, se aísla sin red y alerta crítica.
  · Un servidor web o una base de datos que, con su usuario de servicio, lanza una shell o un
    descargador: la firma de una webshell, desde el primer día.
  · Un servicio vigilado que lanza un programa que no lanzó mientras se le observaba: ese hijo se
    queda sin red y se avisa. El servicio sigue.

Se actúa sobre ESE proceso, nunca sobre «todos los de ese programa»: /bin/sh es de todos.
Sin el conector (un contenedor sin CAP_NET_ADMIN) se mira /proc en cada barrido: solo ve lo que dura.
"""
from __future__ import annotations

import collections
import errno
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time

from arx import runcmd
from arx.modules import accessbook, born, cnsilence, collect, depinstall, kexec, kubenode, newimage, piprun, privwatch, procring, \
    procsig, ransomware, recovery, sessexec, statsig, vitals, weblog
from arx.textio import textlines

NETLINK_CONNECTOR = 11
CN_IDX_PROC = CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_EXIT = 0x80000000
NLMSG_DONE = 3
MAX_EVENTS = 4000
# `sshd -T` y la lectura de la configuración de sshd y de PAM cada 15 min por edad (B78-b, P7: cada minuto era ~0,02 % de CPU
# para no ver nada). Un cambio de lo leído se ve al instante por el sello de cada fichero y directorio (`_changed`).
ALLOW_REFRESH_S = 900
ASYNC_WAIT_STEPS, ASYNC_WAIT_S = 6, 0.005  # hasta 30 ms por el aviso de un proceso que ya terminó
PENDING_MAX = 1024  # procesos ya terminados esperando su aviso de fanotify, sin bloquear al lector
ARGV_RETRIES, ARGV_RETRY_S = 3, 0.001  # cmdline vacío en un proceso vivo: en mitad de su exec; se vuelve a leer
PENDING = object()  # handle_pid(wait=False): aún no hay nada; el lector lo reintenta sin dormir
SSHD_PIECES = {"sshd", "sshd-session", "sshd-auth"}
# sshd como servicio, o una instancia por conexión (socket con Accept=yes: Debian 13, por ejemplo)
SSH_UNIT_RE = re.compile(r"^(?:.+/)?system\.slice/(?:system-sshd?\.slice/sshd?@[^/]+|sshd?)\.service$")
# también instancias de plantilla dentro de su slice (system-sshd.slice/sshd@….service)
# y los de un slice propio (web.slice/app.service): nunca lo que cuelga de user.slice, machine.slice o un contenedor
_SERVICE_RE = re.compile(r"^((?:(?:.+/)?(?:system|arx)\.slice/(?:[A-Za-z0-9_.:\\-]{1,200}\.slice/){0,3}"
                         r"|(?!(?:user|machine|system|arx|arxconfine|kubepods[\w-]*)\.slice/)"
                         r"(?:[A-Za-z0-9_.:\\-]{1,200}\.slice/){1,4})"
                         r"[A-Za-z0-9@_.:\\-]{1,200}\.service)(?:/.*)?$")
# títulos de sshd antes de autenticar; uno con «@» ya es una sesión autenticada. «[priv]» no vale: el
# monitor lo lleva antes y después, y tras autenticar ejecuta pam_motd
_PREAUTH_TITLE_RE = re.compile(r"\[(?:accepted|net|preauth|listener)\]|\bunknown\b")
_DOWNLOADERS_AND_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "nc", "ncat", "netcat",
                           "socat", "curl", "wget", "telnet"}
_SERVICE_USERS = {"www-data", "nginx", "apache", "http", "httpd", "tomcat", "jetty", "caddy", "lighttpd",
                  "php-fpm", "mysql", "postgres", "redis", "mongodb"}

_events: collections.deque = collections.deque(maxlen=MAX_EVENTS)
_state = {"mode": None, "lost": 0, "ctr_checked": 0, "ctr_skipped": 0}
_allow = {"at": 0.0, "paths": set(), "sure": False}
_declared: dict = {}  # (pid, inicio) de comandos declarados: lo que ejecuten en sí mismos sigue siendo suyo
_seen: set = set()
_recent: dict = {}  # (pid, inicio) → (monotonic, ev): nunca atribuir algo a un pid reutilizado
_recent_lock = threading.Lock()
RECENT_TTL_S = 120  # un lector efímero (cat de un señuelo) muere en ms; dos minutos sobran (B57)
RECENT_MAX = 4096


def _remember(ev: dict) -> None:
    start = ev.get("start")
    if not isinstance(start, int):
        return
    key, now = (ev["pid"], start), time.monotonic()
    with _recent_lock:
        _recent.pop(key, None)
        cutoff = now - RECENT_TTL_S
        for old in [k for k, (t, _) in _recent.items() if t < cutoff]:
            _recent.pop(old, None)
        while len(_recent) >= RECENT_MAX:
            _recent.pop(next(iter(_recent)))
        _recent[key] = (now, dict(ev))


def children(ppid: int, start) -> list[str]:
    """Lo que lanzó hace poco ese proceso: solo lo nacido después de él (un pid reutilizado no hereda hijos)."""
    since = time.monotonic() - RECENT_TTL_S
    with _recent_lock:
        return sorted({ev["exe"] for (_pid, born), (at, ev) in _recent.items()
                       if at >= since and ev.get("ppid") in (ppid, str(ppid)) and ev.get("exe") and born >= int(start)})


def recent_exec(pid: int, start: int) -> dict | None:
    """Un exec reciente solo si coinciden pid Y nacimiento. Copia: quien consulta añade sus campos."""
    key = (pid, start)
    with _recent_lock:
        hit = _recent.get(key)
        if not hit or time.monotonic() - hit[0] > RECENT_TTL_S:
            _recent.pop(key, None)
            return None
        return dict(hit[1])


def latest_of(names) -> dict | None:
    """El último exec de un servicio de los últimos RECENT_TTL_S cuyo programa se llama así. Copia."""
    since = time.monotonic() - RECENT_TTL_S
    with _recent_lock:
        hit = next((ev for t, ev in reversed(_recent.values()) if t >= since and os.path.basename(str(ev.get("exe") or "")) in names), None)
        return dict(hit) if hit else None


def status() -> dict:
    from arx.modules import execfanwatch
    return {"mode": _state.get("mode"), "lost": _state.get("lost", 0), "rcvbuf": _state.get("rcvbuf"),
            "connector": cnsilence.status(), "capture": execfanwatch.status(),
            "containers": {"checked": _state.get("ctr_checked", 0), "skipped": _state.get("ctr_skipped", 0)}}


# ── W2 (0.1.0): drift en contenedores, al momento ────────────────────────────
# El barrido ve lo que sigue vivo cada 30 s: un dropper que corre y termina antes se perdía. Por cada exec que no es de
# un servicio (sesiones y contenedores), con tope por segundo: cgroup → contenedor → su capa escribible (leída una vez
# por contenedor) → un stat. Lo que no venía en la imagen se anota (identidad, imagen y capa) y el barrido lo juzga,
# aunque ya haya terminado: su evidencia sigue en la capa. Nada de esto actúa aquí: el hilo de netlink no espera a nadie.
CTR_CHECKS_PER_S = 300
CTR_EVENTS_MAX = 256
_ctr_events: collections.deque = collections.deque(maxlen=CTR_EVENTS_MAX)
_ctr_budget = {"t": 0.0, "n": 0}


def container_exec(pid: int, proc_root: str = "/proc", now: float | None = None) -> dict | None:
    """El exec `pid` si es drift dentro de un contenedor de aplicación (y lo anota para el barrido), o None."""
    from arx.modules import boxident, containers
    now = time.monotonic() if now is None else now
    if now - _ctr_budget["t"] >= 1.0:
        _ctr_budget.update(t=now, n=0)
    if _ctr_budget["n"] >= CTR_CHECKS_PER_S:
        _state["ctr_skipped"] += 1  # en una tormenta de exec: lo que siga vivo lo ve el barrido
        return None
    _ctr_budget["n"] += 1
    _state["ctr_checked"] += 1
    kubenode.note_exec(pid)   # 0.1.3: en un nodo de Kubernetes, quién era ese pid, esté en un contenedor o en una sesión
    box = containers.identify(_read(f"{proc_root}/{pid}/cgroup"))
    if not box or box.get("runtime") in containers.SYSTEM_CONTAINERS:
        return None
    box = containers.verify(pid, box, proc_root)  # un nombre en un subárbol delegado no basta
    if not box:
        return None
    try:   # 0.1.2 · lim-red (L2-12): de aquí nacen sus hijos (el linaje lo hereda cada fork en born)
        born.mark_box(pid, str(box.get("id") or ""))
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("execwatch.container_exec", _err)
        pass
    try:
        exe = os.readlink(f"{proc_root}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None
    upper, image = containers.layers(pid, box)
    volume, how, drift = None, None, containers.drifted(exe, upper)
    if not drift:
        volume = containers.volume_of(pid, box, exe)  # desde un volumen o montaje escribible
        if not volume and drift is None and not containers.entering(pid) and boxident.by_date(pid, box, exe):
            how = "date"   # 0.1.3 (B57): sin capa que mirar, por la fecha; el resumen, en el barrido
        if not volume and not how:
            return None
    st = _stat(pid)
    parent = st[0] if st else None
    nspid = next((ln.split()[-1] for ln in textlines(_read(f"{proc_root}/{pid}/status"))
                  if ln.startswith("NSpid:")), "")
    admin = (parent is not None and nspid != "1"
             and containers.identify(_read(f"{proc_root}/{parent}/cgroup")) is None)
    ev = {"pid": pid, "start": st[1] if st else None, "exe": exe, "box": box, "image": image, "upper": upper,
          "admin": admin, "seen": time.time(), "volume": volume, "how": how}
    _ctr_events.append(ev)
    return ev


def _escape_check(pid: int) -> None:
    """0.1.2 · cobertura-red (revisión 0.1.2, 06-H3): un exec dentro de un contenedor que es nsenter, mount, un cliente
    de runtime… o de un proceso que ya vive en el espacio de montaje del host. Solo se anota (ctrescape)."""
    from arx.modules import ctrescape
    try:
        ctrescape.on_exec(pid)
    except Exception as _err:  # noqa: BLE001 - el hilo de netlink no se para por esto
        vitals.swallowed("execwatch._escape_check", _err)
        pass


def _command_check(pid: int) -> None:
    """Una shell o un intérprete cuyo antecesor acaba de recibir algo por un socket de salida (flowwatch, acotado)."""
    try:
        from arx.modules import flowwatch
        flowwatch.note_exec(pid)
    except Exception as _err:  # noqa: BLE001 - el hilo de netlink no se para por esto
        vitals.swallowed("execwatch._command_check", _err)
        pass


def drain_containers() -> list[dict]:
    out = []
    while _ctr_events:
        out.append(_ctr_events.popleft())
    return out


# ── el conector de procesos ──────────────────────────────────────────────────
def parse(data: bytes) -> list[int]:
    """Los tgid de los `exec` que trae un datagrama del conector (puede traer varios mensajes)."""
    return [tgid for tgid, _ in parse_events(data)]


def parse_events(data: bytes) -> list[tuple[int, int]]:
    """(tgid, instante del kernel en ns, reloj monotónico) de cada `exec` del datagrama."""
    out, off = [], 0
    while off + 16 <= len(data):
        length = struct.unpack_from("=I", data, off)[0]
        if length < 16 or off + length > len(data):
            break
        body = data[off + 16:off + length]
        if len(body) >= 44 and struct.unpack_from("=I", body, 0)[0] == CN_IDX_PROC:
            what, _, ts = struct.unpack_from("=IIQ", body, 20)  # cn_msg (20 bytes) y luego proc_event
            if what == PROC_EVENT_EXEC:
                out.append((struct.unpack_from("=I", body, 40)[0], ts))  # process_tgid
        off += (length + 3) & ~3
    return out


def parse_all(data: bytes) -> list[tuple[int, int, int]]:
    """(qué, tgid, instante del kernel) de cada `exec` y de cada SALIDA DE PROCESO (el hilo que lidera el grupo; la de
    un hilo suelto no es la del proceso) del datagrama. Lo ve el anillo de scripts de mantenimiento (`procring`)."""
    out, off = [], 0
    while off + 16 <= len(data):
        length = struct.unpack_from("=I", data, off)[0]
        if length < 16 or off + length > len(data):
            break
        body = data[off + 16:off + length]
        if len(body) >= 44 and struct.unpack_from("=I", body, 0)[0] == CN_IDX_PROC:
            what, _, ts = struct.unpack_from("=IIQ", body, 20)
            tid, tgid = struct.unpack_from("=II", body, 36)
            if what == PROC_EVENT_EXEC or (what == PROC_EVENT_EXIT and tid == tgid):
                out.append((what, tgid, ts))
        off += (length + 3) & ~3
    return out


def parse_exit_codes(data: bytes) -> dict[int, int]:
    """{tgid: exit_code} of the process exits in a datagram (exit_proc_event: pid, tgid, exit_code, exit_signal)."""
    out, off = {}, 0
    while off + 16 <= len(data):
        length = struct.unpack_from("=I", data, off)[0]
        if length < 16 or off + length > len(data):
            break
        body = data[off + 16:off + length]
        if len(body) >= 52 and struct.unpack_from("=I", body, 0)[0] == CN_IDX_PROC:
            what = struct.unpack_from("=I", body, 20)[0]
            tid, tgid, code = struct.unpack_from("=III", body, 36)
            if what == PROC_EVENT_EXIT and tid == tgid:
                out[tgid] = code
        off += (length + 3) & ~3
    return out


def _observe(what: int, pid: int, code: int | None = None) -> None:
    """Lo que el anillo de scripts de mantenimiento necesita de cada evento, antes del trabajo lento: lo que se lanza vive
    milisegundos. Un fallo aquí no para el bucle."""
    try:
        if what == PROC_EVENT_EXEC:
            if not privwatch.has_reader():   # con lector propio lo alimenta él, sin esperar detrás de cada exec
                procring.observe_exec(pid)
            kexec.observe_exec(pid)   # 0.1.2 (H7, H8): `touch -d`, `systemctl stop` en ráfaga (un readlink por exec)
            ransomware.observe_exec(pid)   # qué git borró en un almacén, aunque ya haya acabado
            weblog.observe_exec(pid)  # rev-caza-012d (W1): quién abre un registro web y sale en ms (una recarga)
            sessexec.observe_exec(pid)   # 0.1.3 (F2): the command line of a session tool (a dict lookup)
            comm = depinstall._comm(pid)
            depinstall.observe_exec(pid, comm=comm)   # 0.1.3: an install of dependencies and what descends from it (its name)
            newimage.quietly_observe(pid, comm)       # 0.1.3: a client of a container runtime (a set lookup)
            collect.observe_exec(pid, comm=comm)      # 0.1.3: a tool that packs, dumps or copies data
        elif what == PROC_EVENT_EXIT:
            if not privwatch.has_reader():
                procring.observe_exit(pid)
            weblog.observe_exit(pid)
            ransomware.observe_exit(pid)
            sessexec.observe_exit(pid, code)   # 0.1.3 (F2): when a run of a session tool ended, and how
            depinstall.observe_exit(pid)
    except Exception as _err:
        vitals.swallowed("execwatch._observe", _err)
        pass


def _ask(sock: socket.socket, times: int = 1) -> None:
    """Pide al núcleo los avisos por esa conexión."""
    payload = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, 4, 0) + struct.pack("=I", PROC_CN_MCAST_LISTEN)
    msg = struct.pack("=IHHII", 16 + len(payload), NLMSG_DONE, 0, 0, sock.getsockname()[0]) + payload
    for _ in range(times):
        sock.send(msg)


def _subscribe() -> socket.socket:
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
    sock.bind((0, CN_IDX_PROC))
    cnsilence.only_processes(sock)
    _ask(sock)
    _state["rcvbuf"] = _grow_buffer(sock)
    return sock


SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)  # x86_64 y arm64 (asm-generic)
NETLINK_RCVBUF = 8 * 1024 * 1024


def _grow_buffer(sock: socket.socket) -> int:
    """Un búfer que aguante los huecos de CPU: con SO_RCVBUF el kernel lo recorta a net.core.rmem_max (208 KB en Ubuntu
    y Debian), y en el laboratorio de saturación una tormenta de exec lo desbordaba mientras Arx esperaba su turno de
    CPU (techo de medio núcleo). Como root, SO_RCVBUFFORCE lo concede entero; solo ocupa memoria mientras hay cola."""
    for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, NETLINK_RCVBUF)
        except OSError:
            continue
        try:
            return sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError:
            return 0
    return 0


# ── qué proceso es ───────────────────────────────────────────────────────────
def _read(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _stat(pid: int) -> tuple[int, int] | None:
    """(ppid, inicio en ticks): el inicio distingue un proceso de otro que reutilice su pid."""
    raw = _read(f"/proc/{pid}/stat")
    try:
        fields = raw.rsplit(")", 1)[1].split()
        return int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        return None


def _owner(pid: int) -> str:
    try:
        return _user_name(os.stat(f"/proc/{pid}").st_uid)
    except OSError:
        return ""


def _user_name(uid: int) -> str:
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return ""


# Los argumentos que se guardan de cada exec: con tres, `bash -O extglob /tmp/x.sh` perdía el script (revisión de la
# fase 7). Sigma también ve más de la línea de órdenes.
ARGV_KEEP = 8


def describe(pid: int, root: str = "") -> dict | None:
    """Lo que hace falta para decidir, leído al instante: el proceso puede durar milisegundos. Su usuario (el uid),
    lo primero: un comando de claves breve ya habría terminado al final y saldría sin usuario. Después el cgroup:
    lo que no es de un servicio se descarta sin buscar el nombre del usuario (en una tormenta de exec de una sesión
    o un contenedor, cada búsqueda en la base de usuarios se pagaba por exec)."""
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None
    cg = next((ln[3:].strip().strip("/") for ln in textlines(_read(f"/proc/{pid}/cgroup"))
               if ln.startswith("0::")), "")
    if root:
        if not cg.startswith(root + "/"):
            return None
        cg = cg[len(root) + 1:]
    m = _SERVICE_RE.match(cg)
    if not m:
        return None
    user = _user_name(uid)
    st = _stat(pid)
    if not user or not st:
        return None
    ppid, start = st
    try:
        pexe = os.readlink(f"/proc/{ppid}/exe").removesuffix(" (deleted)")
    except OSError:
        pexe = ""
    argv, gone = _read(f"/proc/{pid}/cmdline", 1024).rstrip("\0").split("\0")[:ARGV_KEEP], False
    for _ in range(3):  # una cadena de exec rápida: que exe y argv sean del mismo programa
        try:
            now = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            gone = True  # ya terminó: argv puede ser del programa siguiente de la cadena
            break
        if now == exe:
            break
        exe, argv = now, _read(f"/proc/{pid}/cmdline", 1024).rstrip("\0").split("\0")[:ARGV_KEEP]
    for _ in range(ARGV_RETRIES):
        # Vivo y con cmdline vacío: se leyó en mitad de un exec (exe ya es el nuevo programa; sus argumentos aún no).
        # Decidir con argv vacío tomaba el envoltorio declarado del comando de claves por una shell desconocida
        # (sshd-config-lab, Ubuntu 24.04 y Debian 13, 0.0.9.1). Esa ventana del kernel dura microsegundos.
        if gone or argv not in ([], [""]):
            break
        time.sleep(ARGV_RETRY_S)
        try:
            now = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            gone = True
            break
        exe, argv = now, _read(f"/proc/{pid}/cmdline", 1024).rstrip("\0").split("\0")[:ARGV_KEEP]
    return {"pid": pid, "start": start, "exe": exe, "argv": argv, "user": user, "unit": m.group(1), "ppid": ppid,
            "parent_exe": pexe, **({"gone": True} if gone else {}),
            "parent_title": _read(f"/proc/{ppid}/cmdline", 512).replace("\0", " ").strip(),
            "parent_user": _owner(ppid)}


def _same_birth(pid: int, start: int) -> bool:
    st = _stat(pid)
    return bool(st) and st[1] == start


def _parent_is_manager(ev: dict) -> bool:
    """¿Lo lanzó un gestor de paquetes (su script no se acusa)? Su padre solo cuenta si sigue siendo un proceso nacido
    antes que él: un padre nace antes que su hijo, y uno nacido después es otro que reutiliza su pid (el padre de un
    evento que se mira en el barrido puede haber terminado). El inicio en ticks antes y después de mirarlo."""
    ppid, start = ev.get("ppid"), ev.get("start")
    if not ppid:
        return False
    if not isinstance(start, int) or isinstance(start, bool):
        return procring.package_manager(ppid)
    try:
        ppid = int(ppid)
    except (TypeError, ValueError):
        return False
    before = _stat(ppid)
    if before is not None and before[1] > start:
        return False
    if not procring.package_manager(ppid):
        return False
    after = _stat(ppid)
    return before is None or (after is not None and after[1] == before[1])


def _same_as_event(ev: dict) -> bool:
    """¿El pid del evento sigue siendo ese proceso? Con su inicio en el evento («start»), se comprueba (ticks de
    /proc/<pid>/stat), antes y después de leer de él lo que sea: un evento se mira también en el barrido, cuando su pid
    puede ser ya de otro. Sin «start», no se puede: como antes; si ya no está, lo que se lea de él falla solo."""
    start = ev.get("start")
    if not isinstance(start, int) or isinstance(start, bool):
        return True
    try:
        st = _stat(int(ev.get("pid")))
    except (TypeError, ValueError):
        return False
    return st is None or st[1] == start


def same_process(pid: int, exe: str, start: int) -> bool:
    st = _stat(pid)
    try:
        return bool(st) and st[1] == start and os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)") == exe
    except OSError:
        return False


def exe_now_if_same_birth(pid: int, start: int) -> str | None:
    """El exe actual si (pid, inicio) sigue siendo el mismo proceso, aunque haya hecho exec.

    `bash -c 'sleep 60'` hace exec en el mismo pid en microsegundos: un exe distinto con el mismo
    inicio no es otro proceso (la reutilización de pid cambia el inicio), es el señalado con otro
    programa — la transición no lo salva (B52, prueba real F2)."""
    st = _stat(pid)
    if not st or st[1] != start:
        return None
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None


# ── reglas ───────────────────────────────────────────────────────────────────
SSHD_CONFIG = "/etc/ssh/sshd_config"
_COMMAND_KEYS = ("authorizedkeyscommand", "authorizedprincipalscommand")
_USER_KEYS = ("authorizedkeyscommanduser", "authorizedprincipalscommanduser")
_CONFIG_LINE_RE = re.compile(r"^(\S+?)(?:\s*=\s*|\s+)(.+)$")


def config_commands(path: str | None = None, depth: int = 0, seen: set | None = None) -> tuple[set[str], bool]:
    """(comandos, seguro) que sshd_config declara, también dentro de bloques Match y de sus Include. `sshd -T`
    sin -C no ve los de un Match (lo típico con LDAP o sssd): solo con él, se congelarían esos logins."""
    import glob
    import shlex
    seen = set() if seen is None else seen
    path = path or SSHD_CONFIG
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        return set(), False
    commands, sure = set(), True
    seen.add(path)
    for raw in textlines(text):
        m = _CONFIG_LINE_RE.match(raw.split("#", 1)[0].strip())
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).strip()
        try:
            words = shlex.split(value)
        except ValueError:
            sure = False
            continue
        if key in _COMMAND_KEYS and words and words[0].lower() != "none":
            commands.add(words[0])
        elif key in _USER_KEYS and words and words[0] not in ("root", "0", "none"):
            commands.add(f"user:{words[0]}")  # con quién corre ese comando: nunca root
        elif key == "include":
            if depth >= 8:
                sure = False
                continue
            for pattern in words:
                pattern = pattern if pattern.startswith("/") else os.path.join(os.path.dirname(SSHD_CONFIG), pattern)
                seen.add(os.path.dirname(pattern))  # su directorio también: un fichero nuevo cambia su mtime
                for inc in sorted(glob.glob(pattern)):
                    if inc not in seen:
                        seen.add(inc)
                        more, ok = config_commands(inc, depth + 1, seen)
                        commands |= more
                        sure = sure and ok
    return commands, sure


_SEARCH_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_SKIP_WORDS = {"exec", "env", "command", "nohup", "then", "do", "else", "if", "while", "until", "time", "!", "{", "}"}
# un intérprete ejecuta lo que le den: cuenta solo con un script conocido, nunca suelto ni con `-c`
_INTERPRETER_RE = re.compile(r"^(?:sh|bash|dash|zsh|ksh|mksh|ash|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|"
                             r"node|nodejs|lua[0-9.]*|tclsh[0-9.]*|[gm]?awk)$")
# con estas, un intérprete o el cargador ejecutan código ajeno; sshd lanza sus comandos con un entorno mínimo
_INJECT_ENV = {"BASH_ENV", "ENV", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PERL5OPT", "PERL5LIB", "PERLLIB",
               "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH",
               "SHELLOPTS", "BASHOPTS", "PS4", "LUA_INIT", "LUA_PATH", "PHPRC", "PHP_INI_SCAN_DIR"}
_SYSTEM_PATH = set(_SEARCH_PATH.split(":")) | {"/usr/games", "/usr/local/games", "/snap/bin"}


def script_commands(path: str, depth: int = 0, seen: set | None = None) -> tuple[set[str], set[str]]:
    """Lo que un comando de claves ejecuta: (en su propio proceso, nombrado). En su proceso, el hijo directo de
    sshd: él mismo y lo que hace con `exec` (y lo que eso a su vez hace con `exec`). Nombrado: lo que lanza como
    hijo suyo, que nunca es hijo directo de sshd (ni dash ni bash hacen exec del último comando de un script).
    Su intérprete no: cuenta solo con el script (`_script_arg`), nunca suelto."""
    import shlex
    seen = set() if seen is None else seen
    real = os.path.realpath(path)
    runs, named = {path, real}, set()
    if real in seen or depth > 3:
        return runs, named
    seen.add(real)
    try:
        with open(real, "rb") as f:
            data = f.read(1 << 16)
    except OSError:
        return runs, named
    if not data.startswith(b"#!"):
        return runs, named  # un binario: solo él
    rest = data.decode("utf-8", "replace").partition("\n")[2]
    for line in textlines(rest):
        for seg in re.split(r"[;&|`()]|\$\(", line.split("#", 1)[0]):
            try:
                words = shlex.split(seg)
            except ValueError:
                continue
            replaces = False  # `exec prog`: prog sigue en el mismo proceso
            while words and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]) or words[0] in _SKIP_WORDS):
                replaces = replaces or words[0] == "exec"
                words.pop(0)
            if not words:
                continue
            cmd = words[0] if words[0].startswith("/") else shutil.which(words[0], path=_SEARCH_PATH)
            args = [w for w in words[1:] if w.startswith("/") and os.path.isfile(w)]
            # un intérprete con su script cuenta por el script (`python3 /opt/x.py`); suelto (`awk '…'`), por sí
            interp = bool(cmd) and bool(_INTERPRETER_RE.match(os.path.basename(cmd)))
            for target in (args if interp and args else [cmd] + args):
                if not (target and os.path.isfile(target) and (interp or os.access(target, os.X_OK))):
                    continue
                if replaces:
                    more_runs, more_named = script_commands(target, depth + 1, seen)
                    runs |= more_runs
                    named |= more_named
                else:
                    named |= {target, os.path.realpath(target)}
    return runs, named


def _shebang(path: str) -> tuple[str, str]:
    """(intérprete, argumento) del shebang de un script, como lo lee el kernel: el resto de la línea es uno."""
    try:
        with open(path, "rb") as f:
            first = f.read(256).split(b"\n", 1)[0].decode("utf-8", "replace")
    except OSError:
        return "", ""
    parts = first[2:].strip().split(None, 1) if first.startswith("#!") else []
    return (parts[0], parts[1].strip() if len(parts) > 1 else "") if parts else ("", "")


def _interpreters(path: str) -> set[str]:
    """Lo que el kernel ejecuta para un script: su intérprete y, con env, lo que env lanza."""
    interp, arg = _shebang(path)
    if not interp:
        return set()
    out = {os.path.realpath(interp)}
    if os.path.basename(interp) == "env":
        prog = next((w for w in arg.split() if not w.startswith("-") and "=" not in w), "")
        found = prog if prog.startswith("/") else shutil.which(prog, path=_SEARCH_PATH) if prog else None
        if found:
            out.add(os.path.realpath(found))
    return out


def _script_arg(exe: str, argv: list, known) -> str:
    """El script conocido que corre un intérprete: el de su shebang (`sh /ruta`, o `sh -e /ruta` con
    `#!/bin/sh -e` y solo ese argumento; con `#!/usr/bin/env python3`, env y luego python3) o un intérprete
    habitual con el script de primer argumento (`python3 /opt/x.py`). Nunca `sh -c …`, ni un programa
    cualquiera con un script conocido detrás."""
    real = os.path.realpath(exe)
    for i in (1, 2):
        script = argv[i] if len(argv) > i else ""
        if not script.startswith("/") or not known(script):
            continue
        interp, arg = _shebang(script)
        if i == 2 and (not interp or argv[1] != arg):
            continue
        if real in _interpreters(script) or (i == 1 and (_INTERPRETER_RE.match(os.path.basename(exe))
                                        or _INTERPRETER_RE.match(os.path.basename(real)))):
            return script
    return ""


def _injected_env(pid: int, start: int | None = None) -> list[str]:
    """Lo que en el entorno de un comando declarado le haría ejecutar otra cosa (BASH_ENV, LD_PRELOAD, un PATH
    con directorios que no son del sistema): eso no lo pone sshd. Con `start` (su inicio en ticks), solo del mismo
    proceso: un comando de claves dura milisegundos, y si su pid ya es de otro (reutilizado entre el exec y esta
    lectura), el entorno de ese otro no dice nada del comando (antes, un aviso crítico falso)."""
    if isinstance(start, int) and not _same_birth(pid, start):
        return []
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            data = f.read(1 << 16)
    except OSError:
        return []
    if isinstance(start, int) and not _same_birth(pid, start):
        return []   # se reutilizó mientras se leía
    found = set()
    for var in data.split(b"\0"):
        name, eq, value = var.decode("utf-8", "replace").partition("=")
        if not eq:
            continue
        if name in _INJECT_ENV or name.startswith("BASH_FUNC_"):
            found.add(name)
        elif name == "PATH" and any(d not in _SYSTEM_PATH for d in value.split(":")):
            found.add(name)
    return sorted(found)


def sshd_allowed(refresh: bool = False, hot: bool = False) -> set[str]:
    """Lo que sshd y PAM declaran que se ejecuta antes de autenticar. Se relee cada minuto. Si algo de esto no
    se pudo leer con certeza, `_allow["sure"]` queda en falso y la regla de sshd solo avisa (A#6)."""
    # en el camino caliente (un exec de sshd) solo se relee si cambió la configuración; por edad, en el barrido
    if not refresh and _allow["at"] and (hot or time.monotonic() - _allow["at"] < ALLOW_REFRESH_S) and not _changed():
        return _allow["paths"] | _accepted_now()
    paths = {"/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd"}
    sshd = runcmd.tool("sshd") or "/usr/sbin/sshd"
    try:
        r = runcmd.run([sshd, "-T"], capture_output=True, text=True, timeout=10)
        out, sure = r.stdout, r.returncode == 0 and bool(r.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        out, sure = "", False
    keys_cmds = set()
    for line in textlines(out):
        key, _, value = line.partition(" ")
        if key in _COMMAND_KEYS and value.strip() not in ("", "none"):
            keys_cmds.add(value.split()[0])
        elif key in _USER_KEYS and value.strip() not in ("", "none", "root", "0"):
            paths.add(f"user:{value.split()[0]}")
    read: set = {"/etc/pam.d"}
    declared, parsed = config_commands(seen=read)
    paths |= {d for d in declared if d.startswith("user:")}
    keys_cmds |= {d for d in declared if not d.startswith("user:")}
    sure = sure and parsed
    paths |= keys_cmds
    scripts: set = set()
    for cmd in keys_cmds:  # lo que esos comandos ejecutan, solo con su usuario, nunca con root (DEC#15)
        runs, named = script_commands(cmd, seen=scripts)
        paths |= {f"akc:{x}" for x in runs} | {f"akcn:{x}" for x in named}
    read |= scripts
    for text in _pam_stack("sshd"):
        for line in textlines(text):
            tokens = line.split("#", 1)[0].split()
            if "pam_exec.so" in tokens:
                cmd = next((t for t in tokens[tokens.index("pam_exec.so") + 1:] if t.startswith("/")), None)
                if cmd:
                    paths.add(cmd)
    from arx.modules import profile  # lo que una persona aceptó (vale con o sin usuario de claves) y lo aprendido
    st = profile.load()
    accepted = set(st.get("sshd_allowed") or [])
    paths |= accepted | {f"akc:{x}" for x in accepted}
    paths |= {f"akc:{x}" for x in st.get("sshd_akc_seen") or []}
    # los intérpretes de esos scripts: solo para un proceso que terminó antes de poder leer sus argumentos
    paths |= {f"akci:{i}" for p in [p[4:] for p in paths if p.startswith("akc:")] for i in _interpreters(p)}
    paths |= {os.path.realpath(p) for p in paths}
    files = read | {f"/etc/pam.d/{n}" for n in _PAM_SEEN}
    _allow.update(at=time.monotonic(), paths=paths, sure=sure, stamps=_stamps(files))
    return paths


def _accepted_now() -> set[str]:
    """Lo que una persona acaba de aceptar, sin esperar al barrido: `arx accept` corre en otro proceso, y con sshd
    por conexión cada login hasta entonces se congelaría (A#11). Un fichero pequeño: en el camino caliente, un stat."""
    from arx import config
    path = config.state_dir() / "sshd_accepted.json"
    try:
        mtime = statsig.sig(os.stat(path))
    except OSError:
        return set()
    if mtime != _allow.get("accepted_at"):
        accepted = {p for p in config.read_json(path).get("paths") or [] if isinstance(p, str) and p.startswith("/")}
        accepted |= {os.path.realpath(p) for p in accepted}
        _allow.update(accepted_at=mtime, accepted=accepted | {f"akc:{x}" for x in accepted})
    return _allow.get("accepted") or set()


def _stamps(files) -> dict:
    out = {}
    for f in files:
        try:
            out[f] = statsig.sig(os.stat(f))
        except OSError:
            out[f] = None
    return out


def _changed() -> bool:
    """¿Cambió algo de lo que se leyó? Un admin que añade un AuthorizedKeysCommand no espera un minuto."""
    stamps = _allow.get("stamps") or {}
    return not stamps or _stamps(stamps) != stamps


def sshd_sure() -> bool:
    """¿Se leyó la configuración de sshd con certeza? Si no, la regla de sshd solo avisa: nunca un login
    legítimo congelado por una lectura incompleta."""
    sshd_allowed(hot=True)
    return bool(_allow.get("sure"))


_PAM_SEEN: set = set()


def _pam_stack(name: str, depth: int = 0) -> list[str]:
    _PAM_SEEN.add(name)
    text = _read(f"/etc/pam.d/{name}", 65536)
    out = [text]
    if depth < 3:
        for inc in re.findall(r"^\s*@include\s+(\S+)", text, re.M):
            if re.fullmatch(r"[\w.-]+", inc):
                out += _pam_stack(inc, depth + 1)
    return out


def sshd_preauth(ev: dict, allowed: set[str] | None = None, sessions: bool | None = None) -> bool:
    """¿Es sshd, antes de autenticar, lanzando algo que no es suyo ni declarado? (el patrón de xz)"""
    if not SSH_UNIT_RE.match(ev["unit"]) or os.path.basename(ev["parent_exe"]) not in SSHD_PIECES:
        return False
    if os.path.basename(ev["exe"]) in SSHD_PIECES:
        return False
    allowed = sshd_allowed(hot=True) if allowed is None else allowed  # solo aquí: el resto de eventos no la necesitan
    key = (ev["pid"], ev.get("start"))
    argv = ev.get("argv") or []
    # El comando de claves corre con su AuthorizedKeysCommandUser (nunca root): esa señal no la cambia la
    # carrera de una cadena de exec rápida (envoltorio → programa real → cat), que al leer /proc ya va por el
    # final. Con ese usuario, en silencio solo lo que su comando puede ejecutar (o lo aprendido), en cada exec
    # de la cadena: un root que cambie a ese usuario para lanzar otra cosa no pasa. Fuera de eso, aviso sin
    # congelar: ningún login se bloquea.
    user = ev.get("user") or ""
    if user and user != "root" and f"user:{user}" in allowed:
        def akc(p):
            return f"akc:{p}" in allowed or f"akc:{os.path.realpath(p)}" in allowed
        exe = ev["exe"]
        # terminó antes de leerlo entero (una cadena breve: envoltorio → real → cat): con el intérprete de su
        # comando no se puede decir más, y no se avisa de cada login. Lo que solo guardó fanotify (sin argv) además
        # tiene que ser de una cadena que ya empezó como su comando: con notificación, el aviso del intérprete de
        # un script llega a veces después que el del script y va con el exec siguiente (sshd-config-lab, 0.0.9.1)
        # Con /proc leído en mitad del exec siguiente (exe ya es el intérprete y cmdline aún vacío: argv [""]) pasa
        # lo mismo, y también solo dentro de su cadena (sshd-config-lab, Ubuntu 24.04, 0.0.9.1)
        unread = ev.get("partial") or argv in ([], [""])
        gone = f"akci:{os.path.realpath(exe)}" in allowed and \
            ((ev.get("gone") and not ev.get("partial")) or (unread and key in _declared))
        # lo que el script solo nombra corre como hijo suyo: como hijo directo de sshd, solo dentro de la misma
        # cadena de exec que ya empezó como su comando (DEC#15)
        chained = key in _declared and any(f"akcn:{n}" in allowed for n in (exe, os.path.realpath(exe)))
        if not (akc(exe) or _script_arg(exe, argv, akc) or gone or chained):
            interp = _INTERPRETER_RE.match(os.path.basename(exe)) or \
                _INTERPRETER_RE.match(os.path.basename(os.path.realpath(exe)))
            script = argv[1] if len(argv) > 1 and argv[1].startswith("/") else ""
            # lo que se aprende: el script de un intérprete (nunca el intérprete suelto), o el programa
            ev["akc_unknown"], ev["akc_learn"] = True, (script or None) if interp else os.path.realpath(exe)
            return True
        bad = _injected_env(ev["pid"], ev.get("start"))
        if bad:
            ev["env_injected"] = bad
            return True
        _declared[key] = True  # lo que esta cadena ejecute después sigue siendo de su comando
        while len(_declared) > 4096:
            _declared.pop(next(iter(_declared)))
        return False
    if key in _declared:  # un comando declarado que se reemplaza (`exec` del binario real, o su última orden)
        return False

    def declared(p):
        return p in allowed or os.path.realpath(p) in allowed
    # un comando declarado, o uno que es un script: el kernel ejecuta el intérprete con el script como primer
    # argumento (`sh /usr/local/bin/akc`, o `sh -e /usr/local/bin/akc` con `#!/bin/sh -e`). Nunca `sh -c …`
    if declared(ev["exe"]) or _script_arg(ev["exe"], argv, declared):
        bad = _injected_env(ev["pid"], ev.get("start"))
        if bad:  # su entorno le haría ejecutar otra cosa: aviso crítico, sin congelar (un login legítimo, nunca)
            ev["env_injected"] = bad
            return True
        _declared[key] = True
        while len(_declared) > 4096:
            _declared.pop(next(iter(_declared)))
        return False
    title = ev.get("parent_title") or ""
    if "@" in title:  # sesión ya autenticada (sin pam_systemd se queda en este cgroup)
        return False
    if sessions is None:
        sessions = os.path.isdir("/run/systemd/sessions")
    # con logind, lo autenticado se va a session-N.scope; sin él, solo cuenta un título de antes de autenticar
    return sessions or bool(_PREAUTH_TITLE_RE.search(title))


# W3 (0.1.0): un servidor que NUNCA lanza intérpretes y lanza uno directamente: proc_open("python3 …") o popen("perl …")
# desde un webshell PHP, sin pasar por sh. Fuera quedan los que sí lo hacen de forma legítima: apache2, httpd, lighttpd o
# fcgiwrap ejecutan CGI en Perl o Python por petición; una aplicación Python que lanza Python es su vida normal. Para
# esos vale el aprendizaje por servicio (profile): solo avisa de lo que ese servicio no lanzaba.
_NATIVE_SERVER_RE = re.compile(r"^(?:nginx|caddy|haproxy|php-fpm[0-9.]*|postgres|mysqld|mariadbd|redis-server|"
                               r"mongod)$")
_WEB_INTERPRETER_RE = re.compile(r"^(?:python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|"
                                 r"[gm]?awk|tclsh[0-9.]*|expect)$")


def webshell(ev: dict) -> bool:
    """Un servidor web o una base de datos que, con su usuario de servicio, lanza una shell, un descargador o (si es un
    servidor nativo) directamente un intérprete."""
    from arx.modules import provenance, webworkers
    child, parent = os.path.basename(ev["exe"]), os.path.basename(ev["parent_exe"])
    if ev.get("parent_user") not in _SERVICE_USERS and not (
            ev.get("parent_user") not in (None, "root") and webworkers.serves(ev.get("unit"))):
        return False   # la cuenta de cada sitio no sale en ninguna lista: la dice la unidad en la que corre
    if child in _DOWNLOADERS_AND_SHELLS and provenance._NET_PARENT_RE.match(parent):
        return True
    # php-fpm lanzando el php de línea de órdenes de su misma versión es raro pero existe (colas de trabajo): no basta
    return bool(_NATIVE_SERVER_RE.match(parent) and _WEB_INTERPRETER_RE.match(child)
                and not (parent.startswith("php-fpm") and child.startswith("php")))


# ── un intérprete que lee su script de un sitio escribible (W12, 0.1.0) ──────────────────────────────────────────
# El gate niega EJECUTAR un fichero de /tmp a un servicio; `sh /tmp/x.sh` es un exec de /bin/sh, que lee el script: el
# rodeo de siempre (y el de Atomic Red Team, T1059.004 «New script file in the tmp directory»). Lo que se mira: un
# intérprete con un script de primer argumento (tras sus opciones) que está en un sitio donde cualquiera puede escribir.
# Nunca el código en línea (`-c`, `-e`, `-m`…: es otra cosa), ni un hijo de un gestor de paquetes de verdad (los
# scriptlets de rpm son `/bin/sh /var/tmp/rpm-tmp.XXXX`).
_SCRIPT_INTERPRETER_RE = re.compile(r"^(?:sh|dash|bash|zsh|ksh|mksh|ash|python[0-9.]*|perl[0-9.]*|php[0-9.]*|"
                                    r"ruby[0-9.]*|node|nodejs|lua[0-9.]*|tclsh[0-9.]*|"
                                    r"awk|gawk|mawk|nawk|original-awk)$")
# Por familia de intérprete: las letras de código en línea (también agrupadas: `bash -ec`, `perl -pe`), las opciones
# que se llevan el argumento siguiente (`bash -O extglob`, `python3 -W ignore`, `perl -I /tmp`, `ruby -r x`) y la que
# nombra el script (`php -f /tmp/x.php`).
_SHELLS = ("sh", "dash", "bash", "zsh", "ksh", "mksh", "ash")
# las opciones largas de bash y zsh (bash las admite también con un solo guion: `bash -norc /tmp/x.sh`), y las que
# llevan su valor en el argumento siguiente
_SHELL_LONG = frozenset({"debug", "debugger", "dump-po-strings", "dump-strings", "emulate", "help", "init-file", "login",
                         "noediting", "noprofile", "norc", "posix", "protected", "rcfile", "restricted", "verbose",
                         "version", "wordexp"})
_SHELL_LONG_ARG = frozenset({"emulate", "init-file", "rcfile"})
_AWKS = ("awk", "gawk", "mawk", "nawk", "original-awk")
_FAMILIES = (
    (_SHELLS, "c", {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}, None),
    (("python",), "cm", {"-W", "-X", "--check-hash-based-pycs"}, None),
    (("perl",), "eE", {"-I", "-M", "-m"}, None),
    (("php",), "rBRE", {"-c", "-d", "-z", "-t", "-S", "-T", "-b", "--php-ini", "--define", "--zend-extension", "--docroot",
                        "--server"}, "fF"),
    (("ruby",), "e", {"-I", "-r", "-C", "-E", "-X", "--encoding", "--external-encoding", "--internal-encoding"}, None),
    (("node", "nodejs"), "ep", {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C",
                                "--conditions", "--input-type"}, None),
    (("lua",), "e", {"-l"}, None),
    (("tclsh",), "", set(), None),
    (_AWKS, "", {"-f", "-E", "-i", "-l", "-W", "-F", "-v", "-e"}, None),
)
# las letras cuyo valor, si lo llevan, va siempre pegado (`perl -i.bak`, `ruby -W0`): lo que las sigue no son más letras
_GLUED = {"perl": "xiFCDV:", "ruby": "iFx:"}
_ONE_MORE = {"ruby": "K"}      # las que se llevan solo el carácter que las sigue (`ruby -Ku`)
_INLINE_LONG = frozenset({"--command", "--eval", "--print", "--run", "--process-code", "--process-begin", "--process-end"})
_SCRIPT_LONG = ("--file", "--process-file")      # las largas de php que nombran su script
WRITABLE_ZONES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/")
# un script que es una tubería o una sustitución de procesos (`bash <(curl …)`): /dev/fd/63, /proc/self/fd/63
_FD_SCRIPT_RE = re.compile(r"^/(?:dev/fd|proc/(?:self|\d+)/fd)/\d+$")


def _in_writable_zone(path: str) -> bool:
    return path.startswith(WRITABLE_ZONES)


def _family(interp: str) -> tuple[str, set, str | None]:
    """(letras en línea, opciones con argumento, letras que nombran el script) de un intérprete."""
    for names, letters, takes_arg, script_flag in _FAMILIES:
        if any(interp == n or (n in ("python", "perl", "php", "ruby", "lua", "tclsh") and interp.startswith(n))
               for n in names):
            return letters, takes_arg, script_flag
    return "", set(), None


def _shell_script(args: list[str]) -> tuple[str | None, bool]:
    """Lo mismo que _script_argument, como lo lee una shell: con `-s` las órdenes vienen por su entrada y lo demás son
    argumentos; cada «o» de un grupo (`-eo pipefail`) se lleva uno; `-` acaba las opciones, como `--`."""
    i, stdin = 0, False
    while i < len(args):
        arg = args[i]
        if arg in ("-", "--"):
            i += 1
            break
        if not arg.startswith(("-", "+")):
            break
        name = arg.lstrip("-")
        if arg.startswith("-") and name.partition("=")[0] in _SHELL_LONG:
            i += 2 if name in _SHELL_LONG_ARG else 1
            continue
        if arg.startswith("--"):
            if arg.partition("=")[0] in _INLINE_LONG:
                return None, True
            i += 1
            continue
        if arg.startswith("-"):
            if "c" in name:
                return None, True
            stdin = stdin or "s" in name
        i += 1 + arg.count("o") + arg.count("O")
    return (args[i] if i < len(args) and not stdin else None), False


def _awk_script(args: list[str]) -> tuple[str | None, bool]:
    """Lo mismo, como lo lee awk: su programa es el primer argumento, salvo con `-f`, `-E` o sus nombres largos; lo que
    queda son sus datos."""
    i, inline = 0, True
    while i < len(args) and args[i].startswith("-") and args[i] not in ("-", "--"):
        arg, i = args[i], i + 1
        if arg.startswith("--"):
            name, given, value = arg[2:].partition("=")
            takes = name in ("file", "exec", "include", "load", "source", "assign", "field-separator")
            script = name in ("file", "exec")
        else:
            at = next((n for n, c in enumerate(arg[1:], 1) if c in "fEilWFvedDLop"), len(arg) - 1)
            name, value = arg[at], arg[at + 1:]
            given, takes, script = value, name in "fEilWFve", name in "fE"
            if name == "W" and (value or args[i:i + 1] == ["exec"]):       # mawk -W exec X, gawk -W file=X
                i, value = (i, value) if value else (i + 1, "exec")
                name, given, value = value.partition("=")
                takes = script = name in ("file", "exec")
        if takes and not given:
            value, i = args[i] if i < len(args) else "", i + 1
        if script:
            if value and value not in ("-", "/dev/stdin"):
                return value, False
            inline = False
    return None, inline


def _grouped(arg: str, inline: str, takes_arg: set, glued: str, one: str, names: str) -> tuple[bool, int, int]:
    """Un argumento de letras (`-pe`, `-MData::Dumper`): (¿hay código en línea?, cuántos argumentos ocupa, dónde empieza el
    nombre del script o 0). La primera que lleva valor se queda con lo que la sigue o, si no la sigue nada, con el argumento
    siguiente."""
    skip = False
    for at, letter in enumerate(arg[1:], 2):
        if skip:
            skip = False
            continue
        if letter in inline:
            return True, 1, 0
        if letter in names:
            return False, 1, at
        if letter in glued:
            break
        if arg[0] + letter in takes_arg:
            return False, 1 if arg[at:] else 2, 0
        skip = letter in one
    return False, 1, 0


def _script_argument(interp: str, argv: list) -> tuple[str | None, bool]:
    """(el script que nombra la línea de órdenes, ¿es código en línea?). (None, False): lee el programa de su entrada
    (`python3 - datos.json`), y lo demás son sus argumentos."""
    inline, takes_arg, script_flag = _family(interp)
    glued, one = (next((letters for name, letters in of.items() if interp.startswith(name)), "") for of in (_GLUED, _ONE_MORE))
    args = [a for a in argv if isinstance(a, str)][1:]
    if interp in _SHELLS:
        return _shell_script(args)
    if interp in _AWKS:
        return _awk_script(args)
    i = 0
    while i < len(args):
        arg = args[i]
        code, took, at = _grouped(arg, inline, takes_arg, glued, one, script_flag or "") \
            if arg.startswith("-") and not arg.startswith("--") else (False, 1, 0)
        long, given, value = arg.partition("=")
        if long in _INLINE_LONG or code:
            return None, True   # código en línea (`sh -c`, `bash -ec`, `python3 -m`, `perl -pe`, `php -r`…)
        if script_flag and long in _SCRIPT_LONG and given:
            return value or None, False
        if at or script_flag and long in _SCRIPT_LONG:
            return (at and arg[at:]) or (args[i + 1] if i + 1 < len(args) else None), False
        if arg in takes_arg:   # `--rcfile=/x` lleva el valor dentro: es una opción más
            i += 2   # la opción y su valor
            continue
        if arg == "-" or (arg == "--" and interp.startswith("php")):
            return None, False
        if arg == "--":
            return (args[i + 1] if i + 1 < len(args) else None), False
        if arg.startswith("-") or arg.startswith("+"):
            i += took
            continue
        return arg, False
    return None, False


# Lo descargado o decodificado que entra a un intérprete por una tubería (`curl … | bash`, `echo … | base64 -d | sh`):
# el instalador de casi todo malware de servidor. Llega casi siempre como `sh -c "…"` de quien lo lanzó: el intérprete
# no tiene script (lee su entrada) y la línea de su padre lo delata.
_PIPED_SOURCE = r"(?:\b(?:curl|wget|fetch|tftp|ftp)\b|\bbase64\s+(?:-\w*d\w*|--decode)\b|\bxxd\s+-r\b|\bopenssl\s+[^|]*-d\b)"
_PIPED_INTO = (r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:\S*/)?(?:sh|dash|bash|zsh|ksh|mksh|ash|python[0-9.]*|"
               r"perl[0-9.]*|php[0-9.]*|ruby[0-9.]*|node|nodejs)\b")
_PIPED_RE = re.compile(_PIPED_SOURCE + r"[^;&]*?" + _PIPED_INTO)
_SUBST_RE = re.compile(r"(?:^|\s)(?:\S*/)?(?:sh|dash|bash|zsh|ksh|mksh|ash|python[0-9.]*|perl[0-9.]*|php[0-9.]*|ruby[0-9.]*|"
                       r"node|nodejs)\s+(?:-\S+\s+)*<\(\s*[^)]*" + _PIPED_SOURCE)


def _piped(ev: dict) -> str | None:
    title = str(ev.get("parent_title") or "")
    if _SUBST_RE.search(title):   # `bash <(curl …)`: lo descargado llega por /dev/fd/N
        return "| " + " ".join(title.split())[:200]
    if not _PIPED_RE.search(title):
        return None
    try:   # si se puede ver, su entrada tiene que ser una tubería (no un `bash` cualquiera de ese mismo padre)
        # (solo la de ESE proceso: la de otro que ya tenga su pid no dice nada de él, como si no se pudiera ver)
        if _same_as_event(ev):
            fd0 = os.readlink(f"/proc/{ev['pid']}/fd/0")
            if _same_as_event(ev) and not fd0.startswith("pipe:"):
                return None
    except (OSError, KeyError, TypeError):
        pass
    return "| " + " ".join(title.split())[:200]


def script_root(pid, start: int | None = None) -> str:
    """«host» si el proceso ve el mismo sistema de ficheros que Arx (mismo espacio de montajes y misma raíz), «own» si
    no (un contenedor, un chroot, un servicio con PrivateTmp), «unknown» si ya no se puede saber. Se mira al detectarlo,
    mientras vive: después, la ruta de su script en el host puede ser OTRO fichero (tercera ronda, S-7). Con `start`
    (su inicio en ticks), solo de ese proceso: si su pid ya es de otro, o pasa a serlo mientras se mira, «unknown»."""
    def same() -> bool:   # si ya no está, lo que se lea de él falla solo («unknown»)
        if not isinstance(start, int) or isinstance(start, bool):
            return True
        st = _stat(int(pid))
        return st is None or st[1] == start
    try:
        if not same():
            return "unknown"
        same_ns = os.readlink(f"/proc/{pid}/ns/mnt") == os.readlink("/proc/self/ns/mnt")
        if not same():
            return "unknown"
        if not same_ns:        # con otro espacio de montajes no hace falta mirar su raíz
            return "own"
        from arx.modules import fsworker   # revisión L4 ronda 2 (N8): la raíz de otro, por el trabajador
        a, b = fsworker.stat(f"/proc/{int(pid)}/root"), os.stat("/")
        if not same():
            return "unknown"
    except (OSError, TypeError, ValueError):
        return "unknown"
    if a is None:
        return "unknown"
    return "host" if (a["dev"], a["ino"]) == (b.st_dev, b.st_ino) else "own"


def writable_script(ev: dict) -> str | None:
    """La ruta del script que este intérprete lee de un sitio escribible; «| <orden>» si lo que lee le llega por una
    tubería (o una sustitución de procesos) desde una descarga o una decodificación; si no, None."""
    interp = os.path.basename(str(ev.get("exe") or ""))
    if not _SCRIPT_INTERPRETER_RE.match(interp):
        return None
    script, inline = _script_argument(interp, ev.get("argv") or [])
    if inline:
        return None
    if not script or _FD_SCRIPT_RE.match(script):
        piped = _piped(ev)
        return None if not piped or _parent_is_manager(ev) else piped
    # lo que sale de /proc/<pid> (su directorio de trabajo, su raíz) solo vale si sigue siendo ESE proceso, antes y
    # después de leerlo: un evento también se mira en el barrido, y su pid puede ser ya de otro (como _injected_env)
    if not script.startswith("/"):
        try:
            cwd = os.readlink(f"/proc/{ev['pid']}/cwd") if _same_as_event(ev) else None
        except (OSError, KeyError, TypeError):
            return None
        if cwd is None or not _same_as_event(ev):
            return None
        script = os.path.join(cwd, script)
    path = os.path.normpath(script)
    if not _in_writable_zone(path):
        try:   # un enlace en /usr/local/bin que lleva a /tmp cuenta como /tmp (visto desde la raíz del proceso)
            from arx.modules import fsworker   # ronda 2 (N8): por el trabajador, nunca dentro del FUSE de otro
            if not _same_as_event(ev):
                return None
            real = fsworker.realpath(f"/proc/{int(ev['pid'])}/root{path}") or path   # sin resolver: su ruta, como antes
            real = real.split(f"/proc/{ev['pid']}/root", 1)[-1] or real
        except (OSError, KeyError, TypeError, ValueError):
            return None
        if not _same_as_event(ev):
            return None
        if not _in_writable_zone(real):
            if _parent_is_manager(ev):
                return None
            age = fresh_unowned_script(path, f"/proc/{ev.get('pid')}/root")
            if age is None:
                return None
            # lo escribió una persona de Arx con la ventana de su cuenta abierta, desde la sesión que la abrió: es su
            # despliegue y no se para (lo dice el registro: script_authorized)
            from arx.modules import opwrites
            if (who := opwrites.authorized(real, root=f"/proc/{ev.get('pid')}/root")) is not None:
                if not _same_as_event(ev):
                    return None
                ev["script_authorized"] = {**who, "script": path, "age": age}
                return None
            if not _same_as_event(ev):
                return None    # lo de su raíz (el script reciente, sin dueño) se leyó de otro proceso
            ev["script_fresh"] = age   # B101: bajado y ejecutado, aunque no sea en /tmp
            ev["script_root"] = script_root(ev.get("pid"), ev.get("start"))
            return path
    if _parent_is_manager(ev):
        return None
    ev["script_root"] = script_root(ev.get("pid"), ev.get("start"))
    return path


# B101 (ATT&CK, «Linux Download File and Run»): `curl -sO …/atomic.sh; bash atomic.sh` desde un servicio, en
# su directorio de trabajo (no en /tmp), no se veía. Un script que ningún paquete instaló y que se escribió hace unos
# minutos es lo que deja quien baja y ejecuta. Lo que un servicio hace así a diario (un agente de configuración) lo
# aprende su perfil como los scripts de /tmp.
FRESH_SCRIPT_S = 900


def fresh_unowned_script(path: str, root: str = "") -> int | None:
    """Segundos desde que se escribió el script si es reciente (FRESH_SCRIPT_S) y ningún paquete lo instaló; None si
    no, o si no se puede saber (dpkg/rpm ocupado: no se acusa a ciegas)."""
    import time as _time
    try:
        st = os.stat(f"{root}{path}")
    except OSError:
        return None
    age = _time.time() - max(st.st_mtime, st.st_ctime)
    if age < 0 or age > FRESH_SCRIPT_S:
        return None
    from arx.modules import pkgdb
    try:
        if pkgdb.owner(path):
            return None
    except Exception as _err:  # noqa: BLE001 - sin respuesta del gestor de paquetes, no se acusa
        vitals.swallowed("execwatch.fresh_unowned_script", _err)
        return None
    return int(age)


# ── el hilo y la cola ────────────────────────────────────────────────────────
def descendants(pid: int, deadline: float | None = None) -> list[int]:
    """Los procesos que cuelgan de `pid` (hijos, nietos…), leídos de /proc. Con `deadline` (time.monotonic), lo que dé
    tiempo a leer: primero los números mayores que el suyo, donde están los que acaba de crear."""
    children: dict[int, list[int]] = {}
    try:
        names = [int(n) for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return []
    names.sort(key=lambda p: (p < pid, p))
    for p in names:
        if deadline is not None and time.monotonic() > deadline:
            break
        st = _stat(p)
        if st:
            children.setdefault(st[0], []).append(p)
    # 0.1.2 (revisión de seguridad S4): también por el padre de NACIMIENTO (born): un hijo que hizo doble fork y quedó
    # colgando de init sigue siendo de la familia
    try:
        alive = set(names)
        with born._lock:
            for tgid, e in born._alive.items():
                par = e.get("parent")
                if par is not None and tgid in alive and tgid not in children.get(par, ()):
                    children.setdefault(par, []).append(tgid)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("execwatch.descendants", _err)
        pass
    out, todo, seen = [], [pid], set()
    while todo:
        for c in children.get(todo.pop(), []):
            if c not in seen:
                seen.add(c)
                out.append(c)
                todo.append(c)
    return out


FREEZE_BUDGET_S = 0.5
MAX_FAMILY = 1024


def freeze_family(pid: int) -> list[dict]:
    """Congela a `pid` y a lo que ya hubiera lanzado: un `sh -c` crea su hijo en menos de un milisegundo,
    antes de que nadie lo pare. Se repasa hasta que no aparezca nadie nuevo, con tope de vueltas, de tiempo
    y de procesos: un bucle de forks no puede colgar a Arx (lo que quede lo atrapa el cgroup congelado)."""
    family: list[dict] = []
    seen = {pid}
    deadline = time.monotonic() + FREEZE_BUDGET_S
    for _ in range(5):
        # lo que dio tiempo a encontrar se para siempre; el plazo decide si se da otra vuelta
        new = [c for c in descendants(pid, deadline) if c not in seen][:MAX_FAMILY - len(family)]
        if not new:
            break
        for c in new:
            seen.add(c)
            st = _stat(c)
            try:
                exe = os.readlink(f"/proc/{c}/exe").removesuffix(" (deleted)")
            except OSError:
                continue
            # por pidfd y con el nacimiento que acabamos de leer: si murió y su número lo heredó otro, no le llega
            # (sin nacimiento, con el ejecutable: este proceso aún puede hacer exec y seguir siendo el mismo)
            tok = _hot_intent(c, st[1] if st else None, exe)   # 0.1.2 · estado: la intención antes de la señal
            if not procsig.send(c, signal.SIGSTOP, **({"birth": st[1]} if st else {"exe": exe})):
                _drop_hot(tok)
                continue
            family.append({"pid": c, "exe": exe, "start": st[1] if st else None})
        if time.monotonic() > deadline:
            break
    return family


def _hot_intent(pid: int, birth, exe: str):
    """0.1.2 · estado (revisión): un SIGSTOP en caliente también se anota antes (response.hot_stop_intent)."""
    try:
        from arx.modules import response
        return response.hot_stop_intent(pid, birth, exe, "exec")
    except Exception as _err:  # noqa: BLE001 - anotar nunca impide parar
        vitals.swallowed("execwatch._hot_intent", _err)
        return None


def _drop_hot(tok) -> None:
    if tok:
        try:
            from arx.modules import response
            response._drop_intent(tok)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("execwatch._drop_hot", _err)
            pass


def freeze(ev: dict) -> bool:
    """Para otros vigías (ransomware): congela YA ese proceso (pid + ejecutable + nacimiento), lo que lanzó y su scope;
    el barrido solo registra lo hecho. Rellena `family`, `scope` y `scope_frozen` en `ev`."""
    return _freeze(ev)


def _freeze(ev: dict) -> bool:
    if ev["pid"] in (os.getpid(), 1):
        return False
    if not same_process(ev["pid"], ev["exe"], ev["start"]):
        current = exe_now_if_same_birth(ev["pid"], ev["start"]) if isinstance(ev.get("start"), int) else None
        if not current:
            return False
        ev["execed_to"] = current  # hizo exec antes del SIGSTOP: se congela lo que corre ahora
    # por pidfd, con el nacimiento (el mismo proceso aunque haga exec): lo que murió y vio su número reutilizado no recibe nada
    tok = _hot_intent(ev["pid"], ev.get("start") if isinstance(ev.get("start"), int) else None,
                      ev.get("execed_to") or ev["exe"])   # 0.1.2 · estado: la intención antes de la señal
    if not procsig.send(ev["pid"], signal.SIGSTOP,
                        **({"birth": ev["start"]} if isinstance(ev.get("start"), int) else {"exe": ev["exe"]})):
        _drop_hot(tok)
        return False
    if ev.get("ts"):  # el kernel fecha el exec con el mismo reloj monotónico: lo que tardó el SIGSTOP
        ev["latency_ms"] = max(0, (time.monotonic_ns() - ev["ts"]) // 1_000_000)
    ev["family"] = freeze_family(ev["pid"])
    # su scope congelado, ya: un SIGSTOP lo deshace cualquier cómplice con un SIGCONT; un cgroup congelado, no.
    # El barrido solo registra lo hecho.
    try:
        from arx.modules import response
        if _state.get("confine") is None:
            _state["confine"] = response._can_confine()
        scope = response._adopt_into_scope(ev["pid"], [m["pid"] for m in ev["family"]]) if _state["confine"] else None
        if scope:
            ev["scope"] = scope
            ev["scope_frozen"] = response._freeze_cgroup(scope["path"], True)
    except Exception as _err:
        vitals.swallowed("execwatch._freeze", _err)
        pass
    return True


def _hot_handle(ev: dict, why: str) -> None:
    """Lo congelado por el vigilante se registra YA, con su bloqueo liberable: el barrido tarda hasta
    30 s en verlo, y un stop de Arx en medio lo perdería — congelado, sin incidente y sin forma de
    soltarlo (B45, prueba real F2). handled_hot: el barrido no lo cuenta dos veces."""
    try:
        from arx.modules import intrusion, profile, response
        finding = profile._exec_finding(ev, why)
        response.handle(finding, enforce=True)
        ev["handled_hot"] = True
        intrusion.note_now([finding])   # la cadena del actor: lo congelado en caliente no sale en el barrido
    except Exception as _err:
        vitals.swallowed("execwatch._hot_handle", _err)
        pass  # si esto falla, el barrido de siempre sigue cubriendo el registro


def set_wake(fn) -> None:
    """guard registra aquí cómo adelantar su barrido: lo que solo el barrido juzga (un programa que corre desde memoria,
    un minero por su nombre o su línea de órdenes) no espera hasta 30 s (execution-lab: memfd a los 18 s, minero a
    los 30 s)."""
    _state["wake"] = fn
    privwatch.set_wake(fn)   # 0.1.2 (H1): una escalada parada no espera al barrido para registrarse


def urgent_exec(ev: dict) -> bool:
    """¿Un exec que el barrido tiene que mirar ya? Desde memoria (menos el runc que se re-ejecuta así al arrancar un
    contenedor) o un minero por su nombre o su línea de órdenes."""
    exe = str(ev.get("exe") or "")
    if exe.startswith("/memfd:") and "runc_cloned" not in exe:
        return True
    from arx.modules import sensors   # perezoso: sensors importa este módulo
    argv = " ".join(a for a in (ev.get("argv") or []) if isinstance(a, str))
    return bool(sensors._MINER_NAMES.match(os.path.basename(exe)) or sensors._MINER_ARGS.search(argv))


def set_hot_verdict(fn) -> None:
    """profile registra aquí (None lo quita) el veredicto en caliente: dado un exec, dice si hay que
    pararlo ya. Una reverse shell no espera al siguiente barrido (B44, prueba real F2)."""
    _state["hot_fn"] = fn


def _is_loader(exe: str) -> bool:
    """El cargador ELF (ld-linux, ld-musl, ld.so) lo abre el kernel por el binario: no es otro programa."""
    from arx.modules import execfanwatch
    return execfanwatch.is_loader(exe)


def _complete_partial(ev: dict) -> dict:
    """Resuelve nombres fuera del permiso fanotify; dentro solo se guardaron uid numéricos."""
    import pwd

    def username(uid):
        if uid is None:
            return ""
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    if "user" not in ev:
        ev["user"] = username(ev.get("uid"))
    if "parent_user" not in ev:
        ev["parent_user"] = username(ev.get("parent_uid"))
    ev["argv"] = []  # lo leído antes de terminar exec sería del programa anterior: nunca se usa
    ev["parent_title"] = ""
    ran = next((e for e in reversed(_ran(ev["pid"], ev.get("start"))) if _is_program(e, ev.get("exe"))), None)
    if ran:
        _from_kernel(ev, ran)
    return ev


# ── 0.1.3 (A24): lo que el núcleo apuntó en el propio exec (origin) ──────────
# Un proceso que ya no está no tiene /proc que leer: sus argumentos y su padre salen del registro de ese mismo exec.
RING_FRESH_S = 5.0
_judged: collections.OrderedDict = collections.OrderedDict()   # (pid, inicio) → el último exec suyo sacado del anillo


def _ran(pid: int, start: int | None = None) -> list[dict]:
    from arx.modules import origin
    if not origin.watching("exec"):
        return []
    origin.pump()
    return origin.execs_of(pid, start)


def _is_program(e: dict, exe: str | None) -> bool:
    """¿Es ese exec el del programa `exe` (la ruta que da /proc, sin enlaces)?"""
    from arx.modules import origin
    if not exe:
        return False
    path = origin.full_path(e)
    if path == exe or os.path.realpath(path) == exe:
        return True
    try:
        return os.stat(exe).st_ino == e["inode"] and os.path.basename(exe) == os.path.basename(os.path.realpath(path))
    except OSError:
        return False


def _from_kernel(ev: dict, ran: dict) -> None:
    ev["argv"] = [a[:1024] for a in ran["argv"][:ARGV_KEEP]]
    if ran["cut"]:
        ev["argv_cut"] = True
    ev.setdefault("ppid", ran["ppid"])
    if ev.get("ppid") != ran["ppid"]:       # lo adoptó otro al morir quien lo lanzó: el padre es el del exec
        ev.update(ppid=ran["ppid"], parent_exe="")
    parent = [e for e in _ran(ran["ppid"], ran["parent_start"]) if e["ktime"] <= ran["ktime"]]   # lo que era entonces
    if parent:
        from arx.modules import origin
        ev["parent_exe"] = ev.get("parent_exe") or origin.program_of(ran["ppid"], ran["parent_start"], ran["ktime"]) or ""
        # el título de un sshd lo escribe él después de su exec: el del exec diría otra cosa de su fase
        if os.path.basename(parent[-1]["path"]) not in SSHD_PIECES and origin.whole(parent[-1]["ktime"], ran["ktime"]):
            ev["parent_title"] = " ".join(parent[-1]["argv"])[:512].strip()
    if not ev.get("parent_exe"):
        st = _stat(ran["ppid"])
        try:
            exe = os.readlink(f"/proc/{ran['ppid']}/exe").removesuffix(" (deleted)")
        except OSError:
            exe = ""
        ev["parent_exe"] = exe if st and st[1] == ran["parent_start"] else ""


def _from_ring(pid: int, root: str) -> list[dict]:
    """Los exec de un servicio de los que no quedó nada más que su registro del núcleo: ya terminó y ni /proc ni fanotify
    llegaron. Del más reciente al más viejo, cada uno una sola vez; un proceso parcial, para la historia, nunca para
    contenerlo."""
    got = _ran(pid)
    if not got or got[-1]["ago_s"] > RING_FRESH_S:
        return []
    start = got[-1]["start"]
    done = _judged.get((pid, start), 0)
    fresh = [e for e in got if e["start"] == start and e["ktime"] > done]
    if not fresh:
        return []
    _judged[(pid, start)] = fresh[-1]["ktime"]
    while len(_judged) > PENDING_MAX:
        _judged.popitem(last=False)
    unit = _service_of(fresh[-1]["cg2"], root)
    if not unit:
        return []
    out = []
    for e in reversed(fresh):
        from arx.modules import origin
        ev = {"pid": pid, "start": start, "exe": origin.program_path(e), "user": _user_name(e["uid"]), "unit": unit,
              "uid": e["uid"], "ppid": e["ppid"], "parent_exe": "", "parent_title": "", "parent_user": "",
              "partial": True, "gone": True}
        _from_kernel(ev, e)
        out.append(ev)
    return out


def _service_of(cg2: int, root: str) -> str | None:
    """La unidad de un cgroup de segundo nivel con la ruta que da `describe`, o None si no es la de un servicio."""
    from arx.modules import modguard, selfprotect
    unit = modguard.unit_of(cg2)
    if not unit:
        return None
    if "/" not in unit:
        top = next((t for t in ("system.slice", "arx.slice")
                    if selfprotect._cg_isdir(f"{selfprotect.CGROUP_ROOT}/{t}/{unit}")), "system.slice")
        unit = f"{top}/{unit}"
    if root:
        if not unit.startswith(root + "/"):
            return None
        unit = unit[len(root) + 1:]
    m = _SERVICE_RE.match(unit)
    return m.group(1) if m else None


def handle_pid(pid: int, root: str, enforce, ts: int | None = None, wait: bool = True, late: bool = False,
               last: bool = False):
    """El evento de un exec confirmado por netlink, o None. `wait=False` (el lector): si el proceso ya terminó y su
    aviso de fanotify aún no está, devuelve PENDING en vez de dormir; el lector lo reintenta con `late=True` (solo el
    aviso: /proc ya no dirá nada). Dormir aquí 30 ms por cada exec breve de una sesión o un contenedor (que no son de
    un servicio: su aviso nunca llega) dejaba al lector en unos 30 exec/s y netlink desbordaba (laboratorio de
    saturación, 0.0.9.1: el hilo pasaba el 99 % del tiempo en esa espera).
    `last`: ya no se espera más su aviso; queda lo que el núcleo apuntó en el exec."""
    from arx.modules import execfanwatch
    # Fanotify fija la identidad de ESTE exec. Netlink puede llegar tras uno o varios re-execs: leer
    # primero `/proc` reetiquetaba el evento anterior con el programa final, aunque (pid,start) no cambie.
    # Con avisos de notificación (por defecto) el snapshot se toma DESPUÉS del exec: su hora no separa execs, y el
    # aviso de un proceso que ya murió puede llegar un instante después que netlink.
    lag = execfanwatch.asynchronous()
    frontier = None if lag else ts
    snapshot, later = execfanwatch.claim(pid, root, frontier)
    if snapshot and all(_is_loader(e) for e in snapshot.get("chain") or [snapshot.get("exe")]) \
            and recent_exec(pid, snapshot.get("start")):
        # Solo el cargador ELF, y este proceso ya tuvo su exec: es el aviso tardío de ESE exec (sus binarios los
        # reclamó el netlink anterior), no este (sshd-config-lab, Debian 13: salía como «ld-linux»). Este sigue como
        # si aún no tuviera aviso: /proc si vive, o se espera el suyo (exec-lab, Debian 13: el python3 de acme-gen,
        # vivo, se perdía). Como primer exec de un proceso (`ld.so /tmp/x`) sí cuenta.
        snapshot, later = None, False
    if lag and not snapshot and execfanwatch.rejected(pid):
        # el hilo de fanotify ya leyó este exec y no es de un servicio (una sesión, un contenedor): ni /proc ni espera.
        # En una tormenta de exec, volver a leerlo aquí era la mitad del trabajo de este hilo (laboratorio de saturación).
        return None
    live = None if late else describe(pid, root)
    if lag and not snapshot and live is None and (late or not wait) and not last:
        return PENDING
    if lag and not snapshot and not last and (not live or live.get("gone")):
        for _ in range(ASYNC_WAIT_STEPS):  # acotado: solo para lo que ya terminó
            time.sleep(ASYNC_WAIT_S)
            snapshot, later = execfanwatch.claim(pid, root, None)
            if snapshot:
                break
    ev, extra = None, []
    if snapshot:
        chain = [e for e in (snapshot.pop("chain", None) or [snapshot.get("exe")]) if e]
        # lo que de verdad ejecutó cada paso; un cargador ELF solo acompaña a su binario
        primaries = list(dict.fromkeys(e for e in chain if not _is_loader(e))) or chain[:1]
        # Vivo y del mismo nacimiento: /proc dice el programa que corre (el intérprete de un script, el
        # implante tras un exec señuelo que falló). Es del mismo EXEC si figura en su grupo.
        same_live = bool(live and not live.get("gone") and live.get("exe") in chain
                         and all(live.get(key) == snapshot.get(key) for key in ("pid", "start", "unit")))
        if same_live and not later:
            later = execfanwatch.has_later(snapshot)  # otro exec pudo ocurrir mientras se leía `/proc`
        if same_live and not later:
            ev = live  # argv/títulos solo se enriquecen cuando todavía representan al exec confirmado
            if len(primaries) > 1:
                ev["chain"] = primaries
            execfanwatch.discard_through(pid, live["start"], frontier)
        else:
            snapshot.pop("_captured_ns", None)
            snapshot.update(partial=True, gone=True)
            if len(primaries) > 1:
                snapshot["chain"] = primaries
            ev = _complete_partial(snapshot)
            # Sin el proceso no se sabe cuál de ellos corrió: todos son evidencia, ninguno tapa a otro.
            extra = [_complete_partial({**snapshot, "exe": exe}) for exe in primaries if exe != ev.get("exe")]
    elif live and not later and (lag or not execfanwatch.has_pending(pid, root)):
        ev = live
        execfanwatch.discard_through(pid, live["start"], frontier)
    if not ev and live is None and not snapshot:
        got = _from_ring(pid, root)
        ev, extra = (got[0], got[1:]) if got else (None, [])
    if not ev:
        return None
    _remember(ev)  # identidad fuerte: un lector efímero no hereda nunca un pid reutilizado
    kubenode.note_exec(pid, ev)   # 0.1.3: en un nodo de Kubernetes, qué servicio era ese pid
    ev["preauth"] = sshd_preauth(ev)
    ev["sure"] = sshd_sure() if ev["preauth"] else True
    hot = None
    # Un proceso capturado antes de salir pero ya muerto es forense: no hay contención retroactiva.
    if not ev.get("partial"):
        if ev["preauth"] and ev["sure"] and not (ev.get("akc_unknown") or ev.get("env_injected")):
            hot = "sshd"
        elif not ev["preauth"] and _state.get("hot_fn"):
            try:
                hot = _state["hot_fn"](ev)
            except Exception:
                hot = None
    if hot and enforce():
        ev["ts"] = ts
        ev["stopped"] = _freeze(ev)
        _hot_handle(ev, hot)
    elif not ev.get("partial") and _state.get("wake") and urgent_exec(ev):
        try:
            _state["wake"]("exec")
        except Exception as _err:  # noqa: BLE001 - adelantar el barrido es un extra: nunca tumba al lector
            vitals.swallowed("execwatch.handle_pid", _err)
            pass
    _events.append(ev)
    for other in extra:  # forense de un proceso ya muerto: sin contención retroactiva, como el principal
        # cada programa por sí mismo: heredar el veredicto del principal sin sus marcas (solo aviso del comando de
        # claves) convertía el intérprete de un script declarado en un crítico de sshd (sshd-config-lab, 0.0.9.1)
        other["preauth"] = sshd_preauth(other)
        other["sure"] = sshd_sure() if other["preauth"] else True
        _events.append(other)
    return ev


def retry_pending(pending: collections.deque, root: str, enforce, now: float | None = None) -> None:
    """Los exec ya terminados cuyo aviso de fanotify aún no estaba: se reclama otra vez, sin dormir, hasta
    ASYNC_WAIT_STEPS * ASYNC_WAIT_S desde que netlink los confirmó; después se dan por perdidos (como antes)."""
    now = time.monotonic() if now is None else now
    for _ in range(len(pending)):
        pid, since = pending.popleft()
        try:
            if handle_pid(pid, root, enforce, None, wait=False, late=True) is PENDING:
                if now - since < ASYNC_WAIT_STEPS * ASYNC_WAIT_S:
                    pending.append((pid, since))
                else:
                    handle_pid(pid, root, enforce, None, wait=False, late=True, last=True)
        except Exception as _err:
            vitals.swallowed("execwatch.retry_pending", _err)
            continue


# Revisión 0.1.2, 04-A2: todo OSError era «ENOBUFS, se cuenta y se sigue», sin pausa. Un socket roto (EBADF, un error
# que se repite) giraba al 100 % de un núcleo contando «eventos perdidos». ENOBUFS sigue igual (el socket está bien y
# los datos siguen llegando); lo demás espera con retroceso y, al tercero seguido, se rehace la suscripción. El recv
# despierta cada IDLE_BEAT_S sin exec: el latido dice al guardián que el hilo no está colgado, y `cnsilence` comprueba si es
# que no nace nadie o que el núcleo no lo cuenta.
IDLE_BEAT_S = cnsilence.BEAT_S
STALE_S = 300.0
RECREATE_AFTER = 3
_ENOBUFS = frozenset({errno.ENOBUFS, 105})   # 105: el de Linux, el único sitio con este conector
_gen = [0]
_thread: list = [None]
_listen_args: list = [None]


def _on_exec(pid: int, root: str, enforce, ts: int | None, pending: collections.deque | None = None) -> None:
    """Un exec: su servicio, su contenedor, y si es una orden que acaba de llegar."""
    try:
        got = handle_pid(pid, root, enforce, ts, wait=False)
        if got is PENDING and pending is not None:
            pending.append((pid, time.monotonic()))
        if got is None or got is PENDING:
            container_exec(pid)  # W2: no es (aún) de un servicio; ¿es drift en un contenedor?
            _escape_check(pid)  # 0.1.2 · cobertura-red (06-H3): herramientas de escape o ya fuera
    except Exception as _err:
        vitals.swallowed("execwatch._on_exec", _err)
        return
    _command_check(pid)   # 0.1.2 · lim-red (revisión, punto 8): ¿una orden que acaba de llegar?
    piprun.on_exec(pid)
    recovery.saw(pid)


def _catch_up(since: float, root: str, enforce, seen: dict) -> int:
    """El núcleo no contó lo que nació desde `since` (cnsilence.clock): cada proceso vivo de entonces acá se mira como si su
    exec acabara de llegar, una vez por programa que corra (`seen`). Cuántos son."""
    live = []
    try:
        pids = [int(n) for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        st = _stat(pid)
        if st and st[1] >= (since - 1.0) * born.CLK_TCK:
            live.append((st[1], pid))
    if not privwatch.has_reader():
        procring.lost()   # lo que se daba por vivo ya no se prueba: su salida pudo no contarse
    born.lost()
    accessbook.lost()
    _judge([pid for _start, pid in sorted(live)], root, enforce, seen)
    return len(live)


def _judge(pids: list[int], root: str, enforce, seen: dict) -> None:
    """Procesos vivos de los que no llegó aviso: cada uno, como un exec que llega ahora."""
    fresh = False
    for pid in pids:
        try:
            now = (_stat(pid), os.readlink(f"/proc/{pid}/exe"))
        except OSError:   # terminó, o es un hilo del núcleo
            continue
        if seen.get(pid) == now:
            continue
        seen[pid], fresh = now, True
        _observe(PROC_EVENT_EXEC, pid)
        _on_exec(pid, root, enforce, None)
    if not fresh:
        return
    if not privwatch.has_reader():
        privwatch.lost(enforce)
    if _state.get("wake"):
        _state["wake"]("exec")


def _listen(sock: socket.socket, root: str, enforce, gen: int | None = None) -> None:
    gen = _gen[0] if gen is None else gen   # sin generación: la de ahora (las pruebas lo llaman así)
    pending: collections.deque = collections.deque(maxlen=PENDING_MAX)
    judged: dict = {}
    ear = cnsilence.Ear("exec", _ask, _subscribe, lambda since: _catch_up(since, root, enforce, judged))
    unseen = cnsilence.Unseen()
    retried = 0.0
    fails = 0
    while _gen[0] == gen:
        _state["beat"] = time.monotonic()
        try:
            sock.settimeout(ASYNC_WAIT_S if pending else IDLE_BEAT_S)
            data = sock.recv(1 << 16)
            fails = 0
            ear.heard()
        except TimeoutError:
            data = b""
            try:
                sock = ear.quiet(sock)
            except Exception as _err:  # noqa: BLE001 - comprobarlo nunca para al lector
                vitals.swallowed("execwatch._listen", _err)
        except OSError as e:
            if e.errno in _ENOBUFS:   # el kernel tiró eventos; se cuenta y se sigue
                ear.heard()
                _state["lost"] += 1
                if not privwatch.has_reader():
                    procring.lost()  # y lo que se daba por vivo ya no se prueba: la salida pudo ser de lo tirado
                born.lost()
                accessbook.lost()
                continue
            fails += 1
            _state.update(error=type(e).__name__, errors=int(_state.get("errors") or 0) + 1)
            if not privwatch.has_reader():
                procring.lost()   # lo que no se leyó tampoco se vio salir
            born.lost()
            accessbook.lost()
            weblog.execs_lost()
            if not privwatch.has_reader():
                privwatch.lost(enforce)   # 0.1.2 (H1): se vuelve a mirar /proc (sin lector propio)
            time.sleep(min(30.0, 0.1 * 2 ** fails))
            if fails % RECREATE_AFTER == 0:
                try:
                    new = _subscribe()
                except (OSError, AttributeError):
                    continue
                try:
                    sock.close()
                except OSError:
                    pass
                sock = new
            continue
        try:
            born.feed(data)   # nacimientos y salidas: la vista cruzada de procesos escondidos (rootcheck)
        except Exception as _err:
            vitals.swallowed("execwatch._listen", _err)
            pass
        accessbook.feed(data)   # 0.1.3: sesiones que nacen, para el libro de accesos (nunca lanza)
        # 0.1.2 · cobertura-kernel (H1, H5): cambios de credenciales y ptrace, del mismo datagrama (nunca lanza), solo
        # si privwatch no tiene su propio lector (lo normal: no espera detrás de los exec)
        if not privwatch.has_reader():
            privwatch.feed(data, enforce)
            procring.feed(data, births_only=True)
        codes = parse_exit_codes(data) if sessexec.tracking() else {}
        for what, pid, ts in parse_all(data):
            code = codes.get(pid)
            if code is None:
                _observe(what, pid)
            else:
                _observe(what, pid, code)
            if what != PROC_EVENT_EXEC:
                continue
            _on_exec(pid, root, enforce, ts, pending)
        if ear.ever and not ear.deaf:
            try:
                if found := unseen.look(sock):   # vive, y nadie contó que naciera
                    _judge(found, root, enforce, judged)
                    privwatch.lost(enforce)
            except Exception as _err:  # noqa: BLE001 - buscarlo nunca para al lector
                vitals.swallowed("execwatch._listen", _err)
        if pending and time.monotonic() - retried >= ASYNC_WAIT_S:
            retry_pending(pending, root, enforce)
            retried = time.monotonic()
    try:
        sock.close()
    except Exception as _err:  # noqa: BLE001 - cerrar lo que ya no se usa nunca falla hacia fuera
        vitals.swallowed("execwatch._listen", _err)
        pass


def health() -> dict:
    t = _thread[0]
    beat = _state.get("beat")
    return {"alive": t is not None and t.is_alive(), "idle_s": None if beat is None else time.monotonic() - beat,
            "stale_s": STALE_S, "error": _state.get("error"), "silent_s": cnsilence.silent_s()}


def restart() -> bool:
    """Un conector nuevo en otro hilo (el viejo, si sigue colgado, sale al despertar: ya no es su generación)."""
    if _listen_args[0] is None:
        return False
    try:
        sock = _subscribe()
    except (OSError, AttributeError):
        return False
    _gen[0] += 1
    root, enforce = _listen_args[0]
    _state["beat"] = time.monotonic()
    t = threading.Thread(target=_listen, args=(sock, root, enforce, _gen[0]), name="arx-exec", daemon=True)
    _thread[0] = t
    t.start()
    return True


def start(enforce) -> str:
    """Arranca captura y conector (una vez). `enforce`: función que dice si se puede actuar ahora."""
    if _state["mode"]:
        return _state["mode"]
    from arx.modules import execfanwatch, provenance
    root = provenance.system_root()
    execfanwatch.start(root)  # primero: ningún exec anterior al conector debe quedar sin snapshot
    try:
        sock = _subscribe()
    except (OSError, AttributeError):  # sin el conector: se mira /proc en cada barrido
        execfanwatch.stop()  # sin confirmación de exec no se retiene al host para guardar forense suelto
        _state["mode"] = "scan"
        return "scan"
    try:  # la lista de sshd, ya leída: nunca un `sshd -T` entre un exec y su congelación
        sshd_allowed(refresh=True)
    except Exception as _err:
        vitals.swallowed("execwatch.start", _err)
        pass
    privwatch.start(enforce=enforce)   # 0.1.2 (H1): desde aquí se ve nacer (y cambiar de cuenta) a cada proceso
    privwatch.start_reader(enforce)
    kexec.set_enforce(enforce)
    try:
        _listen_args[0] = (root, enforce)
        _state["beat"] = time.monotonic()
        t = threading.Thread(target=_listen, args=(sock, root, enforce, _gen[0]), name="arx-exec", daemon=True)
        _thread[0] = t
        t.start()
    except (OSError, RuntimeError):
        sock.close()
        execfanwatch.stop()
        _state["mode"] = "scan"
        return "scan"
    _state["mode"] = "netlink"
    return "netlink"


def _scan(root: str) -> list[dict]:
    out = []
    try:
        pids = [int(n) for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return out
    if len(_seen) > 50000:
        _seen.clear()
    for pid in pids:
        ev = describe(pid, root)
        if not ev or (pid, ev["start"]) in _seen:
            continue
        _seen.add((pid, ev["start"]))
        _remember(ev)  # igual que en el hilo: un efímero visto vivo en este barrido queda nombrado
        ev["preauth"] = sshd_preauth(ev)
        ev["sure"] = sshd_sure() if ev["preauth"] else True
        out.append(ev)
    return out


def drain() -> list[dict]:
    """Lo ocurrido desde el barrido anterior. De paso, la lista de sshd se renueva aquí, fuera del camino caliente."""
    try:
        sshd_allowed()
    except Exception as _err:
        vitals.swallowed("execwatch.drain", _err)
        pass
    out = []
    while _events:
        out.append(_events.popleft())
    if _state["mode"] == "scan":
        from arx.modules import provenance
        out += _scan(provenance.system_root())
    return out

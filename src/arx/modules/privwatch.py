"""Arx · privwatch — quién se hace root, y por qué (0.1.2 · cobertura-kernel: H1 e idea B).

Revisión 0.1.2, anexo 06, H1: un exploit local (un fallo del kernel, una capacidad mal dada, el sudo de CVE-2025-32463)
convierte una cuenta en root SIN pasar por nada que Arx mirara: el conector de procesos solo se escuchaba para exec y
salidas, y la escalada se veía, si acaso, por lo que el intruso hiciera después. Además `intrusion.py` nunca contiene
a root: el intruso que entró como `test` y se hizo root dejaba de ser `test` para la historia.

Lo que hace este módulo, desde el MISMO hilo del conector de procesos (execwatch), sin coste nuevo en reposo:

  · `PROC_EVENT_UID` / `PROC_EVENT_GID`: el kernel avisa en cada commit_creds() que cambia uid/euid/suid/fsuid (o sus
    gid): un exec de un programa set-uid, setuid() y familia, y también el commit_creds(prepare_kernel_cred(0)) de un
    exploit de kernel. Los uid del aviso vienen en el espacio de nombres inicial (`from_kuid_munged(&init_user_ns…)`):
    el «root» de un contenedor sin privilegios no es 0 y no cuenta.
  · Para cada proceso, Arx guarda POR QUÉ es root (idea B del anexo): un set-uid de root de sistema (sudo, su, pkexec,
    passwd, mount…), uno aprendido en la base, un padre root o con CAP_SETUID (lo hereda), o «ya lo era» (un demonio
    que vuelve a su euid 0, como smbd), o «de antes de Arx» (no se juzga lo que no se vio nacer).
  · Una transición a euid 0 SIN ninguna de esas razones es una escalada: el proceso se para con SIGSTOP por pidfd y su
    nacimiento en el mismo hilo que leyó el aviso (medido en el campo: < 1 ms), después su familia y su scope se
    congelan, y el barrido lo registra como contención reversible (`arx undo`). La historia del actor hereda la cuenta
    de origen (`origin_of`): lo que haga ese root, y sus hijos, es de `test`.
  · `PROC_EVENT_PTRACE`: alguien se engancha a sshd, sudo, un agente de claves… (H5), sin depender de auditd.
  · Un programa que da poderes solo es la razón si los dio su exec: el aviso de credenciales sale de dentro del exec, así
    que lo siguiente que dice el núcleo de ese proceso es que terminó (PROC_EVENT_EXEC). Con otra cosa en medio, o si el
    exec ya había terminado sin dar nada (`_plain`), el cambio no es suyo (`_await`).
  · Un set-uid de sistema nunca visto (no aprendido) se acepta en caliente solo si el fichero que corre ES el de la ruta
    de sistema en el espacio de nombres del host (mismo dispositivo e inodo: no uno montado por el atacante en su propio
    espacio de nombres) y queda pendiente de verificar contra el paquete en el barrido (`verify_pending`).
  · Aprendido o no, el CONTENIDO del programa que da los poderes se comprueba en cada ejecución (privcontent); si no es
    el comprobado, su razón deja de valer y es una escalada como las demás (`content_elevation`).

Falsos positivos (y por qué no hay): bajar privilegios (sshd, cron, servicios) no es subir; volver a root con el uid
guardado 0 (smbd, un set-uid que suelta y recupera) no es subir; lo que nació antes de Arx no se juzga; contenedores no
(lo juzga su vigilancia contra la imagen); el propio Arx, pid 1 e hilos del kernel, nunca. Coste: un aviso por cambio
de credenciales; el camino corto (bajar, o volver a lo que ya se era) no lee nada de /proc salvo /proc/<pid>/status al
bajar con uid real distinto de 0.
"""
from __future__ import annotations

import collections
import errno
import grp
import os
import re
import signal
import stat
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import fusefence, statsig, vitals, webworkers
from arx.textio import proc_table, textlines
from arx.modules import treeops

CN_IDX_PROC = 1
PROC_EVENT_FORK = 0x00000001
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_UID = 0x00000004
PROC_EVENT_GID = 0x00000040
PROC_EVENT_PTRACE = 0x00000100
PROC_EVENT_EXIT = 0x80000000
_FOR_WEB = {PROC_EVENT_FORK: "fork", PROC_EVENT_UID: "uid", PROC_EVENT_EXIT: "exit"}
CAP_SETGID, CAP_SETUID = 6, 7
CACHE_MAX = 65536      # una entrada por proceso vivo (la foto inicial y cada fork)
WHY_MAX = 8192
PENDING_MAX = 64
NOTES_MAX = 256
USERNS_WINDOW_S = 30.0
AWAIT_S = 0.25         # cada cuánto se vuelve a mirar un exec que tarda en terminar (el disco, o su cuota de CPU)
AWAIT_MAX_S = 60.0     # y lo más que se espera al que no se sabe si sigue dentro
LOSSY_S = 5.0          # sin lector propio: lo que dura la duda tras perder avisos
AWAIT_MAX = 4096
SETTLE_NS = 2_000_000  # un exec que ya había terminado al leer su cambio: lo que tarda su aviso en estar en la cola
OPENING_S = 2.0        # lo que puede pasar entre que se abre un programa y su exec cambia las credenciales
LOADING_NS = 50_000_000   # lo que puede llevar cargándose un programa que se lee en un procesador
UNREAD_NS = 5_000_000_000   # lo más que se espera a leer el aviso que dice qué programa se abrió
AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE = 11, 12, 13, 14, 23
AUXV_MAX = 1024
UNSET = 0xFFFFFFFF
# Donde vive lo que instala un paquete (un set-uid de root fuera de aquí tiene que estar aprendido)
SYSTEM_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/",
               "/lib64/", "/usr/local/bin/", "/usr/local/sbin/", "/snap/")
# Grupos que dan lo mismo que root o sus secretos (egid): leer /etc/shadow, el disco crudo, el socket de Docker
SENSITIVE_GROUPS = ("shadow", "disk", "docker")
CRIT_GROUPS = ("disk", "docker")
# H5: a quién se le lee la memoria para robar una contraseña o una llave (comm del kernel, 15 caracteres)
SENSITIVE_VICTIMS = frozenset({"sshd", "sshd-session", "sshd-auth", "sudo", "sudo-rs", "su", "su-rs", "ssh-agent", "gpg-agent",
                               "systemd-logind", "polkitd", "login", "passwd", "unix_chkpwd", "sssd", "sssd_be",
                               "gnome-keyring-d", "keepassxc", "vault", "krb5kdc"})
_SUDO = ("sudo", "sudo-rs")
# Revisión 0.1.2 (S6, bloque 3): una sesión que se hizo root con uno de estos, autenticado, la administra quien la abrió
# (el Debian clásico sin sudo: se administra con `su -`). su, doas y pkexec ponen el uid real a 0 solo tras autenticar;
# sudo lo hace antes (para leer sudoers), así que de sudo cuenta el hijo que ejecuta la orden como root.
AUTH_IN_PLACE = ("su", "doas", "pkexec")
_SESSION_SCOPE = re.compile(r"^(user\.slice/user-\d+\.slice/[A-Za-z0-9@_.:-]+\.scope)(?:/|$)")

_lock = threading.Lock()
# tgid → (real, efectivo, guardado, de ficheros) de uid y de gid; None donde no se sabe. Revisión de seguridad 0.1.2
# (S1, S9): se guardan los cuatro y desde el arranque (foto de todos los procesos), y se heredan en cada fork: sin eso,
# setresuid(-1,-1,0) seguido de setuid(0), o setfsuid(0), o un exec ./exploit desde una shell anterior a Arx, pasaban
_creds: collections.OrderedDict = collections.OrderedDict()
_gcreds: collections.OrderedDict = collections.OrderedDict()
_why: collections.OrderedDict = collections.OrderedDict()      # (tgid, nacimiento) → por qué es root
_pending: list = []
_verify: dict = {}             # ruta de set-uid aceptado en caliente → primera vez (el barrido lo prueba)
_userns: collections.deque = collections.deque(maxlen=NOTES_MAX)
_reported: collections.OrderedDict = collections.OrderedDict()  # (pid, nacimiento) ya avisados por el barrido
_marked: dict = {}             # tgid → la escalada sin razón de la que viene (se hereda en cada fork)
_inherited: dict = {}          # (pid, nacimiento) de la escalada → cuántos hijos heredaron su marca
_admin_scopes: dict = {}       # cgroup de sesión → {uid, at}: se hizo root con su/sudo/doas/pkexec autenticado
_sudo_root: dict = {}          # pid de un sudo que ya es root → nacimiento (su hijo que ejecuta como root dirá el resto)
_sudo_cmd: dict = {}           # pid de un sudo → (nacimiento, la orden que pidió; "" si es una shell, None si ninguna)
# tgid → un cambio de credenciales que explica el programa que se está cargando: falta que termine su exec
_await: collections.OrderedDict = collections.OrderedDict()
# tgid → (dev, ino, hasta cuándo) del programa que da poderes y que su exec cargó sin darle ninguno. Se lee de /proc
# después del aviso de ese exec, y entonces puede correr ya lo del siguiente: ante un cambio anterior a «hasta cuándo» no
# dice nada seguro (_noted_at)
_plain: dict = {}
_fcaps: dict = {}              # tgid → (las capacidades que le dejó el exec de un programa que las lleva, hasta cuándo)
_ended: collections.OrderedDict = collections.OrderedDict()     # tgid → instante del último exec suyo que terminó
# (tgid, nacimiento) → un cambio cuyo exec terminó, y falta por leer el aviso que dice qué programa se abrió (_read_since)
_unread: collections.OrderedDict = collections.OrderedDict()
# tgid → (cuándo se leyó, lo que dejó su exec según los avisos): lo leído al terminar el exec no casaba con ello
_ahead: collections.OrderedDict = collections.OrderedDict()
_state: dict = {"since": None, "events": 0, "uid": 0, "gid": 0, "ptrace": 0, "elevations": 0, "stopped": 0,
                "lost": 0, "lost_at": 0.0, "known_suid": frozenset(), "known_fcaps": frozenset(), "admins": None,
                "wake": None, "proc": "/proc", "latency_ms": None,
                "behind": False, "seen_ns": 0}


# ── el conector ──────────────────────────────────────────────────────────────
def parse(data: bytes) -> list[tuple[int, int, int, int, int, int]]:
    """(qué, a, b, c, d, instante) de los avisos que importan aquí. UID/GID: a=pid del hilo, b=tgid, c=real, d=efectivo.
    PTRACE: a,b = la víctima; c,d = quien se engancha (0 al soltarse). FORK: a,b = padre; c,d = hijo. EXEC: a=pid del
    hilo, b=tgid. EXIT: solo el del hilo que lidera el proceso (a == b)."""
    out, off = [], 0
    while off + 16 <= len(data):
        length = struct.unpack_from("=I", data, off)[0]
        if length < 16 or off + length > len(data):
            break
        body = data[off + 16:off + length]
        if len(body) >= 52 and struct.unpack_from("=I", body, 0)[0] == CN_IDX_PROC:
            what, _cpu, ts = struct.unpack_from("=IIQ", body, 20)   # cn_msg (20 bytes) y luego proc_event
            a, b, c, d = struct.unpack_from("=IIII", body, 36)
            if what in (PROC_EVENT_UID, PROC_EVENT_GID, PROC_EVENT_PTRACE, PROC_EVENT_EXEC) \
                    or (what == PROC_EVENT_EXIT and a == b) or (what == PROC_EVENT_FORK and c == d):
                out.append((what, a, b, c, d, ts))
        off += (length + 3) & ~3
    return out


def feed(data: bytes, enforce=None, idle_ns: int = 0) -> None:
    """Desde el hilo del conector (execwatch), con cada datagrama. Nunca lanza: ese hilo no se para por esto. `idle_ns`:
    no queda ningún aviso por leer hasta ese instante (CLOCK_MONOTONIC, el de los avisos)."""
    if enforce is not None:
        _state["enforce_fn"] = enforce   # para lo que para el barrido (stop_marked)
    try:
        for what, a, b, c, d, ts in parse(data):
            _state["events"] += 1
            _state["seen_ns"] = ts
            if what == PROC_EVENT_UID:
                on_uid(b, c, d, ts, enforce, tid=a)
            elif what == PROC_EVENT_GID:
                on_gid(b, c, d, ts, enforce, tid=a)
            elif what == PROC_EVENT_FORK:
                on_fork(b, d, enforce, ts)
            elif what == PROC_EVENT_EXEC:
                on_exec(b, ts)
            elif what == PROC_EVENT_PTRACE:
                if d:
                    on_ptrace(b, d)
            elif what == PROC_EVENT_EXIT:
                on_exit(b, enforce)
                _creds.pop(b, None)
                _gcreds.pop(b, None)
                _marked.pop(b, None)
                _sudo_root.pop(b, None)
                _sudo_cmd.pop(b, None)
            if webworkers.tracking() and what in _FOR_WEB:   # después: parar una escalada no espera a esto
                webworkers.saw(_FOR_WEB[what], b, d, ts)
        if _await:
            overdue(enforce, idle_ns or _state["seen_ns"])
        if _unread:
            _read_since(enforce)
    except Exception:  # noqa: BLE001 - el hilo del conector no se cae por un aviso raro
        return


def lost(enforce=None, again: bool = False) -> None:
    """El kernel tiró avisos (ENOBUFS). Revisión de seguridad 0.1.2 (S7): antes se olvidaba todo y el barrido callaba una
    hora; ahora se vuelve a mirar /proc entero y se juzga cada proceso que tiene un 0 que la foto no tenía (pudo escalar
    en lo que se perdió). `again`: la segunda mirada de la misma pérdida, ya leído lo que quedaba en la cola (que pudo
    perder más sin decirlo)."""
    _state["lost"] += not again
    _state["lost_at"] = time.time()
    webworkers.lost()
    try:
        resync(enforce)
    except Exception:  # noqa: BLE001
        pass


def _lossy() -> bool:
    """¿Puede faltar algún aviso de los que se están leyendo?"""
    return bool(_state["behind"]) or 0 <= time.time() - _state["lost_at"] < LOSSY_S


def _uid_tuple(st: dict | None):
    return tuple(st["uid"]) if st and len(st["uid"]) == 4 else None


def _gid_tuple(st: dict | None):
    return tuple(st.get("gid") or ()) if st and len(st.get("gid") or ()) == 4 else None


def snapshot(proc: str | None = None) -> int:
    """La foto de las credenciales de todos los procesos (al arrancar): sus transiciones se juzgan desde aquí, también
    las de lo que ya corría antes de Arx (S9)."""
    proc = proc or _state["proc"]
    n = 0
    try:
        pids = [int(x) for x in os.listdir(proc) if x.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        st = _status(pid, proc)
        u = _uid_tuple(st)
        if u is None:
            continue
        _remember(_creds, pid, u)
        g = _gid_tuple(st)
        if g is not None:
            _remember(_gcreds, pid, g)
        if not _has0(u):
            _note_exec(pid, proc)
        n += 1
    return n


def resync(enforce=None, proc: str | None = None) -> list[dict]:
    """Tras perder avisos: cada proceso vivo frente a lo que se sabía de él. Un 0 nuevo es una transición que no se
    vio, y se juzga como si se hubiera visto; lo que ya no existe se olvida."""
    proc = proc or _state["proc"]
    out = []
    try:
        pids = {int(x) for x in os.listdir(proc) if x.isdigit()}
    except OSError:
        return out
    for gone in [p for p in list(_creds) if p not in pids]:
        _creds.pop(gone, None)
        _gcreds.pop(gone, None)
        _ended.pop(gone, None)
    _ahead.clear()
    _plain.clear()                         # pudo ejecutar otra cosa en lo que se perdió: se apunta otra vez, abajo
    _fcaps.clear()
    for w in list(_await.values()):
        w["lost"] = True                   # el aviso de su exec pudo ser de los perdidos
    for pid, m in list(_marked.items()):   # S-N5: una marca de un proceso que salió en la pérdida no pasa a otro
        st = _stat(pid, proc) if pid in pids else None
        if not st or (m.get("birth") is not None and st[1] != m.get("birth")):
            _marked.pop(pid, None)
    for pid in pids:
        st = _status(pid, proc)
        u = _uid_tuple(st)
        if u is None:
            continue
        prev = _creds.get(pid)
        if prev is None and _has0(u):
            # S7: nació y escaló durante la pérdida: lo de antes es lo de su padre de nacimiento (lo heredó al nacer)
            stp = _stat(pid, proc)
            parent = (_born_parent(pid) or (stp[0] if stp else None)) if stp else None
            pprev = _creds.get(parent) if parent else None
            if pprev is not None and not _has0(pprev) and stp and (_state["since"] is None or stp[1] >= _state["since"]):
                prev = pprev
        _remember(_creds, pid, u)
        if not _has0(u):
            _note_exec(pid, proc)
        if _has0(u) and prev is not None and not _has0(prev):
            f = _judge(pid, prev, 0, enforce, "uid")
            if f:
                out.append(f)
    return out


# ── entre un guardián y el siguiente (revisión A6) ───────────────────────────
# La foto del arranque pasaba a ser la línea base: un proceso que escaló mientras no había guardián (los segundos de
# un reinicio) entraba como root «de siempre», y las marcas de los herederos de una escalada se perdían. Al parar se
# guardan el instante, las credenciales de lo que no era root (con su nacimiento) y las marcas; al arrancar, lo que
# escaló desde entonces se juzga como tras una pérdida de avisos (S7).
EXIT_STATE = "privwatch-exit.json"
EXIT_CREDS_MAX = 8192


def _boot_id() -> str:
    return _read("/proc/sys/kernel/random/boot_id").strip()


def save_exit(proc: str | None = None) -> bool:
    """Al parar el guardián (atexit, también en su reinicio ordenado)."""
    from arx import config
    proc = proc or _state["proc"]
    creds, marked = {}, {}
    for pid, u in list(_creds.items()):
        if len(creds) >= EXIT_CREDS_MAX:
            break
        st = None if _has0(u) else _stat(pid, proc)
        if st:
            creds[str(pid)] = [list(u), st[1]]
    for pid, m in list(_marked.items()):
        st = _stat(pid, proc)
        if st and m.get("birth") in (None, st[1]):
            marked[str(pid)] = {**m, "birth": st[1], "root": list(m.get("root") or (pid, st[1]))}
    data = {"boot": _boot_id(), "ticks": _boot_ticks(), "creds": creds, "marked": marked}
    return bool(config.write_json(config.state_dir() / EXIT_STATE, data, soft=True))


def _load_exit() -> dict | None:
    """Lo que dejó el guardián anterior al parar, y se consume (revisión R5: tras una salida sin atexit, el arranque
    siguiente no juzga desde una salida limpia más antigua)."""
    from arx import config
    path = None
    try:
        path = config.state_dir() / EXIT_STATE
        d = config.read_json(path, None)
    except (OSError, SystemExit):
        return None
    try:
        treeops.remove(path, missing_ok=False)
    except OSError:
        pass
    if not isinstance(d, dict) or not d.get("boot") or d.get("boot") != _boot_id() \
            or not isinstance(d.get("ticks"), int):
        return None   # de otro arranque del sistema: los pid y los nacimientos ya no dicen nada
    return d


def judge_gap(prev: dict, enforce=None, proc: str | None = None) -> list[dict]:
    """Lo que escaló entre la parada del guardián anterior (`prev`, de save_exit) y la foto de ahora: un proceso que
    no era root y ahora lo es (el mismo nacimiento), y uno nacido desde entonces que es root y cuyo padre de nacimiento
    no lo era. Las marcas que siguen vivas, otra vez en su sitio."""
    proc = proc or _state["proc"]
    out = []
    saved = {}
    for k, v in (prev.get("creds") or {}).items():
        try:
            saved[int(k)] = (tuple(int(x) for x in v[0]), int(v[1]))
        except (TypeError, ValueError, IndexError):
            continue
    for k, m in (prev.get("marked") or {}).items():
        try:
            pid = int(k)
        except ValueError:
            continue
        st = _stat(pid, proc)
        if isinstance(m, dict) and st and m.get("birth") == st[1]:
            _marked[pid] = {**m, "root": tuple(m.get("root") or (pid, st[1]))}
    gap = int(prev["ticks"])
    try:
        pids = sorted(int(x) for x in os.listdir(proc) if x.isdigit())
    except OSError:
        return out
    for pid in pids:
        cur = _creds.get(pid)
        if not _has0(cur):
            continue
        st = _stat(pid, proc)
        if not st:
            continue
        before = None
        if pid in saved and saved[pid][1] == st[1]:
            before = saved[pid][0]                      # el mismo proceso, que antes no era root
        elif st[1] >= gap:
            parent = _born_parent(pid) or st[0]         # nacido en el hueco: lo que heredó de su padre
            pst = _stat(parent, proc) if parent else None
            if pst and parent in saved and saved[parent][1] == pst[1]:
                before = saved[parent][0]
            elif pst and pst[1] < st[1]:
                before = _creds.get(parent)
        if before is not None and not _has0(before):
            f = _judge(pid, before, 0, enforce, "uid")
            if f:
                out.append(f)
    return out


def start(proc: str = "/proc", enforce=None) -> None:
    """Desde cuándo se ve nacer a los procesos (en ticks de reloj desde el arranque, como /proc/<pid>/stat), y la foto
    de las credenciales de todos (con lo que escaló desde la parada del guardián anterior, juzgado: con `enforce`, lo
    sin razón se para como si se hubiera visto escalar; revisión R5)."""
    _state["proc"] = proc
    if enforce is not None:
        _state["enforce_fn"] = enforce
    if _state["since"] is None:
        _state["since"] = _boot_ticks()
        snapshot(proc)
        prev = _load_exit()
        if prev is not None:
            try:
                judge_gap(prev, enforce if enforce is not None else _state.get("enforce_fn"), proc)
            except Exception as _err:  # noqa: BLE001 - el arranque sigue aunque esto falle
                from arx.modules import vitals
                vitals.swallowed("privwatch.start", _err)
    # lo que el camino caliente usa, importado ya: importar response la primera vez cuesta ~200 ms (medido en Debian
    # 13: la primera parada llegaba a 250 ms en vez de < 1 ms)
    from arx.modules import containers, execwatch, procsig, response  # noqa: F401
    sensitive_gids()


PROC_CN_MCAST_LISTEN = 1
NETLINK_CONNECTOR = 11
MY_EVENTS = PROC_EVENT_FORK | PROC_EVENT_EXEC | PROC_EVENT_UID | PROC_EVENT_GID | PROC_EVENT_PTRACE | PROC_EVENT_EXIT


def _filter_supported(release: str | None = None) -> bool:
    """El filtro por tipo de aviso del conector existe desde Linux 6.6: antes, un mensaje de 8 bytes se ignora y no
    llegaría nada (entonces se pide todo, con el mensaje de 4 bytes de siempre)."""
    rel = release or os.uname().release
    m = re.match(r"(\d+)\.(\d+)", rel)
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (6, 6)


def _ask(sock, times: int = 1) -> None:
    """Pide al núcleo los avisos por esa conexión."""
    data = struct.pack("=II", PROC_CN_MCAST_LISTEN, MY_EVENTS) if _filter_supported() else \
        struct.pack("=I", PROC_CN_MCAST_LISTEN)
    payload = struct.pack("=IIIIHH", CN_IDX_PROC, 1, 0, 0, len(data), 0) + data
    msg = struct.pack("=IHHII", 16 + len(payload), 3, 0, 0, sock.getsockname()[0]) + payload
    for _ in range(times):
        sock.send(msg)


def _subscribe():
    import socket

    from arx.modules import cnsilence
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
    sock.bind((0, CN_IDX_PROC))
    cnsilence.only_processes(sock)
    _ask(sock)
    for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 8 * 1024 * 1024)
            break
        except OSError:
            continue
    return sock


def _read_loop(sock, enforce, stop=lambda: False) -> None:
    import errno

    from arx.modules import cnsilence, procring

    def silent(_since) -> None:
        procring.lost()
        lost(enforce)

    ear = cnsilence.Ear("credentials", _ask, _subscribe, silent)
    fails, wait = 0, None
    while not stop():
        # con un exec a medias se despierta también sin avisos; tras una pérdida, no espera: hasta vaciar la cola el núcleo no
        # vuelve a avisar de otra (netlink), y al vaciarla se mira /proc otra vez
        want = 0.0 if _state["behind"] else cnsilence.BEAT_S if not _await and not _unread else \
            SETTLE_NS / 1e9 if any(w.get("passed") for w in list(_await.values())) else AWAIT_S
        now = time.monotonic_ns()
        try:
            if want != wait:
                sock.settimeout(want)
                wait = want
            data = sock.recv(1 << 16)
            fails = 0
            ear.heard()
        except (BlockingIOError, TimeoutError):
            if _state["behind"]:
                _state["behind"] = False
                lost(enforce, again=True)
            if _await or _unread:
                feed(b"", enforce, idle_ns=now)
            try:
                new = ear.quiet(sock)
            except Exception as _err:  # noqa: BLE001 - comprobarlo nunca para al lector
                vitals.swallowed("privwatch._read_loop", _err)
                continue
            if new is not sock:
                sock, wait = new, None
            continue
        except OSError as e:
            if e.errno == errno.ENOBUFS:
                ear.heard()
                _state["behind"] = True
                procring.lost()   # lo perdido pudo ser una salida
                lost(enforce)
                continue
            fails += 1   # la conexión falla: con pausa, y a la tercera otra nueva
            time.sleep(min(30.0, 0.1 * 2 ** fails))
            if fails % 3 == 0:
                try:
                    new = _subscribe()
                except (OSError, AttributeError):
                    continue
                sock.close()
                sock, wait = new, None
                procring.lost()
                lost(enforce)
            continue
        feed(data, enforce)
        procring.feed(data)   # de qué script de paquete nace cada proceso


def start_reader(enforce) -> bool:
    """Revisión de seguridad 0.1.2 (S7): un lector propio del conector, en su hilo, solo para credenciales, forks,
    ptrace y salidas (con el filtro del núcleo desde 6.6). Antes iban en el hilo de los exec, detrás de cada
    `handle_pid`: una ráfaga de exec retrasaba el SIGSTOP de una escalada de < 1 ms a segundos. Sin poder abrirlo, el
    hilo de los exec sigue alimentando este módulo como antes."""
    _state["enforce_fn"] = enforce
    if _state.get("reader"):
        return True
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False   # sin root no se lee el programa de un proceso root ni se le para: el conector no sirve aquí
    try:
        sock = _subscribe()
    except (OSError, AttributeError):
        return False

    try:
        threading.Thread(target=vitals.keep, args=(_read_loop, sock, enforce), name="arx-privwatch-cn", daemon=True).start()
    except (OSError, RuntimeError):
        sock.close()
        return False
    _state["reader"] = True
    return True


def has_reader() -> bool:
    return bool(_state.get("reader"))


def set_wake(fn) -> None:
    _state["wake"] = fn


def set_known(suid=(), fcaps=()) -> None:
    """Lo aprendido: los set-uid y las capacidades de fichero de la base sellada (las rutas)."""
    _state["known_suid"] = frozenset(str(p) for p in suid or ())
    _state["known_fcaps"] = frozenset(str(p) for p in fcaps or ())


def set_admins(uids, nonadmins=None) -> None:
    """Quién administra (uid) y, aparte, de quién se comprobó que NO administra. None: no se sabe, y entonces nada se
    decide por ello."""
    _state["admins"] = None if uids is None else frozenset(int(u) for u in uids)
    if nonadmins is not None:
        _state["nonadmins"] = frozenset(int(u) for u in nonadmins)


# ── /proc ────────────────────────────────────────────────────────────────────
def _read(path: str, limit: int = 4096) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return ""
    try:
        return os.read(fd, limit).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _boot_ticks() -> int:
    """Ahora, en la unidad del campo 22 de /proc/<pid>/stat (ticks desde el arranque)."""
    try:
        with open("/proc/uptime", newline="\n") as f:
            up = float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 0
    return int(up * os.sysconf("SC_CLK_TCK"))


def _stat(pid: int, proc: str | None = None) -> tuple[int, int] | None:
    """(ppid, nacimiento)."""
    raw = _read(f"{proc or _state['proc']}/{pid}/stat")
    try:
        fields = raw.rsplit(")", 1)[1].split()
        return int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        return None


def _status(pid: int, proc: str | None = None) -> dict | None:
    """uids (real, efectivo, guardado, ficheros), gids, CapEff/CapPrm y si alguien lo traza, de /proc/<pid>/status."""
    text = _read(f"{proc or _state['proc']}/{pid}/status", 8192)
    if not text:
        return None
    out: dict = {}
    for line in textlines(text):
        key, _, value = line.partition(":")
        if key in ("Uid", "Gid"):
            try:
                out[key.lower()] = tuple(int(x) for x in value.split()[:4])
            except ValueError:
                return None
        elif key == "Groups":
            try:
                out["groups"] = tuple(int(x) for x in value.split())
            except ValueError:
                out["groups"] = ()
        elif key == "NoNewPrivs":
            out["nonewprivs"] = value.strip() == "1"
        elif key == "TracerPid":
            out["tracer"] = value.strip() not in ("", "0")
        elif key in ("CapEff", "CapPrm"):
            try:
                out[key.lower()] = int(value.strip(), 16)
            except ValueError:
                out[key.lower()] = 0
    return out if "uid" in out else None


def _exe(pid: int, proc: str | None = None) -> str:
    try:
        return os.readlink(f"{proc or _state['proc']}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return ""


def _loginuid(pid: int, proc: str | None = None) -> int | None:
    v = _read(f"{proc or _state['proc']}/{pid}/loginuid", 32).strip()
    try:
        n = int(v)
    except ValueError:
        return None
    return None if n == UNSET or n < 0 else n


def _argv(pid: int, proc: str | None = None) -> list[str]:
    return _read(f"{proc or _state['proc']}/{pid}/cmdline", 2048).rstrip("\0").split("\0")[:16]


def _cgroup(pid: int, proc: str | None = None) -> str:
    for line in textlines(_read(f"{proc or _state['proc']}/{pid}/cgroup")):
        if line.startswith("0::"):
            return line[3:].strip().strip("/")
    return ""


def _name(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError, OverflowError):
        return None


def _gid(name: str) -> int | None:
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


_sens_gids: dict = {}


def sensitive_gids() -> dict[int, str]:
    """{gid: nombre} de los grupos sensibles que existen aquí (y el 0). Una vez por proceso."""
    if not _sens_gids:
        _sens_gids[0] = "root"
        for g in SENSITIVE_GROUPS:
            n = _gid(g)
            if n is not None:
                _sens_gids[n] = g
    return _sens_gids


def _userns_of(pid: int, proc: str, tid: int | None = None) -> str | None:
    for path in ([f"{proc}/{pid}/task/{tid}/ns/user"] if tid and tid != pid else []) + [f"{proc}/{pid}/ns/user"]:
        try:
            return os.readlink(path)
        except OSError:
            continue
    return None


def _initial_userns(proc: str) -> str | None:
    for path in (f"{proc}/self/ns/user", f"{proc}/1/ns/user"):
        try:
            return os.readlink(path)
        except OSError:
            continue
    return None


def _in_container(pid: int, proc: str, tid: int | None = None) -> bool:
    """¿Corre dentro de un contenedor de verdad? Revisión de seguridad 0.1.2 (S3): el nombre del cgroup no basta (un
    usuario crea `…/libpod-<hex>.scope` en su propio user@.service y queda fuera de todo). Hace falta además que su raíz
    o su espacio de montajes no sean los del host y que el runtime lo confirme (containers.verify). Tercera ronda (S3):
    el uid 0 del aviso es el del espacio de nombres inicial (el conector da los kuid); un hilo (o un proceso) en OTRO
    espacio de nombres de usuario con ese 0 no es un contenedor sin root (allí root es el kuid 100000): es un exploit
    disfrazado y nunca se exime. Se mira el espacio del HILO que cambió, no el del líder."""
    mine, init = _userns_of(pid, proc, tid), _initial_userns(proc)
    if mine is not None and init is not None and mine != init:
        return False
    try:
        from arx.modules import containers
        box = containers.identify(_cgroup(pid, proc))
        if box is None or box.get("runtime") in containers.SYSTEM_CONTAINERS:
            return False
        if _host_root(pid, proc) and not _other_mnt_ns(pid, proc):
            return False
        return containers.verify(pid, box, proc) is not None
    except Exception:  # noqa: BLE001 - sin saberlo, del host: se juzga
        return False


def _other_mnt_ns(pid: int, proc: str) -> bool:
    try:
        return os.readlink(f"{proc}/{pid}/ns/mnt") != os.readlink(f"{proc}/1/ns/mnt")
    except OSError:
        return False


def _own(pid: int) -> bool:
    if pid == os.getpid():
        return True
    try:
        from arx.modules import response
        return response._is_own_process(pid)
    except Exception:  # noqa: BLE001
        return False


def _remember(cache: collections.OrderedDict, key, value, limit: int = CACHE_MAX) -> None:
    cache[key] = value
    cache.move_to_end(key)
    while len(cache) > limit:
        cache.popitem(last=False)


# ── por qué es root este programa ────────────────────────────────────────────
def _exe_stat(pid: int, proc: str) -> os.stat_result | None:
    """El fichero que corre ese proceso; None si no se puede saber, o si está en un FUSE de una cuenta: el hilo del
    conector no espera nunca a su demonio, y lo de ahí no da poderes a nadie."""
    try:
        return fusefence.proc_stat(f"{proc}/{pid}/exe")
    except OSError:
        return None


def _same_file(path: str, pid: int, proc: str) -> os.stat_result | None:
    """El fichero que corre (por /proc/<pid>/exe) SI es el de esa ruta vista desde la raíz del propio proceso (mismo
    dispositivo e inodo): en un contenedor de sistema (LXC, nspawn) o un chroot, su /usr/bin/sudo es el suyo, no el del
    host. Un set-uid escondido en otro sitio y mostrado con otra ruta no lo es."""
    try:
        running = fusefence.proc_stat(f"{proc}/{pid}/exe")
        inside = fusefence.safe_stat(f"{proc}/{pid}/root")
        there = fusefence.proc_stat(f"{proc}/{pid}/root{path}" if inside is not None else path)
    except OSError:
        return None
    return running if (running.st_dev, running.st_ino) == (there.st_dev, there.st_ino) else None


def _host_root(pid: int, proc: str) -> bool:
    """¿Ve el proceso la misma raíz que el host? (sus rutas se pueden probar contra los paquetes de aquí)"""
    try:
        a = fusefence.proc_stat(f"{proc}/{pid}/root")
    except OSError:
        return fusefence.last_why() != "risky"    # su raíz la atiende una cuenta: no es la del host
    b = os.stat("/")
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


LOCAL_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs"})


def _removable(source: str, sys_root: str = "/sys") -> bool:
    """¿El dispositivo de un montaje es extraíble (un USB, una tarjeta)?"""
    name = os.path.basename(os.path.realpath(source))
    base = os.path.realpath(f"{sys_root}/class/block/{name}")
    if os.path.exists(os.path.join(base, "partition")):
        base = os.path.dirname(base)
    if "/usb" in base:
        return True
    return _read(os.path.join(base, "removable"), 8).strip() == "1"


def _local_system_fs(pid: int, path: str, proc: str) -> bool:
    """¿Vive ese programa en un sistema de ficheros local del sistema (ext4, xfs, btrfs, zfs…) y no extraíble? Tercera
    ronda (S-N4): un set-uid de root servido por NFS (no_root_squash), CIFS, FUSE, iso9660, udf, vfat o exfat, o desde
    un USB montado sin nosuid, no es «sin verificar»: se trata como antes."""
    text = proc_table(f"{proc}/{pid}/mountinfo") or proc_table(f"{proc}/self/mountinfo")
    best = None
    for line in textlines(text):
        pre, sep, post = line.partition(" - ")
        f, t = pre.split(), post.split()
        if len(f) < 5 or not sep or not t:
            continue
        mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4])
        if (path == mp or path.startswith(mp.rstrip("/") + "/")) and (best is None or len(mp) > len(best[0])):
            best = (mp, t[0], t[1] if len(t) > 1 else "")
    if best is None or best[1] not in LOCAL_FS:
        return False
    return not (best[2].startswith("/dev/") and _removable(best[2]))


def _suid_applies(pid: int, proc: str) -> bool:
    """¿El set-uid del programa que corre vale en su montaje? (no si es nosuid)"""
    fd = fusefence.safe_open(f"{proc}/{pid}/exe", getattr(os, "O_PATH", os.O_RDONLY))
    if fd is None:
        return False
    try:
        return suid_applies_fd(fd)
    finally:
        os.close(fd)


def suid_applies_fd(fd: int) -> bool:
    """Lo mismo, del fichero abierto."""
    try:
        return not os.fstatvfs(fd).f_flag & getattr(os, "ST_NOSUID", 2)
    except OSError:
        return False


def _gives(st, want_gid: int | None = None) -> str | None:
    """Lo que da un fichero a quien lo ejecuta: «suid» (set-uid de root) o «sgid» (set-gid de ese grupo). De root, y que ni
    su grupo ni otros puedan escribir. None: nada de lo que se pregunta."""
    if st is None or st.st_uid != 0 and not (want_gid is not None and st.st_gid == want_gid) or \
            st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return None
    if want_gid is not None and st.st_gid == want_gid and st.st_mode & stat.S_ISGID:
        return "sgid"
    return "suid" if st.st_uid == 0 and st.st_mode & stat.S_ISUID else None


def file_reason(pid: int, exe: str, want_gid: int | None = None, proc: str | None = None) -> str | None:
    """Lo que da el programa que corre, por su fichero: «suid» (set-uid de root de sistema), «sgid» (set-gid de ese
    grupo), «suid-unverified»/«sgid-unverified» (lo mismo fuera de los directorios del sistema: se prueba en el
    barrido), «learned» (aprendido en la base), «fcap» (capacidad de fichero aprendida); None si nada."""
    proc = proc or _state["proc"]
    st = _same_file(exe, pid, proc)
    if exe in _state["known_suid"]:
        # revisión de seguridad 0.1.2 (S22): un set-gid aprendido no justifica una escalada de uid
        if st is not None and ((want_gid is None and st.st_mode & stat.S_ISUID and st.st_uid == 0) or
                               (want_gid is not None and st.st_mode & stat.S_ISGID and st.st_gid == want_gid)):
            return "learned"
    # revisión 0.1.2, bloque 7 (O8): fuera de los directorios del sistema (Oracle oradism/extjob, SAP saposcol, PBS
    # pbs_iff, lo instalado en /opt después del sellado) un set-uid de root que es el mismo fichero y que ni el grupo
    # ni otros pueden escribir también justifica: «sin verificar», se prueba contra su paquete en el barrido y, si no
    # es de ninguno, se avisa (alto) sin parar a nadie. Un exploit del núcleo no corre desde un set-uid de root.
    given = _gives(st, want_gid)
    system = exe.startswith(SYSTEM_DIRS)
    # en un montaje nosuid (un FUSE de usuario que dice «de root, 4755») el bit no da nada; tercera ronda (S-N4): NFS,
    # CIFS, FUSE, una ISO o un USB: como antes, una escalada
    if given and (system or (_suid_applies(pid, proc) and _local_system_fs(pid, exe, proc))):
        if _host_root(pid, proc):
            _queue_verify(exe)
        return given if system else given + "-unverified"
    if exe in _state["known_fcaps"] and st is not None:
        return "fcap"
    return None


def program_reason(pid: int, exe: str, want_gid: int | None = None, proc: str | None = None) -> str | None:
    """Por qué el programa que corre da root (o ese grupo): lo de su fichero (`file_reason`), si el exec que lo cargó lo dio
    de verdad (`_raised`). None si nada lo justifica."""
    proc = proc or _state["proc"]
    reason = file_reason(pid, exe, want_gid, proc)
    if reason == "fcap":
        return reason if _fcap_given(pid, want_gid, proc) else None
    return reason if reason and _raised(pid, want_gid, proc) is not False else None


def _auxv_raw(pid: int, proc: str) -> bytes | None:
    try:
        fd = os.open(f"{proc}/{pid}/auxv", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        return os.read(fd, AUXV_MAX)
    except OSError:
        return None
    finally:
        os.close(fd)


def _auxv(pid: int, proc: str) -> dict | None:
    """El vector auxiliar que el exec dejó a lo que corre; None si no se puede leer o el exec aún no lo ha escrito."""
    raw = _auxv_raw(pid, proc)
    if raw is None:
        return None
    # las parejas (clave, valor) son del ancho del programa: en uno de 32 bits, la primera palabra lleva las dos
    wide = len(raw) >= 16 and struct.unpack_from("=Q", raw)[0] < 1 << 32
    form = "=QQ" if wide else "=II"
    n = struct.calcsize(form)
    got = dict(struct.iter_unpack(form, raw[:len(raw) - len(raw) % n]))
    return got if AT_EUID in got and AT_SECURE in got else None


def _loading(pid: int, proc: str) -> bool:
    """¿Está a medias el exec que carga lo que corre? Su vector está ahí y aún en blanco; el de un proceso que terminó no
    tiene ni eso."""
    return bool(_auxv_raw(pid, proc)) and _auxv(pid, proc) is None


def _raised(pid: int, want_gid: int | None, proc: str) -> bool | None:
    """¿Subió el exec que cargó lo que corre? Por las credenciales con las que lo cargó. None: aún no se puede saber (el
    exec no ha terminado), y entonces solo se descarta lo que el núcleo ya no eleva (no_new_privs)."""
    got = _auxv(pid, proc)
    if got is None:
        return False if (_status(pid, proc) or {}).get("nonewprivs") else None
    if want_gid is not None and got.get(AT_EGID) == want_gid and got.get(AT_GID) != want_gid:
        return True
    return got[AT_EUID] == 0 and got.get(AT_UID) != 0


def _fcap_given(pid: int, want_gid: int | None, proc: str) -> bool:
    """¿Le dejó su exec la capacidad de cambiar de cuenta (o de grupo)? Lo apuntado al ejecutarlo; de lo que corría antes,
    que lo cargara con más de lo que tenía quien lo lanzó."""
    caps = _fcaps.get(pid)
    if caps is not None:
        return bool(caps[0] & (1 << (CAP_SETGID if want_gid is not None else CAP_SETUID)))
    got = _auxv(pid, proc)
    return not (_status(pid, proc) or {}).get("nonewprivs") and (got is None or bool(got[AT_SECURE]))


def _ran_reason(tgid: int, birth: int, exe: str, want_gid: int | None, proc: str) -> str | None:
    """Un programa que da poderes y termina en un milisegundo (`sudo -V`, `mount` sin nada que montar), o que una
    actualización sustituye mientras corre, ya no se puede comparar con el de su ruta: vale el fichero que trajo el
    aviso de su exec (privcontent.ran), con lo mismo que se le pide al de `file_reason`. Solo entonces: mientras viva y
    sea el de su ruta, lo dice `program_reason`."""
    run, here = _exe_stat(tgid, proc), fusefence.safe_stat(exe)
    if here is None or here.st_uid != 0 or not here.st_mode & (stat.S_ISUID | stat.S_ISGID) or \
            (run is not None and (run.st_dev, run.st_ino) == (here.st_dev, here.st_ino)):
        return None   # en esa ruta no hay un programa que dé poderes, o es el que corre y ya se ha comparado
    from arx.modules import privcontent
    st = privcontent.ran(tgid, birth, exe)
    if st is None or (run is not None and (run.st_dev, run.st_ino) != (st.st_dev, st.st_ino)):
        return None
    if run is not None and _raised(tgid, want_gid, proc) is False:
        return None
    given = _gives(st, want_gid)
    if not given or exe.startswith(SYSTEM_DIRS):
        return given
    if not privcontent.ran_applies(tgid) or \
            (run is not None and not (_suid_applies(tgid, proc) and _local_system_fs(tgid, exe, proc))):
        return None
    return given + "-unverified"


def _file_caps(pid: int, proc: str) -> int:
    """Las capacidades que da el fichero del programa que corre (las 32 primeras del conjunto permitido)."""
    fd = fusefence.safe_open(f"{proc}/{pid}/exe")
    if fd is None:
        return 0
    try:
        raw = os.getxattr(fd, "security.capability")
        return struct.unpack_from("<I", raw, 4)[0]
    except (OSError, AttributeError, struct.error):
        return 0
    finally:
        os.close(fd)


def _late_fcaps(tgid: int, ts: int, proc: str) -> None:
    """Las capacidades apuntadas después de ese cambio pueden ser las que quedaban tras soltarlas: valen las que da el
    fichero."""
    got = _fcaps.get(tgid)
    if got is not None and ts and got[1] > ts:
        _fcaps[tgid] = (0 if (_status(tgid, proc) or {}).get("nonewprivs") else got[0] | _file_caps(tgid, proc), 0)


def _over(pid: int, birth: int, proc: str) -> bool:
    """¿Terminó ese proceso, con todos sus hilos? Ya no está, su pid es de otro, o solo falta que su padre lo recoja."""
    try:
        fields = _read(f"{proc}/{pid}/stat").rsplit(")", 1)[1].split()
        if int(fields[19]) != birth:
            return True
        return fields[0] in ("Z", "X") and len(os.listdir(f"{proc}/{pid}/task")) <= 1
    except (IndexError, ValueError, OSError):
        return True


def _gone(tgid: int, birth: int, exe: str, want_gid: int | None, proc: str) -> tuple[str, str, os.stat_result] | None:
    """Un programa que da poderes puede durar menos (`exim4 -q`, `sudo -V`) que lo que tarda este hilo en tener su turno:
    termina entre leer cuál corría y compararlo, y ya no queda con qué comparar ni a quién parar. Vale lo que da el fichero
    de esa ruta, con lo mismo que se le pide al de uno vivo, y que su exec terminara tras el cambio: ese aviso está ya en la
    cola (_ended_its_own). (ruta, lo que da, su fichero), o None si sigue vivo o esa ruta no da nada."""
    if _exe_stat(tgid, proc) is not None or not _over(tgid, birth, proc):
        return None
    here = fusefence.safe_stat(exe)
    given = _gives(here, want_gid)
    if given and exe in _state["known_suid"]:
        given = "learned"
    elif given and not exe.startswith(SYSTEM_DIRS):
        fd = fusefence.safe_open(exe, getattr(os, "O_PATH", os.O_RDONLY))
        try:
            here_too = fd is not None and suid_applies_fd(fd) and _local_system_fs(tgid, exe, proc)
        finally:
            if fd is not None:
                os.close(fd)
        given = given + "-unverified" if here_too else None
    if not given:
        return None
    _queue_verify(exe)
    return exe, given, here


def _gave(tgid: int, birth: int, want_gid: int | None, proc: str, ts: int) -> tuple[str, str, os.stat_result | None] | None:
    """Un programa que da poderes puede poner la orden en su lugar, en su mismo proceso (doas, pkexec, newgrp,
    snap-confine), antes de que se lea el aviso del cambio (`ts`): (ruta, lo que da, su fichero) del primero que ejecutó
    después de terminar su exec anterior, si ya corre otra cosa, aunque sea otro que también los da (`doas su -`). Uno de
    antes no vale: el cambio llegó con ese exec ya terminado. («», «unseen», None): pudo haber uno, y falta su aviso;
    («», «unread», None): su aviso puede estar aún sin leer."""
    from arx.modules import privcontent
    (runs, read), run = privcontent.gave(tgid, birth), _exe_stat(tgid, proc)
    if run is None and not _over(tgid, birth, proc):
        return None
    return _given_by(runs, run, _ended.get(tgid, 0), want_gid) or \
        (("", "unread", None) if not read else ("", "unseen", None) if _may_miss(ts) else None)


def _given_by(runs: list[dict], run, after: int, want_gid: int | None) -> tuple[str, str, os.stat_result] | None:
    """El primero de esos programas que da poderes, abierto después de `after`, si no es lo que corre ahora (`run`; None:
    ya terminó)."""
    for r in runs:
        if r["ns"] <= after or run is not None and \
                r["then"] is None and (run.st_dev, run.st_ino) == (r["st"].st_dev, r["st"].st_ino):
            continue
        given = _gives(r["st"], want_gid)
        if given and r["path"] in _state["known_suid"]:
            given = "learned"
        elif given and not r["path"].startswith(SYSTEM_DIRS):
            given = given + "-unverified" if r["applies"] else None
        if given:
            _queue_verify(r["path"])
            return r["path"], given, r["st"]
    return None


def _may_miss(ts: int) -> bool:
    """¿Puede faltar el aviso de que se ejecutó, hacia `ts`, un programa que da poderes?"""
    from arx.modules import execfanwatch
    return execfanwatch.missed(ts / 1e9 - OPENING_S, {
        *SYSTEM_DIRS, *(os.path.dirname(p).rstrip("/") + "/" for p in _state["known_suid"])})


_verified: dict = {}


def _queue_verify(path: str) -> None:
    """Para probar contra su paquete en el barrido; lo ya probado (el mismo fichero, sin cambios) no se repite."""
    try:
        sig = statsig.settling(os.stat(path))   # probado al cambiar, y otra vez ya asentado
    except OSError:
        return
    if _verified.get(path) == sig:
        return
    if path not in _verify and len(_verify) < 256:
        _verify[path] = sig


# ── el juicio ────────────────────────────────────────────────────────────────
def _has0(u) -> bool:
    return bool(u) and 0 in u


def _unsure0(u) -> bool:
    """¿El único 0 de lo sabido se leyó tarde, y pudo llegar después de aquel aviso? (on_uid)"""
    return u is not None and 0 not in u[:2] and u[2:] == (0, None)


def _thread_status(tgid: int, tid: int | None) -> dict | None:
    """El estado del HILO que cambió (las credenciales son de cada hilo); el del proceso si es su líder."""
    if tid and tid != tgid:
        st = _status(f"{tgid}/task/{tid}")
        if st:
            return st
    return _status(tgid)


def _is_admin(uid) -> bool | None:
    """¿Administra esa cuenta? True/False comprobado; None si no se sabe (entonces nada se decide por ello)."""
    if uid is None:
        return None
    if uid == 0:
        return True
    admins, nonadmins = _state["admins"], _state.get("nonadmins")
    if admins is not None and uid in admins:
        return True
    if nonadmins is not None and uid in nonadmins:
        return False
    return None   # tercera ronda (punto 2): «no administra» solo lo que account_is_admin comprobó (False)


def on_fork(parent: int, child: int, enforce=None, ts: int = 0) -> None:
    """PROC_EVENT_FORK de un proceso nuevo: hereda las credenciales que su padre tenía al nacer él (lo que el padre haga
    después ya no es suyo) y, si su padre es fruto de una escalada sin razón, también la marca: se le para igual
    (revisión de seguridad 0.1.2, S4: un doble fork justo tras escalar dejaba al nieto root libre colgado de init)."""
    read, left = _ahead.get(parent, (0, None))
    for cache in (_creds, _gcreds):
        v = left if cache is _creds and left is not None and ts < read else cache.get(parent)
        if v is None:
            st = _status(parent)
            v = (_uid_tuple(st) if cache is _creds else _gid_tuple(st)) if st else None
        if v is not None:
            _remember(cache, child, v)
    if parent in _await:
        _not_in_an_exec(parent, enforce)             # dentro de un exec no se lanza nada: ya corría lo suyo
    notes = [(cache, cache[parent]) for cache in (_plain, _fcaps) if parent in cache]
    if ts and any(note[-1] > ts for _cache, note in notes):
        if not _has0(_creds.get(child)):
            _note_exec(child, _state["proc"])        # lo del padre se leyó después, y puede ser de otro exec: lo suyo
    else:
        for cache, note in notes:
            cache[child] = note                      # el mismo programa, cargado por el mismo exec
    m = _marked.get(parent)
    if m:
        st = _stat(parent)
        if m.get("birth") is not None and (not st or st[1] != m["birth"]):
            _marked.pop(parent, None)   # S-N5: el pid es de otro proceso (el marcado salió sin que se viera)
            return
        _inherit_mark(child, m, enforce)


def on_uid(tgid: int, ruid: int, euid: int, ts: int = 0, enforce=None, tid: int | None = None) -> dict | None:
    """Un cambio de uid del kernel. Revisión de seguridad 0.1.2 (S1, O9): se juzga el aviso en el que aparece el PRIMER
    0 en cualquiera de los cuatro uid (real, efectivo, guardado o de ficheros), leído del estado del hilo; el aviso
    solo trae el real y el efectivo, y setresuid(-1,-1,0) o setfsuid(0) no los tocan. Volver a un 0 que ya tenía no se
    juzga. Devuelve el hallazgo si es una escalada (y ya está parada, si toca)."""
    _state["uid"] += 1
    st = _thread_status(tgid, tid)
    u = _uid_tuple(st)
    raced = u is not None and (u[0], u[1]) != (ruid, euid)
    if raced:
        # el hilo ya cambió otra vez: lo de ahora no es lo del aviso. Un 0 en lo de ahora es un 0 que tiene (O9a), sin que
        # conste desde cuándo (_unsure0): lo aclara el aviso siguiente, si es el de un exec. El de otro hilo no: un exec
        # deja las credenciales de quien lo hace
        kept = 0 if 0 in u else None
        u = (ruid, euid, kept, None if tid in (None, tgid) else kept)
    new = u if u is not None else (ruid, euid, None, None)
    prev = _creds.get(tgid)
    read, left = _ahead.pop(tgid, (0, None))
    if left is not None and ts < read:
        prev = left        # lo que se leyó al terminar el exec ya era de después de este cambio
    _remember(_creds, tgid, new)
    if tgid in _await:
        # el exec que explicaba el cambio anterior no ha terminado, y ya hay otro: no era un exec
        f = _not_in_an_exec(tgid, enforce)
        if f is not None:
            return f
    if not _has0(new):
        return None
    if ruid == 0 and prev is not None and prev[0] not in (0, None) and _has0(prev):
        _auth_root(tgid)   # quien ya podía serlo pasa a uid real 0: ¿un su/doas/pkexec autenticado, o un sudo?
        st = _stat(tgid)
        if st:             # y lo que corre, ¿sigue siendo el programa comprobado?
            _check_content(tgid, st[1], prev[0], ts, _state["proc"])
    unsure = _unsure0(prev) and _exec_shape((ruid, euid), tid, tgid, None)
    if prev is not None and _has0(prev) and not unsure:
        return None   # vuelve a un 0 que ya tenía (smbd, squid, un set-uid que suelta y recupera)
    if prev is None and (ruid == 0 or raced):
        # sin nada sabido de él: con uid real 0 es un demonio de root (O9b); con un estado que ya no es el del aviso
        # no se sabe qué tenía. Con algo sabido (la foto, su fork) sí se juzga, también con carrera: un 0 nuevo es nuevo
        return None
    return _judge(tgid, prev, ts, enforce, "uid", tid=tid, ids=(ruid, euid), unsure=unsure)


def _genuine(tgid: int, exe: str) -> bool:
    """¿Corre el set-uid del sistema que es (el mismo inodo que el de su ruta, de root, nadie más puede escribirlo)?"""
    try:
        return program_reason(tgid, exe) in ("suid", "learned")
    except Exception:  # noqa: BLE001
        return False


def _auth_root(tgid: int) -> None:
    """Tercera ronda de la revisión 0.1.2 (S-N1): un exploit no promociona la sesión. Nada si el proceso está marcado
    (escaló sin razón) o si su programa no es el set-uid del sistema (por inodo: una copia o un sudo propio no vale)."""
    exe = _exe(tgid)
    base = os.path.basename(exe)
    if tgid in _marked or not exe or (base not in AUTH_IN_PLACE and base not in _SUDO) or not _genuine(tgid, exe):
        return
    if base in AUTH_IN_PLACE:
        if base == "pkexec" and len([x for x in _argv(tgid) if x]) < 2:
            return   # PwnKit (CVE-2021-4034) corre con argc 0: un pkexec sin programa que lanzar no autentica nada
        note_admin_session(tgid)
    else:
        st = _stat(tgid)
        if st and len(_sudo_root) < 256:
            _sudo_root[tgid] = st[1]


_SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "tcsh", "csh", "ash", "busybox")
_SUDO_NOCMD = frozenset("eklvKVh")   # sudoedit, listar, validar, olvidar…: ninguna orden corre como root


def _sudo_command(argv: list[str]) -> str | None:
    """La orden que pide `sudo` (lo primero que no es opción, con su tabla de opciones); "" con -i/-s sin orden (una
    shell); None si no ejecuta nada como root (-e, -l, -v, -k…)."""
    i, shell = 1, False
    while i < len(argv):
        a = argv[i]
        if a == "--":
            i += 1
            break
        if not a.startswith("-") or a == "-":
            break
        if a.startswith("--"):
            name, eq, _v = a[2:].partition("=")
            full = _long_opt(name)
            if full in ("login", "shell"):
                shell = True
            elif full in ("edit", "list", "validate", "reset-timestamp", "remove-timestamp", "version", "help"):
                return None
            if full is not None and SUDO_LONG[full] == 1 and not eq:
                i += 1
            i += 1
            continue
        j = 1
        while j < len(a):
            c = a[j]
            if c in "is":
                shell = True
            elif c in _SUDO_NOCMD:
                return None
            if c in SUDO_ARG_SHORT:
                if j == len(a) - 1:
                    i += 1
                break
            if c in SUDO_OPT_SHORT:
                break
            j += 1
        i += 1
    if i < len(argv):
        return argv[i]
    return "" if shell else None


def _sudo_parent(ppid: int | None) -> int | None:
    """El sudo ya root del que viene: su padre, o el padre del monitor de sudo (use_pty, por defecto desde 1.9.14)."""
    for p in (ppid, _born_parent(ppid) if ppid else None):
        if p in _sudo_root:
            return p
    if ppid and os.path.basename(_exe(ppid)) in _SUDO:
        st = _stat(ppid)
        if st and st[0] in _sudo_root:
            return st[0]
    return None


def sudo_child_exec(pid: int, ppid: int | None) -> None:
    """Del exec (kexec), solo mientras haya un sudo que ya es root: el hijo de ese sudo que ejecuta COMO ROOT LA ORDEN
    QUE PIDIÓ es la orden autorizada (sudo solo la lanza tras mirar sudoers y autenticar); su sesión la administra quien
    la abrió. S-N1: un ayudante de PAM (pam_exec, pam_mount) que sudo lanza ANTES de autorizar no es la orden; un proceso
    marcado nunca promociona."""
    if not _sudo_root:
        return
    sp = _sudo_parent(ppid)
    if sp is None:
        return
    st = _stat(sp)
    if not st or st[1] != _sudo_root.get(sp):
        _sudo_root.pop(sp, None)
        return
    if pid in _marked or sp in _marked or (ppid in _marked):
        return
    rec = _sudo_cmd.get(sp)
    if not rec or rec[0] != st[1] or rec[1] is None:
        return   # sin la orden que pidió no se sabe si este hijo es ella
    cmd, exe = rec[1], _exe(pid)
    status = _status(pid)
    if not status or status["uid"][0] != 0 or not exe or os.path.basename(exe) in _SUDO:
        return
    # verificación final (N4): la orden corre con las credenciales del destino, que sudo pone DESPUÉS de autorizar
    # (setresgid/setresuid hacia root: gid real 0); un ayudante de PAM lanzado antes conserva el gid de quien lo pidió.
    # Y el programa tiene que ser la orden resuelta por su ruta, no algo con el mismo nombre
    if (status.get("gid") or (None,))[0] != 0:
        return
    if cmd == "":
        ok = os.path.basename(exe) in _SHELLS
    else:
        want = _resolve_command(cmd, pid)
        ok = want is not None and os.path.realpath(want) == os.path.realpath(exe)
    if ok:
        note_admin_session(pid)


SUDO_SECURE_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin")


def _resolve_command(cmd: str, pid: int | None = None) -> str | None:
    """La ruta de la orden que pidió sudo, como la busca sudo (secure_path de Debian y RHEL; una ruta con «/» tal cual,
    relativa al directorio de trabajo del proceso)."""
    if "/" in cmd:
        if not cmd.startswith("/") and pid is not None:
            try:
                cmd = os.path.join(os.readlink(f"{_state['proc']}/{pid}/cwd"), cmd)
            except OSError:
                return None
        return cmd if os.path.isfile(cmd) else None
    for d in SUDO_SECURE_PATH:
        p = os.path.join(d, cmd)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def note_admin_session(pid: int) -> None:
    m = _SESSION_SCOPE.match(_cgroup(pid))
    if not m:
        return
    lu = _loginuid(pid)
    new = m.group(1) not in _admin_scopes
    _admin_scopes[m.group(1)] = {"uid": lu, "at": time.time()}
    while len(_admin_scopes) > 512:
        _admin_scopes.pop(next(iter(_admin_scopes)))
    if new and _state.get("wake"):
        try:
            _state["wake"]("admin-session")
        except Exception:  # noqa: BLE001
            pass


_UNSET = object()


def session_class(pid: int | None, loginuid=_UNSET, proc: str | None = None, cgroup: str | None = None) -> str:
    """La clase de quien hace algo, como la decide el núcleo (kguard.classify): «nonadmin» si escaló sin razón o su
    cuenta se comprobó que no administra; «service» sin loginuid; «admin» en una sesión que se hizo root con un su/sudo
    autenticado (tercera ronda, S6: antes que la lista de «no administra») o de una cuenta que administra dentro de su
    slice; «unknown» solo dentro de su propia user-<lu>.slice (S5: fuera es un servicio que escribió un loginuid).
    `cgroup`: el que tenía un proceso que ya terminó (su número puede llevarlo otro)."""
    lu = _loginuid(pid, proc) if loginuid is _UNSET and pid is not None else (None if loginuid is _UNSET else loginuid)
    if pid is not None and pid in _marked:
        return "nonadmin"
    if lu is None:
        return "service"
    if pid is not None and admin_session(pid, proc, cgroup):
        return "admin"
    yes = _is_admin(lu)
    if yes is False:
        return "nonadmin"
    cg = cgroup if cgroup is not None else _cgroup(pid, proc) if pid is not None else ""
    inside = not cg or f"user.slice/user-{lu}.slice/" in cg + "/"   # ya no está: no se puede decir que esté fuera
    if yes:
        return "admin" if inside else "service"
    return "unknown" if inside else "service"


def admin_session(pid: int, proc: str | None = None, cgroup: str | None = None) -> bool:
    """¿Está ese proceso en una sesión que se hizo root autenticándose?"""
    m = _SESSION_SCOPE.match(_cgroup(pid, proc) if cgroup is None else cgroup.strip("/"))
    return bool(m) and m.group(1) in _admin_scopes


def kernel_state() -> dict:
    """Lo que el gate necesita saber de aquí: las sesiones de administración por su/sudo y lo que escaló sin razón."""
    from arx.modules import selfprotect

    def gone(p: str) -> bool:   # solo si ya no está: sin la copia, o con otro error, la sesión sigue
        try:
            return not stat.S_ISDIR(selfprotect._cg_stat(f"{selfprotect.CGROUP_ROOT}/{p}").st_mode)
        except selfprotect.NoTree:
            return False
        except OSError as e:
            return e.errno in (errno.ENOENT, errno.ENODEV)
    for path in [p for p in _admin_scopes if gone(p)]:
        _admin_scopes.pop(path, None)   # la sesión ya terminó
    return {"sessions": sorted(_admin_scopes), "marked": sorted(_marked)[:4096],
            "fcaps": sorted(_state["known_fcaps"])[:256]}


def on_gid(tgid: int, rgid: int, egid: int, ts: int = 0, enforce=None, tid: int | None = None) -> dict | None:
    """Igual con los grupos que valen lo que root (shadow, disk, docker, el 0): en cualquiera de los cuatro gid (S18:
    también el guardado y el de ficheros)."""
    _state["gid"] += 1
    sens = sensitive_gids()
    st = _thread_status(tgid, tid)
    g = _gid_tuple(st)
    if g is not None and (g[0], g[1]) != (rgid, egid):
        g = (rgid, egid, None, None)
    new = g if g is not None else (rgid, egid, None, None)
    prev = _gcreds.get(tgid)
    _remember(_gcreds, tgid, new)
    w = _await.get(tgid)
    if w is not None:
        if not w["gid_seen"]:      # un exec cambia el grupo una vez como mucho
            w["gid_seen"] = True   # el mismo exec, de un programa que además es set-gid
            return None
        f = _not_in_an_exec(tgid, enforce)
        if f is not None:
            return f
    gained = [x for x in new if x in sens and (prev is None or x not in prev)]
    if not gained:
        return None
    if _has0(_creds.get(tgid)) or (st and 0 in (st.get("uid") or ())):
        return None   # root (o quien puede volver a serlo) cambia de grupo cuando quiere
    if prev is None and rgid in sens:
        return None
    return _judge(tgid, prev if prev is not None else None, ts, enforce, "gid", gained[0], tid=tid, ids=(rgid, egid))


def _judge(tgid: int, prev, ts: int, enforce, what: str, gid: int | None = None, tid: int | None = None,
           ids: tuple | None = None, unsure: bool = False) -> dict | None:
    """`ids`: el real y el efectivo que dice el aviso; None si no lo hubo (lo que se perdió, o lo de una parada de Arx).
    `unsure`: pudo tener ya ese 0 (_unsure0): si lo da el exec del programa que corre, se apunta; si no, no es nuevo."""
    proc = _state["proc"]
    if tgid in (0, 1, 2):
        return None
    st = _stat(tgid)
    if not st:
        return None
    ppid, birth = st
    if ppid in (0, 2):
        return None   # un hilo del kernel o lo que lanza el propio kernel (usermode helper)
    since = _state["since"]
    if prev is None and since is not None and birth < since:
        _note_why(tgid, birth, {"why": "before"})
        return None   # sin foto ni historia: no se sabe qué era
    if prev is None and _parent_excuses(tgid, ppid, what):
        _note_why(tgid, birth, {"why": "parent", "ppid": ppid})
        return None
    pstat = _status(ppid) if ppid > 1 else None
    if _own(tgid) or _in_container(tgid, proc, tid):
        return None
    exe = _exe(tgid)
    if not exe:
        # su programa no se puede leer (Arx sin root: desde Linux 6.6 el conector se abre sin privilegios, y un set-uid
        # como sudo no deja leer su /proc/<pid>/exe; o ya terminó): sin saber qué programa es, no hay veredicto
        return None
    origin = _origin_uid(tgid, prev if what == "uid" else _creds.get(tgid), pstat)
    want = gid if what == "gid" else None
    _late_fcaps(tgid, ts, proc)
    shape = ids is not None and _exec_shape(ids, tid, tgid, want)
    looked = _now_ns()
    reason = program_reason(tgid, exe, want)
    before = _gone(tgid, birth, exe, want, proc) if not reason and (shape or ids is None) else None
    if before and not shape:
        reason, before = before[1], None         # se perdieron avisos: no hay orden que mirar, como con uno vivo
    if not reason and not before:
        reason = _ran_reason(tgid, birth, exe, want, proc)
        before = _gave(tgid, birth, want, proc, ts) if not reason and shape else None
    runs, read = exe, _now_ns()
    if before:
        exe, reason, _file = before[0] or exe, *before[1:]
    w = {"tgid": tgid, "birth": birth, "ppid": ppid, "exe": exe, "origin": origin, "ts": ts, "what": what, "gid": gid,
         "why": reason, "gid_seen": what == "gid", "lost": ids is None or _lossy(), "due": ts + int(AWAIT_S * 1e9),
         "unsure": unsure, "runs": runs, "before": _ended.get(tgid, 0), "passed": bool(before), "doubt": bool(before),
         "read": read, "looked": looked, "loading": False}
    if unsure and reason == "fcap":
        return None                        # quien lo da es él mismo, no su exec
    if reason and ids is not None and reason != "fcap":
        plain = False if before else _plain_still(tgid, proc, ts)
        if plain and shape and _loaded_again(tgid, birth, ts, proc):
            plain = None                   # lo apuntado es de un exec anterior de ese programa: lo dice el final de este
        if not shape or plain:
            reason = None
        else:
            if before:
                w["due"] = read + SETTLE_NS          # su exec terminó antes de leer esto: su aviso está ya en la cola
            else:
                w["loading"] = _loading(tgid, proc)
            w["doubt"] = w["doubt"] or plain is None
            _check_content(tgid, birth, origin, ts, proc)
            st = _file if before else _exe_stat(tgid, proc)
            w["file"] = (st.st_dev, st.st_ino) if st is not None else None
            _remember(_await, tgid, w, AWAIT_MAX)
            return None                    # lo dice el aviso siguiente de este proceso: que su exec terminó
    if reason:
        _check_content(tgid, birth, origin, ts, proc)
        return _its_exec(w, enforce)
    if unsure:
        return None
    return _elevation(tgid, birth, ppid, exe, origin, ts, enforce, what, gid=gid)


# ── el cambio de credenciales de un exec ─────────────────────────────────────
def _exec_shape(ids: tuple, tid: int | None, tgid: int, gid: int | None) -> bool:
    """¿Tiene el cambio la forma del que hace un exec? Lo hace el hilo que lidera el proceso (los demás ya no están), sube
    el efectivo y no toca el real."""
    want = 0 if gid is None else gid
    return tid in (None, tgid) and ids[0] != want and ids[1] == want


def _now_ns() -> int:
    return time.monotonic_ns()       # el reloj de los avisos del conector


def _plain_still(tgid: int, proc: str, ts: int = 0) -> bool | None:
    """¿Es lo que corre el programa que su exec cargó sin darle nada (no_new_privs, trazado, nosuid)? Entonces lo que
    tiene ahora no se lo dio ese programa. None: se apuntó después de ese cambio (`ts`), y puede ser lo del exec que lo
    trajo; lo dice el final de ese exec (_ended_its_own)."""
    was = _plain.get(tgid)
    st = _exe_stat(tgid, proc) if was is not None else None
    if st is None or (st.st_dev, st.st_ino) != was[:2]:
        return False
    return None if ts and was[2] > ts else True


def _loaded_again(tgid: int, birth: int, ts: int, proc: str) -> bool:
    """¿Ha vuelto a ejecutar ese proceso el programa que él o su padre ya corrían sin poderes (un demonio que se lanza a sí
    mismo, como exim4 en cada repaso de la cola)? Lo dice su aviso de fanotify, abierto después del exec anterior de este
    proceso; con ese aviso sin leer o perdido, no se puede negar. Lo que cargó ya dijo que sí subió (`_raised`)."""
    from arx.modules import privcontent
    st = _exe_stat(tgid, proc)
    runs, read = privcontent.gave(tgid, birth)
    after = _ended.get(tgid, 0)
    return st is not None and any(r["ns"] > after and (r["st"].st_dev, r["st"].st_ino) == (st.st_dev, st.st_ino)
                                  for r in runs) or not read or _may_miss(ts)


def _noted_at(tgid: int, proc: str) -> float:
    """Hasta cuándo lo que se acaba de leer de ese proceso puede ser de un exec posterior al del aviso: hasta ahora; con
    uno a medias, hasta que termine."""
    inside = _inside_exec(tgid, proc)
    return float("inf") if inside else _now_ns() + (LOADING_NS if inside is None else 0)


def _ended_its_own(w: dict, end: int) -> bool:
    """El exec que acaba de terminar (`end`), ¿es el del programa que explicaba el cambio? Sí si es lo que corre, sin nadie
    que lo trace. Si ya corre otra cosa, por el orden: lo abrió después del exec anterior, y nada más antes de terminar."""
    tgid, proc = w["tgid"], _state["proc"]
    if w["passed"] and end > w["read"]:
        return False                       # al leerlo ya corría otra cosa: el suyo tuvo que terminar antes
    st = _exe_stat(tgid, proc)
    if st is not None and (st.st_dev, st.st_ino) == w["file"] and not (_status(tgid, proc) or {}).get("tracer"):
        return True
    from arx.modules import privcontent
    runs = [r for r in privcontent.gave(tgid, w["birth"])[0] if r["path"] == w["exe"]]
    if not runs:
        return True                        # sin su apunte, vale el orden de los avisos del conector
    r = next((r for r in runs if r["ns"] > w["before"]), None)
    return r is not None and not (end and r["then"] is not None and r["then"] < end)


def _ended_before_it(w: dict, end: int) -> None:
    """El exec que acaba de terminar (`end`) lo hizo antes de mirar qué corría: pudo ser el de otro programa que también da
    poderes y puso a ese en su lugar (`doas su -`). La razón es entonces el primero. Si lo que corría aún se estaba
    cargando, ese final no puede ser el suyo: sin otro que lo explique, se decide como cuando ya corre otra cosa."""
    from arx.modules import privcontent
    tgid = w["tgid"]
    runs, read = privcontent.gave(tgid, w["birth"])
    got = _given_by([r for r in runs if r["then"] is None or r["then"] >= end], _exe_stat(tgid, _state["proc"]),
                    w["before"], w["gid"])
    if got is not None:
        w["exe"], w["why"], _file = got
        w["doubt"] = False
    elif w["loading"]:
        w["why"] = "unread" if not read else "unseen" if _may_miss(w["ts"]) else None
        w["doubt"] = False


def _note_exec(tgid: int, proc: str) -> None:
    """Un exec que no subió a nadie: si su programa da poderes, se apunta que a este proceso no se los dio; si da
    capacidades, cuáles le dejó."""
    _plain.pop(tgid, None)
    _fcaps.pop(tgid, None)
    st = _exe_stat(tgid, proc)
    if st is None:
        return
    if st.st_mode & stat.S_ISUID or (st.st_mode & stat.S_ISGID and st.st_mode & stat.S_IXGRP):
        _plain[tgid] = (st.st_dev, st.st_ino, _noted_at(tgid, proc))
    if _state["known_fcaps"] and _exe(tgid, proc) in _state["known_fcaps"]:
        caps = (_status(tgid, proc) or {}).get("capprm") or 0
        _fcaps[tgid] = (caps, _noted_at(tgid, proc))
    for cache in (_plain, _fcaps):
        while len(cache) > CACHE_MAX:
            cache.pop(next(iter(cache)))


def on_exec(tgid: int, ts: int = 0) -> None:
    """PROC_EVENT_EXEC: el exec de ese proceso ha terminado (en `ts`)."""
    left = _ahead.pop(tgid, (0, None))[1]
    if left is None and _unsure0(_creds.get(tgid)):
        ruid, euid = _creds[tgid][:2]      # un exec deja el uid guardado y el de ficheros como el efectivo
        left = (ruid, euid, euid, euid)
    now = _uid_tuple(_status(tgid)) if left is not None else None
    if now is not None and (now[:2] == left[:2] or 0 not in now):
        _remember(_creds, tgid, left)
    elif now is not None:
        # es root: o lo hizo otro hilo que no había cambiado (el exec deja las credenciales de quien lo hace), o ya cambió
        # después. Lo aclara el aviso siguiente: si es de antes de leerlo, no lo era al terminar este exec (on_uid)
        _remember(_creds, tgid, now)
        _remember(_ahead, tgid, (_now_ns(), left), AWAIT_MAX)
    w = _await.pop(tgid, None)
    _remember(_ended, tgid, ts)
    if w is not None:
        _plain.pop(tgid, None)
        _fcaps.pop(tgid, None)
        if not w["lost"] and not w["passed"] and 0 < ts < w["looked"]:
            _ended_before_it(w, ts)
        if w["why"] is None or w["doubt"] and not w["lost"] and not _ended_its_own(w, ts):
            _not_its_exec(w)
        else:
            _its_exec(w)
    elif not _has0(_creds.get(tgid)):
        _note_exec(tgid, _state["proc"])
    else:
        _plain.pop(tgid, None)
        _fcaps.pop(tgid, None)


def on_exit(tgid: int, enforce=None) -> None:
    """El proceso terminó. Con un exec a medias: si lo que estaba cargando era ese programa, lo mataron ahí (su aviso de
    fanotify lo dice); si no, el cambio no era de ningún exec."""
    w = _await.pop(tgid, None)
    for cache in (_ahead, _plain, _fcaps, _ended):
        cache.pop(tgid, None)
    if w is None:
        return
    from arx.modules import privcontent
    if w["passed"] and w["lost"] or \
            privcontent.ran(tgid, w["birth"], w["exe"]) is not None and (not w["doubt"] or _ended_its_own(w, 0)):
        _its_exec(w)
    else:
        _not_its_exec(w, enforce)


def _its_exec(w: dict, enforce=None) -> dict | None:
    """El cambio era del exec de ese programa: queda apuntada la razón."""
    tgid, exe, origin = w["tgid"], w["exe"], w["origin"]
    if w["why"] == "unread":
        _remember(_unread, (tgid, w["birth"]), w, AWAIT_MAX)
        return None                    # cuando se lea (_read_since)
    if w["why"] == "unseen":
        return _unseen(w)
    if w["what"] == "uid" and os.path.basename(exe) in _SUDO and _sudo_chroot(_argv(tgid)):
        # CVE-2025-32463: `sudo -R <dir>` carga la NSS del chroot del usuario COMO ROOT antes de mirar sudoers. Quien
        # no administra no usa -R nunca: es el exploit, aunque sudo sea el de tu paquete
        if origin is not None and _is_admin(origin) is False:
            return _elevation(tgid, w["birth"], w["ppid"], exe, origin, w["ts"],
                              enforce if enforce is not None else _state.get("enforce_fn"), "uid", via="sudo-chroot")
    _note_why(tgid, w["birth"], {"why": w["why"], "exe": exe, "uid": origin})
    return None


def _not_in_an_exec(tgid: int, enforce=None) -> dict | None:
    """Ese proceso hace algo que no se hace dentro de un exec, y no se vio terminar el suyo: el hallazgo. None si el
    aviso pudo perderse y lo que cargó dice que sí subió."""
    w = _await.pop(tgid)
    if w["lost"] and (w["passed"] or _raised(tgid, w["gid"], _state["proc"]) is not False):
        return _its_exec(w, enforce)
    return _not_its_exec(w, enforce)


def _read_since(enforce=None) -> None:
    """Los cambios a los que les faltaba por leer el aviso de qué programa se abrió. Ya leído, dice cuál era; que no hubo
    ninguno (una escalada), o que pudo perderse (_unseen), como si no se lee en UNREAD_NS."""
    from arx.modules import privcontent
    for key, w in list(_unread.items()):
        runs, read = privcontent.gave(*key, 0, since=w["read"] / 1e9)
        got = _given_by(runs, None, w["before"], w["gid"])
        if got is None and not read and _now_ns() < w["read"] + UNREAD_NS:
            continue
        _unread.pop(key, None)
        if got is not None:
            w["exe"], w["why"], _file = got
            _its_exec(w, enforce)
        elif read and not _may_miss(w["ts"]):
            _not_its_exec(w, enforce)
        else:
            _unseen(w)


def _unseen(w: dict) -> dict | None:
    """Tras el cambio terminó un exec, como cuando un programa que da poderes pone la orden en su lugar, y falta el aviso
    que dice cuál era: se avisa, sin parar a nadie."""
    tgid, birth, exe, origin = w["tgid"], w["birth"], w["runs"], w["origin"]
    _note_why(tgid, birth, {"why": "unseen", "exe": exe, "uid": origin})
    if w["unsure"]:
        return None
    f = elevation_finding(tgid, birth, w["ppid"], exe, origin, _name(origin) if origin is not None else None, w["what"],
                          gid=w["gid"], via="unseen", crit=False)
    _push(f)
    return f


def _not_its_exec(w: dict, enforce=None) -> dict | None:
    """El cambio que explicaba un programa no era de su exec: es una escalada como las demás, salvo que el 0 pudiera ser
    de antes (`unsure`)."""
    if w.get("unsure"):
        return None
    return _elevation(w["tgid"], w["birth"], w["ppid"], w["runs"], w["origin"], w["ts"],
                      enforce if enforce is not None else _state.get("enforce_fn"), w["what"], gid=w["gid"])


# execve y execveat, con los números de un programa de 64 bits y los de uno de 32
_EXECVE = {"x86_64": ("59", "322", "11", "358"), "aarch64": ("221", "281", "11", "387")}


def _inside_exec(pid: int, proc: str) -> bool | None:
    """¿Está ese proceso dentro de execve? None si no se puede saber (está en un procesador, o espera a que le toque)."""
    word = _read(f"{proc}/{pid}/syscall", 256).split()[:1]
    if not word or word[0] == "running" or os.uname().machine not in _EXECVE:
        return None
    return word[0] in _EXECVE[os.uname().machine]


def overdue(enforce, until: int) -> None:
    """Los exec de los que ya tendría que haber llegado el final, con los avisos leídos hasta `until`. Los que esperan al
    disco siguen esperando (aún no corre nada suyo); lo que ya corre no estaba en un exec. Con avisos perdidos, el de su
    exec pudo ser uno de ellos: decide lo que cargó."""
    proc = _state["proc"]
    for tgid, w in list(_await.items()):
        if until < w["due"]:
            continue
        waited = (until - w["ts"]) / 1e9
        st = _stat(tgid, proc)
        if st is None or st[1] != w["birth"]:
            _await.pop(tgid, None)         # terminó: su aviso de salida se perdió
            continue
        if w["passed"]:                    # y el aviso de que terminó su exec no estaba en la cola
            _await.pop(tgid, None)
            (_its_exec if w["lost"] else _not_its_exec)(w, enforce)
            continue
        inside = _inside_exec(tgid, proc)
        raised = _raised(tgid, w["gid"], proc)
        if w["lost"] and raised:
            _await.pop(tgid, None)
            _its_exec(w, enforce)
        elif inside or (inside is None and waited < (AWAIT_MAX_S if raised is None else 4 * AWAIT_S if raised else 0)):
            w["due"] = until + int(AWAIT_S * 1e9)
        else:
            _await.pop(tgid, None)
            _not_its_exec(w, enforce)


def _check_content(tgid: int, birth: int, origin: int | None, ts: int, proc: str) -> None:
    """Lo que corre con esos poderes, ¿es el programa comprobado? Se resume en el hilo de privcontent."""
    try:
        from arx.modules import privcontent
        privcontent.note(tgid, birth, origin, ts, proc)
    except Exception as _err:  # noqa: BLE001 - el hilo del conector sigue; el aviso de fanotify también lo trae
        from arx.modules import vitals
        vitals.swallowed("privwatch._check_content", _err)


def content_elevation(pid: int, birth: int | None, program: str, uid: int | None, ts: int, enforce=None) -> dict | None:
    """De privcontent: `pid` ejecutó `program`, que da poderes, y su contenido no es el comprobado. Lo que lo hacía
    legítimo no vale: a quien no administra se le para (el proceso, lo que corra ahora aunque ya hiciera otro exec, y lo
    que lanzó) y se anota como una escalada. Root, quien administra y los contenedores: solo el aviso del fichero, que
    da privcontent. Devuelve el hallazgo, o None."""
    if uid in (None, 0) or birth is None or _own(pid) or _is_admin(uid) is True or admin_session(pid):
        return None
    if _in_container(pid, _state["proc"]):
        return None
    enforce = enforce if enforce is not None else _state.get("enforce_fn")
    if pid in _marked and _marked[pid].get("birth") == birth:
        return None   # ya está parado por esto (los dos avisos de la misma ejecución)
    children = _born_from(pid, birth)
    st = _stat(pid)
    if st and st[1] == birth:
        f = _elevation(pid, birth, st[0], program, uid, ts, enforce, "uid", via="content", program=program)
    else:
        f = elevation_finding(pid, birth, 0, program, uid, _name(uid), "uid", via="content", program=program)
        _push(f)
    mark = {"pid": pid, "birth": birth, "uid": uid, "user": _name(uid), "root": (pid, birth)}
    for child in children:
        if child not in _marked and not _own(child):
            _inherit_mark(child, mark, enforce)
    return f


def _born_from(pid: int, birth: int) -> list[int]:
    """Los procesos vivos que nacieron de ese, y los suyos (por el aviso de fork: también los que quedaron huérfanos)."""
    from arx.modules import born
    with born._lock:
        kids: dict = {}
        for child, e in born._alive.items():
            kids.setdefault(e.get("parent"), []).append(child)
    out, todo = [], list(kids.get(pid) or ())
    while todo and len(out) < INHERIT_MAX:
        child = todo.pop()
        st = _stat(child)
        if child in out or child == pid or (st and st[1] < birth):   # más viejo: el número era antes de otro proceso
            continue
        if st:
            out.append(child)
        todo += kids.get(child) or ()
    return out


def _born_parent(tgid: int) -> int | None:
    """El padre con el que NACIÓ (el aviso de fork que guardó born), no el de ahora: un proceso huérfano pasa a ser
    hijo de init (root), y eso no le da a nadie una razón para ser root."""
    try:
        from arx.modules import born
        with born._lock:
            e = born._alive.get(tgid)
            return e.get("parent") if e else None
    except Exception:  # noqa: BLE001
        return None


INHERIT_MAX = 64


def _inherit_mark(child: int, m: dict, enforce=None) -> dict | None:
    """El hijo de un proceso que escaló sin razón es de la misma escalada: hereda la marca (para la historia, su cuenta
    de origen) y, como su padre, se para. Revisión de seguridad 0.1.2 (S4): `commit_creds; fork; fork; exit` en
    microsegundos, antes del SIGSTOP, dejaba al nieto root libre colgado de init; el aviso de fork llega después del de
    uid y aquí se le alcanza, aunque ya sea huérfano. Con tope por escalada (una bomba de forks no inunda nada)."""
    from arx.modules import procsig
    st = _stat(child)
    birth = st[1] if st else None
    root = m.get("root") or (m.get("pid"), m.get("birth"))
    count = _inherited.get(root, 0)
    _marked[child] = {**m, "pid": child, "birth": birth, "parent": m.get("pid"), "root": root, "stopped": False}
    if count >= INHERIT_MAX or birth is None:
        return None   # más allá del tope, lo para el barrido (stop_marked)
    _inherited[root] = count + 1
    on = bool(enforce()) if callable(enforce) else bool(enforce)
    stopped = bool(on) and procsig.send(child, signal.SIGSTOP, birth=birth)
    _marked[child]["stopped"] = True
    exe = _exe(child)
    f = elevation_finding(child, birth, m.get("pid") or 0, exe, m.get("uid"), m.get("user"), "uid", via="inherited",
                          stopped=stopped)
    f["target"]["root_pid"] = root[0]
    _push(f)
    return f


def forgive(pid: int, birth: int) -> None:
    """La decisión final dejó seguir a ese proceso: ni él ni los de su misma escalada llevan ya la marca (sus hijos, los de
    ahora y los que vengan, no se paran por venir de ella)."""
    m = _marked.get(pid)
    if not m or m.get("birth") != birth:
        return
    root = tuple(m.get("root") or (pid, birth))
    for p, x in list(_marked.items()):
        if p == pid or tuple(x.get("root") or (p, x.get("birth"))) == root:
            _marked.pop(p, None)
    _inherited.pop(root, None)


STOP_MARKED_MAX = 64


def stop_marked(enforce=None, proc: str | None = None) -> list[dict]:
    """Tercera ronda (S4): los hijos de una escalada más allá de INHERIT_MAX quedan marcados (heredan el 0). El
    barrido los para (por pidfd, con su nacimiento), hasta STOP_MARKED_MAX por
    pasada; una bomba de forks no inunda nada."""
    from arx.modules import procsig
    enforce = enforce if enforce is not None else _state.get("enforce_fn")
    on = bool(enforce()) if callable(enforce) else bool(enforce)
    out = []
    for pid, m in list(_marked.items()):
        if len(out) >= STOP_MARKED_MAX:
            break
        if m.get("stopped", True) or m.get("birth") is None:
            continue
        st = _stat(pid, proc)
        if not st or st[1] != m["birth"]:
            _marked.pop(pid, None)
            continue
        m["stopped"] = True
        stopped = bool(on) and procsig.send(pid, signal.SIGSTOP, birth=m["birth"])
        f = elevation_finding(pid, m["birth"], m.get("parent") or 0, _exe(pid, proc), m.get("uid"), m.get("user"),
                              "uid", via="inherited", stopped=stopped)
        f["target"]["root_pid"] = (m.get("root") or (None,))[0]
        out.append(f)
    return out


def _parent_excuses(tgid: int, ppid: int, what: str) -> bool:
    """Sin nada sabido de este proceso (ni foto ni fork visto), sus credenciales son las de su padre al nacer: si ese
    padre es root, el proceso lo hereda y no sube a nada. Revisión de seguridad 0.1.2 (S2, S4): una capacidad del padre
    solo excusa si viene de una capacidad de fichero aprendida (un `pyc` con cap_setuid que hace fork y setuid(0) en el
    hijo no se excusa); el padre que cuenta es el de NACIMIENTO, y si murió (el doble fork para colgar de init) no
    excusa; init solo excusa a quien de verdad nació de él."""
    proc = _state["proc"]
    orig = _born_parent(tgid)
    if orig is None:
        if ppid == 1:
            return False   # huérfano de init sin padre de nacimiento conocido
        pp = ppid
    elif orig != ppid:
        if not os.path.exists(f"{proc}/{orig}"):
            return False
        pp = orig
    else:
        pp = ppid
    pstat = _status(pp)
    if not pstat:
        return False
    if 0 in pstat["uid"][:3]:
        return True
    cap = CAP_SETGID if what == "gid" else CAP_SETUID
    return bool((pstat.get("capeff") or 0) & (1 << cap)) and _exe(pp) in _state["known_fcaps"]


def sudo_exec(pid: int, argv: list[str], enforce=None) -> dict | None:
    """El exec de sudo (lo apunta kexec, ya con su línea de órdenes): en el aviso de cambio de uid, que llega ANTES, la
    línea de órdenes puede no estar aún (el núcleo la pone al terminar de cargar el programa). Con -R desde quien no
    administra, la misma escalada que si se hubiera visto entonces (CVE-2025-32463). Apunta además la orden que pide
    (S-N1: solo el hijo que la ejecuta promociona la sesión)."""
    st0 = _stat(pid)
    if st0 and len(_sudo_cmd) < 1024:
        _sudo_cmd[pid] = (st0[1], _sudo_command(argv))
    if not _sudo_chroot(argv):
        return None
    st = _stat(pid)
    if not st:
        return None
    ppid, birth = st
    rec = _why.get((pid, birth))
    if rec and rec.get("unjustified"):
        return None   # ya se vio en el aviso de cambio de uid
    status = _status(pid)
    origin = status["uid"][0] if status and status["uid"][0] != 0 else _loginuid(pid)
    if origin in (None, 0) or _is_admin(origin) is not False:
        return None
    return _elevation(pid, birth, ppid, _exe(pid), origin, 0, enforce, "uid", via="sudo-chroot")


# Las opciones de sudo, como las lee su getopt_long (src/parse_args.c de sudo: «+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:
# U:u:Vv» y su tabla de opciones largas). Revisión 0.1.2 (S12): `sudo -u root -R w w`, `--user root -R`, `-p x -R` o la
# abreviatura `--chr=w` se escapaban: el «-R» se buscaba sin saber qué opciones se comen la palabra siguiente.
SUDO_ARG_SHORT = frozenset("aCcDgpRrTtUu")          # llevan argumento (pegado o la palabra siguiente)
SUDO_OPT_SHORT = frozenset("h")                     # argumento opcional: solo pegado (-hhost)
SUDO_LONG = {"background": 0, "preserve-env": 2, "edit": 0, "set-home": 0, "login": 0, "remove-timestamp": 0,
             "list": 0, "preserve-groups": 0, "shell": 0, "other-user": 1, "validate": 0, "askpass": 0,
             "auth-type": 1, "bell": 0, "close-from": 1, "login-class": 1, "chdir": 1, "group": 1, "help": 0,
             "host": 1, "reset-timestamp": 0, "no-update": 0, "non-interactive": 0, "prompt": 1, "chroot": 1,
             "role": 1, "stdin": 0, "command-timeout": 1, "type": 1, "user": 1, "version": 0}


def _long_opt(name: str) -> str | None:
    """El nombre completo de una opción larga como la resuelve getopt_long: exacto, o un prefijo de una sola."""
    if name in SUDO_LONG:
        return name
    hits = [n for n in SUDO_LONG if n.startswith(name)]
    return hits[0] if len(hits) == 1 else None


def _sudo_chroot(argv: list[str]) -> bool:
    """¿Lleva -R / --chroot (o un prefijo que getopt_long acepte, --chr=) entre las opciones de sudo, antes de la orden?
    Las opciones que llevan argumento se saltan con él (la palabra siguiente no es una opción)."""
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return False                                  # «+»: la primera palabra que no es opción es la orden
        if a.startswith("--"):
            name, eq, _val = a[2:].partition("=")
            full = _long_opt(name)
            if full == "chroot":
                return True
            if full is not None and SUDO_LONG[full] == 1 and not eq:
                i += 1                                    # su argumento es la palabra siguiente
            i += 1
            continue
        j = 1
        while j < len(a):
            c = a[j]
            if c == "R":
                return True
            if c in SUDO_ARG_SHORT:
                if j == len(a) - 1:
                    i += 1                                # -u root: la siguiente es su argumento
                break                                     # -uroot: el resto de la palabra es su argumento
            if c in SUDO_OPT_SHORT:
                break
            j += 1
        i += 1
    return False


def _origin_uid(tgid: int, prev, pstat) -> int | None:
    """La cuenta que era antes: su uid real de antes, o el de su padre, o la del inicio de sesión."""
    if prev and prev[0] not in (0, None):
        return prev[0]
    if pstat and pstat["uid"][0] != 0:
        return pstat["uid"][0]
    lu = _loginuid(tgid)
    return lu if lu not in (None, 0) else None


def _note_why(tgid: int, birth: int, rec: dict) -> None:
    with _lock:
        _remember(_why, (tgid, birth), {**rec, "at": time.time()}, WHY_MAX)


def _elevation(tgid: int, birth: int, ppid: int, exe: str, origin: int | None, ts: int, enforce, what: str,
               gid: int | None = None, via: str = "connector", program: str | None = None) -> dict:
    """Una escalada sin razón: parar YA (pidfd y nacimiento), anotar de quién era, y que el barrido la registre."""
    from arx.modules import procsig
    stopped, latency = False, None
    crit = what == "uid" or (gid is not None and sensitive_gids().get(gid) in ("root", *CRIT_GROUPS))
    on = bool(enforce()) if callable(enforce) else bool(enforce)
    if crit and on and exe.startswith("/"):
        stopped = procsig.send(tgid, signal.SIGSTOP, birth=birth)
        if stopped and ts:
            # el kernel fecha el aviso con ktime_get_ns (CLOCK_MONOTONIC): lo que tardó la parada desde el cambio
            latency = round(max(0, time.monotonic_ns() - ts) / 1e6, 3)
            _state["latency_ms"] = latency
            _state["stopped"] += 1
    _state["elevations"] += 1
    user = _name(origin) if origin is not None else None
    _marked[tgid] = {"pid": tgid, "birth": birth, "uid": origin, "user": user, "root": (tgid, birth), "n": 0}
    _note_why(tgid, birth, {"why": "none", "exe": exe, "uid": origin, "user": user, "unjustified": True, "via": via,
                            **({"gid": gid} if gid is not None else {})})
    f = elevation_finding(tgid, birth, ppid, exe, origin, user, what, gid=gid, via=via, stopped=stopped,
                          latency=latency, crit=crit, program=program)
    if stopped:
        # lo lento (su familia, su scope congelado) fuera de este hilo: el conector sigue leyendo
        threading.Thread(target=_contain_later, args=(f,), name="arx-privwatch", daemon=True).start()
    else:
        _push(f)
    return f


def _contain_later(f: dict) -> None:
    t = f["target"]
    try:
        from arx.modules import execwatch
        ev = {"pid": t["pid"], "exe": t["exe"], "start": t["start"]}
        if execwatch.freeze(ev):
            t["family"] = ev.get("family") or []
            for k in ("scope", "scope_frozen"):
                if k in ev:
                    t[k] = ev[k]
    except Exception:  # noqa: BLE001 - el barrido contiene igual con lo que haya
        pass
    _push(f)


def _push(f: dict) -> None:
    with _lock:
        _pending.append(f)
        del _pending[:-PENDING_MAX]
    wake = _state.get("wake")
    if wake:
        try:
            wake("privilege")
        except Exception:  # noqa: BLE001
            pass


def elevation_finding(tgid: int, birth: int, ppid: int, exe: str, origin: int | None, user: str | None, what: str,
                      gid: int | None = None, via: str = "connector", stopped: bool = False,
                      latency: float | None = None, crit: bool = True, program: str | None = None) -> dict:
    who = user or (str(origin) if origin is not None else "?")
    parent = _exe(ppid)
    if via == "sudo-chroot":
        detail = tr("{who} ran sudo with --chroot (-R) without being an administrator: that is the CVE-2025-32463 "
                    "exploit, which runs the user's own library as root before sudo checks anything "
                    "(pid {pid})", who=who, pid=tgid)
        why = tr("sudo -R loads the name-service library of a directory the user controls, as root; only an "
                 "administrator with a runchroot rule uses -R. Update sudo (1.9.17p1 or later)")
    elif via == "no-transition":
        detail = tr("{exe} (pid {pid}) runs as root inside a session of {who}, who does not administer, and the "
                    "kernel never reported it becoming root: its credentials were changed in memory", exe=exe or "?",
                    pid=tgid, who=who)
        why = tr("every legitimate way to root (sudo, su, pkexec, a set-uid program) goes through a change the "
                 "kernel reports; credentials written straight into memory (DirtyCred and its kind) do not")
    elif via == "content":
        detail = tr("account {who} ran {program} (pid {pid}), which gives root or part of it, and its content is not "
                    "the one that was checked", who=who, program=program or exe, pid=tgid)
        why = tr("a program that gives privileges is a reason to have them only if it is the one that was installed; "
                 "whoever ran it may not be who changed it")
    elif via == "unseen":
        detail = tr("account {who} became root (or took a privileged group) and Arx could not see which program gave it: "
                    "it now runs {exe} (pid {pid}), and nothing was stopped", who=who, exe=exe or "?", pid=tgid)
        why = tr("doas, pkexec or newgrp leave the command running in their place, and the notice that says which "
                 "program was opened is missing: check that this account ran one of them")
    elif via == "inherited":
        detail = tr("{exe} (pid {pid}) was born from a process of account {who} that had just become root with no "
                    "reason: it carries the same escalation", exe=exe or "?", pid=tgid, who=who)
        why = tr("an exploit forks right after becoming root so that its root child survives the stop; the child is "
                 "part of the same escalation")
    elif what == "gid":
        detail = tr("{exe} (pid {pid}) of account {who} took group {group} without a set-gid program that gives it",
                    exe=exe or "?", pid=tgid, who=who, group=sensitive_gids().get(gid, gid))
        why = tr("shadow reads every password hash, disk reads and writes the raw disk, docker is root: getting "
                 "one without newgrp, sg or a set-gid program of a package is an exploit")
    else:
        detail = tr("{exe} (pid {pid}) went from account {who} to root with no reason the system gives: not "
                    "sudo, su or another set-uid program of a package, and its parent was not root",
                    exe=exe or "?", pid=tgid, who=who)
        why = tr("becoming root without passing through anything that grants it is what a local exploit does (a "
                 "kernel bug, an abused capability); Arx stops it the instant the kernel reports the change")
    if stopped:
        detail += tr(" · stopped in {ms} ms", ms=latency) if latency is not None else tr(" · stopped")
    unseen = via == "unseen"
    sev = "crit" if crit else "med" if unseen and _is_admin(origin) is True else "high"
    return {"kind": "gid_elevation" if what == "gid" else "uid_elevation", "sev": sev, "detail": detail, "why": why,
            "harm": [] if unseen else [tr("it became root (or took a privileged group) with no reason")],
            "target": {"pid": tgid, "start": birth, "births": {str(tgid): birth}, "exe": exe, "ppid": ppid,
                       "parent_exe": parent, "uid": origin, "account_admin": _is_admin(origin),
                       "user": user, "via": via, "stopped": stopped, **({"gid": gid} if gid is not None else {}),
                       **({"program": program} if program else {}),
                       **({"latency_ms": latency} if latency is not None else {})},
            "fp_key": f"{'gid' if what == 'gid' else 'uid'}_elevation|" + (
                f"unseen|{exe}|{who}" if unseen else f"{exe}|{who}|{tgid}|{birth}")}


# ── H5: alguien se engancha a quien guarda contraseñas o llaves ──────────────
def memory_sev(loginuid: int | None, exe: str | None, pid: int | None = None) -> str:
    """La gravedad de abrir la memoria de sshd, sudo o un agente, por quién: la misma regla en el núcleo, el conector y
    auditd (revisión 0.1.2, bloque 7, O10; tercera ronda, O-N3 y punto 13). Una sesión de administración (también la de
    un su/sudo autenticado), informativo (gdb, strace); una desconocida, medio; quien se comprobó que no administra,
    alto (en 0.1.2 la memoria solo se apunta); un servicio, crítico solo si su programa no es de ningún paquete o corre
    desde un sitio temporal: un EDR o un escáner de memoria, KernelCare/libcare o CRIU son de paquete (alto)."""
    cls = session_class(pid, loginuid) if pid is not None else (
        "service" if loginuid is None else {True: "admin", False: "nonadmin"}.get(_is_admin(loginuid), "unknown"))
    if cls == "admin":
        return "info"
    if cls == "unknown":
        return "med"
    if cls == "nonadmin":
        return "high"
    from arx.modules import kguard
    return "crit" if kguard.temp_exe(exe) or kguard._packaged(exe, pid) is False else "high"


def on_ptrace(victim: int, tracer: int) -> dict | None:
    """PROC_EVENT_PTRACE (attach o seize, ya hecho). Solo víctimas sensibles; el hallazgo tiene la misma huella que el de
    auditd (sensors.read_ptrace_events): un mismo acto, un aviso. La respuesta (suspender al que se engancha, o
    terminarlo si la víctima quedó parada: sshd no puede quedarse sin aceptar a nadie) la da response."""
    _state["ptrace"] += 1
    proc = _state["proc"]
    comm = _read(f"{proc}/{victim}/comm", 64).strip()
    if comm not in SENSITIVE_VICTIMS or tracer in (0, 1, victim) or _own(tracer):
        return None
    exe, vexe = _exe(tracer), _exe(victim)
    lu = _loginuid(tracer)
    admin = lu is not None and _is_admin(lu) is True
    st = _status(tracer)
    f_sev = memory_sev(lu, exe, tracer)
    f = {"kind": "ptrace_attach", "sev": f_sev,
         "detail": tr("{exe} (pid {pid}) attached to {victim} (pid {vpid}) and can read its memory",
                      exe=exe or "?", pid=tracer, victim=vexe or comm, vpid=victim)
         + (tr(" · from an administrator's session") if admin else ""),
         "why": tr("attaching to another process reads or changes its memory: it is how passwords are stolen from "
                   "sshd or sudo and how code is injected into a service"),
         "target": {"pid": tracer, "exe": exe, "victim_pid": victim, "victim_exe": vexe,
                    "uid": str(st["uid"][0]) if st else None, "via": "connector",
                    **({"service_packaged": True} if lu is None and f_sev == "high" else {}),
                    **({"user": _name(lu)} if lu is not None else {})},
         "fp_key": f"ptrace_attach|{exe}|{vexe or victim}"}
    _push(f)
    return f


# ── lo que mira el barrido ───────────────────────────────────────────────────
def note_userns(pid: int, uid: int | None, loginuid: int | None, at: float | None = None) -> None:
    """Un espacio de nombres de usuario creado (gancho LSM userns_create o auditd): la antesala de casi todos los
    exploits locales de 2023-2025 (overlayfs, nf_tables, io_uring) si le sigue root en 30 s."""
    _userns.append({"pid": pid, "uid": uid, "loginuid": loginuid, "at": time.time() if at is None else at})


def _userns_before(f: dict, now: float | None = None) -> float | None:
    t = f.get("target") or {}
    at = float(t.get("seen_at") or now or time.time())
    best = None
    for n in list(_userns):
        dt = at - float(n["at"])
        if not -2.0 <= dt <= USERNS_WINDOW_S:
            continue
        if n.get("pid") == t.get("pid") or (t.get("uid") is not None and t.get("uid") in (n.get("uid"),
                                                                                         n.get("loginuid"))):
            best = dt if best is None else min(best, dt)
    return None if best is None else max(0.0, best)


def take(now: float | None = None) -> list[dict]:
    """Lo encontrado desde el barrido anterior, con la antesala del espacio de nombres si la hubo."""
    with _lock:
        out, _pending[:] = list(_pending), []
    for f in out:
        if f.get("kind") not in ("uid_elevation", "gid_elevation"):
            continue
        dt = _userns_before(f, now)
        if dt is not None:
            f["target"]["userns_s"] = round(dt, 1)
            f["detail"] += tr(" · {s} s after creating a user namespace (how most recent kernel exploits start)",
                              s=round(dt, 1))
    return out


def origin_of(pid: int, proc: str | None = None, depth: int = 16) -> str | None:
    """Idea B: la cuenta de origen de un proceso root que desciende de una escalada sin razón (él mismo o un antepasado).
    None si no viene de una (root de verdad, o justificado: sudo de quien administra, un servicio). La marca se hereda en
    cada fork (aunque el hijo quede huérfano); si no, se sube por el padre de NACIMIENTO."""
    proc = proc or _state["proc"]
    m = _marked.get(pid)
    if m:
        st = _stat(pid, proc)
        if st and (m.get("birth") is None or st[1] == m["birth"]):
            return m.get("user")
    p = pid
    for _ in range(depth):
        if not isinstance(p, int) or p <= 1:
            return None
        st = _stat(p, proc)
        if not st:
            return None
        rec = _why.get((p, st[1]))
        if rec is not None:
            return rec.get("user") if rec.get("unjustified") else None
        p = _born_parent(p) or st[0]
    return None


def justification(pid: int, proc: str | None = None) -> dict | None:
    """Por qué es root ese proceso, para `arx explain` (él o el antepasado del que lo hereda)."""
    proc = proc or _state["proc"]
    p = pid
    for _ in range(16):
        st = _stat(p, proc) if isinstance(p, int) and p > 1 else None
        if not st:
            return None
        rec = _why.get((p, st[1]))
        if rec is not None:
            return {**rec, "pid": p}
        p = st[0]
    return None


def scan_sessions(admins, connector_ok: bool, proc: str | None = None) -> list[dict]:
    """Credenciales escritas en memoria (DirtyCred), sin pasar por commit_creds. En las sesiones de
    cuentas que NO administran (comprobado: lo desconocido no se juzga), cada hilo (S24: también los que no lideran) con
    un uid 0 que lo sabido de su proceso (la foto inicial, sus forks y sus avisos) no tiene, y que sigue así en el
    barrido siguiente (un aviso en vuelo no cuenta), es eso. Sin nada sabido de él, el paso a root se busca subiendo por
    los padres de nacimiento. Barato: casi todo se descarta por su loginuid."""
    proc = proc or _state["proc"]
    since = _state["since"]
    if not connector_ok or since is None:
        return []
    try:
        pids = [int(n) for n in os.listdir(proc) if n.isdigit()]
    except OSError:
        return []
    out, suspects = [], {}
    for pid in pids:
        lu = _loginuid(pid, proc)
        if lu is None or lu == 0 or _is_admin(lu) is not False or admin_session(pid, proc):
            continue
        try:
            tids = [int(t) for t in os.listdir(f"{proc}/{pid}/task") if t.isdigit()]
        except OSError:
            tids = [pid]
        root_tid = None
        for tid in tids or [pid]:
            st = _status(f"{pid}/task/{tid}", proc) if tid != pid else _status(pid, proc)
            if st and 0 in st["uid"]:
                root_tid = tid
                break
        if root_tid is None:
            continue
        stp = _stat(pid, proc)
        if not stp:
            continue
        ppid, birth = stp
        if (pid, birth) in _reported or _own(pid) or _in_container(pid, proc, root_tid):
            continue
        prev = _creds.get(pid)
        if prev is not None:
            if _has0(prev):
                continue
            key = (pid, birth)
            suspects[key] = True
            if key not in _scan_suspects:
                continue   # que siga así en el barrido siguiente: un aviso en vuelo no es un hueco
            point = (ppid, birth, pid)
        else:
            point = _elevation_point(pid, proc)
            if point is None:
                continue
            ppid, birth, pid = point
            if (pid, birth) in _reported or birth < since:
                continue
            # sin aviso de su cambio (perdido, o el conector de otro): su programa también puede ser la razón (un set-uid
            # de un paquete)
            exe = _exe(pid, proc)
            if exe and program_reason(pid, exe, proc=proc):
                continue
        exe = _exe(pid, proc)
        if not exe:
            continue   # lo que no se puede leer (Arx sin root) no se juzga
        _remember(_reported, (pid, birth), True, 4096)
        f = elevation_finding(pid, birth, ppid, exe, lu, _name(lu), "uid", via="no-transition", crit=False)
        if root_tid != pid:
            f["target"]["tid"] = root_tid
        out.append(f)
    _scan_suspects.clear()
    _scan_suspects.update(suspects)
    return out


_scan_suspects: dict = {}


def _elevation_point(pid: int, proc: str) -> tuple[int, int, int] | None:
    """(ppid, nacimiento, pid) del proceso donde se entró en root, si no hay razón apuntada para él ni para ninguno de
    sus antepasados root; None si la hay o no se puede saber. Por el padre de NACIMIENTO: un huérfano de init no queda
    excusado por init (S4)."""
    p = pid
    for _ in range(32):
        st = _stat(p, proc)
        if not st:
            return None
        ppid, birth = st
        if (p, birth) in _why:
            return None
        if _state["since"] is not None and birth < _state["since"]:
            return None   # de antes de Arx y sin foto: no se sabe por qué
        if p == 1 or ppid in (0, 2):
            return None
        orig = _born_parent(p)
        parent = orig if orig is not None else ppid
        if orig is not None and orig != ppid and not os.path.exists(f"{proc}/{orig}"):
            return (ppid, birth, p)   # su padre de nacimiento ya no está: aquí se entró
        if parent == 1 and orig is None:
            return (ppid, birth, p)
        pst = _status(parent, proc)
        if not pst:
            return None
        if pst["uid"][1] != 0:
            return (parent, birth, p)
        exe = _exe(parent, proc)
        if os.path.basename(exe) in ("systemd",) or _read(f"{proc}/{parent}/comm", 64).strip() == "(sd-pam)":
            return None
        p = parent
    return None


def verify_pending(limit: int = 16) -> list[dict]:
    """Los set-uid aceptados en caliente, contra su paquete (en el barrido: dpkg/rpm pueden tardar). Uno que no es de
    ningún paquete ni está aprendido, o que no es el que instaló su paquete, se avisa: dio root a alguien. Con una
    transacción de paquetes en curso se espera: el fichero nuevo llega antes que su resumen."""
    from arx.modules import provenance, response
    out = []
    if _verify and response._package_manager_running():
        return out
    for path in list(_verify)[:limit]:
        sig = _verify.pop(path, None)
        if path in _state["known_suid"]:
            continue
        try:
            pkg = provenance.package_of(path)
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes, otra vez en el siguiente barrido
            _verify[path] = sig
            continue
        ok = pkg and provenance.intact(path, pkg) is not False
        _verified[path] = sig
        if ok:
            continue
        out.append({"kind": "uid_elevation", "sev": "high",
                    "detail": (tr("{path} gave root to an account and it is not the program its package installed",
                                  path=path) if pkg else
                               tr("{path} gave root to an account and it is a set-uid program that no package "
                                  "installed and Arx did not learn", path=path)),
                    "why": tr("a set-uid root program planted or changed is a backdoor that hands out root"),
                    "target": {"exe": path, "package": pkg, "via": "suid-check"},
                    "fp_key": f"uid_elevation|suid|{path}"})
    return out


def status() -> dict:
    return {k: v for k, v in _state.items() if k not in ("wake", "known_suid", "known_fcaps", "admins", "nonadmins",
                                                          "enforce_fn")} | {
        "tracked": len(_creds), "reasons": len(_why), "in_exec": len(_await), "known_suid": len(_state["known_suid"])}


def reset() -> None:
    """Para las pruebas: todo a cero."""
    with _lock:
        for c in (_creds, _gcreds, _why, _reported, _marked, _inherited, _admin_scopes, _sudo_root, _sudo_cmd, _await,
                  _plain, _fcaps, _ended, _ahead, _unread):
            c.clear()
        _pending.clear()
        _verify.clear()
        _verified.clear()
        _userns.clear()
    _sens_gids.clear()
    _state.pop("enforce_fn", None)
    _state.update(since=None, events=0, uid=0, gid=0, ptrace=0, elevations=0, stopped=0, lost=0, lost_at=0.0,
                  known_suid=frozenset(), known_fcaps=frozenset(), admins=None, nonadmins=None, wake=None,
                  proc="/proc", latency_ms=None, behind=False, seen_ns=0)


_ = re  # el módulo se importa en el hilo del conector: nada pesado aquí

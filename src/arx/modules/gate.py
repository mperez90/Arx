"""Arx · gate: lo que un servicio o un contenedor intenta ejecutar desde un sitio escribible se para ANTES de correr
(W5, 0.1.0)

Hasta aquí Arx ve y contiene en milisegundos, pero el binario ya arrancó. El gate decide antes: un proceso aparte
(`arx-gate.service`) con un grupo fanotify de PERMISO (`FAN_OPEN_EXEC_PERM`) que el kernel consulta antes de cada
exec en las zonas marcadas, y contesta permitir o denegar.

Lo aprendido en 0.0.9.1 manda (ver execfanwatch): un grupo de permiso sobre todo el sistema dejó hosts sin
comunicación. Por eso:
  · solo se marcan ZONAS ESCRIBIBLES, nunca lo del sistema: los tmpfs escribibles por todos (/tmp en Debian,
    /dev/shm, /run/user/*, /run/lock), /tmp y /var/tmp cuando viven en la raíz (marcas por inodo, también en sus
    subdirectorios, y las nuevas según aparecen) y, solo si los marcas como inmutables, las raíces de esos
    contenedores. Un exec de /usr/bin jamás espera a Arx: aunque el gate se cuelgue, el host sigue;
  · proceso y unidad propios, sin tope de CPU (un permiso pendiente espera a este proceso), sin subprocesos (un
    posix_spawn con el GIL retenido esperando a su propio permiso fue el ciclo de 0.0.9.1);
  · el sistema nunca se queda esperando al gate: cada decisión tiene un plazo, un vigía interno atiende las
    respuestas lentas (más de 2 s) y systemd (WatchdogSec=10s) reinicia un gate congelado;
  · al parar nunca deja un permiso sin respuesta ni se cuelga (revisión 0.1.2, gatefix): con SIGTERM contesta lo
    pendiente y suelta primero el grupo de permiso; si muere de golpe, ese grupo tiene el número de
    descriptor más alto y el núcleo lo suelta el primero (ver Gate.open). Y no lanza procesos: quién administra según
    sudoers se lo dice el guardián.

Qué se deniega (solo en modo «prevent»):
  · ejecutar desde una zona escribible un fichero lanzado por un SERVICIO (del slice que sea) o un CONTENEDOR, salvo lo
    que permitiste (`arx gate allow`) o lo aprendido en observación. Los servicios que no están en system.slice tienen
    su propia semana de aprendizaje (`Apart`): un gate que ya impedía no les corta de golpe lo que hacían;
  · B2: lo mismo desde la sesión de una cuenta SIN ADMINISTRACIÓN (ni uid 0, ni sudo/wheel/admin, ni nada que le dé
    sudoers): la cuenta de un empleado, la de una aplicación con shell. Quién administra lo calcula el guardián (con
    NSS y sudoers, fuera de este camino) y lo deja en `gate_admins.json`;
  · en un contenedor de una imagen marcada como inmutable, lo que no venía en la imagen (drift);
  · un hash maligno conocido, en cualquier zona marcada;
  · aquello de lo que no se llega a saber algo que hace falta (quién es, su cuenta, su huella): se dice, y cuenta como una
    negación más. Un servicio que el guardián confirmó como roto (gatebreak) sigue corriendo si la huella sí se sabe.
Lo de las sesiones de administración (root, sudo, wheel) se permite siempre: el gate no se interpone en la
administración.

Modos: «observe» (por defecto al activarlo: anota lo que HABRÍA denegado) y «prevent» (con tu palabra, solo si el
guardián corre con --enforce y tras días de observación). Lo que decide va a `gate_events.jsonl`: el guardián lo
convierte en hallazgos (avisos, operador IA, contención del servicio que lo intentó).

Los scripts que lee un intérprete y las librerías que se cargan los juzgan los otros sensores (execwatch).
"""
from __future__ import annotations

import collections
import contextlib
import ctypes
import errno
import fnmatch
import hashlib
import json
import os
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
import types

from arx import cgroupfs, config, fdwait, fswalk, obstime, runcmd, stateseal, tpmseal
from arx.i18n import tr
from arx.modules import actorkey, evcursor, fanfd, fusefence, gatebreak, gateown, kept, lastknown, procid, statsig, turns, unitpath, \
    vitals, zonewalk
from arx.modules.fusefence import Served as _Foreign
from arx.textio import kernel_set, textlines, textread
from arx.statelock import serialized

FAN_CLASS_CONTENT, FAN_CLOEXEC = 0x4, 0x1
FAN_CLASS_NOTIF, FAN_NONBLOCK = 0x0, 0x2
FAN_REPORT_DFID_NAME = 0x00000C00
FAN_OPEN_EXEC_PERM = 0x00040000
FAN_OPEN_PERM = 0x00010000
FAN_CREATE, FAN_ONDIR, FAN_EVENT_ON_CHILD = 0x00000100, 0x40000000, 0x08000000
NEW_DIRS = FAN_CREATE | 0x00000080 | FAN_ONDIR      # una carpeta nueva: creada ahí, o traída de otra (FAN_MOVED_TO)
FAN_ALLOW, FAN_DENY = 0x01, 0x02
FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_FILESYSTEM = 0x1, 0x2, 0x100
FAN_MARK_ONLYDIR = 0x8
FAN_MARK_FLUSH, FAN_MARK_MOUNT = 0x80, 0x10
FAN_ACCESS_PERM = 0x00020000
PERM_EVENTS = FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM
FAN_CLOSE_WRITE = 0x00000008
FAN_MODIFY = 0x00000002
BAIT_WATCH_S = 600.0       # lo que se vigila la carpeta de un cebo leído (= ransomware.BAIT_MEMORY_S)
BAIT_READERS_MAX = 256
FAN_MARK_FILESYSTEM_ADD = 0x1 | 0x100
STILL_AGAIN_S, STILL_QUIET = 5.0, 12                 # resumeguard, mientras el gate no conste: cada cuánto, y cuándo se dice
BURST_AGAIN_S, BURST_AGAIN_MAX_S = 60.0, 3600.0      # rushguard no se pudo cargar: cada cuánto se intenta otra vez
SAVED_JOB_S = 120.0        # un trabajo del que se guarda todo se dice una vez mientras siga
DESTROYED_WINDOW_S, DESTROYED_MIN = 10.0, 2   # = ransomware: dos documentos destruidos por el mismo proceso en 10 s
# = response._PROTECTED_DAEMONS (el gate no carga el módulo de respuesta): nunca se paran solos. Revisión 0.1.2, 03-H1:
# por su IDENTIDAD (procid.protected: binario del sistema, de root, el mismo fichero que corre), no por el nombre; aquí
# sin la prueba del paquete (100 ms por decisión). `cp cifrador /tmp/.x/sshd` ya no pasa por demonio protegido.
_PROTECTED = procid.DAEMON_NAMES


def _protected(exe_link: str, pid: int) -> bool:
    try:
        return procid.protected(exe_link, pid, verify_package=False) is not None
    except Exception as _err:  # noqa: BLE001 - sin poder comprobarlo, no se protege por un nombre
        vitals.swallowed("gate._protected", _err)
        return False
FAN_Q_OVERFLOW = 0x00004000
FANOTIFY_METADATA_VERSION = 3
AT_FDCWD = -100
_EVENT = struct.Struct("=IBBHQii")
_RESPONSE = struct.Struct("=iI")

DECIDE_BUDGET_S = 0.1          # una decisión que tarda más se cuenta (vale igual)
HASH_S = 1.0                   # lo que se lee de un fichero para saber su huella (por debajo de STALL_S)
HALFWAY_MAX = 64               # ficheros a medio leer que se recuerdan, para seguir por donde iban
STALL_S = 2.0                  # un permiso sin contestar más que esto: se suelta el grupo (el kernel permite)
# frenado por el núcleo por sus topes de memoria (memory.events: high, max), el gate no está colgado: la decisión tiene
# hasta esto (cada frenazo dura como mucho 2 s; por debajo de los 9 s sin latir que el núcleo da al gate)
STALL_THROTTLED_S = 6.0
STOP_BUDGET_S = 2.0            # gatefix: pedido parar, lo que tiene el bucle para empezar a soltar los grupos…
RELEASE_BUDGET_S = 2.0         # …y lo que puede tardar en soltarlos; si no, el vigía suelta el de permiso y sale
BRAKE_IDLE_S = 60.0           # rc12: sin nada frenado, el repaso completo del freno, una vez por minuto
BAIT_AGAIN_S = 1.0             # los avisos de los cebos que no se pudieron leer, otra vez en esto (lo demás no espera)
POLL_MS = 2000                 # los eventos despiertan al instante; esto solo marca el paso del vigía de systemd
WATCHDOG_PING_S = 2.0          # WatchdogSec=10s: cinco avisos de margen
LOOP_TPM_BUDGET_S = 2.0        # lo que espera al TPM cada comando en el bucle (los fallos, BUSY_TTL_S sin preguntar)
STOP_TOTAL_S = 12.0            # pedido parar, el gate se ha ido en esto (la unidad lo promete; TimeoutStopSec=15s)
WRITER_STOP_S = 1.0            # al parar, lo que se espera al escritor tras soltar los grupos (una vuelta: milisegundos)…
FINAL_WRITES_S = 0.5           # …dejando esto, dentro de STOP_TOTAL_S, a lo último que escribe el hilo principal
WRITER_RETRY_S = 5.0           # el estado que no se pudo guardar, otra vez como pronto a los 5 s (no en cada evento)
WRITER_RESTART_S = (0.0, 10.0, 60.0, 300.0)   # el escritor que muere se rearranca tras esto (más si vuelve a morir)
WRITER_HEALTHY_S = 3600.0      # vivo tanto tiempo seguido: sus muertes anteriores ya no cuentan para la espera
WRITER_STUCK_S = 120.0         # con algo en cola y ninguna vuelta del escritor terminada en esto: colgado (aviso alto)
DROPS_EPISODE_S = 600.0        # lo descartado por cola llena: otro episodio (otro aviso) tras esto sin descartar nada
DROPS_TOLD_S = 3600.0          # lo que el guardián sigue viendo de un episodio de descartes ya acabado
QUEUE_MAX = 4096               # lo decidido y las aperturas sensibles que esperan al escritor (lo más viejo se descarta)
REMARK_EVERY_S = 15            # ¿cambió la configuración? (por su fecha, sin leerla si no cambió)
REMARK_FILES_S = 120           # ficheros sensibles reescritos (otro inodo) y zonas nuevas: un repaso cada 2 min
MAX_DIR_MARKS = 4000           # directorios de /tmp y /var/tmp marcados uno a uno (sin FAN_UNLIMITED_MARKS)
MAX_DIR_MARKS_UNLIMITED = 20000   # con FAN_UNLIMITED_MARKS: las marcas no compiten con otras herramientas de root
FAN_UNLIMITED_MARKS = 0x00000020
FAN_EVENT_INFO_TYPE_DFID_NAME = 2
FAN_Q_OVERFLOW = 0x00004000
FULL_WALK_S = 60.0             # el repaso entero, para lo que se escape del marcado de cada directorio nuevo
DIRS_CAPPED_EVERY_S = 3600.0   # el aviso de directorios sin marca, como mucho cada hora
MAX_HANDLE_SZ = 128
AT_EMPTY_PATH = 0x1000
AVALANCHE = 20                 # costumbres DISTINTAS denegadas a uno solo en…
AVALANCHE_S = 60               # …este tiempo: desde ahí se avisa junto. Lo que rompe varios servicios a la vez: gatebreak
AVALANCHE_KEEP = 64            # costumbres que se recuerdan de cada uno
AVALANCHE_BOX_S = 3600         # los contenedores más nuevos que esto cuentan todos como uno: crear más no suma
STORM_S = 600                  # lo que uno solo sigue haciendo tras pasar de AVALANCHE se avisa junto durante este tiempo
ACCOUNT_UID_MIN, NOBODY = 1000, 65534
DYNAMIC_UIDS = range(61184, 65520)   # las de `DynamicUser=`: son de su unidad, ninguna cuenta puede tomarlas
HASH_MAX_BYTES = 32 * 1024 * 1024
HELD = "held"                  # la respuesta la da otro hilo, y con ella suelta el descriptor (privgate)
OBSERVE_DAYS = 7
WEEK_S = OBSERVE_DAYS * 86400.0
APART_EACH = 64                # programas distintos que se apuntan de cada servicio de otro slice en su semana…
APART_UNITS = 256              # …y de cuántos servicios
APART_SHAPE_MAX = 512
NOTE_BUDGET_S = 0.25           # lo que se espera por saber de quién es un fichero que ya corre; si no contesta, no se aprende
SETTLE_AGAIN_S = 5.0           # lo que tarda en volver a mirarse lo que se quedó sin saber
APART_SAID_S = 3600.0          # lo mismo que espera a que lo acepten, otra vez al registro como pronto en esto
EVENTS_MAX_BYTES = 8 * 1024 * 1024
ROOT_DIRS = ("/tmp", "/var/tmp")
TMPFS_POINTS = ("/tmp", "/var/tmp", "/dev/shm", "/run/lock")
_RANDOM_SEG = re.compile(r"^(?=.*\d)[A-Za-z0-9._-]{8,}$")


# ── ajustes ──────────────────────────────────────────────────────────────────
def settings(cfg: dict | None = None) -> dict:
    g = ((cfg if cfg is not None else config.load_config()) or {}).get("gate") or {}
    allow = [a for a in g.get("allow") or [] if isinstance(a, dict) and (a.get("path") or a.get("sha256"))
             and (a.get("uid") is None or (isinstance(a["uid"], int) and not isinstance(a["uid"], bool)
                                           and a["uid"] >= 0))]
    return {"mode": g.get("mode") if g.get("mode") in ("off", "observe", "prevent") else "off",
            "backend": g.get("backend") if g.get("backend") in ("fanotify", "bpf-lsm") else "fanotify",
            "files": g.get("files", True) is not False,
            "since": g.get("since"), "allow": allow,
            "immutable": [str(i) for i in g.get("immutable") or []],
            "deny_sha256": {str(h).lower() for h in g.get("deny_sha256") or [] if re.fullmatch(r"[0-9a-fA-F]{64}",
                                                                                               str(h))},
            "dirs": [d for d in g.get("dirs") or [] if isinstance(d, str) and d.startswith("/")]}


def _state_path():
    return config.state_dir() / "gate_state.json"


STATE_LOCK = "gate_state"     # el de gate_state.json: lo escriben el gate y `arx gate prevent`
STATE_LOCK_WAIT_S = 2.0       # el gate no espera más (lo reintenta en su vuelta siguiente); el hilo que contesta a
                              # fanotify nunca lo toma


def _update_state(change, wait: float = STATE_LOCK_WAIT_S) -> bool:
    """Cambia gate_state.json releyéndolo bajo su cerrojo. Con el cerrojo ocupado más de `wait`: False, sin escribir.
    Sin poder escribir, OSError (como write_json)."""
    try:
        with config.locked(STATE_LOCK, timeout=wait):
            st = config.read_json(_state_path(), {}) or {}
            change(st)
            config.write_json(_state_path(), st)
            return True
    except config.LockTimeout:
        return False


def admins_path():
    return config.state_dir() / "gate_admins.json"


def read_admins(path=None) -> set[int] | None:
    """Los uid que administran (los calcula el guardián), o None si no se sabe."""
    try:
        with open(path or admins_path(), encoding="utf-8", newline="\n") as f:
            uids = json.load(f).get("uids")
        return {int(u) for u in uids} if isinstance(uids, list) else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def tell(**said) -> None:
    """El guardián, al gate, por su socket: su modo (`enforce`) y quién administra (`admins`)."""
    from arx.modules import selfprotect
    selfprotect.ask_gate({"op": "guard_says", **said}, timeout=2.0)


def write_admins(uids) -> bool:
    """Lo escribe el guardián, solo si cambió. Lo que cuenta para el gate es lo que le dice por su socket (`tell`); el fichero,
    mientras no se lo haya dicho."""
    new = sorted({int(u) for u in uids})
    if read_admins() == set(new):
        return False
    config.write_json(admins_path(), {"uids": new, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    return True


def _uid(pid: int) -> int | None:
    """El uid real de quien ejecuta (su identidad: el efectivo de un SUID no la cambia)."""
    for line in textlines(_read(f"/proc/{pid}/status")):
        if line.startswith("Uid:"):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


FILES_NAME = "gate_files.jsonl"


def events_path():
    return config.state_dir() / "gate_events.jsonl"


def files_path():
    return config.state_dir() / FILES_NAME


def file_identity(pid: int, root: str = "") -> dict | None:
    """Quién abre un fichero sensible, leído con su apertura retenida (vivo seguro): solo procesos de un servicio, como
    en filewatch. Sin buscar nombres de usuario (NSS puede ir a la red): eso lo hace el guardián después. De un servicio
    se dice siempre, con lo que se haya podido leer de él; si no se sabe ni de quién es, Unknown."""
    raw = _read(f"/proc/{pid}/cgroup")
    if not raw:
        raise Unknown("cgroup")
    cg = next((line[3:].strip().strip("/") for line in textlines(raw) if line.startswith("0::")), "")
    if root:
        if not cg.startswith(root + "/"):
            return None
        cg = cg[len(root) + 1:]
    unit = unitpath.service(cg)
    if not unit:
        return None
    try:
        fields = _read(f"/proc/{pid}/stat").rsplit(")", 1)[1].split()
        ppid, start = int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        ppid, start = 0, None
    exe, uid = _exe_of(pid), _owner_of(pid)
    parent_exe = (_exe_of(ppid) if ppid else None) or ""
    return {"pid": pid, "start": start, "ppid": ppid, "exe": exe or "?", "unit": unit[0], "uid": uid,
            "parent_exe": parent_exe}


def _exe_of(pid: int) -> str | None:
    """El programa de un proceso, o None si no se puede leer (uno que ya no está, o cuya ruta no cabe en una lectura)."""
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None


def _owner_of(pid: int) -> int | None:
    """De qué cuenta es un proceso, sin abrir nada; None si ya no está."""
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def _gone(pid: int) -> bool:
    """¿Ya no existe? Entonces nadie espera la respuesta. Lo que no se puede mirar por otra cosa no se da por ido."""
    try:
        os.stat(f"/proc/{pid}")
    except (FileNotFoundError, ProcessLookupError):
        return pid > 0
    except OSError:
        return False
    return False


def effective_mode(cfg: dict | None = None, said: dict | None = None) -> str:
    """Lo que el gate hace de verdad: «prevent» solo si lo pediste y el guardián corre con --enforce. El gate da en `said` lo que
    el guardián le dijo por su socket: solo observa si se lo dijo él; guard_mode.json es para quien lo enseña."""
    from arx.modules import guard
    s = settings(cfg)
    if s["mode"] != "prevent":
        return s["mode"]
    if said is None or guard.mode_seen() is True:
        return "prevent" if guard.mode_seen() is True else "observe"
    return "observe" if said.get("enforce") is False else "prevent"


# ── quién ejecuta ────────────────────────────────────────────────────────────
class Unknown(Exception):
    """Algo de lo que depende una decisión no se pudo leer. Quien decide no lo da por bueno."""


def _read(path: str, limit: int = 8192) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        return os.read(fd, limit).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


# Dónde corre lo de Arx: su servicio, el gate, el vigía de la red y su slice de mantenimiento (= response._OWN_CGROUP_RE,
# que el gate no importa para no cargar el módulo de respuesta). Estar ahí no hace a nadie Arx: solo dice a quién merece la
# pena comprobar (_arx_proc)
_OWN_CG = re.compile(r"^(?:(?:arx|system)\.slice/arx(?:-[a-z]+)?\.service|arx\.slice/arx-maintenance\.slice)(?:/|$)")


def _arx_proc(pid: int, cgroup: str | None) -> str | None:
    """«arx»: es de Arx por su identidad (selfprotect.is_arx: un servicio suyo comprobado, o lo que lanzó); «maybe»: puede
    ser un servicio suyo recién arrancado o en duda (no se para, y se apunta como cualquiera); None: no es de Arx."""
    if not _OWN_CG.match(cgroup or ""):
        return None
    from arx.modules import selfprotect
    return "arx" if selfprotect.is_arx(pid) else "maybe" if selfprotect.maybe_arx(pid) else None


# Una sesión de alguien (su login o un systemd-run): su cgroup entero se frena con el proceso (un cifrador que lanza un
# proceso por fichero); un servicio no (pararía a todos sus clientes)
_SESSION_CG = re.compile(r"/(?:session-\d+|run-[A-Za-z0-9_.-]+)\.scope$")
_CONFINE_CG = re.compile(r"/arxconfine-\d+\.scope$")   # el scope propio al que la contención mueve a un proceso


def _sigstop(pid: int, birth: int | None = None) -> bool:
    """SIGSTOP a ESE proceso (revisión 0.1.2, 03-H15). Con `os.kill(pid)`, entre ver quién escribía y mandar la señal
    el proceso pudo terminar y su número pasar a otro, que quedaba parado sin culpa: ahora va por pidfd (procsig) y
    con su nacimiento (el que trae quien llama, o el de ahora). Sin nacimiento legible ya no existe: nada."""
    from arx.modules import procsig
    birth = _start_of(pid) if birth is None else birth
    if birth is None:
        return False
    tok = None
    try:   # 0.1.2 · estado (revisión): la intención antes de la señal (si el gate muere, el guardián la encuentra)
        from arx.modules import response
        tok = response.hot_stop_intent(pid, birth, None, "gate")
    except Exception as _err:  # noqa: BLE001 - anotar nunca impide parar
        vitals.swallowed("gate._sigstop", _err)
        pass
    if procsig.send(pid, signal.SIGSTOP, birth=birth):
        return True
    if tok:
        try:
            response._drop_intent(tok)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("gate._sigstop", _err)
            pass
    return False


def _sigcont(pid: int, birth: int | None = None) -> None:
    from arx.modules import procsig
    birth = _start_of(pid) if birth is None else birth
    if birth is not None:
        procsig.send(pid, signal.SIGCONT, birth=birth)
        try:   # 0.1.2 · estado: soltado, fuera su intención
            from arx.modules import response
            response.drop_stop_intents({pid: birth})
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("gate._sigcont", _err)
            pass


def who(pid: int) -> dict:
    """{kind: service|container|session|other|unknown, unit?, container?} de quien hace el exec (antes de que ocurra, su
    cgroup sigue siendo el del que lanza). «unknown»: es de este sistema y su cgroup no se pudo leer; el que el núcleo da
    sin número (0) está fuera de lo que este sistema ve, y es «other»."""
    from arx.modules import containers
    raw = _read(f"/proc/{pid}/cgroup")
    if not raw and pid > 0:
        return {"kind": "unknown", "cgroup": ""}
    cg = next((line[3:].strip("/") for line in textlines(raw) if line.startswith("0::")), "")   # sin recortar
    box = containers.identify(raw) if raw else None
    if box:
        return {"kind": "container", "container": box["id"][:12], "runtime": box.get("runtime"), "cgroup": cg}
    unit = unitpath.service(cg)
    if unit:
        return {"kind": "service", "unit": unit[1], "cgroup": cg}
    if "/user.slice/" in f"/{cg}/" or cg.startswith("user.slice"):
        return {"kind": "session", "cgroup": cg}
    return {"kind": "other", "cgroup": cg}


_ACCOUNT_SLICE = re.compile(r"user-(\d+)\.slice")


def _who_anyhow(pid: int) -> dict:
    """Quién es, con lo que se haya podido saber: para contar y decir lo que no se pudo tratar. Nunca lanza. Sin nada mejor,
    `group`: lo primero de su cgroup que no es un slice, o la cuenta."""
    try:
        w = who(pid)
        if w["kind"] == "session" and (uid := _uid(pid)) is not None:
            w["uid"] = uid
        if w["kind"] != "unknown":
            return w
    except Exception as _err:  # noqa: BLE001 - lo que falló puede ser justo esto
        vitals.swallowed("gate._who_anyhow", _err)
    w = {"kind": "unknown", "cgroup": ""}
    cg = next((x[3:] for x in _read(f"/proc/{pid}/cgroup").split("\n") if x.startswith("0::")), "")
    for part in cg.strip("/").split("/"):
        if m := _ACCOUNT_SLICE.fullmatch(part):
            return {**w, "uid": int(m.group(1))}
        if part and not part.endswith(".slice"):
            return {**w, "group": part}
    uid = _owner_of(pid)
    return w if uid is None else {**w, "uid": uid}


def shape(path: str) -> str:
    """La forma de una ruta: los DIRECTORIOS con nombre aleatorio (systemd-private-<hex>, mktemp -d) como «*», para
    permitir una costumbre y no un directorio suelto. El nombre del fichero nunca: «/tmp/*» permitiría cualquier cosa."""
    segs = path.split("/")
    return "/".join(["*" if _RANDOM_SEG.match(seg) else seg for seg in segs[:-1]] + segs[-1:])


def path_matches(path: str, pattern: str) -> bool:
    """Segmento a segmento: un «*» nunca cruza una «/» (con fnmatch, «/tmp/*» casaba también /tmp/x/malo)."""
    ps, qs = path.split("/"), pattern.split("/")
    return len(ps) == len(qs) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(ps, qs))


# ── decidir ──────────────────────────────────────────────────────────────────
class Policy:
    """Lo que el gate sabe para decidir, recargado cuando cambian la configuración o la base."""

    def __init__(self, cfg: dict | None = None, admins: set | None = None):
        s = settings(cfg)
        self.allow = s["allow"]
        self.deny_sha256 = s["deny_sha256"]
        self.immutable = set(s["immutable"])
        self.learned: set[tuple[str, str]] = set()   # (ruta de la unidad, forma de la ruta) aprendidas (`Apart`)
        self.admins = read_admins() if admins is None else admins
        self.first = None         # A39: con `admins` sin saberse, quién dice lo que se sabe ya de una cuenta (lastknown.First)
        self._hashes: collections.OrderedDict = collections.OrderedDict()
        self._halfway: collections.OrderedDict = collections.OrderedDict()   # firma → (lo leído hasta ahora, por dónde va)

    def administers(self, uid: int) -> bool:
        """¿Administra, o podría? Lo que no se sabe cuenta como que sí: a esa cuenta no se le niega nada."""
        if uid == 0:
            return True
        if self.admins is not None:
            return uid in self.admins
        return self.first is None or self.first(uid) is not False

    def allowed(self, path: str, unit: str | None, digest, uid: int | None = None) -> bool:
        """`unit`: la ruta del cgroup de su unidad. Una regla con un nombre es de la unidad de este sistema; la de uno que
        corre dentro se escribe con su ruta (`unitpath.named`). Si solo lo permitiría una huella que no se sabe, Unknown."""
        unread = None
        if self.learned and unit and (unit, shape(path)) in self.learned:
            return True
        for a in self.allow:
            if a.get("unit") and not (unit and unitpath.named(a["unit"], unit)):
                continue
            if a.get("uid") is not None and a.get("uid") != uid:
                continue
            if a.get("path") and not path_matches(path, a["path"]):
                continue
            try:
                if a.get("sha256") and digest() != str(a["sha256"]).lower():
                    continue
            except Unknown as err:
                unread = err
                continue
            return True
        if unread is not None:
            raise unread
        return False

    def clean(self, fd: int, end: float) -> bool:
        """¿Se sabe que no es de los malignos conocidos?"""
        try:
            return not self.deny_sha256 or self.sha256(fd, end) not in self.deny_sha256
        except Unknown:
            return False

    def sha256(self, fd: int, end: float | None = None) -> str | None:
        """Hash del fichero que se va a ejecutar, leyendo del fd del evento (el mismo fichero, sin carreras de ruta).
        Con caché por la firma completa (statsig: con ctime, que nadie devuelve, y sin fiarse de lo recién cambiado);
        los muy grandes no se leen. Uno que no se deja leer, o no en HASH_S: Unknown (su huella no se sabe), y la vez
        siguiente se sigue por donde iba si no ha cambiado."""
        end = time.monotonic() + HASH_S if end is None else end
        try:
            st = os.fstat(fd)
        except OSError as err:
            raise Unknown("hash") from err
        key = statsig.sig(st)
        if not statsig.racy(key) and key in self._hashes:
            self._hashes.move_to_end(key)
            return self._hashes[key]
        if st.st_size > HASH_MAX_BYTES:
            return None
        h, off = (hashlib.sha256(), 0) if statsig.racy(key) else self._halfway.pop(key, None) or (hashlib.sha256(), 0)
        try:
            while off < st.st_size:
                chunk = os.pread(fd, 1 << 20, off)
                if not chunk:
                    break
                h.update(chunk)
                off += len(chunk)
                if off < st.st_size and time.monotonic() > end:
                    if not statsig.racy(key):
                        self._halfway[key] = (h, off)
                        if len(self._halfway) > HALFWAY_MAX:
                            self._halfway.popitem(last=False)
                    raise Unknown("hash")
        except OSError as err:
            raise Unknown("hash") from err
        out = h.hexdigest()
        if not statsig.racy(key):
            self._hashes[key] = out
            if len(self._hashes) > 4096:
                self._hashes.popitem(last=False)
        return out


class Apart:
    """Los servicios que no están en system.slice (web.slice/app.service) y su semana: OBSERVE_DAYS de tiempo observado
    (obstime) desde la primera vez que corre este gate, diga lo que diga el reloj. Si ya impedía, mientras dura corre lo que
    después se negaría, y de cada servicio se apunta qué es:

      · lo que solo root pudo dejar donde está: se aprende, y sigue corriendo después;
      · lo demás (algo de /tmp, de un directorio donde escribe el propio servicio): se avisa, y espera a que lo acepte una
        persona (`arx accept`, `arx gate allow`). Sin eso, después de la semana se niega.

    Lo apuntado y lo que va de semana van en el estado sellado del gate (Keeper.loose): sin poder comprobarlo, la semana ya pasó.

    Un servicio es la ruta del cgroup de su unidad, y cada uno tiene su propio cupo (APART_EACH). Un gate que solo observa no
    aprende: sus costumbres las revisa quien pasa a impedir, como las demás. Un hash maligno no corre nunca."""

    def __init__(self, st: dict | None = None):
        d = st if isinstance(st, dict) else {}
        self.begins = st == {}         # la semana empieza ahora; sin saber nada (None), ya pasó
        # lo que va de semana: su marca y lo que se había cumplido al guardar, lo que más diga. Sin ninguna de las dos que
        # valga, ya pasó: solo empieza una vez
        known = [float(x) for x in (d.get("done"), obstime.elapsed(d.get("week")))
                 if isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0]
        self._done = 0.0 if self.begins else max(known, default=WEEK_S)
        self._from = time.monotonic()
        self.habits = self._rows(d.get("habits"))
        self.pending = self._rows(d.get("pending"))
        self._each = collections.Counter(u for u, _ in self.habits | self.pending)
        self._said: dict = {}
        self._ask: dict = {}           # lo que falta por saber de quién es (settle): ya tiene su sitio, y no se guarda
        self._lock = threading.Lock()  # lo apuntado y lo que falta por saber: un hilo apunta y otro pregunta. Dentro, nada que espere

    @staticmethod
    def _rows(rows) -> set[tuple[str, str]]:
        return {(str(h[0]), str(h[1])) for h in (rows if isinstance(rows, list) else [])
                if isinstance(h, list) and len(h) == 2}

    def elapsed(self) -> float:
        return self._done + time.monotonic() - self._from

    def left(self) -> float:
        return max(0.0, WEEK_S - self.elapsed())

    def learning(self) -> bool:
        return self.left() > 0

    def until(self) -> float:
        """La hora de pared a la que acaba, si todo sigue encendido: para decirla."""
        return time.time() + self.left()

    def lets(self, w: dict) -> bool:
        """¿Corre esta vez, aunque la política lo negaría?"""
        return w.get("kind") == "service" and w.get("rule") not in ("hash", "unknown", "unread") and self.learning() and \
            unitpath.apart(w.get("cgroup"))

    def note(self, path: str, w: dict, ident: tuple | None = None, row: dict | None = None) -> dict | None:
        """Apunta lo que acaba de correr (`ident`: su dispositivo e inodo). Devuelve lo que hay que dejar en el registro, o None
        si ya está dicho o si antes hay que preguntar de quién es: eso lo hace `settle`, sin que ningún exec lo espere."""
        key = unit, _ = (str(service_of(w)), shape(path))
        with self._lock:
            if key in self.habits or key in self._ask:
                return None
            waits = key in self.pending
            if not waits and self._each[unit] < APART_EACH and len(key[1]) <= APART_SHAPE_MAX and \
                    (self._each[unit] or len(self._each) < APART_UNITS):
                self._each[unit] += 1
                self._ask[key] = (path, ident, row or {})
                return None
        return self._once(key, {"action": "pending"}) if waits else self._once((unit, None), {"action": "pending", "full": True})

    def asking(self) -> bool:
        return bool(self._ask)

    def settle(self) -> dict | None:
        """Lo primero que falta por saber: aprendido o en espera. Devuelve lo que hay que dejar en el registro, o None."""
        with self._lock:
            key = next(iter(self._ask), None)
            if key is None:
                return None
            path, ident, row = self._ask[key]
        learned = only_root_put(path, ident)
        with self._lock:   # las dos cosas a la vez: `note` no lo pregunta dos veces
            (self.habits if learned else self.pending).add(key)
            del self._ask[key]
        news = {"action": "learned"} if learned else self._once(key, {"action": "pending"})
        return {**row, **news} if news else None

    def _once(self, key: tuple, event: dict) -> dict | None:
        now, last = time.monotonic(), self._said.get(key)
        if last is not None and now - last < APART_SAID_S:
            return None
        if len(self._said) >= 4096:
            self._said.clear()
        self._said[key] = now
        return {**event, "until": round(self.until())}

    def held(self, running: list[tuple[str, str]], kernel_zones=()) -> set[str]:
        """Las rutas de los servicios de otros slices que el programa del núcleo aún no puede llevar: todos en su semana;
        después, los que aprendieron algo de una zona que él decide (no sabe de rutas; los decide fanotify)."""
        if self.learning():
            return {path for path, _unit in running if unitpath.apart(path)}
        tops = tuple(z.rstrip("/") + "/" for z in kernel_zones)
        with self._lock:
            habits = list(self.habits)
        return {unit for unit, sh in habits if tops and sh.startswith(tops)}

    def stamp(self) -> tuple:
        """Cuándo hay algo que guardar: lo apuntado, y cada cuatro horas de la semana, lo que va de ella."""
        return len(self.habits), len(self.pending), int(min(self.elapsed(), WEEK_S) // 14400)

    def shown(self) -> dict:
        """Para `arx gate status`: hasta cuándo aprende y qué lleva. De aquí no se vuelve a leer para decidir."""
        d = self.dump()
        return {"until": round(self.until()) if self.learning() else 0, "habits": d["habits"], "pending": d["pending"]}

    def dump(self) -> dict:
        done = self.elapsed()
        with self._lock:
            habits, pending = list(self.habits), list(self.pending)
        return {"week": obstime.mark(-done), "done": round(done), "habits": [list(h) for h in sorted(habits)],
                "pending": [list(h) for h in sorted(pending)]}


def only_root_put(path: str, ident: tuple | None = None) -> bool:
    """¿Solo root pudo dejar ese fichero ahí? El fichero y cada directorio hasta la raíz son suyos y nadie más escribe en ellos.
    Lo que no se puede mirar, o no es lo que se ejecutó (`ident`), no se da por bueno. Por el trabajador con plazo."""
    from arx.modules import fsworker
    try:
        said = fsworker.call({"op": "chain", "path": path}, deadline_s=NOTE_BUDGET_S)
        got = ((said or ({},))[0] or {}).get("chain") or []
        st = got[0][1] if got else None
        if ident and st and tuple(ident) != (st["dev"], st["ino"]):
            return False   # una ruta de otro espacio de montajes, u otro fichero ya
        return bool(got) and all(x[1] and x[1]["uid"] == 0 and not x[1]["mode"] & 0o022 for x in got)
    except Exception as err:  # noqa: BLE001 - lo que no se sabe no se aprende, y lo siguiente se pregunta igual
        vitals.swallowed("gate.only_root_put", err)
        return False


def accept_habit(item: str) -> bool:
    """«Que este servicio ejecute esto es normal», dicho por una persona: queda como un permiso suyo, y vale desde ya."""
    unit, sep, sh = str(item).partition("|")
    if not (sep and unit.endswith(".service") and sh.startswith("/")):
        return False
    rule = {"unit": unitpath.label(unit), "path": sh}
    with config.locked():
        cfg = config.load_config_disk() or {}
        allow = cfg.setdefault("gate", {}).setdefault("allow", [])
        if rule not in allow:
            allow.append(rule)
            config.save_config(cfg)
    return True


def decide(path: str, pid: int, zone: dict, policy: Policy, fd: int = -1,
           kernel_cgroups: set | None = None, kernel_devs: set | None = None) -> tuple[bool, str, dict]:
    """(¿se denegaría?, por qué, quién). Lo que haga falta saber y no se pueda, lanza: quien llama no lo da por bueno
    (Gate.handle). `kernel_cgroups`: los ids de cgroup cuyo exec desde un tmpfs vigilado ya decide el núcleo (backend
    bpf-lsm): aquí se deja pasar, allí se niega. Por el id del cgroup de SU UNIDAD (el mismo ancestro que mira el
    programa), no por el nombre: un servicio reiniciado tiene otro cgroup que el núcleo aún no conoce, y ahí decide
    fanotify; y solo en una zona que el núcleo vigila de verdad (`kernel_devs`: tmpfs, en su mapa), nunca por ser «de
    tipo tmpfs» (revisión de seguridad)."""
    w = who(pid)
    if w["kind"] == "unknown":
        raise Unknown("cgroup")
    digest_cache: list = []

    def digest():
        if not digest_cache:
            try:
                digest_cache.append(policy.sha256(fd) if fd >= 0 else None)
            except Unknown as err:   # una vez por decisión, también si no se pudo
                digest_cache.append(err)
        if isinstance(digest_cache[0], Unknown):
            raise digest_cache[0]
        return digest_cache[0]

    unread = None
    if policy.deny_sha256:
        try:
            if digest() in policy.deny_sha256:
                return True, tr("a known malicious file"), {**w, "rule": "hash"}
        except Unknown as err:
            unread = err
    deny, why, w = _decide_place(path, pid, zone, policy, w, digest, kernel_cgroups, kernel_devs)
    let = w.pop("let", False)
    if unread is not None and not let:   # lo que tú permitiste no la necesita; lo demás, si corriera, sí
        if not deny:
            raise unread
        w = {**w, "rule": "unread"}
    return deny, why, w


def _decide_place(path: str, pid: int, zone: dict, policy: Policy, w: dict, digest, kernel_cgroups,
                  kernel_devs) -> tuple[bool, str, dict]:
    """Por quién es y dónde está el fichero. `let` en quién: lo deja correr un permiso (tuyo o aprendido)."""
    if zone.get("kind") == "container":
        if zone.get("upper") and w.get("kind") == "container":
            rel = _in_container(path, zone["merged"])
            if _in_upper(zone["upper"], rel):
                if policy.allowed(rel, None, digest):
                    return False, "", {**w, "let": True}
                return True, tr("not part of the image of an immutable container ({image})",
                                image=zone.get("image") or "?"), w
        return False, "", w
    if w["kind"] == "session":
        return _decide_session(path, pid, zone, policy, w, digest, kernel_cgroups, kernel_devs)
    if w["kind"] not in ("service", "container"):
        return False, "", w
    if kernel_cgroups and kernel_devs and w["kind"] == "service" and zone.get("dev") in kernel_devs and \
            _cgroup_id(_unit_cgroup(w.get("cgroup"))) in kernel_cgroups:
        return False, "", {**w, "kernel": True}
    svc = service_of(w)
    inside = _unit_cgroup(w.get("cgroup")) if w["kind"] == "container" else None   # la de dentro de un sistema en un LXC
    if policy.allowed(path, svc or (inside if inside and not unitpath.on_host(inside) else None), digest):
        return False, "", {**w, "let": True}
    who_text = unitpath.label(svc) if svc else tr("a container ({c})", c=w.get("container"))
    return True, tr("{who} tried to run a file from a writable place ({zone})", who=who_text,
                    zone=zone.get("name") or "?"), w


_USER_SLICE_RE = re.compile(r"^(user\.slice/user-(\d+)\.slice)(?:/|$)")


def _decide_session(path: str, pid: int, zone: dict, policy: Policy, w: dict, digest, kernel_cgroups,
                    kernel_devs) -> tuple[bool, str, dict]:
    """B2: la sesión de una cuenta sin administración no ejecuta desde una zona escribible. root y quien
    administra pasan, y mientras el guardián no haya dicho quién administra, también todas las que podrían."""
    uid = _uid(pid)
    if uid is None:
        raise Unknown("uid")
    w = {**w, "uid": uid}
    if policy.administers(uid):
        return False, "", w
    m = _USER_SLICE_RE.match(w.get("cgroup") or "")
    if kernel_cgroups and kernel_devs and m and zone.get("dev") in kernel_devs and \
            _cgroup_id(m.group(1)) in kernel_cgroups:
        return False, "", {**w, "kernel": True}
    if policy.allowed(path, None, digest, uid=uid):
        return False, "", {**w, "let": True}
    return True, tr("account {uid} (no administration) tried to run a file from a writable place ({zone})",
                    uid=uid, zone=zone.get("name") or "?"), w


def user_cgroups(uids, root: str | None = None) -> dict[int, str]:
    """{id del cgroup: «user-UID.slice»} de las cuentas dadas que tienen sesión ahora (el programa del núcleo mira ese
    ancestro, nivel 2: todas sus sesiones y lo que lancen van con él)."""
    from arx.modules import bpflsm, selfprotect
    base = os.path.join(root or bpflsm.CGROUP_ROOT, "user.slice")
    out: dict[int, str] = {}
    for uid in sorted(uids):
        name = f"user-{int(uid)}.slice"
        try:
            out[selfprotect._cg_stat(os.path.join(base, name), ns=False).st_ino] = name
        except OSError:
            continue
    return out


def _unit_cgroup(cg: str | None) -> str | None:
    """La ruta del cgroup de la unidad ([y.slice/]x.service) dentro de la de un proceso."""
    unit = unitpath.service(cg)
    return unit[0] if unit else None


def kernel_who(name: str, uid: int | None = None) -> dict:
    """Quién es lo que negó el núcleo: el nombre de su cgroup (una unidad o la porción de una cuenta) y su cuenta, si se sabe."""
    um = re.fullmatch(r"user-(\d+)\.slice", name)
    if um:
        return {"kind": "session", "uid": int(um.group(1)), "rule": "bpf-lsm"}
    return {"kind": "service", "unit": name, "rule": "bpf-lsm", **({"uid": uid} if uid is not None else {})}


def service_of(w: dict) -> str | None:
    """El servicio de quien ejecuta: la ruta del cgroup de su unidad. Lo que negó el núcleo trae su nombre, que es de aquí."""
    if w.get("kind") not in (None, "service"):
        return None
    return _unit_cgroup(w.get("cgroup")) or w.get("unit")


def avalanche_actor(w: dict, pid: int | None = None) -> tuple:
    """De quién es lo que se acaba de denegar, para contarlo: (tipo, quién). Con `pid`, por el proceso, que espera la
    respuesta; si no se puede leer, no se sabe. Lo que negó el núcleo trae su unidad y la cuenta; sin la cuenta (lo que
    negó un gate anterior), tampoco se sabe."""
    cg, uid = w.get("cgroup"), w.get("uid")
    if uid is None and pid is not None:
        uid = _uid(pid)
    if pid is None and uid is None and w.get("rule") == "bpf-lsm":
        return actorkey.UNKNOWN
    svc = service_of(w)
    if pid is None and uid is None:   # solo se sabe dónde corre
        uid = actorkey.slice_uid(cg) or 0
    if uid in DYNAMIC_UIDS and svc:
        uid = 0
    kind, who = actorkey.whose(uid, cg, actorkey.loginuid(pid) if pid else None, None, w.get("container"),
                               unitpath.label(svc) if svc else w.get("group"))
    if kind == actorkey.BOX and not _box_settled(cg):
        return "box", "new"
    return kind, who


def _storm_group(who: tuple) -> str:
    """Con quién cuenta: las cuentas de usuario, todas juntas; los contenedores recién creados, también."""
    kind, name = who
    if kind == actorkey.USER and isinstance(name, int) and name >= ACCOUNT_UID_MIN and name != NOBODY:
        return "accounts"
    return kind if name is None else f"{kind}:{name}"


def _box_settled(cg: str | None) -> bool:
    """¿Lleva ese contenedor en marcha AVALANCHE_BOX_S? Por su proceso más antiguo; si no se puede leer, no."""
    from arx.modules import bpflsm, selfprotect
    try:
        text = selfprotect._cg_text(os.path.join(bpflsm.CGROUP_ROOT, str(cg or "").strip("/"), "cgroup.procs"), 65536,
                                    ns=False)
        pids = [int(x) for x in text.split() if x.isdigit()]
        born = min(t for t in (_start_of(p) for p in sorted(pids)[:64]) if t is not None)
        with open("/proc/uptime", encoding="ascii", newline="\n") as f:
            return float(f.read().split()[0]) - born / os.sysconf("SC_CLK_TCK") >= AVALANCHE_BOX_S
    except (OSError, ValueError):
        return False


def _cgroup_id(cg: str | None) -> int | None:
    from arx.modules import bpflsm
    return bpflsm.cgroup_id(cg) if cg else None


def _in_upper(upper: str, rel: str) -> bool:
    """¿Está en la capa escribible? Uno que ya no tiene nombre no venía en la imagen."""
    from arx.modules import containers
    got = containers.drifted(rel, upper)
    if got is None:
        raise Unknown("layer")
    return got or rel.endswith(" (deleted)")


def _in_container(path: str, merged: str) -> str:
    """La ruta dentro del contenedor cuya raíz es `merged` («/» si tiene su propio espacio de montajes)."""
    top = merged.rstrip("/")
    if not path.startswith(top + "/"):
        raise Unknown("layer")
    return path[len(top):]


# ── zonas ────────────────────────────────────────────────────────────────────
def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _in_memory(table: list[dict] | None) -> set[tuple]:
    """Los tmpfs de la tabla de montajes, sin tocar ninguno: dónde y con qué número."""
    return {(m["point"], m["dev"]) for m in table or () if m["fstype"] in ("tmpfs", "ramfs")}


def tmpfs_zones(mountinfo: str | None = None) -> list[dict]:
    """Los tmpfs donde cualquiera puede escribir: los de siempre (/tmp, /var/tmp, /dev/shm, /run/lock), los de cada
    usuario (/run/user/<uid>) y cualquier otro cuya raíz sea de escritura para todos. Nunca /run ni /dev enteros."""
    text = mountinfo if mountinfo is not None else _read("/proc/self/mountinfo", 1 << 20)
    out, seen = [], set()
    for line in textlines(text):
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) < 5 or not t or t[0] not in ("tmpfs", "ramfs"):
            continue
        mp = _unescape(f[4])
        if f[2] in seen:        # el mismo superbloque por otro montaje: una marca de sistema de ficheros basta
            continue
        wanted = mp in TMPFS_POINTS or re.fullmatch(r"/run/user/\d+", mp) is not None
        if not wanted and mountinfo is None:
            try:
                wanted = bool(os.stat(mp).st_mode & 0o002) and mp not in ("/run", "/dev")
            except OSError:
                wanted = False
        if wanted:
            seen.add(f[2])
            out.append({"kind": "tmpfs", "name": mp, "path": mp, "devno": f[2], "fs": t[0]})
    return out


def root_dirs(tmpfs: list[dict]) -> list[str]:
    """/tmp y /var/tmp cuando NO son un tmpfs propio (Ubuntu: viven en la raíz): marcas por inodo."""
    covered = {z["path"] for z in tmpfs}
    return [d for d in ROOT_DIRS if d not in covered and os.path.isdir(d)]


class _FileHandle(ctypes.Structure):
    _fields_ = [("handle_bytes", ctypes.c_uint), ("handle_type", ctypes.c_int),
                ("f_handle", ctypes.c_ubyte * MAX_HANDLE_SZ)]


def _dfid_names(data: bytes):
    """(handle del directorio padre, nombre) de cada evento de NEW_DIRS con FAN_REPORT_DFID_NAME; (None, None)
    si la cola se desbordó o un evento no se entiende (hay que repasar)."""
    pos = 0
    while pos + 24 <= len(data):
        ev_len, _vers, _res, meta_len, mask = struct.unpack_from("<IBBHQ", data, pos)
        if ev_len < 24 or pos + ev_len > len(data):
            yield None, None
            return
        if mask & FAN_Q_OVERFLOW:
            yield None, None
        info = pos + meta_len
        got = False
        while info + 4 <= pos + ev_len:
            itype, _pad, ilen = struct.unpack_from("<BBH", data, info)
            if ilen < 4:
                break
            if itype == FAN_EVENT_INFO_TYPE_DFID_NAME and ilen >= 4 + 8 + 8:
                hb, ht = struct.unpack_from("<Ii", data, info + 12)
                body = data[info + 20:info + 20 + hb]
                name = data[info + 20 + hb:info + ilen].split(b"\0", 1)[0]
                if len(body) == hb and name and name not in (b".", b".."):
                    yield struct.pack("<i", ht) + body, name.decode("utf-8", "surrogateescape")
                    got = True
            info += ilen
        if not got and mask & FAN_ONDIR and mask & NEW_DIRS & ~FAN_ONDIR:   # un directorio nuevo sin su nombre: repasar
            yield None, None
        pos += ev_len


DEEP_SEARCH_S = 2.0            # lo que dura como mucho la búsqueda de la ruta de un ejecutable muy hondo
DEEP_SEARCH_EVERY_S = 60.0     # y como mucho una cada tanto (el árbol lo pone quien ejecuta)
_deep_seen: dict = {"at": -DEEP_SEARCH_EVERY_S, "paths": {}}


def _deep_path_once(ino: int, tops: list[str], dev: int | None = None) -> str | None:
    """La ruta de ese inodo, recordada una vez encontrada, y como mucho una búsqueda cada DEEP_SEARCH_EVERY_S; None si
    no se buscó o no se encontró a tiempo (el aviso sale con el inodo y la cuenta). Lo que no se encontró no se
    recuerda: se vuelve a buscar en la vez siguiente que toque."""
    paths = _deep_seen["paths"]
    if ino in paths:
        return paths[ino]
    now = time.monotonic()
    if now - _deep_seen["at"] < DEEP_SEARCH_EVERY_S:
        return None
    _deep_seen["at"] = now
    got = _deep_path(ino, tops, deadline=now + DEEP_SEARCH_S, dev=dev)
    if got is None:
        return None
    paths[ino] = got
    if len(paths) > 256:
        paths.pop(next(iter(paths)))
    return got


def _deep_path(ino: int, tops: list[str], limit: int = 200000, deadline: float | None = None,
               dev: int | None = None) -> str | None:
    """La ruta de un inodo muy hondo bajo las raíces de zona, sin recursión y por descriptores: se baja con openat y se
    vuelve con «..», sin más de un descriptor abierto a la vez ni rutas que pasen de PATH_MAX. Solo en el sistema de
    ficheros del evento (`dev`, el s_dev del núcleo): no se entra en otro (un montaje ajeno) y el fichero hallado tiene
    que ser de él. Como mucho `limit` entradas, también dentro de una carpeta, y hasta `deadline` (monotónico), mirado
    cada 256. Si al volver por «..» no se está en la carpeta de la que se bajó (alguien movió el árbol), None. Se dice
    hasta donde cabe una ruta."""
    from arx.modules import bpflsm as _bl
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    seen = 0

    def late() -> bool:
        return (deadline is not None and time.monotonic() > deadline) or seen > limit

    for top in tops:
        try:
            fd = os.open(top, flags)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if dev is not None and _bl.kernel_dev_of(fd, st.st_dev) != int(dev):
                continue                               # otro sistema de ficheros: aquí no está
            home = st.st_dev
            # por nivel: (ruta, subcarpetas que quedan, (st_dev, st_ino) de la carpeta)
            stack: list[tuple[str, list | None, tuple]] = [(top, None, (st.st_dev, st.st_ino))]
            while stack:
                if late():
                    return None
                path, todo, here = stack[-1]
                if todo is None:
                    todo = []
                    try:
                        with os.scandir(fd) as it:
                            for e in it:
                                seen += 1
                                if seen % 256 == 0 and late():
                                    return None
                                try:
                                    est = e.stat(follow_symlinks=False)
                                    if est.st_dev != home:
                                        continue       # un montaje (u otro subvolumen): no se entra
                                    if e.is_dir(follow_symlinks=False):
                                        todo.append(e.name)   # (como mucho limit + 256: lo mira late())
                                    elif est.st_ino == int(ino):
                                        full = os.path.join(path, e.name)
                                        return full if len(full) < 4000 else full[:1000] + " … " + full[-200:]
                                except OSError:
                                    continue
                    except OSError:
                        pass
                    stack[-1] = (path, todo, here)
                if todo:
                    name = todo.pop()
                    try:
                        child = os.open(name, flags, dir_fd=fd)
                    except OSError:
                        continue
                    os.close(fd)
                    fd = child
                    cst = os.fstat(fd)
                    stack.append((os.path.join(path, name), None, (cst.st_dev, cst.st_ino)))
                    continue
                stack.pop()
                if stack:   # de vuelta al de encima, por «..»: tiene que ser la misma carpeta
                    try:
                        up = os.open("..", flags, dir_fd=fd)
                    except OSError:
                        return None
                    os.close(fd)
                    fd = up
                    ust = os.fstat(fd)
                    if (ust.st_dev, ust.st_ino) != stack[-1][2]:
                        return None                    # el árbol se movió mientras se miraba
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
    return None


def _uid_name(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, TypeError, ValueError):
        return None


def container_zones(immutable: set[str]) -> list[dict]:
    """Contenedores corriendo cuya imagen marcaste como inmutable: se marca su raíz (por /proc/<pid>/root)."""
    if not immutable:
        return []
    from arx.modules import containers
    out, seen = [], set()
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return []
    for pid in pids:
        raw = _read(f"/proc/{pid}/cgroup")
        box = containers.identify(raw) if raw else None
        if not box or box["id"] in seen:
            continue
        seen.add(box["id"])
        try:
            upper, image = containers.layers(pid, box)
        except Exception as _err:
            vitals.swallowed("gate.container_zones", _err)
            continue
        if image not in immutable and box["id"][:12] not in immutable:
            continue
        out.append({"kind": "container", "name": f"{box.get('runtime')}:{box['id'][:12]}", "image": image,
                    "path": f"/proc/{pid}/root", "merged": _real_safe(f"/proc/{pid}/root"),
                    "upper": upper, "container": box["id"], "pid": pid})
    return out


def _zone_names(zones: dict) -> str:
    """Para el diario, en una línea y siempre imprimible."""
    names = ", ".join(sorted({str(z.get("name")) for z in zones.values()}))
    return (names if names.isprintable() else repr(names)) or "—"


def _real_safe(path: str) -> str:
    """La ruta real, resuelta por el trabajador con plazo (un fuse-overlayfs de usuario no retiene a Arx: ronda 2, N8).
    En el gate, el trabajador es un hilo con el mismo plazo (gatefix5)."""
    from arx.modules import fsworker
    return fsworker.realpath(path) or path


# ── el grupo fanotify ────────────────────────────────────────────────────────
def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    return libc


def high_fd_slot() -> int:
    """El número fijo del grupo de permiso: el último que deja RLIMIT_NOFILE, y como mucho 1023 (select() no pasa de
    FD_SETSIZE). Por encima de todo lo que el gate abra después: el núcleo lo suelta el primero al morir."""
    import resource
    try:
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (OSError, ValueError):
        soft = 1024
    if soft == resource.RLIM_INFINITY or soft <= 0:
        soft = 1024
    return min(soft, 1024) - 1


def _place_high(fd: int, others: list[int], slot: int | None = None) -> tuple[int, str | None]:
    """(`fd` en el número fijo alto, o en otro por encima de todos `others`; por qué no, si no se pudo). Revisión
    0.1.2: el orden de apertura ya lo deja por encima de los dos de notificación; en el número más alto, además, por
    encima de todo lo que se abra después (BPF, sockets, un grupo nuevo), sin depender de qué otros abrió el gate."""
    import fcntl
    slot = high_fd_slot() if slot is None else slot
    why = None
    if fd != slot:
        try:
            fcntl.fcntl(slot, fcntl.F_GETFD)
            why = f"fd {slot} is taken"          # ocupado (no debería al arrancar): no se pisa a nadie
        except OSError:
            try:
                hi = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, slot)
                os.close(fd)
                return hi, None
            except OSError as e:
                why = f"F_DUPFD {slot}: {os.strerror(e.errno or 0)}"
    else:
        return fd, None
    if others and fd < max(others):      # al menos por encima de los de notificación
        try:
            hi = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, max(others) + 1)
            os.close(fd)
            fd = hi
        except OSError as e:
            return fd, f"{why}; F_DUPFD above {max(others)}: {os.strerror(e.errno or 0)}"
    return fd, why


def allow_pending(fd: int, limit: int = 100000, budget_s: float = 2.0) -> int:
    """«Permitir» a cada permiso que espera en la cola del grupo `fd`, sin bloquearse (lo deja no bloqueante). Cuántos
    contestó. Para soltar el grupo con todo contestado: lo que no se llegue a leer lo contesta el núcleo al soltarlo."""
    import fcntl
    try:
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)
    except OSError:
        return 0
    done, until = 0, time.monotonic() + budget_s
    while done < limit and time.monotonic() < until:
        try:
            data, emptied = fanfd.read(fd)
        except OSError:
            break   # EAGAIN: nada más en cola
        if not data and emptied:
            break
        for mask, efd, _pid in parse(data):
            if efd < 0:
                continue
            try:
                if mask & PERM_EVENTS:
                    os.write(fd, _RESPONSE.pack(efd, FAN_ALLOW))
                    done += 1
            except OSError:
                pass
            finally:
                try:
                    os.close(efd)
                except OSError:
                    pass
    return done


def parse(data: bytes) -> list[tuple[int, int, int]]:
    out, off = [], 0
    while off + _EVENT.size <= len(data):
        length, version, _, metadata_len, mask, fd, pid = _EVENT.unpack_from(data, off)
        if (version != FANOTIFY_METADATA_VERSION or metadata_len < _EVENT.size or length < metadata_len
                or off + length > len(data)):
            break
        out.append((mask, fd, pid))
        off += length
    return out


class _Queue(collections.deque):
    """La cola de lo que espera al escritor: con tope (QUEUE_MAX), descarta lo más viejo como un deque con maxlen, y
    cuenta lo descartado (revisión de tmpleak, Q2: antes se perdía sin que nadie lo supiera)."""
    dropped = 0

    def __init__(self, maxlen: int = QUEUE_MAX):
        super().__init__(maxlen=maxlen)

    def append(self, x) -> None:
        if len(self) >= self.maxlen:
            self.dropped += 1
        super().append(x)

    def extend(self, xs) -> None:
        xs = list(xs)
        over = len(self) + len(xs) - self.maxlen
        if over > 0:
            self.dropped += over
        super().extend(xs)


class _Stop(threading.Event):
    """g.stop, que recuerda cuándo se pidió parar (monotónico, la primera vez): de ahí cuentan los STOP_TOTAL_S de la
    parada, para el hilo principal y para el vigía, pida quien pida parar (una señal, el apagado, un error)."""
    at: float | None = None

    def set(self) -> None:
        if self.at is None:
            self.at = time.monotonic()
        super().set()


class StopClock:
    """Lo que tarda cada tramo de la parada del gate: lo dice en una línea al diario al irse (o, si sale por el tope,
    hasta dónde llegó), para que su tope y el de su unidad casen con lo que se mide."""

    def __init__(self, now=time.monotonic):
        self.now = now
        self.t0 = now()
        self.parts: list = []
        self.current: str | None = None

    @contextlib.contextmanager
    def part(self, name: str):
        t = self.now()
        self.current = name
        try:
            yield
        finally:
            self.parts.append((name, self.now() - t))
            self.current = None

    def text(self) -> str:
        return ", ".join(f"{n} {d:.2f} s" for n, d in self.parts) or "—"


def _part(clock, name: str):
    return clock.part(name) if clock is not None else contextlib.nullcontext()


def _stop_deadline(g) -> float:
    """Hasta cuándo puede durar la parada (monotónico): STOP_TOTAL_S desde que se pidió."""
    at = getattr(g.stop, "at", None)
    return (time.monotonic() if at is None else at) + STOP_TOTAL_S


class Gate:
    """El bucle del gate. Todo lo que no sea contestar al kernel va fuera de su camino (anotar, recargar, marcar)."""

    bait_error: OSError | None = None   # por qué no se pudieron leer los avisos de los cebos la última vez…
    bait_again = 0.0                    # …y desde cuándo se vuelve a intentar
    first = None                        # la versión de antes de que cambie (firstcopy.First), con el grupo abierto

    def __init__(self, cfg: dict | None = None, mode: str | None = None):
        self.libc = _libc()
        self.cfg = cfg
        self.mode = mode or effective_mode(cfg)
        # lo que el gate mira sin parar, y lo que aprendió: nada hasta que lo diga su estado sellado (take_loose)
        self.apart, self.breaks, self.loose_from = Apart(), gatebreak.Breaks(), None
        self._loose_sig, self.said = None, {}     # said: lo que el guardián dijo por el socket (Keeper.guard_said)
        self.load_policy()
        self.fd = -1
        self.zones: dict[int, dict] = {}          # st_dev → zona
        self.marked: set = set()                  # lo marcado: ("fs", devno) / ("ino", dev, ino)
        self.dir_marks = 0
        self.failed: list[str] = []
        self.pending_since = 0.0                  # monotonic de la decisión en curso (0 si no hay)
        self.answered: bool | None = None         # lo que se contestó al evento en curso (None: aún nada)
        self.denies: collections.deque = collections.deque()   # (cuándo, (de quién, forma de la ruta)) de lo denegado
        self.storm: str | None = None   # si lo último denegado es de quien ya pasó de AVALANCHE él solo
        self.queue: collections.deque = _Queue()
        self.counts = collections.Counter()
        self.stop = _Stop()
        self.written = threading.Event()
        self.unsettled = threading.Event()        # hay algo apuntado que falta por saber de quién es
        self.settler: threading.Thread | None = None
        self.dirwatch_fd = -1
        self.bait_fd = -1                         # rc8: las carpetas de los cebos leídos (notificación)
        self.readers: dict[int, dict] = {}        # pid → {start, dirs, at}: quien leyó un cebo
        self.bait_dirs: dict[str, float] = {}     # carpeta vigilada → última lectura de su cebo
        self.data_marks: list[str] = []           # rc8: los sistemas de ficheros de datos (FAN_CLOSE_WRITE)
        self.destroyed: dict[int, list] = {}      # pid → [(cuándo, ruta)]: documentos destruidos recientes
        self.stopped_pids: set[int] = set()
        self.files: collections.deque = _Queue()
        self.file_marks: list[str] = []
        self.file_failed: list[str] = []
        self.sensitive: set[tuple[int, int]] = set()   # (dispositivo, inodo) de cada fichero sensible marcado
        self.own = gateown.Own(self, parse, PERM_EVENTS)   # lo que abre el gate con su bucle ocupado (una ventana)
        self.authorship = None    # B101 (opwrites.Tracker): quién escribe los scripts de los servicios con una ventana
        self.root = ""
        self.rewalk_due = False
        self.last_walk = 0.0
        self.tops: list[str] = []
        self.unlimited = False         # los grupos con FAN_UNLIMITED_MARKS
        self.dir_handles: dict[bytes, str] = {}   # los directorios marcados, por su handle (los que salen, se desmarcan)
        self.top_fds: dict[str, int] = {}         # cada raíz, abierta en el último repaso
        self.top_ids: dict[str, tuple | str] = {}   # su clave en el núcleo (bpflsm.root_key), o por qué no la tiene
        self.top_paths: list[str] = []            # y su ruta de verdad
        self.dirs_unread: dict | None = None      # carpetas que el repaso no pudo mirar: cuántas, la primera y por qué
        self.dirs_capped: dict | None = None      # el tope de marcas agotado: cuántos, y la cuenta que más tiene
        self.dirs_capped_at = 0.0
        self.bpf = None                # backend bpf-lsm (bpflsm.Enforcer) si está activo
        self.keeper = None             # la autoprotección (su conjunto fijado guarda también el backend: gatepin)
        self.bpf_pin_why: str | None = None
        self.bpf_beat_why: str | None = None
        self.bpf_pin_ids: dict = {}
        self.bpf_why: str | None = None
        self.bpf_denied = 0
        self.bpf_polled = 0.0
        self.session_seen: dict[str, float] = {}   # ruta → cuándo se anotó su último exec de sesión
        self.canaries: set[tuple[int, int]] = set()  # rc8: (dispositivo, inodo) de cada cebo marcado
        self.canary_handles: dict[tuple[int, int], bytes | None] = {}   # y su identificador (_file_handle)
        self.privileged: dict[tuple[int, int], tuple[str, str, str]] = {}  # (dev, ino) → (ruta, firma, sha256)
        self.privileged_from: tuple | None = None    # de qué lista y qué modo salieron esas marcas
        self.privcheck = None                        # quien los compara y contesta (privgate.Checker), con alguno marcado
        self.brake = None                         # rc9 (3c): el freno en el núcleo (kbrake.Brake), si se puede
        self.brake_why: str | None = None
        self.brake_denied = 0
        self.burst = None                         # 0.1.3: lo que se reescribe o borra deprisa espera a que se mire (rushguard)
        self.burst_why: str | None = None
        self.still = None                         # lo parado sigue parado (resumeguard.Held), si se puede
        self.still_why: str | None = None
        self.still_denied = 0
        self.pid = os.getpid()
        self.wake_fd = -1                         # gatefix: la señal de parar despierta al bucle (set_wakeup_fd)
        self.releasing = -1                       # el grupo de permiso mientras release lo suelta
        self.stop_signal = None                   # la señal que pidió parar (SIGTERM de systemd), si fue una
        self.release_begun = threading.Event()    # release empezó…
        self.released = threading.Event()         # …y terminó…
        self.finished = threading.Event()         # …y lo último ya está escrito (el vigía deja de vigilar)
        self.rounds = None                        # gaterounds.Rounds: los repasos de marcas, en su hilo

    def _step(self, path) -> None:
        """Antes de tocar una ruta en un repaso: que se sepa en cuál va (gaterounds) y que no esté donde este hilo no entra
        (fusefence lo mira en la tabla de montajes, sin entrar)."""
        self._beat(path)
        if path is not None and fusefence.risky(str(path)):
            raise _Foreign()

    def _beat(self, path) -> None:
        rounds = getattr(self, "rounds", None)
        if rounds is not None:
            rounds.beat(path)      # (Superseded sale de aquí: este hilo ya no es el de los repasos)

    def chosen_dirs(self) -> list[str]:
        """Las carpetas que añadiste a las zonas."""
        return settings(self.cfg)["dirs"]

    def load_policy(self) -> None:
        """La política de la configuración de ahora, con lo aprendido por el gate y quién administra, según el guardián."""
        admins = self.said.get("admins")
        self.policy = Policy(self.cfg, admins=None if admins is None else set(admins))
        self.policy.learned = self.apart.habits
        if admins is None:
            self.policy.first = lastknown.First()

    def opens(self) -> dict:
        """Qué aperturas sensibles retiene (lo que enseña su estado y lo que contesta al guardián)."""
        return {"mode": ("partial" if self.file_failed else "full") if self.file_marks else "off",
                "marks": len(self.file_marks), "failed": self.file_failed[:10]}

    def take_loose(self, keeper) -> None:
        """La semana de los servicios de otros slices y lo que rompió varios a la vez, de donde los dejó el gate de antes: solo de
        lo que la autoprotección comprobó. Mientras no pueda, el gate impide; lo vuelve a mirar entre exec y exec."""
        if self.loose_from is not None or (kept := keeper.loose()) is None:
            return
        try:
            asked = (config.read_json(_state_path(), {}) or {}).get("prevent_asked")     # solo puede acabar antes
        except OSError as e:
            asked = None
            vitals.swallowed("gate.take_loose", e)
        self.apart = Apart(kept.get("apart") if kept else {})
        self.breaks = gatebreak.Breaks(kept.get("breaks"), asked=asked)
        self.said = keeper.guard_said()
        self.load_policy()
        keeper.units_told = self.breaks.told
        self.loose_from = keeper       # lo último: el escritor solo guarda lo que ya se tomó

    def keep_loose(self) -> bool:
        """Eso mismo, de vuelta a su estado sellado si cambió. True si no queda nada por guardar."""
        if self.loose_from is None or config.disk_resting():
            return False
        sig = self.apart.stamp(), self.breaks.stamp()
        if sig == self._loose_sig:
            return True
        if not self.loose_from.keep_loose({"apart": self.apart.dump(), "breaks": self.breaks.dump()}):
            return False
        self._loose_sig, self.apart.begins = sig, False
        return True

    # backend bpf-lsm (experimental)
    def kernel_cgroups(self) -> set:
        return set(self.bpf.protected) if self.bpf is not None else set()

    def _announce(self, text: str) -> None:
        """Lo que el núcleo ya hace: cuando se comprobó que los programas corren (Keeper._announce)."""
        keeper = getattr(self, "keeper", None)
        if keeper is not None:
            keeper._announce(text)
        else:
            print(text, flush=True)

    def kernel_devs(self) -> set:
        """Los st_dev de las zonas que el núcleo vigila DE VERDAD (tmpfs y en su mapa)."""
        if self.bpf is None:
            return set()
        from arx.modules import bpflsm
        return {d for d, z in self.zones.items() if z.get("fs") == "tmpfs" and bpflsm.kernel_dev(d) in self.bpf.zones}

    def bpf_sync(self) -> None:
        """Pone o quita el backend del núcleo según el modo y la configuración, y deja en su mapa los cgroups de los
        servicios que protege ahora (los nuevos aparecen; los que pararon se van)."""
        from arx.modules import bpflsm
        want = self.mode == "prevent" and settings(self.cfg)["backend"] == "bpf-lsm" and not self.root
        if not want:
            self._bpf_drop()
            self._bpf_pin()                  # G6: sin backend, lo que dejó un gate anterior también fuera
            self.bpf_why = None if settings(self.cfg)["backend"] != "bpf-lsm" else tr("only in prevent mode")
            return
        if any(not a.get("unit") and a.get("uid") is None for a in self.policy.allow):
            # también si aparecen con el backend ya cargado: el núcleo no sabe de rutas, y negaría lo que permitiste
            self._bpf_drop()
            self._bpf_pin()
            self.bpf_why = tr("there are allows without a service (by path or hash): the kernel cannot match them; "
                              "scope them with --unit, or stay on fanotify")
            return
        if self.bpf is None:
            ok, why = bpflsm.available()
            if not ok:
                self.bpf_why = why
                return
            try:
                with self._creating():
                    self.bpf = bpflsm.Enforcer()
                    self._guard_new_backend()
                self.bpf_why = None
                self._announce(tr("▸ gate: exec from tmpfs by services decided in the kernel (bpf-lsm, experimental)"))
            except (OSError, ValueError) as e:
                self.bpf_why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: bpf-lsm could not load ({e}); fanotify decides", e=self.bpf_why), flush=True)
                return
        own = {u for a in self.policy.allow if (u := a.get("unit"))}
        own |= self.apart.held(unitpath.running(bpflsm.CGROUP_ROOT, bpflsm.UNIT_LEVELS),
                               [*(z["path"] for z in self.zones.values() if z.get("fs") == "tmpfs"), *self.tops])
        own |= self.breaks.units()       # los que ahora se miran y no se paran: los decide fanotify, con la misma lista
        users = self._kernel_users()
        try:
            self.bpf.set_zones(kernel_zone_devs(self.zones))
            # /tmp y /var/tmp de la raíz y los que añadiste: por su carpeta, en el núcleo (sin tope ni carrera)
            self.bpf_roots_out = self.bpf.set_roots(self.top_ids) if hasattr(self.bpf, "set_roots") else {}
            self.bpf.protect({**service_cgroups(skip=own), **user_cgroups(users)})
        except OSError as e:     # el mapa no se pudo poner al día: mejor fanotify que una protección a medias
            self._bpf_drop()
            self.bpf_why = f"{type(e).__name__}: {str(e)[:200]}"
            return
        self._bpf_pin()

    def _bpf_drop(self) -> None:
        """El gate deja de decidir en el núcleo (por la política o una parada con permiso): primero lo fijado y sus ids
        en el conjunto, después los descriptores."""
        if self.bpf is None:
            return
        bpf, self.bpf = self.bpf, None
        if getattr(bpf, "pinned", None):
            try:
                bpf.unpin()
            except OSError as e:
                self.bpf_pin_why = f"unpin: {type(e).__name__}: {str(e)[:160]}"
            sec = getattr(getattr(self, "keeper", None), "sec", None)
            if sec is not None:
                with contextlib.suppress(OSError):
                    sec.prune_ids()
        bpf.close()

    def bpf_exit_pins(self, reason: str | None) -> None:
        """Lo primero al salir con permiso (o sin nadie más en el conjunto): quitar lo fijado del backend y sus ids,
        mientras el gate sigue registrado en el conjunto (después, bpf_exit suelta los descriptores, que puede tardar)."""
        bpf = self.bpf
        if bpf is None or reason not in ("window", "off", "remove", "alone") or not getattr(bpf, "pinned", None):
            return
        try:
            bpf.unpin()
        except OSError as e:
            self.bpf_pin_why = f"unpin: {type(e).__name__}: {str(e)[:160]}"
        sec = getattr(getattr(self, "keeper", None), "sec", None)
        if sec is not None:
            with contextlib.suppress(OSError):
                sec.prune_ids()

    def bpf_exit(self, reason: str | None) -> None:
        """Al salir: con permiso (la ventana de una cuenta, la protección apagada, quitar o bajar Arx) lo fijado también
        se quita y el núcleo deja de negar al momento. En una transacción del paquete, una muerte o una parada sin
        razón, el núcleo mantiene la protección para el gate que vuelve. «alone»: una transacción del paquete sin nadie
        más de Arx registrado en el conjunto (sin guardián no hay relevo): también se quita, porque nadie apuntaría lo
        que el núcleo negara."""
        if self.bpf is None:
            return
        if reason in ("window", "off", "remove", "alone"):
            self._bpf_drop()
        else:
            bpf, self.bpf = self.bpf, None
            bpf.close()

    def _creating(self):
        """Revisión Z2: los objetos BPF del gate se crean con el guardián de módulos sin dar mapas por id (Keeper.creating);
        sin autoprotección, como siempre."""
        keeper = getattr(self, "keeper", None)
        return keeper.creating() if keeper is not None and hasattr(keeper, "creating") else contextlib.nullcontext()

    def _guard_new_backend(self) -> None:
        """Revisión Z2: los ids del backend recién creado, en «ids» del conjunto en cuanto existen (antes de fijar)."""
        sec = getattr(getattr(self, "keeper", None), "sec", None)
        if sec is None or self.bpf is None:
            return
        with contextlib.suppress(OSError):
            sec.guard_ids(self.bpf.gate_ids())

    def pin_due(self) -> bool:
        """¿Hay que pasar por _bpf_pin ya? (el conjunto llegó por un relevo, o en él queda lo de un gate anterior)."""
        sec = getattr(getattr(self, "keeper", None), "sec", None)
        if sec is None or not sec.pinned or not sec.path:
            return False
        if self.bpf is not None:
            return getattr(self.bpf, "pinned", None) != sec.path
        return os.path.exists(os.path.join(sec.path, "g_link"))

    def _drop_stale_pins(self, sec) -> None:
        """Lo que fijó otro gate (o este antes de reiniciarse) en el conjunto: lo que negó el núcleo y nadie contó va al
        registro como cualquier negación (G4, U1), se quita y su id sale de «ids» (G2). Solo si el enlace fijado no es
        el de este backend."""
        from arx.modules import bpflsm
        if not os.path.exists(os.path.join(sec.path, "g_link")) or \
                (self.bpf is not None and getattr(self.bpf, "pinned", None) == sec.path):
            return
        got = stale_denial_events(sec.path, [z["path"] for z in self.zones.values() if z.get("kind") == "tmpfs"])
        bpflsm.drop_gate_pins(sec.path)      # si no se deja (aún sin registrar), nada se apunta: la pasada siguiente
        for ev in got:
            self.bpf_denied += ev["count"]
            self.counts["denied"] += ev["count"]
            self.queue.append(ev)
        if got:
            self.written.set()
        sec.prune_ids({v for v in (getattr(self, "bpf_pin_ids", None) or {}).values()}
                      if self.bpf is not None and getattr(self.bpf, "pinned", None) else ())

    def _bpf_pin(self) -> None:
        """0.1.2 (gatepin): con la autoprotección y su conjunto fijado, el backend se fija dentro: si el gate muere,
        se cuelga o lo matan, el núcleo mantiene la protección con la última política mientras el gate vuelve, y
        el gate siguiente pone el suyo. Lo de un gate anterior en ese conjunto se lee y se quita antes (su política es
        vieja), también sin backend en el núcleo (observar, permisos por ruta: G6). Sus ids entran en «ids» antes de
        fijar (G3); si algo falla, se deshace y se reintenta en la siguiente pasada."""
        sec = getattr(getattr(self, "keeper", None), "sec", None)
        if sec is None or not sec.pinned or not sec.path:
            if self.bpf is not None:
                self.bpf.pinned = None       # sin conjunto (o se quitó con lo suyo dentro): vive con el gate
            return
        try:
            self._drop_stale_pins(sec)
        except PermissionError:
            # lab de gatepin (lab13/14): el núcleo no deja quitar lo del gate anterior a quien no está registrado en el
            # conjunto. Fijar encima daría EEXIST: se espera al registro (el guardián se lo pasa) y se reintenta
            self.bpf_pin_why = "waiting: not registered in the set yet"
            return
        except OSError as e:
            self.bpf_pin_why = f"stale: {type(e).__name__}: {str(e)[:160]}"
        if self.bpf is None or getattr(self.bpf, "pinned", None) == sec.path:
            return
        ids = None
        try:
            ids = self.bpf.gate_ids()
            sec.prune_ids(ids.values())
            sec.guard_ids(ids)
            self.bpf.pin_into(sec.path)
            self.bpf_pin_ids = ids
            self.bpf_pin_why = None
        except OSError as e:
            self.bpf_pin_why = f"{type(e).__name__}: {str(e)[:160]}"
            if e.errno in (errno.E2BIG, errno.ENOSPC):
                self.keeper.ids_full = True      # en su próxima vuelta: si el conjunto es de los pequeños, otro
            if ids:
                with contextlib.suppress(OSError):
                    sec.prune_ids()          # lo que entró en «ids» sin quedar fijado, fuera; otro intento después

    def _kernel_users(self) -> set[int]:
        """B2: las cuentas sin administración con sesión, cuyo exec desde un tmpfs decide el núcleo. Las que tienen permisos
        propios (`arx gate allow --user`), fanotify (sabe de rutas)."""
        from arx.modules import bpflsm, selfprotect
        if self.policy.admins is None and self.policy.first is None:
            return set()
        own = {int(a["uid"]) for a in self.policy.allow if a.get("uid") is not None}
        out = set()
        try:
            with selfprotect._cg_view(os.path.join(bpflsm.CGROUP_ROOT, "user.slice")) as (r, base, _real):
                if r is None:
                    return set()
                names = [n for n, _isdir in r.listdir(base)]
            for name in names:
                m = re.fullmatch(r"user-(\d+)\.slice", name)
                if m and int(m.group(1)) not in own and not self.policy.administers(int(m.group(1))):
                    out.add(int(m.group(1)))
        except OSError:
            return set()
        return out

    def bpf_poll(self) -> None:
        """Lo que el núcleo negó desde la última vez (como mucho una lectura por segundo: este es el hilo que contesta
        a fanotify): a la cola de eventos, como lo que niega fanotify. La ruta la busca el hilo que escribe."""
        kept.beat_due()                      # el latido de lo fijado (freno, poderes, módulos): también sin backend
        if self.bpf is None or time.monotonic() - self.bpf_polled < 1.0:
            return
        self.bpf_polled = time.monotonic()
        try:
            self.bpf.beat()                  # gatepin: vivo y contestando (lo lee el programa fijado)
            if self.bpf_beat_why:
                print(tr("▸ gate: the kernel heartbeat is written again"), flush=True)
            self.bpf_beat_why = None
        except OSError as e:                 # se dice y se reintenta al segundo siguiente (el estado lo enseña)
            if not self.bpf_beat_why:
                print(tr("⚠ gate: the kernel heartbeat could not be written ({e}); retrying every second", e=e),
                      flush=True)
            self.bpf_beat_why = f"{type(e).__name__}: {str(e)[:160]}"
        try:
            got = self.bpf.denials()
        except OSError:
            return
        for d in got:
            self.bpf_denied += d["n"]
            self.counts["denied"] += d["n"]
            w = kernel_who(d.get("unit") or "?", d.get("uid"))
            self._tally(time.monotonic(), w, f"tmpfs:{d['ino']}", owner=d.get("owner"), n=d["n"])
            self.queue.append({"at": time.time(), "path": None, "ino": d["ino"], "pid": None, "who": w,
                               **({"storm": self.storm} if self.storm else {}),
                               "why": tr("{who} tried to run a file from a writable place ({zone})",
                                         who=w.get("unit") or f"uid {w.get('uid')}", zone="tmpfs")
                               + tr(" · denied in the kernel (bpf-lsm)"),
                               "action": "denied", "mode": "prevent", "count": d["n"], "backend": "bpf-lsm",
                               "tops": [z["path"] for z in self.zones.values() if z.get("kind") == "tmpfs"]})
            self.written.set()
        from arx.modules import bpflsm as _bl
        for d in (self.bpf.deep() if hasattr(self.bpf, "deep") else []):   # más hondo que el límite: contó como dentro
            # (la ruta la busca el hilo que escribe, con plazo: este es el que contesta a fanotify)
            self.queue.append({"at": time.time(), "action": "zone_deep", "ino": d["ino"], "n": d["n"],
                               "uid": d.get("uid"), "dev": d.get("dev"),
                               "tops": [t for t, k in self.top_ids.items() if not isinstance(k, str)],
                               "depth": getattr(self.bpf, "walk_depth", 0) or _bl.ZONE_DEPTH})
            self.written.set()

    def break_poll(self) -> None:
        """Lo que rompió varios servicios a la vez (gatebreak): preguntar, empezar o acabar. Entre exec y exec."""
        before = self.breaks.units()
        got = self.breaks.settle()
        if got:
            self.queue.extend({"at": time.time(), **e} for e in got)
            self.written.set()
        if self.bpf is not None and before != self.breaks.units():
            self.bpf_sync()

    # marcas
    def _not_marked(self, path, why: str) -> None:
        line = f"{_short(str(path))}: {why}"
        if len(self.failed) < 50 and line not in self.failed:
            self.failed.append(line)

    @contextlib.contextmanager
    def _each(self, path):
        """Lo que se hace con UNA ruta: si falla, sea por lo que sea, esa queda sin marcar, se cuenta y sale en el
        estado; las demás siguen."""
        self._beat(path)
        try:
            yield
        except _Foreign as _err:
            self._served(path, _err)
        except Exception as _err:  # noqa: BLE001 - una ruta no para el repaso de las otras
            vitals.swallowed("gate.Gate._each", _err)
            self.counts["path_errors"] += 1
            self._not_marked(path, _what_failed(_err))

    def _mark(self, flags: int, mask: int, path: str, fd: int) -> bool:
        """Lo abierto en `fd`, y no lo que haya ahora en su ruta (que solo se usa para decir cuál es)."""
        if self.libc.fanotify_mark(self.fd, FAN_MARK_ADD | flags, mask, fd, None) == 0:
            return True
        self._not_marked(path, os.strerror(ctypes.get_errno()))
        return False

    def mark_files(self) -> int:
        """Los ficheros sensibles (shadow, sudoers, llaves): quién los abre, con la apertura retenida lo justo para
        leer su identidad. Un fichero reescrito (passwd) es otro inodo: se vuelve a marcar en cada repaso."""
        from arx.modules import filewatch
        marked, failed, keys = [], [], set()
        for path in filewatch.sensitive_files():
            with self._each(path):
                self._step(path)
                if self.libc.fanotify_mark(self.fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, os.fsencode(path)) == 0:
                    marked.append(path)
                    try:
                        st = os.stat(path)
                        keys.add((st.st_dev, st.st_ino))
                    except OSError:
                        pass
                else:
                    failed.append(f"{path}: {os.strerror(ctypes.get_errno())}")
        self.file_marks, self.file_failed, self.sensitive = marked, failed, keys
        return len(marked)

    def mark_canaries(self) -> int:
        """rc8: los cebos contra ransomware (los pone el guardián y los deja en su registro). Marca por inodo: el resto
        del disco no espera a nadie."""
        from arx.modules import ransomcanary
        marked: set[tuple[int, int]] = set()
        handles: dict[tuple[int, int], bytes | None] = {}
        for c in ransomcanary.load():
            with self._each(c.get("path")):
                self._step(c["path"])
                key = ransomcanary.identity(c)
                if key is None:
                    continue   # ya no es el cebo (reemplazado): el guardián lo repone
                if self.libc.fanotify_mark(self.fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, os.fsencode(c["path"])) == 0:
                    marked.add(key)
                    handles[key] = _file_handle(self.libc, AT_FDCWD, c["path"])
        self.canary_handles = handles
        self.canaries = marked
        return len(marked)

    def _privileged_wanted(self) -> tuple[str, dict]:
        refs = (getattr(self.keeper, "privileged", None) or {}) if self.mode == "prevent" else {}
        return self.mode, dict(refs)

    def privileged_due(self) -> bool:
        """¿Hay que repasar las marcas de lo que da poderes? (lo pregunta el bucle; el repaso va en gaterounds)"""
        return self.privileged_from != self._privileged_wanted()

    def mark_privileged(self) -> int:
        """Los programas que dan poderes (set-uid, set-gid, capacidades) cuyo contenido comprobó el guardián
        (privcontent.refs): en modo «prevent», su exec espera a que se compare. Marca por inodo y solo en la versión
        comprobada: tras una actualización el fichero es otro, y espera a que el guardián lo compruebe. Cada uno está en
        `privileged` desde antes de tener su marca: el bucle nunca recibe el de una marca que no sepa de qué es."""
        wanted = self._privileged_wanted()
        if self.privileged_from == wanted:
            return len(self.privileged)
        now: dict[tuple[int, int], tuple[str, str, str]] = {}
        for path, (stamp, sha) in wanted[1].items():
            with self._each(path), self._program(path) as fd:
                if fd is None or statsig.stamp(st := os.fstat(fd)) != stamp:
                    continue
                if self.privcheck is None:
                    from arx.modules import privgate
                    self.privcheck = privgate.Checker(self._reply, self._note)
                key = (st.st_dev, st.st_ino)
                self.privileged = {**self.privileged, key: (path, stamp, sha)}
                if self._mark(0, FAN_OPEN_EXEC_PERM, path, fd):
                    now[key] = (path, stamp, sha)
        for key, (path, _stamp, _sha) in self.privileged.items():
            if key in now:
                continue
            with self._each(path), self._program(path) as fd:
                if fd is not None and ((st := os.fstat(fd)).st_dev, st.st_ino) == key:   # ya no se compara: nadie espera por él
                    self.libc.fanotify_mark(self.fd, FAN_MARK_REMOVE, FAN_OPEN_EXEC_PERM, fd, None)
        self.privileged, self.privileged_from = now, wanted
        return len(now)

    @contextlib.contextmanager
    def _program(self, path: str):
        """El fichero que hay hoy en esa ruta, abierto (None si ya no está): se compara y se marca ese mismo."""
        self._step(path)
        fd = fusefence.safe_open(path)
        if fd is None and (why := fusefence.last_why()) != "missing":
            raise _Foreign if why == "risky" else OSError(why)
        try:
            yield fd
        finally:
            if fd is not None:
                os.close(fd)

    def _note(self, row: dict) -> None:
        self.queue.append(row)
        self.written.set()

    def handle_privileged(self, efd: int, pid: int):
        """El exec de un programa que da poderes, lo ejecute quien lo ejecute: se resume su contenido (como lo va a leer
        el núcleo) y, si no es el comprobado, se niega. Lo hace y lo contesta otro hilo (HELD: `efd` es ya suyo). False
        si ese fichero no es uno de esos: lo decide `handle`. True: contestado."""
        try:
            st = os.fstat(efd)
        except OSError:
            return False
        ref = self.privileged.get((st.st_dev, st.st_ino))
        if ref is None:
            return False
        self.counts["privileged"] += 1
        # otra versión del fichero que la comprobada: la compara el guardián
        if self.mode == "prevent" and self.privcheck is not None and statsig.stamp(st) == ref[1]:
            try:
                from arx.modules import privcontent
                uid = _uid(pid)
                self.privcheck.submit(efd, pid, uid, privcontent.account_of(pid, uid), ref, st)
                return HELD
            except Exception as _err:  # noqa: BLE001 - lo que no se puede saber, se permite (y lo mira el guardián)
                vitals.swallowed("gate.Gate.handle_privileged", _err)
        self._respond(efd, True)
        return True

    def observing(self) -> bool:
        """`observe_only` (solo para probar): nada automático, ni siquiera lo inequívoco."""
        return bool((getattr(self, "cfg", None) or {}).get("observe_only"))

    def _halt(self, pid: int, birth: int | None = None) -> bool:
        """SIGSTOP, salvo en solo observación: ahí se anota y nadie se para. Con el freno del núcleo, en el mismo
        instante el núcleo le niega escribir, truncar, borrar y renombrar (y a su sesión, si es una), aunque alguien lo
        reanude. `birth`: el nacimiento que se vio con el evento (03-H15: a ESE proceso, no a quien herede el número)."""
        if self.observing():
            self.counts["observed_only"] += 1
            return False
        stopped = _sigstop(pid, birth)
        brake = getattr(self, "brake", None)
        if stopped and brake is not None:
            try:
                self._brake_freeze(brake, pid)
            except Exception:  # noqa: BLE001 - el freno suma; el SIGSTOP ya está
                self.counts["errors"] += 1
        still = getattr(self, "still", None)
        if stopped and still is not None:
            try:
                still.took(pid, birth or _start_of(pid))
            except Exception:  # noqa: BLE001 - ídem
                self.counts["errors"] += 1
        return stopped

    def _brake_freeze(self, brake, pid: int) -> None:
        """El proceso parado, en el freno del núcleo. Lo que su cuenta lance después en su mismo cgroup, también, solo
        si ese cgroup es de SU cuenta (`user.slice/user-<uid>.slice/…`: nunca la sesión de root en la que alguien hizo
        `su`) y su lanzador es de la misma cuenta y no una shell ni sshd (revisión de seguridad de rc9)."""
        from arx.modules import bpflsm, kbrake
        cg = (who(pid) or {}).get("cgroup") or ""
        uid = _real_uid(pid)
        cgid = anchor = None
        if uid is not None and _SESSION_CG.search(cg) and f"user.slice/user-{uid}.slice/" in f"/{cg}":
            ppid = _ppid(pid)
            if ppid and ppid > 1 and _comm(ppid) not in kbrake.NOT_ANCHORS and _real_uid(ppid) == uid \
                    and ((who(ppid) or {}).get("cgroup") or "") == cg:
                cgid, anchor = bpflsm.cgroup_id(cg), ppid
        if brake.freeze(pid, _start_of(pid), cgid, cg_path=cg if cgid else None, anchor=anchor, uid=uid):
            self.counts["brake_frozen"] += 1
            self.gate_stopped = getattr(self, "gate_stopped", set()) | {pid}   # el aviso de cómplice mira solo estos

    def _brake_siblings(self, parent: int, pid: int, uid: list, cg: str) -> None:
        """Los hijos que el lanzador ya tenía (mismos uid y cgroup), al freno uno a uno: nacieron antes del freno y el
        núcleo no los cubre por su padre."""
        brake = getattr(self, "brake", None)
        if brake is None:
            return
        for child in _children(parent):
            if child == pid or child in brake.frozen:
                continue
            if [str(_real_uid(child))] == [str(u) for u in uid] and ((who(child) or {}).get("cgroup") or "") == cg:
                brake.freeze(child, _start_of(child), root=parent)

    def _unhalt(self, pid: int) -> None:
        """Fuera del freno y SIGCONT, en ese orden (leyó el cebo, no escribió)."""
        brake = getattr(self, "brake", None)
        if brake is not None:
            try:
                brake.thaw(pid)
            except Exception:  # noqa: BLE001 - se cerró entre medias: ya no frena a nadie
                self.counts["errors"] += 1
        getattr(self, "gate_stopped", set()).discard(pid)
        still = getattr(self, "still", None)
        if still is not None:
            try:
                still.let_go(pid)
            except Exception:  # noqa: BLE001 - ídem
                self.counts["errors"] += 1
        _sigcont(pid)

    def brake_sync(self) -> None:
        """Carga (o suelta) el freno del núcleo según la configuración, en su propio hilo: construirlo verifica siete
        programas y cerrarlo espera al núcleo (hasta segundos en Rocky 9); el hilo que contesta al núcleo no espera.
        Un fallo se recuerda hasta que cambie la configuración."""
        from arx.modules import kbrake
        want = bool(ransomware_on(self.cfg) and kbrake.settings(self.cfg)["enabled"] and not self.root)
        sig = (want,)
        if getattr(self, "_brake_sig", None) == sig or getattr(self, "_brake_busy", False):
            return
        self._brake_sig = sig
        if not want and self.brake is None:
            self.brake_why = tr("off") if not kbrake.settings(self.cfg)["enabled"] else None
            return
        self._brake_busy = True

        def work():
            try:
                if not want:
                    old, self.brake = self.brake, None   # nadie más la toma desde aquí; quien la tenía, la usa y falla
                    if old is not None:                  # con un error que se cuenta (nunca tumba el bucle)
                        time.sleep(0.2)
                        old.close()
                    self.brake_why = tr("off") if not kbrake.settings(self.cfg)["enabled"] else None
                    return
                if self.brake is not None:
                    return
                ok, why = kbrake.available()
                if not ok:
                    self.brake_why = why
                    return
                try:
                    with self._creating():
                        brake = kbrake.Brake()
                        why = brake.check()     # nunca «listo» sin que el núcleo deje enganchar cada gancho
                    if why is not None:
                        brake.close()
                        raise ValueError(why)
                    self.brake = brake
                    self.brake_why = None
                    self._announce(tr("▸ gate: kernel brake ready (bpf-lsm): what is stopped for ransomware cannot write a "
                                      "byte more"))
                except (OSError, ValueError) as e:
                    self.brake_why = f"{type(e).__name__}: {str(e)[:300]}"
                    print(tr("⚠ gate: the kernel brake could not load ({e}); SIGSTOP and the cgroup freezer as before",
                             e=self.brake_why), flush=True)
            finally:
                self._brake_busy = False
        threading.Thread(target=work, name="arx-kbrake-load", daemon=True).start()

    def brake_told(self) -> tuple:
        """(el freno, ¿se sabe ya si lo hay?): para lo que queda fijado (kept)."""
        brake = self.brake
        return brake, brake.ready() if brake is not None else (getattr(self, "_brake_sig", None) == (False,)
                                                               and not getattr(self, "_brake_busy", False))

    def burst_sync(self) -> None:
        """Carga (o suelta) lo que hace esperar a la primera ráfaga (rushguard), en su propio hilo como el freno. Sin las copias
        de recuperación no hay dónde guardar nada: no se carga."""
        from arx.modules import rushguard
        on = rushguard.settings(self.cfg)["enabled"]
        want = bool(ransomware_on(self.cfg) and on and not self.root and self.first is not None and self.first.on())
        if getattr(self, "_burst_sig", None) == (want,) or getattr(self, "_burst_busy", False):
            return
        if not want and self.burst is None:
            self._burst_sig = (want,)
            self.burst_why = tr("off")
            return
        if want and time.monotonic() < getattr(self, "_burst_again", 0.0):
            return
        self._burst_busy = True

        def failed(e: Exception) -> None:         # puede ser de un momento (memoria, hilos): se intenta otra vez
            tries = self._burst_tries = getattr(self, "_burst_tries", 0) + 1
            self._burst_again = time.monotonic() + min(BURST_AGAIN_S * 2 ** (tries - 1), BURST_AGAIN_MAX_S)
            self.burst_why = f"{type(e).__name__}: {str(e)[:300]}"
            if tries == 1:
                print(tr("⚠ gate: the burst guard could not load ({e}); files are kept from the first damaged one on, "
                         "as before", e=self.burst_why), flush=True)

        def work():
            done = True
            try:
                if not want:
                    old, self.burst = self.burst, None
                    if old is not None:
                        old.close()
                    self.burst_why = tr("off")
                    return
                ok, self.burst_why = rushguard.available()
                if self.burst is not None or not ok:
                    return
                kept = None
                try:
                    with self._creating():
                        kept = self.burst_own = rushguard.Burst()   # aquí dentro: al salir se guardan sus ids
                    now = rushguard.BurstGate(kept, self.first, found=self._rush_found)
                    now.set_roots(self.first.roots)
                    now.start()
                    self.burst = now
                    self.burst_why = None
                    if self.release_begun.is_set():     # el gate se iba mientras se cargaba
                        self.burst = None
                        now.close()
                        return
                    self._announce(tr("▸ gate: burst guard ready (bpf-lsm): whoever rewrites or deletes many of your files "
                                      "in a row waits until Arx has looked at them"))
                    self._burst_tries = 0
                except (OSError, ValueError, RuntimeError) as e:    # RuntimeError: no se pudo empezar un hilo
                    done = False
                    if kept is not None:
                        kept.close()
                    failed(e)
            finally:
                if done:
                    self._burst_sig = (want,)
                self._burst_busy = False
        try:
            threading.Thread(target=work, name="arx-burst-load", daemon=True).start()
        except RuntimeError as e:
            self._burst_busy = False
            failed(e)

    def still_sync(self) -> None:
        """Carga (o suelta) lo que mantiene parado lo que Arx paró (resumeguard), en su propio hilo como el freno. En solo
        observación Arx no para nada y no se carga."""
        from arx.modules import resumeguard
        want = not self.observing() and not self.root
        if getattr(self, "_still_sig", None) == (want,) or getattr(self, "_still_busy", False) or \
                (want and time.monotonic() < getattr(self, "_still_again", 0.0)):
            return
        self._still_sig = (want,)
        if not want and self.still is None:
            self.still_why = tr("off")
            return
        self._still_busy = True

        def work():
            try:
                if not want:
                    old, self.still = self.still, None
                    if old is not None:
                        old.close()
                    self.still_why = tr("off")
                    return
                self.still_why = resumeguard.possible()
                if self.still is not None or self.still_why is not None:
                    return
                try:
                    with self._creating():
                        self.still = resumeguard.Held(lambda told: resumeguard.Still(told), self._still_tell,
                                                      _start_of, _proc_state)
                    self._announce(tr("▸ gate: what Arx stops stays stopped until Arx lets it go"))
                    self._still_tries = 0
                except (OSError, ValueError) as e:       # puede ser de un momento: se intenta otra vez
                    tries = self._still_tries = getattr(self, "_still_tries", 0) + 1
                    soon = STILL_QUIET if isinstance(e, config.NotYet) else 1
                    self._still_again = time.monotonic() + (
                        STILL_AGAIN_S if tries < soon else min(BURST_AGAIN_S * 2 ** min(tries - soon, 9), BURST_AGAIN_MAX_S))
                    self._still_sig = None
                    self.still_why = f"{type(e).__name__}: {str(e)[:300]}"
                    if tries < soon or getattr(self, "_still_said", False):
                        return                       # aún no consta en el conjunto: es cosa de unos segundos
                    self._still_said = True
                    print(tr("⚠ gate: the kernel could not take over keeping stopped processes stopped ({e}); SIGSTOP and "
                             "the cgroup freezer as before", e=self.still_why), flush=True)
            finally:
                self._still_busy = False
        threading.Thread(target=work, name="arx-still-load", daemon=True).start()

    def _still_tell(self, rec: dict) -> None:
        if rec.get("action") == "resume_denied":
            self.still_denied += int(rec.get("n") or 0)
            self.counts["resume_denied"] += int(rec.get("n") or 0)
        self.queue.append(rec)
        self.written.set()

    def brake_poll(self, now: float | None = None, force: bool = False) -> None:
        """Suelta lo que Arx va a reanudar (y lo confirma), frena a los descendientes de lo frenado, sigue a lo que la
        contención movió a su scope, renueva lo demás y avisa si alguien reanudó lo parado. rc12: sin nada frenado ni
        parado no hay nada que renovar ni denegaciones posibles (el núcleo solo frena lo que está en el freno); las
        peticiones de soltar llegan con `force` (su fichero cambió). Aun así, un repaso completo cada BRAKE_IDLE_S."""
        if self.brake is None:
            if force and getattr(self, "still", None) is not None:
                try:
                    self._thaw_asked(None)
                except Exception:  # noqa: BLE001 - quien lo pidió deja de esperar a su plazo
                    self.counts["errors"] += 1
            return
        now = time.monotonic() if now is None else now
        idle = not self.brake.frozen and not getattr(self.brake, "frozen_cg", None) \
            and not getattr(self, "gate_stopped", None)
        if idle and not force and 0 <= now - getattr(self, "_brake_full_at", -BRAKE_IDLE_S) < BRAKE_IDLE_S:
            return
        self._brake_full_at = now
        try:
            self._brake_poll()
        except Exception:  # noqa: BLE001 - el freno nunca tumba el gate
            self.counts["errors"] += 1

    def _thaw_asked(self, brake) -> None:
        """Las peticiones de soltar: fuera del freno, sin retener y reanudado; después se confirman."""
        from arx.modules import kbrake, resumeguard
        still = getattr(self, "still", None)
        done = getattr(self, "_thaw_done", set())
        self._thaw_done = done
        reqs = kbrake.pending_thaws(done)
        for e in reqs:
            pid = e.get("pid")
            # el mismo proceso de la petición (por su nacimiento): uno nuevo con el mismo pid no se suelta por error
            if isinstance(pid, int) and (e.get("start") is None or _start_of(pid) == e.get("start")):
                if brake is not None:
                    brake.thaw(pid)
                getattr(self, "gate_stopped", set()).discard(pid)
                if still is not None:
                    resumeguard.thaw(still, pid, e.get("start"), e.get("at"))
            done.add(e["id"])
        if reqs:
            kbrake.ack([e["id"] for e in reqs])
            live = {e.get("id") for e in kbrake.pending_thaws(set())}
            done.intersection_update(live)   # lo que ya no está en el fichero no hace falta recordarlo

    def _brake_poll(self) -> None:
        from arx.modules import bpflsm
        brake = self.brake
        if brake is None:
            return
        self._thaw_asked(brake)
        brake.refresh(lambda pid, start: os.path.exists(f"/proc/{pid}") and
                      (start is None or _start_of(pid) == start))
        roots = {p for p, r in brake.frozen.items() if not r.get("root")}
        if roots:   # los nietos nacidos DESPUÉS del freno (el núcleo ya frena a los hijos directos nacidos después)
            parents = {}
            for pid in _descendants(roots):
                pp = _ppid(pid)
                root = pp if pp in roots else brake.frozen.get(pp, {}).get("root") or parents.get(pp)
                parents[pid] = root
                since = (brake.frozen.get(root) or {}).get("since")
                if pid not in brake.frozen and root and since and _born_after(pid, since):
                    brake.freeze(pid, _start_of(pid), root=root)
        for pid in list(brake.frozen):   # la contención lo movió a su scope: lo que lance nace ahí
            cg = (who(pid) or {}).get("cgroup") or ""
            if _CONFINE_CG.search(cg):
                brake.follow(pid, bpflsm.cgroup_id(cg) or 0, cg, uid=_real_uid(pid))
        stopped = getattr(self, "gate_stopped", set())
        stopped.intersection_update(brake.frozen)
        hits = brake.denied()
        if not hits:
            return
        n = sum(hits.values())
        self.brake_denied += n
        self.counts["brake_denied"] += n
        # aviso solo si quien chocó es un proceso que el gate paró y ya no está parado: alguien lo reanudó (no los
        # hilos que tenían una escritura en vuelo, ni sus descendientes, ni otros procesos de un cgroup frenado)
        resumed = sorted(p for p in hits if p in stopped and _proc_state(p) not in ("T", "t"))
        if resumed:
            self.queue.append({"at": time.time(), "action": "brake_denied", "n": sum(hits[p] for p in resumed),
                               "frozen": resumed[:16]})
            self.written.set()

    def handle_canary(self, efd: int, pid: int) -> None:
        """Una apertura de un cebo: con intención de escribir, se niega y el proceso se para AHORA (antes de que la
        llamada vuelva); para leer, se permite y se anota. El propio Arx (el vigía mira la cabecera de lo que se
        escribió) pasa sin más.

        Si la intención no se puede leer de la llamada en curso, parar y mirar: SIGSTOP, se permite la apertura (el
        proceso se para al volver de ella, antes de su siguiente instrucción) y se mira el modo del descriptor que
        obtuvo. Para escribir: sigue parado sin haber escrito un byte. Para leer: SIGCONT. Si tampoco así se sabe, como si
        fuera para escribir: sigue parado, y el aviso lo dice. Un hilo del núcleo (el servidor NFS o SMB del núcleo) no se
        puede parar: se permite. Un error de Arx, también."""
        from arx.modules import opener
        self.pending_since = time.monotonic()
        intent, stopped, rec, responded, how, watched = "unknown", False, None, False, "syscall", False
        try:
            w = who(pid) if pid != os.getpid() else None
            tampered = _bait_tampered(efd, pid) if w is not None else None
            ours = _arx_proc(pid, w.get("cgroup")) if w is not None and not tampered else None
            if tampered:   # enlazado, con otros permisos, o lo abre quien no es su dueño: una trampa, no un cifrador
                rec = {"at": time.time(), "action": "bait", "intent": "tampered", "why": tampered, "pid": pid,
                       "path": _path_anyhow(efd), "who": w, "stopped": False, "start": _start_of(pid)}
            elif w is not None and ours != "arx":
                intent = open_intent(pid)
                if ours == "maybe":
                    pass
                elif intent == "write":
                    stopped = self._halt(pid)
                elif intent == "unknown" and not _kernel_thread(pid) and self._halt(pid):
                    how, born = "fdinfo", _start_of(pid)
                    what, size = opener.place(efd), _size(efd)
                    until = time.monotonic() + opener.ALL_S
                    before = opener.already(pid, what, until=until)
                    self._respond(efd, True)
                    responded = True
                    intent = fd_intent(pid, what, before, until=until)
                    if intent == "read" and _size(efd) < size:   # abierto para leer, y vaciado al abrirlo
                        intent = "write"
                    if intent == "unknown" and born is not None and _start_of(pid) == born:
                        intent, how = "write", "unsure"
                    if intent == "write":
                        stopped = True
                    else:
                        self._unhalt(pid)
                rec = {"at": time.time(), "action": "bait", "intent": intent, "pid": pid, "path": _path_anyhow(efd),
                       "who": w, "stopped": stopped, "start": _start_of(pid), "how": how}
                try:
                    rec["exe"] = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    pass
                if intent != "write":     # antes de contestar: lo siguiente que abra en su carpeta ya se ve
                    watched = self._watch(rec)
        except Exception as e:  # noqa: BLE001 - no se para a nadie por un error de aquí; la intención ya sabida vale
            vitals.swallowed("gate.Gate.handle_canary", e)
            self.counts["errors"] += 1
            if responded and not stopped:
                self._unhalt(pid)
            rec = {**self._seen(efd, pid, e, "open"), "action": "bait", "intent": intent, "stopped": stopped, "how": how}
        finally:
            if not responded:   # en solo observación se anota y se permite: nada automático
                self._respond(efd, intent != "write" or self.observing())
            self.pending_since = 0.0
        self.counts["bait"] += 1
        cg_rec = (rec or {}).get("who", {}).get("cgroup") or "" if rec else ""
        if rec is not None and rec["intent"] == "write" and stopped and (_SESSION_CG.search(cg_rec) or
                                                                          _CONFINE_CG.search(cg_rec)):
            # ya contestado: en una sesión (nunca un servicio: el maestro de smbd o de gunicorn pararía a todos), el que
            # lo lanzó (si no es una shell ni sshd) también se para y frena, y los otros hijos que ya tenía, uno a uno:
            # un cifrador con un proceso por fichero, o con varios trabajadores, no sigue (lab de ransomware)
            try:
                with open(f"/proc/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
                    uids = next((line.split()[1:5] for line in f if line.startswith("Uid:")), [])
                parent = self._stop_spawner(pid, uids, cg_rec, skip_shells=True)
                if parent:
                    rec["parent"] = parent
                    self._brake_siblings(parent["pid"], pid, uids[:1], cg_rec)
            except Exception:  # noqa: BLE001
                self.counts["errors"] += 1
        if rec is not None:
            if rec["intent"] not in ("write", "tampered") and not watched:   # lo que no se pudo antes
                self._watch(rec)
            self.queue.append(rec)
            self.written.set()

    def _watch(self, rec: dict) -> bool:
        """watch_reader, sin que un fallo suyo cambie lo que se contesta o se apunta."""
        try:
            self.watch_reader(rec["pid"], rec["start"], rec["path"])
            return True
        except Exception:  # noqa: BLE001
            self.counts["errors"] += 1
            return False

    def watch_reader(self, pid: int, start, path: str, now: float | None = None) -> None:
        """Quien leyó un cebo (una copia, un grep… o un cifrador que lee y escribe «.locked» al lado): su carpeta se
        vigila 10 minutos, y su primera escritura cifrada ahí lo para en el acto (bait_write). Nada que vigilar fuera
        de eso: el resto del disco no paga nada."""
        if getattr(self, "bait_fd", -1) < 0 or not path.startswith("/"):
            return
        now = time.monotonic() if now is None else now
        d = os.path.dirname(path)
        r = self.readers.get(pid)
        if r is None or r.get("start") != start:
            if len(self.readers) >= BAIT_READERS_MAX:
                self.readers.pop(min(self.readers, key=lambda k: self.readers[k]["at"]), None)
            r = self.readers[pid] = {"start": start, "dirs": set(), "at": now}
        r["dirs"].add(d)
        r["at"] = now
        if self.first is not None:
            self.first.reader(pid, start, d)
        if d not in self.bait_dirs:
            ctypes.set_errno(0)
            if self.libc.fanotify_mark(self.bait_fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR,
                                       FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD, AT_FDCWD, os.fsencode(d)) != 0:
                self.counts["bait_mark_failed"] += 1
                return
        self.bait_dirs[d] = now

    def bait_write(self, efd: int, pid: int) -> None:
        """Una escritura en la carpeta de un cebo leído. Si la hizo quien lo leyó y es un documento destruido o algo
        cifrado: SIGSTOP ya (lo demás lo hace el guardián con el registro). Se lee del descriptor del evento: el mismo
        fichero, sin carreras de nombre."""
        r = self.readers.get(pid)
        if r is None:
            return
        try:
            path = _fd_path(efd)
        except OSError:
            return
        if os.path.dirname(path) not in r["dirs"] or _start_of(pid) != r.get("start"):
            return
        from arx.modules import ransomware
        try:
            data = os.pread(efd, ransomware.SAMPLE_BYTES, 0)
        except OSError:
            return
        if not ransomware.scrambled(path, data):
            return
        stopped = self._halt(pid, r.get("start"))
        self.readers.pop(pid, None)
        w = who(pid)
        rec = {"at": time.time(), "action": "bait", "intent": "encrypt", "pid": pid, "path": path,
               "bait_dirs": sorted(r["dirs"])[:5], "who": w, "stopped": stopped, "start": r.get("start")}
        try:
            rec["exe"] = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            pass
        self.counts["bait_encrypt"] += 1
        self.queue.append(rec)
        self.written.set()

    def mark_data(self, cfg: dict | None = None) -> int:
        """rc8: FAN_CLOSE_WRITE en los sistemas de ficheros de datos, en el grupo de notificación del gate. El camino
        rápido del vigía de ransomware: un proceso aparte, sin el barrido ni los demás hilos del guardián, para en
        el acto al que destruye documentos (en XFS y btrfs el cebo no puede ir el primero de la carpeta)."""
        if self.bait_fd < 0:
            return 0
        from arx.modules import ransomware
        try:
            roots = ransomware.data_roots(cfg if cfg is not None else self.cfg)
            wanted = ransomware.watch_mounts(roots)
            if self.first is not None:
                self.first.roots = roots
            if self.burst is not None:
                self.burst.set_roots(roots)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("gate.Gate.mark_data", _err)
            return 0
        marked = []
        for m in wanted:   # también los de antes: a un disco que se desmontó y volvió, el núcleo le quitó la marca
            with self._each(m):
                self._step(m)
                if self.libc.fanotify_mark(self.bait_fd, FAN_MARK_FILESYSTEM_ADD, FAN_CLOSE_WRITE, AT_FDCWD,
                                           os.fsencode(m)) == 0:
                    marked.append(m)
        self.data_marks = marked
        return len(marked)

    def data_write(self, efd: int, pid: int, now: float | None = None) -> None:
        """Un fichero de datos cerrado tras escribir. Solo lo que promete un formato se mira (1 KB del descriptor del
        evento); el segundo documento destruido por el mismo proceso en 10 s lo para, con lo barato de la atribución:
        nunca Arx ni un demonio protegido, y solo si es dueño de lo que destruyó (un descriptor pasado a journald
        sale como suyo)."""
        if pid in self.stopped_pids or pid == os.getpid():
            return
        try:
            path = _fd_path(efd)
        except OSError:
            return
        burst = getattr(self, "burst", None)
        if burst is not None and burst.hot():
            with contextlib.suppress(OSError):
                burst.jobs.wrote(efd, path, pid)
        from arx.modules import ransomware
        if ransomware._promised_ext(path) not in ransomware.EXT_MAGIC:
            return
        try:
            head = os.pread(efd, ransomware.HEAD_BYTES, 0)
            owner = os.fstat(efd).st_uid
        except OSError:
            return
        if ransomware.destroyed_head(path, head) is not True:
            return
        now = time.monotonic() if now is None else now
        w = who(pid)
        cg = w.get("cgroup") or ""
        ours = _arx_proc(pid, cg)
        if ours == "arx":
            return
        # por proceso y por grupo de control: un cifrador que lanza un proceso por fichero (cada uno destruye uno)
        # suma en su sesión o su servicio
        hit_q: list = []
        for key in (pid, f"cg:{cg}" if cg else None):
            if key is None:
                continue
            q = [(t, p, k) for t, p, k in self.destroyed.get(key, []) if now - t <= DESTROYED_WINDOW_S]
            if path not in {p for _t, p, _k in q}:
                q.append((now, path, pid))
            self.destroyed[key] = q[-16:]
            if len(q) >= DESTROYED_MIN and not hit_q:
                hit_q = q
        if len(self.destroyed) > 1024:
            for k in sorted(self.destroyed, key=lambda k: self.destroyed[k][-1][0])[:256]:
                self.destroyed.pop(k, None)
        if not hit_q:
            if self.first is not None:      # con otro se le para: desde ya, lo que abra se guarda antes
                self.first.destroyer(pid, _start_of(pid), path)
            return
        self._destroyer_found(pid, path, hit_q, w, owner, ours)

    def _rush_found(self, pid: int, paths: list[tuple[str, int]], text: bool) -> None:
        """rushguard: lo que ese proceso (o los que lanza su mismo padre: cada ruta va con su pid) destruyó, visto mientras
        espera. Con `text`, textos que ahora parecen cifrados, comparados con lo que se guardó de ellos justo antes."""
        if getattr(paths, "rest", False):
            self._rush_told({"pid": pid, "path": paths[-1][0] if paths else None, "more": True}, paths)
            return
        if pid in self.stopped_pids or pid == os.getpid():
            return
        by = _launcher(pid, paths)                 # antes que nada: el que borra uno dura muy poco
        w = who(pid)
        ours = _arx_proc(pid, w.get("cgroup") or "")
        if ours == "arx":
            return
        path, owner = paths[-1][0], None
        for p in [*(p for p, _k in reversed(paths)), os.path.dirname(path)]:     # con otro nombre ya: de quien es su carpeta
            with contextlib.suppress(OSError):
                owner = os.stat(p, follow_symlinks=False).st_uid
                break
        q = [(0.0, p, k) for p, k in paths]
        typed = text and w.get("kind") == "session"
        jobs, files = getattr(getattr(self, "burst", None), "jobs", None), getattr(paths, "files", [])
        jobs = jobs if jobs is not None and jobs.doubt(files, pid) else None
        if (typed or jobs) and self._rush_asked(pid, path, q, w, owner, ours, text, typed, jobs, paths, by):
            return
        self._destroyer_found(pid, path, q, w, owner, ours, text=text, lost=paths, by=by)

    def _rush_told(self, e: dict, paths) -> None:
        self.queue.append({"at": time.time(), "action": "bait", "intent": "destroy", "stopped": False, "who": {},
                           "paths": [p for p, _k in paths], **_job(paths), **e})
        self.written.set()

    def _rush_asked(self, pid: int, path: str, q: list, w: dict, owner: int | None, ours, text: bool = True, typed: bool = True,
                    jobs=None, paths=(), by: dict | None = None) -> bool:
        """Puede ser alguien cifrando lo suyo con un programa del sistema: una orden escrita en una sesión (`typed`), o un trabajo
        del que está guardado todo (`jobs`, rushjob). ¿Lo es? Se pregunta aparte, que el gestor de paquetes tarda, y mientras lo
        que toque se sigue guardando. Si lo es, no se para y se dice (de un trabajo, una vez); si no, o si no se sabe, como a
        cualquiera, aunque quien borró este ya haya acabado y quede quien lo lanza. False: no se pudo ni preguntar."""
        start = _start_of(pid)
        if start is None and jobs is None:
            return False

        def ask():
            own, how, exe = False, "", None
            try:
                own = typed and start is not None and by_hand(pid)
            except Exception as _err:  # noqa: BLE001 - sin respuesta: como a cualquiera
                vitals.swallowed("gate.Gate._rush_asked.ask", _err)
            try:
                if jobs is not None and not own:
                    how, exe = jobs.settled(paths.files, [pid, *([by["pid"]] if by else [])])
            except Exception as _err:  # noqa: BLE001 - lo mismo
                vitals.swallowed("gate.Gate._rush_asked.ask", _err)
            if how == "saved":
                self._rush_saved(pid, path, w, owner, exe, paths)
            elif how == "unknown":                          # no se perdió nada, y nadie sigue
                if self._told_already(paths):
                    self._rush_told({"pid": pid, "path": path, "more": True}, paths)
                else:
                    self._destroyer_gone(pid, path, q, w, owner, text, lost=paths, unsure="writer")
            else:
                self._destroyer_found(pid, path, q, w, owner, ours, text=text, own=own, lost=paths, by=by, start=start or -1)
        try:
            threading.Thread(target=ask, name="arx-gate-burst-who", daemon=True).start()
        except RuntimeError:
            return False
        return True

    def _rush_saved(self, pid: int, path: str, w: dict, owner: int | None, exe: str | None, paths) -> None:
        more = {"more": True} if self._told_already(paths) else {}
        self._rush_told({"pid": pid, "path": path, "saved": True, "exe": exe, "who": w, "owner": owner, **more}, paths)

    def _told_already(self, paths) -> bool:
        """¿Se dijo ya algo de este trabajo, sin parar a nadie? Y queda apuntado."""
        now = time.monotonic()
        jobs = self.saved_jobs = {k: t for k, t in getattr(self, "saved_jobs", {}).items() if now - t < SAVED_JOB_S}
        before, jobs[paths.job] = paths.job in jobs, now
        return before

    def _destroyer_gone(self, pid: int, path: str, q: list, w: dict, owner: int | None, text: bool = False,
                        own: bool = False, lost=(), parent: dict | None = None, unsure: str | None = None) -> None:
        """Acabó antes de poder mirarlo: no hay a quién parar, salvo a quien lo lanzó (`parent`, ya parado). Se dice. `unsure`: no
        es que acabara, es que no se supo de quién eran los ficheros («owner») o quién los escribe («writer»)."""
        self.destroyed.pop(pid, None)
        self.destroyed.pop(f"cg:{w.get('cgroup') or ''}", None)
        self.queue.append({"at": time.time(), "action": "bait", "intent": "destroy", "pid": pid, "path": path, "who": w, "owner": owner,
                           "paths": [p for _t, p, _k in q], **_job(lost),
                           **({**parent, "stopped": True} if parent else {"gone": True, "stopped": False}),
                           **({"unsure": unsure} if unsure and not parent else {}),
                           **({"text": True} if text else {}), **({"own": True} if own else {})})
        self.written.set()

    def _destroyer_found(self, pid: int, path: str, q: list, w: dict, owner: int | None, ours, text: bool = False,
                         own: bool = False, lost=(), by: dict | None = None, start: int | None = None) -> None:
        """`by`: quién lo lanzó (_launcher), que sigue ahí aunque `pid` ya no. `start`: el arranque que se le vio a `pid`."""
        cg = w.get("cgroup") or ""
        many = ours != "maybe" and not own and len({k for _t, _p, k in q}) > 1

        def gone(unsure=None):
            parent = self._stop_spawner(pid, by["uids"], cg, by=by) if by and many and by["uids"][:1] == [str(owner)] else None
            self._destroyer_gone(pid, path, q, w, owner, text, own, lost, parent, unsure)
        now = _start_of(pid)     # antes que su programa: lo que se para después es este proceso (03-H15)
        if start is not None and now != start:
            return gone()
        start = now
        try:
            exe_link = os.readlink(f"/proc/{pid}/exe")
            exe = exe_link.removesuffix(" (deleted)")
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
                uids = next((line.split()[1:5] for line in f if line.startswith("Uid:")), [])
        except OSError:
            if start is None or _start_of(pid) is None or _ended(pid):
                gone()
            return
        # fusión con contención-acciones: la identidad del proceso (procid, con el readlink sin quitar « (deleted)»),
        # no su nombre; y de acciones, el arranque leído antes (start is None: se fue o se reutilizó el pid)
        if start is None or owner is None:      # sin dueño que leer (tampoco el de la carpeta), no se sabe si era suyo: se dice
            return gone(None if start is None else "owner")
        if _protected(exe_link, pid) or str(owner) not in uids:
            return
        stopped = self._halt(pid, start) if ours != "maybe" and not own else False     # un servicio de Arx, comprobándose: se avisa
        if stopped:
            self.stopped_pids.add(pid)
        parent = self._stop_spawner(pid, uids, cg, **({"by": by} if by else {})) if many else None
        self.destroyed.pop(pid, None)
        self.destroyed.pop(f"cg:{cg}", None)
        self.counts["destroyed_stop"] += not own
        rec = {"at": time.time(), "action": "bait", "intent": "destroy", "pid": pid,
               "path": path, "paths": [p for _t, p, _k in q], "who": w, "stopped": stopped,
               "start": _start_of(pid), "exe": exe, **_job(lost)}
        if text:
            rec["text"] = True
        if own:
            rec["own"] = True
        if parent:
            rec["parent"] = parent
        self.queue.append(rec)
        self.written.set()

    def _stop_spawner(self, pid: int, uids: list[str], cg: str, skip_shells: bool = False, by: dict | None = None) -> dict | None:
        """Varios procesos de la misma sesión destruyendo un documento cada uno: el que los lanza es el cifrador. Se
        para si es del mismo usuario, está en el mismo grupo de control y no es Arx, init ni un demonio protegido.
        `skip_shells`: tampoco una shell ni sshd (el lanzador de quien abrió un cebo: la sesión de la persona sigue).
        `by`: quién lo lanzó, si se miró antes de que `pid` acabara (_launcher)."""
        try:
            if by is None:
                with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
                    ppid = int(f.read().rsplit(")", 1)[1].split()[1])
            elif _start_of(ppid := by["pid"]) != by["start"]:
                return None
            pexe_link = os.readlink(f"/proc/{ppid}/exe")
            pexe = pexe_link.removesuffix(" (deleted)")
            with open(f"/proc/{ppid}/status", encoding="ascii", errors="replace", newline="\n") as f:
                puids = next((line.split()[1:5] for line in f if line.startswith("Uid:")), [])
        except (OSError, ValueError, IndexError):
            return None
        if ppid <= 1 or ppid == os.getpid() or _protected(pexe_link, ppid) or puids[:1] != uids[:1] \
                or (who(ppid).get("cgroup") or "") != cg:
            return None
        if skip_shells:
            from arx.modules import kbrake
            if _comm(ppid) in kbrake.NOT_ANCHORS or os.path.basename(pexe) in kbrake.NOT_ANCHORS:
                return None
        if not self._halt(ppid):
            return None
        self.stopped_pids.add(ppid)
        return {"pid": ppid, "exe": pexe, "start": _start_of(ppid)}

    def _marked_dirs(self) -> list[str]:
        """Donde este grupo ya tiene marcas de carpeta (zonas, scripts de servicios): firstcopy no pone ni quita ninguna."""
        return [*getattr(self, "tops", ()), *getattr(self.authorship, "marked", ())]

    def expire_readers(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        self.stopped_pids = {p for p in getattr(self, "stopped_pids", set()) if os.path.exists(f"/proc/{p}")}
        for pid in [p for p, r in self.readers.items() if now - r["at"] > BAIT_WATCH_S]:
            self.readers.pop(pid, None)
        live = {d for r in self.readers.values() for d in r["dirs"]}
        for d in [d for d in self.bait_dirs if d not in live]:
            self.bait_dirs.pop(d, None)
            with self._each(d):
                self.libc.fanotify_mark(self.bait_fd, FAN_MARK_REMOVE | FAN_MARK_ONLYDIR,
                                        FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD, AT_FDCWD, os.fsencode(d))

    def handle_file(self, efd: int, pid: int) -> None:
        """Una apertura sensible, o una en las carpetas de los scripts de los servicios con una ventana de cuenta
        abierta (B101, opwrites): identidad y permitir, siempre. Nunca se deniega una apertura."""
        self.pending_since = time.monotonic()
        rec = seen = None
        try:
            sensitive = True
            tracker = self.authorship
            if tracker is not None and tracker.recent():
                st = os.fstat(efd)
                if tracker.active():
                    try:
                        tracker.on_open(efd, pid, st=st)
                    except Exception as _err:  # noqa: BLE001 - anotar nunca retiene ni deniega la apertura
                        vitals.swallowed("gate.Gate.handle_file", _err)
                # con las carpetas de los scripts marcadas (o recién desmarcadas), solo lo sensible se anota
                sensitive = (st.st_dev, st.st_ino) in self.sensitive
            elif self.first is not None and self.first.lately():
                st = os.fstat(efd)
                sensitive = (st.st_dev, st.st_ino) in self.sensitive
            path = _path_anyhow(efd) if sensitive else ""
            if sensitive and pid != os.getpid():
                rec = file_identity(pid, self.root)
            if rec is not None:
                rec.update(file=path, at=time.time())
        except Exception as e:  # noqa: BLE001 - se permite igual, y queda registrado quién y qué
            vitals.swallowed("gate.Gate.handle_file", e)
            rec, seen = None, None if _gone(pid) else self._seen(efd, pid, e, "open")
        finally:
            self._respond(efd, True)
            self.pending_since = 0.0
        self.counts["files"] += 1
        if rec is not None:
            self.files.append(rec)
            self.written.set()
        elif seen is not None:
            self.counts["errors"] += 1
            self.queue.append(seen)
            self.written.set()

    def _script_closed(self, efd: int, pid: int, mask: int = FAN_CLOSE_WRITE) -> None:
        """B101: un script de servicio escrito o cerrado tras escribir (una notificación: nadie espera respuesta). Lo que
        lee corre en el hilo que contesta los permisos: el vigía lo mira como a cualquier decisión."""
        if self.authorship is None:
            return
        self.pending_since = time.monotonic()
        try:
            self.authorship.on_close(efd, pid, mask=mask)
        except Exception as _err:  # noqa: BLE001 - un evento raro no para el gate
            vitals.swallowed("gate.Gate._script_closed", _err)
            self.counts["errors"] += 1
        finally:
            self.pending_since = 0.0

    def _is_canary(self, efd: int) -> bool:
        try:
            st = os.fstat(efd)
        except OSError:
            return False
        key = (st.st_dev, st.st_ino)
        if key not in self.canaries:
            return False
        was = self.canary_handles.get(key)      # con su carpeta marcada llega también el que heredó el inodo del cebo borrado
        return was is None or _file_handle(self.libc, efd) in (was, None)

    def mark_zones(self, tree: bool = True) -> int:
        """Marca lo que falte. Nada de esto toca a lo del sistema. Sin el bloqueo previo activado, ninguna zona. Sin `tree`,
        solo los tmpfs, que es inmediato; las carpetas y los contenedores, si alguna de las de arriba dejó de ser la de antes."""
        if self.mode == "off":
            return 0
        n = 0
        tmpfs = tmpfs_zones()
        for z in tmpfs:
            with self._each(z["path"]):
                n += self._mark_fs(z, ("fs", z["devno"]))
        before, self.tops = self.tops, list(dict.fromkeys(root_dirs(tmpfs) + settings(self.cfg)["dirs"]))
        if not tree and self.tops == before:
            return n
        n += self._walk_dirs()
        for z in container_zones(self.policy.immutable):
            with self._each(z["path"]):
                n += self._mark_fs(z, ("fs", f"ctr:{z['container']}"))
        return n

    def _mark_fs(self, z: dict, key: tuple) -> bool:
        """El sistema de ficheros de una zona, entero, por la carpeta donde está montado (o la raíz de su contenedor),
        abierta: si a esa ruta ya se llega por otro sitio, o es otro que el de la tabla de montajes (`devno`), no se marca.
        El de antes, también: si se desmontó y volvió (un contenedor reiniciado, otro tmpfs), el núcleo le quitó la marca."""
        self._beat(z["path"])
        try:
            fd = zonewalk.open_root(z["pid"]) if "pid" in z else zonewalk.open_top(z["path"])
        except (FileNotFoundError, ProcessLookupError):
            return False
        try:
            if "pid" in z and not self._its_own_root(z, fd):
                return False
            dev = os.fstat(fd).st_dev
            if z.get("devno") and z["devno"] != f"{os.major(dev)}:{os.minor(dev)}":
                return False
            if not self._mark(FAN_MARK_FILESYSTEM, FAN_OPEN_EXEC_PERM, z["path"], fd):
                return False
        finally:
            os.close(fd)
        new = key not in self.marked or dev not in self.zones
        self.marked.add(key)
        self.zones = {**self.zones, dev: {**z, "dev": dev}}   # entera: el bucle la lee desde otro hilo
        return new

    def _its_own_root(self, z: dict, fd: int) -> bool:
        """¿Es la carpeta abierta en `fd` la raíz de ese contenedor? Su proceso puede haber terminado y su número ser ya de
        otro, o estar aún entrando (en su cgroup y todavía con la raíz del servidor): el repaso siguiente lo vuelve a mirar.
        Sin capas propias no hay nada que distinguir en él, y su disco es el del servidor."""
        from arx.modules import containers
        box = containers.identify(_read(f"/proc/{z['pid']}/cgroup") or "")
        st, host = os.fstat(fd), os.stat("/")
        if not box or box["id"] != z["container"] or (st.st_dev, st.st_ino) == (host.st_dev, host.st_ino):
            return False
        if not z.get("upper"):
            self._not_marked(z["name"], tr("it has no layers of its own: its files are on the server's disk"))
            return False
        if st.st_dev == host.st_dev:
            self._not_marked(z["name"], tr("its root is a folder of the server's disk"))
            return False
        return True

    def _top_key(self, top: str) -> tuple[int, tuple | str, BaseException | None]:
        """(la carpeta que hay hoy en la ruta de esa raíz, abierta, o -1; su clave en el núcleo, o por qué no la tiene;
        el error)."""
        from arx.modules import bpflsm
        self._beat(top)
        try:
            fd = zonewalk.open_top(top)
        except (OSError, _Foreign) as err:
            return -1, os.strerror(err.errno) if isinstance(err, FileNotFoundError) else _what_failed(err), err
        return fd, bpflsm.root_key(fd), None

    def _open_tops(self) -> dict[str, int]:
        """Las raíces, abiertas otra vez en cada repaso: la carpeta que hay hoy en cada ruta. De ahí se recorren, por ahí
        se abren las suyas por su handle, y de ahí sale su clave para el núcleo (`top_ids`)."""
        fds, ids, real = {}, {}, []
        try:
            for top in self.tops:
                fd, ids[top], err = self._top_key(top)
                if fd >= 0:
                    fds[top] = fd
                    try:
                        real.append(_fd_path(fd))
                    except OSError:
                        real.append(top)
                elif isinstance(err, _Foreign):
                    self._served(top, err)
                elif not isinstance(err, FileNotFoundError):
                    self._not_marked(top, _what_failed(err))
            self._beat(None)      # si otro hilo siguió por este, las de ahora son las suyas
        except BaseException:
            for fd in fds.values():
                os.close(fd)
            raise
        old, self.top_fds, self.top_ids, self.top_paths = self.top_fds, fds, ids, real
        for fd in old.values():
            with contextlib.suppress(OSError):
                os.close(fd)
        return fds

    def look_at_tops(self) -> None:
        """¿Hay hoy otra carpeta en la ruta de una raíz (se borró y se volvió a hacer)? Entonces, el repaso ya."""
        for top in self.tops:
            fd, key, _err = self._top_key(top)
            if fd >= 0:
                os.close(fd)
            if key != self.top_ids.get(top):
                self.rewalk_due = True

    def dir_cap(self) -> int:
        return MAX_DIR_MARKS_UNLIMITED if getattr(self, "unlimited", False) else MAX_DIR_MARKS

    def _walk_dirs(self) -> int:
        """Marca cada directorio de /tmp y /var/tmp (de la raíz) y de los que añadiste, por su descriptor (zonewalk), por
        anchura y por turnos entre raíces. Volver a marcar es idempotente en el kernel, y una marca de un directorio
        borrado la quita el kernel: se repasa entero cada vez (un inodo reutilizado nunca queda sin marca por creerlo ya
        marcado). Lo marcado antes que ya no cuelga de una raíz (movido fuera) se desmarca, por su handle. Pasado el tope,
        lo que queda sin marca se dice (aviso alto) con la cuenta que más directorios tiene."""
        n, cap = 0, self.dir_cap()
        walk = zonewalk.Walk(self._open_tops(), cap, 2 * cap, self._beat)
        seen: dict[bytes, str] = {}
        for d in walk:
            with self._each(d.path):
                if not self._mark_dir(d, seen):
                    continue
                if d.key[0] not in self.zones:
                    self.zones = {**self.zones, d.key[0]: {"kind": "dir", "name": d.top, "path": d.path}}
                n += 1
        self._beat(None)   # nada de lo visto vale si otro hilo siguió por este
        for path, err in walk.lost:
            if isinstance(err, _Foreign):
                self._served(path, err)
        for h in [h for h in self.dir_handles if h not in seen]:
            if self._still_inside(h):   # marcada al nacer, o cambiada de sitio dentro de las raíces: se queda
                seen[h] = "+"
                n += 1
            else:   # ya no cuelga de una raíz
                self._unmark_handle(h)
            self._beat(None)
        self.dirs_unread = {"n": len(walk.lost), "first": _short(walk.lost[0][0]),
                            "why": _what_failed(walk.lost[0][1])} if walk.lost else None
        self.dir_handles = seen
        self.dir_marks = n
        self.last_walk = time.monotonic()
        self.rewalk_due = walk.moved
        self._dirs_capped(walk.seen if walk.total > cap else 0, cap, walk.owners)
        return n

    def _mark_dir(self, d, seen: dict) -> bool:
        """La marca de una carpeta abierta, y la de saber qué carpetas nuevas aparecen en ella."""
        if not self._mark(0, FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD, d.path, d.fd):
            return False
        if self.dirwatch_fd >= 0:
            self.libc.fanotify_mark(self.dirwatch_fd, FAN_MARK_ADD, NEW_DIRS, d.fd, None)
        h = self._handle(d.fd, b"", AT_EMPTY_PATH)
        if h:
            seen[h] = d.path
        return True

    def _still_inside(self, h: bytes) -> bool:
        """¿Sigue bajo una raíz esa carpeta marcada? La que está tan honda que su ruta no cabe en una lectura, sí."""
        fd = self._open_handle(h)
        if fd < 0:
            return False
        try:
            path = _fd_path(fd)
        except OSError:
            return True
        finally:
            os.close(fd)
        return any(path == t or path.startswith(t.rstrip("/") + "/") for t in self.top_paths)

    def _dirs_capped(self, total: int, cap: int, owners) -> None:
        if total <= cap:
            self.dirs_capped = None
            return
        uid, many = owners.most_common(1)[0] if owners else (None, 0)
        self.dirs_capped = {"cap": cap, "seen": total, "uid": uid, "n": many}
        now = time.time()
        if not 0 <= now - getattr(self, "dirs_capped_at", 0.0) < DIRS_CAPPED_EVERY_S:
            self.dirs_capped_at = now
            self.queue.append({"at": now, "action": "dirs_capped", **self.dirs_capped, "user": _uid_name(uid),
                               "tops": list(self.tops)})

    # los directorios por su handle (name_to_handle_at / open_by_handle_at): marcar uno nuevo y desmarcar lo que sale
    def _handle(self, dirfd: int, path: bytes, flags: int) -> bytes | None:
        fh = _FileHandle()
        fh.handle_bytes = MAX_HANDLE_SZ
        mid = ctypes.c_int(0)
        fn = getattr(self.libc, "name_to_handle_at", None)
        if fn is None or fn(dirfd, path, ctypes.byref(fh), ctypes.byref(mid), flags) != 0:
            return None
        return struct.pack("<i", fh.handle_type) + bytes(fh.f_handle[:fh.handle_bytes])

    def _open_handle(self, h: bytes) -> int:
        """Un descriptor del directorio de ese handle (O_DIRECTORY), por el sistema de ficheros de alguna raíz; -1."""
        fn = getattr(self.libc, "open_by_handle_at", None)
        if fn is None or len(h) < 4:
            return -1
        fh = _FileHandle()
        fh.handle_type = struct.unpack_from("<i", h)[0]
        body = h[4:4 + MAX_HANDLE_SZ]
        fh.handle_bytes = len(body)
        ctypes.memmove(fh.f_handle, body, len(body))
        for tfd in self.top_fds.values():   # (no O_PATH: el núcleo no los acepta aquí)
            fd = fn(tfd, ctypes.byref(fh), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
            if fd >= 0:
                return fd
        return -1

    def _unmark_handle(self, h: bytes) -> None:
        fd = self._open_handle(h)
        if fd < 0:
            return   # ya no existe (el núcleo quitó su marca)
        try:
            self.libc.fanotify_mark(self.fd, FAN_MARK_REMOVE, FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD, fd, None)
            if self.dirwatch_fd >= 0:
                self.libc.fanotify_mark(self.dirwatch_fd, FAN_MARK_REMOVE, NEW_DIRS, fd, None)
            self.counts["dirs_unmarked"] += 1
        finally:
            os.close(fd)

    def mark_new_dirs(self, data: bytes) -> bool:
        """Los directorios nuevos de los eventos de dirwatch (FAN_REPORT_DFID_NAME): cada uno y lo que ya tenga dentro,
        marcados en cuanto llega su evento, sin esperar al repaso. False si hay que repasar todo (una cola desbordada, un
        evento que no se entiende, el tope)."""
        ok = True
        for parent, name in _dfid_names(data):
            if parent is None:
                ok = False
                continue
            pfd = self._open_handle(parent)
            if pfd < 0:
                ok = False
                continue
            try:
                fd, _st = zonewalk.enter(name, pfd)
            except OSError as err:   # ya no está, o no es un directorio
                ok = ok and err.errno in zonewalk.GONE
                continue
            except _Foreign as err:
                self._served(name, err)
                continue
            finally:
                os.close(pfd)
            done = False
            try:
                with self._each(name):
                    done = self._mark_tree(name, fd)
            finally:
                os.close(fd)
            ok = done and ok
        return ok

    def _served(self, path: str, err: BaseException) -> None:
        self.counts["foreign_mounts"] += 1
        self._not_marked(path, _what_failed(err))

    def _mark_tree(self, name: str, fd: int) -> bool:
        """Marca la carpeta abierta en fd y lo que tenga dentro (mkdir -p deja hijos antes de que su padre tenga marca).
        False si hay que repasar: el tope, algo que no se pudo mirar o que cambió de sitio entre medias."""
        room = self.dir_cap() - self.dir_marks
        if room <= 0:
            return False
        walk, all_of_it = zonewalk.Walk({name: fd}, room, room + 1, self._beat), True
        for d in walk:
            if self._mark_dir(d, self.dir_handles):
                self.dir_marks += 1
                self.counts["dirs_marked_new"] += 1
            else:
                all_of_it = False
        return all_of_it and not walk.moved and not walk.lost and walk.total <= room

    def open(self) -> None:
        """Los tres grupos: primero los dos de NOTIFICACIÓN y el de PERMISO el último, con el número más alto.

        Revisión 0.1.2 (gatefix): `arx protect on` dejaba la VM colgada. Al morir un proceso, el núcleo suelta sus
        descriptores del número más alto al más bajo (close_files los encola y task_work los corre al revés). Soltar un
        grupo espera (fsnotify_destroy_group) a cada tarea que aguarda un permiso con una marca suya fijada: quien abre
        /etc/shadow mientras el gate responde fija la marca de sistema de ficheros de los datos (mark_data, en el grupo
        de notificación). Con el de permiso en el número más bajo, se soltaba el ÚLTIMO: nadie contestaba ya a esa
        apertura, la de notificación no terminaba de soltarse y el gate quedaba en D para siempre, y con él sudo,
        systemctl y todo lo que abriera un fichero marcado. Soltado el primero, nada queda pendiente y los demás
        grupos ya no esperan a nadie. Vale también si systemd lo mata (SIGKILL, vigía): el
        orden lo pone el número, no el código de salida (`release` lo hace igual a mano)."""
        _no_gil_holding_spawn()
        # zonas: FAN_UNLIMITED_MARKS (root): las marcas por directorio no compiten con fs.fanotify.max_user_marks
        dflags = FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME
        dfd = self.libc.fanotify_init(dflags | FAN_UNLIMITED_MARKS, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        unl = dfd >= 0
        if dfd < 0:
            dfd = self.libc.fanotify_init(dflags, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        self.dirwatch_fd = dfd if dfd >= 0 else -1  # sin FID (kernel < 5.9): los directorios nuevos, en cada repaso
        bfd = self.libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
                                      os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | getattr(os, "O_CLOEXEC", 0))
        self.bait_fd = bfd if bfd >= 0 else -1
        pflags = os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = self.libc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_UNLIMITED_MARKS, pflags)
        if fd < 0:
            unl = False
            fd = self.libc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, pflags)
        self.unlimited = unl and fd >= 0
        if fd < 0:
            err = ctypes.get_errno()
            self.release()
            raise OSError(err, "fanotify_init: " + os.strerror(err))
        self.fd, why = _place_high(fd, [f for f in (self.dirwatch_fd, self.bait_fd) if f >= 0])
        from arx.modules import firstcopy
        self.first = firstcopy.First(self.libc, self.fd, self._reply, open_intent, self.cfg, self._marked_dirs, self.own.start)
        if why:   # sigue por encima de los de notificación (abierto el último), pero se dice
            self.failed.append(f"permission group not in its high slot: {why}")
            print(tr("⚠ gate: the permission group could not take its high descriptor ({why})", why=why), flush=True)

    def release(self) -> None:
        """Soltar los grupos sin dejar a nadie esperando y sin poder colgarse (al parar, al reiniciarse, ante un error).
        Primero el de permiso: sin marcas (no entra ningún permiso nuevo), contestar lo que ya estaba en su cola y
        soltarlo. Después los de notificación, que ya no tienen a nadie esperando un permiso nuestro con una marca suya
        fijada."""
        self.release_begun.set()
        if self.privcheck is not None:
            self.privcheck.close()     # lo que espera un resumen, contestado antes de soltar el grupo
        burst, self.burst = self.burst, None
        if burst is not None:
            burst.close()              # quien espere acaba su plazo, y nadie más pregunta
        if self.first is not None:
            self.first.close()
        fd = self.own.close()      # lo apartado, contestado; y el hilo de gateown no lee un número que ya no es el grupo
        self.releasing = fd     # para el vigía (run_service): si esto no acaba, lo suelta él
        if fd >= 0:
            if self.libc is not None:
                for how in (0, FAN_MARK_MOUNT, FAN_MARK_FILESYSTEM):
                    try:
                        self.libc.fanotify_mark(fd, FAN_MARK_FLUSH | how, 0, AT_FDCWD, None)
                    except Exception as _err:  # noqa: BLE001 - soltarlo contesta igual
                        vitals.swallowed("gate.Gate.release", _err)
                        pass
            self.counts["released_pending"] += allow_pending(fd, budget_s=1.0)
            try:
                os.close(fd)
            except OSError:
                pass
        self.releasing = -1
        for tfd in list(getattr(self, "top_fds", {}).values()):
            with contextlib.suppress(OSError):
                os.close(tfd)
        self.top_fds = {}
        for name in ("bait_fd", "dirwatch_fd"):
            nfd = getattr(self, name, -1)
            setattr(self, name, -1)
            if nfd >= 0:
                try:
                    os.close(nfd)
                except OSError:
                    pass
        self.released.set()

    # decidir y contestar
    def _respond(self, efd: int, allow: bool) -> None:
        self.answered = allow
        self._reply(efd, allow)

    def _reply(self, efd: int, allow: bool) -> None:
        """La respuesta al núcleo. Quien contesta desde otro hilo (privgate) usa esta: `answered` es del evento que lleva
        el bucle."""
        try:
            os.write(self.fd, _RESPONSE.pack(efd, FAN_ALLOW if allow else FAN_DENY))
        except OSError:
            pass

    def handle(self, efd: int, pid: int) -> None:
        start = time.monotonic()
        self.pending_since = start
        deny, why, w, path, st = False, "", {}, "", None
        try:
            path = _fd_path(efd)
            st = os.fstat(efd)
            zone = self.zones.get(st.st_dev) or {"kind": "dir", "name": "?"}
            if zone.get("kind") == "dir":
                zone = {**zone, "name": next((t for t in self.tops if path.startswith(t.rstrip("/") + "/")), "?")}
            deny, why, w = decide(path, pid, zone, self.policy, efd, self.kernel_cgroups(), self.kernel_devs())
        except Exception as e:  # noqa: BLE001 - lo que no se llega a saber no corre: se niega, se dice y cuenta como las demás
            if _gone(pid):
                self._respond(efd, False)   # ya no hay quien ejecute
                self.pending_since = 0.0
                self.counts["gone"] += 1
                return
            vitals.swallowed("gate.Gate.handle", e)
            self.counts["unknown"] += 1
            path = path or _path_anyhow(efd)
            deny, why, w = True, _why_unknown(e), {**_who_anyhow(pid), "rule": "unknown"}
        if time.monotonic() - start > DECIDE_BUDGET_S:
            self.counts["late"] += 1
        lets = deny and self.mode == "prevent" and self.apart.lets(w)
        block = deny and self.mode == "prevent" and not lets
        self.storm, watched = None, False
        if block:
            uid = w["uid"] if w.get("uid") is not None else _uid(pid)
            w = {**w, **({"uid": uid} if uid is not None else {})}
            owner = st.st_uid if st is not None else None
            watched = self._eased(w, uid, owner, efd, start)
            if watched:
                block = False
                self.breaks.note_ran(service_of(w), shape(path))
            else:
                self._tally(start, w, path, pid, owner)
        self._respond(efd, not block)
        self.pending_since = 0.0
        self.counts["decided"] += 1
        if lets:   # ya corre: se apunta, y aparte se mira si se aprende o espera a que lo acepten
            self.counts["would_deny"] += 1
            row = {"at": time.time(), "path": path, "pid": pid, "who": w, "why": why, "mode": self.mode}
            news = self.apart.note(path, w, (st.st_dev, st.st_ino), row)
            if news:
                self.queue.append({**row, **news})
                self.written.set()
            elif self.apart.asking():
                self._settle_soon()
        elif deny:
            self.counts["denied" if block else "would_deny"] += 1
            self.queue.append({"at": time.time(), "path": path, "pid": pid, "who": w, "why": why,
                               "action": "denied" if block else "would_deny", "mode": self.mode,
                               **({"watched": True} if watched else {}),
                               **({"storm": self.storm} if self.storm else {})})
            self.written.set()
            if not block and w.get("kind") == "session" and path:
                # B2: observando, lo que una cuenta sin administración ejecuta desde /tmp despierta al guardián como
                # cualquier exec de sesión (P0-2: el dropper del bot); lo que habría negado a un servicio, no
                self._session_exec(path, pid, w, start)
        elif w.get("kind") == "session" and path:
            self._session_exec(path, pid, w, start)

    def _eased(self, w: dict, uid, owner, efd: int, start: float) -> bool:
        """¿Corre por ser de una unidad rota que el guardián confirmó? Un hash maligno, nunca, ni lo que no dejó leer su huella.
        Lo que no se supo decidir por otra cosa, solo si su huella se sabe ahora, en lo que queda de HASH_S.
        Lo que no se llega a saber se niega siempre: el gate nunca vuelve solo a observar por lo que haya negado, y solo corre
        así, unidad a unidad y con la palabra del guardián. Un servicio que hace lo de siempre no lo necesita: lo suyo corre
        aunque se tarde en decidir o en leer su fichero (Policy.allowed)."""
        if w.get("kind") != "service" or w.get("rule") in ("hash", "unread") or not self.breaks.lets(service_of(w), uid, owner):
            return False
        return w.get("rule") != "unknown" or self.policy.clean(efd, start + HASH_S)

    def _settle_soon(self) -> None:
        """De quién es lo que se acaba de apuntar, en su propio hilo: el trabajador puede tardar NOTE_BUDGET_S, y el siguiente
        exec no lo espera."""
        self.unsettled.set()
        if self.settler is None or not self.settler.is_alive():
            try:
                t = threading.Thread(target=self._settle_loop, name="arx-gate-apart", daemon=True)
                t.start()
            except RuntimeError as err:   # sin sitio para un hilo: con el próximo exec que se apunte
                vitals.swallowed("gate.Gate._settle_soon", err)
                return
            self.settler = t

    def _settle_loop(self) -> None:
        while not self.release_begun.is_set():
            try:
                if self.unsettled.wait(SETTLE_AGAIN_S) or self.apart.asking():   # o lo que se quedó a medias
                    self.unsettled.clear()
                    self.settle()
            except Exception as err:  # noqa: BLE001 - se cuenta, y lo que falta por saber se vuelve a mirar en un momento
                vitals.swallowed("gate.Gate._settle_loop", err)
                self.release_begun.wait(SETTLE_AGAIN_S)

    def settle(self) -> None:
        while self.apart.asking():
            row = self.apart.settle()
            if row:
                self.queue.append(row)
                self.written.set()

    def _session_exec(self, path: str, pid: int, w: dict, now: float) -> None:
        """P0-2: lo que una sesión ejecuta desde un sitio escribible (el dropper del bot del señuelo en /var/tmp) no se
        deniega (puede ser un administrador), pero se anota para que el guardián barra en el acto en vez de esperar a
        su turno: el binario oculto se juzga en segundos. Como mucho una vez cada SESSION_EXEC_GAP_S por ruta."""
        last = self.session_seen.get(path)
        if last is not None and now - last < SESSION_EXEC_GAP_S:
            return
        if len(self.session_seen) > 1024:
            self.session_seen.clear()
        self.session_seen[path] = now
        self.counts["session_exec"] += 1
        self.queue.append({"at": time.time(), "path": path, "pid": pid, "who": w, "action": "session_exec"})
        self.written.set()

    def _seen(self, efd: int, pid: int, err: BaseException, event: str) -> dict:
        """Lo que se sabe de un evento que no se pudo tratar, para el registro. Con quien lo hizo aún esperando, si puede ser:
        contestado, puede ser ya otro programa o no estar. Nunca lanza."""
        return {"at": time.time(), "action": "untreated", "event": event, "path": _path_anyhow(efd), "pid": pid,
                "exe": _exe_of(pid), "start": _start_of(pid), "who": {**_who_anyhow(pid), "rule": "unknown"},
                "why": _why_unknown(err), "mode": self.mode}

    def _untreated(self, efd: int, pid: int, mask: int, err: BaseException) -> None:
        """Un evento que no se pudo tratar: queda registrado, y se contesta si falta. Una ejecución, impidiendo, se niega; una
        apertura no espera ni se niega nunca por un error de aquí."""
        runs, said = bool(mask & FAN_OPEN_EXEC_PERM), self.answered
        deny = runs and said is None and self.mode == "prevent"
        row = None
        try:
            if said is not None or not _gone(pid):
                row = self._seen(efd, pid, err, "exec" if runs else "open" if mask & FAN_OPEN_PERM else "write")
        finally:
            if said is None and mask & PERM_EVENTS:
                self._respond(efd, not deny)
            self.pending_since = 0.0
        if row is None:
            self.counts["gone"] += 1
            return
        if runs and not said:
            row["action"] = "denied" if deny or said is False else "would_deny"
            self.counts[row["action"]] += 1
        try:
            if deny:
                self._tally(time.monotonic(), row["who"], row["path"], pid)
                row.update({"storm": self.storm} if self.storm else {})
        finally:
            self.queue.append(row)
            self.written.set()

    def _tally(self, now: float, w: dict, path: str, pid: int | None = None, owner: int | None = None, n: int = 1) -> None:
        """Lo que se acaba de denegar, a la cuenta de quien responde del proceso (`actorkey`, el mismo del resto de Arx): lo de
        una cuenta es suyo en su sesión, en su cron o en su `at`. Lo que uno solo haga de más de AVALANCHE costumbres distintas
        se sigue denegando y se avisa junto (`storm`): todas las cuentas de usuario cuentan como uno, y también los
        contenedores recién creados. Y a la de lo que se le niega a varios servicios a la vez (`gatebreak`)."""
        self.storm = None
        if w.get("rule") == "hash":
            return
        if w.get("kind") == "service":
            self.breaks.note(now, service_of(w), w.get("uid"), owner, n)
        who = avalanche_actor(w, pid)
        key, mine = (who, shape(path)), [x for x in self.denies if x[1][0] == who]
        old = next((x for x in mine if x[1] == key), mine[0] if len(mine) >= AVALANCHE_KEEP else None)
        if old is not None:
            self.denies.remove(old)
        self.denies.append((now, key))
        while self.denies and now - self.denies[0][0] > AVALANCHE_S:
            self.denies.popleft()
        each = collections.Counter(_storm_group(k[0]) for _, k in self.denies)
        group, storms = _storm_group(who), self.__dict__.setdefault("storms", {})
        if each[group] > AVALANCHE or now - storms.get(group, -STORM_S) < STORM_S:
            storms[group] = now
            self.storm = group
            for k in [k for k, t in storms.items() if now - t >= STORM_S]:
                del storms[k]

    def loop_once(self) -> None:
        bait = -1 if self.bait_error is not None and time.monotonic() < self.bait_again else self.bait_fd
        rounds = getattr(self, "rounds", None)
        told = rounds.tell_r if rounds is not None else -1
        fds = [self.fd] + [f for f in (bait, self.wake_fd, told) if f >= 0]
        first = self.first
        due = first.due() if first is not None else None      # lo que espera a que se guarde un fichero
        late = self.own.enter()        # lo que se leyó con el bucle ocupado va antes que lo que quede en la cola
        try:
            r = fdwait.wait(fds, (), 0 if late else POLL_MS / 1000 if due is None else min(due, POLL_MS / 1000))[0]
        finally:
            self.own.leave()
        if told >= 0 and told in r:    # el primer repaso, o zonas nuevas: lo recoge run_service
            rounds.drain(told)
        if self.wake_fd >= 0 and self.wake_fd in r:
            try:
                while os.read(self.wake_fd, 512):   # el número de la señal; lo que cuenta es g.stop
                    pass
            except OSError:
                pass
        from arx.modules import selfprofile
        if r and selfprofile._sections_on[0]:   # rc12: qué despierta al gate (cuántas veces, cada fuente)
            for name, f in (("perm", self.fd), ("rounds", told), ("data", self.bait_fd)):
                if f >= 0 and f in r:
                    with selfprofile.section(f"gate.wake.{name}"):
                        pass
        drained_at = None
        tracker = self.authorship
        if late or self.fd in r:
            read_at = time.monotonic()
            if tracker is not None:
                tracker.busy = True   # B101: eventos leídos sin atender (opwrites.Tracker.settled)
            try:   # R3: `busy` se quita aunque algo se escape del lote
                if not late:
                    try:
                        data, emptied = self.own.read()
                    except OSError as e:
                        if e.errno in (errno.EAGAIN, errno.EINTR):
                            return
                        raise
                    if emptied:
                        drained_at = read_at
                for mask, efd, pid in late or parse(data):
                    if efd < 0:
                        if mask & FAN_Q_OVERFLOW:
                            self.counts["overflow"] += 1
                            if self.authorship is not None:
                                self.authorship.clear()   # B101: lo que no se vio no se sabe
                        continue
                    held = False
                    self.answered = None
                    try:
                        if pid == self.pid:
                            # lo que abre o ejecuta el propio gate no espera a nada ni se juzga (nunca a sí mismo)
                            if mask & PERM_EVENTS:
                                self._respond(efd, True)
                        elif mask & FAN_OPEN_EXEC_PERM:
                            done = self.privileged and self.handle_privileged(efd, pid)
                            held = done is HELD
                            if not done:
                                self.handle(efd, pid)
                        elif mask & FAN_OPEN_PERM and self.canaries and self._is_canary(efd):
                            self.handle_canary(efd, pid)
                        elif mask & FAN_OPEN_PERM and first is not None and first.take(efd, pid):
                            held = True
                        elif mask & FAN_OPEN_PERM:
                            self.handle_file(efd, pid)
                        elif mask & (FAN_CLOSE_WRITE | FAN_MODIFY):
                            self._script_closed(efd, pid, mask)   # B101: nadie espera respuesta
                        else:
                            self._respond(efd, True)   # cualquier otra cosa: permitir (nunca dejar a nadie esperando)
                    except Exception as _err:  # noqa: BLE001 - un evento que no se pudo tratar no para a los demás
                        vitals.swallowed("gate.Gate.loop_once", _err)
                        self.counts["errors"] += 1
                        with contextlib.suppress(Exception):   # contesta lo primero; lo demás es apuntarlo
                            self._untreated(efd, pid, mask, _err)
                    finally:
                        if not held:
                            os.close(efd)
            finally:
                if tracker is not None:
                    self.own.settle(tracker)
        if self.authorship is not None and self.authorship.candidates and not self.own.late:
            # B101: lo cerrado se confirma cuando la cola está leída hasta después de cerrarse (vacía ahora, o vaciada
            # por una lectura posterior a ese cierre)
            if not fdwait.readable(self.fd):
                self.authorship.drained()
            elif drained_at is not None:
                self.authorship.drained(before=drained_at)
        if self.bait_fd >= 0 and self.bait_fd in r:
            try:
                data, _emptied = fanfd.read(self.bait_fd)
                self.bait_error = None
            except OSError as err:
                data = b""
                if err.errno not in (errno.EAGAIN, errno.EINTR):   # se cuenta, y no se le pregunta otra vez enseguida
                    vitals.counted("gate.Gate.loop_once", err)
                    self.bait_error, self.bait_again = err, time.monotonic() + BAIT_AGAIN_S
            for mask, efd, pid in parse(data):
                if efd < 0:
                    continue
                try:
                    if mask & FAN_CLOSE_WRITE and pid in self.readers:
                        self.bait_write(efd, pid)
                    if mask & FAN_CLOSE_WRITE and self.data_marks:
                        self.data_write(efd, pid)
                except Exception:  # noqa: BLE001 - un evento raro no para el gate
                    self.counts["errors"] += 1
                finally:
                    os.close(efd)
        if first is not None and first.busy():
            first.tick()
        if (self.readers or self.stopped_pids) and time.monotonic() - getattr(self, "_expired_at", 0.0) > 30:
            self._expired_at = time.monotonic()
            self.expire_readers()

    def _dirwatch_read(self) -> None:
        """Zonas: cada directorio nuevo, marcado ya (mark_new_dirs); el repaso entero, solo si hace falta."""
        try:
            while True:
                data = os.read(self.dirwatch_fd, 64 * 1024)
                if not data:
                    break
                if not self.mark_new_dirs(data):
                    self.rewalk_due = True
        except OSError:
            pass

    def _walk_due(self, now: float | None = None) -> bool:
        """Una ráfaga de directorios que no se pudo marcar uno a uno: un repaso (no más de uno cada 0,5 s). Y cada
        FULL_WALK_S, uno entero de todos modos: lo que se escape y lo que salió de las raíces."""
        now = time.monotonic() if now is None else now
        return (self.rewalk_due and now - self.last_walk > 0.5) or bool(self.tops and now - self.last_walk > FULL_WALK_S)


_OWN_UNIT_RE = re.compile(r"^arx(?:-[a-z]+)?\.service$")   # los de Arx; «arxlab-…» o «arxiv.service» no lo son


def service_cgroups(skip: set | None = None, root: str | None = None) -> dict[int, str]:
    """{id del cgroup de la unidad: unidad} de los servicios en marcha, en system.slice o en otro slice, a la altura que mira
    el programa (UNIT_LEVELS: x.slice/x.service y x.slice/y.slice/x.service): mira ese ancestro, así que lo de dentro de
    cada unidad (sus subgrupos, delegados o no) va con ella. Uno más hondo lo decide fanotify. Nunca los de Arx ni los que
    tienen permisos propios (`skip`, por nombre o por ruta: esos los decide fanotify, que sabe de rutas)."""
    from arx.modules import bpflsm, selfprotect
    base = root or bpflsm.CGROUP_ROOT
    out: dict[int, str] = {}
    for path, unit in unitpath.running(base, bpflsm.UNIT_LEVELS):
        if _OWN_UNIT_RE.match(unit) or skip and (unit in skip or path in skip):
            continue
        try:
            out[selfprotect._cg_stat(os.path.join(base, path), ns=False).st_ino] = unit
        except OSError:   # terminó entre medias
            continue
        if len(out) >= bpflsm.MAX_PROTECT:
            break
    return out


def own_cgroups(root: str | None = None) -> dict[int, str]:
    """{id del cgroup: unidad} de los servicios de Arx en marcha."""
    from arx.modules import bpflsm, selfprotect
    base = root or bpflsm.CGROUP_ROOT
    out: dict[int, str] = {}
    for path, unit in unitpath.running(base, bpflsm.UNIT_LEVELS):
        if _OWN_UNIT_RE.match(unit):
            with contextlib.suppress(OSError):   # terminó entre medias
                out[selfprotect._cg_stat(os.path.join(base, path), ns=False).st_ino] = unit
    return out


def cover_lines(c: dict, marks: int = 0) -> list[str]:
    """Cómo se cubren /tmp y /var/tmp de la raíz (y las carpetas añadidas): en el núcleo por su carpeta, o por marcas
    de fanotify directorio a directorio; y, si /tmp está en la raíz sin el núcleo, la propuesta de hacerlo tmpfs."""
    from arx.redact import printable
    out = []
    kernel = [t for t in (c.get("kernel_roots") or [])]
    if c.get("kernel") and kernel:
        out.append(tr("  root zones     in the kernel, by their folder: {z}", z=", ".join(printable(t) for t in kernel))
                   + (" · " + tr("it looks {n} folders up; a program deeper than that counts as inside, and it is said",
                                 n=c["levels"]) if c.get("levels") else ""))
    rest = [t for t in (c.get("tops") or []) if t not in kernel]
    if rest or not c:
        out.append(tr("  directories    {n} marked one by one (at most {cap})", n=c.get("marks", marks),
                      cap=c.get("cap", MAX_DIR_MARKS)) if c else
                   tr("  directories    {n} marked one by one", n=marks))
    cap = c.get("capped") or {}
    if cap:
        out.append(tr("  ⚠ unwatched    {seen} directories, past the limit: account {who} has {n}", seen=cap.get("seen"),
                      who=_uid_name(cap.get("uid")) or cap.get("uid"), n=cap.get("n")))
    lost = c.get("unread") or {}
    if lost and rest:
        out.append(tr("  ⚠ not looked at {n} directories (the first: {path}, {why})", n=lost.get("n"),
                      path=printable(str(lost.get("first"))), why=lost.get("why")))
    if c.get("rounds"):
        out.append(tr("  ⚠ marks        nobody looks after them: several file systems do not answer (findmnt)")
                   if c["rounds"] == "stopped" else
                   tr("  ⚠ marks        only those of the disks of this machine: several file systems do not answer "
                      "(findmnt)"))
    if "/tmp" in rest:
        out.append(tr("  proposal       make /tmp a tmpfs (sudo systemctl enable --now tmp.mount, then restart): Arx "
                      "watches it whole"))
    return out


def cover_short(c: dict) -> str | None:
    """Una línea para arx status: cuál de las dos coberturas tienen las zonas de la raíz."""
    if not c or not c.get("tops"):
        return None
    if c.get("kernel") and set(c.get("tops") or []) <= set(c.get("kernel_roots") or []):
        return tr("in the kernel, by their folder (bpf-lsm)")
    return tr("by directory marks (fanotify): {n} of at most {cap}", n=c.get("marks", 0), cap=c.get("cap"))


def kernel_zone_devs(zones: dict) -> list[int]:
    """Las zonas para el mapa del núcleo: solo tmpfs (el programa no sabe de ramfs) y, si no caben todas, primero las
    de siempre (/tmp, /dev/shm…), luego las de cada usuario, luego las demás."""
    def rank(z: dict) -> int:
        p = z.get("path") or ""
        return 0 if p in TMPFS_POINTS else 1 if p.startswith("/run/user/") else 2
    tmpfs = sorted(((d, z) for d, z in zones.items() if z.get("kind") == "tmpfs" and z.get("fs") == "tmpfs"),
                   key=lambda dz: (rank(dz[1]), dz[1].get("path") or ""))
    return [d for d, _z in tmpfs]


def _kernel_paths(items: list[dict]) -> list[dict]:
    """Lo que negó el núcleo trae el inodo: su ruta se busca aquí (en el hilo que escribe), fuera del que contesta."""
    for e in items:
        if e.get("action") == "zone_deep" and "path" not in e:
            e["path"] = _deep_path_once(e.get("ino") or 0, e.pop("tops", []) or [], e.get("dev"))
            e["user"] = _uid_name(e.get("uid"))
            continue
        if e.get("backend") == "bpf-lsm" and e.get("path") is None:
            e["path"] = _path_of_inode(e.get("ino") or 0, e.pop("tops", []) or []) or f"(tmpfs inode {e.get('ino')})"
        e.pop("tops", None)
    return items


def _path_of_inode(ino: int, tops: list[str], limit: int = 20000) -> str | None:
    """La ruta de un inodo en los tmpfs vigilados (lo que el núcleo negó trae el inodo, no la ruta)."""
    seen = 0
    for top in tops:
        for _dir, e in fswalk.walk(top, limit):
            if e is None:
                continue
            seen += 1
            try:
                if os.lstat(e.path).st_ino == ino:
                    return e.path
            except OSError:
                continue
            if seen >= limit:
                return None
    return None


def _file_handle(libc, fd: int, path: str = "") -> bytes | None:
    """El identificador que da el sistema de ficheros (inodo y generación: el siguiente fichero con ese inodo tiene otro),
    sin abrir nada. None: no lo da."""
    buf = ctypes.create_string_buffer(struct.pack("=Ii", 128, 0), 136)
    try:
        if libc.name_to_handle_at(fd, os.fsencode(path), buf, ctypes.byref(ctypes.c_int()), 0 if path else 0x1000):
            return None
    except AttributeError:      # una biblioteca de C sin esa llamada
        return None
    return buf.raw[:8 + struct.unpack_from("=I", buf)[0]]


def _bait_tampered(efd: int, pid: int) -> str | None:
    """¿El cebo ya no es como Arx lo dejó, o lo abre alguien que no podría escribirlo sin esa manipulación? El cebo es
    0644 y de quien es la carpeta: solo él (o root) puede abrirlo para escribir. Con otro dueño de la apertura, más de un
    nombre (un enlace duro en una carpeta compartida) u otros permisos, su dueño lo convirtió en trampa para otro usuario
    (revisión de seguridad de rc8): se permite, no se para a nadie, y el guardián lo repone y avisa."""
    from arx.modules import ransomcanary
    try:
        st = os.fstat(efd)
    except OSError:
        return None
    if st.st_nlink != 1:
        return "nlink"
    if stat.S_IMODE(st.st_mode) != ransomcanary.BAIT_MODE:
        return "mode"
    fsuid = _fsuid(pid)
    if fsuid is not None and fsuid not in (0, st.st_uid):
        return "owner"
    return None


_thaw_stamp = [0.0]


def _thaw_changed() -> bool:
    """¿Hay peticiones nuevas de soltar? Un stat por vuelta, solo con el freno cargado."""
    from arx.modules import kbrake
    try:
        m = os.stat(kbrake.thaw_path()).st_mtime
    except OSError:
        return False
    if m != _thaw_stamp[0]:
        _thaw_stamp[0] = m
        return True
    return False


_blocks_stamp: list = [None]


def _blocks_changed() -> bool:
    """¿Cambiaron los bloqueos activos? Dos stat por vuelta (su fichero y, con el disco lleno, su copia en /run), solo con
    algo que los siga (resumeguard)."""
    from arx.modules.response import blocking
    now = []
    path = blocking.BLOCKS_FILE.path()
    for p in (path, config._run_file(str(path))):
        try:
            st = os.stat(p) if p is not None else None
        except OSError:
            st = None
        now.append(st and (st.st_mtime_ns, st.st_ino, st.st_size))
    if now != _blocks_stamp[0]:
        _blocks_stamp[0] = now
        return True
    return False


def _ppid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def _comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read().strip()
    except OSError:
        return ""


def _real_uid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


def _born_after(pid: int, since_boot_ns: int) -> bool:
    """¿Nació ese proceso después de `since_boot_ns` (CLOCK_BOOTTIME)? Su arranque en /proc está en ticks desde el
    arranque del sistema."""
    start = _start_of(pid)   # en ticks (10 ms): se redondea a favor de frenar
    return start is not None and (start + 1) * (10**9 // max(1, _CLK_TCK)) > since_boot_ns


def _proc_state(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _children(pid: int, limit: int = 256) -> list[int]:
    out = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for name in names:
        if name.isdigit() and _ppid(int(name)) == pid:
            out.append(int(name))
            if len(out) >= limit:
                break
    return out


def _descendants(roots: set[int], limit: int = 256) -> list[int]:
    """Los descendientes (no los hijos directos: esos los frena el núcleo por su padre) de esos procesos."""
    children: dict[int, list[int]] = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return []
    for name in names:
        if name.isdigit():
            pp = _ppid(int(name))
            if pp:
                children.setdefault(pp, []).append(int(name))
    out, frontier = [], [c for r in roots for c in children.get(r, [])]
    seen = set(roots) | set(frontier)
    while frontier and len(out) < limit:
        nxt = []
        for p in frontier:
            for c in children.get(p, []):
                if c not in seen:
                    seen.add(c)
                    out.append(c)
                    nxt.append(c)
        frontier = nxt
    return out


def _fsuid(pid: int) -> int | None:
    """El uid con el que el proceso accede a ficheros (el cuarto de «Uid:»: el que cuenta para los permisos)."""
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[4])
    except (OSError, ValueError, IndexError):
        return None
    return None


def ransomware_on(cfg: dict | None) -> bool:
    """El vigía de ransomware no está apagado en la configuración (`ransomware.watch: false`)."""
    r = (cfg or {}).get("ransomware") if isinstance((cfg or {}).get("ransomware"), dict) else {}
    return r.get("watch", True) is not False


def _fd_path(efd: int) -> str:
    """La ruta del fichero del evento, vista desde este proceso (el fd es el fichero exacto que se va a ejecutar)."""
    return os.readlink(f"/proc/self/fd/{efd}")


def _short(path: str) -> str:
    """Para el estado: lo largo de una ruta lo pone quien la hace."""
    return path if len(path) <= 300 else f"{path[:200]}…{path[-60:]}"


def _path_anyhow(efd: int) -> str:
    """Su ruta o, si no se puede leer (una de más de PATH_MAX), qué fichero es: `inode:<mayor>:<menor>:<número>`."""
    try:
        return _fd_path(efd)
    except OSError:
        try:
            st = os.fstat(efd)
            return f"inode:{os.major(st.st_dev)}:{os.minor(st.st_dev)}:{st.st_ino}"
        except OSError:
            return "?"


def _why_unknown(err: BaseException) -> str:
    return tr("Arx could not decide about it ({what})", what=_what_failed(err))


def _what_failed(err: BaseException) -> str:
    """Para el aviso: qué no se pudo saber, o el error y su número."""
    if isinstance(err, _Foreign):
        return tr("served by a program (FUSE) or over the network: the gate does not go in")
    if isinstance(err, Unknown):
        return str(err)
    code = errno.errorcode.get(getattr(err, "errno", None) or 0)
    return f"{type(err).__name__} {code}" if code else type(err).__name__


def _no_gil_holding_spawn() -> None:
    """Ver execfanwatch._disable_gil_holding_spawn: este proceso no lanza nada, pero por si una librería lo hiciera."""
    subprocess._USE_POSIX_SPAWN = False
    if sys.version_info < (3, 12):
        subprocess._USE_VFORK = False


# ── el servicio ──────────────────────────────────────────────────────────────
_notify_sock: list = [None]   # rc12: un socket para todos los latidos (antes, uno nuevo cada 2 s)


READY_HANDOVER_S = 10.0   # rev-gatepin15: lo más que espera a que le pasen su conjunto antes de darse por listo
READY_MARKS_S = 10.0      # lo más que espera al primer repaso de marcas (gaterounds), por debajo de TimeoutStartSec
READY_POLL_S = 0.5        # rev-gatepin16 (R1): cada cuánto, mientras tanto, mira si ya lo tiene


# gate-vuelve (1): solo cuentan los arranques que mueren ANTES de READY. Cada uno espera más (hasta START_WAIT_MAX_S) si el
# anterior no llegó a READY; uno que murió después de READY vuelve en el acto. Nunca deja de intentarlo
# (StartLimitIntervalSec=0). Que llegó lo dice un ancla del núcleo (ANCHOR_GATE_READY) además de la cuenta en /run.
START_WAIT_MAX_S = 60.0
READY_LIMIT_S = 30.0       # sin READY en esto desde que empezó a arrancar (tras su espera): sale, y cuenta
PRE_READY_EXIT = 1
STARTS_FILE = "gate-starts.json"
_ready_state: dict = {"sent": False, "hook": None, "timer": None}


def _starts_path():
    d = config.run_dir()
    return None if d is None else d / STARTS_FILE


def _boot_now() -> float:
    from arx.modules import opwrites
    return opwrites.boot_now()


def _last_ready_at() -> float | None:
    """La última vez (reloj del arranque) que un gate de este arranque llegó a READY, según el núcleo (o None)."""
    from arx.modules import bpflsm
    try:
        got = bpflsm.anchor_entries() or []
    except Exception as _err:  # noqa: BLE001 - sin conjuntos: solo la cuenta de /run
        vitals.swallowed("gate._last_ready_at", _err)
        return None
    ats = [float(a.get("at") or 0) for a in got if a.get("kind") == bpflsm.ANCHOR_GATE_READY]
    return max(ats) if ats else None


def start_wait() -> tuple[float, int]:
    """(segundos que espera este arranque, arranques seguidos que no llegaron a READY), y apunta este arranque."""
    from arx.modules import selfprotect
    p = _starts_path()
    n, b_at = 0, None
    if p is not None:
        try:
            got = json.loads(p.read_bytes())
            if isinstance(got, dict) and got.get("boot") == selfprotect._boot_id():
                n = int(got.get("n") or 0)
                b_at = float(got.get("b_at")) if got.get("b_at") is not None else None
        except (OSError, ValueError, TypeError):
            n, b_at = 0, None
    ready = _last_ready_at()
    if n > 0 and ready is not None and b_at is not None and ready >= b_at:
        n = 0                                  # el anterior sí llegó: murió después de READY
    wait = 0.0 if n <= 0 else min(START_WAIT_MAX_S, float(2 ** (min(n, 16) - 1)))
    if p is not None:
        with contextlib.suppress(OSError):
            config.write_file(p, json.dumps({"n": n + 1, "b_at": _boot_now(), "boot": selfprotect._boot_id()}))
    return wait, n


def _ready_reached() -> None:
    """READY=1: este arranque cuenta como bueno (la cuenta a cero y el ancla en el núcleo, si hay conjunto)."""
    from arx.modules import selfprotect
    _ready_state["sent"] = True
    p = _starts_path()
    if p is not None:
        with contextlib.suppress(OSError):
            config.write_file(p, json.dumps({"n": 0, "b_at": _boot_now(), "boot": selfprotect._boot_id()}))
    hook = _ready_state.get("hook")
    if callable(hook):
        try:
            hook()
        except Exception as _err:  # noqa: BLE001 - sin ancla, queda la cuenta de /run
            vitals.swallowed("gate._ready_reached", _err)


ENV_FILE = "gate-bpf-env.json"
ENV_SYSCTLS = ("kernel/unprivileged_bpf_disabled", "net/core/bpf_jit_enable", "net/core/bpf_jit_harden",
               "net/core/bpf_jit_kallsyms", "net/core/bpf_jit_limit", "kernel/ftrace_enabled")


def bpf_env(proc_sys: str = "/proc/sys", security: str = "/sys/kernel/security", cg_root: str = "/sys/fs/cgroup") -> dict:
    """Lo del entorno que cambia lo que el verificador acepta: los sysctl de BPF, el lockdown, la lista de LSM, el tope de
    memoria bloqueada y los de su unidad."""
    import resource
    out: dict = {}
    for k in ENV_SYSCTLS:
        with contextlib.suppress(OSError):
            out[k] = textread(os.path.join(proc_sys, k)).strip()
    for k in ("lockdown", "lsm"):
        with contextlib.suppress(OSError):
            out[k] = textread(os.path.join(security, k)).strip()
    from arx.modules import hookmode
    out["hooks"] = hookmode.known()
    with contextlib.suppress(OSError, ValueError):
        out["memlock"] = list(resource.getrlimit(resource.RLIMIT_MEMLOCK))
    rel = None
    with contextlib.suppress(OSError):
        rel = next((ln.split("::", 1)[1].strip().strip("/") for ln in textlines(textread("/proc/self/cgroup"))
                    if ln.startswith("0::")), None)
    from arx.modules import selfprotect
    for name in ("memory.max", "pids.max"):
        with contextlib.suppress(OSError, TypeError):   # desde la copia del árbol
            out[name] = selfprotect._cg_text(os.path.join(cg_root, rel or "", name)).strip()
    return out


def env_digest(env: dict) -> bytes:
    import hashlib
    return hashlib.sha256(json.dumps(env, sort_keys=True).encode()).digest()


def _anchor_ready(keeper) -> None:
    """READY: el ancla (el entorno de este arranque bueno en su huella) y el entorno, en /run para decir qué cambió."""
    from arx.modules import bpflsm
    env = bpf_env()
    d = config.run_dir()
    if d is not None:
        with contextlib.suppress(OSError):
            config.write_file(d / ENV_FILE, json.dumps(env, sort_keys=True))
    sec = getattr(keeper, "sec", None)
    put = getattr(sec, "anchor_put", None)
    if put is not None:
        put(bpflsm.ANCHOR_GATE_READY, 0, os.getpid(), _boot_now(), env_digest(env), only=True)


def env_changed(keeper=None) -> list[str] | None:
    """Lo que cambió del entorno respecto del último arranque bueno (su huella, en el ancla de READY). [] si nada; None
    si no hay arranque bueno con que comparar (entonces no se sella nada)."""
    from arx.modules import bpflsm
    sec = getattr(keeper, "sec", None) if keeper is not None else bpflsm._sealer.get("sec")
    try:
        have = sec.anchors() if sec is not None else {}
    except OSError:
        have = {}
    ready = [d for (kind, _a, _i), (_at, d) in (have.items() if isinstance(have, dict) else [])
             if kind == bpflsm.ANCHOR_GATE_READY]
    if not ready:
        return None
    now = bpf_env()
    if env_digest(now) == ready[-1]:
        return []
    before: dict = {}
    d = config.run_dir()
    with contextlib.suppress(OSError, ValueError, TypeError):
        got = json.loads((d / ENV_FILE).read_bytes()) if d is not None else {}
        if isinstance(got, dict) and env_digest(got) == ready[-1]:
            before = got
    if not before:
        return ["?"]
    return sorted(k for k in set(before) | set(now) if before.get(k) != now.get(k))


_env_said: dict = {"last": None}


def may_seal(name: bytes) -> bool:
    """gate-vuelve (2): un rechazo del verificador sella solo con el mismo entorno que el último arranque bueno. Si algo
    cambió, se dice qué y no se sella (cuando vuelva a su sitio, se carga otra vez)."""
    changed = env_changed()
    if changed is None:
        return False
    if changed:
        key = tuple(changed)
        if _env_said["last"] != key:
            _env_said["last"] = key
            with contextlib.suppress(Exception):
                _append_events([{"at": time.time(), "action": "self_bpf_env_changed", "changed": list(changed),
                                 "program": bytes(name).decode("ascii", "replace")}])
        return False
    return True


READY_TPM_MAX_S = 300.0   # gate-vuelve (5): lo que espera al TPM antes de READY no cuenta en el plazo, hasta esto
READY_BUSY_MAX_S = 90.0    # ni lo que pasa trabajando (o dentro del núcleo), hasta esto: un equipo cargado va más lento
READY_BUSY_SHARE = 0.1    # trabajando: gasta al menos esta parte de un núcleo entre dos miradas
READY_TICK_S = 1.0
EXTEND_MARGIN_S = 10.0    # a systemd, el plazo que queda más esto (TimeoutStartSec no lo saca antes que el gate)


class _ReadyDeadline(threading.Thread):
    """Sin READY en `limit` segundos que cuenten, el gate sale con error (un arranque colgado no se queda). No cuenta lo
    que espera al TPM (uno lento tarda segundos por comando), hasta READY_TPM_MAX_S en total, ni lo que pasa avanzando
    (gastando procesador, o con el hilo que arranca dentro del núcleo), hasta READY_BUSY_MAX_S: cuenta lo que está sin
    hacer nada. Mientras, a systemd se le alarga el plazo de arranque (EXTEND_TIMEOUT_USEC). La espera al TPM se dice una
    vez."""

    def __init__(self, limit: float, exit_, clock=time.monotonic, tpm_since=None, notify=None,
                 tick: float = READY_TICK_S, spent=time.process_time, inside=None):
        super().__init__(name="arx-gate-ready", daemon=True)
        from arx import tpmseal
        self.limit, self.exit_, self.clock, self.tick = float(limit), exit_, clock, float(tick)
        self.tpm_since = tpm_since or tpmseal.waiting_since
        self.notify = notify or _sd_notify
        self.t0 = self.prev = clock()
        self.tpm = 0.0                  # lo esperado al TPM, que no cuenta
        self.busy = 0.0                 # lo que pasó avanzando, que tampoco
        self.spent, self.cpu = spent, spent()
        starter = threading.current_thread()     # quien arranca el gate es quien pone el plazo
        self.inside = inside or (lambda: _in_the_kernel(starter))
        self.said = False
        self.stop = threading.Event()

    def cancel(self) -> None:
        self.stop.set()

    def counted(self, now: float) -> float:
        return now - self.t0 - min(self.tpm, READY_TPM_MAX_S) - min(self.busy, READY_BUSY_MAX_S)

    def _extend(self, now: float) -> None:
        left = max(0.0, self.limit - self.counted(now))
        self.notify(f"EXTEND_TIMEOUT_USEC={int((left + EXTEND_MARGIN_S) * 1e6)}")

    def step(self) -> bool:
        """Una mirada; False cuando ya no hay que mirar más (listo, o salió)."""
        if _ready_state["sent"] or self.stop.is_set():
            return False
        now = self.clock()
        since = self.tpm_since()
        cpu, was = self.spent(), self.cpu
        self.cpu = cpu
        if since is None:
            took = max(0.0, now - self.prev)
            if took and self.busy < READY_BUSY_MAX_S and (cpu - was >= took * READY_BUSY_SHARE or self.inside()):
                self.busy += took
                self._extend(now)
        else:
            self.tpm += max(0.0, now - max(self.prev, since))
            if self.tpm <= READY_TPM_MAX_S:
                self._extend(now)
                if not self.said:
                    self.said = True
                    print(tr("▸ gate: waiting for the TPM, which answers slowly: that time does not count toward "
                             "getting ready"), flush=True)
        self.prev = now
        if self.counted(now) >= self.limit:
            print(tr("⚠ gate: not ready after {s} s: it leaves and systemd starts it again", s=int(self.limit)),
                  flush=True)
            self.exit_(PRE_READY_EXIT)
            return False
        return True

    def run(self) -> None:
        while self.step():
            self.stop.wait(min(self.tick, max(0.01, self.limit / 4)))


def _ready_deadline(limit: float = READY_LIMIT_S, exit_=os._exit, **kw) -> _ReadyDeadline:
    """Sin READY en `limit` (sin contar lo que espera al TPM), el gate sale con error."""
    t = _ReadyDeadline(limit, exit_, **kw)
    t.start()
    _ready_state["timer"] = t
    return t


def _sd_notify(msg: str) -> None:
    if msg == "READY=1" and not _ready_state["sent"]:
        _ready_reached()
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    import socket
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    for _attempt in range(2):   # si systemd se reinició (otro socket), uno nuevo y otra vez
        s = _notify_sock[0]
        try:
            if s is None:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                s.connect(addr)
                _notify_sock[0] = s
            s.sendall(msg.encode())
            return
        except OSError:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
            _notify_sock[0] = None


REST_EVENTS_MAX = 4096
_rested: list = []   # lo que se anotaría mientras el disco reposa (un apagado): (ruta o None, entradas)
_rested_lock = threading.RLock()   # el paso del reposo a escribir y cada anotación, de uno en uno
# lo que pasa de REST_EVENTS_MAX, en orden, a /run/arx (config.RestSpool); lo que tampoco cabe ahí, contado
_rest_spool = config.RestSpool("gate-rest.jsonl")
_rest_over = {"n": 0}


_backlog = {"on": None}   # queda algo apartado sin escribir (en memoria o en /run); None: aún no se ha mirado


def _record(items: list, path=None) -> dict:
    """Una entrada de /run (RestSpool): si iba a las aperturas sensibles (o a lo decidido) y lo que lleva. Por el nombre
    del fichero, sin mirar el directorio de estado: también sin él (quitado con su carpeta) lo ya sacado de las colas
    se guarda."""
    return {"f": path is not None and os.path.basename(str(path)) == FILES_NAME, "e": list(items)}


def _has_backlog() -> bool:
    if _backlog["on"] is None:
        _backlog["on"] = bool(_rested) or _rest_spool.pending()
    return bool(_backlog["on"])


def flush_rested() -> int:
    """Lo anotado durante el reposo del disco, escrito en orden en cuanto el disco vuelve: lo de memoria, lo que
    esperaba en /run (también lo de un gate anterior) y, si hubo más, cuántos, en un evento propio. Lo que no se pudo
    escribir (un disco lleno o de solo lectura en ese momento) se queda en /run, en su orden, y se vuelve a intentar;
    el fichero de /run se vacía cuando ya está escrito. Devuelve cuántas entradas escribió."""
    with _rested_lock:
        if config.disk_resting():
            return 0
        try:
            fpath = files_path()
        except OSError:
            _backlog["on"] = True        # sin directorio de estado: todo sigue donde estaba, para la vuelta siguiente
            return 0
        pending = list(_rested) + [(fpath if x.get("f") else None, x["e"]) for x in _rest_spool.peek()
                                   if isinstance(x, dict) and isinstance(x.get("e"), list)]
        written = 0
        for i, (path, items) in enumerate(pending):
            if not _write_events(items, path):
                rest = pending[i:]
                if _rest_spool.keep([_record(it, p) for p, it in rest]):
                    _rested[:] = []
                else:
                    _rested[:] = rest
                _backlog["on"] = True
                return written
            written += len(items)
        _rested[:] = []
        _rest_spool.keep([])
        _backlog["on"] = False
        over = _rest_over["n"]
        if over and _write_events([{"at": time.time(), "action": "self_rest_overflow", "n": over, "kept": written}]):
            _rest_over["n"] = 0
    return written


def retry_backlog() -> int:
    """Lo que quedó sin escribir al volver el disco, otra vez (lo llama el hilo que sigue los apagados)."""
    if config.disk_resting() or not _has_backlog():
        return 0
    return flush_rested()


def spill_rested() -> int:
    """El disco sigue en reposo sin fecha de vuelta (los directorios de Arx no han vuelto a montarse): lo que esperaba en
    memoria pasa a /run/arx, delante de lo que ya esté ahí, si cabe en su tope. Devuelve cuántas entradas."""
    with _rested_lock:
        if not _rested or not config.disk_resting():
            return 0
        if not _rest_spool.give_back([_record(items, path) for path, items in _rested], cap=True):
            return 0
        n = sum(len(items) for _path, items in _rested)
        _rested[:] = []
        return n


def _append_events(items: list[dict], path=None) -> None:
    """Lo decidido, a gate_events.jsonl (el guardián lo lee por cursor y lo convierte en hallazgos), o las aperturas
    sensibles a gate_files.jsonl. Fuera del camino de la respuesta: en el hilo que anota. Con el disco en reposo (un
    apagado), espera: en memoria hasta REST_EVENTS_MAX y después en /run/arx, en orden. Lo que no se pudo escribir, y lo
    que llega detrás, espera igual en /run, en su orden, hasta que se puede."""
    if not items:
        return
    with _rested_lock:
        if config.disk_resting():
            _backlog["on"] = True
            if not _rest_over["n"] and sum(len(x) for _p, x in _rested) < REST_EVENTS_MAX and \
                    not _rest_spool.pending():
                _rested.append((path, list(items)))
            elif _rest_over["n"] or not _rest_spool.add(_record(items, path)):
                _rest_over["n"] += len(items)
            return
        if _has_backlog():
            flush_rested()
        if not _has_backlog() and _write_events(items, path):
            return
        if _rest_spool.add(_record(items, path)):
            _backlog["on"] = True
        else:
            _rest_over["n"] += len(items)


# gate-vuelve (6): los ficheros donde anota, abiertos una vez (al arrancar, y otra vez si se rotan o los cambian): una
# marca de permiso de fanotify ajena sobre el directorio no deja colgada cada escritura (escribir no pasa por ella;
# abrir sí)
_event_fds: dict = {}
_event_fds_lock = threading.Lock()


def _event_fd(path) -> int:
    """El descriptor de ese fichero, abierto ya si sigue siendo el mismo (mismo inodo en su ruta)."""
    key = str(path)
    with _event_fds_lock:
        got = _event_fds.get(key)
        if got is not None:
            try:
                st = os.stat(key, follow_symlinks=False)
                # el mismo inodo en su ruta y el abierto sigue enlazado: uno borrado y otro creado con el mismo número
                # (ext4 lo reutiliza) no es el mismo
                if (st.st_dev, st.st_ino) == got[1] and os.fstat(got[0]).st_nlink > 0:
                    return got[0]
            except OSError:
                pass
            with contextlib.suppress(OSError):
                os.close(got[0])
            _event_fds.pop(key, None)
        # revisión gatepin N3: sin esperar a nadie (un FIFO puesto en su sitio dejaba colgado a quien anota) y solo en
        # un fichero normal
        fd = os.open(key, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_CLOEXEC", 0), 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise OSError(errno.EINVAL, "not a regular file", key)
        os.set_blocking(fd, True)
        _event_fds[key] = (fd, (st.st_dev, st.st_ino))
        return fd


def open_event_files() -> None:
    """Al arrancar, ya juzgados sus directorios: los de lo que anota, abiertos de una vez."""
    for p in (events_path, files_path):
        with contextlib.suppress(OSError):
            _event_fd(p())


def _write_events(items: list[dict], path=None) -> bool:
    """True si quedó escrito. El lote va en una sola escritura: si no cabe entero (el disco se llena a mitad), el
    fichero se deja como estaba, sin una línea cortada ni nada repetido, y quien llama guarda el lote entero en /run
    (RestSpool) para la vuelta siguiente."""
    try:
        path = path or events_path()   # dentro: sin directorio de estado (quitado con su carpeta), como sin sitio
        if os.path.exists(path) and os.path.getsize(path) > EVENTS_MAX_BYTES:
            os.replace(path, str(path) + ".1")
        data = "".join(json.dumps(e, ensure_ascii=False, default=str) + "\n" for e in items).encode(
            "utf-8", "backslashreplace")
        fd = _event_fd(path)
        start = None
        try:
            start = os.fstat(fd).st_size
            if os.write(fd, data) == len(data):
                return True
        except OSError:
            pass
        finally:
            if start is not None:
                try:
                    if os.fstat(fd).st_size != start + len(data):
                        os.ftruncate(fd, start)      # lo que entró a medias, fuera: el lote espera entero
                except OSError:
                    pass
        return False
    except OSError:
        return False


def _proc_start() -> int | None:
    try:
        with open("/proc/self/stat", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _switches_now(g: Gate) -> dict | None:
    fg = getattr(getattr(g, "keeper", None), "fg", None)
    return fg.status() if fg is not None else None


def _sysctl_now(g: Gate) -> dict | None:
    cg = getattr(getattr(getattr(g, "keeper", None), "fg", None), "cg", None)
    return cg.status() if cg is not None else None


def _runs_now(g: Gate) -> dict | None:
    k = getattr(g, "keeper", None)
    return k.runs.status() if getattr(k, "sg", None) is not None and hasattr(k, "runs") else None


def _save_status(g: Gate) -> None:
    """El estado (para `arx gate` y el guardián). Solo cuando cambia: la vida del gate la dice su pid y su arranque,
    no una escritura periódica (medido: 0,09 % de CPU en reposo con fsync cada 30 s). Con el disco en reposo (un
    apagado), después. Si no se puede escribir (sin sitio, solo lectura, sin directorio de estado) lanza OSError y
    no da esta firma por guardada: la vez siguiente lo vuelve a intentar."""
    from arx.modules import bpflsm
    if config.disk_resting():
        return
    content = g.privcheck.status() if getattr(g, "privcheck", None) is not None else {}
    sig = (g.mode, len(g.file_marks), g.dir_marks, tuple(sorted(g.zones)), tuple(sorted(g.counts.items())),
           len(g.failed), len(getattr(g.authorship, "failed", ())), (getattr(g, "dirs_unread", None) or {}).get("n"),
           getattr(getattr(g, "rounds", None), "state", ""),
           bool(_seccomp_state.get("on")), len(_refused_where),
           g.bpf is not None, g.bpf_why, len(g.kernel_cgroups()), getattr(g, "brake", None) is not None,
           getattr(g.bpf, "pinned", None), getattr(g, "bpf_pin_why", None), getattr(g, "bpf_beat_why", None),
           getattr(g, "brake_why", None), getattr(g, "brake_denied", 0),
           getattr(g, "still", None) is not None, getattr(g, "still_why", None),
           getattr(g, "burst", None) is not None, getattr(g, "burst_why", None),
           g.apart.stamp() if getattr(g, "apart", None) is not None else None,
           content.get("load_recent"), content.get("quota"), content.get("denied"), tuple(content.get("stuck") or ()),
           g.breaks.stamp() if getattr(g, "breaks", None) is not None else None,
           tuple(sorted(bpflsm.sealed_now())),
           vitals.silenced_status(0)["total"].bit_length(),   # 05-B R7: al doblarse lo apartado, no en cada uno
           _limit_files.get("why"), repr((_switches_now(g), _sysctl_now(g), _runs_now(g))))
    if getattr(g, "_saved_sig", None) == sig:
        return
    def fill(st: dict) -> None:
        st["files"] = g.opens()
        st.pop("unavailable", None)
        st["ran"] = True
        st.update({"at": time.time(), "pid": os.getpid(), "start": _proc_start(), "mode": g.mode, "zones": sorted(
            {z.get("name") for z in g.zones.values() if z.get("name")}), "dir_marks": g.dir_marks,
            "failed": [*g.failed, *getattr(g.authorship, "failed", ())][:20], "counts": dict(g.counts), "content": content,
            "backend": {"name": settings(g.cfg)["backend"], "kernel": g.bpf is not None, "why": g.bpf_why,
                        "protected": len({*g.bpf.protected.values()}) if g.bpf is not None else 0,
                        "denied": g.bpf_denied,
                        # gatepin: fijado en el conjunto de la autoprotección (sigue negando si el gate muere)
                        "pinned": bool(getattr(g.bpf, "pinned", None)), "pin_why": getattr(g, "bpf_pin_why", None),
                        "beat_why": getattr(g, "bpf_beat_why", None)},
            # H1 de rev-clase7: sin su copia de escritura del árbol de cgroups, los topes no se reponen
            "limits": {"why": _limit_files.get("why")},
            "brake": {"on": getattr(g, "brake", None) is not None,
                      "why": getattr(g, "brake_why", None) or getattr(getattr(g, "brake", None), "attach_why", None),
                      "hooks": list(getattr(getattr(g, "brake", None), "hooks", []) or []),
                      "assumed": list((getattr(getattr(g, "brake", None), "off", None) or {}).get("assumed") or []),
                      "incomplete": dict((getattr(getattr(g, "brake", None), "off", None) or {}).get("incomplete") or {}),
                      "denied": getattr(g, "brake_denied", 0)},
            "burst": {"on": getattr(g, "burst", None) is not None, "why": getattr(g, "burst_why", None),
                      **(g.burst.status() if getattr(g, "burst", None) is not None else {})},
            "still": _still_now(g),
            # gatefix4: la barrera del núcleo contra procesos nuevos (seccomp) y los intentos que vio la de Python
            "no_processes": {"kernel": bool(_seccomp_state.get("on")), "why": _seccomp_state.get("why"),
                             "abi": _seccomp_state.get("abi"), "log": bool(_seccomp_state.get("log")),
                             "refused": sorted(_refused_where)[:20]},
            "switches": _switches_now(g), "sysctl": _sysctl_now(g), "runs": _runs_now(g),
            "silenced": vitals.silenced_status(5),
            # gate-vuelve (2): lo que el núcleo no aceptó y no se vuelve a cargar en este arranque (arx doctor: FAIL)
            "programs_sealed": sorted(str(v) for v in bpflsm.sealed_now().values()),
            # zonas: /tmp y /var/tmp de la raíz (y las añadidas), en el núcleo por su carpeta o por marcas de fanotify
            "cover": {"kernel": bool(g.bpf is not None and getattr(g.bpf, "walking", False)),
                      "levels": int(getattr(g.bpf, "walk_depth", 0) or 0) if g.bpf is not None else 0,
                      "kernel_roots": sorted(getattr(g.bpf, "roots", None) or {}) if g.bpf is not None else [],
                      "kernel_out": dict(getattr(g, "bpf_roots_out", None) or {}), "tops": list(g.tops),
                      "rounds": getattr(getattr(g, "rounds", None), "state", ""),
                      "marks": g.dir_marks, "cap": g.dir_cap(), "unlimited": bool(getattr(g, "unlimited", False)),
                      "capped": getattr(g, "dirs_capped", None), "unread": getattr(g, "dirs_unread", None)}})
        # para enseñarlo (arx gate status); lo que vale es lo sellado (Gate.keep_loose)
        if getattr(g, "apart", None) is not None:
            st["learning"] = g.apart.shown()
        if getattr(g, "breaks", None) is not None:
            st["watching"] = g.breaks.shown()
        for old in ("avalanche", "apart", "breaks"):     # de antes: ya no se lee
            st.pop(old, None)

    if not _update_state(fill):
        return       # el cerrojo, ocupado: la vez siguiente (la firma no queda guardada)
    g._saved_sig = sig   # solo ya escrito: un estado que no cupo se reintenta (P4)


def _still_fds(g) -> list[int]:
    s = getattr(getattr(g, "still", None), "still", None)
    return [*s.fds, *s.links.values()] if s is not None else []


def _gate_bpf_fds(g) -> list[int]:
    """Los objetos BPF que tiene el gate fuera de la autoprotección: el freno (sus enlaces van aparte: se enganchan y se
    sueltan según haga falta), lo que mantiene parado, las ráfagas, el anillo urgente y el backend."""
    from arx.modules import bpfring
    brake, burst = g.brake, getattr(g, "burst_own", None)
    return [*(getattr(brake, "fds", None) or []), *(getattr(brake, "links", None) or {}).values(), *_still_fds(g),
            *(burst.own_fds() if burst is not None else []), *bpfring.own_fds(),
            *_custody_fds(getattr(g, "keeper", None)),
            *(fd for fd in (getattr(g.bpf, k, None) for k in ("protect_fd", "denied_fd", "zones_fd", "prog_fd",
                                                              "link_fd", "hb_fd"))
              if isinstance(fd, int) and fd >= 0)]


def _custody_fds(keeper) -> list[int]:
    book = getattr(keeper, "custody", None)
    return book.own_fds() if book is not None else []


def _still_now(g) -> dict:
    """Lo que mantiene parado lo que Arx paró: por qué camino del núcleo, qué no cubre aquí y cuántas veces negó."""
    from arx.modules import hookmode
    s = getattr(getattr(g, "still", None), "still", None)
    return {"on": s is not None, "why": getattr(g, "still_why", None), "how": hookmode.mode() if s else None,
            "missing": list(s.missing) if s else [], "told": s.told if s else None, "denied": getattr(g, "still_denied", 0)}


SESSION_EXEC_GAP_S = 30.0


# ── el guardián despierta con lo que anota el gate (P0-2) ─────────────────────
# Un exec de sesión desde un sitio escribible o una denegación despiertan al guardián al instante: lo decide arx-gate,
# en otro proceso, y lo deja en gate_events.jsonl; aquí, un inotify sobre su directorio y una lectura de lo nuevo.
WAKE_ACTIONS = (b'"action": "session_exec"', b'"action": "denied"', b'"action": "pending"', b'"action": "bait"',
                b'"action": "brake_denied"', b'"action": "kernel_code"', b'"action": "break_ask"', b'"action": "break_open"',
                b'"action": "secrets_wait"', b'"action": "gate_gave_up"', b'"action": "kernel_switch"',
                b'"action": "resume_denied"', b'"action": "resume_again"', b'"action": "self_version_drop"',
                b'"action": "custody_request"')          # quien puede firmarla tiene 30 minutos
# y con estas, solo se apunta qué cuentas tiene el gate y hasta cuándo su ventana (selfprotect.follow_accounts), sin barrer
ACCOUNT_ACTIONS = (b'"action": "self_account_activated"', b'"action": "self_accounts_adopted"',
                   b'"action": "self_accounts_follow"', b'"action": "self_unlock"', b'"action": "self_lock"')
_wake_state: dict = {"mode": "off", "wakes": 0}


def wake_watch_start(wake) -> bool:
    from arx.modules import events
    libc = events._libc()
    path = str(events_path())
    directory = os.path.dirname(path)
    if libc is None or not os.path.isdir(directory):
        return False
    fd = libc.inotify_init1(0o4000 | 0o2000000)            # IN_NONBLOCK | IN_CLOEXEC
    if fd < 0:
        return False
    # MODIFY|CREATE|MOVED_TO|ONLYDIR
    if libc.inotify_add_watch(fd, os.fsencode(directory), 0x2 | 0x100 | 0x80 | 0x01000000) < 0:
        os.close(fd)
        return False
    name = os.fsencode(os.path.basename(path))

    def size_now():
        try:
            return os.stat(path).st_size
        except OSError:
            return 0

    off = size_now()

    def follow():
        try:
            from arx.modules import selfprotect
            selfprotect.follow_accounts()
        except Exception as _err:  # noqa: BLE001 - lo verá el barrido
            vitals.swallowed("gate.wake_watch_start.follow", _err)

    def loop():
        nonlocal off                         # lo ya leído, también si este hilo vuelve a empezar (vitals.keep)
        follow()                             # lo que cambió antes de mirar aquí: `off` ya no lo enseña
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        while _wake_state["mode"] == "on":
            if not poller.poll(1000):
                continue
            hit = False
            try:
                data = os.read(fd, 64 * 1024)
            except OSError as err:
                if err.errno not in (errno.EAGAIN, errno.EINTR):
                    raise                    # siempre fallaría: se cuenta, y vuelve a empezar cada vez más despacio
                data = b""
            pos = 0
            while pos + 16 <= len(data):
                _wd, _mask, _cookie, ln = struct.unpack_from("iIII", data, pos)
                hit = hit or data[pos + 16:pos + 16 + ln].split(b"\0", 1)[0] == name
                pos += 16 + ln
            if not hit:
                continue
            size = size_now()
            if size < off:
                off = 0                      # rotado
            try:
                with open(path, "rb") as f:
                    f.seek(max(off, size - (1 << 20)))
                    chunk = f.read(1 << 20)
            except OSError:
                continue
            off = size
            if any(a in chunk for a in WAKE_ACTIONS):
                _wake_state["wakes"] += 1
                try:
                    wake("gate")
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("gate.wake_watch_start.loop", _err)
                    pass
            if any(a in chunk for a in ACCOUNT_ACTIONS):
                follow()                     # detrás: puede esperar al gate
        os.close(fd)

    _wake_state["mode"] = "on"
    threading.Thread(target=vitals.keep, args=(loop,), name="arx-gatewake", daemon=True).start()
    return True


RESTART_EXIT = 75  # salir para volver a empezar sin las marcas de zonas (systemd reinicia: Restart=on-failure)
GATE_TAKEN_EXIT = 76   # otro gate de Arx vivo tiene el socket: este se va sin quitárselo (RestartPrevent/SuccessExitStatus)
# lo que la unidad del gate declara de sus topes y de su puntuación para el OOM: lo que el gate repone en cada vuelta
GATE_MEMORY_MAX_TEXT, GATE_MEMORY_MAX = "512M", 512 << 20
GATE_TASKS_MAX = 64
GATE_OOM_SCORE = -1000
GATE_LIMITS = {"memory.max": GATE_MEMORY_MAX, "memory.high": None, "memory.swap.max": None, "pids.max": GATE_TASKS_MAX}


# H1 de rev-clase7: la copia de escritura del árbol de cgroups (cgroupfs.LimitFiles), abierta una vez al arrancar: solo
# la usan HeldSliceLimits y keep_own_limits, y solo para los topes del gate y del slice de Arx. La unidad del gate no
# lleva ReadWritePaths= de cgroups: en su espacio de montajes no hay nada montado debajo de /sys/fs/cgroup
_limit_files: dict = {"files": None, "why": None}


def _own_cgroup_rel(proc: str = "/proc/self", kept: "cgroupfs.KeptFiles | None" = None) -> str | None:
    try:
        if kept is not None:
            text = kept.read(f"{proc}/cgroup", lambda: os.open(f"{proc}/cgroup", os.O_RDONLY | os.O_CLOEXEC), 4096)
        else:
            with open(f"{proc}/cgroup", encoding="ascii", errors="replace", newline="\n") as f:
                text = f.read()
    except OSError:
        return None
    rel = next((line.split("::", 1)[1].strip() for line in text.split("\n") if line.startswith("0::")), None)
    return rel.strip("/") or None if rel else None


def open_limit_files() -> None:
    """Al arrancar el gate, una vez: la copia de escritura de los topes de su cgroup y del slice de Arx. Sin ella (sin
    open_tree o mount_setattr en el núcleo, o fuera de su unidad) esos topes no se reponen, y lo dice su estado
    (`limits`, que muestra arx doctor)."""
    from arx.modules import selfprotect
    if _limit_files["files"] is not None:
        return
    rel = _own_cgroup_rel()
    if not rel or not selfprotect.in_unit_cgroup("/" + rel, "arx-gate.service", unsure=True):
        _limit_files["why"] = "not in its own unit's cgroup (cgroup v2)"
        return
    dirs = [rel]
    slice_rel = os.path.relpath(selfprotect.CGROUP, selfprotect.CGROUP_ROOT)
    if rel.rpartition("/")[0] == slice_rel:
        dirs.append(slice_rel)
    why = None
    for path in (selfprotect.CGROUP_ROOT, os.path.join(selfprotect.CGROUP_ROOT, "unified")):
        try:
            _limit_files.update(files=cgroupfs.LimitFiles(path, dirs), why=None)
            return
        except OSError as e:
            why = why or f"{type(e).__name__}: {e.strerror or e}"[:160]
    _limit_files.update(files=None, why=why)


def keep_own_limits(limits: dict | None = None, oom: int = GATE_OOM_SCORE, cgroup_root: str = "/sys/fs/cgroup",
                    proc: str = "/proc/self", files=None, kept: "cgroupfs.KeptFiles | None" = None) -> list[str]:
    """Los topes del cgroup de este proceso y su puntuación para el OOM, como los declara su unidad (los del gate, si no
    se dicen otros; None: sin tope): lo que esté por debajo (un set-property, un drop-in) se vuelve a escribir. Lo que
    repuso: ["memory.high=8388608", "oom_score_adj=500"…]. Con `files` (el gate: su LimitFiles), de ahí; si no (el
    guardián), por la raíz abierta del árbol (selfprotect._cg_at, su copia de escritura si la tiene), nunca por la
    ruta. Con `kept` (el hilo de los topes), los ficheros quedan abiertos de una vuelta a otra: mirarlos es leerlos."""
    from arx.modules import selfprotect
    limits = GATE_LIMITS if limits is None else limits
    out = []
    rel = _own_cgroup_rel(proc, kept)
    if rel:
        def opened(name: str, flags: int) -> int:
            if files is not None:
                return files.open(rel, name, flags)
            with selfprotect._cg_at(os.path.join(cgroup_root, rel, name)) as (r, at):
                return r.open(at, flags)

        for name, want in limits.items():
            once = cgroupfs.KeptFiles() if kept is None else kept
            try:   # la clave lleva el cgroup: si este proceso cambia de cgroup, son otros ficheros
                cur = once.read((rel, name), lambda name=name: opened(name, os.O_RDWR)).strip()
            except OSError:
                continue
            finally:
                if once is not kept:
                    once.close()
            have = float("inf") if cur == "max" else (int(cur) if cur.isdigit() else None)
            if have is None or have >= (float("inf") if want is None else want):
                continue
            try:
                fd = opened(name, os.O_WRONLY | os.O_TRUNC)
                try:
                    os.write(fd, b"max" if want is None else str(want).encode())
                finally:
                    os.close(fd)
                out.append(f"{name}={cur}")
            except OSError:
                continue
    try:
        if kept is not None:
            cur = kept.read(f"{proc}/oom_score_adj",
                            lambda: os.open(f"{proc}/oom_score_adj", os.O_RDONLY | os.O_CLOEXEC)).strip()
        else:
            with open(f"{proc}/oom_score_adj", encoding="ascii", errors="replace", newline="\n") as f:
                cur = f.read().strip()
        if cur != str(oom):
            kernel_set(f"{proc}/oom_score_adj", oom)
            out.append(f"oom_score_adj={cur}")
    except OSError:
        pass
    return out


class HeldSliceLimits:
    """Los topes del slice de Arx (memory.high, memory.max, memory.swap.max, pids.max), con sus ficheros abiertos de
    antemano: mirarlos y reponerlos no abre nada ni apenas pide memoria (con un memory.high rebajado encima, cada
    página nueva le cuesta al gate un frenazo del núcleo). S1: el slice de Arx no tiene topes (los de cada unidad
    bastan): uno puesto desde fuera vuelve a «max»."""

    NAMES = ("memory.high", "memory.max", "memory.swap.max", "pids.max")

    def __init__(self, root: str | None = None, files=None):
        """`files`: la copia de escritura del gate (LimitFiles); `root`, un árbol de prueba (por la ruta)."""
        from arx.modules import selfprotect
        self.fds: dict = {}
        self.own = cgroupfs.KeptFiles()       # los de su propia unidad (keep_own_limits), también abiertos
        # si este proceso está en su unidad (recorre /proc) se calcula aparte, después de reponer: nunca antes de
        # escribir
        self.in_unit: bool | None = None
        if files is not None:
            rel = os.path.relpath(selfprotect.CGROUP, selfprotect.CGROUP_ROOT)
            for name in self.NAMES:
                try:
                    self.fds[(os.path.basename(rel), name)] = files.open(rel, name)
                except OSError:
                    continue
            return
        if root is None:
            return
        for d in selfprotect._slices_above(root)[:1]:   # el de Arx; encima, la raíz
            for name in self.NAMES:
                try:
                    with selfprotect._cg_at(os.path.join(d, name)) as (r, rel):
                        self.fds[(os.path.basename(d), name)] = r.open(rel, os.O_RDWR)
                except OSError:
                    continue

    def keep(self) -> list[str]:
        out = []
        for (slice_, name), fd in self.fds.items():
            try:
                cur = os.pread(fd, 32, 0).strip()
            except OSError:
                continue
            if cur in (b"", b"max"):
                continue
            try:
                os.pwrite(fd, b"max", 0)
            except OSError:
                continue
            out.append(f"{slice_}/{name}={cur.decode(errors='replace')}")
        return out

    def refresh(self) -> None:
        """Lo que pide recorrer /proc (si este proceso está en su unidad), una vez."""
        from arx.modules import selfprotect
        if self.in_unit is None:
            self.in_unit = selfprotect.in_own_unit("arx-gate.service")

    def close(self) -> None:
        for fd in self.fds.values():
            with contextlib.suppress(OSError):
                os.close(fd)
        self.fds = {}
        self.own.close()


def _keep_limits(keeper, held: HeldSliceLimits | None = None) -> list[str]:
    """Con la autoprotección puesta y sin ventana abierta: los topes del slice de Arx (lo primero: con los ficheros ya
    abiertos, `held`) y los topes y el OOM que declara su unidad (keep_own_limits), y lo repuesto, a sus avisos."""
    from arx.modules import selfprotect
    if not selfprotect.settings(getattr(keeper, "cfg", None))["enabled"] or \
            getattr(keeper, "unlocked_until", 0.0) > time.time():
        return []
    accepted = (getattr(keeper, "auth", None) or {}).get("unit_limits") or {}
    if held is not None:
        # lo primero, sin abrir nada
        above = held.keep() if held.in_unit else []
        held.refresh()
        if not held.in_unit:
            return []
    else:
        if not selfprotect.in_own_unit("arx-gate.service"):
            return []
        above = selfprotect.keep_slices()
    files = _limit_files["files"]
    kept = {"kept": held.own} if getattr(held, "own", None) is not None else {}
    # sin su copia de escritura no repone sus topes (lo dice su estado: `limits`); su OOM, sí
    restored = keep_own_limits(selfprotect.declared_limits(GATE_LIMITS, accepted.get("arx-gate.service")),
                               files=files, **kept) if files is not None else keep_own_limits({}, **kept)
    if restored or above:
        with keeper.lock:
            if restored:
                keeper.events.append({"at": time.time(), "action": "self_limits_restored", "what": restored[:8]})
            if above:
                keeper.events.append({"at": time.time(), "action": "self_slice_limits_restored", "what": above[:8]})
    return restored + above


# cada cuánto mira el gate sus topes y su OOM (un hilo propio: su bucle puede ir frenado). Es un sondeo porque el núcleo
# no avisa de que alguien escribió memory.high, pids.max u oom_score_adj; con los ficheros abiertos, once lecturas
LIMITS_EVERY_S = 0.5


def _limits_watch(keeper, stop: threading.Event) -> threading.Thread | None:
    """El hilo que mantiene los topes y el OOM de su unidad (arx-gate-limits), aparte del bucle: con un memory.high
    rebajado el núcleo frena cada paso del bucle, y este hilo, que apenas pide memoria, los repone enseguida."""
    def loop():
        held = HeldSliceLimits(files=_limit_files["files"])
        with contextlib.suppress(Exception):
            held.refresh()
        try:
            while not stop.wait(LIMITS_EVERY_S):
                try:
                    _keep_limits(keeper, held)
                except Exception as _err:  # noqa: BLE001 - mirar los topes nunca tumba al gate
                    vitals.swallowed("gate._limits_watch.loop", _err)
        finally:
            held.close()
    t = threading.Thread(target=loop, name="arx-gate-limits", daemon=True)
    try:
        t.start()
    except RuntimeError:
        return None
    return t


def throttle_mark(cgroup_root: str = "/sys/fs/cgroup", proc: str = "/proc/self",
                  kept: "cgroupfs.KeptFiles | None" = None) -> int | None:
    """Cuántas veces ha frenado el núcleo a este proceso por topes de memoria: memory.events (high y max) de su cgroup
    y de cada uno de encima (el frenado lo paga el proceso, pero lo cuenta el cgroup que tiene el tope: uno en el
    slice de encima frena al gate desde arriba). None si no se sabe. Con `kept` (el vigía, que lo mira cada segundo), los
    ficheros quedan abiertos de una vuelta a otra."""
    rel = _own_cgroup_rel(proc, kept)
    if not rel:
        return None
    total, seen, parts = 0, False, [p for p in rel.split("/") if p]
    from arx.modules import selfprotect
    for i in range(len(parts), 0, -1):
        try:
            path = os.path.join(cgroup_root, *parts[:i], "memory.events")
            if kept is None:
                text = selfprotect._cg_text(path)
            else:
                def opened(path=path):
                    with selfprotect._cg_at(path) as (r, at):
                        return r.open(at, os.O_RDONLY)
                text = kept.read(path, opened, 4096)
            ev = dict(line.split(None, 1) for line in textlines(text) if " " in line)
            total += int(ev.get("high", 0)) + int(ev.get("max", 0))
            seen = True
        except (OSError, ValueError):
            continue
    return total if seen else None


def _stuck(pending_s: float, throttled_s: float | None) -> bool:
    """¿La decisión en curso lleva lo bastante sin contestar para soltar el grupo? Más de STALL_S; si el núcleo frenó al
    gate por sus topes de memoria hace menos de STALL_THROTTLED_S, más de STALL_THROTTLED_S."""
    if pending_s <= STALL_S:
        return False
    if throttled_s is not None and throttled_s < STALL_THROTTLED_S:
        return pending_s > STALL_THROTTLED_S
    return True


_wake: list = []      # la tubería que despierta al bucle, mientras el servicio corre
_wake_lock = threading.Lock()   # quien escribe en ella desde otro hilo no la encuentra a medio cerrar


def _drop_wake() -> None:
    """Al acabar el servicio: las señales ya no escriben en la tubería, y se cierra."""
    while _wake:
        with _wake_lock:
            r, w = _wake.pop()
        try:
            if (now := signal.set_wakeup_fd(-1)) not in (w, -1):
                signal.set_wakeup_fd(now)      # la de otro, como estaba
        except ValueError:                     # fuera del hilo principal no se puso ninguna
            pass
        for fd in (r, w):
            os.close(fd)


def _wake_loop() -> None:
    """Despierta al bucle desde otro hilo. La señal ya lo despertó una vez, pero quien decide si el gate se va es el
    hilo de la política, un momento después: sin esto el bucle volvía a dormir hasta POLL_MS y la parada, que en sí
    dura décimas, tardaba dos segundos más. Nunca desde un manejador de señal (toma un cerrojo)."""
    with _wake_lock:
        if _wake:
            try:
                os.write(_wake[-1][1], b"\0")
            except OSError:
                pass     # llena: el bucle ya tiene con qué despertarse


def _stop_on_signals(g: Gate) -> None:
    """SIGTERM (systemd al parar o reiniciar) y SIGINT: el bucle termina en su vuelta y suelta los grupos en orden
    (Gate.release). Sin esto, la acción por defecto mataba el proceso a mitad y el núcleo soltaba los grupos al revés.
    El aviso llega aunque el bucle esté en select: set_wakeup_fd escribe en una tubería que el bucle vigila."""
    try:
        r, w = os.pipe()
        for fd in (r, w):
            os.set_blocking(fd, False)
            os.set_inheritable(fd, False)
        signal.set_wakeup_fd(w, warn_on_full_buffer=False)
        _wake.append((r, w))
    except (OSError, ValueError):
        r = -1
    g.wake_fd = r

    def stop(signum, _frame) -> None:
        # R7a: solo se apunta. g.stop.set() toma el cerrojo del Event (no reentrante): si la señal llegaba con el hilo
        # principal dentro de g.stop, el manejador se quedaba esperándolo, y la parada con él. El bucle (despierto por
        # el wakeup_fd) y el vigía (cada segundo) lo convierten en g.stop fuera de aquí: _take_stop_signal
        if getattr(g.stop, "at", 0) is None:
            g.stop.at = time.monotonic()   # el plazo de la parada cuenta desde la señal
        g.stop_signal = signum   # parar lo pidió systemd (o tú): salir no es un fallo (ver _watch_stop)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, stop)
        except (OSError, ValueError):
            pass


def _stop_policy(g: Gate, keeper) -> None:
    """El SIGTERM del gate lo decide su política (selfprotect.GateStopPolicy: un apagado, una transacción del paquete de
    Arx con su permiso o la ventana): si se va, la parada ordenada de siempre (_take_stop_signal); si no, lo anota y
    sigue. SIGINT sigue parando (lo manda solo quien tiene el gate en primer plano)."""
    from arx.modules import selfprotect

    def leave(why) -> None:
        if why == "unlocked":
            # la ventana de una cuenta es de ESTE gate: el que arranque no la hereda (lo dice al arrancar)
            try:
                os.makedirs(os.path.dirname(WINDOW_LOST), exist_ok=True)
                config.write_file(WINDOW_LOST, "1\n")
            except OSError as _err:
                vitals.counted("gate._stop_policy.leave", _err)
        if getattr(g.stop, "at", 0) is None:
            g.stop.at = time.monotonic()   # esperar al guardián también cuenta en el plazo de la parada
        if why != "shutdown":
            try:
                keeper.wait_followed()     # las cuentas que cambiaron con este gate, apuntadas antes de que otro arranque
            except Exception as _err:  # noqa: BLE001 - esperar al guardián nunca impide parar
                vitals.swallowed("gate._stop_policy.leave", _err)
        g.stop_signal = signal.SIGTERM
        _wake_loop()

    def refused(entry: dict) -> None:
        with keeper.lock:
            keeper.events.append({"at": time.time(), "action": "self_gate_stop_refused",
                                  "detail": str(entry.get("detail") or "")[:300]})
    try:
        policy = selfprotect.GateStopPolicy(keeper, getattr(keeper, "cfg", None) or g.cfg, record=refused,
                                            on_leave=leave)
        policy.install()
        g.stop_policy = policy
        keeper.give_way = policy.leave   # el que ya no es el de su unidad, al apagar la autoprotección (Keeper._pass_on)
    except Exception as _err:  # noqa: BLE001 - sin política, el SIGTERM para como antes (_stop_on_signals)
        vitals.swallowed("gate._stop_policy", _err)


WINDOW_LOST = "/run/arx/gate-window-lost"


def _say_window_lost() -> None:
    """El gate que arranca tras irse el de antes dentro de la ventana de una cuenta: esa ventana no pasa a este (por
    seguridad), y se dice en su diario. La marca solo pone la línea: no decide nada."""
    try:
        os.unlink(WINDOW_LOST)
    except OSError:
        return
    print(tr("▸ gate: the window an account opened was the previous gate's; it closed with this restart (to stop or "
             "restart Arx again, open it again:  arx protect unlock)"), flush=True)


def _take_stop_signal(g) -> bool:
    """La señal de parar que apuntó el manejador, hecha g.stop aquí, fuera de él (R7a). True si hay que parar."""
    if getattr(g, "stop_signal", None) is not None and not g.stop.is_set():
        g.stop.set()
    if g.stop.is_set():
        _vigil["stop"].set()   # parando: lo que los hilos dejen de hacer ya no es un hilo muerto
    return g.stop.is_set()


def _decided_to_leave(g) -> None:
    """El gate se va (su parada la aceptó él: su política, un apagado, la ventana o el paquete) y ya dejó el conjunto
    de los secretos: su latido en el núcleo vence ya (SelfGuard.leaving). Así, si la salida pasa del TimeoutStopSec de
    la unidad, el SIGKILL de pid 1 pasa en vez de negarse a un proceso que ya se está yendo (y systemd no se queda en
    «stop-sigterm» con él). Después de dejar el conjunto, nunca antes: un SIGKILL antes lo dejaría sin nadie vivo."""
    _vigil["stop"].set()
    sg = getattr(getattr(g, "keeper", None), "sg", None)
    if sg is None or getattr(g, "leaving_marked", False):
        return
    g.leaving_marked = True
    try:
        sg.leaving()
    except Exception as _err:  # noqa: BLE001 - la parada sigue igual
        vitals.swallowed("gate._decided_to_leave", _err)


def _cfg_sig() -> tuple:
    """La firma de lo que cambia el comportamiento del gate: la configuración y su estado (modo visto, `arx gate prevent`)."""
    out = []
    for where in (config.config_path, _state_path, lambda: config.state_dir() / "guard_mode.json", admins_path):
        try:   # la ruta también dentro: sin directorio de configuración o de estado, None, como un fichero que no está
            out.append(statsig.sig(os.stat(where())))
        except OSError:
            out.append(None)
    return tuple(out)


def keeps_verifier() -> bool:
    """¿Este servidor se gobierna con cuentas? Entonces el gate es quien las comprueba y no puede irse aunque lo demás
    esté apagado: la CLI no vuelve al disco si el gate mandaba (revisión 0.1.2, O5)."""
    from arx import accounts
    return accounts.exist() or accounts.governs_mark()


def _cgroup_names(root: str | None = None) -> dict[int, str]:
    """{id del cgroup: unidad o «user-N.slice»} de lo que corre ahora (servicios y sesiones de usuario)."""
    from arx.modules import bpflsm, selfprotect
    out = dict(service_cgroups(root=root))
    with selfprotect._cg_view(os.path.join(root or bpflsm.CGROUP_ROOT, "user.slice")) as (r, base, _real):
        try:
            names = [n for n, _isdir in r.listdir(base)] if r is not None else []
        except OSError:
            names = []
        for name in names:
            if re.fullmatch(r"user-\d+\.slice", name):
                with contextlib.suppress(OSError):
                    out[r.stat(selfprotect._rel(base, name)).st_ino] = name
    return out


def stale_denial_events(path: str, tops=()) -> list[dict]:
    """0.1.2 (gatepin): lo que el núcleo negó con el backend fijado de un gate que ya no está, y que nadie contó, como
    eventos del gate (al registro, como cualquier negación). Una sesión de usuario sale como sesión de esa cuenta."""
    from arx.modules import bpflsm
    got, _mid = bpflsm.stale_denials(path)
    if not got:
        return []
    names = _cgroup_names()
    out = []
    for d in got:
        w = kernel_who(names.get(d["cgroup"]) or "?", d.get("uid"))
        who = w.get("unit") or f"uid {w.get('uid')}"
        out.append({"at": time.time(), "path": None, "ino": d["ino"], "pid": None, "who": w,
                    "why": tr("{who} tried to run a file from a writable place ({zone})", who=who, zone="tmpfs")
                    + tr(" · denied in the kernel while the gate was not running"),
                    "action": "denied", "mode": "prevent", "count": d["n"], "backend": "bpf-lsm", "tops": list(tops)})
    return out


def _drop_stale_gate_pins(keeper) -> None:
    """0.1.2 (gatepin): lo que un gate anterior fijó en el conjunto de la autoprotección, fuera (este gate no decide
    exec en el núcleo). El núcleo solo lo deja al gate registrado; si aún no lo está, se quita en la pasada siguiente."""
    from arx.modules import bpflsm
    sec = getattr(keeper, "sec", None)
    if sec is None or not sec.pinned or not sec.path or not os.path.exists(os.path.join(sec.path, "g_link")):
        return
    with contextlib.suppress(OSError):
        got = stale_denial_events(sec.path)
        bpflsm.drop_gate_pins(sec.path)      # solo lo quitado se apunta (sin duplicados si hay que reintentar)
        if got:
            with keeper.lock:
                keeper.events.extend(got)
        sec.prune_ids()


def _gate_taken(pid: int) -> int:
    """Otro gate de Arx sigue vivo con su socket: este se va sin quitárselo, y lo dice."""
    print(tr("⚠ gate: another Arx gate (pid {pid}) is running and holds its socket: this one leaves without taking "
             "its place", pid=pid), flush=True)
    return GATE_TAKEN_EXIT


def _switches(cfg: dict | None):
    """Los interruptores del núcleo que usan los programas de Arx, puestos antes de cargar ninguno (ftguard), y antes
    aún el programa que los mantiene (sysctlguard)."""
    from arx.modules import bpflsm, ftguard, selfprotect, sysctlguard
    fg = ftguard.Guard()
    wanted = selfprotect.settings(cfg if cfg is not None else {})["enabled"]
    fg.cg = sysctlguard.SysctlGuard()
    fg.early = fg.cg.round(wanted and bpflsm.available()[0])
    if not fg.start(wanted):
        print(tr("⚠ gate: no kernel program is loaded ({why}): the gate goes on with fanotify", why=fg.why()),
              flush=True)
    return fg


def _verifier_only(cfg: dict | None, fg=None, opens: str = "off") -> int:
    """Lo mínimo del gate cuando lo demás está apagado o no puede arrancar aquí: el socket de las cuentas y la
    autoprotección (si el núcleo la admite), con su vigía de systemd. `opens`: por qué no mira las aperturas."""
    from arx.modules import selfprotect
    _barriers()                      # gatefix4, también aquí: ni la red de Python ni seccomp dejan crear un proceso
    fg = fg if fg is not None else _switches(cfg)
    selfprotect.start_unit_cache()   # revisión de gatefix (9): systemd por D-Bus, en su hilo; el gate no lanza nada
    _open_kept()
    keeper = selfprotect.Keeper(cfg if cfg is not None else selfprotect.gate_config(),
                                watch_path=str(config.state_dir() / "watch.json"))
    if getattr(keeper, "kept", None) is not None:
        keeper.kept.brake = lambda: (None, True)     # aquí no hay freno, ya se sabe: el de un gate anterior se quita
    _ready_state["hook"] = lambda k=keeper: _anchor_ready(k)   # gate-vuelve (1): READY, al núcleo
    config.set_in_force(getattr(keeper, "in_force_here", None))   # en el gate, lo en vigor: lo que él tiene avalado
    stateseal.hold(getattr(keeper, "manifest_holds", None))      # y de lo que decide, las huellas de su manifiesto
    keeper.fg = fg
    from arx.modules import gatesign
    keeper.signer = gatesign.Signer(keeper, starting=True)   # 0.1.2: las llaves que firman (tras el primer repaso)
    keeper.opens = lambda: {"mode": opens}
    keeper.extra_fds = lambda: _custody_fds(keeper)
    if not keeper.serve() and getattr(keeper, "taken_by", None) is not None:
        keeper.signer.close()
        keeper.abandon()
        kept.close_book()
        return _gate_taken(keeper.taken_by)
    limits_stop = threading.Event()
    going = types.SimpleNamespace(stop=limits_stop, stop_signal=None, wake_fd=-1, keeper=keeper)
    _stop_on_signals(going)          # la parada de systemd pasa por el `finally`, como en el gate completo
    try:
        keeper.start_follow()
        keeper.sync()
        _open_custody(keeper)
        keeper.signer.note_held()
        _limits_watch(keeper, limits_stop)
        _drop_stale_gate_pins(keeper)    # gatepin: sin bloqueo previo, nada del gate anterior sigue negando
        if (desk := getattr(keeper, "desk", None)) is not None:
            desk.start()                # lo que está en custodia, cerrado antes de decir que está listo
        _sd_notify("READY=1")
        tpmseal.set_budget(LOOP_TPM_BUDGET_S, everywhere=True)   # ya en marcha: el TPM, menos que el watchdog
        print(tr("▸ Arx gate: only the account checks and self-protection (the rest is off or unavailable here)"),
              flush=True)
        while not _rest(going, 2.0):
            kept.beat_due()
            keeper.sync()
            _drop_stale_gate_pins(keeper)
            got = keeper.poll()
            if got:
                _append_events(_kernel_paths(got))
            _look_threads()
            if _beats(keeper):
                _sd_notify("WATCHDOG=1")
                keeper.alive()
            keeper.check_runs()
    except KeyboardInterrupt:
        pass
    finally:
        _vigil["stop"].set()
        limits_stop.set()
        _leave_kept(keeper, _why_it_goes(keeper))
        with contextlib.suppress(Exception):
            keeper.leave_secrets()
        _decided_to_leave(going)
        keeper.close()
    return 0


def _rest(g, s: float) -> bool:
    """Esperar `s`, o hasta la señal de parar. True si hay que parar."""
    if g.wake_fd >= 0:
        fdwait.readable(g.wake_fd, s)
    else:
        time.sleep(s)
    return _take_stop_signal(g)


def _open_kept() -> None:
    """0.1.3 (kept): antes de cargar nada, el latido de lo que seguirá en el núcleo sin este gate. Late un hilo hasta que el
    bucle lo releva."""
    book = kept.open_book()
    if book is not None:
        book.start_beating()


COMES_BACK = ("package", "soft-reboot")      # se va con permiso y vuelve: los servicios se reinician con él fuera


def _why_it_goes(keeper) -> str | None:
    """Con qué permiso se va este gate (None: se reinicia, o cayó)."""
    try:
        reason = keeper._exit_reason()
        return "alone" if reason in COMES_BACK and keeper.last_out() else reason
    except Exception as _err:  # noqa: BLE001 - sin saberlo, como un reinicio
        vitals.swallowed("gate._why_it_goes", _err)
        return None


def _open_custody(keeper) -> None:
    """Lo que dejó en custodia el gate anterior, que sigue decidiendo, pasa a este. Sin nada, no carga nada."""
    from arx.modules import custodybook
    try:
        if (desk := getattr(keeper, "desk", None)) is not None:
            desk.mine()                 # desde aquí, lo que lea este proceso no se lo pregunta a su propio socket
        keeper.custody = custodybook.Book(keeper)
    except Exception as _err:  # noqa: BLE001 - el gate sigue con lo demás, y lo fijado sigue decidiendo
        vitals.swallowed("gate._open_custody", _err)


def _leave_kept(keeper, reason: str | None) -> None:
    """Lo fijado, aún registrado en el conjunto: sigue hasta que el gate vuelva, o fuera todo si se va con permiso. Lo que
    está en custodia sigue cerrado para el gate siguiente, salvo al quitar Arx (o volver a una versión anterior) con las dos
    firmas: lo sabe el escritorio (custody.Desk.leave), y va antes que el libro."""
    desk, book = getattr(keeper, "desk", None), getattr(keeper, "custody", None)
    for leave in (desk is not None and (lambda: desk.leave(reason in ("off", "remove"))), book is not None and book.handover):
        try:
            if leave:
                leave()
        except Exception as _err:  # noqa: BLE001 - lo demás se suelta igual
            vitals.swallowed("gate._leave_kept", _err)
    stays = getattr(keeper, "kept", None)
    if stays is None:
        return
    try:
        left = stays.leave(reason)
        if reason in COMES_BACK and (kc := getattr(keeper, "kc", None)) is not None:
            kc.set_powers_on(False)      # lo que un servicio no había hecho nunca: con todo reiniciándose, no se niega
    except Exception as _err:  # noqa: BLE001 - lo demás se suelta igual
        vitals.swallowed("gate._leave_kept", _err)
        return
    if left:
        print(tr("⚠ gate: still pinned in the kernel ({names}); it no longer refuses anything", names=", ".join(left)),
              flush=True)


THREADS_EVERY_S = 1.0      # cada cuánto mira el vigía a los demás hilos (turns.PAUSE_S lo da por parado mucho después)
WRITER_IDLE_S = 60.0       # y el escritor, sin que nadie lo despierte
GIVE_UP_EVERY_S = 3600.0   # un gate que se arrancó otra vez por un hilo suyo no lo repite antes de esto: seguiría igual
GIVE_UP_AGAIN_S = 60.0     # sin poder apuntarlo (o ya hecho hace poco), se vuelve a mirar en esto
_giving_up: dict = {"done": False, "next": 0.0}


def _look_threads() -> None:
    """El vigía, en cada vuelta: los hilos esenciales que pasan de su tope (turns) quedan en el estado, para el guardián; y si uno
    sin el que el gate no hace lo suyo tampoco vuelve en otro tanto, el gate deja de latir (`_beats`) y systemd lo arranca otra
    vez. Como mucho una vez cada GIVE_UP_EVERY_S, apuntado antes en su estado: si arrancar de nuevo no lo arregla, un gate que
    sigue con lo demás vale más que uno que se reinicia sin parar. Cada una va al registro encadenado, y la primera se avisa
    (`findings`): el guardián la lee aunque el gate ya no esté."""
    turns.look()
    name, now = turns.hopeless(), time.monotonic()
    if name is None or now < _giving_up["next"]:
        return
    _giving_up["next"] = now + GIVE_UP_AGAIN_S
    try:
        last = (config.read_json(_state_path(), {}) or {}).get("gave_up")
        if isinstance(last, dict):
            ago = obstime.elapsed(last.get("o"))
            if ago is None or ago < GIVE_UP_EVERY_S:
                ago = time.time() - float(last.get("at") or 0) if ago is None else ago
                if 0 <= ago < GIVE_UP_EVERY_S:
                    return
        row = {"name": name, "at": time.time(), "o": obstime.mark()}
        if not _update_state(lambda st: st.__setitem__("gave_up", row)):
            return
        _append_events([{"at": row["at"], "action": "gate_gave_up", "thread": name, "error": turns.status().get(name, {}).get("error")}])
    except (OSError, TypeError, ValueError) as err:
        vitals.counted("gate._look_threads", err)
        return
    _giving_up["done"] = True
    print(tr("⚠ gate: the thread \"{name}\" does nothing useful and did not come back: starting the gate again", name=name),
          flush=True)


def _beats(keeper) -> bool:
    """¿Late el gate para systemd? Vivo pero sordo no (verificación O-N1), ni con un hilo esencial que ya no vuelve, ni sin
    su vigilante de hilos (threads_vigil): sin él, systemd lo arranca otra vez a los WatchdogSec."""
    return keeper.accept_ok() and not _giving_up["done"] and _vigil_ok()


VIGIL_EVERY_S = 0.5
VIGIL_NOW = ("fanotify",)          # sin él nadie contesta al núcleo: fuera en el acto
VIGIL_LATER = ("accept", "kcover")  # muertos más de un latido, y sin otro en su lugar: fuera
THREAD_EXIT = 70                    # un hilo esencial muerto: systemd lo vuelve a arrancar (Restart=on-failure)
_vigil: dict = {"thread": None, "stop": threading.Event()}


# Quién late en el bucle (su hilo) y cuándo lo hizo por última vez.
_beat: dict = {"thread": None, "at": None, "keeper": None, "stood": 0.0}
KERNEL_STEP_MAX_S = 60.0            # lo más que se espera a que el núcleo termine un paso del bucle


def beat(keeper, now: float | None = None) -> None:
    """El bucle del gate acaba de latir: desde aquí se cuenta lo que calla."""
    _beat.update(thread=threading.current_thread(), at=time.monotonic() if now is None else now, keeper=keeper)


def beat_between(now: float) -> None:
    """Un latido a mitad de una vuelta (selfprotect._advancing), si es del hilo del bucle."""
    if _beat["thread"] is threading.current_thread():
        _beat["at"] = now
        kept.beat_due()                          # y lo fijado, que también cuenta desde el último


def _in_the_kernel(thread) -> bool:
    """¿Espera ese hilo a que el núcleo termine algo suyo? Dentro de una orden larga de bpf, o en una espera que nada
    interrumpe (D, o I en los núcleos que la marcan así): ahí una señal no lo saca antes, y matarlo solo añade otro
    arranque a un equipo que ya va lento."""
    from arx.modules import arxprog, bpflsm
    if thread is None or not thread.is_alive():
        return False
    if bpflsm.in_the_kernel(thread.ident):
        return True
    try:
        return arxprog.stat_fields(f"/proc/self/task/{int(thread.native_id)}/stat")[0] in (b"D", b"I")
    except (OSError, TypeError, ValueError, IndexError):
        return False


def stand_in(now: float) -> bool:
    """El vigilante late por el bucle mientras este espera al núcleo (poner o quitar un programa puede tardar más de
    WatchdogSec con el equipo cargado): hasta KERNEL_STEP_MAX_S desde su último latido; después, systemd decide. Los
    permisos los atienden otros hilos. True si latió."""
    at, keeper = _beat["at"], _beat["keeper"]
    if at is None or not 2 * WATCHDOG_PING_S <= now - at <= KERNEL_STEP_MAX_S or \
            now - _beat["stood"] < WATCHDOG_PING_S or _giving_up["done"]:
        return False
    if not _in_the_kernel(_beat["thread"]) or not keeper.accept_ok():
        return False
    _beat["stood"] = now
    _sd_notify("WATCHDOG=1")
    keeper.alive()
    kept.beat_due()
    return True


def threads_vigil(stop: threading.Event, exit_=os._exit, sleep=time.sleep, now=time.monotonic) -> None:
    """El vigilante de los hilos esenciales del gate (turns.essentials): uno muerto no se queda colgado esperando a que
    nadie lo note. El de fanotify, muerto, saca al gate en el acto; el que atiende conexiones y el de kcover, cuando
    llevan muertos al menos un latido (WATCHDOG_PING_S) y nadie los ha sustituido. El vigía y el escritor los lleva turns
    (se rearrancan solos o dejan de latir)."""
    dead: dict = {}
    while not stop.is_set():
        t_now = now()
        ess = turns.essentials()
        for name in VIGIL_NOW + VIGIL_LATER:
            t = ess.get(name)
            if t is None or t.is_alive():
                dead.pop(name, None)
                continue
            seen = dead.get(name)
            if seen is None or seen[0] is not t:
                seen = dead[name] = (t, t_now)
            if (name in VIGIL_NOW or t_now - seen[1] >= WATCHDOG_PING_S) and not stop.is_set():
                try:
                    print(tr("⚠ gate: its thread \"{name}\" died: the gate leaves and systemd starts it again", name=name),
                          flush=True)
                finally:                      # sin poder escribirlo (el diario caído, el disco lleno), también se va
                    exit_(THREAD_EXIT)
                return
        try:
            if not stop.is_set():
                stand_in(t_now)
        except Exception as err:  # noqa: BLE001 - sin poder latir por el bucle, sigue vigilando los hilos
            vitals.swallowed("gate.threads_vigil", err)
        sleep(VIGIL_EVERY_S)


def _vigil_ok() -> bool:
    """El hilo principal, antes de cada WATCHDOG=1: el vigilante de hilos vive (la primera vez, lo arranca). Parando a
    propósito ya no vigila, y eso no le quita el latido."""
    if _vigil["stop"].is_set():
        return True
    t = _vigil["thread"]
    if t is None:
        t = threading.Thread(target=threads_vigil, args=(_vigil["stop"],), name="arx-gate-vigil", daemon=True)
        try:
            t.start()
        except RuntimeError:
            return False
        _vigil["thread"] = t
    return t.is_alive()


def _watchdog(g, writer) -> None:
    """Vigía: una respuesta que tarda más de STALL_S suelta el grupo, para que el sistema no espere; el escritor, vivo (si
    murió, lo arranca otra vez y lo dice); los repasos de marcas (gaterounds.check); y los demás hilos, por su última vuelta
    útil (_look_threads). Lo que falle de una cosa se cuenta y no se lleva a las demás. Y al parar (gatefix): si el bucle no
    llega a soltar los grupos en STOP_BUDGET_S, o soltarlos tarda más de RELEASE_BUDGET_S, el grupo de permiso se suelta aquí y
    se sale; y lo que viene después (esperar al escritor, lo último que se escribe), tampoco pasa de STOP_TOTAL_S (_watch_stop)."""
    mark = throttled_at = None
    levels = cgroupfs.KeptFiles()    # los memory.events de su cgroup y de los de encima (throttle_mark)

    def braked():
        nonlocal mark, throttled_at
        now_mark = throttle_mark(kept=levels)
        if now_mark is not None and mark is not None and now_mark != mark:
            throttled_at = time.monotonic()   # el núcleo lo frenó por sus topes de memoria: no está colgado
        mark = now_mark if now_mark is not None else mark

    def let_go():
        since, now = g.pending_since, time.monotonic()
        if since and _stuck(now - since, None if throttled_at is None else now - throttled_at):
            try:
                print(tr("⚠ gate: a decision got stuck; releasing every pending exec and restarting"), flush=True)
            finally:                     # también sin dónde decirlo
                fanfd.retire(g.fd)
                os._exit(3)

    # R7a: una señal con el bucle ocupado también para, desde aquí
    def rounds():
        if getattr(g, "rounds", None) is not None:
            g.rounds.check()                 # un repaso que no vuelve: otro hilo sigue con los demás

    def contents():
        if g.privcheck is not None:
            g.privcheck.overdue()            # por si su hilo está parado en una lectura del disco

    jobs = (lambda: _take_stop_signal(g), braked, let_go, contents, writer.check, rounds, _look_threads)
    while not g.stop.wait(THREADS_EVERY_S):
        good = True
        for job in jobs:
            try:
                job()
            except Exception as err:  # noqa: BLE001
                vitals.counted("gate._watchdog", err)
                turns.failed("watchdog", err)
                good = False
        if good:
            turns.mark("watchdog")
    levels.close()
    _watch_stop(g)


class _Trouble:
    """Un fallo de E/S que se repite (el disco sin sitio, de solo lectura, el directorio de estado que ya no está): se
    dice una vez por episodio, no en cada vuelta. fail() es True la primera vez (o si cambia el error); back(), True si
    había un episodio abierto y ya pasó."""

    def __init__(self):
        self.code = None

    def fail(self, e: BaseException) -> bool:
        code = getattr(e, "errno", None) or type(e).__name__
        new, self.code = self.code != code, code
        return new

    def back(self) -> bool:
        had, self.code = self.code is not None, None
        return had


def _drain(dq: collections.deque) -> list:
    """Lo que hay en la cola, sacado en orden (con otro hilo sacando a la vez, sin IndexError)."""
    out = []
    while True:
        try:
            out.append(dq.popleft())
        except IndexError:
            return out


class _Writer:
    """El hilo que escribe lo que el gate decide y ve (arx-gate-writer), fuera del camino de la respuesta. P4/T2 de la
    revisión de tmpleak: no tenía try, y un solo fallo al guardar el estado (sin sitio, cuota, solo lectura, o el
    directorio de estado quitado con su carpeta) lo mataba para siempre: el gate seguía decidiendo sin anotar nada y
    nadie lo veía. Ahora cada vuelta va entera bajo try: un fallo de disco se dice una vez por episodio y se reintenta
    en la vuelta siguiente; y si el hilo muere por otra cosa, el vigía lo vuelve a arrancar y lo dice (check).
    Segunda revisión: nunca dos escritores vivos (Q3: start y check, bajo el mismo cerrojo, y el vigía no arranca nada
    antes del primer start), y uno colgado o lo que la cola descarta también se dice (Q2), al guardián por el socket
    de la autoprotección (health): con el escritor colgado, lo que el gate escribe en disco no llega."""

    def __init__(self, g: Gate):
        self.g = g
        self.thread: threading.Thread | None = None
        self.lock = threading.RLock()   # Q3: arrancar (run_service o el vigía) de uno en uno
        self.tried = False          # Q3: run_service ya intentó arrancarlo (antes, el vigía no hace nada)
        self.started = 0.0          # monotónico: cuándo arrancó el hilo de ahora
        self.error: BaseException | None = None   # por qué murió (o no arrancó) el último
        self.deaths = 0
        self.retry_at = 0.0         # monotónico: desde cuándo se puede volver a arrancar
        self.status_at = 0.0        # monotónico: desde cuándo toca guardar el estado otra vez
        self.trouble = _Trouble()
        self.done_at = 0.0          # monotónico: cuándo terminó la última vuelta
        self.stuck: dict | None = None    # Q2: {"done": done_at al verlo, "since": time.time()} mientras está colgado
        self.drops: dict | None = None    # Q2: el episodio de descartes por cola llena: {"n", "since", "last"}
        self.dropped_seen = 0

    def start(self) -> bool:
        """Arranca el hilo. T4: se guarda solo si arrancó; si no (sin hilos: TasksMax), se dice y lo reintenta el vigía.
        Q3: si ya hay uno vivo, no arranca otro."""
        with self.lock:
            self.tried = True
            if self.thread is not None and self.thread.is_alive():
                return False
            t = threading.Thread(target=self._run, name="arx-gate-writer", daemon=True)
            try:
                t.start()
            except RuntimeError as e:
                self.error = e
                self.retry_at = time.monotonic() + WRITER_RESTART_S[min(self.deaths, len(WRITER_RESTART_S) - 1)]
                self.deaths += 1
                print(tr("⚠ gate: the thread that writes what it sees could not start ({e}); it tries again",
                         e=f"{type(e).__name__}: {e}"), flush=True)
                return False
            self.thread, self.started, self.stuck = t, time.monotonic(), None
            turns.essential("writer", t)
            return True

    def check(self, now: float | None = None) -> bool:
        """El vigía, cada segundo: si el escritor no está vivo (murió, o no pudo arrancar), lo arranca otra vez tras su
        espera (WRITER_RESTART_S, más larga si vuelve a morir) y lo dice; si está vivo pero hay cola y no termina
        ninguna vuelta en WRITER_STUCK_S, lo da por colgado y lo dice (una vez); y lo que la cola descartó por llena,
        lo cuenta y lo dice (una vez por episodio). True si lo arrancó."""
        g = self.g
        if g.stop.is_set():
            return False
        now = time.monotonic() if now is None else now
        self._count_drops()
        with self.lock:
            t = self.thread
            if not self.tried:
                return False         # Q3: lo arranca run_service; el vigía solo lo vuelve a arrancar
            if t is not None and t.is_alive():
                if self.deaths and now - self.started >= WRITER_HEALTHY_S:
                    self.deaths = 0
                self._watch_stuck(now)
                return False
            if t is not None:            # murió: se dice una vez y empieza su espera
                self.thread = None
                self.retry_at = now + WRITER_RESTART_S[min(self.deaths, len(WRITER_RESTART_S) - 1)]
                self.deaths += 1
                e = self.error
                print(tr("⚠ gate: the thread that writes what it sees died ({e}); starting it again",
                         e=f"{type(e).__name__}: {e}" if e is not None else "?"), flush=True)
            if now < self.retry_at:
                return False
            return self.start()

    def _watch_stuck(self, now: float) -> None:
        """Q2: con algo en cola y ninguna vuelta terminada en WRITER_STUCK_S (un fsync o un montaje que no contesta),
        colgado: se dice una vez; cuando vuelve a terminar una, también."""
        g = self.g
        if self.stuck is not None:
            if self.done_at != self.stuck["done"]:   # terminó una vuelta desde que se vio
                self.stuck = None
                print(tr("▸ gate: the thread that writes what it sees is moving again"), flush=True)
            return
        queued = len(g.queue) + len(g.files)
        if queued and now - max(self.done_at, self.started) >= WRITER_STUCK_S:
            self.stuck = {"done": self.done_at, "since": time.time() - (now - max(self.done_at, self.started))}
            print(tr("⚠ gate: the thread that writes what it sees has not finished a round in {s} s with {n} "
                     "waiting; what the gate sees is not reaching the disk", s=int(WRITER_STUCK_S), n=queued),
                  flush=True)

    def _count_drops(self) -> None:
        """Q2: lo que la cola descartó por llena (lo más viejo), contado; un episodio nuevo se dice una vez."""
        g = self.g
        total = int(getattr(g.queue, "dropped", 0)) + int(getattr(g.files, "dropped", 0))
        if total <= self.dropped_seen:
            return
        new, self.dropped_seen, wall = total - self.dropped_seen, total, time.time()
        if self.drops is None or wall - self.drops["last"] >= DROPS_EPISODE_S:
            self.drops = {"n": 0, "since": wall, "last": wall}
            print(tr("⚠ gate: its queue was full and it dropped what it had seen first ({n}); it counts what it "
                     "drops", n=new), flush=True)
        self.drops["n"] += new
        self.drops["last"] = wall

    def health(self) -> dict:
        """Para el guardián, por el socket de la autoprotección (Keeper.status): el escritor colgado y los descartes
        por cola llena (los de una hora atrás, también ya acabados: el guardián los ve en su barrido siguiente)."""
        out: dict = {}
        stuck, drops = self.stuck, self.drops
        if stuck is not None:
            out["stuck_since"] = stuck["since"]
            out["queued"] = len(self.g.queue) + len(self.g.files)
        if drops is not None and 0 <= time.time() - drops["last"] < DROPS_TOLD_S:
            out["dropped"] = dict(drops)
        return out

    def _run(self) -> None:
        g = self.g
        try:
            while not g.stop.is_set():
                g.written.wait(WRITER_IDLE_S)   # lo que se decide la despierta al instante; en reposo, una vez por minuto
                g.written.clear()
                if self.round():
                    turns.mark("writer")
        except BaseException as e:   # noqa: BLE001 - lo dice el vigía, que lo vuelve a arrancar
            self.error = e
            turns.failed("writer", e)
            vitals.swallowed("gate._Writer._run", e)   # y `arx status` lo cuenta (el estado del gate lleva lo apartado)

    def round(self, final: bool = False) -> bool:
        """Una vuelta: lo decidido y las aperturas sensibles a sus ficheros y, si toca (o es la última, o cambió a quién se
        mira sin pararlo), el estado. Un fallo de disco se dice (una vez por episodio) y queda para la vuelta siguiente: lo
        que no se sacó de las colas sigue en ellas y el estado no se da por guardado. True si la vuelta fue bien."""
        try:
            return self._round(self.g, final)
        finally:
            self.done_at = time.monotonic()   # Q2: el vigía da por colgado al que no termina ninguna

    def _round(self, g: Gate, final: bool) -> bool:
        saved = False
        try:
            # sin directorio de estado lanza aquí, antes de sacar nada de las colas
            fpath = files_path()
            items = _drain(g.queue)
            if any(e.get("action") in ("break_open", "break_join", "break_back", "break_over") for e in items):
                self.status_at = 0.0
            _append_events(_kernel_paths(items))
            reads = _drain(g.files)
            if reads:
                _append_events(reads, fpath)
            if final or time.monotonic() >= self.status_at:
                _save_status(g)   # solo escribe si algo cambió
                if not final:     # al salir, antes de soltar la autoprotección (run_service)
                    g.keep_loose()
                saved = not config.disk_resting()
                self.status_at = time.monotonic() + 60
        except OSError as e:
            self.failed(e)
            return False
        if saved and self.trouble.back():
            print(tr("▸ gate: what it sees is written again"), flush=True)
        return True

    def failed(self, e: OSError) -> None:
        """Un fallo de disco: se dice (una vez por episodio) y el estado se reintenta como pronto en WRITER_RETRY_S."""
        self.status_at = min(self.status_at, time.monotonic() + WRITER_RETRY_S)
        if isinstance(e, config.NotYet):
            return               # no es el disco: el gate aún no está registrado
        if self.trouble.fail(e):
            print(tr("⚠ gate: what it sees could not be written ({e}); it goes on deciding and tries again", e=e),
                  flush=True)

    def stop_budget(self) -> float:
        """T1: lo que se espera al escritor al parar: WRITER_STOP_S como mucho, y nunca más de lo que queda hasta los
        STOP_TOTAL_S de la parada (menos FINAL_WRITES_S, para lo último del hilo principal)."""
        left = _stop_deadline(self.g) - FINAL_WRITES_S - time.monotonic()
        return max(0.0, min(WRITER_STOP_S, left))

    def finish(self) -> None:
        """Al salir, ya soltados los grupos: el escritor, despierto y esperado (stop_budget); después, aquí, una vuelta
        más con lo que quede: lo que entró en la cola o en las aperturas sensibles mientras terminaba la suya (T3), la
        estado. Nunca lanza: lo que falle se dice y no tapa la salida."""
        g = self.g
        g.stop.set()
        g.written.set()
        try:
            t = self.thread
            if t is not None:
                t.join(self.stop_budget())
            self.round(final=True)
        except Exception as e:  # noqa: BLE001 - lo último que se escribe nunca impide salir
            vitals.swallowed("gate._Writer.finish", e)


def run_service(cfg: dict | None = None) -> int:
    """`arx gate run` (lo lanza arx-gate.service): siempre la identidad de quien abre ficheros sensibles; el bloqueo
    previo de exec, solo si lo activaste."""
    try:
        return _run_service(cfg)
    finally:
        t = _ready_state.get("timer")
        if t is not None:
            t.cancel()            # este gate ya sale por su cuenta: su plazo de READY no saca a nadie más
        _ready_state["timer"] = None
        _drop_wake()


def _run_service(cfg: dict | None = None) -> int:
    if not sys.platform.startswith("linux"):
        print(tr("The gate needs Linux (fanotify)."))
        return 1
    from arx.modules import provenance, selfprofile, selfprotect, vitals
    vitals.tune_malloc(arenas=1)                         # antes de ningún hilo
    _vigil.update(thread=None, stop=threading.Event())   # el vigilante de este gate, nuevo
    _say_window_lost()
    other = selfprotect.other_gate()
    if other is not None:   # antes de abrir nada: el que ya está sigue con todo lo suyo; este espera a que se vaya
        selfprotect.standby(other, "gate", _sd_notify)   # no vuelve: exec cuando el otro se va
        return _gate_taken(other)
    selfprotect.own_gate_starts()
    with contextlib.suppress(Exception):    # gate-vuelve (3): volvió tras una parada con la ventana
        back = selfprotect.window_return_event()
        if back is not None:
            _append_events([back])
    # gate-vuelve (1): si el arranque anterior no llegó a READY, espera (más cada vez, hasta un minuto); y desde aquí,
    # READY en READY_LIMIT_S o sale
    _ready_state.update(sent=False, hook=None)
    from arx.modules import bpflsm as _b
    _b._sealer["may_seal"] = may_seal       # gate-vuelve (2): sellar solo con el entorno del último arranque bueno
    if os.environ.get("NOTIFY_SOCKET"):     # lanzado por systemd (Type=notify): a mano, ni espera ni plazo
        wait, failed = start_wait()
        if wait > 0:
            print(tr("▸ gate: the last {n} start(s) did not get ready: waiting {s} s before trying again", n=failed,
                     s=int(wait)), flush=True)
            time.sleep(wait)
        _ready_deadline()
    open_limit_files()          # H1 de rev-clase7: la copia de escritura de sus topes, una vez y antes de nada más
    with contextlib.suppress(OSError):
        from arx.modules.response import intentmap
        intentmap.ensure()      # donde se anota lo que se contiene cuando ningún fichero admite nada
    selfprotect.gate_places()   # antes de escribir nada: el reposo de un apagado que sigue, y los directorios de Arx
    # cada escritura en sus directorios, antes, mira que sigan siendo los de este arranque (y con el disco en reposo,
    # nada se escribe en ellos por ningún camino): config.enforce_rest
    config.enforce_rest()
    if not selfprotect.wait_places():
        return 1                # sus directorios siguen sin montarse: systemd lo vuelve a arrancar y espera otra vez
    open_event_files()          # gate-vuelve (6): lo que anota, abierto ya (escribir no espera a ninguna marca ajena)
    # sus directorios ya juzgados (otro sistema de ficheros encima que no se esperaba se quita de delante en su espacio
    # de montajes): la configuración, de su directorio y no de lo que hubiera encima. La que hace cumplir el gate es la
    # avalada (Y3/U4/W4/W5: gate_config); con su directorio retenido, como si no se leyera
    cfg = config.config_after_places(load=selfprotect.gate_config, fallback=cfg)
    mode = effective_mode(cfg)
    from arx.modules import ransomcanary
    if mode == "off" and not settings(cfg)["files"] and not selfprotect.settings(cfg)["enabled"] \
            and not ransomcanary.load():   # rc8: con cebos que vigilar, el gate corre aunque lo demás esté apagado
        # 0.1.2 (gatesign): aunque lo demás esté apagado, el gate sigue: tiene las llaves que firman lo que Arx dice
        # de sí mismo (los latidos al testigo, el registro sellado, la red de Arx)
        print(tr("The gate is off (arx gate on to start observing)."), flush=True)
        return _verifier_only(cfg)
    sys.setswitchinterval(0.001)   # el bucle que contesta al kernel no espera 5 ms a que suelte el turno otro hilo
    _barriers()
    fg = _switches(cfg)     # antes de los grupos de fanotify y de cualquier programa del núcleo
    g = Gate(cfg, mode)
    try:
        g.open()
    except OSError as e:
        # sin fanotify de permiso (un LXC sin privilegios, un kernel sin FANOTIFY_ACCESS_PERMISSIONS): se anota y se
        # sale sin error (no un bucle de reinicios); el guardián vigila los ficheros por notificación y no lo da
        # por caído
        print(tr("The gate cannot start here: {e}", e=e), flush=True)
        try:   # sin sitio para decirlo: se dice aquí y no un bucle de reinicios
            why = str(e)[:200]
            if not _update_state(lambda st: st.update(unavailable={"at": time.time(), "why": why},
                                                      files={"mode": "unavailable"}), wait=config.LOCK_WAIT_S):
                print(tr("⚠ gate: its state could not be written (another Arx process holds it)"), flush=True)
        except OSError as err:
            print(tr("⚠ gate: its state could not be written ({e})", e=err), flush=True)
        return _verifier_only(cfg, fg, "unavailable")      # 0.1.2 (gatesign): las llaves que firman siguen con el gate
    keeper = None
    watched = threading.Event()      # el vigía ya está en marcha (hasta entonces, la parada la acota _cap_start)
    writer = _Writer(g)
    reload_trouble = _Trouble()
    # gatefix: desde aquí, cualquier salida (un error al arrancar incluido) suelta los grupos en orden (finally)
    try:
        g.root = provenance.system_root()
        selfprotect.start_unit_cache()   # revisión de gatefix (9): systemd por D-Bus, en su hilo; el gate no lanza nada
        _open_kept()
        keeper = selfprotect.Keeper(cfg if cfg is not None else selfprotect.gate_config(),
                                    watch_path=str(config.state_dir() / "watch.json"))
        _ready_state["hook"] = lambda k=keeper: _anchor_ready(k)   # gate-vuelve (1): READY, al núcleo
        config.hold_writes(getattr(keeper, "_trees_shut", None))   # sin registrar aún, lo que ya está en los árboles de Arx espera
        config.set_in_force(getattr(keeper, "in_force_here", None))   # en el gate, lo en vigor: lo que él tiene avalado
        stateseal.hold(getattr(keeper, "manifest_holds", None))      # y de lo que decide, las huellas de su manifiesto
        from arx.modules import gatesign
        keeper.signer = gatesign.Signer(keeper, starting=True)   # 0.1.2: las llaves que firman (tras el primer repaso)
        g.keeper = keeper
        keeper.fg = fg
        # los programas del freno y del backend también son de Arx: nadie fuera de Arx los pide por su id (modguard)
        keeper.opens = g.opens
        keeper.writer_health = writer.health   # Q2: lo que el guardián tiene que saber del escritor, por el socket
        keeper.extra_fds = lambda: _gate_bpf_fds(g)
        if (stays := getattr(keeper, "kept", None)) is not None:
            stays.brake = g.brake_told
        # B101: quién escribe los scripts de los servicios con una ventana de cuenta abierta (lo marca la autoprotección
        # al abrirse la ventana, antes de contestar); una lease de lectura que alguien rompa no avisa con SIGIO
        from arx.modules import opwrites
        signal.signal(signal.SIGIO, signal.SIG_IGN)
        g.authorship = opwrites.Tracker(g.fd, g.libc, g.pid)
        g.authorship.keeper = keeper
        g.authorship.marking = g.own.start
        keeper.on_window = g.authorship.sync
        keeper.authored = g.authorship.lookup
        if not keeper.serve() and getattr(keeper, "taken_by", None) is not None:
            other, g.keeper = keeper.taken_by, None
            config.hold_writes(None)
            keeper.signer.close()
            keeper.abandon()
            kept.close_book()
            keeper = None          # lo suyo no se cierra al salir: el estado y el conjunto son del otro gate
            return _gate_taken(other)
        # antes de fijar nada en el núcleo: desde aquí, una parada a mitad del arranque deja lo fijado como cualquier otra
        _stop_on_signals(g)
        threading.Thread(target=_cap_start, args=(g, watched), name="arx-gate-start-cap", daemon=True).start()
        keeper.start_follow()
        keeper.sync()
        if _take_stop_signal(g):
            return 0
        _open_custody(keeper)
        keeper.signer.note_held()
        _limits_watch(keeper, g.stop)   # los topes y el OOM de su unidad, también si alguien los bajó
        if (desk := getattr(keeper, "desk", None)) is not None:
            desk.start()                # lo que está en custodia, cerrado antes de decir que está listo
        # la semana de los servicios de otros slices, al disco en cuanto empieza: un gate que acabe pronto no la empieza otra vez
        g.take_loose(keeper)
        g.mode = effective_mode(cfg, g.said)
        g.keep_loose()
        # revisión Z2: el backend y el freno, con la autoprotección ya puesta: sus mapas nacen guardados (ver _creating)
        # entre uno y otro, por si ya hay que parar: cada uno puede llevar segundos
        for step in (g.bpf_sync, g.brake_sync, g.burst_sync, g.still_sync, g._bpf_pin):
            step()
            if _take_stop_signal(g):
                return 0

        from arx.modules import gaterounds
        g.rounds = gaterounds.Rounds(g)
        # Q3: el escritor antes que el vigía (que solo lo vuelve a arrancar). T4: si no arranca (sin hilos), se dice y lo
        # reintenta el vigía; el gate sigue contestando
        writer.start()
        looker = threading.Thread(target=_watchdog, args=(g, writer), name="arx-gate-watchdog", daemon=True)
        looker.start()
        turns.essential("watchdog", looker)
        watched.set()          # desde aquí, el plazo de la parada lo lleva él
        _stop_policy(g, keeper)
        # gatefix: las marcas de PERMISO, lo último antes del bucle. Hasta aquí nadie espera al gate (arrancar el
        # backend, el freno y la autoprotección lleva su tiempo); desde aquí, cada apertura retenida tiene quien la
        # conteste. Las pone el hilo de los repasos (gaterounds), con el bucle ya contestando
        g.rounds.start(*(["data"] if ransomware_on(cfg) else []), *(["files"] if settings(cfg)["files"] else []),
                       "canaries", "zones")   # rc8: los cebos, siempre (no dependen de la vigilancia de ficheros)

        def marked() -> None:
            """El primer repaso, hecho (o pasado de plazo: sigue por su cuenta): se dice y se guarda."""
            if g.bpf is not None:
                g.rounds.took_zones()
                g.bpf_sync()    # las zonas recién marcadas, también al mapa del núcleo
            print(tr("▸ Arx gate · sensitive files: {f} · exec prevention: {mode} · {n} zone(s): {zones}",
                     f=len(g.file_marks), mode=g.mode, n=len(g.marked) + g.dir_marks, zones=_zone_names(g.zones)),
                  flush=True)
            try:
                _save_status(g)
            except OSError as e:
                # P4a: sin sitio (o sin directorio de estado) al arrancar, el gate arranca igual: lo dice y el escritor
                # lo guarda en cuanto se pueda (la firma no quedó como guardada)
                writer.failed(e)
        # rev-gatepin15 (Q1): con su conjunto en manos de otro de Arx vivo (el guardián, o el relevo de una
        # actualización), listo cuando lo tiene y comprobó su estado con él, con la lista del TPM rehecha: quien lo
        # reinicia (needrestart a mitad de una actualización) espera, y lo que arranca después abre el TPM. Con tope.
        # rev-gatepin16 (R1): esperando DENTRO del bucle (el READY lo manda él): lo retenido se contesta, el gate late y
        # el vigía de STALL_S vale igual; mientras, lo del conjunto se mira cada READY_POLL_S en vez de cada 2 s
        ready = {"sent": False, "at": time.monotonic() + READY_HANDOVER_S, "next": 0.0, "marked": False,
                 "marks": time.monotonic() + READY_MARKS_S,
                 "pending": getattr(keeper, "ready_pending", None)}

        def ready_tick() -> None:
            now_m = time.monotonic()
            if ready["sent"]:
                return
            if not ready["marked"]:   # listo es con las marcas puestas
                if not g.rounds.first.is_set() and now_m < ready["marks"]:
                    return
                ready["marked"] = True
                marked()
            if now_m < ready["next"]:
                return
            ready["next"] = now_m + READY_POLL_S
            pending = ready["pending"]
            if callable(pending) and pending() and now_m < ready["at"]:
                keeper.sync()
                if pending():
                    return
            _sd_notify("READY=1")
            ready["sent"] = True
        # A1: ya en el bucle, un comando del TPM espera como mucho LOOP_TPM_BUDGET_S (menos que WatchdogSec), en el bucle
        # y en los hilos que atienden peticiones (sellan con el cerrojo del estado cogido, que el bucle también necesita):
        # un TPM sin sesiones libres deja su estado por comprobar, no al gate sin latir. N1 de rev-integra: antes del
        # primer ready_tick (su keeper.sync también puede esperar al TPM)
        tpmseal.set_budget(LOOP_TPM_BUDGET_S, everywhere=True)   # N1: también los hilos que atienden peticiones
        # una vuelta que crea o compara un conjunto carga decenas de programas: late entre uno y otro
        beaten = [time.monotonic()]
        if _beats(keeper):
            beat(keeper)
        _b.between_loads(lambda: beaten.__setitem__(0, selfprotect._advancing(beaten[0])))
        ready_tick()
        last_mark = last_ping = last_files = last_self = time.monotonic()
        mounted = config.mount_table()
        cfg_sig, behind = _cfg_sig(), False
        sec = selfprofile.section   # rc12: `arx profile --gate` mide cada tramo (nada fuera de un perfilado)
        while not _take_stop_signal(g):
            with sec("gate.check_runs"):      # antes de la vuelta: al parar, tras ella lo primero es soltar los permisos
                keeper.check_runs()
            with sec("gate.loop_once"):
                g.loop_once()
            if g.bait_error is None:
                turns.mark("fanotify")
            else:
                turns.failed("fanotify", g.bait_error)
            if not ready["sent"]:
                ready_tick()
            if ready["marked"] and g.rounds.took_zones():
                with sec("gate.zones.bpf_sync"):
                    g.bpf_sync()
            with sec("gate.bpf_poll"):
                g.bpf_poll()
                if g.loose_from is None:
                    g.take_loose(keeper)       # el TPM, o quien guardaba la llave, ya contestó
                    if g.loose_from is not None:
                        keeper.cfg_refresh = True      # y el modo, con lo que ahora sabe
                g.break_poll()
            if g.still is not None and _blocks_changed():
                g.still.look()
            if (g.brake is not None or g.still is not None) and _thaw_changed():   # quien lo pidió, espera
                with sec("gate.brake_poll(thaw)"):
                    g.brake_poll(force=True)
            if time.monotonic() - last_self >= 2.0:   # B4: quién es Arx (un guardián reiniciado tiene otro pid)
                last_self = time.monotonic()
                keeper.signer.see_protection()
                if _leave_if_final(g):
                    break
                if getattr(keeper, "restart_needed", False):
                    # su directorio de estado ya no es el del sistema (se borró y se volvió a crear, o volvió a montarse
                    # después de que arrancara): uno nuevo, arrancando otra vez (systemd: Restart=on-failure)
                    g.release()   # gatefix: el grupo de permiso primero, con lo pendiente contestado
                    # un montaje que volvió es un reinicio suyo; un directorio borrado no lleva motivo: el testigo lo dice
                    keeper.signer.stop(own=keeper.restart_plain)
                    # T3: lo del escritor (también lo que tenía en mano) y lo que quede, escrito antes de salir
                    writer.finish()
                    g.finished.set()
                    os._exit(RESTART_EXIT)
                try:                                  # rc12: `arx profile --gate`, medido dentro del gate
                    selfprofile.maybe_start(gate=True)
                except Exception as _err:  # noqa: BLE001 - perfilar nunca tumba el gate
                    vitals.swallowed("gate._run_service", _err)
                    pass
                with sec("gate.2s.brake_poll"):
                    g.brake_poll()                    # rc9: soltar lo reanudado, renovar lo frenado
                with sec("gate.2s.keeper_sync"):
                    keeper.sync()
                    behind = keeper.newly_behind() or behind   # `arx protect off|on`: sin esperar al repaso
                _b.rest_btf()                         # los tipos del núcleo, si ya nadie carga nada
                if g.pin_due():                       # gatepin: un conjunto recién adoptado (relevo) o lo de antes
                    with sec("gate.2s.bpf_pin"):
                        g._bpf_pin()
                if g.authorship.due():            # B101: una ventana que caducó deja de marcar
                    g.rounds.ask("authorship")
                if g.privileged_due():
                    g.rounds.ask("privileged")
                if g.privcheck is not None:
                    with sec("gate.2s.privcheck"):
                        g.privcheck.flush()
                with sec("gate.2s.keeper_poll"):
                    got = keeper.poll()
                if got:
                    g.queue.extend(got)
                    g.written.set()
            if time.monotonic() - last_ping >= WATCHDOG_PING_S:
                last_ping = time.monotonic()
                with sec("gate.2s.watchdog_ping"):
                    if _beats(keeper):
                        _sd_notify("WATCHDOG=1")   # congelado, systemd lo reinicia
                        keeper.alive()             # y el núcleo lo deja (un gate colgado, systemd puede con él)
                        beat(keeper)
            if time.monotonic() - last_mark > REMARK_EVERY_S or behind:
                last_mark = time.monotonic()
                if g.bpf is not None:
                    with sec("gate.15s.bpf_sync"):
                        g.bpf_sync()       # servicios nuevos o parados: el mapa del núcleo al día
                g.burst_sync()             # si no se pudo cargar, otra vez cuando le toque
                g.still_sync()
                if (table := config.mount_table()) is not mounted:   # se montó o desmontó algo: sin esperar al repaso
                    g.rounds.ask("canaries", *(["data"] if ransomware_on(g.cfg) else []),
                                 *(["memory"] if _in_memory(table) != _in_memory(mounted) else []))
                    mounted = table
                sig_now = _cfg_sig()
                due = time.monotonic() - last_files > REMARK_FILES_S
                refresh, keeper.cfg_refresh = getattr(keeper, "cfg_refresh", False) or behind, False
                behind = False
                if sig_now == cfg_sig and not due and not refresh:
                    continue           # nada cambió: ni se lee la configuración ni se repasa nada
                cfg_sig = sig_now
                if due:
                    last_files = time.monotonic()
                try:   # R1: solo las lecturas (la configuración y el estado); los repasos, fuera
                    cfg_now = keeper.config_in_force(g.cfg)   # W4: la avalada, no la del disco (Y3: con tope)
                    g.said = keeper.guard_said()
                    new_mode = effective_mode(cfg_now, g.said)
                    asked = float((config.read_json(_state_path(), {}) or {}).get("prevent_asked") or 0)
                except OSError as e:
                    # T2: sin directorio de configuración o de estado (quitados con su carpeta de encima) o sin poder
                    # leerlos: sigue contestando con lo que tenía, lo dice una vez y lo intenta en el repaso siguiente
                    cfg_sig = None
                    if reload_trouble.fail(e):
                        print(tr("⚠ gate: its configuration could not be read again ({e}); it goes on with what it "
                                 "has", e=e), flush=True)
                    continue
                reload_trouble.back()
                g.cfg = cfg_now
                g.load_policy()
                g.brake_sync()
                g.burst_sync()
                g.still_sync()
                keeper.sync(g.cfg)
                if new_mode == "off" and g.mode != "off":
                    # apagado el bloqueo previo: las marcas de zonas se quitan empezando de nuevo (solo ficheros)
                    g._bpf_drop()  # gatepin: lo fijado tampoco sigue negando (os._exit no pasa por el finally)
                    g.release()   # gatefix: el grupo de permiso primero, con lo pendiente contestado
                    keeper.signer.stop(own=True)   # la vida de este gate acaba aquí, y lo dice
                    # T3: lo del escritor (también lo que tenía en mano) y lo que quede, escrito antes de salir
                    writer.finish()
                    g.finished.set()
                    os._exit(RESTART_EXIT)
                g.breaks.close(asked)      # `arx gate prevent`: impedir ya, sin esperar a la hora
                g.mode = new_mode
                g.rounds.ask("canaries", "zones", *(["files"] if settings(g.cfg)["files"] else []),
                             *(["data"] if ransomware_on(g.cfg) else []))   # (un disco de datos montado después)
                g.bpf_sync()
    except KeyboardInterrupt:
        pass
    finally:
        _b.between_loads(None)
        _vigil["stop"].set()   # al parar, los hilos terminan a propósito: el vigilante ya no los cuenta como muertos
        g.stop.set()
        clock = g.stop_clock = StopClock()
        # gatefix: lo primero, soltar fanotify en orden (el de permiso, con todo contestado; después los demás). Con
        # SIGTERM sin atender, el núcleo los soltaba al revés y el gate podía quedar en D para siempre (ver Gate.open)
        with clock.part("fanotify"):
            g.release()
        reason = None
        if keeper is not None:
            reason = _why_it_goes(keeper)
            if reason == "window":      # gate-vuelve (3): se va con la ventana; vuelve cuando se cierre
                with contextlib.suppress(Exception):
                    _append_events([selfprotect.window_stop_event(keeper)])
        with clock.part("state"), contextlib.suppress(Exception):
            g.keep_loose()
            if keeper is not None:
                keeper.end_epoch()       # aún registrado en el conjunto (ver Keeper.end_epoch)
        # lab de relevo-r2: lo fijado del backend (rápido, aún registrado) y el conjunto de los secretos, antes de soltar
        # los programas, el freno y lo demás: eso puede pasar del tope de la parada (_watch_stop sale sin ello) y el
        # registro de este gate se quedaba, ya muerto, como único titular del conjunto
        with clock.part("pins"):
            g.bpf_exit_pins(reason)
            if keeper is not None:
                _leave_kept(keeper, reason)
        if keeper is not None:
            with clock.part("secrets"):
                try:
                    keeper.leave_secrets()
                except Exception as _err:  # noqa: BLE001 - lo demás se suelta igual; el motivo, en el registro
                    selfprotect.set_trouble(tr("leave it"), _err)
        _decided_to_leave(g)
        # el backend y el freno, a la vez que lo del Keeper: soltar cada enlace del núcleo espera un periodo de gracia, y
        # en serie se sumaban (close_together)
        still, g.still = g.still, None
        brake, g.brake = g.brake, None   # al salir, el estado dice que ya no hay freno (nadie espera su confirmación)
        early = []
        if g.bpf is not None:
            early.append(("backend", lambda: g.bpf_exit(reason)))
        if brake is not None:
            early.append(("brake", lambda: brake.close(stays=reason not in kept.ALL_OFF)))
        if still is not None:
            early.append(("still", still.close))
        side = threading.Thread(target=selfprotect.close_together, args=(early, clock), name="arx-close", daemon=True)
        try:
            side.start()
        except RuntimeError:
            selfprotect.close_together(early, clock)
            side = None
        if (pol := getattr(g, "stop_policy", None)) is not None:
            pol.close()
        if keeper is not None:
            keeper.close(clock, keep_self=True)
        if side is not None:
            side.join(max(0.0, _stop_deadline(g) - time.monotonic()))
        if g.rounds is not None:
            g.rounds.close()
        # el escritor, despierto ya y esperado (con tope, T1): lo suyo se escribe ahora, en vida del gate, y no hasta
        # un minuto después (cuando el proceso ya salió, o en el directorio de estado de otro); y lo que quede, aquí
        try:
            with clock.part("writer"):
                writer.finish()
        finally:
            # rev-integra2 (G3): la autoprotección, lo último: el proceso que aún sale no queda sin la guarda del núcleo
            if keeper is not None:
                with contextlib.suppress(Exception):
                    keeper.close_self(clock)
            print(tr("▸ gate: stopped in {s} s ({parts})", s=f"{clock.now() - clock.t0:.2f}", parts=clock.text()),
                  flush=True)
            g.finished.set()
    return 0


def _leave_if_final(g) -> bool:
    """0.1.2 · apagado: el gate no entra en la transacción del apagado y sigue contestando mientras se para lo demás.
    Cuando PID 1 ya es systemd-shutdown (el final, sin vuelta atrás) sale como con SIGTERM: suelta sus grupos en orden.
    En un soft-reboot, PID 1 no pasa a systemd-shutdown: el SIGTERM con el que termina lo que queda lo saca igual."""
    from arx.modules import selfprotect
    if not selfprotect.pid1_shutting_down():
        return False
    g.stop_signal = signal.SIGTERM
    g.stop.set()
    return True


def _say_where(g) -> None:
    """Saliendo por el tope: hasta dónde llegó la parada (StopClock), al diario."""
    clock = getattr(g, "stop_clock", None)
    if clock is None:
        return
    print(tr("  gate: the stop got through {parts}; it was in {now}", parts=clock.text(), now=clock.current or "—"),
          flush=True)


def _watch_stop(g: Gate, exit_=os._exit) -> bool:
    """El vigía, ya pedido parar: True si el bucle empezó a soltar los grupos en STOP_BUDGET_S, acabó en
    RELEASE_BUDGET_S y lo que viene después (esperar al escritor, lo último que se escribe) terminó dentro de los
    STOP_TOTAL_S de la parada. Si no suelta los grupos, los suelta él (el de permiso: nada queda pendiente) y sale; si
    lo último se cuelga, sale sin ello (los grupos ya están sueltos): así systemd nunca llega a su SIGKILL
    (TimeoutStopSec=15s). Sale con 0 si la parada la pidió una señal (systemctl stop no ve un fallo), con 4 si no."""
    if g.release_begun.wait(STOP_BUDGET_S) and g.released.wait(RELEASE_BUDGET_S):
        finished = getattr(g, "finished", None)
        if finished is None:
            return True
        deadline = _stop_deadline(g)
        reserve = LEAVE_RESERVE_S if getattr(getattr(g, "keeper", None), "sec", None) is not None else 0.0
        if finished.wait(max(0.0, deadline - time.monotonic() - reserve)):
            return True
        _leave_secrets_before_exit(g)
        if finished.wait(max(0.0, deadline - time.monotonic())):
            return True
        print(tr("⚠ gate: its last writes took too long; leaving without them"), flush=True)
        _say_where(g)
        exit_(0 if getattr(g, "stop_signal", None) else 4)
        return False
    from arx.modules import fanfd
    fd = g.releasing if g.releasing >= 0 else g.fd
    print(tr("⚠ gate: stopping took too long; letting go of the permission group and leaving"), flush=True)
    _say_where(g)
    if fd >= 0:
        fanfd.retire(fd)
    _leave_secrets_before_exit(g)
    exit_(0 if getattr(g, "stop_signal", None) else 4)
    return False


def _cap_start(g, watched, exit_=os._exit) -> bool:
    """Una parada pedida mientras el gate arranca, antes de que haya vigía: el arranque la ve entre un paso y otro, y si uno
    se alarga más que el plazo de la parada, se sale de aquí con el conjunto dejado (como _watch_stop). True si no hizo falta."""
    while getattr(g, "stop_signal", None) is None and not g.stop.is_set():
        if watched.wait(THREADS_EVERY_S) or g.finished.is_set():
            return True
    end = _stop_deadline(g) - LEAVE_RESERVE_S      # una vez: el instante en que se pidió ya no cambia
    while (left := end - time.monotonic()) > 0:
        if g.finished.wait(min(left, THREADS_EVERY_S)) or watched.is_set():
            return True
    print(tr("⚠ gate: stopping took too long; letting go of the permission group and leaving"), flush=True)
    _say_where(g)
    if g.fd >= 0:
        from arx.modules import fanfd
        fanfd.retire(g.fd)
    _leave_secrets_before_exit(g)
    exit_(0 if getattr(g, "stop_signal", None) else 4)
    return False


LEAVE_RESERVE_S = 1.2          # con el conjunto aún sin dejar, lo que el vigía guarda de STOP_TOTAL_S para dejarlo…
LEAVE_GRACE_S = 0.5            # …y lo que puede pasar de STOP_TOTAL_S haciéndolo (TimeoutStopSec=15s: queda margen)


def _leave_secrets_before_exit(g) -> None:
    """Lab de relevo-r2: el vigía sale sin el `finally` del bucle, y con él se iba sin dejar el conjunto de los
    secretos (gate y guardián parados juntos: el registro de este gate se quedaba, ya muerto, como único titular, y el
    gate siguiente lo esperaba hasta reiniciar el servidor). Aquí se deja como al salir en orden (Keeper.leave_secrets:
    según por qué se va), en otro hilo y hasta el tope de la parada más LEAVE_GRACE_S: si se cuelga, se sale igual."""
    keeper = getattr(g, "keeper", None)
    if keeper is None or getattr(keeper, "sec", None) is None and \
            getattr(getattr(keeper, "signer", None), "leaving", True):
        _decided_to_leave(g)             # sin conjunto que dejar (o ya dejado), y las llaves ya calladas
        return
    from arx.modules import selfprotect
    budget = max(0.0, _stop_deadline(g) - time.monotonic()) + LEAVE_GRACE_S

    def leave():
        _leave_kept(keeper, _why_it_goes(keeper))
        try:
            keeper.leave_secrets()
        except Exception as _err:  # noqa: BLE001 - el vigía sale igual
            selfprotect.set_trouble(tr("leave it"), _err)
    t = threading.Thread(target=leave, name="arx-gate-leave", daemon=True)
    t.start()
    t.join(budget)
    _decided_to_leave(g)


_refused_where: set = set()


def _barriers() -> None:
    """Sin volcados de memoria y sin procesos nuevos (gatefix3/4: la red de Python y seccomp), en run_service y en
    _verifier_only. Antes, lo único que el gate lanza y solo al arrancar: abrir (o crear) con el TPM la llave de datos
    de los secretos de las cuentas (systemd-creds), con la memoria ya fuera del swap (secure_memory). Se puede llamar
    dos veces (_verifier_only tras un fallo de abrir)."""
    from arx.modules import selfprotect, vitals
    vitals.release_loading()
    secure_memory("arx-gate")
    selfprotect.prepare_gate()
    _forbid_processes()
    if not _seccomp_state.get("on") and not _seccomp_no_processes(netlink=NETLINK_SOCK_DIAG):
        print(tr("⚠ gate: the kernel barrier against new processes is not in place ({why}); the Python one is",
                 why=_seccomp_state["why"]), flush=True)


def _forbid_processes(label: str | None = None) -> None:
    """Revisión 0.1.2 (gatefix3): el gate NUNCA lanza un proceso. Un hijo suyo que abre un fichero que el gate
    retiene, o que se queda a medias mientras el gate muere, es como se colgaba; y cada proceso es superficie. Lo que
    necesita de fuera (quién administra según sudo, los discos de ZFS) se lo pasa el guardián; el dueño de un
    programa lo lee de las listas de dpkg (pkgdb.NO_PROCESSES). Aquí, la red de seguridad: crear un proceso por
    cualquier camino (subprocess, os.fork, posix_spawn, os.system) falla con EPERM y se dice una vez por sitio, en el
    diario, para arreglarlo. gatefix5: la E/S con plazo de fsworker, en un hilo (fsworker.forbid_processes); y el
    diario dice también quién llamó (los dos tramos anteriores), no solo la línea que iba a lanzar el proceso."""
    import traceback

    from arx.modules import fsworker, pkgdb
    pkgdb.NO_PROCESSES = True
    fsworker.forbid_processes()

    def refuse(what: str):
        frames = [f for f in traceback.extract_stack()[:-2]
                  if os.path.basename(f.filename) not in ("subprocess.py", "os.py", "gate.py", "runcmd.py")]
        where = f"{os.path.basename(frames[-1].filename)}:{frames[-1].lineno}" if frames else "?"
        if where not in _refused_where and len(_refused_where) < 64:
            _refused_where.add(where)
            via = " ← ".join(f"{os.path.basename(f.filename)}:{f.lineno}" for f in reversed(frames[-3:-1]))
            where = where + (f" ← {via}" if via else "")
            # 0.1.2: el vigía del DNS (dnsearly) usa la misma red, con su nombre
            print(tr("⚠ gate: {where} tried to run {what}; the gate never runs processes", where=where,
                     what=what[:120]) if label is None else
                  tr("⚠ {label}: {where} tried to run {what}; it never runs processes", label=label, where=where,
                     what=what[:120]), flush=True)
        raise PermissionError(errno.EPERM, "arx-gate never runs processes" if label is None
                              else "this Arx process never runs processes")

    def execute_child(self, args, *a, **k):
        refuse(" ".join(map(str, args)) if isinstance(args, (list, tuple)) else str(args))
    subprocess.Popen._execute_child = execute_child
    for name in ("fork", "forkpty", "posix_spawn", "posix_spawnp", "system"):
        if hasattr(os, name):
            setattr(os, name, lambda *a, _n=name, **k: refuse(f"os.{_n}"))
    try:   # multiprocessing (spawn, forkserver) va directo a _posixsubprocess.fork_exec
        import _posixsubprocess
        _posixsubprocess.fork_exec = lambda *a, **k: refuse("_posixsubprocess.fork_exec")
    except ImportError:
        pass


# ── la barrera del núcleo: seccomp ───────────────────────────────────────────
# Revisión de gatefix3: lo de Python dice desde dónde; el filtro del núcleo lo para todo, también lo que no pasa por
# esos nombres (ctypes): con TSYNC en todos los hilos del gate, fork, vfork, execve y execveat devuelven EPERM;
# clone, solo con CLONE_THREAD (un hilo; sin él, un proceso: EPERM); clone3 devuelve ENOSYS (sus flags van en una
# estructura que seccomp no puede leer): glibc ≥ 2.34 lo intenta primero y, con ENOSYS, crea el hilo con clone.
# gatefix5: también ptrace, process_vm_readv y process_vm_writev (el gate no los usa: nadie se engancha a otro proceso
# desde él); con SECCOMP_FILTER_FLAG_LOG, cada negativa queda en el registro de auditoría del núcleo; y la ABI es la
# del INTÉRPRETE (su cabecera ELF), no la del núcleo: un Python de 32 bits sobre un núcleo de 64 llama con los números
# de su ABI, y un filtro de la otra se lo negaría todo.
SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_FILTER_FLAG_LOG = 1, 1, 2
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO = 0x7FFF0000, 0x00050000
CLONE_THREAD = 0x00010000
X32_BIT = 0x40000000
# ABI: (AUDIT_ARCH, número de seccomp(2), {llamada: número}); en aarch64 no hay fork ni vfork (van por clone). Las de 32
# bits (i386 y ARM EABI), para un intérprete de 32 bits (también sobre un núcleo de 64, en compatibilidad)
SECCOMP_ABIS = {
    "x86_64": (0xC000003E, 317, {"fork": 57, "vfork": 58, "execve": 59, "execveat": 322, "clone": 56,
                                 "clone3": 435, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
                                 "socket": 41}),
    "aarch64": (0xC00000B7, 277, {"execve": 221, "execveat": 281, "clone": 220, "clone3": 435, "ptrace": 117,
                                  "process_vm_readv": 270, "process_vm_writev": 271, "socket": 198}),
    "i386": (0x40000003, 354, {"fork": 2, "vfork": 190, "execve": 11, "execveat": 358, "clone": 120, "clone3": 435,
                               "ptrace": 26, "process_vm_readv": 347, "process_vm_writev": 348}),
    "arm": (0x40000028, 383, {"fork": 2, "vfork": 190, "execve": 11, "execveat": 387, "clone": 120, "clone3": 435,
                              "ptrace": 26, "process_vm_readv": 376, "process_vm_writev": 377, "socket": 281}),
    # 0.1.3: las otras de 64 bits, de los asm/unistd.h de cada una. En ppc64le y s390x existe además socketcall(2), la
    # forma antigua de socket(): ver SOCKETCALL
    "ppc64le": (0xC0000015, 358, {"fork": 2, "vfork": 189, "execve": 11, "execveat": 362, "clone": 120, "clone3": 435,
                                  "ptrace": 26, "process_vm_readv": 351, "process_vm_writev": 352, "socket": 326}),
    "s390x": (0x80000016, 348, {"fork": 2, "vfork": 190, "execve": 11, "execveat": 354, "clone": 120, "clone3": 435,
                                "ptrace": 26, "process_vm_readv": 340, "process_vm_writev": 341, "socket": 359}),
    "riscv64": (0xC00000F3, 277, {"execve": 221, "execveat": 281, "clone": 220, "clone3": 435, "ptrace": 117,
                                  "process_vm_readv": 270, "process_vm_writev": 271, "socket": 198}),
}
# struct seccomp_data: los argumentos, de 64 bits, desde el octeto 16; el filtro los lee de 32 en 32, y los 32 bajos van
# los primeros en little-endian y los segundos en big-endian (s390x)
BIG_ENDIAN_ABIS = frozenset({"s390x"})
CLONE_FLAGS_ARG = {"s390x": 1}      # clone(pila, flags, …) en s390 (CONFIG_CLONE_BACKWARDS2); en las demás, las flags delante
# socketcall(2) lleva sus argumentos en memoria, donde el filtro no llega. En ppc64le la libc llama a socket() derecho
# (glibc y musl): con el protocolo netlink acotado, socketcall no existe (ENOSYS). La glibc de s390x (como la de i386)
# abre por ahí todos sus sockets: se deja.
SOCKETCALL = {"ppc64le": 102}
SECCOMP_ARCHES = SECCOMP_ABIS   # el nombre de gatefix4
DENIED_CALLS = ("fork", "vfork", "execve", "execveat", "ptrace", "process_vm_readv", "process_vm_writev")
# (bits, e_machine del ELF) → ABI; y los núcleos donde puede correr
_ELF_ABI = {(64, 62): "x86_64", (64, 183): "aarch64", (32, 3): "i386", (32, 40): "arm",
            (64, 21): "ppc64le", (64, 22): "s390x", (64, 243): "riscv64"}
_KERNELS = {"x86_64": ("x86_64", "amd64"), "aarch64": ("aarch64", "arm64"),
            "i386": ("i386", "i486", "i586", "i686", "x86_64", "amd64"),
            "arm": ("armv6l", "armv7l", "armv8l", "arm", "aarch64", "arm64"),
            "ppc64le": ("ppc64le",), "s390x": ("s390x",), "riscv64": ("riscv64",)}
_seccomp_state: dict = {"on": False, "why": None, "abi": None, "log": False}


def interpreter_abi(exe: str = "/proc/self/exe", maxsize: int | None = None,
                    machine: str | None = None) -> tuple[str | None, str | None]:
    """(ABI del intérprete que corre, None) o (None, por qué no). De la cabecera ELF del propio ejecutable (clase y
    máquina), contrastada con sys.maxsize (¿Python de 64 bits?) y con platform.machine() (el núcleo)."""
    import platform
    maxsize = sys.maxsize if maxsize is None else maxsize
    machine = platform.machine() if machine is None else machine
    try:
        with open(exe, "rb") as f:
            hdr = f.read(20)
    except OSError as e:
        return None, f"{exe}: {e.strerror}"
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return None, "the interpreter is not an ELF file"
    bits = {1: 32, 2: 64}.get(hdr[4])
    e_machine = struct.unpack("<H" if hdr[5] == 1 else ">H", hdr[18:20])[0]
    if (bits, e_machine) == (32, 62):
        return None, "x32 ABI"
    abi = _ELF_ABI.get((bits, e_machine))
    if abi is None or (hdr[5] == 2) != (abi in BIG_ENDIAN_ABIS):     # ppc64 y ppc64le comparten el número de máquina
        return None, f"ELF class {bits} machine {e_machine} data {hdr[5]}"
    if (maxsize > 2 ** 32) != (bits == 64):
        return None, f"a {bits}-bit ELF but sys.maxsize says otherwise"
    if machine not in _KERNELS[abi]:
        return None, f"a {abi} interpreter on a {machine} kernel"
    return abi, None


AF_NETLINK = 16
NETLINK_SOCK_DIAG = 4


def seccomp_program(machine: str, netlink: int | None = None) -> bytes | None:
    """El programa BPF clásico del filtro (struct sock_filter[]) para una ABI de SECCOMP_ABIS, o None si no se
    conoce. Con `netlink`, un socket AF_NETLINK solo de ese protocolo (el gate: NETLINK_SOCK_DIAG); en una ABI cuyo
    socket() no es una llamada propia (i386 lo pasa por socketcall), sin ese filtro."""
    def arg(n: int) -> int:
        return 16 + 8 * n + (4 if machine in BIG_ENDIAN_ABIS else 0)      # los 32 bits bajos de args[n]
    spec = SECCOMP_ABIS.get(machine)
    if spec is None:
        return None
    arch, _nr, calls = spec
    ld, jeq, jset, ret = 0x20, 0x15, 0x45, 0x06     # BPF_LD|W|ABS, BPF_JMP|JEQ|K, BPF_JMP|JSET|K, BPF_RET|K
    eperm, enosys = SECCOMP_RET_ERRNO | 1, SECCOMP_RET_ERRNO | 38     # EPERM y ENOSYS de Linux (no los del host)
    deny = [calls[n] for n in DENIED_CALLS if n in calls]
    # (instrucción, objetivo si se cumple, objetivo si no): objetivos por nombre, resueltos abajo
    prog: list = [("ld", 4), ("jeq", arch, None, "eperm"), ("ld", 0)]
    if machine == "x86_64":
        prog.append(("jge", X32_BIT, "eperm", None))
    prog += [("jeq", nr, "eperm", None) for nr in deny]
    sock = netlink is not None and "socket" in calls
    prog += [("jeq", calls["clone3"], "enosys", None), ("jeq", calls["clone"], "clone", None)]
    if sock:
        prog.append(("jeq", calls["socket"], "socket", None))
        if machine in SOCKETCALL:
            prog.append(("jeq", SOCKETCALL[machine], "enosys", None))
    prog += [("ret", SECCOMP_RET_ALLOW),
             # clone: las flags (sus 32 bits bajos) — los saltos de BPF solo van hacia delante
             ("label", "clone"), ("ld", arg(CLONE_FLAGS_ARG.get(machine, 0))), ("jset", CLONE_THREAD, "thread", "eperm"),
             ("label", "thread"), ("ret", SECCOMP_RET_ALLOW)]
    if sock:
        # socket(dominio, tipo, protocolo): args[0] y args[2] (sus 32 bits bajos)
        prog += [("label", "socket"), ("ld", arg(0)), ("jeq", AF_NETLINK, "netlink", "allow"),
                 ("label", "netlink"), ("ld", arg(2)), ("jeq", netlink, "allow", "eperm"),
                 ("label", "allow"), ("ret", SECCOMP_RET_ALLOW)]
    prog += [("label", "eperm"), ("ret", eperm),
             ("label", "enosys"), ("ret", enosys)]
    labels, idx = {}, 0
    for ins in prog:
        if ins[0] == "label":
            labels[ins[1]] = idx
        else:
            idx += 1
    out, idx = [], 0
    for ins in prog:
        if ins[0] == "label":
            continue

        def off(target, here=idx):
            return 0 if target is None else labels[target] - here - 1
        if ins[0] == "ld":
            out.append(struct.pack("=HBBI", ld, 0, 0, ins[1]))
        elif ins[0] == "ret":
            out.append(struct.pack("=HBBI", ret, 0, 0, ins[1]))
        else:
            code = {"jeq": jeq, "jset": jset, "jge": 0x35}[ins[0]]
            out.append(struct.pack("=HBBI", code, off(ins[2]), off(ins[3]), ins[1]))
        idx += 1
    return b"".join(out)


def _seccomp_no_processes(netlink: int | None = None) -> bool:
    """Pone el filtro en todos los hilos del proceso (TSYNC, y LOG: cada negativa al registro de auditoría). ¿Quedó
    puesto? Sin él (una ABI que no se conoce o que no casa con el núcleo, un núcleo sin seccomp), queda la red de
    Python y se dice. `netlink`: el único protocolo netlink que puede abrir (el gate)."""
    abi, why = interpreter_abi()
    prog = seccomp_program(abi, netlink) if abi else None
    if prog is None:
        _seccomp_state.update(on=False, why=why or f"unknown ABI {abi}", abi=abi)
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        _seccomp_state.update(on=False, why="no_new_privs: " + os.strerror(ctypes.get_errno()))
        return False
    buf = ctypes.create_string_buffer(prog, len(prog))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fprog = SockFprog(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p))
    nr = SECCOMP_ABIS[abi][1]
    log = True
    rc = libc.syscall(nr, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG,
                      ctypes.byref(fprog))
    if rc < 0 and ctypes.get_errno() == errno.EINVAL:   # un núcleo sin FLAG_LOG (< 4.14): sin registro, pero con filtro
        log = False
        rc = libc.syscall(nr, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, ctypes.byref(fprog))
    if rc != 0:   # > 0: el hilo que no se pudo sincronizar; < 0: errno
        why = f"thread {rc} could not be synchronized" if rc > 0 else os.strerror(ctypes.get_errno())
        _seccomp_state.update(on=False, why=why, abi=abi, log=False)
        return False
    _seccomp_state.update(on=True, why=None, abi=abi, log=log)
    return True


_memory_said: list = []


def secure_memory(who: str) -> bool:
    """0.1.2: antes de abrir ningún secreto (la llave de datos, los de las cuentas, las llaves): sin volcado de memoria
    y toda la memoria, ahora y la que venga, fuera del swap (selfprotect.lock_memory). En el gate y en el relevo de una
    actualización. Si no se puede, se dice (una vez por proceso) y se cuenta; `arx protect` lo dice también."""
    from arx.modules import selfprotect, vitals
    _no_core_dumps()
    if selfprotect.lock_memory():
        return True
    why = str(selfprotect._memory.get("why") or "?")[:80]
    if not _memory_said:
        _memory_said.append(why)
        print(tr("⚠ {who}: its memory could not be kept out of swap ({why}); the secrets it holds could reach the disk",
                 who=who, why=why), flush=True)
        vitals.swallowed(f"{who}.lock_memory", RuntimeError(f"mlockall: {why}"))
    return False


def _no_core_dumps() -> None:
    """Revisión 0.1.2 (gatefix): sin volcado de memoria. Un volcado congela el proceso con el grupo de permiso vivo
    (todo lo retenido espera a que termine de escribirse) antes de que el núcleo lo suelte; muerto sin volcado, lo
    suelta al momento. La unidad, además, mata con SIGKILL si se congela (WatchdogSignal)."""
    try:
        ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)   # PR_SET_DUMPABLE, 0
    except (OSError, AttributeError):
        pass


# ── la unidad ────────────────────────────────────────────────────────────────
UNIT_PATH = "/etc/systemd/system/arx-gate.service"


def _unset_env() -> str:
    from arx.modules import service
    return service.UNSET_ENV


def unit_text(exec_start: str) -> str:
    return f"""[Unit]
Description=Arx gate - stops what services and containers try to run from writable places, before it runs
# Outside the shutdown transaction: it keeps answering while the other units stop, and leaves at the very end (when PID 1
# hands over to systemd-shutdown, or when a soft-reboot stops what is left); if a shutdown is cancelled it starts what
# the shutdown stopped.
DefaultDependencies=no
After=local-fs.target sysinit.target
# No mount dependency on /var/lib/arx: requiring that mount would stop the gate when a shutdown unmounts it. Before
# writing again after a shutdown, the gate checks that Arx's directories are the ones of this boot.
# Before logins and scheduled jobs: the kernel shield arms before anyone can get root its way (only ordering: if the
# gate does not start, they start anyway).
Before=ssh.service sshd.service cron.service crond.service systemd-user-sessions.service
# Before the crash kernel's service: Arx checks what it loads (only ordering too).
Before=kdump.service kdump-tools.service
# Before the guard: at boot it is up before the guard starts.
Before=arx.service
# After the mounts of its state and log directories, when they have their own (only order: a mount that fails does not
# keep it from starting, and nothing stops the gate when they are unmounted). With a network mount, the gate starts once
# it is mounted: its state is there.
After=var.mount var-lib.mount var-lib-arx.mount var-log.mount var-log-arx.mount
# It never stops trying to start (its own wait grows after starts that did not get ready).
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
# In Arx's own slice: what is done to system.slice does not reach it.
Slice=arx.slice
# The TPM half of the authorization value, in secret memory, for the next gate of this boot (a restart, a crash): systemd
# keeps that descriptor (two while the gate changes it); the gate takes them away with protect off and when Arx is removed.
FileDescriptorStoreMax=2
FileDescriptorStorePreserve=restart
ExecStart={exec_start} gate run
# Nothing from the manager's environment loads code into the gate (systemctl set-environment LD_PRELOAD=…).
UnsetEnvironment={_unset_env()}
Restart=on-failure
# Dead after it was ready: back at once. A start that dies before it is ready waits longer each time, up to a minute (the
# gate itself), and it never stops trying.
RestartSec=500ms
# Another Arx gate is running and holds the socket (a start after a refused stop): it leaves without taking over, and
# the unit is left inactive, not failed (nothing starts it again every quarter of an hour).
RestartPreventExitStatus={GATE_TAKEN_EXIT}
SuccessExitStatus={GATE_TAKEN_EXIT}
# It is ordered before ssh and logins: READY comes before the heavy kernel loads (they run in their own thread), and a
# hung start never holds a login for more than half a minute (the gate leaves if it is not ready by then). Its wait
# after starts that did not get ready (at most a minute) comes before that half minute.
TimeoutStartSec=95
# Frozen or hung, systemd restarts it within 10 s.
WatchdogSec=10s
# SIGTERM: it answers everything pending and lets go of its groups in a safe order, in well under a second; its own
# watchdog makes sure it is gone within 12 s, and any other way of ending is just as clean (the permission group first).
TimeoutStopSec=15s
WatchdogSignal=SIGKILL
# A pending exec waits for this process: no CPU cap, the highest weight, never the OOM killer's pick.
CPUWeight=10000
Nice=-10
IOSchedulingClass=best-effort
IOSchedulingPriority=0
OOMScoreAdjust={GATE_OOM_SCORE}
MemoryMin=32M
MemoryMax={GATE_MEMORY_MAX_TEXT}
TasksMax={GATE_TASKS_MAX}
# The limits of its own cgroup, and those of Arx's slice, kept: lowered from outside (set-property, a drop-in), it puts
# back what Arx needs each round and says so. It writes them through its own copy of the cgroup tree, taken once at
# start (open_tree, mount_setattr): nothing is mounted under /sys/fs/cgroup in its mount namespace.
# It reads /proc and the marked places and writes its state; nothing else. In bpffs it pins its process lineage, so
# that a restart or an update of the gate leaves no gap, and the guard of the accounts' code secrets, which stays in the
# kernel when the gate stops. What ProtectKernelTunables=true does, written out: with it, /sys stays read-only even under
# ReadWritePaths (measured, systemd 252 and 257), and nothing could be pinned.
ProtectSystem=strict
# /run/arx is writable: the self-protection socket (your word, and what the guard tells the gate) and the stop intents
# live there. strict leaves /run read-only; ProtectKernelTunables= and ProtectControlGroups= used to leave it writable
# as a side effect (measured, systemd 257). Preserved: the guard shares it, and stopping the gate must not empty it.
RuntimeDirectory=arx
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ReadOnlyPaths=/sys /proc/sys /proc/sysrq-trigger -/proc/latency_stats -/proc/acpi -/proc/timer_stats -/proc/fs
ReadOnlyPaths=-/proc/irq -/proc/apm -/proc/asound -/proc/bus -/proc/mtrr -/proc/scsi
# Each mount under /sys also on its own. No ProtectControlGroups: on systemd 257 it mounts /sys again and leaves it, debugfs
# and tracefs writable (measured); ReadOnlyPaths=/sys already keeps /sys/fs/cgroup read-only (257 and 252, measured).
ReadOnlyPaths=-/sys/kernel -/sys/kernel/debug -/sys/kernel/tracing -/sys/kernel/security -/sys/kernel/config
ReadOnlyPaths=-/sys/module -/sys/power -/sys/firmware -/sys/firmware/efi/efivars -/sys/devices -/sys/fs/pstore
ReadOnlyPaths=/sys/fs/cgroup
InaccessiblePaths=-/proc/kallsyms -/proc/kcore
ReadWritePaths=/var/lib/arx -/sys/fs/bpf
# B101: one open descriptor for each script file it keeps marked (up to 512), well within this limit.
LimitNOFILE=8192
# What the gate holds (the secrets of the accounts' codes) is locked in memory: never written to swap.
LimitMEMLOCK=infinity
ProtectHome=read-only
NoNewPrivileges=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectClock=true
ProtectHostname=true
# AF_NETLINK, for sock_diag: who answers on systemd's private socket (the other end has to be one of PID 1's sockets)
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
# The newer mount calls it never makes are refused: fsopen, fsconfig, fsmount, fspick, move_mount and pivot_root. It
# keeps mount and umount2 (it uses them in its own mount namespace) and open_tree and mount_setattr (its copy of the
# cgroup tree).
SystemCallFilter=~fsopen fsconfig fsmount fspick move_mount pivot_root
SystemCallErrorNumber=EPERM
# CAP_NET_ADMIN, to list the BPF programs of a cgroup (BPF_PROG_QUERY; the gate never touches the network)
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_KILL CAP_LEASE CAP_SYS_RESOURCE CAP_NET_ADMIN
# Revisión B3 (L3): sin volcados de memoria (el estado del gate y los secretos que maneja)
LimitCORE=0

[Install]
WantedBy=multi-user.target
"""


BRING_BACK_WAIT_S = 30.0


def bring_back() -> bool:
    """El gate que manda está parado (`arx service uninstall` a mano se llevó también su unidad): se vuelve a arrancar para
    que compruebe la cuenta de quien quita Arx y guarde su permiso. Solo se arranca, sin habilitarlo: el paquete lo para al
    irse. Uno en marcha que no contesta no se toca. ¿Contesta ya, con sus cuentas?"""
    from arx import accounts
    load, active = accounts._gate_unit_state()
    if active not in ("inactive", "failed", "") or not load:
        return False
    print(tr("ℹ Arx's gate was stopped and it is the one that checks the accounts: starting it for this…"),
          file=sys.stderr)
    if load == "not-found" and not install_unit():
        return False
    systemctl("daemon-reload")
    if not systemctl("start", "arx-gate.service"):
        return False
    until = time.monotonic() + BRING_BACK_WAIT_S
    while not accounts.gate_rules():
        if time.monotonic() > until:
            return False
        time.sleep(0.5)
    return True


def install_unit(exec_start: str | None = None) -> bool:
    """Escribe (y sella) la unidad del gate si falta o cambió de versión. Solo root con systemd."""
    from pathlib import Path

    from arx.modules import service
    if not (service._systemd_available() and service._is_root()):
        return False
    text = unit_text(exec_start or _main_exec() or service._default_exec())
    try:
        current = textread(Path(UNIT_PATH))
    except OSError:
        current = None
    if current != text:
        done, failed = service.place_units({UNIT_PATH: text})
        if failed:
            service.say_not_written(failed)
            return False
        service._seal_extra(done, add=True)
        # con la del gate, las que corren antes que él. Con la del gate ya puesta las trae la actualización, o el guardián: esta
        # orden puede no tener paso para escribir aquí
        from arx.modules import custodyboot, tpmlock
        for early in (tpmlock, custodyboot):
            early.install_unit(exec_start or _main_exec() or service._default_exec())
    return True


def _main_exec() -> str | None:
    """El mismo ejecutable que el servicio principal (paquete: /usr/bin/env python3 /usr/lib/arx/arx.pyz)."""
    from arx.modules import service
    command = service._own_command(service.sealed_units())
    return command[0] if command else None


def systemctl(*args: str) -> bool:
    try:
        return runcmd.run(["systemctl", *args], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# ── en el guardián: lo que el gate decidió, como hallazgos ────────────────────
def _cursor_path():
    return config.state_dir() / "gate_cursor.json"


_notes = evcursor.Reader()


@serialized("gate_cursor", soft=True)
def read_events(limit_bytes: int = 1 << 20) -> list[dict]:
    """Lo nuevo de gate_events.jsonl (solo líneas completas). Queda por atendido con `events_done`."""
    events, mark = _notes.take(events_path(), config.read_json(_cursor_path(), {}) or {}, limit_bytes)
    if mark:
        config.write_json(_cursor_path(), mark, soft=True)
    return events


@serialized("gate_cursor", soft=True)
def events_done() -> None:
    """Lo que dio `read_events` está atendido."""
    mark = _notes.done(config.read_json(_cursor_path(), {}) or {})
    if mark:
        config.write_json(_cursor_path(), mark, soft=True)


def events_again() -> None:
    """Lo que dio `read_events` y nadie dio por atendido se vuelve a dar."""
    _notes.again()


# ── cebos contra ransomware (rc8) ────────────────────────────────────────────
# Mientras el kernel espera nuestra respuesta, el proceso está DENTRO de openat: /proc/<pid>/syscall dice con qué
# flags lo pidió. Nadie legítimo abre para escribir un documento oculto que puso Arx; leerlo, sí (un grep, una copia).
_OPEN_SYSCALLS = {"x86_64": {2: 1, 257: 2, 85: None}, "aarch64": {56: 2}}   # nr → índice del argumento de flags
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_TRUNC | getattr(os, "O_APPEND", 0)


def _start_of(pid: int, proc_root: str = "/proc") -> int | None:
    """El nacimiento del proceso (ticks desde el arranque): con él, contenerlo después es al MISMO proceso."""
    try:
        with open(f"{proc_root}/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _ended(pid: int) -> bool:
    """¿Acabó ya, y solo queda su sitio hasta que lo recoja quien lo lanzó?"""
    return _read(f"/proc/{pid}/stat").rsplit(")", 1)[-1].split()[:1] in (["Z"], ["X"])


def _launcher(pid: int, lost=()) -> dict | None:
    """Quién lanzó a `pid`, para cuando `pid` ya no esté: {pid, start, uids}, estos los de `pid`. Si ya no está, lo dice lo que el
    núcleo apuntó de él (`lost`): el mismo número, si ya corría entonces."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
            uids = next((line.split()[1:5] for line in f if line.startswith("Uid:")), [])
    except (OSError, ValueError, IndexError):
        last = next((f for f in reversed(getattr(lost, "files", ())) if f["pid"] == pid and f.get("kin")), None)
        start = _start_of(ppid := last["parent"]) if last else None
        with contextlib.suppress(OSError):
            if start is not None and start / os.sysconf("SC_CLK_TCK") <= last["boot"] + 0.01:
                return {"pid": ppid, "start": start, "uids": [str(os.stat(f"/proc/{ppid}").st_uid)]}
        return None
    return {"pid": ppid, "start": _start_of(ppid), "uids": uids}


def _job(lost) -> dict:
    """De un hallazgo de rushguard: desde cuándo y de qué trabajo es (`arx recover` y lo que se añada después lo necesitan), y de
    cuántos no hay copia: los de la lista (`uncopied`) y los que se fueron sin llegar a ella (`bare`)."""
    return {"since": lost.since, "job": lost.job, "uncopied": lost.uncopied, "bare": lost.bare} if hasattr(lost, "job") else {}


def by_hand(pid: int, proc_root: str = "/proc", package=None) -> bool:
    """¿Es una orden de quien tiene la sesión: un programa de un paquete, sin código de fuera, lanzado desde una shell en la que
    se escribe? Un guion que no es de ningún paquete, o el código que se le da a un intérprete en la orden, no lo es: ni él ni
    lo que lanza. Lanza NoAnswer si el gestor de paquetes no contesta. Al gestor se le pregunta lo último y solo si lo demás
    dice que sí: puede tardar más que lo que se mira en acabar."""
    from arx.modules import admins, exeid, rushguard
    package = package or exeid.package
    group, first, ask = _read(f"{proc_root}/{pid}/cgroup"), True, []
    for _ in range(16):
        exe = os.readlink(f"{proc_root}/{pid}/exe")
        with open(f"{proc_root}/{pid}/cmdline", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            argv = [a for a in f.read().split("\0")[:-1]]
        if first and not rushguard.clean(pid):
            return False
        ask.append((pid, exe))
        name = re.sub(r"[\d.]+$", "", os.path.basename(exe))
        if name in admins.SHELLS - {"su", "sudo", "sudoedit", "env"}:
            typed = os.readlink(f"{proc_root}/{pid}/fd/0").startswith(("/dev/pts/", "/dev/tty"))
            return not first and typed and all(a in ("-l", "-i", "--login") for a in argv[1:]) \
                and all(package(*one) is not None for one in ask)
        if name in admins.INTERPRETERS:
            script = next((a for a in argv[1:] if not a.startswith("-")), "")
            if len(argv) < 2 or argv[1] != script or not script.startswith("/"):
                return False
            ask.append((None, os.path.realpath(script)))
        with open(f"{proc_root}/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            pid = int(f.read().rsplit(")", 1)[1].split()[1])
        if pid <= 1 or _read(f"{proc_root}/{pid}/cgroup") != group:       # la orden que trajo la conexión, sin shell
            return False
        first = False
    return False


_PF_KTHREAD = 0x00200000


def _kernel_thread(pid: int) -> bool:
    """¿Es un hilo del núcleo? (el bit de /proc/<pid>/stat, que ningún programa se pone)"""
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return bool(int(f.read().rsplit(")", 1)[1].split()[6]) & _PF_KTHREAD)
    except (OSError, ValueError, IndexError):
        return False


def _size(fd: int) -> int:
    try:
        return os.fstat(fd).st_size
    except OSError:
        return 0


INTENT_SETTLE_S = 0.004    # lo que se espera a que quien abre se duerma en la espera del permiso (microsegundos)


def open_intent(pid: int, proc_root: str = "/proc", machine: str | None = None,
                settle_s: float = INTENT_SETTLE_S) -> str:
    """«write», «read» o «unknown»: lo que pide la apertura que el proceso tiene en curso, por la llamada del hilo que
    espera al gate (opener.waiting): lo que haga otro hilo suyo no cuenta. Si esperan varios, solo si piden lo mismo."""
    from arx.modules import opener
    calls = opener.waiting(pid, proc_root, settle_s)
    asked = {_call_intent(c, machine) for c in calls or ()}
    return asked.pop() if len(asked) == 1 else "unknown"


def _call_intent(call: list, machine: str | None = None) -> str:
    table = _OPEN_SYSCALLS.get(machine or os.uname().machine, {})
    if call[0] not in table:
        return "unknown"
    idx = table[call[0]]
    if idx is None:        # creat(): siempre escribe
        return "write"
    return "write" if call[1 + idx] & _WRITE_FLAGS else "read"


def stopped_state(pid: int, proc_root: str = "/proc", wait_s: float = 0.1) -> bool:
    """¿Están parados (T) TODOS sus hilos? Espera hasta `wait_s` a que el SIGSTOP surta efecto. Todos: el hilo que abrió
    el cebo solo se para al volver de su openat, con el descriptor ya puesto; el principal puede pararse antes."""
    deadline = time.monotonic() + wait_s
    while True:
        try:
            tids = os.listdir(f"{proc_root}/{pid}/task")
        except OSError:
            return False
        states = []
        for tid in tids:
            try:
                with open(f"{proc_root}/{pid}/task/{tid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
                    states.append(f.read().rsplit(")", 1)[1].split()[0])
            except (OSError, IndexError):
                continue   # un hilo que acaba de terminar
        if states and all(st in ("T", "t") for st in states):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.0005)


def fd_intent(pid: int, what: tuple | None, before: set | None, proc_root: str = "/proc",
              until: float | None = None) -> str:
    """«write», «read» o «unknown» por el descriptor que el proceso (ya parado, o parándose) acaba de obtener sobre ese
    fichero (opener.got): su modo es el de la apertura, sin carreras y sin seguir ninguno de sus descriptores."""
    from arx.modules import opener
    return opener.got(pid, what, before, lambda p: stopped_state(p, proc_root, wait_s=0), proc_root, until=until)


KEEPER_EVENTS = ("self_", "custody_", "egress_accepted")   # los que cuenta selfprotect.findings


def findings(events: list[dict] | None = None) -> list[dict]:
    """Un hallazgo por costumbre (acción, quién, forma de la ruta), con cuántas veces. Lo denegado es alto; lo que se
    habría denegado en observación, bajo (aprendizaje); lo que rompe varios servicios a la vez, alto (gatebreak)."""
    from arx.redact import printable
    events = read_events() if events is None else events
    groups: dict[tuple, dict] = {}
    selfs: list[dict] = []
    storms: dict[str, list] = {}
    for e in events:
        action = e.get("action")
        if action in ("break_open", "break_join", "break_back", "break_over"):
            f = gatebreak.finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "zone_deep":   # zonas: un ejecutable más hondo que el límite de la subida contó como dentro
            groups[("zone_deep", e.get("ino"))] = {
                "kind": "gate_zone_deep", "sev": "med", "fp_key": f"gate|zone_deep|{e.get('ino')}",
                "detail": tr("an executable more than {depth} folders deep was counted as inside a temporary zone "
                             "({path}, {n} times)", depth=e.get("depth"), n=e.get("n"),
                             path=e.get("path") or tr("inode {ino}, run by {who}", ino=e.get("ino"),
                                                      who=e.get("user") or e.get("uid"))),
                "why": tr("so deep a folder hides a program from whoever looks at it; if it is yours, put it at a normal "
                          "depth (arx gate log says who ran it)")}
            continue
        if action == "dirs_capped":   # zonas: más directorios en /tmp o /var/tmp de la raíz de los que se marcan
            who = e.get("user") or e.get("uid")
            groups[("dirs_capped",)] = {
                "kind": "gate_dirs_capped", "sev": "high", "fp_key": f"gate|dirs_capped|{e.get('uid')}",
                "detail": tr("the gate watches at most {cap} directories of {tops} one by one and there are {seen}: "
                             "account {who} has {n} of them", cap=e.get("cap"), seen=e.get("seen"), who=who,
                             n=e.get("n"), tops=", ".join(str(t) for t in (e.get("tops") or [])[:4])),
                "why": tr("thousands of directories of one account in a temporary folder is a signal by itself; look at "
                          "what account {who} keeps there and what runs from it (arx gate log)", who=who)}
            continue
        if action == "rounds_stuck":   # gaterounds: un paso de sus repasos que no vuelve
            groups[("rounds_stuck", e.get("mount") or e.get("path"))] = {
                "kind": "gate_rounds_stuck", "sev": "high", "item": e.get("mount") or e.get("path"),
                "fp_key": f"gate|rounds_stuck|{e.get('mount') or e.get('path')}",
                "detail": tr("the gate looks after the temporary folders and the files it watches, and a file system "
                             "does not answer: {path}", path=e.get("path")),
                "why": tr("the gate goes on deciding and looks at everything else; whoever serves that file system can "
                          "make it wait, so look at what it is and whose (findmnt)")}
            continue
        if action in ("rounds_local", "rounds_stopped"):   # gaterounds: se repasa menos de lo que se debe
            stopped = action == "rounds_stopped"
            groups[(action,)] = {
                "kind": "gate_rounds_stuck", "sev": "crit" if stopped else "high", "item": action,
                "fp_key": f"gate|{action}",
                "detail": tr("{n} file systems do not answer and the gate looks after no marks: it goes on deciding with "
                             "those it had", n=e.get("n")) if stopped else
                tr("{n} file systems do not answer: until one does, the gate looks after the marks of the disks of this "
                   "machine only", n=e.get("n")),
                "why": tr("what is new in the temporary folders, the decoys and the data disks is without its mark; look "
                          "at what does not answer and whose it is (findmnt; arx gate status)")}
            continue
        if action == "brake_denied":   # rc9: el freno del núcleo negó escrituras a algo ya parado: alguien lo reanudó
            groups[("brake_denied",)] = {
                "kind": "self_tamper", "sev": "high", "fp_key": "gate|brake_denied|" + ",".join(
                    map(str, e.get("frozen") or [])),
                "detail": tr("the kernel brake denied {n} writes to processes Arx had stopped for ransomware (pid {p}): "
                             "something resumed them", n=e.get("n"), p=", ".join(map(str, e.get("frozen") or []))),
                "why": tr("a stopped encryptor only writes again if someone sends it SIGCONT or thaws its cgroup: an "
                          "accomplice, or someone with its account")}
            continue
        if action == "resume_denied":   # resumeguard: alguien quiso reanudar o depurar lo que Arx paró
            pids = ", ".join(map(str, e.get("pids") or []))
            groups[("resume_denied", e.get("uid"))] = {
                "kind": "self_tamper", "sev": "high", "fp_key": f"gate|resume_denied|{e.get('uid')}|{pids}",
                "detail": tr("the kernel denied {n} attempts to resume or trace processes Arx had stopped (pid {p}); the "
                             "last one came from pid {by}, account {who}", n=e.get("n"), p=pids, by=e.get("by"),
                             who=_account_name(e.get("uid"))),
                "why": tr("they stay stopped. If it was you, let them go with: sudo arx undo; if not, look at what that "
                          "account is running")}
            continue
        if action == "resume_again":   # resumeguard: el propio núcleo lo reanuda (un temporizador suyo) y el gate lo para
            pids = ", ".join(map(str, e.get("pids") or []))
            groups[("resume_again", pids)] = {
                "kind": "self_tamper", "sev": "high", "fp_key": f"gate|resume_again|{pids}",
                "detail": tr("a process Arx had stopped (pid {p}) was resumed {n} times and Arx stopped it again each time",
                             n=e.get("n"), p=pids),
                "why": tr("it had arranged beforehand to be resumed: look at what it is (sudo arx blocks) and end it, or let "
                          "it go with: sudo arx undo")}
            continue
        if action == "bait":   # rc8: alguien abrió un cebo contra ransomware
            f = _bait_finding(e)
            if f:
                groups[(f["fp_key"],)] = f
            continue
        if action == "kernel_code":   # rc10: el guardián de módulos (quién metió o intentó meter código en el kernel)
            from arx.modules import modguard
            for f in modguard.findings([e]):
                groups[(f["fp_key"],)] = f
            continue
        if action == "content_changed":   # un programa que da poderes, con un contenido que no es el comprobado
            from arx.modules import privcontent
            path = str(e.get("path") or "?")
            f = privcontent.finding({"verdict": "memory", "path": path, "sha256": e.get("sha256"),
                                     "want": e.get("expected"), "clean": bool(e.get("clean")),
                                     "held": [] if e.get("clean") else privcontent.holders_of(path)},
                                    who=_account_name(e.get("uid")), denied=bool(e.get("denied")))
            groups[(f["fp_key"],)] = f
            continue
        if action == "content_unchecked":   # lo que dio poderes sin compararse antes, o se negó por pedir demasiado
            from arx.modules import privcontent
            f = privcontent.unchecked_finding(e.get("why"), [(_account_name(a), n) for a, n in e.get("accounts") or []])
            groups[(f["fp_key"],)] = f
            continue
        if action == "kernel_switch":   # los interruptores del núcleo que usan los programas de Arx
            from arx.modules import ftguard
            for f in ftguard.findings([e]):
                groups[(f["fp_key"],)] = f
            continue
        if action == "kcover":   # 0.1.2 · cobertura-kernel: setuid, memoria, discos montados, agentes (kguard)
            from arx.modules import kguard
            for f in kguard.findings([e]):
                groups[(f["fp_key"],)] = f
            continue
        if action == "kshield_escape":   # 0.1.2 · lim-kernel (L1-9): salió de un contenedor (lo dice su linaje)
            from arx.modules import ctrescape
            for f in ctrescape.lineage_findings([e]):
                groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_brake":   # 0.1.2 · lim-kernel (revisión de L1, punto 5c): árboles valiosos
            from arx.modules import kcover, kshield
            f = kshield.valuable_finding({**e, "snapshot": kcover.valuable_snapshot(e.get("tree"))})
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_budget_sealed":   # lo aprendido de los árboles valiosos, al registro encadenado
            from arx.modules import response, vbudget
            state = e.get("state") if isinstance(e.get("state"), dict) else {}
            if state and e.get("root") == vbudget.root(vbudget._clean(state)):
                response.record({"kind": vbudget.KIND, "sev": "info", "state": vbudget._clean(state),
                                 "root": e.get("root"), "fp_key": vbudget.KIND,
                                 "detail": tr("valuable trees' budgets sealed: {n} tree(s)",
                                              n=len(state.get("trees") or {}))})
            continue
        if action == "valuable_resumed":   # el gate reanudó lo que el freno había detenido: su aviso ya salió
            continue
        if action == "valuable_tree_released":   # la carpeta de antes de un árbol, soltada por la orden de una cuenta
            from arx.modules import kshield
            f = kshield.valuable_released_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_learning_peak":
            from arx.modules import kshield
            f = kshield.valuable_learning_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_budget_fixed":
            from arx.modules import kshield
            f = kshield.valuable_fixed_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_window_used":
            from arx.modules import kshield
            f = kshield.valuable_window_used_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_stopped":   # detenido por escribir por memoria pasado el presupuesto
            from arx.modules import kcover, kshield
            f = kshield.valuable_stopped_finding({**e, "snapshot": kcover.valuable_snapshot(e.get("tree"))})
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_tree_moved":   # la ruta de un árbol valioso ya no lleva a su carpeta
            from arx.modules import kshield
            f = kshield.valuable_tree_moved_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action in ("valuable_live_over", "valuable_reserve_full", "valuable_live_stranger",
                      "valuable_live_unanswered"):   # ktrees-map
            from arx.modules import kshield
            f = {"valuable_live_over": kshield.valuable_live_over_finding,
                 "valuable_reserve_full": kshield.valuable_reserve_full_finding,
                 "valuable_live_stranger": kshield.valuable_live_stranger_finding,
                 "valuable_live_unanswered": kshield.valuable_live_unanswered_finding}[action](e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_tree_unresolved":   # una carpeta de antes, en btrfs y sin su subvolumen: no se carga
            from arx.modules import kshield
            f = kshield.valuable_unresolved_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "kept_refused":     # lo que decidió el núcleo mientras no había gate, en uno solo
            f = kept.finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_btrfs_blind":   # sin el BTF de btrfs: el freno no distingue los subvolúmenes
            from arx.modules import kshield
            f = kshield.valuable_btrfs_blind_finding(e)
            groups[(f["fp_key"],)] = f
            continue
        if action == "valuable_dir":     # un directorio que no salió de un árbol valioso, o salió con una ventana
            from arx.modules import kshield
            for f in kshield.valuable_dir_findings(e):
                groups[(f["fp_key"],)] = f
            continue
        if action == "root_unexplained":   # 0.1.2 · lim-kernel (revisión de L1, punto 5b): root de antes de armar
            from arx.modules import baseline, kshield
            accepted = set((((baseline.load() or {}).get("sets") or {}).get("root_unexplained") or {}))
            # el journal se mira aquí, en el guardián (el gate no lanza procesos): pkexec o doas que lo apuntaron
            if str(e.get("exe") or "") not in accepted and not (isinstance(e.get("pid"), int) and
                                                                  kshield._journal_elevation(e["pid"])):
                f = kshield.root_unexplained_finding(e)
                groups[(f["fp_key"],)] = f
            continue
        if action == "gate_gave_up":        # cada una, al registro encadenado; el aviso es uno por hilo
            from arx.modules import response
            f = _gave_up_finding(e)
            response.record({**f, "sev": "info", "fp_key": f"{f['fp_key']}|{int(float(e.get('at') or 0))}"})
            groups[(f["fp_key"],)] = f
            continue
        if action == "self_state_sealed":   # W5: el primer sellado del estado del gate, al registro encadenado
            from arx.modules import response, selfprotect
            if not selfprotect._chain_says_sealed():
                born = e.get("counter")
                response.record({"kind": selfprotect.STATE_SEALED_KIND, "sev": "info",
                                 "fp_key": selfprotect.STATE_SEALED_KIND,
                                 "detail": tr("Arx's gate sealed its state on this server") + (tr(
                                     "; the TPM already remembered earlier counters (its new counter was born at "
                                     "{n}): from another Arx or from another program", n=born) if born else ""),
                                 **({"counter": int(born)} if born else {})})
            continue
        if str(action or "").startswith(KEEPER_EVENTS):   # B4: lo que negó la autoprotección, y las ventanas de tu palabra
            selfs.append(e)   # FP (copias): todos juntos al final, para que un programa sea un aviso con todo lo suyo
            continue
        if action not in ("denied", "would_deny", "pending", "untreated"):
            continue
        w = e.get("who") or {}
        if e.get("storm") and action == "denied":
            storms.setdefault(str(e["storm"]), []).append(e)
            continue
        svc = service_of(w)
        actor = (unitpath.label(svc) if svc else None) or \
            (tr("container {c}", c=w.get("container")) if w.get("container") else None) or \
            (printable(str(w["group"])) if w.get("group") else None) or \
            (tr("account {name}", name=_account_name(w.get("uid"))) if w.get("uid") is not None else "?")
        path = str(e.get("path") or "?")
        if action == "pending":
            f = _pending_finding(e, svc or "?", path)
            groups[(f["fp_key"],)] = f
            continue
        if action == "untreated" and e.get("event") != "open":   # lo demás ya está en el registro (arx gate log)
            continue
        key = (action, actor, shape(path))
        g = groups.get(key)
        if g:
            g["target"]["count"] += 1
            continue
        if action == "untreated":
            detail = tr("{who} opened {path} with {exe}, and Arx could not read who it was in full", who=actor,
                        path=printable(path), exe=printable(str(e.get("exe") or "?")))
            kind, sev = "gate_unknown", "med"
        elif action == "denied" and w.get("rule") == "unknown":
            detail = tr("blocked before it ran, because Arx could not decide about it: {who} tried to run {path}", who=actor,
                        path=printable(path))
            kind, sev = "gate_denied", "high"
            e = {**e, "why": _why_told([e])}
        elif action == "denied":
            detail = tr("blocked before it ran: {who} tried to run {path}", who=actor, path=printable(path))
            kind, sev = "gate_denied", "high"
        else:
            detail = tr("{who} ran {path}: the gate watches it for now, instead of stopping it", who=actor, path=printable(path)) \
                if e.get("watched") else tr("the gate would have blocked: {who} running {path} (observe mode)", who=actor,
                                            path=printable(path))
            kind, sev = "gate_would_deny", "low"
        groups[key] = {"kind": kind, "sev": sev, "detail": detail, "why": str(e.get("why") or ""),
                       "fp_key": f"gate|{action}|{actor}|{shape(path)}",
                       "target": {"path": path, "pid": e.get("pid"), "unit": w.get("unit") if svc and unitpath.on_host(svc) else None,
                                  "container": w.get("container"), "count": 1, "shape": shape(path),
                                  **({"uid": w.get("uid"), "user": _account_name(w.get("uid"))}
                                     if w.get("uid") is not None else {})}}
    if selfs:
        from arx.modules import selfprotect
        for f in selfprotect.findings(selfs):
            groups[(f["fp_key"],)] = f
    return list(groups.values()) + [_storm_finding(group, rows) for group, rows in storms.items()]


def _why_told(rows: list[dict]) -> str:
    """De lo que no se supo decidir: qué no se pudo saber, y qué hacer mientras tanto."""
    whys = sorted({str(e.get("why") or "") for e in rows if (e.get("who") or {}).get("rule") == "unknown"} - {""})
    return " · ".join([*whys[:3], tr("while that lasts it stays blocked; if it has to run in the meantime: "
                                     "sudo arx gate observe")]) if whys else ""


def _storm_finding(group: str, rows: list[dict]) -> dict:
    """Lo que uno solo (o varias cuentas de usuario) siguió intentando después de AVALANCHE: un aviso, con quiénes son."""
    from arx.redact import printable
    uids = sorted({(e.get("who") or {}).get("uid") for e in rows if (e.get("who") or {}).get("uid") is not None})
    shapes = sorted({shape(str(e.get("path") or "?")) for e in rows})
    sample = ", ".join(printable(p) for p in shapes[:3])
    out = {"kind": "gate_denied", "sev": "high",
           "why": " · ".join(filter(None, (
               tr("the gate goes on blocking them: one alone, or several ordinary accounts, never sends it back to observing"),
               _why_told(rows)))),
           "target": {"path": str(rows[-1].get("path") or "?"), "pid": rows[-1].get("pid"),
                      "count": sum(int(e.get("count") or 1) for e in rows), "sample": shapes[:10]}}
    if group == "accounts" and len(uids) > 1:
        names = [_account_name(u) for u in uids]
        return {**out, "fp_key": "gate|storm|accounts|" + ",".join(names[:20]),
                "detail": tr("blocked before they ran: {n} different programs of {k} accounts ({names}): {sample}…",
                             n=len(shapes), k=len(names), names=", ".join(names[:20]), sample=sample),
                "target": {**out["target"], "users": names[:50]}}
    who, w = "?", rows[-1].get("who") or {}
    if uids and (group == "accounts" or group.startswith("user:")):
        who = tr("account {name}", name=_account_name(uids[0]))
        out["target"].update(uid=uids[0], user=_account_name(uids[0]))
    elif group.startswith("unit:"):
        who = group[5:]
        out["target"]["unit"] = who
    elif group == "box:new":
        who = tr("containers created less than an hour ago")
    elif group.startswith("container:"):
        who = tr("container {c}", c=group[10:])
        out["target"]["container"] = w.get("container")
    else:
        units = sorted({str((e.get("who") or {}).get("unit") or "") for e in rows} - {""})
        who = ", ".join(units[:5]) or tr("something that could not be identified")
    key = f"user:{_account_name(uids[0])}" if group == "accounts" and uids else group
    return {**out, "fp_key": f"gate|storm|{key}",
            "detail": tr("blocked before they ran: {n} different programs of {who} in a few minutes: {sample}…",
                         n=len(shapes), who=who, sample=sample)}


def _gave_up_finding(e: dict) -> dict:
    """El gate dejó de latir para que systemd lo arrancara otra vez: un hilo suyo no volvía (_look_threads)."""
    name, err = str(e.get("thread") or "?")[:20], str(e.get("error") or "")[:60]
    at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(e.get("at") or 0)))
    return {"kind": "gate_gave_up", "sev": "high", "item": name, "fp_key": f"gate_gave_up|{name}",
            "detail": tr("Arx's gate started again at {at}: its thread \"{name}\" had stopped working and did not come back", at=at,
                         name=name) + (f" ({err})" if err else ""),
            "why": tr("what it guards was open for the moment it takes to start. It does so at most once an hour; if it repeats, look "
                      "at the memory and the open files of the server, and at who touched the gate (arx gate, journalctl -u arx-gate)")}


def _pending_finding(e: dict, svc: str, path: str) -> dict:
    """Un servicio de otro slice, en su semana, ejecutó algo que no se aprende solo: corre hasta que acabe, y lo decides tú."""
    import shlex

    from arx.redact import printable
    who, sh, until = unitpath.label(svc), shape(path), e.get("until")
    day = time.strftime("%Y-%m-%d", time.gmtime(float(until))) if isinstance(until, (int, float)) else "?"
    out = {"kind": "gate_pending", "sev": "high",
           "target": {"path": path, "pid": e.get("pid"), "unit": svc.rsplit("/", 1)[-1] if unitpath.on_host(svc) else None,
                      "service": svc, "shape": sh}}
    if e.get("full"):
        return {**out, "fp_key": f"gate|pending|{svc}|*",
                "detail": tr("{who} runs more than {n} different programs from places where not only root can write; from {day} on "
                             "they are blocked unless you allow them (the last one: {path})", who=printable(who), n=APART_EACH,
                             day=day, path=printable(path)),
                "why": tr("if they are yours, allow them with a pattern: arx gate allow '/path/*/name' --unit {unit}",
                          unit=printable(who))}
    return {**out, "fp_key": f"gate|pending|{svc}|{sh}", "set": "gate_habit", "item": f"{svc}|{sh}",
            "detail": tr("{who} ran {path}, from a place where not only root can write; from {day} on it is blocked unless you accept "
                         "it", who=printable(who), path=printable(path), day=day),
            "why": tr("in its first week Arx lets it run and learns what only root could put there; this waits for you. If it is "
                      "yours: arx accept, or arx gate allow {path} --unit {unit}", path=shlex.quote(printable(sh)),
                      unit=shlex.quote(printable(who)))}


def _bait_finding(e: dict) -> dict | None:
    """Abrir un cebo para escribir es ransomware (ya parado por el gate): crítico, a contener. Solo leerlo señala al
    proceso ante el vigía de ransomware (su primer fichero destruido o cifrado lo congela) y no se avisa."""
    from arx.redact import printable
    from arx.modules import ransomware
    if isinstance(e.get("parent"), dict) and isinstance(e["parent"].get("pid"), int):
        # un proceso por fichero: el que contener (y soltar con arx undo) es el que los lanza
        e = {**e, "child": {k: e.get(k) for k in ("pid", "exe", "start")}, **{k: e["parent"].get(k)
                                                                              for k in ("pid", "exe", "start")}}
    pid = e.get("pid")
    ref = {}
    if e.get("intent") == "destroy" and (e.get("paths") or e.get("more")):
        ref = _touched_of(e)
        if e.get("more"):
            return None
    if e.get("intent") == "destroy" and (e.get("gone") or e.get("own") or e.get("saved")):
        return _unstopped(e, ref)
    if e.get("intent") == "tampered":
        return {"kind": "canary_tampered", "sev": "med", "fp_key": f"canary_tampered|{e.get('path')}",
                "detail": tr("a bait file was altered ({why}): {path}; whoever opened it was not stopped, and Arx puts "
                             "a new one in place", why=str(e.get("why") or "?"), path=printable(str(e.get("path") or
                                                                                                "?"))),
                "why": tr("a bait linked into another folder, with wider permissions, or opened by someone who is not "
                          "its owner can be a trap set for another user: nobody is stopped for it"),
                "target": {"path": e.get("path"), "uid": (e.get("who") or {}).get("uid")}}
    if isinstance(pid, int):
        ransomware.bait(pid, path=str(e.get("path") or "") or None)
    if (e.get("intent") == "destroy" or e.get("how") == "unsure") and isinstance(pid, int) and e.get("stopped") and \
            _release_if_known(e):
        return None
    if e.get("intent") not in ("write", "encrypt", "destroy"):
        return None
    w = e.get("who") or {}
    exe = str(e.get("exe") or "?")
    if e.get("intent") == "destroy":
        paths = [str(p) for p in (e.get("paths") or [])][:5]
        detail = tr("ransomware stopped at once: {exe} (pid {pid}) destroyed {n} documents in seconds ({paths})",
                    exe=printable(exe), pid=pid, n=len(paths) or 2, paths=printable(", ".join(paths)))
        why = tr("files that no longer start as their format promises and look encrypted, one after another by the "
                 "same process: the encryption starts at the beginning of each file (intermittent and header-only "
                 "encryption included)")
        if e.get("text"):
            why = tr("files that were readable text and now look encrypted, one after another by the same process, "
                     "compared with the version Arx kept just before each change")
        why += _went_bare(e)
    elif e.get("intent") == "encrypt":
        detail = tr("ransomware stopped at its first encrypted file: {exe} (pid {pid}) read a bait file and wrote "
                    "{path} encrypted next to it", exe=printable(exe), pid=pid,
                    path=printable(str(e.get("path") or "?")))
        why = tr("a process that opened a hidden bait file Arx planted and then wrote something encrypted in that same "
                 "folder is an encryptor that reads each file and writes its encrypted copy")
    elif e.get("how") == "unsure":
        detail = tr("{exe} (pid {pid}) opened a bait file ({path}) and Arx could not see in time whether it was to write in "
                    "it: stopped, as if it were", exe=printable(exe), pid=pid, path=printable(str(e.get("path") or "?")))
        why = tr("nothing legitimate writes into a hidden bait file Arx planted, and a process that does not let Arx see "
                 "what it opened it for is not given the benefit of the doubt")
    else:
        detail = tr("ransomware stopped before it touched a byte: {exe} (pid {pid}) tried to open a bait file for "
                    "writing ({path})", exe=printable(exe), pid=pid, path=printable(str(e.get("path") or "?")))
        why = tr("nothing legitimate writes into a hidden bait file Arx planted: this is what an encryptor walking "
                 "your folders does, and it reached the bait first")
    unit = w.get("unit") or (os.path.basename(str(w.get("cgroup") or ""))
                             if str(w.get("cgroup") or "").endswith((".scope", ".service")) else "")
    # lo destruido es lo mismo que ve el vigía del guardián (con la lista de lo tocado para `arx recover`): la misma
    # huella, un solo incidente
    fp_key = f"ransomware|{unit}|{exe}" if e.get("intent") == "destroy" else \
        f"ransomware|bait|{w.get('unit') or '-'}|{exe}"
    return {"kind": "ransomware", "sev": "crit", "harm": True, "set": "bulk_writers",
            "item": f"{unit or '-'}|{exe}", "fp_key": fp_key,
            "detail": detail, "why": why,
            "target": {"pid": pid, "exe": exe, "start": e.get("start"), "unit": w.get("unit"), "uid": w.get("uid"),
                       "cgroup": w.get("cgroup"), "path": e.get("path"), "stopped": bool(e.get("stopped")), **ref}}


def _touched_of(e: dict) -> dict:
    """La lista de lo que quedó ilegible, para `arx recover`: la misma en todo lo que se diga del mismo trabajo, y la del vigía
    si ya lo había visto él."""
    from arx.modules import ransomware
    if not e.get("paths"):                        # de uno ya dicho, solo cuántos más
        ransomware.note_bare(str(e.get("job") or ""), e.get("bare"))
        ransomware.flush_touched()
        return {}
    w, since = e.get("who") or {}, e.get("since")
    if not isinstance(since, (int, float)):
        since = float(e.get("at") or time.time()) - DESTROYED_WINDOW_S
    pids = {p.get("pid") for p in (e, e.get("child") or {}) if not e.get("saved") and not e.get("more")}
    cg = str(w.get("cgroup") or "")
    ref = ransomware.start_touched({e.get("job"), *(f"pid:{p}" for p in pids if isinstance(p, int))}, since,
                                   [str(p) for p in e["paths"]], beside={f"cg:{cg}"} if cg.endswith(".scope") else ())
    ransomware.note_bare(str(e.get("job") or ""), e.get("bare"))
    ransomware.flush_touched()
    return {"touched": ref, "since": since}


def _went_bare(e: dict) -> str:
    n = e.get("bare")
    return tr(". And {n} more went without a copy", n=n) if isinstance(n, int) and n > 0 else ""


def _unstopped(e: dict, ref: dict) -> dict | None:
    """Documentos que quedaron ilegibles sin que se parara a nadie: quien lo hizo ya había acabado, o fue una orden de quien
    tiene la sesión con un programa del sistema."""
    from arx.modules import ransomware
    from arx.redact import printable
    w = e.get("who") or {}
    if e.get("gone") and w.get("unit") and any(k.startswith(f"{w['unit']}|") for k in ransomware._known):
        return None                               # un servicio del que ya se sabe que escribe así
    paths = [str(p) for p in (e.get("paths") or [])]
    shown, exe = printable(", ".join(paths[:5])), str(e.get("exe") or "")
    where = os.path.dirname(paths[0]) if paths else "?"
    bare = e.get("uncopied")
    if not isinstance(bare, int):                 # no viene de rushguard: no se sabe
        kept = tr("what Arx has a version of comes back with arx recover")
    elif not bare:
        kept = tr("Arx kept the version each one had just before: arx recover")
    elif bare < len(paths):
        kept = tr("Arx kept the version {n} of them had just before; for the other {m} there may only be an hourly one: arx "
                  "recover", n=len(paths) - bare, m=bare)
    else:
        kept = tr("there is no copy from just before; there may be an hourly version: arx recover")
    kept += _went_bare(e)
    if e.get("own"):
        detail = tr("{exe} (pid {pid}) encrypted {n} text files where they were, by an order typed in a session; it was not "
                    "stopped ({paths})", exe=printable(exe or "?"), pid=e.get("pid"), n=len(paths), paths=shown)
        why = tr("it is a program of this system and it was run from a shell: normal if you were encrypting your own files. If "
                 "it was not you, someone has that session")
    elif e.get("saved"):
        detail = tr("{exe} is encrypting files and the originals are being deleted: {n} so far. Arx had kept a copy of the "
                    "originals first, and nobody was stopped ({paths})", exe=printable(exe or "?"), n=len(paths), paths=shown)
        if bare:
            detail = tr("{exe} is encrypting files and the originals are being deleted: {n} so far. Arx had kept a copy of {k} of "
                        "them first, and nobody was stopped ({paths})", exe=printable(exe or "?"), n=len(paths),
                        k=max(len(paths) - bare, 0), paths=shown)
        why = tr("the program that writes them is one of this system, just as its package installed it: normal if you are "
                 "encrypting your own files. If it was not you, look at what ran in {where}",
                 where=str(w.get("unit") or w.get("cgroup") or "?")[:200])
    elif e.get("unsure"):
        detail = tr("{n} documents were left unreadable in seconds (pid {pid}) and nobody was stopped: {paths}", n=len(paths),
                    pid=e.get("pid"), paths=shown)
        where_ran = str(w.get("unit") or w.get("cgroup") or "?")[:200]
        if e["unsure"] == "owner":
            why = tr("files that were fine and now look encrypted, one after another. Arx could not tell whose they were, so it "
                     "did not stop that process: look at what is running in {where}", where=where_ran)
        else:
            why = tr("files that were fine and now look encrypted, one after another. Arx could not find out which program "
                     "writes them: look at what ran in {where}", where=where_ran)
    else:
        detail = tr("{n} documents were destroyed in seconds by a process that had ended before Arx could look at it (pid "
                    "{pid}): {paths}", n=len(paths), pid=e.get("pid"), paths=shown)
        why = tr("files that were fine and now look encrypted, one after another. Nobody was stopped, because whoever did it was "
                 "no longer there: look at what ran in {where}", where=str(w.get("unit") or w.get("cgroup") or "?")[:200])
    return {"kind": "data_destruction", "sev": "high" if e.get("gone") else "med", "harm": False, "detail": detail,
            "why": f"{why}. {kept}",
            "fp_key": f"data_destruction|{'own' if e.get('own') else 'saved' if e.get('saved') else 'gone'}|{exe or w.get('unit') or '-'}|{where}",
            "target": {"path": e.get("path"), "paths": paths[:16], "uid": e.get("owner"), "unit": w.get("unit"),
                       "cgroup": w.get("cgroup"), **ref}}


def _release_if_known(e: dict) -> bool:
    """El gate paró a quien destruía documentos sin saber lo que ya aprendiste: un escritor masivo que la base conoce
    o que dijiste que es normal sigue (SIGCONT al mismo proceso, por su nacimiento) y no hay aviso. Si se paró también a
    quien lo lanza, siguen los dos."""
    from arx.modules import ransomware, response
    w = e.get("who") or {}
    cg = str(w.get("cgroup") or "")
    unit = w.get("unit") or (os.path.basename(cg) if cg.endswith((".scope", ".service")) else "")
    exe = str(e.get("exe") or "")
    probe = {"kind": "ransomware", "sev": "crit", "set": "bulk_writers", "item": f"{unit or '-'}|{exe}",
             "fp_key": f"ransomware|{unit}|{exe}", "target": {"exe": exe, "unit": unit}}
    if f"{unit or '-'}|{exe}" not in ransomware._known and not response._learned_exception(probe):
        return False
    both = {int(p["pid"]): p.get("start") for p in (e.get("child") or {}, e) if isinstance(p.get("pid"), int)}
    both = {pid: start for pid, start in both.items() if start is None or _start_of(pid) == start}   # el que ya es otro, no
    if both:
        from arx.modules import kbrake
        kbrake.request_thaw(list(both), {str(pid): start for pid, start in both.items()})   # primero fuera del freno (lo
        for pid, start in both.items():                                                     # confirma el gate), después SIGCONT
            _sigcont(pid, start if isinstance(start, int) else None)
    return True


def _account_name(uid) -> str:
    """El nombre de la cuenta (lo busca el guardián, no el gate: NSS puede ir a la red)."""
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError, OverflowError):
        return f"uid {uid}"


_quiet: dict = {"since": None, "ran": False}     # el gate, visto por el guardián: desde cuándo calla y si llegó a correr


def health_findings() -> list[dict]:
    """Con arx-gate instalado (su unidad sellada) y sin contestar más de lo que tarda un reinicio: se pierde la retención de
    aperturas sensibles y, si estaba activo, el bloqueo previo. Donde no puede vigilar aperturas contesta igual, y lo dice."""
    from arx.modules import filewatch, selfprotect
    sealed = config.read_json(config.state_dir() / "self.json", {}) or {}
    if UNIT_PATH not in sealed:
        return []
    if filewatch.gate_word() is not None:
        _quiet.update(since=None, ran=True)
        return []
    now = time.monotonic()
    if _quiet["since"] is None:      # ¿corrió aquí alguna vez? Si no arrancó nunca, no se da por caído
        _quiet.update(since=now, ran=_quiet["ran"] or selfprotect._chain_says_sealed() or
                      bool((config.read_json(_state_path(), {}) or {}).get("ran")))
    if not _quiet["ran"] or now - _quiet["since"] < selfprotect.GATE_SILENT_GRACE_S:
        return []
    if selfprotect.left_window_open():
        return []       # lo paró una cuenta con su ventana, que sigue abierta: al acabar, si no ha vuelto
    return [{"kind": "sensor_loss", "sev": "high", "fp_key": "sensor_loss|arx-gate",
             "detail": tr("arx-gate is not running: sensitive-file reads are only noticed (not held) and exec prevention "
                          "is off"),
             "why": tr("nobody legitimate stops Arx's permission process without an account")}]


def status() -> dict:
    return {**(config.read_json(_state_path(), {}) or {}), "configured": settings()["mode"],
            "effective": effective_mode()}

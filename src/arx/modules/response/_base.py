"""Arx · response · _base: constantes y primitivas comunes (hora, registro de incidentes, señales); no depende de los demás submódulos (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone

from arx import config, kinds
from arx.i18n import tr
from arx.modules import procid, procsig


CGROUP_FS = "/sys/fs/cgroup"   # el mismo objeto en todas las partes (la fachada lo sustituye en todas a la vez)
DEFAULT_TTL_MIN = 60  # los bloqueos Tier 1 auto-expiran (reversibles por doctrina)
# B104 (en pruebas, 2026-12-13): el plazo nativo de nftables se contaba desde el `nft add` y el de Arx desde el
# `register_block` de después: el kernel soltaba el elemento unos segundos ANTES que Arx, y un barrido que caía en ese
# hueco lo daba por borrado («el firewall se vació», alto, falso), lo reponía 1 min y Arx lo expiraba a continuación.
# Quien levanta cada bloqueo a su hora es Arx (expire_blocks); el plazo del kernel es la red de seguridad por si Arx
# muere, y va NATIVE_MARGIN_MIN por detrás. Y un bloqueo a menos de KERNEL_GRACE_S de caducar no cuenta como «falta»:
# está a punto de irse por las dos vías (también los que puso una versión anterior, con los dos plazos iguales).
NATIVE_MARGIN_MIN = 1
KERNEL_GRACE_S = 120
# Revisión 0.1.2, 03-H5: lo que Arx deja «sin plazo» (el C2 y el origen de una intrusión, el canal de una reverse shell,
# lo que alguien mantiene o hace permanente) ya no va al kernel sin timeout: si Arx deja de correr (lo desinstalan, lo
# paran, se rompe), un elemento sin plazo se quedaba para siempre sin nadie que lo recordara. Va con un plazo nativo
# largo que Arx renueva mientras siga vigente la decisión, cambiándolo en UNA transacción de nftables (añadir, quitar y
# volver a añadir con el plazo nuevo: el elemento nunca falta; nftables no cambia el plazo de un elemento que ya está
# hasta Linux 6.12). Para Arx sigue sin plazo: lo levanta una persona.
LONG_NATIVE_MIN = 7 * 24 * 60
RENEW_AFTER_MIN = 24 * 60      # se renueva cuando ha pasado un día: siempre quedan ≥ 6 días por delante
# B105 (en pruebas, 2026-12-13): tres atacantes probaban 2-3 contraseñas por conexión cada 45-90 min durante un
# día entero y nunca llegaron a 6 fallos en 10 min. A quien ataca despacio, un bloqueo de 60 min no le hace nada: vuelve
# a los 88 y ni lo nota. El primer bloqueo de un origen lento dura SLOW_TTL_MIN; después, la escalera de reincidencia.
SLOW_TTL_MIN = 360
# Reincidencia de un origen de red (servidor de pruebas, 2026-12-10: dos IP vecinas volvían cada 2 h y, al caducar
# su bloqueo, quedaban como Tier 2 pendiente SIN bloqueo; 29 pendientes, inacción). Quien vuelve se bloquea otra vez y
# más tiempo, sin preguntar: 1 h, 6 h, 24 h, 7 días. Techo de 7 días: una IP cambia de manos. Se cuenta por IP (la
# huella de un aviso de fuerza bruta cambia con el número de fallos), y se olvida a los 30 días sin volver.
NET_ORIGIN_KINDS = kinds.tagged("net_origin")
# Solo escala (y suma para bloquear su red) lo que exige una conexión completa o viene de una vacuna validada: la fuerza
# bruta y la contraseña adivinada (sshd las escribe tras el saludo TCP). Un escaneo se cuenta por SYN sueltos, que
# cualquiera puede mandar con la IP de otro: se vuelve a bloquear, siempre 60 min (revisión de seguridad de rc8).
ESCALATE_KINDS = kinds.tagged("escalate")
REPEAT_TTL_MIN = (60, 360, 1440, 10080)
REPEAT_MEMORY_S = 30 * 24 * 3600
# Una red que ataca desde varias direcciones a la vez (la del bot de B83: cuatro direcciones de una /24;
# o dos vecinas que vuelven): con NET_AGG_MIN direcciones distintas bloqueadas en 24 h, se bloquea su /24 (/64 en IPv6),
# 24 h la primera vez y 7 días después. Nunca una red con una dirección del host, del operador, fuera de límites o desde
# la que alguien entró con éxito y la base lo conoce; nunca una red privada.
NET_AGG_MIN = 3
NET_AGG_WINDOW_S = 24 * 3600
NET_TTL_MIN = (1440, 10080)
# lo que una intrusión confirmada deja bloqueado sin plazo espera a una persona: «pending» hasta que decide;
# «kept» si lo mantiene (sin plazo, sin recordatorios); «permanent» si lo hace permanente (también se repone aunque
# se pierda el registro de bloqueos). Levantarlo es deshacerlo (`arx blocks lift`, con la palabra o el código).
BLOCK_DECISIONS = ("pending", "kept", "permanent")
# Revisión 0.1.2, 03-H11: la evidencia llenaba el disco por su propio mecanismo (1 GiB por copia; el barrido de una
# intrusión, hasta 4000 ficheros de 256 MiB: 4000 ficheros dispersos con +x en /tmp eran 1 TB en el vault). Ahora: un
# tope por fichero (lo que supera el tope deja solo su hash y sus metadatos, y no se mueve de su sitio), una cuota de
# todo el vault (contada en bloques de verdad; las copias de los ficheros vigilados tienen prioridad: no se les niega
# sitio), copia que conserva los huecos de un fichero disperso y una sola copia por contenido (enlace duro). Los dos
# topes se ajustan con `arx config set vault.quota_mb|vault.max_file_mb`.
VAULT_QUOTA_MB = 2048
VAULT_FILE_MAX_MB = 64
VAULT_MEM_MAX = 64 << 20   # lo más que se lee de una vez en memoria (lo demás, por bloques)
# Tercera ronda (O-N1): la persistencia pequeña (≤ 1 MiB: un cron, una unidad, un sudoers) siempre se copia, y lo
# demás solo llena la cuota hasta dejarle una reserva: con el vault lleno de droppers, lo «neutralizado» de root
# seguía leyéndolo root (cron, systemd, profile.d).
PERSIST_SMALL = 1 << 20
VAULT_RESERVE_FRACTION = 8   # una octava parte de la cuota, para lo pequeño
# W0 (0.1.0): el freno es por clase y por origen, con un techo total. Antes era uno solo de 5 por hora y un atacante lo
# agotaba a propósito con cinco acciones baratas (cinco IP escaneando) para que lo siguiente ya no se contuviera.
MAX_TIER1_PER_HOUR = 40   # techo total: Arx nunca se desboca, venga de donde venga
# El techo total es del servidor: ningún actor (cuenta, servicio, contenedor: response.actors) cuenta en él más que esto,
# y los cupos por clase de abajo son de cada actor. Uno solo ni llena el techo ni gasta el cupo de los demás.
ACTOR_TOTAL = 8
CRIT_RESERVE = 3          # cupo extra por clase, solo para hallazgos críticos
PER_ORIGIN_LIMIT = 3      # una misma unidad, programa o cuenta no recibe más que esto por hora (las IP no: ver abajo)
BRAKE_CLASS = {k: s.brake for k, s in kinds.FINDING_KINDS.items() if s.brake}   # la clase de cada tipo: arx.kinds
# los de la red, del servidor; los demás («port», «proc», «svc», «other»), de cada actor
CLASS_LIMIT = {"ip": 300, "guessed": 60, "net": 20, "scan": 20, "flood": 20,
               "port": 20, "proc": 10, "svc": 6, "other": 6}
# H3 (campo de rc3, 19-dic): el cupo «net» lo compartían la fuerza bruta, los escaneos y los puertos nuevos, y un escaneo
# se falsifica con SYN sueltos: con unos SYN con la IP de 20 terceros en una hora, la fuerza bruta de verdad dejaba de
# bloquearse (13 atacantes sin bloquear; los bloqueó la IA minutos después). Ahora cada cosa gasta su propio cupo:
#   · «ip»: el bloqueo /32, reversible y con caducidad, de una fuerza bruta que el journal atribuye a sshd (fallos sobre
#     una conexión TCP completa): quien la provoca solo consigue que se bloqueen las direcciones desde las que ataca de
#     verdad. Se cuenta por dirección (por /64 en IPv6: un /64 es de un mismo sitio); al llenarse, lo más claro sigue
#     hasta el doble y lo demás espera;
#   · «guessed»: la contraseña adivinada, con su propio cupo (lo más grave no compite con la fuerza bruta);
#   · «scan» (escaneos, una vacuna vista solo en la pista de SYN) y «flood» (el ritmo de conexiones nuevas): lo que se
#     falsifica con SYN, cada uno en el suyo;
#   · «net»: lo demás de la red (una vacuna, lo que sale de un registro que el cliente puede escribir o de un fichero de
#     syslog, el origen de una intrusión);
#   · el techo total (MAX_TIER1_PER_HOUR) es el de lo que actúa sobre el propio host: puertos nuevos («port», con su
#     propio camino), procesos, unidades y cuentas. Nada de la red lo gasta.
VERIFIED_IP_LIMIT = CLASS_LIMIT["ip"]
OWN_QUOTAS = ("ip", "guessed", "scan", "flood", "net")
CLEAR_FAILS = 12       # con el cupo «ip» lleno, sigue lo que trae al menos tantos fallos…
CLEAR_INVALID = 4      # …o tantos nombres de cuenta que aquí no existen
VERIFIED_HARD = 2      # …hasta este múltiplo del cupo
# M2: el techo de bloqueos /32 verificados activos a la vez (memoria, registro y elementos del kernel). Con él lleno, el
# nuevo ocupa el sitio del que antes iba a caducar. Los sets del kernel llevan además su propio `size`.
VERIFIED_ACTIVE_MAX = 4096
NFT_SET_SIZE = 65536
# S5: el freno de SSH por dirección dura un plazo corto y fijo (el de lo lento, B105), nunca el de la escalera
SSHSLOW_TTL_MIN = SLOW_TTL_MIN
SSHSLOW_ACTIVE_MAX = 4096   # V1: los frenos por dirección a la vez; llenos, en IPv6 se frena el /64 entero
LLM_LOCK_MIN_CONFIDENCE = 70   # "sospecha considerable": por debajo, decide el humano
MAX_LLM_LOCKS_PER_HOUR = 2     # freno propio: el modelo puede estar siendo manipulado

# El plan por tipo (tier, acción, reversible, por qué) y las demás tablas por kind viven en arx.kinds (revisión
# 0.1.2, 05-B R3); aquí, con los nombres de siempre.
_PLAN: dict[str, kinds.Plan] = {k: s.plan for k, s in kinds.FINDING_KINDS.items() if s.plan}

# Procesos que jamás se suspenden automáticamente (dejarían el host inaccesible o a Arx ciego). Revisión 0.1.2, 03-H1:
# estos NOMBRES solo dicen qué se protegería; que un proceso lo sea lo dice su identidad (procid.protected: el PID 1, o
# un binario del sistema, de root, intacto según su paquete y que es el mismo fichero que corre). `cp cifrador
# /tmp/.x/sshd` ya no queda intocable por llamarse así.
_PROTECTED_EXES = set(procid.DAEMON_NAMES) | {"python3"}

# W3 (0.1.0): para las reverse shells, «python3» no protege por su nombre: Arx ya reconoce las escritas en Python, y
# un atacante que llamara python3 a su shell remota no puede quedar intocable. Al propio Arx se le reconoce por su pid
# y por el cgroup de su servicio, no por el intérprete.
_PROTECTED_DAEMONS = set(procid.DAEMON_NAMES)


try:
    _OWN_EXE = os.path.realpath(sys.executable)   # el intérprete de Arx, resuelto una vez: lo que da /proc/<pid>/exe
except (OSError, ValueError):
    _OWN_EXE = sys.executable


# Solo las unidades del SISTEMA: sin anclar, `systemd-run --user --unit=arx-minero` (de cualquier usuario, sin root)
# casaba y su proceso pasaba por el propio Arx (revisión de la fase 1). Relativo al contenedor del propio Arx. Dónde corre
# algo no lo hace de Arx: esto solo dice a quién merece la pena comprobar (actuators._is_own_process: por identidad).
_OWN_CGROUP_RE = re.compile(r"^(?:(?:arx|system)\.slice/arx(?:-[a-z]+)?\.service|arx\.slice/arx-maintenance\.slice)(?:/|$)")


_SSHD_EXES = ("sshd", "sshd-session")
_SSH_SESSION_RE = re.compile(r"sshd(?:-session)?: [^\s@]+@\S+")

# Nombre de cuenta válido (login POSIX). Clave de seguridad: un valor que empiece por "-"
# NO casa → imposible colar una opción a `usermod` por el nombre de la cuenta.
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _parse_dt(s: str | None):
    try:
        return datetime.fromisoformat(s)
    except (ValueError, TypeError):
        return None


def _iso_when(at) -> str:
    """El `at` de una línea del registro, siempre como fecha ISO: la que trae quien la escribe (también si la da en
    segundos desde la época) o, si no es una fecha, la de ahora."""
    if isinstance(at, str) and _parse_dt(at) is not None:
        return at
    if isinstance(at, (int, float)) and not isinstance(at, bool) and at > 1e9:
        try:
            return _iso(datetime.fromtimestamp(at, timezone.utc))
        except (OverflowError, OSError, ValueError):
            pass
    return _iso(_now())


def _incidents_path():
    return config.state_dir() / "incidents.jsonl"


def _without_secrets(value):
    """Redacción recursiva en la última frontera antes de JSONL, también dentro de resultados por canal."""
    from arx import redact
    if isinstance(value, str):
        return redact.scrub(value)
    if isinstance(value, dict):
        return {_without_secrets(k) if isinstance(k, str) else k: _without_secrets(v)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without_secrets(v) for v in value]
    return value


_pidfd_noted = [False]


def _note_fallback(p) -> None:
    """Sin pidfd (kernel anterior a 5.3, Python sin él, un seccomp que lo niega) las señales salen por pid, con la
    identidad comprobada justo antes de cada una: la ventana se estrecha pero no se cierra. Se dice una vez. Que sea
    una decisión del operador (`ARX_PIDFD=0`) o un sistema que no es Linux no es un hallazgo."""
    if p.mode == "pidfd" or _pidfd_noted[0] or sys.platform != "linux" or p.reason == "ARX_PIDFD=0":
        return
    _pidfd_noted[0] = True
    try:
        record({"kind": "pidfd_fallback", "sev": "info",
                "detail": tr("signals to processes go by pid, checking who it is right before each one: {why}",
                             why=p.reason)})
    except OSError:
        pass


def _signal(pid, sig: int, **ident) -> bool:
    """Una señal a UN proceso: el que tiene esa identidad (nacimiento, ejecutable, cuenta), no «quien tenga ese número
    ahora». False si ya no existe, es otro o no hay permiso (ver procsig)."""
    p = procsig.acquire(pid, **ident)
    if p is None:
        return False
    try:
        _note_fallback(p)
        return p.send(sig)
    finally:
        p.close()


def record(entry: dict, sealed_only: bool = False) -> dict:
    """Al registro de incidentes, nunca un secreto: claves de API, licencia, token del bot (DoD-9). Devuelve lo que dice
    logchain.record de la línea: con `seq` si quedó sellada; si no, espera en la cola o fue sin sellar. `sealed_only`:
    sellada ahora o nada (ni espera ni se escribe sin sellar)."""
    from arx.modules import logchain

    entry = {"at": _iso_when(entry.get("at")), **{k: _without_secrets(v) for k, v in entry.items() if k != "at"}}
    # W8: sellada y encadenada (logchain); si la cadena falla, el incidente se escribe igual y la siguiente lo ata; con
    # el disco lleno, espera en memoria y se escribe al volver el sitio (revisión 0.1.2, 04-A1)
    info = logchain.record(_incidents_path(), entry, **({"sealed_only": True} if sealed_only else {}))
    if "seq" not in info:   # sin sellar o en la cola: lo grave lo despierta quien la vuelque
        return info
    if entry.get("sev") in ("high", "crit") or info.get("tamper"):
        logchain.written.set()  # el latido no espera a su minuto: lo grave sale del host en segundos
    return info


def _is_linux_root() -> bool:
    return sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0

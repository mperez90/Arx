"""Arx · baseline — aprendizaje de "lo normal" (comando `arx learn`).

Toma instantáneas del comportamiento del host y las funde en una línea base:
  · CONJUNTOS (procesos, puertos en escucha, servicios, usuarios conectados):
    se acumula lo visto → el conjunto "conocido", con frecuencia.
  · MEDIDORES (carga, memoria, disco, conexiones): min/max/media → rango normal.

Conservador: aprender > bloquear durante la ventana. Integridad de arranque: se
fija la huella de ficheros críticos (authorized_keys, sudoers, passwd, cron, units de
systemd, ld.so.preload, set SUID) en el primer muestreo y se avisa si cambian mientras
se aprende — para no aprender a un intruso como "normal". `compare()` es la función que
usa `guard` para detectar desvíos contra esta base.

Identidades estables (para no inundar de falsos positivos):
  · ejecutables por RUTA real (/proc/<pid>/exe), no por el nombre corto de 15 caracteres
    que cualquier malware puede imitar ("sshd", "kworker");
  · puertos como "proto puerto exposición" ("tcp 22 all"): 0.0.0.0:22 y [::]:22 son lo
    mismo; los UDP del rango efímero (DHCP, NTP, mDNS) no se aprenden ni se vigilan.
"""
from __future__ import annotations

import copy
import glob
import hashlib
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config
from arx.i18n import tr
from arx.modules import recon, safepath, statsig, sweepcache
from arx.textio import textlines
from arx.statelock import serialized

# Severidad del desvío según qué conjunto introduce algo nuevo.
KIND_SEV = {
    "listen_ports": "high",
    "login_users": "high",
    "services": "med",
    "executables": "med",
    "processes": "med",
    "egress_hosts": "med",
}
# Ejecutar desde estas rutas es típico de malware descargado → severidad alta.
_SUSPECT_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")
# Binarios del sistema (gestionados por paquetes): que un admin ejecute uno nuevo es lo normal.
# Se registran con severidad baja; lo que corre desde /opt, /home, /srv… queda en media.
_SYSTEM_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/",
                "/lib/", "/usr/local/bin/", "/snap/")
FORMAT = 2  # v2: executables + puertos normalizados


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _baseline_path():
    return config.state_dir() / "baseline.json"


# ── instantánea de comportamiento ────────────────────────────────────────────
def _launched_by_arx(pid: int, judged: dict[str | None, bool] | None = None) -> bool:
    """M4 (revisión): fuera de la muestra solo lo que lanzó Arx: desciende del guardián, del gate o del vigía comprobados
    (selfprotect.is_arx). Dónde corra da igual: lo que root meta en el slice de mantenimiento o en el cgroup del servicio
    tiene otro padre, y cuenta como cualquier otro. El propio servicio, también: es un programa de este sistema. En
    `judged`, lo que se contestó de cada texto de cgroup en esta pasada: casi todos los procesos comparten unos pocos."""
    from arx.modules import proctable, selfprotect
    st = proctable.stat_fields(pid)
    try:
        ppid = int(st[1]) if st else 0
    except (ValueError, IndexError):
        return False
    if ppid <= 1:
        return False
    text = proctable.cgroup_text(pid)
    ours = judged.get(text) if judged is not None else None
    if ours is None:
        ours = _in_arx_cgroup(text)
        if judged is not None:
            judged[text] = ours
    return ours and selfprotect.is_arx(pid)


def _in_arx_cgroup(cgroup_text: str | None) -> bool:
    """¿Es uno de los cgroups donde corre lo de Arx? Solo para no comprobar la identidad de cada proceso del sistema."""
    line = next((ln for ln in textlines((cgroup_text or "")) if ln.startswith("0::")), None)
    if line is None:
        return False
    from arx.modules import containers
    from arx.modules.response import _base
    cg, own = line[3:].strip().strip("/"), containers.own_root()
    if own and cg.startswith(own + "/"):
        cg = cg[len(own) + 1:]
    return bool(_base._OWN_CGROUP_RE.match(cg))


def _executables() -> list[str]:
    """Rutas de los binarios en ejecución. Linux: /proc/<pid>/exe (no falsificable por
    nombre). Sin /proc (macOS/dev): `ps -axo comm=`, que allí ya da la ruta. Lo que corre dentro de un contenedor no:
    su ruta es la de su imagen, no la del host (W2: se aprende aparte, por imagen)."""
    proc = Path("/proc")
    if proc.is_dir():
        from arx.modules import engineup, kshield, proctable   # 0.1.2 (04-M5): la misma pasada por /proc que el resto del barrido
        root = str(proc)
        live = root == "/proc"   # las pruebas montan otra raíz: esa se lee como siempre
        exes = set()
        engineup.forget_seen()
        boxed = _container_pids()
        judged: dict[str | None, bool] = {}
        if live:
            pids = proctable.pids()
        else:
            pids = [int(d.name) for d in proc.iterdir() if d.name.isdigit()]
        for pid in pids:
            if pid in boxed:
                continue
            if live and _launched_by_arx(pid, judged):
                continue   # H16 (campo rc3): lo que lanza Arx (sus scopes de mantenimiento: systemd-run) no es del sistema
            if live:
                exe = proctable.exe_link(pid)
            else:
                try:
                    exe = os.readlink(f"{root}/{pid}/exe")
                except OSError:
                    exe = None
            if exe is None:
                continue  # hilo del kernel, proceso ya terminado o sin permiso
            path = exe.removesuffix(" (deleted)")
            if path.startswith("/memfd:") or (exe.endswith(" (deleted)")
                                              and safepath.gone_as(f"{root}/{pid}/root", path)):
                continue  # W3: sin fichero en disco; lo avisa sensors.detect_fileless con su gravedad, una vez
            if path in kshield.SEALED_NAMES:
                path = kshield.sealed_runtime(root, pid) or path
            if live:
                engineup.saw(path, pid)
            exes.add(path)
        if exes:
            return sorted(exes)
    out = recon._run(["ps", "-axo", "comm="]) or recon._run(["ps", "-eo", "comm="])
    return sorted({l.strip() for l in textlines((out or "")) if l.strip()})


def _ephemeral_range() -> tuple[int, int]:
    raw = recon._read("/proc/sys/net/ipv4/ip_local_port_range")
    try:
        lo, hi = (int(x) for x in raw.split())
        return lo, hi
    except (AttributeError, ValueError):
        return 32768, 60999


def port_item(proto: str, local: str, exposed: str) -> str | None:
    """'tcp' '[::]:22' 'all' → 'tcp 22 all'. None si no aplica (UDP efímero, sin puerto)."""
    try:
        port = int(local.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None
    proto = proto.lower()
    if proto.startswith("udp"):
        lo, hi = _ephemeral_range()
        if lo <= port <= hi:
            return None
        proto = "udp"
    else:
        proto = "tcp"
    return f"{proto} {port} {exposed}"


def _listen_ports() -> list[str]:
    items = {port_item(p["proto"], p["local"], p["exposed"]) for p in recon.collect_ports()}
    return sorted(i for i in items if i)


# `who` se lanzaba en cada barrido (2 por minuto: el programa más lanzado según `arx profile`). Su salida solo cambia
# cuando cambian las sesiones: utmp o las de logind. Con la misma firma se reutiliza, y como mucho cada WHO_MAX_AGE_S
# se pregunta igual (una sesión cuyo proceso murió sin tocar utmp deja de salir en `who`).
WHO_SOURCES = ("/run/utmp", "/var/run/utmp", "/run/systemd/sessions")
WHO_MAX_AGE_S = 300
_who_cache: dict = {}


def _who_signature() -> tuple:
    sig = []
    for p in WHO_SOURCES:
        try:
            sig.append((p, statsig.sig(os.stat(p))))
        except OSError:
            sig.append((p, None))
    return tuple(sig)


def _who() -> str | None:
    sig, now = _who_signature(), time.monotonic()
    hit = _who_cache.get("v")
    if hit and hit[0] == sig and 0 <= now - hit[1] < WHO_MAX_AGE_S:
        return hit[2]
    out = recon._run(["who"])
    if out is not None:  # un fallo no se guarda: se vuelve a preguntar
        _who_cache["v"] = (sig, now, out)
    return out


def _login_users() -> list[str]:
    out = _who()
    if not out:
        return []
    users = set()
    for line in textlines(out):
        f = line.split()
        if not f:
            continue
        src = ""
        if line.rstrip().endswith(")") and "(" in line:
            # el primer paréntesis: el origen de tmux lleva otro dentro, `(tmux(451).%0)`
            origin = _login_origin(line[line.find("(") + 1 : line.rfind(")")])
            if origin is None:
                continue
            src = "@" + origin
        users.add(f[0] + src)
    return sorted(users)


def _login_origin(origin: str) -> str | None:
    """Lo estable del origen, nunca lo que cambia: mosh pone un pid. Una ventana de tmux o screen no
    es un acceso (None): es alguien que ya entró, y ese acceso se vio cuando ocurrió."""
    if origin.startswith("tmux(") or (origin.startswith(":") and ":S." in origin):
        return None
    if origin.startswith("mosh"):
        return "mosh"
    if origin.startswith(":"):
        return "local"
    return origin


def _gauges() -> dict:
    import os
    import shutil

    g: dict = {}
    try:
        g["load1"] = round(os.getloadavg()[0], 2)
    except (OSError, AttributeError):
        pass
    try:
        du = shutil.disk_usage("/")
        g["disk_used_pct"] = round(du.used / du.total * 100, 1)
    except OSError:
        pass
    mem = recon._read("/proc/meminfo")
    if mem:
        total = avail = None
        for line in textlines(mem):
            if line.startswith("MemTotal"):
                total = int(line.split()[1])
            elif line.startswith("MemAvailable"):
                avail = int(line.split()[1])
        if total and avail is not None:
            g["mem_used_pct"] = round((total - avail) / total * 100, 1)
    n = recon.count_established()  # de /proc/net, sin lanzar `ss`
    if n is None:
        est = recon._run(["ss", "-tanH", "state", "established"])
        n = None if est is None else len([l for l in textlines(est) if l.strip()])
    if n is not None:
        g["conn_count"] = float(n)
    return g


# El nombre que systemd da a cada conexión de un socket con `Accept=yes`: número (y cookie), los dos extremos (IP, vsock) o,
# en un socket local, el PID y el UID del otro lado.
_CONNECTION = re.compile(r"\d+(?:-\d+)?-(?:[0-9a-f.:]+:\d+-[0-9a-f.:]+:\d+|\d+-\d+|unknown)")
# Donde una instancia puede tener su propio fichero, que manda sobre el de la plantilla.
_INSTANCE_DIRS = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
                  "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                  "/usr/lib/systemd/system", "/lib/systemd/system")


def _service_name(name: str) -> str:
    """El servicio al que pertenece esa unidad: `sshd@7-10.0.0.1:22-….service` es `sshd@.service` atendiendo una conexión,
    no un servicio nuevo. Con fichero propio (o ajustes solo suyos) sigue siendo ella misma."""
    head, at, tail = name.partition("@")
    if not (head and at and tail.endswith(".service") and _CONNECTION.fullmatch(tail.removesuffix(".service"))):
        return name
    if any(os.path.lexists(f"{d}/{name}{more}") for d in _INSTANCE_DIRS for more in ("", ".d")):
        return name
    return f"{head}@.service"


def _services() -> list[str]:
    from arx.modules import custody
    names = recon.collect_services() or []
    own = custody.own_units(names)               # a room is opened and closed many times a day
    return list(dict.fromkeys(_service_name(n) for n in names if n not in own))


def snapshot() -> dict:
    return {
        "at": _now(),
        "sets": {
            "executables": _executables(),
            "listen_ports": _listen_ports(),
            "services": _services(),
            "login_users": _login_users(),
            "container_exec": _container_exec(),
            "container_drift": _container_drift(),
            "fileless": _fileless(),
            "kernel_modules": _kernel_modules(),
            "mac": _mac_state(),
            "sysctl": _sysctl_state(),
            "egress_hosts": _egress_hosts(),
        },
        "gauges": _gauges(),
    }


def _egress_hosts() -> list[str]:
    """Los espejos de paquetes y el proxy que declara el sistema (selfnet): los que se aprenden son los que Arx nunca
    corta; uno nuevo se dice y se acepta (arx accept)."""
    from arx.modules import selfnet
    return sorted(selfnet.system_egress_hosts())


def seed_egress() -> dict | None:
    """Una base sellada antes de aprender egress_hosts: los de ahora, una vez, para que uno nuevo sea un desvío como
    cualquier otro. Solo para avisar: lo que Arx nunca corta lo dice el gate (selfnet.sealed_egress), no esta base."""
    with config.locked("baseline"):
        b = load()
        if not b or not b.get("meta", {}).get("sealed") or "egress_hosts" in b.get("sets", {}):
            return b
        b["sets"]["egress_hosts"] = dict.fromkeys(_egress_hosts(), 1)
        b["meta"]["egress_seeded"] = _now()
        save(b)
        return b


def _sysctl_state() -> list[str]:
    """A4: los sysctl que protegen el núcleo («clave=valor»); lo juzga guard (más débil avisa, más fuerte se adopta)."""
    try:
        from arx.modules import tamper
        return tamper.sysctl_items()
    except Exception:  # noqa: BLE001
        return []


def _mac_state() -> list[str]:
    """W9: SELinux y AppArmor (modo, configuración del arranque, dominios permissive, perfiles); lo juzga guard."""
    try:
        from arx.modules import mac
        return mac.state()
    except Exception:  # noqa: BLE001 - sin poder leerlo, el conjunto queda vacío y guard no adopta nada nuevo
        return []


def _container_pids() -> set[int]:
    try:
        from arx.modules import sensors
        return sensors.container_pids()
    except Exception:  # noqa: BLE001 - sin poder distinguirlos, se comparan como antes (nunca se dejan de ver)
        return set()


def _container_exec() -> list[str]:
    try:
        from arx.modules import sensors
        return sensors.container_exec_items()
    except Exception:  # noqa: BLE001
        return []


def _kernel_modules() -> list[str]:
    try:
        from arx.modules import sensors
        return sorted(sensors.kernel_modules() or {})
    except Exception:  # noqa: BLE001
        return []


def _fileless() -> list[str]:
    try:
        from arx.modules import sensors
        return sensors.fileless_items()
    except Exception:  # noqa: BLE001
        return []


def _container_drift() -> list[str]:
    """W2: «imagen|ruta» de lo que corre en un contenedor sin venir en su imagen. Mientras se aprende, se aprende por
    imagen (lo que una imagen hace al arrancar); sellado, lo compara `sensors.detect_container_drift` desde el barrido."""
    try:
        from arx.modules import sensors
        return sensors.container_drift_items()
    except Exception:  # noqa: BLE001 - sin /proc legible no hay contenedores que mirar; la muestra sigue
        return []


# ── integridad de arranque ───────────────────────────────────────────────────
def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


# Revisión 0.1.2, 03-H15: la huella leía cada fichero vigilado con `Path.read_text()` (recon._read), también los de los
# homes: un FIFO en ~/.ssh/authorized_keys colgaba `arx learn --auto-tick` para siempre, un enlace a /dev/zero lo
# dejaba sin memoria y uno a /dev/watchdog lo armaba. Ahora lo que no es un fichero regular (ni uno de /proc o /sys)
# no se abre (O_PATH y fstat antes), la lectura tiene tope y el texto es el de antes. Un enlace del último tramo solo
# se sigue si es de root en un directorio de root: el de una cuenta (`ln -sf /proc/kmsg ~/.ssh/authorized_keys`) no
# (revisión de la pista); esa huella cambia una vez si alguien tenía su authorized_keys enlazado.
WATCHED_READ_MAX = 16 << 20


def _read_watched(path: str) -> str | None:
    import io

    from arx.modules import safepath
    got = safepath.read_regular(path, WATCHED_READ_MAX, strict=False, trusted_link=True)
    if got is None:
        return None
    return io.TextIOWrapper(io.BytesIO(got[0]), errors="replace").read()   # lo que daba Path.read_text(errors=…)


def _hash_files(paths: list[str]) -> str | None:
    """Huella conjunta de varios ficheros (ruta + contenido). None si no hay ninguno legible."""
    parts = [f"{p}\0{d}" for p in sorted(paths) if (d := _read_watched(p)) is not None]
    return _h("\0\0".join(parts)) if parts else None


def suid_fingerprint() -> str | None:
    """Recorre el disco (find -perm -4000): CARO. `guard` lo hace cada hora, no cada barrido."""
    suid = recon.collect_users().get("suid_binaries")
    return _h("\n".join(sorted(suid))) if suid is not None else None


def integrity_paths() -> dict[str, list[str]]:
    """Clave de integridad → ficheros cubiertos que EXISTEN (respaldo y restauración)."""
    groups = {
        "authorized_keys_root": ["/root/.ssh/authorized_keys"],
        "sudoers": ["/etc/sudoers"],
        "passwd": ["/etc/passwd"],
        "ld_preload": ["/etc/ld.so.preload"],
        "authorized_keys_users": glob.glob("/home/*/.ssh/authorized_keys"),
        "sudoers_d": glob.glob("/etc/sudoers.d/*"),
        "cron": ["/etc/crontab", *glob.glob("/etc/cron.d/*"),
                 *glob.glob("/var/spool/cron/crontabs/*")],
        "systemd_units": glob.glob("/etc/systemd/system/*.service")
                         + glob.glob("/etc/systemd/system/*.timer"),
        # Un repositorio o una clave nuevos hacen pasar por "firmado" lo que traiga ese repositorio:
        # la prueba de procedencia sería papel mojado sin esta vigilancia.
        "apt_sources": ["/etc/apt/sources.list", *glob.glob("/etc/apt/sources.list.d/*"),
                        *glob.glob("/etc/apt/apt.conf.d/*")],
        "apt_keys": ["/etc/apt/trusted.gpg", *glob.glob("/etc/apt/trusted.gpg.d/*"),
                     *glob.glob("/etc/apt/keyrings/*")],
    }
    out: dict[str, list[str]] = {}
    for key, paths in groups.items():
        existing = [p for p in paths if os.path.isfile(p)]
        if existing:
            out[key] = existing
    return out


def legacy_fingerprint() -> dict:
    """Huella por grupo, tal como la sellaban las versiones anteriores (sin el conjunto SUID)."""
    return integrity_fingerprint(include_suid=False)


def legacy_group_hash(group: str, contents: dict[str, bytes]) -> str | None:
    """La huella de grupo que darían estos contenidos: sirve para saber si la copia de la bóveda es
    exactamente lo que se selló."""
    if not contents:
        return None
    texts = {p: d.decode("utf-8", "replace") for p, d in contents.items()}
    if group in ("authorized_keys_root", "sudoers", "passwd", "ld_preload"):
        return _h(next(iter(texts.values())))
    return _h("\0\0".join(f"{p}\0{d}" for p, d in sorted(texts.items())))


def mark_integrity_pending(groups: list[str]) -> None:
    with config.locked("baseline"):
        b = load()
        if b:
            b["meta"]["integrity_pending"] = sorted(set(groups))
            save(b)


def _without_own_intact(paths: list[str]) -> list[str]:
    """B81: las piezas propias de Arx (p. ej. el temporizador de `learn --auto`, escrito DESPUÉS de la primera
    muestra) no cuentan en la huella mientras sigan exactamente como Arx las escribió. Una pieza propia alterada sí
    cuenta: así se ve el cambio aunque el guardián (y su self_check) aún no corra durante el aprendizaje."""
    from arx.modules import integrity
    own = integrity.own_artifacts()
    if not own:
        return paths
    keep = []
    for p in paths:
        expected = own.get(p)
        if expected is not None:
            try:
                with open(p, "rb") as f:
                    if hashlib.sha256(f.read()).hexdigest() == expected:
                        continue
            except OSError:
                pass
        keep.append(p)
    return keep


def integrity_fingerprint(include_suid: bool = True) -> dict:
    fp: dict = {}
    singles = {"authorized_keys_root", "sudoers", "passwd", "ld_preload"}
    for key, paths in integrity_paths().items():
        if key not in singles:
            paths = _without_own_intact(paths)
            if not paths:
                continue
        if key in singles:
            data = _read_watched(paths[0])
            if data is not None:
                fp[key] = _h(data)
        else:
            v = _hash_files(paths)
            if v:
                fp[key] = v
    if include_suid:
        v = suid_fingerprint()
        if v:
            fp["suid_set"] = v
    return fp


# ── modelo de la base ────────────────────────────────────────────────────────
def new_baseline() -> dict:
    return {
        "meta": {"created": _now(), "updated": _now(), "samples": 0, "sealed": False, "format": FORMAT},
        "integrity": {},
        "integrity_alerts": [],
        "sets": {},
        "gauges": {},
    }


# ── aprendizaje limpio (rc7) ─────────────────────────────────────────────────
# Ahora el guardián vigila mientras aprende, y lo que hace un atacante ese tiempo no puede acabar siendo «lo normal»:
# lo que corre desde un sitio escribible, desde memoria o borrado; los accesos de una cuenta con una historia de
# intrusión abierta o desde una dirección que Arx tiene bloqueada; y lo que Arx ya puso en cuarentena.
_NEVER_LEARN_EXEC = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:")


def _attacker_marks() -> tuple[set, set, set]:
    """(cuentas con historia de intrusión, IP bloqueadas por Arx, rutas en cuarentena)."""
    users, ips, paths = set(), set(), set()
    try:
        from arx.modules import intrusion
        for user, actor in (intrusion.load().get("actors") or {}).items():
            # 0.1.2 (02-H4): lo que diga el cazador con IA no marca una cuenta como de atacante
            if actor.get("contained_at") or intrusion.score(intrusion._deterministic(
                    (actor.get("signals") or []) + (actor.get("history") or [])))[0] >= intrusion.STORY_OPEN:
                users.add(str(user))
    except Exception:  # noqa: BLE001 - sin el estado de intrusiones, se aprende como siempre
        pass
    try:
        from arx.modules import response
        for b in response._load_blocks():
            rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
            if rv.get("ip"):
                ips.add(str(rv["ip"]))
        for q in response.list_quarantine():
            if q.get("origin"):
                paths.add(str(q["origin"]))
    except Exception:  # noqa: BLE001
        pass
    try:   # lo que el triaje del día 0 señaló (rc7): ya estaba aquí al instalar, y no por eso es normal
        from arx.modules import triage
        tpaths, tusers = triage.flagged()
        paths |= tpaths
        users |= tusers
    except Exception:  # noqa: BLE001
        pass
    return users, ips, paths


def clean_sample(snap: dict) -> tuple[dict, list[str]]:
    """La muestra sin lo que nunca debe ser normal. Devuelve (muestra, lo que se dejó fuera)."""
    users, ips, paths = _attacker_marks()
    sets, out = snap.get("sets") or {}, []
    keep = []
    for exe in sets.get("executables") or []:
        e = str(exe)
        if e.startswith(_NEVER_LEARN_EXEC) or e.endswith(" (deleted)") or e in paths:
            out.append(e)
        else:
            keep.append(exe)
    sets["executables"] = keep
    logins = []
    for item in sets.get("login_users") or []:
        user, _, origin = str(item).partition("@")
        if user in users or (origin and origin in ips):
            out.append(str(item))
        else:
            logins.append(item)
    sets["login_users"] = logins
    # un ejecutable borrado que sigue corriendo puede ser legítimo (un agente que se actualiza borrando su binario): se
    # aprende, salvo si venía de un sitio escribible o Arx ya lo puso en cuarentena
    gone = []
    for exe in sets.get("fileless") or []:
        if str(exe).startswith(_NEVER_LEARN_EXEC) or str(exe) in paths:
            out.append(str(exe))
        else:
            gone.append(exe)
    sets["fileless"] = gone
    return snap, out


def sample() -> dict:
    """Una muestra, sin imprimir nada (el guardián mientras aprende), limpia y ya en la base."""
    from arx.modules import sensors
    base = load() or new_baseline()
    if base["meta"].get("sealed"):
        return base
    snap = snapshot()
    snap["sets"]["login_users"] = sorted(set(snap["sets"]["login_users"])
                                         | sensors.accepted_logins(since=_logins_since(base)))
    snap, left = clean_sample(snap)
    return _save_taken(base, [(snap, left, _watched_now(fresh="integrity_files" not in base))], sealed_too=False)


def _watched_now(fresh: bool) -> dict:
    """Los ficheros vigilados en el momento de una muestra: se guarda con ella, y al plegarla más tarde cuenta lo que
    había entonces. `fresh`: es la primera, se leen todos de nuevo."""
    from arx.modules import integrity
    files = integrity.snapshot(cached=not fresh)[0]
    return {"at": _now(), "fp": integrity_fingerprint(), "own": _own_now(files), "files": files,
            "by_file": _judged_by_file(files)}


def _own_now(files: dict[str, dict]) -> dict[str, str]:
    """{ruta: contenido esperado} de lo que Arx puso en este servidor: sus unidades por su sello, los enlaces que las
    habilitan, sus drop-ins, las piezas que tiene apuntadas y los complementos de dnf de su paquete."""
    from arx.modules import integrity, service
    sealed = service.sealed_units()
    return {**sealed, **service.own_links(sealed), **service.own_dropins_now(), **integrity.own_artifacts(),
            **integrity.package_files(files)}


def _judged_by_file(files: dict[str, dict]) -> list[str]:
    """Los grupos de la huella antigua cuyos ficheros están todos en `files`: ahí se mira cada uno, y la huella del grupo
    entero no dice nada más."""
    from arx.modules import integrity
    return sorted(g for g, paths in integrity.legacy_groups().items()
                  if all(p in files for p in paths if os.path.isfile(p)))


def fold(baseline: dict, snap: dict, check_integrity: bool = True, watched: dict | None = None) -> dict:
    """Una muestra en la base. `watched`: lo de `_watched_now` al tomarla; sin ello, lo de este momento."""
    at = watched["at"] if watched else _now()
    baseline["meta"]["samples"] += 1
    baseline["meta"]["updated"] = at
    # M3: cuántos elementos NUEVOS aporta esta muestra (para la estabilidad de la madurez), antes de incorporarlos
    new_count = sum(1 for key, observed in snap["sets"].items()
                    for item in observed if item not in baseline["sets"].get(key, {}))
    log = baseline["meta"].setdefault("sample_log", [])
    log.append({"at": at, "new": new_count})
    del log[:-200]  # acotado
    for key, observed in snap["sets"].items():
        d = baseline["sets"].setdefault(key, {})
        for item in observed:
            d[item] = d.get(item, 0) + 1
    for key, val in snap["gauges"].items():
        g = baseline["gauges"].setdefault(key, {"min": val, "max": val, "sum": 0.0, "n": 0})
        g["min"] = min(g["min"], val)
        g["max"] = max(g["max"], val)
        g["sum"] += val
        g["n"] += 1
    from arx.modules import integrity
    fp = watched["fp"] if watched else integrity_fingerprint()
    if "integrity_files" not in baseline:  # B77: estado por fichero, desde la primera muestra
        baseline["integrity_files"] = dict(watched["files"]) if watched else integrity.snapshot()[0]
        baseline["meta"]["integrity_groups"] = sorted(integrity.GROUP_NAMES)  # qué se vigilaba al aprender
    if not baseline.get("integrity"):
        baseline["integrity"] = fp
    elif check_integrity:
        first = baseline.get("integrity_files") or {}
        by_file = () if not first else watched.get("by_file", ()) if watched else \
            _judged_by_file(integrity.snapshot(cached=True)[0])
        changed = [k for k in set(fp) | set(baseline["integrity"])
                   if fp.get(k) != baseline["integrity"].get(k) and k not in by_file]
        paths = _learning_file_changes(first, watched)
        groups = {g for _p, g in paths}
        if changed or paths:
            alert = {"at": at, "changed": sorted(set(changed) | groups)}
            if paths:
                alert["paths"] = sorted(p for p, _g in paths)
            baseline.setdefault("integrity_alerts", []).append(alert)
    return baseline


def _content_of(state: dict) -> str | None:
    """Lo que hay en esa ruta: la huella del fichero, el destino del enlace o el tipo de lo que no es ninguno de los
    dos."""
    if "link" in state:
        return f"link:{state['link']}"
    return f"special:{state['special']}" if "special" in state else state.get("sha")


def _learning_file_changes(first: dict[str, dict], watched: dict | None = None) -> list[tuple[str, str]]:
    """W0 (0.1.0): mientras se aprende, cada fichero vigilado contra la primera muestra, como hace el guardián después
    de sellar. La huella antigua por grupo solo cubre los grupos de las primeras versiones: un cambio en rc.local, el
    inicio de shell, ld.so.conf.d, un drop-in de systemd o cron.daily durante el aprendizaje pasaba sin aviso.
    Devuelve [(ruta, grupo)] nuevas, borradas, con otro contenido o con más permisos; las piezas propias intactas de Arx no cuentan
    (B81)."""
    from arx.modules import integrity
    if not first:
        return []
    now = watched["files"] if watched else integrity.snapshot(cached=True)[0]
    own = watched["own"] if watched else _own_now(now)
    out = []
    for path in set(first) | set(now):
        before, after = first.get(path), now.get(path)
        loosened = bool(before and after and integrity._loosened(before, after))
        if before and after and _content_of(before) == _content_of(after) and not loosened:
            continue
        if after and not loosened and own.get(path) and own.get(path) == _content_of(after):
            continue  # el temporizador de learn --auto y demás piezas que Arx escribió y siguen intactas
        out.append((path, (after or before or {}).get("g", "?")))
    return sorted(out)


def _target_for(key: str, item: str) -> dict:
    """Objetivo estructurado del hallazgo, para que la respuesta pueda actuar sobre él."""
    if key == "listen_ports":  # "tcp 4444 all"
        try:
            proto, port, exposed = item.split(" ")
            return {"proto": proto, "port": int(port), "exposed": exposed}
        except (ValueError, TypeError):
            return {}
    if key == "executables":
        return {"exe": item}
    if key == "processes":
        return {"process": item}
    if key == "login_users":
        return {"user": item}
    return {}


_TRANSIENT_UNIT = re.compile(r"^run-(?:[ru]?[0-9a-f]{6,}|p\d+(?:-i\d+)?)\.service$")


def _own_services() -> set[str]:
    """Los servicios de Arx que él mismo instaló y selló (`self.json`): `arx service install` va después de
    `learn --seal`, así que `arx.service` nunca está en la base. Si alguien cambia su unit, lo dice `self_check`
    (crit); un servicio con el mismo nombre que Arx no selló no se salta."""
    from arx.modules import service
    from arx.modules.response import freezer
    sealed = config.read_json(config.state_dir() / "self.json", {}) or {}
    own = {os.path.basename(p) for p in (*service._units(), *sealed)
           if p in sealed and p.endswith(".service") and os.path.basename(p).startswith("arx")}
    return own | {freezer._HOLD_UNIT} if freezer.hold_is_ours() else own   # nace al retener algo: no hay qué sellar


# M03 (servidor de pruebas): 24 h de un servidor tranquilo aprenden rangos estrechísimos (load1 [0,0-0,1], memoria
# [12,9-13,7] %, disco [8,6-8,9] %) y cualquier variación normal salía como anomalía. Además de la mitad del rango
# aprendido, un margen mínimo absoluto (y relativo para las conexiones) que una variación normal no alcanza.
GAUGE_MIN_MARGIN = {"load1": 1.0, "mem_used_pct": 15.0, "disk_used_pct": 5.0, "conn_count": 20.0}
GAUGE_MIN_RELATIVE = {"load1": 0.5, "conn_count": 0.5}


def gauge_ceiling(key: str, g: dict) -> float:
    """Por encima de esto, un indicador está fuera de lo aprendido."""
    span = max(g["max"] - g["min"], 0.0)
    margin = max(span * 0.5, GAUGE_MIN_MARGIN.get(key, 0.0), abs(g["max"]) * GAUGE_MIN_RELATIVE.get(key, 0.0))
    return g["max"] + max(margin, 1e-9)


def _past_pending() -> set[str]:
    from arx.modules import rootpast
    return rootpast.pending_paths()


def _came_with_engine(paths) -> set[str]:
    from arx.modules import rootpast
    return rootpast.came_with_engine(paths)


def compare(baseline: dict, snap: dict) -> list[dict]:
    """Desvíos de una instantánea contra la base sellada. Lo usa `guard`."""
    anomalies: list[dict] = []
    sets = baseline.get("sets", {})
    for key, observed in snap["sets"].items():
        if key not in sets or key in ("container_exec", "container_drift", "fileless", "kernel_modules", "mac",
                                      "sysctl"):
            continue  # base antigua sin ese conjunto: no inundar de "nuevos". Los contenedores los juzga guard (W2)
        known = set(sets[key])
        if key == "services":
            known |= _own_services()
            known |= {_service_name(n) for n in known if isinstance(n, str)}   # (base sellada con el nombre de la conexión)
        if key == "executables":   # lo que ya corría y nadie ha aceptado va en su propio aviso (rootpast), una vez
            known |= _past_pending()
            known |= _came_with_engine(i for i in observed if i not in known)
        for item in observed:
            if key == "services" and _TRANSIENT_UNIT.match(str(item)):
                continue  # `systemd-run` sin nombre (run-r<hex>, run-p<pid>-i<id>): un instante, no un servicio (dnf en Rocky 9)
            if item not in known:
                sev = KIND_SEV.get(key, "med")
                why = tr("not in the {key} baseline ({n} known)", key=key, n=len(known))
                if key == "executables" and item.startswith(_SUSPECT_DIRS):
                    sev, why = "high", why + tr("; it also runs from a temporary directory")
                elif key == "executables" and item.startswith(_SYSTEM_DIRS):
                    sev = "low"
                anomalies.append(
                    {
                        "sev": sev,
                        "kind": key,
                        "detail": tr("new in {key}: {item}", key=key, item=item),
                        "why": why,
                        "target": _target_for(key, item),
                        "set": key,
                        "item": item,
                        # semilla histórica de la huella: no es texto, y no cambia con el idioma
                        "fp_key": f"{key}|nuevo en {key}: {item}",
                    }
                )
    gauges = baseline.get("gauges", {})
    for key, val in snap["gauges"].items():
        g = gauges.get(key)
        if g and g["n"] >= 3:
            if val > gauge_ceiling(key, g):
                anomalies.append(
                    {
                        "sev": "low",
                        "kind": "gauge",
                        "detail": tr("{key}={val:.1f} above the learned range [{min:.1f}, "
                                     "{max:.1f}]", key=key, val=val, min=g['min'], max=g['max']),
                        "why": tr("value outside the learned normal behavior"),
                        "fp_key": f"gauge|{key}",  # el valor cambia cada barrido; la amenaza no
                    }
                )
    return anomalies


# ── persistencia ─────────────────────────────────────────────────────────────
def _migrate(b: dict) -> dict:
    """Base v1 → v2: puertos 'tcp 0.0.0.0:22' → 'tcp 22 all'. Los ejecutables no se
    pueden deducir de los nombres cortos de v1: hay que re-aprender (guard lo avisa)."""
    if b.get("meta", {}).get("format", 1) >= FORMAT:
        return b
    old = b.get("sets", {}).get("listen_ports")
    if old is not None:
        new: dict = {}
        for item, n in old.items():
            try:
                proto, local = item.split(" ", 1)
            except ValueError:
                continue
            norm = port_item(proto, local, recon._classify_exposure(local))
            if norm:
                new[norm] = new.get(norm, 0) + n
        b["sets"]["listen_ports"] = new
    b["sets"].pop("processes", None)
    b["meta"]["format"] = FORMAT
    b["meta"]["migrated_from_v1"] = True
    return b


def load() -> dict | None:
    b = config.read_json(_baseline_path(), None)
    return _migrate(b) if isinstance(b, dict) and "meta" in b else None


def save(baseline: dict) -> None:
    config.write_json(_baseline_path(), baseline)


def mark_late_watches() -> None:
    with config.locked("baseline"):
        b = load()
        if b and not b.get("meta", {}).get("late_watches"):
            b["meta"]["late_watches"] = True
            save(b)


def adopt_suid_scope(scope: list[str], adopt: list[str]) -> None:
    """Arx empieza a mirar otros sistemas de ficheros (B49): lo que ya había allí pasa a conocido, y la huella
    sellada se rehace sobre lo conocido (no sobre lo actual: un SUID nuevo en el raíz sigue saliendo)."""
    with config.locked("baseline"):
        b = load()
        if not b:
            return
        known = b.setdefault("sets", {}).setdefault("suid_binaries", {})
        for p in adopt:
            known[p] = known.get(p, 0) + 1
        b["meta"]["suid_scope"] = list(scope)
        b.setdefault("integrity", {})["suid_set"] = _h("\n".join(sorted(known)))
        b["meta"]["updated"] = _now()
        save(b)


def adopt_integrity_files(states: dict, drop=(), replace: bool = False, groups=None) -> None:
    """Incorpora estados de ficheros a la base (piezas de Arx, migración, aceptación). `groups`: los grupos que
    se vigilan desde ahora (migración o grupos nuevos de una actualización)."""
    with config.locked("baseline"):
        b = load()
        if not b:
            return
        files = {} if replace else b.setdefault("integrity_files", {})
        files.update(states)
        for p in drop:
            files.pop(p, None)
        b["integrity_files"] = files
        if groups is not None:
            b["meta"]["integrity_groups"] = sorted(groups)
        b["meta"]["updated"] = _now()
        save(b)


def _accept_integrity_path(b: dict, path: str) -> bool:
    """Acepta el estado actual de un fichero vigilado (o su desaparición) y renueva su copia buena."""
    from arx.modules import integrity, response
    group = next((g for g, ps in integrity.groups().items() if path in ps), None)
    if group is None and integrity.is_unit_file(path):
        group = "unit_files"          # la de un paquete, cambiada en el disco (knownunits)
    files = b.setdefault("integrity_files", {})
    if group is None and path not in files:
        return False
    group = group or files[path].get("g")
    s = integrity.state(path, group)
    if s is None:
        files.pop(path, None)
    else:
        files[path] = s
        if os.path.isfile(path) and not os.path.islink(path):
            response.backup_critical({group: [path]})
    b["integrity"] = {**integrity_fingerprint(include_suid=False),
                      **({"suid_set": b["integrity"]["suid_set"]} if "suid_set" in b.get("integrity", {}) else {})}
    b["meta"]["updated"] = _now()
    save(b)
    return True


def adopt_items(key: str, items) -> None:
    """Crea el conjunto `key` en una base que no lo tenía (una base anterior a él) con lo que hay ahora. Una vez: si ya
    existe, no toca nada (lo nuevo se juzga, no se adopta)."""
    with config.locked("baseline"):
        b = load()
        if not b or key in b.get("sets", {}):
            return
        b.setdefault("sets", {})[key] = {str(i): 1 for i in items}
        b["meta"]["updated"] = _now()
        save(b)


def update_items(key: str, add=(), remove=()) -> None:
    """A4: lo que se endureció después del sellado pasa a ser la base (y lo más débil que sustituye sale de ella): si
    vuelve a debilitarse, avisa. Solo sobre un conjunto que ya existe."""
    add, remove = [str(i) for i in add], {str(i) for i in remove}
    if not add and not remove:
        return
    with config.locked("baseline"):
        b = load()
        if not b or key not in b.get("sets", {}):
            return
        items = b["sets"][key]
        for i in remove:
            items.pop(i, None)
        for i in add:
            items[i] = items.get(i, 0) + 1
        b["meta"]["updated"] = _now()
        save(b)


IMAGE_GRACE_S = 15 * 60   # lo que una imagen nueva ejecuta en sus primeros minutos se aprende (arranque, cron)
IMAGES_MAX = 500


def learn_container_exec(items) -> None:
    """W2: incorpora a la base lo que ejecuta una imagen recién vista (o dentro de su gracia) y anota cuándo se vio
    por primera vez cada imagen."""
    items = [str(i) for i in items]
    if not items:
        return
    with config.locked("baseline"):
        b = load()
        if not b:
            return
        s = b.setdefault("sets", {}).setdefault("container_exec", {})
        images = b["meta"].setdefault("container_images", {})
        for i in items:
            s[i] = s.get(i, 0) + 1
            images.setdefault(i.partition("|")[0], _now())
        for old in sorted(images, key=images.get)[:max(0, len(images) - IMAGES_MAX)]:
            images.pop(old, None)
        b["meta"]["updated"] = _now()
        save(b)


# 0.1.2 · cobertura-red: los conjuntos que se aprenden (o se aceptan) de la cobertura de red, contenedores y web
COB_RED_SETS = ("imds_access", "imds_posture", "beacons", "dns_tunnel", "doh_clients", "ssh_out", "ssh_lateral",
                "container_risky", "container_escape", "ctr_runtime_socket", "web_script_modified", "webshell_invoked",
                "ssh_tunnels", "sensor_busy", "egress_lasting", "egress_volume", "learned_odd",
                "web_page_modified", "web_memory_code")
# 0.1.2 · interruptores: lo que calla la auditoría y lo que actúa antes que el cortafuegos
GROUPED_SETS = ("audit_mutes", "net_hooks_programs", "net_hooks_rules", "net_tunnels", "raw_sockets", "remote_access", "box_addresses", "dep_installs", "image_repos",
                "kube_token_readers", "kube_clients", "kube_changes", "kube_posture",
                "data_gathering", "unit_programs", "unit_images", "bpf_hooks", "kernel_watchers")


_seal_sig: list = [None]


def _door_seals(b: dict, marks: dict, groups: dict) -> bool:
    """Los sellos de doors de esta base, al día; aún sin sellar son parte de lo que se aprende. True si cambió algo."""
    from arx.modules import doors
    learning, changed = not b["meta"].get("sealed"), False
    if marks:   # sin llave para las marcas no se toca lo sellado
        changed = doors.refresh_seals(b, "shadow_marks", marks, learning=learning)
    if groups:
        changed = doors.refresh_seals(b, "group_seal", groups, learning=learning) or changed
    return changed


def refresh_door_seals(force: bool = False) -> bool:
    """rc4 (puertas): los sellos que necesita doors (la marca del campo de contraseña de cada cuenta y cada línea de
    /etc/group) al día con la base: lo que cambia se sella con su fecha (como primer sellado si la base ya estaba
    sellada: no cuenta como puerta hasta que alguien lo acepte o pasen 7 días sin cambios ni incidentes)."""
    from arx.modules import doors
    sig = doors.seal_signature()
    if not force and sig == _seal_sig[0]:
        return False
    marks, groups = doors.shadow_marks(), doors.group_lines()
    with config.locked("baseline"):
        b = load()
        if not b:
            return False
        changed = _door_seals(b, marks, groups)
        if changed:
            save(b)
    _seal_sig[0] = sig
    return changed


def accept(key: str, item: str) -> bool:
    """Incorpora a la base un cambio legítimo (p. ej. instalaste nginx → 'tcp 80 all')."""
    if key == "past_root":   # lo que ya corría como root: el aviso dice varios, y se aceptan esos y ninguno más
        from arx.modules import rootpast
        return rootpast.accept(item)
    if key in (*COB_RED_SETS, *GROUPED_SETS) and " + " in item:   # un aviso con varios (egress.grouped, auditmute, nethooks)
        return all([accept(key, x) for x in item.split(" + ") if x])
    if key in ("shadow_marks", "group_seal"):   # rc4 (puertas): la contraseña de una cuenta o un grupo, como están
        from arx.modules import doors
        items = doors.shadow_marks() if key == "shadow_marks" else doors.group_lines()
        with config.locked("baseline"):
            b = load()
            if not b or not doors.accept_seal(b, key, item, items):
                return False
            b["meta"]["updated"] = _now()
            save(b)
        return True
    with config.locked("baseline"):
        b = load()
        if key == "integrity" and b and item.startswith("/"):  # B77: un fichero concreto
            return _accept_integrity_path(b, item)
        if key == "integrity" and b:  # un cambio legítimo: la nueva huella y la nueva copia buena
            current = integrity_fingerprint().get(item)
            if current is None:
                return False
            b.setdefault("integrity", {})[item] = current
            pending = b["meta"].get("integrity_pending") or []
            if item in pending:
                b["meta"]["integrity_pending"] = [g for g in pending if g != item]
            from arx.modules import integrity, response
            legacy = set(integrity.legacy_groups().get(item, []))
            if "integrity_files" in b:  # el grupo aceptado pasa a vigilarse fichero a fichero
                now_files, _overflow = integrity.snapshot()
                b["integrity_files"].update({p: s for p, s in now_files.items() if p in legacy})
                for p in [p for p in b["integrity_files"] if p in legacy and p not in now_files]:
                    b["integrity_files"].pop(p)
            b["meta"]["updated"] = _now()
            save(b)
            response.backup_critical({item: integrity_paths().get(item, [])})
            return True
        if key in ("uid0_accounts", "intel_allow", "container_exec", "container_drift", "fileless", "sgid_binaries",
                   "file_caps", "kernel_modules", "cpu_heavy", "remote_agents", "mac", "sysctl", "bulk_writers",
                   "service_logins", "pkg_trust", "boot_content", "kernel_exempt", "suid_pairs", "unit_powers", "unit_scripts", "root_unexplained", "secret_readers",
                   "python_modules", "process_code", "auth_libraries", "ca_roots", "local_network", *GROUPED_SETS,
                   *COB_RED_SETS) and b:
            b.setdefault("sets", {}).setdefault(key, {})
        if not b or key not in b.get("sets", {}):
            return False
        b["sets"][key][item] = b["sets"][key].get(item, 0) + 1
        b["meta"]["updated"] = _now()
        save(b)
    return True


# ── M3: madurez del aprendizaje ──────────────────────────────────────────────
from datetime import timedelta  # noqa: E402

MATURE_HOURS = 24
STABLE_SAMPLES = 3
MATURATION_DAYS = 7


def _parse(s):
    try:
        return datetime.fromisoformat(str(s))
    except (ValueError, TypeError):
        return None


HWM_PERSIST_S = 300


def _maturation_hwm(now):
    """Marca MÁXIMA de tiempo vista, persistida: un reloj que retrocede no la encoge, así que no reabre ni alarga
    la ventana de maduración. En un barrido se lee del disco una vez: la preguntan muchas comprobaciones."""
    return max(now, sweepcache.memo(("maturation_hwm", str(config.state_dir())), lambda: _stored_hwm(now)))


@serialized("baseline_hwm", soft=True)
def _stored_hwm(now):
    path = config.state_dir() / "maturation-hwm.json"
    prev = _parse((config.read_json(path, {}) or {}).get("hwm"))
    hwm = max(prev, now) if prev else now
    # se guarda cuando avanza HWM_PERSIST_S, no en cada barrido (se reescribía con fsync cada 30 s): un reloj que
    # retrocede sigue sin poder encogerla, y lo que no se guardó son como mucho unos minutos de los 7 días
    if prev is None or hwm - prev >= timedelta(seconds=HWM_PERSIST_S):
        try:
            config.write_json(path, {"hwm": hwm.isoformat()}, soft=True)
        except OSError:
            pass
    return hwm


def in_maturation(base: dict, now=None) -> bool:
    """¿Está la base dentro del periodo de maduración tras sellar? 7 días desde el sellado (medidos por una marca
    de tiempo MONÓTONA, no por el reloj de pared); si se selló inmadura, hasta que madure dentro de esos 7 días."""
    meta = base.get("meta") or {}
    if not meta.get("sealed"):
        return False
    sealed_at = _parse(meta.get("sealed_at"))
    if sealed_at is None:
        return False
    now = now or datetime.now(timezone.utc)
    within = (_maturation_hwm(now) - sealed_at) <= timedelta(days=MATURATION_DAYS)
    if meta.get("sealed_immature"):
        return within and not maturity(base)["mature"]
    return within


COBRED_LEARN_DAYS = 7


def cobred_learning(base: dict, now=None) -> bool:
    """0.1.2 · cobertura-red (revisión O1): ¿dentro de la ventana de aprendizaje de los conjuntos nuevos (COB_RED_SETS)?
    Al actualizar un host ya sellado, lo que hacía antes de 0.1.2 (un driver CSI, Traefik con el socket, un backup que
    pide credenciales a los metadatos) no tenía base: se aprende 7 días desde el primer barrido de 0.1.2
    (`meta.cobred_since`, con la misma marca monótona que la maduración), como H9 adopta lo que ya había."""
    meta = base.get("meta") or {}
    since = _parse(meta.get("cobred_since"))
    if since is None:
        return True
    now = now or datetime.now(timezone.utc)
    return (_maturation_hwm(now) - since) <= timedelta(days=COBRED_LEARN_DAYS)


def egress_learning(base: dict, now=None) -> bool:
    """Lo mismo para los servicios y las unidades de usuario cuyas conexiones se empiezan a mirar: 7 días desde el primer
    barrido que las mira (`meta.egress_since`) se aprende lo que ya hacían."""
    since = _parse((base.get("meta") or {}).get("egress_since"))
    if since is None:
        return True
    now = now or datetime.now(timezone.utc)
    return (_maturation_hwm(now) - since) <= timedelta(days=COBRED_LEARN_DAYS)


def close_cobred_window(by: str) -> int:
    """Cierra ya la ventana de aprendizaje de 0.1.2 (lab de campo, o un operador que no quiere esperar): lo aprendido
    hasta ahora se lista en el próximo barrido y desde ahí lo nuevo avisa. Lo pide una cuenta (cli)."""
    from arx.i18n import tr
    from arx.modules import response
    with config.locked("baseline"):
        b = load()
        if not b:
            print(tr("No baseline yet: nothing to close."))
            return 1
        past = datetime.now(timezone.utc) - timedelta(days=COBRED_LEARN_DAYS + 1)
        b["meta"]["cobred_since"] = b["meta"]["egress_since"] = b["meta"]["kube_since"] = \
            b["meta"]["images_since"] = past.isoformat(timespec="seconds")
        from arx.modules import unitpowers
        b["meta"].update({unitpowers.since_key(n): b["meta"]["cobred_since"] for n in unitpowers.POWERS})
        b["meta"].pop("cobred_listed", None)
        b["meta"].pop("egress_listed", None)
        save(b)
    response.record({"kind": "cobred_window_closed", "detail": tr("learning window of the 0.1.2 coverage closed"),
                     "by": by})
    print(tr("✓ The learning window of the 0.1.2 coverage is closed: what it learned is listed in the next sweep, and "
             "from now on what is new alerts."))
    return 0


def mark_cobred_since(key: str = "cobred_since") -> None:
    """La primera vez que corre la cobertura de 0.1.2 con esta base: empieza su ventana de aprendizaje (`egress_since`, la
    de los servicios y las unidades de usuario)."""
    with config.locked("baseline"):
        b = load()
        if not b or (b.get("meta") or {}).get(key):
            return
        b["meta"][key] = _now()
        save(b)


def maturity(base: dict) -> dict:
    """Cuán madura es la base: abarca ≥24 h, muestras en las 4 franjas de 6 h UTC, y las 3 últimas no aportaron
    nada nuevo. No bloquea nada; se calcula y se muestra. Un reloj que retrocede no la adelanta (el lapso se mide
    por el ORDEN de las muestras, no por el mínimo/máximo: una muestra con fecha pasada lo encoge)."""
    log = (base.get("meta") or {}).get("sample_log") or []
    times = [t for t in (_parse(e.get("at")) for e in log) if t]
    samples = len(log)
    span = (times[-1] - times[0]) if len(times) >= 2 else timedelta(0)
    spans_24h = span >= timedelta(hours=MATURE_HOURS)
    bands = {t.astimezone(timezone.utc).hour // 6 for t in times}
    all_bands = bands >= {0, 1, 2, 3}
    recent_new = sum(int(e.get("new", 0) or 0) for e in log[-STABLE_SAMPLES:])
    stable = samples >= STABLE_SAMPLES and recent_new == 0
    mature = bool(spans_24h and all_bands and stable)
    pct = round(100 * sum((spans_24h, all_bands, stable)) / 3)
    missing = []
    if not spans_24h:
        hrs = span.total_seconds() / 3600
        missing.append(tr("cover 24 h (the clock went back)") if hrs < 0 else
                       tr("cover 24 h (you have {h} h)", h=round(hrs, 1)))
    if not all_bands:
        names = {0: "00–06", 1: "06–12", 2: "12–18", 3: "18–24"}
        missing.append(tr("a sample from {bands} UTC",
                          bands=", ".join(names[b] for b in (0, 1, 2, 3) if b not in bands)))
    if not stable:
        missing.append(tr("at least {n} samples", n=STABLE_SAMPLES) if samples < STABLE_SAMPLES else
                       tr("{n} new item(s) in the last 3 samples to settle", n=recent_new))
    return {"samples": samples, "first": log[0]["at"] if log else None, "last": log[-1]["at"] if log else None,
            "span_hours": round(span.total_seconds() / 3600, 1), "bands": sorted(bands),
            "recent_new": recent_new, "mature": mature, "pct": pct, "missing": missing}


# ── M3 parte 2: aprendizaje automático (arx learn --auto) ────────────────────
AUTO_DAYS_DEFAULT = 3


def _auto_path():
    return config.state_dir() / "learn-auto.json"


def auto_state() -> dict:
    return config.read_json(_auto_path(), {}) or {}


def auto_due_to_seal(base: dict, state: dict, now=None) -> bool:
    """¿Lista para sellar sola? la base está madura Y han pasado ≥ N días desde que empezó `--auto`."""
    started = _parse(state.get("started_at"))
    days = int(state.get("days", AUTO_DAYS_DEFAULT))
    now = now or datetime.now(timezone.utc)
    return bool(started) and maturity(base)["mature"] and (now - started) >= timedelta(days=days)


def configured_days() -> int:
    """Días mínimos antes de sellar solo: el valor de `arx setup` (baseline_days) o 3. Un solo número para el
    asistente, `learn --auto` y el manual (W0: antes el asistente preguntaba 7 «de ventana» que nadie usaba)."""
    try:
        n = int((config.load_config() or {}).get("baseline_days", AUTO_DAYS_DEFAULT))
    except (TypeError, ValueError):
        return AUTO_DAYS_DEFAULT
    return n if 1 <= n <= 60 else AUTO_DAYS_DEFAULT


def auto_start(days: int | None = None) -> int:
    from arx.modules import service
    days = configured_days() if days is None else days
    config.write_json(_auto_path(), {"started_at": _now(), "days": int(days)}, soft=True)
    run(samples=1)  # una primera muestra
    ok = service.install_auto_timer()
    print(tr("✓ Auto-learn started: a sample every hour; it seals by itself when mature and after {days} day(s).",
             days=days) if ok else
          tr("✓ Auto-learn state saved, but the hourly timer could not be installed (not root/systemd): "
             "run `arx learn` periodically."))
    return 0


def is_sealed(base: dict | None) -> bool:
    return bool(((base or {}).get("meta") or {}).get("sealed"))


def _auto_retire() -> list[str]:
    """Quita el temporizador y el estado del aprendizaje automático. Devuelve lo que no se pudo quitar."""
    from arx import stateseal
    from arx.modules import service
    left: list[str] = []
    if config.in_service() or not stateseal.governs():   # con un gate que firma, el temporizador lo retira el guardián
        service.remove_auto_timer(left)
    try:
        config.remove_state(_auto_path())
    except OSError as e:
        left.append(f"{_auto_path()} ({e.strerror or type(e).__name__})")
    return left


def auto_upkeep(base: dict | None) -> list[str]:
    """El guardián, en cada barrido: con la base sellada, o sin aprendizaje automático en marcha, no queda ni su
    temporizador ni su estado. Una orden de la terminal no puede olvidar esas piezas de Arx sin una cuenta."""
    from arx.modules import service
    kept = os.path.lexists(_auto_path())
    if kept and not is_sealed(base):
        return []
    return _auto_retire() if kept or service.auto_timer_left() else []


def auto_already_sealed() -> int:
    """`arx learn --auto` con la base ya sellada: no hay nada que madurar. Ni muestras ni temporizador; si quedaba uno de
    antes, se retira. Lo nuevo de este servidor se añade con `arx learn`, que pide su autorización."""
    left = _auto_retire()
    print(tr("The baseline is already sealed: Arx compares with it, and automatic learning has nothing left to do. To add "
             "what this server does now:  sudo arx learn   and then   sudo arx learn --seal"))
    for x in left:
        print(tr("  ⚠ could not remove {what}", what=x))
    return 1 if left else 0


def auto_cancel() -> int:
    left = _auto_retire()
    sealed = is_sealed(load())
    if left:
        print(tr("⚠ Auto-learn is stopped, but this could not be removed:") if sealed else
              tr("⚠ Auto-learn is stopped (the baseline was NOT sealed), but this could not be removed:"))
        for x in left:
            print(f"  {x}")
        return 1
    print(tr("Auto-learn cancelled (the baseline was already sealed and stays that way).") if sealed else
          tr("Auto-learn cancelled (the baseline was NOT sealed)."))
    return 0


def auto_tick() -> int:
    """Lo ejecuta el temporizador cada hora: una muestra y, si procede, sella sola y se retira."""
    from arx import stateseal
    if stateseal.governs():
        return 0   # base-firmada: con un gate que firma, aprende y retira el guardián en sus barridos (sin cuenta, root no)
    if is_sealed(load()):   # la selló alguien a mano: el temporizador ya no tiene nada que hacer
        _auto_retire()
        return 0
    state = auto_state()
    if not state:
        return 0  # ya no está activo
    run(samples=1)
    base = load()
    if base and auto_due_to_seal(base, state):
        from arx import notify
        from arx.modules import service
        run(seal=True)  # madura: el sellado no interactivo es limpio
        service.remove_auto_timer()
        try:
            config.remove_state(_auto_path())
        except OSError:
            pass
        cfg = config.load_config()
        if service.guarding():
            msg = tr("Arx: auto-learn finished — the baseline is mature and sealed. Guarding now.")
        else:
            msg = tr("Arx: auto-learn finished — the baseline is mature and sealed. To guard 24/7:  "
                     "sudo arx service install")
        from arx.modules import report   # 0.1.3 (F1): con la frase del informe que se hizo al sellar
        rep = report.last()
        fresh = rep.get("at") and rep["at"] >= time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
        if fresh and rep.get("moment") == "seal" and (rep.get("summary") or {}).get("sentence"):
            msg += " " + tr("Report: {sentence} (arx report)", sentence=rep["summary"]["sentence"])
        print(msg)
        if cfg and notify.channels(cfg):
            notify.send(msg, cfg)
    return 0


# ── informe / estado ─────────────────────────────────────────────────────────
def summary(baseline: dict, show_history: bool = False) -> None:
    m = baseline["meta"]
    print(tr("\n▸ Arx baseline"))
    print(tr("  samples        {samples}  ·  {v}",
             samples=m['samples'], v='SELLADA' if m.get('sealed') else 'aprendiendo'))
    print(tr("  created        {created}   updated {updated}",
             created=m['created'], updated=m['updated']))
    mt = maturity(baseline)
    if m.get("sealed_immature"):
        print(tr("  maturity       ⚠ sealed immature ({pct} %) — missing: {missing}",
                 pct=mt['pct'], missing="; ".join(mt['missing']) or "—"))
    elif not m.get("sealed"):
        print(tr("  maturity       {pct} %{tail}", pct=mt['pct'],
                 tail="" if mt["mature"] else tr("  (missing: {missing})", missing="; ".join(mt['missing']))))
        earlier = earlier_logins(baseline) if show_history else set()  # lee 30 días de journal: solo en --status
        if earlier:
            print(tr("  history        {n} earlier access(es) not learned (before learning started): {who}. "
                     "If they are yours:  arx learn --include-history",
                     n=len(earlier), who=", ".join(sorted(earlier)[:5]) + (" …" if len(earlier) > 5 else "")))
        if auto_state():
            from arx.modules import service
            # B80: sin próxima muestra la base nunca madura. Con el guardián en marcha las toma él, cada hora: el
            # temporizador solo hace falta sin él
            if service.auto_timer_scheduled() is False and not service.guarding():
                print(tr("  ⚠ auto-learn   the hourly timer has no next run: no more samples will be taken. "
                         "Fix:  sudo systemctl restart arx-learn.timer")
                      if os.path.exists(service.AUTO_TIMER_PATH) else
                      tr("  ⚠ auto-learn   the guard is not running: no more samples will be taken. "
                         "Fix:  sudo arx service install"))
    for key, d in baseline.get("sets", {}).items():
        print(tr("  {key:<14} {n} known", key=key, n=len(d)))
    for key, g in baseline.get("gauges", {}).items():
        mean = g["sum"] / g["n"] if g["n"] else 0
        print(tr("  {key:<14} range [{min:.1f}, {max:.1f}]  mean {mean:.1f}",
                 key=key, min=g['min'], max=g['max'], mean=mean))
    alerts = baseline.get("integrity_alerts", [])
    if alerts:
        print(tr("  ⚠ integrity    {n} change(s) in critical files during learning:", n=len(alerts)))
        for a in alerts[-3:]:
            print(f"      {a['at']}  →  {', '.join(a['changed'])}")
            for path in (a.get("paths") or [])[:5]:
                print(f"          {path}")
    else:
        print(tr("  integrity      no changes in critical files ✓"))
    if show_history:
        from arx.modules import rootpast
        rootpast.say_status()
    print()


# ── entrada ──────────────────────────────────────────────────────────────────
def _logins_since(baseline: dict) -> str:
    """Desde cuándo se aprenden los accesos del journal: el inicio del aprendizaje (M01), o 30 días con
    --include-history. journalctl acepta «@<epoch>»."""
    if baseline.get("meta", {}).get("learn_history"):
        return "-30d"
    created = _parse(baseline.get("meta", {}).get("created"))
    return f"@{int(created.timestamp())}" if created else "-30d"


def earlier_logins(baseline: dict) -> set[str]:
    """Accesos aceptados en los 30 días previos al aprendizaje que NO se aprendieron (M01, para `learn --status`)."""
    if baseline.get("meta", {}).get("learn_history"):
        return set()
    from arx.modules import sensors
    known = set((baseline.get("sets") or {}).get("login_users") or {})
    return sensors.accepted_logins("-30d") - known


def _save_taken(first: dict, taken: list, include_history: bool = False, sealed_too: bool = True) -> dict:
    """Las muestras tomadas ([(muestra, lo que no se aprende, ficheros vigilados)]) sobre la base como está ahora: entre
    tomarlas y guardarlas pudo escribirla otro (el guardián que aprende, una orden). `first`: la que había al empezar,
    por si no hay ninguna en el disco. `sealed_too` False: si se selló mientras tanto, se queda como está."""
    with config.locked("baseline"):
        b = load() or copy.deepcopy(first)
        if b["meta"].get("sealed") and not sealed_too:
            return b
        if include_history:
            b["meta"]["learn_history"] = True
        for snap, left, watched in taken:
            if left:
                b["meta"]["not_learned"] = (b["meta"].get("not_learned") or [])[-180:] + left[:20]
            fold(b, snap, watched=watched)
        save(b)
    return b


def run(samples: int = 1, interval: int = 0, seal: bool = False, status: bool = False,
        include_history: bool = False) -> int:
    if status:
        b = load()
        if not b:
            print(tr("No baseline yet. Run:  arx learn"))
            return 0
        summary(b, show_history=True)
        return 0

    baseline = load() or new_baseline()

    if seal:
        if baseline["meta"]["samples"] == 0:
            print(tr("You cannot seal an empty baseline. Run `arx learn` first."))
            return 1
        import sys
        m = maturity(baseline)
        if not m["mature"]:
            if sys.stdin.isatty() and sys.stdout.isatty():
                print(tr("⚠ The baseline is not mature yet ({pct} %). Missing: {missing}",
                         pct=m["pct"], missing="; ".join(m["missing"])))
                try:
                    answer = input(tr("Seal it anyway? [y/N] ")).strip().lower()
                except EOFError:
                    answer = ""
                if answer not in ("y", "yes", "s", "si", "sí"):
                    print(tr("Not sealed. Keep learning:  arx learn  (or seal automatically: arx learn --auto)"))
                    return 1
            # sin terminal: se sella para no romper la automatización, pero queda marcado
            baseline["meta"]["sealed_immature"] = True
        else:
            baseline["meta"].pop("sealed_immature", None)   # vuelta a sellar, ya madura
        # las cuentas que hay son de lo que se acepta al sellar: sin esto las sellaba el primer barrido, ya con la base
        # sellada, y ninguna contaba como otra puerta en una semana. Una base ya sellada no las acepta de nuevo.
        from arx.modules import doors, vitals
        try:
            _door_seals(baseline, doors.shadow_marks(), doors.group_lines())
        except Exception as _err:  # noqa: BLE001 - las sella el primer barrido
            vitals.swallowed("baseline._door_seals", _err)
        from arx.modules import rootpast
        left: list[dict] = []
        try:   # lo que corría como root antes de Arx sin que nada lo explique no se sella como normal sin que alguien lo acepte
            left = rootpast.leave_out(baseline)
        except Exception as _err:  # noqa: BLE001 - lo repite el guardián al arrancar
            vitals.swallowed("rootpast.leave_out", _err)
        if baseline["meta"].get("sealed") and not in_maturation(baseline):
            baseline["meta"]["logins_known"] = True   # ya pasó su semana: authsvc.logins_unknown
        baseline["meta"]["sealed"] = True
        baseline["meta"]["sealed_at"] = _now()  # M3: inicio del periodo de maduración tras sellar
        baseline["meta"]["late_watches"] = True  # sellada con todas las vigilancias: nada se adopta solo
        # la huella dice QUE cambió el conjunto SUID, no cuál: sin la lista no se sabe qué hay de nuevo
        users = recon.collect_users()
        suid = users.get("suid_binaries")
        if suid is not None:
            baseline["sets"]["suid_binaries"] = {p: 1 for p in suid}
            baseline["meta"]["suid_scope"] = list(users.get("suid_scope") or ["/"])
        # W6: SGID (del mismo recorrido) y capacidades de fichero, sellados igual
        if (sgid := recon.last_sgid()) is not None:
            baseline["sets"]["sgid_binaries"] = {p: 1 for p in sgid}
        if (caps := recon.file_caps()) is not None:
            baseline["sets"]["file_caps"] = {f"{p}|{c}": 1 for p, c in caps.items()}
        save(baseline)
        # Respaldo de los ficheros críticos al sellar: sin copia buena no hay restauración.
        from arx.modules import integrity, response
        n = response.backup_critical(integrity_paths())
        n += response.backup_critical(integrity.existing())  # B77: también lo que antes no se vigilaba
        # La pista de escaneo (nft scan4/6) nace con el sellado: debe estar activa
        # ANTES del primer ataque, no en la primera respuesta.
        from arx.modules import sensors
        before = set(sensors.kernel_modules() or {})
        tracked = response.ensure_nft_tracking()
        # Lo que cargó el kernel para las reglas de Arx en este instante (nft_ct, nft_limit… en Rocky 9) es de Arx: no
        # es un «módulo nuevo» en el primer barrido. Solo los de nftables, y solo los que aparecieron ahora.
        own = {m for m in set(sensors.kernel_modules() or {}) - before if m.startswith(("nft_", "nf_", "nfnetlink"))}
        if own:
            known = baseline["sets"].setdefault("kernel_modules", {})
            for m in own:
                known[m] = 1
            save(baseline)
        print(tr("✓ Baseline SEALED with {samples} samples. Ready for `arx guard`.",
                 samples=baseline['meta']['samples']))
        rootpast.say_left(left)
        print(tr("✓ Backup of {n} critical file(s) in the vault (enables Tier 2 restore).", n=n))
        if tracked:
            print(tr("✓ nft scan trail active (inet arx: scan4/scan6 + block sets)."))
        from arx.modules import service
        started = service.start_if_pending()  # el servicio se instaló antes de sellar y esperaba esto
        if started == "started":
            print(tr("✓ The Arx service was waiting for the seal: it is guarding now."))
        elif started == "failed":
            print(tr("⚠ The Arx service was waiting for the seal but did not start. Check:  systemctl status arx"))
        # 0.1.3 (F1): el informe, ya con lo aprendido, y la foto de las cuentas al sellar (lo nuevo se mide contra ella)
        from arx.modules import report
        try:
            report.after_seal()
        except Exception as _err:  # noqa: BLE001 - la base ya está sellada: el informe se repite con arx report
            from arx.modules import vitals
            vitals.swallowed("baseline.seal.report", _err)
        return 0

    from arx.modules import sensors
    first = copy.deepcopy(baseline)
    if include_history:
        baseline["meta"]["learn_history"] = True
    taken: list[tuple[dict, list, dict]] = []
    for i in range(max(1, samples)):
        snap = snapshot()
        # lo normal también son los accesos sin terminal que ya ocurrieron: scp, Ansible, túneles. M01: solo desde que
        # empezó el aprendizaje, salvo --include-history: lo anterior (la puesta en marcha, o quien ya estuviera
        # dentro antes de instalar Arx) no se sella como normal sin que alguien lo pida.
        snap["sets"]["login_users"] = sorted(set(snap["sets"]["login_users"])
                                             | sensors.accepted_logins(since=_logins_since(baseline)))
        snap, left = clean_sample(snap)   # rc7: lo de un ataque no se aprende, tampoco con `arx learn`
        if left:
            print(tr("  ⚠ not learned (it looks like an attack, not like normal): {items}",
                     items=", ".join(left[:5]) + (" …" if len(left) > 5 else "")))
        taken.append((snap, left, _watched_now(fresh=not taken and "integrity_files" not in first)))
        if i < samples - 1 and interval > 0:
            time.sleep(interval)
    from arx import stateseal
    stateseal.ensure("baseline.json")   # tras un rato tomando muestras el pase pudo caducar: la cuenta, antes de guardar
    baseline = stateseal.again(lambda: _save_taken(first, taken, include_history))
    print(tr("✓ {samples} sample(s) taken. Running total: {samples2}.",
             samples=samples, samples2=baseline['meta']['samples']))
    summary(baseline)
    if not baseline["meta"]["sealed"]:
        print(tr("Once the system has shown its normal behavior, seal the baseline:  arx learn "
                 "--seal\n"))
    return 0

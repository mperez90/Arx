"""Arx · service — integración con systemd (correr `guard` 24/7).

Genera el unit y, si hay systemd + root, lo instala y arranca (`enable --now`). Si no
(otro SO, sin root, o Linux sin systemd — p. ej. un contenedor), NO finge ni crashea:
escribe el unit en el dir de estado y muestra los comandos exactos para el servidor.
Arx corre como root porque contiene amenazas (firewall, señales, integridad de ficheros);
el unit incluye endurecimiento que no rompe su función. Por defecto el servicio arranca en
modo OBSERVAR; las acciones Tier 1 automáticas exigen `--enforce` explícito.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config, fswalk, runcmd
from arx.i18n import tr
from arx.modules import maintenance, pkgdb, provenance, vitals
from arx.textio import textlines, textread
from arx.statelock import serialized
from arx.modules import treeops

UNIT_PATH = "/etc/systemd/system/arx.service"
EARLY_UNIT_PATH = "/etc/systemd/system/arx-firewall.service"
DOWN_UNIT_PATH = "/etc/systemd/system/arx-down.service"
REVIVE_UNIT_PATH = "/etc/systemd/system/arx-revive.service"
# B1 (corte 1): lo que el gate no puede escribir él (/etc/arx): los secretos de los códigos que devolvió para una bajada
# que murió a medias salen de secrets.json en una unidad de un solo uso que arranca él, con solo esa orden
SCRUB_UNIT_PATH = "/etc/systemd/system/arx-codes-scrub.service"
SCRUB_UNIT = "arx-codes-scrub.service"
# corte 2: quien mira si una transacción del paquete de Arx murió con todo parado. Su temporizador no cuelga de ninguna
# unidad que la transacción pare, y systemd solo la lanza si queda una marca de la transacción (sin proceso)
TXWATCH_UNIT_PATH = "/etc/systemd/system/arx-txwatch.service"
TXWATCH_TIMER_PATH = "/etc/systemd/system/arx-txwatch.timer"
REVIVE_TIMER_PATH = "/etc/systemd/system/arx-revive.timer"
MAINTENANCE_SLICE_PATH = "/etc/systemd/system/arx-maintenance.slice"
SLICE_PATH = "/etc/systemd/system/arx.slice"   # S1: el slice propio de Arx (el de mantenimiento cuelga de él)
# instalado antes de sellar: espera al sellado para arrancar (no un bucle de reinicios)
START_PENDING = "start-when-sealed.json"


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


# Revisión 0.1.2, 07-#10: `systemctl` sin `timeout`. Con systemd atascado (un job colgado, dbus sin responder) la orden
# esperaba para siempre, y con ella `arx service install`, `arx status` o el desinstalador. Ahora con plazo por verbo;
# al vencer, un resultado con código 124 (como `timeout(1)`): quien llama lo trata como un fallo más.
SYSTEMCTL_TIMEOUT_S = {"is-active": 10, "is-enabled": 10, "show": 15, "status": 15, "daemon-reload": 60}
SYSTEMCTL_DEFAULT_TIMEOUT_S = 90


def systemctl(*args: str, timeout: float | None = None, **kw) -> subprocess.CompletedProcess:
    verb = next((a for a in args if not a.startswith("-")), "")
    t = timeout if timeout is not None else SYSTEMCTL_TIMEOUT_S.get(verb, SYSTEMCTL_DEFAULT_TIMEOUT_S)
    try:
        return runcmd.run(["systemctl", *args], timeout=t, **kw)
    except subprocess.TimeoutExpired as e:
        empty = "" if kw.get("text") or kw.get("universal_newlines") else b""
        return subprocess.CompletedProcess(e.cmd, 124, stdout=empty, stderr=empty)


def _systemd_available() -> bool:
    """Linux con systemd como init y systemctl disponible (no basta con ser root)."""
    return (
        sys.platform.startswith("linux")
        and runcmd.tool("systemctl") is not None
        and Path("/run/systemd/system").is_dir()
    )


def _default_exec() -> str:
    """ExecStart según cómo se invoca Arx ahora (binario en PATH, .pyz, o módulo)."""
    argv0 = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if argv0.endswith(".pyz"):
        # el mismo intérprete con el que corre ahora: en EL9 `python3` es 3.9 y Arx corre con python3.11 (W9). Con -I
        # (verificación de c0dbcc0): ni PYTHON* del entorno ni el site del usuario; con -S (de e8f946b), tampoco los .pth
        # ni sitecustomize del sistema. Arx solo usa la biblioteca estándar (el arsenal, si está, solo añade órdenes
        # a la CLI, que no corre con -S)
        return f"{sys.executable or '/usr/bin/python3'} -I -S {argv0}"
    return " ".join(arx_command())


def arx_command() -> list[str]:
    """Cómo se lanza Arx a sí mismo como root sin el PATH del proceso: el .pyz con el intérprete que corre ahora, el
    arx de las carpetas del sistema, o (una instalación con pip, con arx en /usr/local/bin) el módulo con ese mismo
    intérprete. Q1 (rev-sudopath3): el módulo con -I, como el .pyz: `python -m` pone el directorio actual delante en
    la ruta de módulos y sudo lo conserva (con un cd a un sitio con su propio arx/cli.py, la orden que permite la regla
    de sudo ejecutaba ese código como root); -I deja site-packages, donde instala pip, y quita el directorio actual, el
    site del usuario y las variables PYTHON*."""
    argv0 = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if argv0.endswith(".pyz"):
        return [sys.executable or "/usr/bin/python3", "-I", "-S", argv0]
    exe = runcmd.tool("arx")
    return [exe] if exe else [sys.executable or "/usr/bin/python3", "-I", "-m", "arx.cli"]


INSTALL_ENTRIES_MAX = 20000   # lo que se mira del árbol del paquete de Arx (un lstat por entrada)


STARTUP_FILES = ("sitecustomize.py", "usercustomize.py")   # lo que el intérprete importa al arrancar, también con -I


def _site_dirs() -> list[str]:
    """Las carpetas de donde el intérprete de ahora (el mismo que lanza Arx con -I) carga al arrancar: las de
    site-packages (sus .pth) y las de la biblioteca estándar (un sitecustomize ahí también se importa)."""
    import site
    import sysconfig
    dirs = []
    try:
        dirs += list(site.getsitepackages())
    except Exception as _err:  # noqa: BLE001 - un venv antiguo sin getsitepackages
        from arx.modules import vitals
        vitals.swallowed("service._site_dirs", _err)
    paths = sysconfig.get_paths()
    dirs += [paths[k] for k in ("purelib", "platlib", "stdlib", "platstdlib") if paths.get(k)]
    return [d for d in dict.fromkeys(os.path.realpath(d) for d in dirs) if os.path.isdir(d)]


def _loaded_files() -> list[str]:
    """Los ficheros de los módulos que este proceso tiene cargados, con su .pyc: el mismo intérprete y casi las mismas
    importaciones que el servicio."""
    out = []
    for m in list(sys.modules.values()):
        for attr in ("__file__", "__cached__"):
            try:
                f = getattr(m, attr, None)
            except Exception:
                continue
            if isinstance(f, str) and os.path.isabs(f):
                out.append(f)
    return out


def install_writers(argv: list[str] | None = None, pkg: str | None = None, sites: list[str] | None = None,
                    modules: list[str] | None = None) -> list[str]:
    """B1 (rev-sudopath3): con una instalación con pip (arx_command lanza el módulo), quién que no sea root puede
    escribir el intérprete o el paquete de Arx, lo que hay dentro o una carpeta de encima (un venv de otro usuario,
    /usr/local/lib/python3.X/dist-packages de root:staff 2775 en Debian): esa persona sería root por la regla de sudo de
    `arx remote` y el ExecStart. R2 (rev-sudopath4): y lo que el intérprete ejecuta al arrancar aunque vaya con -I: cada
    carpeta de site-packages (quien pueda escribir en ella deja un .pth), sus .pth y los sitecustomize/usercustomize de
    ahí y de la biblioteca estándar. Y (rev-sudopath5) cada módulo cargado (`modules`, por omisión los de este
    proceso), su .pyc y sus carpetas: un os.py escribible por otros dentro de una carpeta de root. Vacío si no es una
    instalación con pip o si solo root puede."""
    argv = arx_command() if argv is None else argv
    if argv[1:3] != ["-I", "-m"]:
        return []
    if pkg is None:
        import arx
        pkg = os.path.dirname(os.path.realpath(arx.__file__))
    out = runcmd.chain_writers(os.path.realpath(argv[0])) + runcmd.chain_writers(pkg)
    for d in (_site_dirs() if sites is None else sites):
        out += runcmd.chain_writers(d)
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            if n.endswith(".pth") or n in STARTUP_FILES or n in ("sitecustomize", "usercustomize"):
                p = os.path.join(d, n)
                try:
                    out += runcmd.mode_writers(p, os.lstat(p))
                except OSError:
                    continue
    looked = set()
    for f in (_loaded_files() if modules is None else modules):
        real = os.path.realpath(f)
        for p in (f, real, os.path.dirname(f), os.path.dirname(real)):
            if p in looked:
                continue
            looked.add(p)
            try:
                out += runcmd.mode_writers(p, os.lstat(p))
            except OSError:
                continue
    seen = 0
    for top, dirs, files in fswalk.tree(pkg):   # __pycache__ también: lo que el intérprete carga en lugar del .py
        for n in dirs + files:
            seen += 1
            if seen > INSTALL_ENTRIES_MAX:
                return list(dict.fromkeys(out + [f"{pkg}: more than {INSTALL_ENTRIES_MAX} entries (not all looked at)"]))
            p = os.path.join(top, n)
            try:
                out += runcmd.mode_writers(p, os.lstat(p))
            except OSError:
                continue
    return list(dict.fromkeys(out))


# Verificación de c0dbcc0 (media): lo que meterían código en Arx desde el entorno que systemd pasa a sus servicios
UNSET_ENV = ("LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT GLIBC_TUNABLES PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE "
             "PYTHONINSPECT PYTHONEXECUTABLE PYTHONPLATLIBDIR PYTHONBREAKPOINT PYTHONWARNINGS")


# lo que la unidad del guardián declara de sus topes y de su puntuación para el OOM: lo que el guardián repone en cada
# barrido con la autoprotección puesta (selfprotect.keep_units)
GUARD_MEMORY_HIGH_TEXT, GUARD_MEMORY_MAX_TEXT = "384M", "512M"
GUARD_TASKS_MAX = 256
GUARD_OOM_SCORE = -900
GUARD_LIMITS = {"memory.high": 384 << 20, "memory.max": 512 << 20, "memory.swap.max": None, "pids.max": GUARD_TASKS_MAX}


def unit_text(exec_start: str, enforce: bool = False) -> str:
    return f"""[Unit]
Description=Arx - autonomous defensive agent
# Its place in the boot and in a shutdown, written out and only as order: starting it (at boot, its own restart, the
# revive timer, after a cancelled shutdown) never pulls in other units. With the default dependencies it would pull in
# sysinit.target and local-fs.target, and after a cancelled shutdown with a mount that cannot come back,
# local-fs.target would fail and its OnFailure= would put the system in emergency mode.
DefaultDependencies=no
After=sysinit.target basic.target local-fs.target network-online.target
Conflicts=shutdown.target
Before=shutdown.target
# After the mounts of its state and log directories, when they have their own (only order: a mount that fails does not
# keep it from starting; then it watches with its disk at rest and says so, and the gate asks systemd to mount them
# again).
After=var.mount var-lib.mount var-lib-arx.mount var-log.mount var-log-arx.mount
StartLimitIntervalSec=600
StartLimitBurst=10
# every failure runs this, including a scheduled restart: arx-down records the real systemd state
OnFailure=arx-down.service

[Service]
Type=simple
# In Arx's own slice: what is done to system.slice does not reach it.
Slice=arx.slice
ExecStart={exec_start} guard{' --enforce' if enforce else ''}
# Nothing from the manager's environment loads code into Arx (systemctl set-environment LD_PRELOAD=…, PYTHONPATH=…).
UnsetEnvironment={UNSET_ENV}
# A guard that stops sweeping (hung, or frozen with SIGSTOP) stops telling systemd; after 15 min systemd restarts it
# (OnFailure records it). The external witness (arx witness) notices within 3 minutes.
WatchdogSec=15min
NotifyAccess=main
# Whoever stops Arx gets reported outside the host (unless it is Arx's own uninstall, or a shutdown): the guardian says it
# as it leaves, with the code it has loaded. Here, only a stop it did not say (it died, or was killed) is left noted for
# the next start; nothing of Arx runs here (its program may be being replaced) and nothing it reads decides anything.
ExecStopPost={STOP_POST}
# Alerts have a 45 s total budget; the rest is margin to persist every channel result.
TimeoutStopSec=90
Restart=always
RestartSec=10
# Arx never takes the host down: it is capped (half a core, 512 MiB, 256 tasks). Inside that cap it is not
# starved either: an attacker who saturates the host must not blind it (saturation lab, 0.0.9.1). More CPU and
# I/O weight than an ordinary service, a small memory reserve, and among the last the OOM killer picks: its own
# leak still hits MemoryMax inside its cgroup, never the host.
MemoryMin={GUARD_MEMORY_MIN_TEXT}
MemoryLow=128M
MemoryHigh={GUARD_MEMORY_HIGH_TEXT}
MemoryMax={GUARD_MEMORY_MAX_TEXT}
CPUQuota=50%
CPUWeight=1000
IOWeight=1000
TasksMax={GUARD_TASKS_MAX}
IOSchedulingClass=best-effort
IOSchedulingPriority=2
OOMScoreAdjust={GUARD_OOM_SCORE}
ManagedOOMPreference=avoid
# Runs as root: it contains threats (firewall, signals, system files).
# Hardened without blocking its job. No ProtectHome: authorizing from the chat happens inside this
# service, and restoring an authorized_keys or removing a dropper from /home would fail.
ProtectClock=true
# What ProtectKernelTunables=true does, minus /proc/kallsyms and /proc/kcore, which systemd would hide and the rootkit
# checks read (BPF helpers by address, the kernel's own code): the same tunables read-only, cgroups and SELinux writable,
# the one switch of «only signed kernel modules» (it can only be turned on until the next boot) and SYN cookies (turned
# on when a SYN flood meets them off). The IPv4 directory, not the file: with SELinux enforcing (Fedora 44) systemd may
# not bind-mount over a single sysctl file and the unit would not start at all (226/NAMESPACE). And fusectl: aborting the
# FUSE connection of an account that left Arx waiting (/sys/fs/fuse/connections/N/abort) is a write; with /sys read-only
# it failed inside the service (review L4, N2).
ReadOnlyPaths=-/proc/acpi -/proc/apm -/proc/asound -/proc/bus -/proc/fs -/proc/irq -/proc/latency_stats -/proc/mtrr
ReadOnlyPaths=-/proc/scsi /proc/sys /proc/sysrq-trigger -/proc/timer_stats /sys
ReadWritePaths=/sys/fs/cgroup -/sys/fs/selinux -/sys/module/module/parameters/sig_enforce -/sys/fs/fuse/connections
# Where the notes of what is being contained go when neither the disk nor /run take anything more: a map of the kernel.
ReadWritePaths=-/sys/fs/bpf
ReadWritePaths=-/proc/sys/net/ipv4
RestrictSUIDSGID=true
LockPersonality=true
# Revisión B3 (L3): sin volcados de memoria (las llaves del registro y del sello público viven en ella). Sin
# PR_SET_DUMPABLE 0: dejaba /proc/<pid>/exe de Arx solo para quien tiene CAP_SYS_PTRACE y, en un contenedor, la CLI ya
# no reconocía al gate (lo vio el laboratorio de CI); leer su memoria ya lo niega el programa ptrace del LSM
LimitCORE=0

[Install]
WantedBy=multi-user.target
"""


def early_unit_text(exec_start: str) -> str:
    """Repone la contención antes de que haya red. Sin él, tras un reinicio, un programa confinado
    salió una vez a la red antes del primer barrido de Arx (medido en Lima). Va después de
    nftables.service: su configuración empieza con `flush ruleset` y borraría lo repuesto."""
    return f"""[Unit]
Description=Arx - put containment back in the kernel before the network comes up
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target arx.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={exec_start} service restore
# runs before the network: a hang must never hold the host's boot
TimeoutStartSec=30
MemoryMax=256M

[Install]
WantedBy=sysinit.target
"""


def down_unit_text(exec_start: str) -> str:
    return f"""[Unit]
Description=Arx - report its real systemd restart state
# Only order (see arx.service): when systemd starts it on a failure of arx.service, it pulls in nothing else.
DefaultDependencies=no
After=sysinit.target local-fs.target
Conflicts=shutdown.target
Before=shutdown.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart={exec_start} service down
# notify.send gets 45 s in total; keep ample margin for JSONL persistence and slow storage.
TimeoutStartSec=90
# An alert that still waits (the token of its channel, the network) is tried again for up to 30 minutes, until it goes
# out, arx.service runs or somebody stops it.
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=1 2
"""


GUARD_MEMORY_MIN_TEXT = "64M"


def slice_text() -> str:
    """S1: el slice propio de Arx, de primer nivel (arx-maintenance.slice cuelga de él). Sin topes: los de cada unidad
    bastan, y lo que se haga con system.slice no le llega. Con más peso que un slice cualquiera y la reserva de memoria
    de sus unidades (la de una unidad solo vale si su slice la tiene)."""
    return """[Unit]
Description=Arx - the slice of Arx's own services
Documentation=man:arx(1)
# Only systemd stops it, in a shutdown: its units refuse a manual stop too.
RefuseManualStop=yes

[Slice]
CPUWeight=1000
IOWeight=1000
# What its units reserve (the guard 64M, the gate 32M) holds only if their slice reserves it too.
MemoryMin=96M
MemoryLow=128M
"""


def maintenance_slice_text() -> str:
    """Presupuesto agregado de APT/dpkg, separado de los 512 MiB del guardián.

    En d13 lo que agotó los 512 MiB de Arx fue la concurrencia: 20 apt-get/apt-cache a la vez, cada
    uno ≤58 MiB RSS. Serializados, el mayor auxiliar medido (Debian 13: apt-get download de un
    kernel, page cache incluida) llegó a 52 MiB: 384 MiB dejan ~7× para cachés APT mayores sin
    estrangular, y 512 MiB acotan el peor caso. Son techos, no reservas.
    """
    return """[Unit]
Description=Arx - bounded APT and dpkg maintenance helpers

[Slice]
MemoryHigh=384M
MemoryMax=512M
CPUQuota=50%
TasksMax=64
"""


def scrub_unit_text(exec_start: str | None = None) -> str:
    """La unidad de un solo uso que arranca el gate (por el socket de systemd) para quitar de /etc/arx/secrets.json los
    secretos de los códigos que vuelve a tener él: solo esa orden, y solo /etc/arx para escribir."""
    return f"""[Unit]
Description=Arx - take out of /etc/arx/secrets.json the code secrets Arx's gate holds again
DefaultDependencies=no
After=local-fs.target
Conflicts=shutdown.target
Before=shutdown.target

[Service]
Type=oneshot
ExecStart={exec_start or _default_exec()} service scrub-codes
ProtectSystem=strict
ReadWritePaths=/etc/arx
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
CapabilityBoundingSet=
TimeoutStartSec=60
"""


def txwatch_unit_text(exec_start: str | None = None) -> str:
    """Solo con una marca de una transacción del paquete de Arx (la parada planeada, la actualización en curso): si ya no
    queda ningún gestor de paquetes que instale Arx ni nadie con la base, la transacción murió (también tras parar el
    gate, el corte 2) y lo de Arx habilitado vuelve a arrancar (revive_tx)."""
    return f"""[Unit]
Description=Arx - start it again after a package transaction of Arx that died with Arx stopped
DefaultDependencies=no
After=sysinit.target local-fs.target
Conflicts=shutdown.target
Before=shutdown.target
ConditionPathExists=|/run/arx/planned-stop
ConditionPathExists=|/run/arx/package-upgrade-active

[Service]
Type=oneshot
LogLevelMax=notice
SyslogLevel=warning
ExecStart={exec_start or _default_exec()} service revive-tx
"""


def txwatch_timer_text() -> str:
    return """[Unit]
Description=Arx - every minute, whether a package transaction of Arx died with Arx stopped
DefaultDependencies=no
After=sysinit.target time-set.target
Before=timers.target
Conflicts=shutdown.target
Before=shutdown.target

[Timer]
OnBootSec=1min
OnUnitInactiveSec=1min

[Install]
WantedBy=timers.target
"""


def revive_tx() -> int:
    """`arx service revive-tx` (arx-txwatch.service): las marcas de una transacción muerta (dead_package_marks, que las
    quita): lo de Arx habilitado (el gate, el guardián, el vigía del DNS) vuelve a arrancar, esté «failed» o «inactive»."""
    if not dead_package_marks():
        return 0
    systemctl_ = runcmd.tool("systemctl") or "/usr/bin/systemctl"
    from arx.modules import dnsearly
    for unit in ("arx-gate.service", "arx.service", *((dnsearly.UNIT,) if dnsearly.present() else ())):
        if runcmd.run([systemctl_, "is-enabled", "-q", unit], timeout=10).returncode != 0:
            continue
        runcmd.run([systemctl_, "reset-failed", unit], timeout=10)
        runcmd.run([systemctl_, "start", "--no-block", unit], timeout=30)
    print(tr("Arx: a package transaction of Arx died with Arx stopped; what is enabled starts again with the code on "
             "the disk"), flush=True)
    return 0


def scrub_codes() -> int:
    """`arx service scrub-codes` (arx-codes-scrub.service): de secrets.json fuera lo que el gate dice tener (la misma
    huella). Sin gate que conteste, o mientras un permiso los tiene devueltos, nada."""
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    held = st.get("totp_held") if isinstance(st.get("totp_held"), dict) else None
    gone = selfprotect.scrub_totp(held) if held else []
    if gone:
        print(tr("Arx: the secrets of the codes of {names} are out of /etc/arx/secrets.json (Arx's gate holds them)",
                 names=", ".join(gone)), flush=True)
    return 0


def revive_unit_text(exec_start: str | None = None) -> str:
    """Solo si quedó en fallo (el guardián o el gate): una parada hecha a mano no se deshace. H19 (campo rc3): cada 15 min, con Arx sano, systemd
    escribía tres líneas («Starting…», «Skipped due to 'exec-condition'», «Condition check resulted in…»: 312 al día).
    `LogLevelMax=notice` las calla (systemd aplica el nivel también a lo que él mismo escribe de la unidad); lo que
    falla (warning o más) sigue saliendo, y el arranque de arx.service lo escribe su propia unidad. `SyslogLevel=warning`:
    lo que escriba systemctl si reanimar falla llega como aviso y no lo calla ese tope (B6 de la revisión)."""
    systemctl = runcmd.tool("systemctl") or "/usr/bin/systemctl"
    return f"""[Unit]
Description=Arx - start it again if it is down after a failure
# Only order (see arx.service): when its timer starts it, it pulls in nothing else.
DefaultDependencies=no
After=sysinit.target local-fs.target
Conflicts=shutdown.target
Before=shutdown.target

[Service]
Type=oneshot
LogLevelMax=notice
SyslogLevel=warning
# The guard and the gate (the gate may not be installed: its lines may fail without stopping the rest). A second gate
# leaves by itself, as a success, if one that refused its stop still holds the socket.
# Also once the window an account stopped the gate with has closed (it comes back then).
ExecCondition={exec_start or _default_exec()} service revive-due
# A unit of Arx left empty or cut short (the disk filled up while it was written) does not start: it is written again.
ExecStartPre=-{exec_start or _default_exec()} service mend
ExecStart=-{systemctl} reset-failed arx-gate.service
ExecStart={systemctl} reset-failed arx.service
ExecStart=-{systemctl} start arx-gate.service
ExecStart={systemctl} start arx.service
# The DNS watch, if it is enabled (a package transaction that stopped it and died does not bring it back).
ExecStart=-{exec_start or _default_exec()} service revive-dns
"""


def revive_due(run=None) -> int:
    """ExecCondition de arx-revive: 0 (reanimar) si el guardián o el gate quedaron en fallo, o si el gate se paró con la
    ventana de una cuenta y la ventana ya se cerró (gate-vuelve, 3); 1 (no hace falta) si no. Una parada hecha a mano con
    una cuenta dura lo que su ventana; la de arx protect off, para siempre. Un guardián instalado que espera su
    configuración no se arranca (lo hace el sellado): se devuelve solo lo que no la necesita."""
    from arx.modules import selfprotect
    systemctl = runcmd.tool("systemctl") or "/usr/bin/systemctl"
    run = run or (lambda argv: runcmd.run(argv, capture_output=True, text=True, timeout=10).returncode)
    if _guard_waits_for_setup():
        _revive_the_rest(run, systemctl)
        return 1
    try:
        if run([systemctl, "is-failed", "-q", "arx.service", "arx-gate.service"]) == 0:
            return 0
    except (OSError, subprocess.TimeoutExpired):
        return 0
    try:
        from arx.modules import unithome
        if not selfprotect.gate_in_place():
            unithome.let_go(late=True)     # quien esperaba a un gate que ya no está, sigue (con gate, lo mira el guardián)
    except Exception:  # noqa: BLE001 - lo hace también el gate que vuelve
        pass
    try:
        if dead_package_marks():
            return 0
        if dns_watch_left_down(run):
            return 0
        return 0 if selfprotect.window_stop_due() else 1
    except Exception:  # noqa: BLE001 - sin poder leer la marca, como antes
        return 1


def _guard_waits_for_setup() -> bool:
    """El servicio está instalado y espera su primera configuración. Las dos cosas a la vez: una marca vieja, o una
    configuración que falta en un servidor ya en marcha, no dejan al guardián sin quien lo reanime."""
    try:
        return start_pending() and not _prereqs_ok()
    except Exception:  # noqa: BLE001 - sin poder saberlo, se reanima como siempre
        return False


def _revive_the_rest(run, systemctl: str) -> None:
    """El gate y el vigía del DNS funcionan antes de `arx setup`: si alguno está caído, se devuelve."""
    from arx.modules import dnsearly, selfprotect
    try:
        if run([systemctl, "is-failed", "-q", "arx-gate.service"]) == 0 or dead_package_marks() or selfprotect.window_stop_due():
            run([systemctl, "reset-failed", "arx-gate.service"])
            run([systemctl, "start", "--no-block", "arx-gate.service"])
        if dns_watch_left_down(run):
            run([systemctl, "start", "--no-block", dnsearly.UNIT])
    except Exception as err:  # noqa: BLE001 - se vuelve a intentar en la próxima vuelta (15 min)
        vitals.swallowed("service.revive_the_rest", err)


def dead_package_marks() -> bool:
    """Corte 2: las marcas de una transacción del paquete de Arx (la parada planeada, la de la actualización en curso)
    sin ningún gestor de paquetes de verdad que instale Arx ni nadie con la base de dpkg o de rpm: la transacción murió
    después de parar el gate, y nadie más vuelve a arrancar a Arx. Las marcas se quitan y arx-revive lo arranca, con el
    código del disco."""
    from arx.modules import selfprotect
    marks = [m for m in (selfprotect.PLANNED_STOP, selfprotect.UPGRADE_ACTIVE) if os.path.exists(m)]
    if not marks or selfprotect.arx_managers() or selfprotect.package_db_busy():
        return False
    for m in marks:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(m)
    return True


def dns_watch_left_down(run=None) -> bool:
    """El vigía del DNS habilitado y parado (sin fallo: una transacción que lo paró y no lo devolvió). Uno parado a mano
    con una cuenta deja la marca de su ventana (window_stop_due)."""
    from arx.modules import dnsearly
    systemctl = runcmd.tool("systemctl") or "/usr/bin/systemctl"
    run = run or (lambda argv: runcmd.run(argv, capture_output=True, text=True, timeout=10).returncode)
    if not dnsearly.present():
        return False
    return run([systemctl, "is-enabled", "-q", dnsearly.UNIT]) == 0 and run([systemctl, "is-active", "-q", dnsearly.UNIT]) != 0


def revive_timer_text() -> str:
    return """[Unit]
Description=Arx - every 15 minutes, start it again if it is down after a failure
# Only order (see arx.service): with the default dependencies, starting it requires sysinit.target, and after a
# cancelled shutdown that stopped it, it would start sysinit.target again with all it wants (local-fs.target too).
DefaultDependencies=no
After=sysinit.target time-set.target
Before=timers.target
Conflicts=shutdown.target
Before=shutdown.target

[Timer]
OnBootSec=15min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
"""


# ── M3 parte 2: temporizador de aprendizaje automático (pieza propia, B73) ────
AUTO_SERVICE_PATH = "/etc/systemd/system/arx-learn.service"
AUTO_TIMER_PATH = "/etc/systemd/system/arx-learn.timer"
AUTO_TIMER_WANTS = "/etc/systemd/system/timers.target.wants/arx-learn.timer"


def _auto_texts() -> tuple[str, str]:
    exe = _default_exec()
    svc = (f"[Unit]\nDescription=Arx - take a learning sample (auto-learn)\n\n"
           f"[Service]\nType=oneshot\nExecStart={exe} learn --auto-tick\n")
    # B80: por reloj, no por la última activación. Con OnBootSec + OnUnitActiveSec, un `learn --cancel` seguido de
    # `learn --auto` en el mismo arranque dejaba el temporizador sin próxima ejecución: el arranque ya había vencido y
    # el servicio, recién reescrito, no tenía activación de la que contar la hora. FixedRandomDelay mantiene un
    # desfase estable por host (systemd ≥ 247; uno anterior ignora la clave y sigue siendo horario).
    tmr = ("[Unit]\nDescription=Arx - hourly auto-learn sample (fixed random offset per host)\n\n"
           "[Timer]\nOnCalendar=hourly\nRandomizedDelaySec=20min\nFixedRandomDelay=yes\nPersistent=true\n\n"
           "[Install]\nWantedBy=timers.target\n")
    return svc, tmr


NEXT_SEALS = "self-next.json"


def write_unit(path: str, text: str) -> None:
    """Una unidad o un drop-in, siempre entero: el nuevo en su sitio de golpe y ya en el disco, o el que había tal como estaba
    y el OSError que dice por qué."""
    from arx.modules import safepath
    safepath.put(str(path), text, 0o644)


def sealed_units() -> dict:
    """{unidad: su huella} de lo que Arx escribió. Con lo que dejó apuntado `place_units` si se cortó entre escribir una unidad
    y sellarla: si en su sitio está ya la nueva, esa es la suya."""
    sealed = config.read_json(config.state_dir() / "self.json", {}) or {}
    coming = config.read_json(config.state_dir() / NEXT_SEALS, {}) or {}
    return {**sealed, **{p: sha for p, sha in coming.items() if sha and _sha(p) == sha}} if coming else sealed


@serialized("self_seal")
def place_units(texts: dict[str, str]) -> tuple[list[str], list[tuple[str, OSError]]]:
    """Escribe unidades de Arx y las sella: (las que quedaron, las que no y por qué). Que una no quepa no impide las demás. La
    huella de lo que se va a escribir se apunta antes: un corte (o un disco lleno) entre la unidad y su sello no hace que Arx
    tome lo suyo por ajeno, y la vez siguiente se completa."""
    path, coming = config.state_dir() / "self.json", config.state_dir() / NEXT_SEALS
    sealed = sealed_units()
    try:
        config.write_json(coming, {p: hashlib.sha256(t.encode("utf-8")).hexdigest() for p, t in texts.items()})
    except OSError as e:
        return [], [(str(coming), e)]
    done, failed = [], []
    for unit, text in texts.items():
        try:
            write_unit(unit, text)
            done.append(unit)
        except OSError as e:
            failed.append((unit, e))
    try:
        config.write_json(path, {**sealed, **{p: _sha(p) for p in done}})
    except OSError as e:
        return done, [*failed, (str(path), e)]
    with contextlib.suppress(OSError):   # ya sellado: si se queda, dice lo mismo que el sello
        treeops.remove(coming)
    return done, failed


def say_not_written(failed: list[tuple[str, OSError]]) -> None:
    for path, err in failed:
        print(tr("✗ {path} could not be written ({err}): what was there stays as it was. When that is solved, run the same "
                 "order again", path=path, err=err.strerror or type(err).__name__))


def _task_units() -> frozenset[str]:
    """Las unidades de Arx que hacen una tarea y terminan (las de siempre se comprueban en selfprotect)."""
    return frozenset(os.path.basename(p) for p in (EARLY_UNIT_PATH, DOWN_UNIT_PATH, REVIVE_UNIT_PATH, AUTO_SERVICE_PATH,
                                                   SCRUB_UNIT_PATH, TXWATCH_UNIT_PATH))


_unit_runs: dict = {}      # (unidad, pid, comienzo) → True: ya lo dijo systemd


def runs_unit(pid: int, cgroup: str) -> bool:
    """¿Lo lanzó systemd como una de esas unidades de tarea de Arx, o desciende de quien lanzó? `cgroup`: el suyo, relativo.
    El cgroup solo dice por qué unidad preguntar: una «arx-algo» que Arx no instala no es suya."""
    m = re.match(r"^system\.slice/([a-z-]+\.service)(?:/|$)", cgroup or "")
    return bool(m) and m.group(1) in _task_units() and launched_as(pid, m.group(1))


def launched_as(pid: int, unit: str) -> bool:
    """¿Es `pid`, o desciende de, el proceso que systemd lanzó para `unit`? Lo dice systemd (MainPID o ControlPID), no el
    cgroup ni el nombre: lo que otro mete en el cgroup de la unidad no es suyo. La cadena de padres se sube comprobando el
    comienzo de cada uno; si algo no se puede leer, no."""
    from arx.modules import selfprotect
    born = None
    for _ in range(selfprotect.LINEAGE_DEPTH):
        st = selfprotect._stat(pid)
        if not st or pid <= 1 or (born is not None and st[1] > born):
            return False
        if st[0] == 1:
            break
        pid, born = st[0], st[1]
    else:
        return False
    key = (unit, pid, st[1])
    if key in _unit_runs:
        return True
    got = selfprotect._systemd_show(unit, ("MainPID", "ControlPID"))
    if str(pid) not in (str(got.get("MainPID")), str(got.get("ControlPID"))):
        return False
    if len(_unit_runs) >= 64:
        _unit_runs.clear()
    _unit_runs[key] = True
    return True


@serialized("self_seal")
def _seal_extra(paths: list[str], add: bool) -> None:
    """Sella (o desella) unidades propias extra en self.json y en el manifiesto B77 (own-artifacts)."""
    from arx.modules import integrity
    sealed = sealed_units()
    for p in paths:
        if add:
            sealed[p] = _sha(p)
            try:
                integrity.register_own(p, textread(Path(p)))
            except OSError:
                pass
        else:
            sealed.pop(p, None)
            integrity.forget_own(p)
    config.write_json(config.state_dir() / "self.json", sealed)


def install_auto_timer() -> bool:
    if not (_systemd_available() and _is_root()):
        return False
    svc, tmr = _auto_texts()
    done, failed = place_units({AUTO_SERVICE_PATH: svc, AUTO_TIMER_PATH: tmr})
    if failed:
        say_not_written(failed)
        return False
    _seal_extra(done, add=True)  # pieza propia: no se acusa a sí misma (B73)
    systemctl("daemon-reload", check=False)
    return systemctl("enable", "--now", "arx-learn.timer", check=False).returncode == 0


def auto_timer_scheduled() -> bool | None:
    """¿Tiene el temporizador de `learn --auto` una próxima ejecución? None si no se puede saber (sin systemd)."""
    if not _systemd_available():
        return None
    try:
        out = runcmd.run(["systemctl", "show", "arx-learn.timer", "-p", "ActiveState",
                              "-p", "NextElapseUSecRealtime", "-p", "NextElapseUSecMonotonic"],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    props = dict(line.split("=", 1) for line in textlines(out) if "=" in line)
    if props.get("ActiveState") != "active":
        return False
    real = props.get("NextElapseUSecRealtime", "").strip()
    mono = props.get("NextElapseUSecMonotonic", "").strip()
    return bool(real and real != "n/a") or mono not in ("", "0", "infinity")


def _refresh_auto_timer() -> bool:
    """B80 en instalaciones que ya estaban aprendiendo: reescribe arx-learn.timer si sigue EXACTAMENTE como Arx lo
    escribió (manifiesto de piezas propias). Uno que alguien tocó no se toca, y se dice."""
    from arx.modules import integrity
    current = _sha(AUTO_TIMER_PATH)
    if current is None:
        return False
    _svc, tmr = _auto_texts()
    if current == hashlib.sha256(tmr.encode()).hexdigest():
        return False
    if integrity.own_artifacts().get(AUTO_TIMER_PATH) != current:
        print(tr("  ⚠ {path} is not as Arx wrote it: not updated (run  arx learn --auto  to rewrite it)",
                 path=AUTO_TIMER_PATH))
        return False
    done, failed = place_units({AUTO_TIMER_PATH: tmr})
    if failed:
        say_not_written(failed)
        return False
    _seal_extra(done, add=True)
    try:
        runcmd.run(["systemctl", "daemon-reload"], check=False, timeout=20)
        runcmd.run(["systemctl", "restart", "arx-learn.timer"], check=False, timeout=20)
    except subprocess.TimeoutExpired:
        pass
    return True


def auto_timer_left() -> bool:
    """¿Queda algo del temporizador del aprendizaje automático: sus ficheros, o apuntado como pieza de Arx?"""
    from arx.modules import integrity
    return any(os.path.lexists(p) for p in (AUTO_TIMER_PATH, AUTO_SERVICE_PATH, AUTO_TIMER_WANTS)) or \
        not {AUTO_TIMER_PATH, AUTO_SERVICE_PATH}.isdisjoint(integrity.own_artifacts())


def remove_auto_timer(left: list[str] | None = None) -> None:
    from arx.modules import integrity
    if _systemd_available() and _is_root():
        units = (AUTO_SERVICE_PATH, AUTO_TIMER_PATH)
        there = any(os.path.lexists(p) for p in (*units, AUTO_TIMER_WANTS))
        if there:   # primero deja de ser de Arx y de la base, y después se borra: al revés, su falta se avisaría
            for p in (*units, AUTO_TIMER_WANTS):
                integrity.retire_own(p)
        _seal_extra(list(units), add=False)
        if there:
            systemctl("disable", "--now", "arx-learn.timer", check=False)
        for p in units:
            _taken(p, [] if left is None else left)
        # la que no se pudo quitar sigue siendo de Arx: olvidarla la haría pasar luego por ajena
        if stay := [p for p in units if os.path.lexists(p)]:
            _seal_extra(stay, add=True)
        if there:
            systemctl("daemon-reload", check=False)


def _prereqs_ok() -> bool:
    """rc7, minuto cero: basta con estar configurado. Sin base sellada el guardián vigila lo inequívoco y aprende a la
    vez (se sella sola al madurar): no hay días de espera sin defensa."""
    return bool(config.load_config())


def _manual_instructions(dest: Path) -> None:
    print(tr("systemd unit generated at: {dest}", dest=dest))
    if not sys.platform.startswith("linux"):
        print(tr("This is not a Linux host. On the Ubuntu server:"))
    elif not _systemd_available():
        print(tr("systemd not detected here. On a server with systemd:"))
    else:
        print(tr("Requires root. Install it with:"))
    print(f"  sudo cp {dest} {UNIT_PATH}")
    print(f"  sudo cp {dest.with_name('arx.slice')} {SLICE_PATH}")
    slice_dest = dest.with_name("arx-maintenance.slice")
    print(f"  sudo cp {slice_dest} {MAINTENANCE_SLICE_PATH}")
    print("  sudo systemctl daemon-reload && sudo systemctl enable --now arx")


def _pending_path() -> Path:
    return config.state_dir() / START_PENDING


def start_pending() -> bool:
    """¿Hay un servicio instalado que espera el sellado para arrancar?"""
    return _pending_path().exists()


def start_if_pending() -> str:
    """Tras sellar: el servicio que se instaló antes de la línea base se habilita y arranca.

    'started' | 'failed' | 'none' (no había nada pendiente, o aún faltan requisitos y sigue pendiente)."""
    if not start_pending() or not _prereqs_ok() or not os.path.exists(UNIT_PATH):
        return "none"
    if not (_systemd_available() and _is_root()):
        return "none"
    try:
        ok = runcmd.run(["systemctl", "enable", "--now", "arx"], check=False, timeout=90).returncode == 0
    except subprocess.TimeoutExpired:
        ok = False
    if ok:
        try:
            treeops.remove(_pending_path(), missing_ok=False)
        except OSError:
            pass
    return "started" if ok else "failed"


RESTART_ORDER = "sudo systemctl restart arx"


def restart_order() -> str:
    """La orden que reinicia el servicio aquí y ahora: con la autoprotección en el núcleo, systemctl solo no lo para, y
    primero se abre su ventana (con tu cuenta). Una sola línea, para copiarla tal cual."""
    order = RESTART_ORDER
    try:
        from arx.modules import selfprotect
        st = selfprotect.status(config.load_config())
        if st["kernel"] and not st["unlocked_until"]:
            return f"sudo arx protect unlock && {order}"
    except Exception as _err:  # noqa: BLE001 - un consejo nunca rompe la orden que lo da
        vitals.swallowed("service.restart_order", _err)
    return order


def guarding() -> bool:
    """El servicio está en marcha (o arrancando)."""
    if not _systemd_available():
        return False
    try:
        r = runcmd.run(["systemctl", "is-active", "arx"], check=False, capture_output=True, text=True,
                           timeout=20)
    except subprocess.TimeoutExpired:
        return False
    return r.stdout.strip() in ("active", "activating", "reloading")


# needrestart, tras actualizar bibliotecas, reiniciaría los servicios de Arx; con la autoprotección esa parada se niega
# (y llega al testigo como crítica). Arx los vuelve a arrancar él mismo con su actualización: needrestart no los toca. El
# .deb y el .rpm lo traen; en cualquier otra instalación (.pyz, pip) lo pone `arx service install`, y el guardián en su
# barrido si needrestart llega después
NEEDRESTART_DIR = "/etc/needrestart"
NEEDRESTART_CONF = "/etc/needrestart/conf.d/50-arx.conf"
NEEDRESTART_TEXT = ("# Arx: its services restart with Arx's own updates; needrestart leaves them alone (with Arx's\n"
                    "# self-protection on, a restart from here would be refused).\n"
                    "$nrconf{override_rc}->{qr(^arx(-[a-z]+)?\\.service$)} = 0;\n")


def ensure_needrestart() -> bool:
    """Con needrestart instalado, su configuración para las unidades de Arx en su sitio (la de los paquetes, tal cual).
    True si la escribió ahora."""
    if not os.path.isdir(NEEDRESTART_DIR):
        return False
    try:
        if textread(Path(NEEDRESTART_CONF)) == NEEDRESTART_TEXT:
            return False
    except OSError:
        pass
    from arx.modules import safepath
    os.makedirs(os.path.dirname(NEEDRESTART_CONF), mode=0o755, exist_ok=True)
    return safepath.replace_file(NEEDRESTART_CONF, NEEDRESTART_TEXT.encode(), 0o644) == "ok"


def gate_first(exec_start: str | None = None) -> bool:
    """El servicio se instala en un servidor que el gate ya gobernó con cuentas (se quitó el paquete y se vuelve a poner):
    el gate las comprueba y firma lo que Arx apunta de sí mismo, así que se pone y se arranca antes que lo demás. True si
    contesta; False si aquí no hace falta (también con cuentas recién creadas en un servidor nuevo) o no contesta, y la
    instalación sigue como en un servidor nuevo."""
    from arx import accounts
    from arx.modules import gate
    if not (_systemd_available() and _is_root()) or os.path.exists(UNIT_PATH) or not accounts.governs_mark() \
            or install_writers():
        return False
    up = False
    try:
        if not os.path.exists(gate.UNIT_PATH):
            if place_units({gate.UNIT_PATH: gate.unit_text(exec_start or _default_exec())})[1]:
                return False      # lo dice install(), que lo vuelve a intentar con las demás
            systemctl("daemon-reload", check=False)
        up = accounts.start_installed_gate()
    except (OSError, subprocess.TimeoutExpired):
        pass
    if not up:
        print(tr("⚠ Arx's gate does not answer yet: the installation goes on. What it says:  journalctl -u arx-gate"))
    return up


def install(exec_start: str | None = None, enforce: bool = False) -> int:
    # R3 (rev-sudopath4): el ExecStart lanza el mismo `python -I -m arx.cli` como root en cada arranque: si otro puede
    # escribir el intérprete o el paquete (pip), sería root; no se instala, como arx remote init
    writers = install_writers()
    if writers:
        print(tr("✗ others than root can write Arx's interpreter or package ({who}): the service is not installed "
                 "(leave them to root only: chown root, chmod go-w)", who="; ".join(writers[:3])))
        return 1
    try:
        ensure_needrestart()
    except OSError as e:
        print(tr("⚠ needrestart: its configuration for Arx's units could not be written ({e})", e=e))
    pending = not _prereqs_ok()
    if pending:
        print(tr("⚠ Prerequisites missing to run 24/7:"))
        print(tr("  run  arx setup  first."))
    text = unit_text(exec_start or _default_exec(), enforce)
    if not enforce:
        print(tr("ℹ Default mode: Arx contains the unequivocal on its own (a confirmed intrusion, ransomware, a "
                 "reverse shell, brute force, a miner…) and only alerts on what is merely new. Once you trust its "
                 "findings (arx status), it can act on those too:\n  arx service install --enforce\n"))
    # Lo que se pide aquí, en el servidor, manda: un `/mode` anterior desde Telegram seguía en vigor después de reinstalar
    # y el servicio no hacía caso de --enforce (ni de su ausencia) sin decirlo.
    from arx.modules import telegram
    try:
        treeops.remove(telegram._mode_path(), missing_ok=False)
        print(tr("ℹ The mode chosen earlier from Telegram (/mode) is replaced by this one."))
    except OSError:
        pass
    if not (_systemd_available() and _is_root()):
        dest = config.state_dir() / "arx.service"
        try:
            config.write_file(dest, text, 0o644)
            config.write_file(dest.with_name("arx.slice"), slice_text(), 0o644)
            config.write_file(dest.with_name("arx-maintenance.slice"), maintenance_slice_text(), 0o644)
        except OSError as e:
            say_not_written([(str(e.filename or dest), e)])
            return 1
        _manual_instructions(dest)
        return 0
    _say_tpm_users()
    exe = exec_start or _default_exec()
    _done, failed = place_units({**_slice_texts(), UNIT_PATH: text, EARLY_UNIT_PATH: early_unit_text(exe), DOWN_UNIT_PATH: down_unit_text(exe),
                                 REVIVE_UNIT_PATH: revive_unit_text(exe), REVIVE_TIMER_PATH: revive_timer_text(),
                                 SCRUB_UNIT_PATH: scrub_unit_text(exe), TXWATCH_UNIT_PATH: txwatch_unit_text(exe),
                                 TXWATCH_TIMER_PATH: txwatch_timer_text()})
    # Ya en marcha, `enable --now` no hace nada: seguiría con el modo anterior hasta un reinicio a mano (HZ#11).
    was_active = systemctl("is-active", "--quiet", "arx", check=False).returncode == 0
    if failed:   # nada se rearranca a medias: lo que esté en marcha sigue con lo que tenía
        say_not_written(failed)
        return 1
    if pending and not was_active:
        # Antes que los temporizadores: arx-revive puede correr en cuanto se habilita y mira esta marca.
        config.write_json(_pending_path(), {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                            "enforce": bool(enforce)})
    _install_gate(exe, start=False)
    _persist_audit_rules()
    systemctl("daemon-reload", check=False)
    systemctl("enable", "arx-firewall", check=False)
    systemctl("enable", "--now", "arx-revive.timer", check=False)
    systemctl("enable", "--now", "arx-txwatch.timer", check=False)
    # 0.1.2: las respuestas DNS desde el arranque, en su proceso propio (antes que la red y que el guardián)
    _install_dnsearly(exe)
    # encendida en la configuración que quedó de antes: sus drop-ins, antes de que el guardián los busque. Con el guardián en
    # marcha los mantiene él
    from arx.modules import selfprotect
    hold = not was_active and selfprotect.settings(config.load_config())["enabled"]
    if hold and not selfprotect.write_dropin():
        print(tr("⚠ Self-protection on, but the systemd drop-in could not be written ({e}).", e=selfprotect.dropin_why()))
    # W5/W8: el proceso de permisos (identidad de quien abre shadow/sudoers/llaves; bloqueo previo si lo activas).
    # Va antes que el guardián: así el guardián nunca abre un grupo de permiso propio.
    systemctl("enable", "--now", "arx-gate", check=False)
    if hold:
        selfprotect.dropin_after_install()
    if pending and not was_active:
        # Sin línea base sellada, guard sale con error: arrancarlo sería un bucle de reinicios con un aviso de
        # caída en cada uno durante días de aprendizaje. Queda instalado y sin habilitar; lo arranca el sellado.
        print(tr("✓ Arx installed as a systemd service. It starts by itself when the baseline is sealed "
                 "(arx learn --seal, or arx learn --auto once it is mature)."))
        return 0
    if not pending:
        try:
            treeops.remove(_pending_path(), missing_ok=False)  # ya no espera nada: se arranca ahora
        except OSError:
            pass
    r = systemctl("enable", "--now", "arx", check=False)
    if r.returncode == 0 and was_active and (order := restart_order()) != RESTART_ORDER:
        # con la autoprotección puesta, systemd no lo reinicia sin su ventana: lo escrito vale desde el reinicio
        print(tr("✓ Unit written ({mode}). Arx goes on with the mode it had until it restarts:  {cmd}",
                 mode="enforce" if enforce else tr("protects the unequivocal"), cmd=order))
        return 0
    if r.returncode == 0 and was_active:
        r = systemctl("restart", "arx", check=False)
        if r.returncode == 0:
            print(tr("✓ Arx was already running: restarted with the new unit ({mode}).").format(
                mode="enforce" if enforce else tr("protects the unequivocal")))
            return 0
    elif r.returncode == 0:
        print(tr("✓ Arx installed as a systemd service and started (enable --now)."))
        return 0
    print(tr("Unit written, but systemctl failed. Check:  systemctl status arx"))
    return 1


def _say_tpm_users() -> None:
    """Tercera revisión de L3 (T1): al instalar, qué otros usuarios del TPM hay aquí. El gate deja el TPM a Arx y a los
    conocidos (systemd, crypttab, tpm2-abrmd…); del resto avisa (o, con protect.tpm_strict, lo niega)."""
    try:
        from arx.modules import tpmusers
        if not any(os.path.exists(d) for d in tpmusers.DEVICES):
            return
        users = tpmusers.detect()
    except Exception:  # noqa: BLE001 - informar nunca impide instalar
        return
    if not users:
        return
    known = sorted({u["detail"] for u in users if u.get("excepted")})
    other = sorted({u["detail"] for u in users if not u.get("excepted")})
    if known:
        print(tr("ℹ TPM: Arx leaves it to these users of this server too: {names}", names=", ".join(known)[:300]))
    if other:
        print(tr("ℹ TPM: these also use it; Arx will warn when they open it (protect.tpm_strict would deny them): "
                 "{names}", names=", ".join(other)[:300]))


def _persist_audit_rules() -> None:
    """W9: las reglas de auditd de Arx también en /etc/audit/rules.d (arranque, reinicio de auditd, `-e 2`)."""
    try:
        from arx.modules import canaries, sensors
        sensors.persist_audit_rules([c["path"] for c in canaries._load().get("canaries", [])], create=True)
    except Exception:  # noqa: BLE001 - sin el fichero, las reglas siguen poniéndose en caliente como antes
        pass


def _install_gate(exec_start: str, start: bool = True) -> bool:
    """Escribe (y sella) arx-gate.service; con `start`, lo habilita y arranca. Un fallo aquí nunca impide lo demás:
    sin el gate, el guardián vigila los ficheros sensibles por notificación."""
    try:
        from arx.modules import gate
        if not gate.install_unit(exec_start):
            return False
        if start:
            runcmd.run(["systemctl", "daemon-reload"], check=False, timeout=20)
            runcmd.run(["systemctl", "enable", "--now", "arx-gate"], check=False, timeout=60)
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False


def _install_dnsearly(exec_start: str) -> bool:
    """0.1.2: escribe (y sella) arx-dnsearly.service, pone su regla y lo arranca. Un fallo aquí nunca impide lo demás."""
    try:
        from arx.modules import dnsearly
        return dnsearly.install_unit(exec_start, start=True)
    except Exception:  # noqa: BLE001
        return False


UNITS_OWED = "units-owed.json"


def _to_enable() -> dict[str, tuple[str, ...]]:
    """Las unidades que `service install` habilita además de la del guardián, y cómo."""
    from arx.modules import custodyboot, tpmlock
    return {EARLY_UNIT_PATH: (), REVIVE_TIMER_PATH: ("--now",), TXWATCH_TIMER_PATH: ("--now",), tpmlock.UNIT_PATH: (),
            custodyboot.UNIT_PATH: ()}


def _ours_here() -> tuple:
    """Las unidades que lleva este servidor: las del guardián y, donde está la del gate, las que corren antes que él."""
    from arx.modules import custodyboot, gate, tpmlock
    return (*_units(), *((tpmlock.UNIT_PATH, custodyboot.UNIT_PATH) if os.path.exists(gate.UNIT_PATH) else ()))


@serialized("self_seal")
def _owe_enable(paths: list[str]) -> None:
    """Las que esta actualización va a escribir por primera vez aquí y hay que habilitar: apuntadas antes de escribirlas. Un
    corte en cualquier punto, o un systemd que no contesta, no las deja escritas y sin habilitar: se intenta otra vez."""
    owed = sorted({*_owed_units(), *(p for p in paths if p in _to_enable())})
    if owed:
        config.write_json(config.state_dir() / UNITS_OWED, owed)


def _owed_units() -> list[str]:
    owed = config.read_json(config.state_dir() / UNITS_OWED, []) or []
    return [p for p in owed if p in _to_enable()] if isinstance(owed, list) else []


@serialized("self_seal")
def enable_owed() -> bool:
    """Habilita lo apuntado, y antes escribe lo que la actualización no llegó a escribir; lo que no se pueda ahora sigue
    apuntado (lo reintenta el guardián). ¿No queda nada?"""
    path = config.state_dir() / UNITS_OWED
    if not os.path.exists(path):
        return True
    noted, sealed = _owed_units(), sealed_units()
    absent = [p for p in _ours_here() if p not in sealed and not os.path.exists(p)] if noted else []
    command = _own_command(sealed) if absent else None
    if command:
        texts = {**_slice_texts(), **_unit_texts(*command)}
        say_not_written(place_units({p: texts[p] for p in absent if p in texts})[1])
    # si ya se selló y no está, la quitó alguien, y eso lo dice `self_check`
    owed = [p for p in noted if os.path.exists(p) or p not in sealed]
    if any(map(os.path.exists, owed)):
        systemctl("daemon-reload", check=False, timeout=20)
    left = []
    for p in owed:
        if not os.path.exists(p) or systemctl("enable", *_to_enable()[p], os.path.basename(p), check=False,
                                              timeout=20).returncode != 0:
            left.append(p)
    with contextlib.suppress(OSError):
        if not left:
            treeops.remove(path, missing_ok=False)
        elif left != noted:
            config.write_json(path, left)
    return not left


@serialized("self_seal")
def refresh_maintenance() -> int:
    """Una actualización instala el slice sin rearrancar ni resellar units que no escribió."""
    if not (_systemd_available() and _is_root()):
        return 1
    _refresh_auto_timer()  # B80: también si el servicio aún espera al sellado
    if not os.path.exists(UNIT_PATH):
        return 0
    sealed = sealed_units()
    exe = (_own_command(sealed) or (_default_exec(),))[0]
    texts, failed = _units_to_refresh(sealed), []
    try:
        _owe_enable([p for p in texts if p not in sealed])
    except OSError as e:   # sin sitio ni para apuntarlo: las nuevas, cuando lo haya (con la misma orden)
        texts, failed = {p: t for p, t in texts.items() if p in sealed}, [(str(config.state_dir() / UNITS_OWED), e)]
    failed += place_units({**_slice_texts(), **texts})[1]
    say_not_written(failed)   # lo que no cupo sigue como estaba: lo demás se hace igual y la orden acaba con error
    whole = enable_owed() and not failed
    _persist_audit_rules()  # 0.1.0: las instalaciones anteriores lo reciben con la actualización
    from arx.modules import dnsearly
    reenable = config.state_dir() / dnsearly.REENABLE_MARK
    if not os.path.exists(dnsearly.UNIT_PATH) or os.path.exists(reenable):
        # 0.1.2: el vigía del DNS desde el arranque llega con la actualización. B1: y vuelve habilitado tras una bajada que
        # lo deshabilitó (la versión anterior no lo conoce), si lo estaba
        if _install_dnsearly(exe):
            with contextlib.suppress(OSError):
                treeops.remove(reenable, missing_ok=False)
        else:
            whole = False   # la marca se queda: la próxima vez lo vuelve a intentar
    # si ya estaba, sigue: con el código nuevo se reinicia él solo cuando el guardián mira el DNS (sin un tramo a ciegas)
    from arx.modules import selfprotect
    cfg = config.load_config() or {}
    if selfprotect.settings(cfg)["enabled"] and not selfprotect.write_dropin():   # B4: con el texto de esta versión (por rename)
        print(tr("⚠ Self-protection on, but the systemd drop-in could not be written ({e}).", e=selfprotect.dropin_why()))
        whole = False
    # el proxy de Arx, como lo dice su configuración (network.proxy): su drop-in, o ninguno
    if not write_proxy_dropin((cfg.get("network") or {}).get("proxy") or None):
        print(tr("⚠ the proxy Arx's connections use (network.proxy) could not be written in its unit."))
        whole = False
    from arx.modules import gate
    if not os.path.exists(gate.UNIT_PATH):  # 0.1.0: el proceso de permisos llega con la actualización
        whole = _install_gate(exe) and whole
    else:  # el preinst lo paró antes de sustituir el zipapp: vuelve con el código nuevo (arrancarlo no lo niega nada)
        try:
            runcmd.run(["systemctl", "daemon-reload"], check=False, timeout=20)
            runcmd.run(["systemctl", "start", "arx-gate"], check=False, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        runcmd.run(["systemctl", "daemon-reload"], check=False, timeout=20)
    except subprocess.TimeoutExpired:
        # Un refresco opcional no puede retener dpkg para siempre si D-Bus/systemd no responde.
        return 1
    try:
        selfprotect.dropin_after_install()   # el gate ya contesta: si una cuenta la apagó, nada que niegue la parada
    except Exception as e:  # noqa: BLE001 - la instalación acaba igual: lo quita el guardián en su barrido
        vitals.swallowed("service.refresh_maintenance", e)
    return 0 if whole else 1


def isolated(exec_start: str) -> str:
    """El ExecStart de un zipapp con el intérprete aislado y sin site (-I -S): las instalaciones de antes lo reciben al
    actualizar (verificación de c0dbcc0 y de e8f946b). `/usr/bin/env python3 /usr/lib/arx/arx.pyz` → `… python3 -I -S …`."""
    parts = exec_start.split()
    if not parts or not parts[-1].endswith(".pyz"):
        return exec_start
    if not any(os.path.basename(p).startswith("python") for p in parts[:-1]):
        return exec_start
    flags = [f for f in ("-I", "-S") if f not in parts]
    return " ".join(parts[:-1] + flags + [parts[-1]]) if flags else exec_start


# B91: el ExecStart de una instalación por paquete es «/usr/bin/env python3 /usr/lib/arx/arx.pyz» (con espacios); con
# `\S+` ninguna actualización refrescaba sus unidades (0.0.9.x → 0.1.0rc1 se quedaron con las de su instalación)
_EXEC_RE = re.compile(r"^ExecStart=(\S.*?) guard( --enforce)?$", re.M)


_SIDE_EXEC_RE = re.compile(r"^ExecStart=(\S.*?) (?:gate run|service (?:restore|down|dns-watch))$", re.M)


def cut_short(path: str, text: str) -> bool:
    """¿Lo que hay en `path` está vacío o es solo el principio de `text`? Así queda un fichero que se escribía cuando se llenó el
    disco o se fue la luz. (systemd toma uno vacío por enmascarado, y uno cortado no lo carga.)"""
    raw = text.encode("utf-8")
    try:
        with open(path, "rb") as f:
            now = f.read(len(raw) + 1)
    except OSError:
        return False
    return len(now) < len(raw) and raw.startswith(now)


def _own_command(sealed: dict) -> tuple[str, bool] | None:
    """(con qué se lanza Arx, ¿--enforce?): lo que dice la unidad del guardián si sigue como Arx la selló. Si no (a medias, o
    cambiada por otro), no se le hace caso: con qué, de otra unidad suya que siga como se selló o como se lanza ahora mismo; y el
    modo, el de la última vez que corrió o el que se pidió al instalar. None si la unidad del guardián no está."""
    from arx.modules import dnsearly, gate, guard
    try:
        with open(UNIT_PATH, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    said = _EXEC_RE.search(raw.decode("utf-8", "replace"))
    if said and sealed.get(UNIT_PATH) == hashlib.sha256(raw).hexdigest():
        return isolated(said.group(1)), bool(said.group(2))
    exe = None
    for path in (gate.UNIT_PATH, EARLY_UNIT_PATH, DOWN_UNIT_PATH, dnsearly.UNIT_PATH):
        if exe is None and sealed.get(path) and _sha(path) == sealed[path]:
            m = _SIDE_EXEC_RE.search(textread(Path(path)))
            exe = m.group(1) if m else None
    for mode in (guard.mode_seen(), (config.read_json(_pending_path(), {}) or {}).get("enforce"), bool(said and said.group(2))):
        if mode is not None:
            break
    return isolated(exe or _default_exec()), bool(mode)


def _unit_texts(exec_start: str, enforce: bool) -> dict[str, str]:
    from arx.modules import custodyboot, dnsearly, gate, tpmlock
    return {UNIT_PATH: unit_text(exec_start, enforce), EARLY_UNIT_PATH: early_unit_text(exec_start),
            DOWN_UNIT_PATH: down_unit_text(exec_start), REVIVE_UNIT_PATH: revive_unit_text(exec_start),
            SCRUB_UNIT_PATH: scrub_unit_text(exec_start), TXWATCH_UNIT_PATH: txwatch_unit_text(exec_start),
            TXWATCH_TIMER_PATH: txwatch_timer_text(),
            REVIVE_TIMER_PATH: revive_timer_text(), gate.UNIT_PATH: gate.unit_text(exec_start),
            dnsearly.UNIT_PATH: dnsearly.unit_text(exec_start), tpmlock.UNIT_PATH: tpmlock.unit_text(exec_start),
            custodyboot.UNIT_PATH: custodyboot.unit_text(exec_start)}


def _say_mended(path: str) -> None:
    print(tr("  ⚠ {path} was empty or cut short: written again, whole", path=path))


def _slice_texts() -> dict[str, str]:
    """Los slices de Arx, antes que las unidades que cuelgan de ellos (S1): systemd no arranca nada en uno vacío."""
    return {SLICE_PATH: slice_text(), MAINTENANCE_SLICE_PATH: maintenance_slice_text()}


def _units_to_refresh(sealed: dict) -> dict[str, str]:
    """Una actualización trae unidades nuevas (0.0.9.1: Arx blindado dentro de su techo ante la saturación), pero
    `service install` solo corre la primera vez. Se reescribe cada unidad de Arx que siga EXACTAMENTE como Arx la
    selló, con su misma ruta y su mismo modo (--enforce), y la que quedó vacía o a medias; la que alguien tocó no se
    toca, y se dice. La que Arx nunca escribió aquí (es de esta versión) se escribe; la que selló y ya no está, no:
    alguien la quitó, y eso lo dice `self_check`. El gate y el vigía del DNS llegan aparte (_install_gate,
    _install_dnsearly)."""
    command = _own_command(sealed)
    if command is None:
        return {}
    out = {}
    for path, text in _unit_texts(*command).items():
        now = _sha(path)
        if now is None and UNIT_PATH in sealed and path not in sealed and path in _ours_here():
            out[path] = text
            continue
        if now is None or now == hashlib.sha256(text.encode()).hexdigest():
            continue  # no está, o ya es la de esta versión
        if cut_short(path, text):
            _say_mended(path)
        elif sealed.get(path) != now:  # alguien la cambió después del sellado: es suya
            print(tr("  ⚠ {path} is not as Arx wrote it: not updated (run  arx service install  to rewrite it)",
                     path=path))
            continue
        out[path] = text
    return out


@serialized("self_seal")
def mend_units() -> list[str]:
    """Las unidades de Arx vacías o a medias, enteras otra vez, y systemd las vuelve a leer. Lo hacen el guardián en marcha, el
    arranque del servidor (`service restore`) y el temporizador que rearranca a Arx: ninguna espera a una persona. Devuelve
    las repuestas; lo que no está sellado por Arx, o es otra cosa, no se toca (lo dice `self_check`)."""
    if not (_systemd_available() and _is_root()):
        return []
    sealed = sealed_units()
    command = _own_command(sealed) if UNIT_PATH in sealed else None
    if command is None:
        return []
    texts = {**_slice_texts(), **_unit_texts(*command),
             **dict(zip((AUTO_SERVICE_PATH, AUTO_TIMER_PATH), _auto_texts()))}
    cut = {p: t for p, t in texts.items() if p in sealed and cut_short(p, t)}
    if not cut:
        return []
    done, failed = place_units(cut)
    for path in done:
        _say_mended(path)
    say_not_written(failed)
    if done:
        systemctl("daemon-reload", check=False, timeout=20)
    return done


def mend_at_boot() -> None:
    """En el arranque, antes de que nadie más pueda: si la unidad del guardián estaba vacía o a medias, systemd no la tuvo en
    cuenta al decidir qué arrancar. Se repone y, si estaba habilitada, se le pide que la arranque (cuando le toque)."""
    from arx.modules import selfprotect
    state = config.existing_state_dir()
    if state is None or selfprotect.mounts_to_come([str(state)]):
        return   # sin el estado de este arranque no se sabe qué selló Arx
    if UNIT_PATH in mend_units() and os.path.lexists(f"{os.path.dirname(UNIT_PATH)}/multi-user.target.wants/arx.service"):
        systemctl("start", "--no-block", "arx.service", check=False, timeout=10)


def record_programs() -> None:
    """Entrega al núcleo la política de medida, si una persona la aceptó (imaplan). La unidad que pone el cortafuegos al
    arrancar es la primera de Arx que puede; si el estado aún no estaba, o se aceptó desde un proceso confinado, arx-revive.
    Un intento por arranque."""
    try:
        from arx.modules import imaplan, selfprotect
        state = config.existing_state_dir()
        if state is not None and not selfprotect.mounts_to_come([str(state)]):
            imaplan.load_due()
    except Exception as _err:  # noqa: BLE001 - es un registro: nada de lo demás depende de él
        from arx.modules import vitals
        vitals.swallowed("service.record_programs", _err)


# ── autoprotección (DoD-6): parar o tocar a Arx se avisa fuera del host ───────
PLANNED_STOP = "/run/arx/planned-stop"
# 0.1.2: el proxy de las conexiones de Arx (arx config set network.proxy): un drop-in de Arx en su unidad, con el texto
# exacto que sale de la configuración avalada; keep_units lo reconoce como suyo (selfprotect.foreign_dropins)
PROXY_DROPIN = "/etc/systemd/system/arx.service.d/60-arx-proxy.conf"
_PROXY_URL = re.compile(r"^https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])"
                        r":[0-9]{1,5}/?$")


def proxy_url_problem(url: str) -> str | None:
    """Por qué esa URL no vale como proxy de Arx, o None. http o https, un host y su puerto; ni espacios, ni saltos, ni
    comillas, ni nada más (una ruta, una consulta). Usuario y clave no: irían en un drop-in que lee cualquiera."""
    if not isinstance(url, str) or not url:
        return tr("empty")
    if any(ch.isspace() or ch in "\"'`\\$;" or ord(ch) < 32 for ch in url):
        return tr("no spaces, line breaks, quotes or shell characters")
    if "@" in url:
        return tr("a proxy with a user and a password would be readable by anyone in the unit of Arx: not accepted "
                  "(use a proxy that accepts Arx's address, or one on this host)")
    if not _PROXY_URL.match(url):
        return tr("http://host:port or https://host:port")
    port = int(url.rstrip("/").rsplit(":", 1)[1])
    if not 0 < port < 65536:
        return tr("the port goes from 1 to 65535")
    return None


def proxy_dropin_text(url: str | None) -> str | None:
    """El drop-in del proxy para esa URL (ya comprobada), o None sin proxy o con una que no vale."""
    if not url or proxy_url_problem(url) is not None:
        return None
    u = url.rstrip("/")
    return ("# Arx (arx config set network.proxy): the proxy of Arx's own connections. To change it:  arx config set "
            "network.proxy <URL>\n[Service]\n"
            f"Environment=https_proxy={u} http_proxy={u} no_proxy=localhost,127.0.0.1,::1\n")


def write_proxy_dropin(url: str | None) -> bool:
    """El drop-in del proxy como lo dice la configuración: escrito (de una vez) si hay proxy, quitado si no. True si
    quedó así (y systemd lo volvió a leer)."""
    from arx.modules import safepath
    text = proxy_dropin_text(url)
    try:
        if text is None:
            if not os.path.exists(PROXY_DROPIN):
                return True
            treeops.remove(PROXY_DROPIN, missing_ok=False)
        else:
            safepath.unit_folder(os.path.dirname(PROXY_DROPIN))
            if safepath.replace_file(PROXY_DROPIN, text.encode(), 0o644) != "ok":
                return False
    except OSError:
        return False
    return runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60).returncode == 0
# 0.1.2: el guardián que se va lo dice él (goodbye); el ExecStopPost solo deja anotado lo que no dijo
GOODBYE = "/run/arx/goodbye"
UNSAID = "/run/arx/stopped-unsaid"
STOP_POST = ("-/bin/sh -c 'if [ -e " + GOODBYE + " ]; then /bin/rm -f " + GOODBYE + "; else /bin/mkdir -p /run/arx && "
             "/bin/echo \"$${SERVICE_RESULT:-} $${EXIT_CODE:-} $${EXIT_STATUS:-}\" > " + UNSAID + "; fi'")
PLANNED_STOP_S = 300
# El preinst la deja al parar un Arx activo antes de reemplazar su zipapp; el postinst lo arranca si sigue.
UPGRADE_MARK = "/run/arx/package-upgrade-active"
# El guardián se reinicia él mismo por su memoria (ya lo registró y avisó): su ExecStopPost no lo cuenta como una parada
# si todo cuadra. La marca lleva la invocación del guardián y un valor que también le anunció al gate (solo el guardián
# puede anunciarlo): una marca escrita por otro con root no calla la alarma de parada.
MEMORY_RESTART = "/run/arx/memory-restart"


def mark_memory_restart(nonce: str, env=None) -> bool:
    env = os.environ if env is None else env
    body = json.dumps({"invocation": env.get("INVOCATION_ID") or "", "nonce": nonce, "at": time.time()})
    try:
        os.makedirs(os.path.dirname(MEMORY_RESTART), mode=0o755, exist_ok=True)
        config.write_file(MEMORY_RESTART, body)
        return True
    except OSError:
        return False


def _take_memory_mark() -> dict | None:
    """La marca del reinicio por memoria (se borra al leerla), o None si no hay."""
    try:
        fd = os.open(MEMORY_RESTART, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        raw = os.read(fd, 4096)
    except OSError:
        raw = b""
    finally:
        os.close(fd)
    try:
        os.unlink(MEMORY_RESTART)
    except OSError:
        pass
    try:
        d = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def _stop_job() -> bool:
    """¿Hay un `systemctl stop` (o un apagado) en curso para arx.service? Entonces no es un reinicio por memoria."""
    try:
        out = runcmd.run(["systemctl", "list-jobs", "--no-legend", "--plain", "arx.service"],
                         capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return any(len(p) >= 3 and p[1] == "arx.service" and p[2] == "stop" for p in (line.split() for line in textlines(out)))


def _memory_restart(env) -> tuple[bool | None, str | None]:
    """(¿esta parada es el reinicio por memoria que anunció el guardián?, por qué no vale una marca que sí había).
    True: confirmado por el gate; None: todo cuadra aquí pero el gate no lo pudo confirmar (no contesta, o no hay);
    False: no lo es."""
    mark = _take_memory_mark()
    if mark is None:
        return False, None
    if not mark:
        return False, "unreadable"
    if not 0 <= time.time() - float(mark.get("at") or 0) < PLANNED_STOP_S:
        return False, "stale"
    # Un reinicio por memoria sale por os._exit(0): una señal (SIGHUP, SIGINT…) nunca da «exited 0», aunque systemd
    # dé por limpias algunas
    if (env.get("SERVICE_RESULT"), env.get("EXIT_CODE"), env.get("EXIT_STATUS")) != ("success", "exited", "0"):
        return False, "exit"
    if not env.get("INVOCATION_ID") or mark.get("invocation") != env.get("INVOCATION_ID"):
        return False, "invocation"
    if _stop_job():
        return False, "stop"
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "memory_restart_check", "invocation": mark.get("invocation"),
                                  "nonce": str(mark.get("nonce") or "")}, timeout=5.0)
    except Exception:  # noqa: BLE001 - sin gate, lo que se puede comprobar aquí
        r = None
    if isinstance(r, dict) and "confirmed" in r:
        return (True, None) if r["confirmed"] else (False, "gate")
    return None, None   # sin confirmar: un reinicio, en medio, nunca en silencio


def clear_upgrade_mark(env=None) -> bool:
    """Arrancar bajo systemd deja la marca sin objeto: ya no hay arranque pendiente que reanudar.

    Así, una marca que sobrevive solo puede venir de una operación de paquete que paró a Arx y no llegó a
    arrancarlo, y nunca reanima un Arx que alguien arrancó y paró a mano después."""
    env = os.environ if env is None else env
    if not env.get("INVOCATION_ID"):  # un guard lanzado a mano no es el servicio
        return False
    try:
        os.unlink(UPGRADE_MARK)
    except OSError:
        return False
    return True


def _units() -> tuple:
    return (UNIT_PATH, EARLY_UNIT_PATH, DOWN_UNIT_PATH, REVIVE_UNIT_PATH, REVIVE_TIMER_PATH, SCRUB_UNIT_PATH,
            TXWATCH_UNIT_PATH, TXWATCH_TIMER_PATH, MAINTENANCE_SLICE_PATH, SLICE_PATH)
DNSEARLY_UNIT_PATH = "/etc/systemd/system/arx-dnsearly.service"   # = dnsearly.UNIT_PATH (sellada aparte, como el gate)
DROPIN_DIRS = tuple(f"{p}.d" for p in (*_units(), DNSEARLY_UNIT_PATH))


def _sha(path: str) -> str | None:
    import hashlib
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


@serialized("self_seal")
def _seal_units() -> None:
    """La huella de las units que Arx acaba de escribir: otra cosa en su lugar es manipulación.

    Lo sellado aparte (el temporizador de `learn --auto`, por `_seal_extra`) se conserva con su huella de entonces:
    reinstalar el servicio (pasar a --enforce) no lo escribió, y borrarlo lo convertiría en una unidad ajena."""
    path = config.state_dir() / "self.json"
    sealed = config.read_json(path, {}) or {}
    ours = _units()
    config.write_json(path, {**{p: s for p, s in sealed.items() if p not in ours}, **{p: _sha(p) for p in ours}})


def mended_findings() -> list[dict]:
    """En el guardián, antes de comprobar lo demás: las unidades de Arx que alguien (o un disco lleno) dejó vacías o a medias. Y
    lo que una actualización dejó por habilitar."""
    if _systemd_available() and _is_root():
        from arx.modules import custodyboot, tpmlock
        sealed, ours = sealed_units(), _ours_here()
        new = [p for p in (tpmlock.UNIT_PATH, custodyboot.UNIT_PATH)
               if UNIT_PATH in sealed and p in ours and p not in sealed and not os.path.exists(p)]
        if new:
            with contextlib.suppress(OSError):     # la actualización que puso el gate aún no la traía
                _owe_enable(new)
        enable_owed()
    return [{**_tamper(tr("Arx's unit {path} was empty or cut short: written again, whole", path=path), f"unit|{path}|cut"),
             "sev": "high", "why": tr("a disk that filled up or a power cut while it was being written leaves it like that; if "
                                      "neither happened, someone with root emptied it: Arx would not have started at the next boot")}
            for path in mend_units()]


def self_check(dropin_dirs=DROPIN_DIRS) -> list[dict]:
    """Arx comprueba que nadie lo ha tocado: sus units, sus drop-ins y sus ficheros (contra dpkg)."""
    findings = []
    sealed = sealed_units()
    for path in _units():
        if sealed and path not in sealed:
            findings.append(_tamper(tr("Arx's unit {path} was changed or removed", path=path),
                                    f"unit|{path}|unsealed"))
    for path, sha in sealed.items():
        now = _sha(path)
        if sha and now != sha:
            findings.append(_tamper(tr("Arx's unit {path} was changed or removed", path=path), f"unit|{path}|{now}"))
    # W5: el gate solo si se activó (su unidad sellada): un drop-in suyo podría apagar el bloqueo previo
    for d in tuple(dropin_dirs) + tuple(f"{p}.d" for p in sealed if p.endswith("/arx-gate.service")):
        try:
            extra = sorted(n for n in os.listdir(d) if n.endswith(".conf") and not _own_dropin(os.path.join(d, n)))
        except OSError:
            continue
        if extra:
            findings.append(_tamper(tr("someone added drop-ins to Arx's unit: {files}", files=", ".join(extra)),
                                    f"dropin|{d}|{','.join(extra)}"))
    from arx.modules import binfmt, vitals
    try:                                   # ¿ejecuta el sistema otra cosa cuando arranca a Arx?
        findings += binfmt.findings()
    except Exception as _err:  # noqa: BLE001 - no poder mirarlo no impide lo demás
        vitals.swallowed("service.self_check", _err)
    if not _runs_from_package():
        # Instalado de otra forma (snap): dpkg verificaría unos ficheros que no son los que corren.
        return findings
    rc, unavailable = 0, False
    inside = maintenance._in_arx_service()
    # Lo que `dpkg --verify` da por alerta (md5 distinto y ficheros que faltan) se prueba en proceso contra el
    # `arx.md5sums` que Arx selló (en un host rpm, contra los digests de su cabecera firmada): cero scopes cada 5 minutos.
    # Solo si la base no se pudo leer se recurre a la herramienta del sistema de paquetes del host, en el slice de
    # mantenimiento (B110: en Rocky 9 era siempre dpkg). Un manifiesto o una cabecera que están pero no se verifican no
    # prueban nada, tampoco con esa herramienta (lee lo mismo): se dice por qué y nunca sale «limpio» (revisión M1).
    kind = host_pkg_kind()
    tool = "rpm -V" if kind == "rpm" else "dpkg --verify"
    verified, cause = provenance.verify_package_why("arx")
    out = ""
    changed = []
    if cause == "self_unsigned":
        # H12 (campo rc3): un .rpm de Arx de una versión que su mantenedor no publicó (una candidata): se dice en bajo, y
        # sus ficheros se comparan con la cabecera que Arx selló la primera vez que la vio (N8 de la revisión)
        from arx import __version__
        from arx.modules import pkgseal
        findings.append(pkgseal.self_unsigned_finding(__version__))
        if verified is None:
            return findings
    if cause == "self_header_changed":
        findings.append({"sev": "high", "kind": "self_tamper",
                         "detail": tr("the rpm header of Arx in the package database is not the one Arx sealed when it "
                                      "first ran this build: someone rewrote it"),
                         "why": tr("rewriting the header changes the digests Arx compares its own files with"),
                         "fix": "sudo dnf reinstall arx",
                         "fp_key": "self_tamper|rpm-header"})
        return findings
    if cause == "unconfirmed":      # el sello de los paquetes se rehace ahora (pkg_seal_unconfirmed): la próxima vuelta
        return findings
    if verified is not None:
        changed = [*verified[0], *verified[1]]
    elif cause == "unverified":
        what = (tr("the rpm database's header for arx carries no signature Arx could verify") if kind == "rpm" else
                tr("dpkg's checksum list for arx (arx.md5sums) is not the one Arx sealed from the signed package"))
        findings.append({"sev": "high", "kind": "self_check_unavailable",
                         "detail": tr("Arx did not take its own files as intact: {what}", what=what),
                         "why": tr("root writes the package database: only a verified signature makes it proof. Reinstall "
                                   "Arx from its signed repository"),
                         "fix": "sudo dnf reinstall arx" if kind == "rpm" else "sudo apt install --reinstall arx",
                         "fp_key": f"self_check_unavailable|unverified|{kind}"})
        return findings
    else:
        argv = ["rpm", "-V", "--nodeps", "--noscripts", "arx"] if kind == "rpm" else ["dpkg", "--verify", "arx"]
        env = {"LC_ALL": "C", "LANG": "C"}   # revisión B4: rpm traduce «missing» («falta»)
        try:
            result = runcmd.run(argv, capture_output=True, text=True, timeout=30, via="maintenance", env=env)
            out, rc = result.stdout or "", result.returncode
        except maintenance.SlotBusy:
            return findings  # otro auxiliar ocupaba la ranura: la prueba se repite en la próxima vuelta
        except maintenance.MaintenanceUnavailable:
            out, unavailable = "", True
        except subprocess.TimeoutExpired:
            out, unavailable = "", True
        except OSError:
            # Una CLI en macOS o un host sin su sistema de paquetes no declara integridad: no hace esta prueba.
            out, unavailable = "", inside
        if kind == "rpm":
            parsed = rpm_verify_changes(out)
            # `rpm -V` sale con 1 si algún atributo difiere (una fecha, un permiso): lo que cuenta es su salida entera
            if parsed is None or rc not in (0, 1):
                unavailable = True
            else:
                changed, rc = parsed, 0
        else:
            changed = [line.split()[-1] for line in textlines(out) if len(line) > 2 and line[2] == "5"]
            changed += [line.split(None, 1)[1].strip() for line in textlines(out) if line.startswith("missing ")]
    if changed:
        findings.append(_tamper(tr("Arx's own files differ from its package: {files}", files=", ".join(changed[:3])),
                                f"code|{','.join(changed)}"))
    elif unavailable or rc != 0:
        detail = (tr("Arx could not run {tool} in its isolated maintenance slice; file integrity is unknown",
                     tool=tool) if inside else
                  tr("Arx could not run {tool}; file integrity is unknown", tool=tool))
        why = (tr("without an isolated {tool}, Arx must not report a clean self-check", tool=tool) if inside else
               tr("a failed verification must not be reported as clean"))
        findings.append({"sev": "high", "kind": "self_check_unavailable", "detail": detail,
                         "why": why, "fp_key": f"self_check_unavailable|{kind}"})
    return findings


RPM_OTHER_DBS = ("Packages", "Packages.db")   # la base de rpm en BDB (EL8 y anteriores) o en ndb (openSUSE)


def host_pkg_kind() -> str:
    """«rpm» o «dpkg»: el sistema de paquetes del host. Un rpm con base BDB o ndb (pkgdb solo lee la de sqlite: «none»)
    sigue siendo un host rpm."""
    backend = pkgdb.backend()
    if backend in ("rpm", "dpkg"):
        return backend
    from arx.modules import rpmdb
    if any(os.path.isfile(os.path.join(d, n)) for d in rpmdb.DB_DIRS for n in RPM_OTHER_DBS):
        return "rpm"
    return "dpkg"


# La salida de `rpm -V`: nueve marcas (S M 5 D L U G T P, «.» igual, «?» no se pudo mirar) o «missing», el atributo
# del fichero (c config, d doc, g ghost, l licencia, r léeme, a artefacto), la ruta y, a veces, una nota entre
# paréntesis: el error de lstat («(Permission denied)») o «(replaced)», un fichero que sustituyó otro paquete
_RPM_V_LINE = re.compile(r"^(missing|[.?SM5DLUGTP]{9}) +([cdglra ]) (/.*)$")


def rpm_verify_changes(out: str) -> list[str] | None:
    """Lo que `rpm -V` (con LC_ALL=C) da por cambiado en los ficheros del paquete (el digest distinto, el destino de un
    enlace o que falte), sin %config ni %ghost (los cambia su dueño o el programa) ni lo que sustituyó otro paquete,
    como la prueba en proceso. None si una línea no tiene esa forma, si algo no se pudo mirar («?» en cualquier marca)
    o si lstat falló por otra cosa que no existir: eso no prueba nada."""
    changed = []
    for line in textlines((out or "")):
        if not line.strip():
            continue
        m = _RPM_V_LINE.match(line)
        if not m:
            return None
        flags, attr, path = m.groups()
        note = None
        if path.endswith(")") and " (" in path:
            path, _, note = path[:-1].rpartition(" (")
        if note == "replaced":
            continue
        if note is not None or "?" in flags:
            return None
        if attr in ("c", "g"):
            continue
        if flags == "missing" or flags[2] == "5" or flags[4] == "L":
            changed.append(path)
    return changed


PACKAGED_PYZ = "/usr/lib/arx/arx.pyz"


def _runs_from_package() -> bool:
    """¿Corre la copia que instaló dpkg? Solo entonces `dpkg --verify arx` dice algo de este proceso: un snap,
    el código fuente o un host donde dpkg no conoce `arx` darían un «no se pudo verificar» falso en cada vuelta."""
    argv0 = sys.argv[0] if sys.argv and sys.argv[0] else ""
    if not (argv0 and os.path.realpath(argv0) == PACKAGED_PYZ):
        return False
    # W9: y que la base de paquetes (dpkg o rpm) diga que es de `arx` (copiado a mano no lo es: Rocky 9)
    from arx.modules import provenance
    try:
        return provenance.package_of(PACKAGED_PYZ) == "arx"
    except Exception:  # noqa: BLE001 - sin respuesta de la base, se intenta como siempre
        return True


def _tamper(detail: str, key: str) -> dict:
    return {"sev": "crit", "kind": "self_tamper", "detail": detail,
            "why": tr("someone changed Arx itself: it may be an attempt to blind it"), "fp_key": f"self_tamper|{key}"}


NOTIFY_BUDGET_S = 45


def _down_cfg() -> dict | None:
    """Con qué configuración sale el aviso de la caída. None: la que está en vigor. Con el gate también parado no hay nada
    avalado, y lo en vigor no trae destinos: entonces, solo los que dice config.json (selfprotect.held_notice_cfg), como
    en el aviso del guardián. El texto es fijo: el servidor y el estado de la unidad."""
    from arx.modules import selfprotect
    config.load_config()
    return selfprotect.held_notice_cfg(config.load_config_disk()) if selfprotect.held_back() else None


def _notify_and_record(event: str, text: str, notify_send=None, keep: bool = False, cfg: dict | None = None) -> dict:
    """Conserva el resultado por canal sin sustituir el incidente crítico que motivó el aviso.

    «ok» acredita que el canal aceptó el envío local, no que una persona lo haya leído. El presupuesto
    deja margen para escribir todos los resultados; response.record redacta también valores anidados. `keep`: lo que no
    sale por la red queda guardado (notify.send).
    """
    from arx import notify
    from arx.modules import response
    try:
        results = notify_send(text) if notify_send is not None else \
            notify.send(text, budget_s=NOTIFY_BUDGET_S, **({"keep": True} if keep else {}),
                        **({"cfg": cfg} if cfg is not None else {}))
    except Exception as e:  # avisar nunca puede impedir registrar el incidente ni romper ExecStopPost
        results = {"notifier": f"error: {e}"}
    if not isinstance(results, dict):
        results = {"notifier": "error: notifier returned no per-channel result"}
    response.record({"kind": "notify_result", "sev": "info", "event": event, "results": results})
    return results


def _restart_status() -> dict:
    """Estado real de arx.service al entrar en OnFailure; ninguna ausencia de datos se inventa."""
    unknown = {"restart_state": "unknown", "active_state": None, "sub_state": None,
               "result": None, "restarts": None}
    try:
        r = runcmd.run(["systemctl", "show", "arx.service", "--no-pager",
                            "--property=ActiveState,SubState,Result,NRestarts,Restart"],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return unknown
    if r.returncode != 0:
        return unknown
    values = dict(line.split("=", 1) for line in textlines(r.stdout) if "=" in line)
    active, sub, result = (values.get(k) or None for k in ("ActiveState", "SubState", "Result"))
    try:
        restarts = int(values["NRestarts"])
    except (KeyError, TypeError, ValueError):
        restarts = None
    if active == "active":  # un Result anterior no puede convertir una recuperación en caída terminal
        state = "recovered"
    elif sub == "auto-restart" or active == "activating":
        state = "scheduled"
    elif result == "start-limit-hit" or (active == "failed" and values.get("Restart") == "always"):
        # systemd 255 (medido en Ubuntu 24.04): al agotar el límite en reinicios automáticos queda failed y
        # Result conserva el motivo original; start-limit-hit solo aparece si se rechaza un arranque manual.
        # Con Restart=always, quedarse en failed tras un fallo solo ocurre cuando systemd deja de reintentar.
        state = "exhausted"
    elif active == "failed" or sub == "failed":
        state = "failed"
    else:
        state = "unknown"
    return {"restart_state": state, "active_state": active, "sub_state": sub,
            "result": result, "restarts": restarts}


def _down_detail(status: dict) -> str:
    state, result = status["restart_state"], status.get("result") or "unknown"
    n = status.get("restarts") if status.get("restarts") is not None else "?"
    if state == "scheduled":
        return tr("systemd restart {n} is scheduled in 10 seconds after {result}; arx-revive.timer retries "
                  "every 15 minutes only while Arx remains failed", n=n, result=result)
    if state == "recovered":
        return tr("Arx has already recovered after {result}; systemd reports it active", result=result)
    if state == "exhausted":
        return tr("Arx is down: the systemd restart limit is exhausted after {n} restarts ({result}); "
                  "arx-revive.timer will retry every 15 minutes", n=n, result=result)
    if state == "failed":
        return tr("Arx remains failed without evidence that the restart limit was exhausted ({result}); "
                  "arx-revive.timer will retry every 15 minutes", result=result)
    return tr("Arx failed, but its systemd restart state is unknown; check: systemctl status arx && "
              "journalctl -u arx")


DOWN_KEY_WAIT_S = 15.0      # lo que el aviso de la caída espera a que el gate le dé el token, antes de guardarlo
DOWN_RUN_S = 70.0           # lo que sigue pidiéndolo después (la unidad tiene 90 s)
DOWN_SEND_S = 25.0          # lo que se deja libre para enviarlo cuando llegue
DOWN_AGAIN = 75             # el aviso sigue guardado: la unidad se repite (Restart=on-failure)
DOWN_MAX_S = 1800.0         # lo que la unidad se repite por una misma caída; después, el aviso guardado sale con el guardián
DOWN_GAP_S = 300.0          # entre una repetición y la siguiente no pasa más: una marca sin acabar y más vieja no es de esta
DOWN_TOLD = "down-told.json"


def _down_incident() -> str | None:
    """Qué caída de arx.service es esta (el arranque del sistema y cuándo acabó su proceso); None si systemd no lo dice."""
    from arx.modules import selfprotect
    try:
        r = runcmd.run(["systemctl", "show", "arx.service", "--no-pager",
                        "--property=InvocationID,ExecMainExitTimestampMonotonic"],
                       capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    values = dict(line.split("=", 1) for line in textlines(r.stdout) if "=" in line) if r.returncode == 0 else {}
    at = values.get("ExecMainExitTimestampMonotonic")
    return f"{selfprotect._boot_id()}:{values.get('InvocationID')}:{at}" if at and at != "0" else None


def _down_told_path() -> Path | None:
    d = config.run_dir()
    return None if d is None else d / DOWN_TOLD


def _down_round() -> dict:
    """La caída que la unidad ya contó en este arranque del sistema: {id, at (monotónico), kept (el aviso quedó en el
    disco), done (la unidad acabó con ella)}; vacío si no hay ninguna."""
    from arx.modules import selfprotect
    path = _down_told_path()
    d = config.read_json(path, {}) if path is not None else {}
    at = d.get("at") if isinstance(d, dict) else None
    ok = isinstance(at, (int, float)) and not isinstance(at, bool) and 0 <= at <= time.monotonic() and \
        isinstance(d.get("id"), str) and d.get("boot") == selfprotect._boot_id()
    return d if ok and (d.get("done") or time.monotonic() - at < DOWN_MAX_S + DOWN_GAP_S) else {}


def _unknown_down() -> str:
    """Una caída de la que systemd no dice cuál es: el arranque del sistema y «?»."""
    from arx.modules import selfprotect
    return f"{selfprotect._boot_id()}:?"


def _same_down(a: str, b: str) -> bool:
    """¿La misma caída? Con una que systemd no supo decir cuál era, dentro de las repeticiones, se cuenta como la misma."""
    return a == b or _unknown_down() in (a, b)


def _mark_down(d: dict) -> None:
    path = _down_told_path()
    if path is None:
        return
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        config.write_json(path, d)
    except Exception as _err:  # noqa: BLE001 - sin la marca se vuelve a decir; nunca se deja de decir
        vitals.swallowed("service._mark_down", _err)


def _down_over(status: dict) -> bool:
    """¿Ya no hay caída que contar? El guardián volvió (él envía lo guardado), o alguien lo paró a propósito: tras una
    caída, arx.service queda «failed» o esperando su reinicio, nunca «inactive»."""
    return status["restart_state"] == "recovered" or status.get("active_state") == "inactive"


def _down_deliver(began: float, incident: str) -> int:
    """El aviso de la caída quedó guardado porque ahora no puede salir (el gate no da el token, o falla la red): se
    intenta mientras quepa en el plazo de la unidad, y si no sale, la unidad se repite. Con el guardián otra vez en
    marcha, o parado a propósito, la unidad acaba y lo guardado lo envía el guardián."""
    from arx import notify
    from arx.modules import destkeys, response
    while True:
        if _down_over(_restart_status()):
            return 0
        if not notify.waiting_count():      # ya salió; si arx.service volvió a caer entretanto, eso también se dice
            return 0 if _same_down(_down_incident() or incident, incident) else DOWN_AGAIN
        if "telegram" not in notify.channels(_down_cfg()):
            return 0
        left = DOWN_RUN_S - (time.monotonic() - began)
        if left < DOWN_SEND_S:
            return DOWN_AGAIN
        destkeys.wait_for([notify.BOT_TOKEN], left - DOWN_SEND_S)
        if _down_over(_restart_status()):
            return 0
        if notify.flush_waiting(_down_cfg(), budget_s=max(1.0, DOWN_RUN_S - (time.monotonic() - began))):
            response.record({"kind": "notify_result", "sev": "info", "event": "self_down", "results": {"telegram": "ok"}})
            continue
        time.sleep(2)


def down(notify_send=None) -> int:
    """OnFailure: registra si el reinicio está programado, recuperado, agotado o indeterminado, y avisa. Si el aviso queda
    guardado, no acaba con 0 hasta que sale, el guardián vuelve o se para a propósito (_down_deliver), o pasan
    DOWN_MAX_S desde que se contó esa caída."""
    if notify_send is not None:
        return _down(notify_send, None, {})
    incident, told = _down_incident() or _unknown_down(), _down_round()
    rc = _down(None, incident, told)
    if rc == 0 and (told := _down_round()) and not told.get("done"):
        _mark_down({**told, "done": True})
    return rc


def _down(notify_send, incident: str | None, told: dict) -> int:
    import socket

    from arx import notify
    from arx.modules import destkeys, response, selfprotect
    began, at = time.monotonic(), None
    if told and told.get("done"):       # esa ya acabó: solo vale para no contarla otra vez
        if told["id"] == incident != _unknown_down():
            return 0
    elif told:                          # la unidad se está repitiendo
        if _restart_status().get("active_state") == "inactive":
            return 0
        if _same_down(told["id"], incident):
            if began - told["at"] >= DOWN_MAX_S:
                return 0
            at = told["at"]
            if told.get("kept"):
                return _down_deliver(began, incident)
    status = _restart_status()
    detail = _down_detail(status)
    response.record({"kind": "self_down", "sev": "crit", "detail": detail,
                     "restart_state": status["restart_state"], "active_state": status["active_state"],
                     "sub_state": status["sub_state"], "systemd_result": status["result"],
                     "restarts": status["restarts"]})
    if notify_send is None:
        destkeys.wait_for([notify.BOT_TOKEN], DOWN_KEY_WAIT_S)
    results = _notify_and_record("self_down", tr("🛑 Arx failure on {host}: {detail}",
                                                host=socket.gethostname(), detail=detail), notify_send,
                                 keep=notify_send is None, cfg=_down_cfg() if notify_send is None else None)
    if notify_send is not None or (results or {}).get("telegram") != notify.WAITING:
        return 0
    _mark_down({"id": incident, "boot": selfprotect._boot_id(), "at": began if at is None else at,
                "kept": notify.waiting_saved()})
    return _down_deliver(began, incident)


def _restart_job() -> bool:
    """¿La parada en curso es parte de un `systemctl restart` (el trabajo de arx.service es de tipo restart)?"""
    try:
        out = runcmd.run(["systemctl", "list-jobs", "--no-legend", "--plain", "arx.service"],
                             capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    for line in textlines(out):
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "arx.service" and "restart" in parts[2]:
            return True
    return False


def _final_beat(why: str) -> None:
    """W8: el último latido a los testigos, con el motivo (y lo que quede del registro). Nunca impide lo demás."""
    try:
        from arx.modules import witness
        if witness.enabled():
            witness.final(why)
    except Exception:
        pass


STOP_FOR_SHUTDOWN = "stopped-for-shutdown.json"
SHUTDOWN_CHECK_S = 600


def _stop_mark() -> Path | None:
    d = config.run_dir()
    return None if d is None else d / STOP_FOR_SHUTDOWN


def _soft_reboots():
    from arx import sdbus
    return sdbus.soft_reboots()


def _mark_shutdown_stop(why: str) -> None:
    """ExecStopPost con el sistema parándose: la marca en /run (este arranque y su cuenta de soft-reboots) y la
    comprobación de dentro de 10 min (shutdown_stop_check), en un temporizador sin dependencias por defecto: ni lo para
    el apagado ni, si se cancela, arrastra nada al arrancar."""
    from arx.modules import selfprotect
    path = _stop_mark()
    if path is None:
        return
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        config.write_json(path, {"boot": selfprotect._boot_id(), "soft": _soft_reboots(), "at": time.time(),
                                 "why": why})
    except Exception as _err:  # noqa: BLE001 - la parada sigue aunque esto falle
        from arx.modules import vitals
        vitals.swallowed("service._mark_shutdown_stop", _err)
        return
    _schedule_shutdown_check()


def _schedule_shutdown_check(after_s: int = SHUTDOWN_CHECK_S) -> bool:
    runner = runcmd.tool("systemd-run")   # el del sistema, no el primero del PATH del servicio
    if not runner:
        return False
    try:
        r = runcmd.run([runner, "--system", "--quiet", "--collect", f"--on-active={int(after_s)}s",
                        "--timer-property=DefaultDependencies=no", "--property=DefaultDependencies=no",
                        *arx_command(), "service", "shutdown-check"],
                       capture_output=True, text=True, timeout=10)
        return getattr(r, "returncode", None) == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


LAST_STOP_TAIL = 8 * 1024 * 1024   # del registro de incidentes, lo último que se lee buscando la última parada


def _last_stop_record(strict: bool = False, stop: str | None = None) -> dict | None:
    """La última parada de Arx anotada (self_stopped) en el registro encadenado de incidentes, leído desde el final; con
    `stop`, la última de esas.
    None si no hay ninguna en lo último del registro. Con `strict`, un registro que no se pudo leer es logchain.Unread."""
    from arx.modules import logchain, response
    try:
        with open(response._incidents_path(), "rb") as f:
            size = f.seek(0, os.SEEK_END)
            start = max(0, size - LAST_STOP_TAIL)
            f.seek(start)
            data = f.read()
    except OSError as e:
        if strict and not logchain.not_there(e):
            raise logchain.Unread(e.errno, "log") from e
        return None
    lines = data.split(b"\n")
    if start:
        lines = lines[1:]               # la primera, a medias
    for raw in reversed(lines):
        if b'"self_stopped"' not in raw:
            continue
        try:
            got = json.loads(raw)
        except ValueError:
            continue
        if isinstance(got, dict) and got.get("kind") == "self_stopped" and stop in (None, got.get("stop")):
            return got
    return None


def _epoch(at) -> float | None:
    try:
        return float(at) if isinstance(at, (int, float)) else \
            datetime.fromisoformat(str(at).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def _when(at) -> str:
    t = _epoch(at)
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).isoformat(timespec="minutes")


def _judged_key(a: dict) -> list:
    """Cómo queda un ancla de parada en el registro del aviso que la juzgó."""
    return [a.get("id"), a.get("aux"), bytes(a.get("digest") or b"").hex()[:16]]


def _said_already(last, soft, stops: list) -> bool:
    """¿Dice ya este apagado que no ocurrió el último aviso del registro (`last`): de este arranque y posterior a todas
    esas paradas (sus horas)? Una parada por apagado posterior al aviso es otra, y se dice."""
    from arx.modules import selfprotect
    if not isinstance(last, dict) or last.get("stop") != "shutdown_not_done" or last.get("boot") != selfprotect._boot_id():
        return False
    if isinstance(last.get("soft"), int) and soft is not None and last["soft"] != soft:
        return False
    at = _epoch(last.get("at"))
    return at is not None and all(t is not None and t <= at + 1 for t in map(_epoch, stops))


STOP_LOG_UNREAD = "stop-log-unread.json"


def _say_log_unread(soft) -> None:
    """El registro de incidentes no se puede leer y no hay marca en /run: no se sabe si Arx se paró por un apagado que no
    ocurrió. En el diario, una vez por arranque (y soft-reboot): cada vuelta puede ser otro proceso, lo recuerda /run."""
    from arx.modules import response, selfprotect
    d = config.run_dir()
    path = None if d is None else d / STOP_LOG_UNREAD
    now = {"boot": selfprotect._boot_id(), "soft": soft}
    if path is not None:
        if config.read_json(path, {}) == now:
            return
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            config.write_json(path, now)
        except Exception as _err:  # noqa: BLE001 - sin poder recordarlo, se dice igual
            from arx.modules import vitals
            vitals.swallowed("service._say_log_unread", _err)
    print(tr("⚠ {path} cannot be read: Arx cannot tell whether it stopped for a system shutdown that did not happen; it "
             "keeps trying", path=response._incidents_path()), flush=True)


def shutdown_stop_check(at_start: bool = False, notify_send=None, wait_s: float = 0) -> int:
    """Arx se paró con el sistema parándose: la marca de _mark_shutdown_stop o, en el registro encadenado, la última
    parada de Arx, que fue «por apagado» y lleva su arranque. Si el arranque es el mismo (el mismo boot_id y la misma
    cuenta de soft-reboots) y el sistema ya no se está parando, ese apagado no ocurrió: crítico, con aviso (que queda
    como la última parada: se dice una vez). Lo mira el guardián al arrancar y cuando acaba el apagado que encontró
    (`at_start`: espera hasta `wait_s` a que el sistema salga de «stopping») y el temporizador de 10 min (Arx aún
    parado, o vuelto durante el apagado); con el sistema aún parándose, el temporizador se vuelve a poner. 1 si avisó.

    Si el registro ya lo dice (_said_already), no se repite: solo se juzgan las anclas que aquel aviso no pudo juzgar y
    se vuelve a pedir al gate que las dé por vistas. Con el registro sin poder leerse, de un ancla no se dice nada: se
    mira otra vez con el temporizador, y sin marca se dice una vez en el diario (_say_log_unread)."""
    import socket
    from arx import sdbus
    from arx.modules import logchain, response, selfprotect
    path = _stop_mark()
    mark = config.read_json(path, {}) if path is not None else None
    soft = _soft_reboots()
    anchor = _stop_anchor_now(soft)
    unread = False
    try:
        last = _last_stop_record(strict=True)
    except logchain.Unread:
        last, unread = None, True
    if not isinstance(mark, dict) or not mark:
        if unread:                         # sin marca, lo diría el registro: con él delante
            _say_log_unread(soft)
            _schedule_shutdown_check()
            return 0
        mark = last if isinstance(last, dict) and last.get("stop") == "shutdown" and last.get("boot") else None
        if mark is None and anchor is not None:   # sin marca ni línea: lo que guardó el gate en el núcleo
            mark = {"boot": selfprotect._boot_id(), "soft": anchor["aux"], "at": anchor["at"]}
        if mark is None:
            return 0

    def other_boot(m) -> bool:
        return m.get("boot") != selfprotect._boot_id() or \
            (isinstance(m.get("soft"), int) and soft is not None and m["soft"] != soft)
    if other_boot(mark) and anchor is not None:   # la marca es de otro; el ancla del gate, de este arranque
        mark = {"boot": selfprotect._boot_id(), "soft": anchor["aux"], "at": anchor["at"]}
    if other_boot(mark):
        _drop(path)                        # el apagado (o el soft-reboot) ocurrió
        return 0
    state = sdbus.manager_property("SystemState")
    end = time.monotonic() + max(0.0, float(wait_s))
    while at_start and state not in ("running", "degraded") and time.monotonic() < end:
        time.sleep(5)
        state = sdbus.manager_property("SystemState")
    if state not in ("running", "degraded"):
        if not at_start and state in ("stopping", "starting", "initializing", "maintenance", None):
            _schedule_shutdown_check()     # aún no se sabe: otra vez dentro de 10 min
        return 0
    said_last = last
    if isinstance(last, dict) and last.get("stop") != "shutdown_not_done":
        try:                               # después del aviso pudo haber otra parada, que no fue por un apagado
            said_last = _last_stop_record(strict=True, stop="shutdown_not_done")
        except logchain.Unread:
            said_last = None
    _drop(path)
    anchors = list((anchor or {}).get("all") or [])
    if any(a.get("unread") for a in anchors):
        _schedule_shutdown_check()         # esas se juzgan cuando se pueda leer el registro
        anchors = [a for a in anchors if not a.get("unread")]
    if _said_already(said_last, soft, [mark.get("at"), *(a.get("at") for a in anchors)]):
        judged = said_last.get("anchors") if isinstance(said_last.get("anchors"), list) else None
        said = 0 if judged is None else _say_lost_stops([a for a in anchors if _judged_key(a) not in judged])
        _anchors_seen(anchors)
        return 1 if said else 0
    when = _when(mark.get("at"))
    active = (sdbus.show("arx.service", ("ActiveState",)) or {}).get("ActiveState")
    if at_start or active in ("active", "activating", "reloading"):
        detail = tr("Arx stopped at {when} UTC for a system shutdown that did not happen (the shutdown was cancelled); "
                    "it is running again", when=when)
    else:
        detail = tr("Arx stopped at {when} UTC for a system shutdown that did not happen (the shutdown was cancelled), "
                    "and it is still stopped while the system runs", when=when)
    response.record({"kind": "self_stopped", "sev": "crit", "detail": detail, "stop": "shutdown_not_done",
                     "boot": mark.get("boot"), "soft": soft, "anchors": [_judged_key(a) for a in anchors]})
    _say_lost_stops(anchors)
    _notify_and_record("self_stopped", tr("⚠ {detail} on {host}. If it wasn't you, someone may have used a shutdown "
                                          "to stop it.", detail=detail, host=socket.gethostname()), notify_send)
    _anchors_seen(anchors)
    return 1


def _say_lost_stops(anchors: list[dict]) -> int:
    """Las paradas que el gate ancló y cuya línea ya no está en el registro, o no es esa. Cuántas dijo."""
    from arx.modules import response
    n = 0
    for a in anchors:
        if a["line"] or a.get("removed"):
            continue                       # sigue en el registro, o la quitó la retención (y lo dejó dicho y sellado)
        if a.get("found"):
            said = tr("line {n} of the incident log, Arx's stop at {when} UTC, is not the one Arx's gate noted in the "
                      "kernel when Arx stopped: it changed while Arx was stopped", n=a["id"], when=_when(a.get("at")))
        else:
            said = tr("the incident log is missing line {n}, Arx's stop at {when} UTC, which Arx's gate noted in the "
                      "kernel when Arx stopped: it was removed while Arx was stopped", n=a["id"],
                      when=_when(a.get("at")))
        response.record({"kind": "self_tamper", "sev": "crit", "detail": said, "seq": a["id"],
                         "why": tr("the log's own retention did not remove it (it would say so), so what the log says "
                                   "around that time cannot be relied on: check who had root while Arx was stopped, "
                                   "and compare the log with the copy of your witness if you have one")})
        n += 1
    return n


def _anchors_seen(anchors: list[dict]) -> None:
    from arx.modules import selfprotect
    for a in anchors:
        try:
            selfprotect.ask_gate({"op": "stop_anchor_seen", "seq": a["id"], "aux": a["aux"],
                                  "digest": bytes(a.get("digest") or b"").hex()},
                                 timeout=3.0)
        except Exception as _err:  # noqa: BLE001
            from arx.modules import vitals
            vitals.swallowed("service._anchors_seen", _err)


def _stop_anchor_now(soft) -> dict | None:
    """La parada por apagado que el gate ancló en el núcleo en este arranque (con esta cuenta de soft-reboots) y que
    nadie ha dicho aún: {id, aux, at, digest, line, found, removed, unread, all} (`line`: su línea sigue en el registro
    con esa huella; `found`: hay una con su número; `removed`: no está porque la quitó la retención, que lo dejó dicho;
    `unread`: el registro no se pudo leer, no se sabe; `all`: todas las de ese tipo, por si discrepan). Solo las anclas
    de los conjuntos de Arx
    (selfprotect._arx_sets: sus programas por tag, gancho y mapas); un «ya vista», solo del conjunto que tiene ahora su
    gate o de uno donde el guardián está registrado (selfprotect.own_sets). None sin ninguna (o sin poder leerlas)."""
    from arx.modules import bpflsm, logchain, response, selfprotect
    try:
        anchors = bpflsm.anchor_entries()
        arx = {os.path.realpath(p) for p in selfprotect._arx_sets(bpflsm.secret_sets())} if anchors else set()
        own = selfprotect.own_sets() if anchors else set()
    except Exception:  # noqa: BLE001 - sin bpffs ni conjunto: sin ancla
        return None
    if not anchors or not arx:
        return None
    anchors = [a for a in anchors if os.path.realpath(str(a.get("set") or "")) in arx]
    # «ya vista» es de ESA parada (número, soft-reboots y huella): con la numeración vuelta a
    # empezar, otra parada con el mismo número no queda callada
    seen = {_anchor_key(a) for a in anchors if a["kind"] == bpflsm.ANCHOR_STOP_SEEN
            and os.path.realpath(str(a.get("set") or "")) in own}
    mine = [a for a in anchors if a["kind"] == bpflsm.ANCHOR_STOP_SHUTDOWN and _anchor_key(a) not in seen
            and (soft is None or a["aux"] == (int(soft) & 0xFFFFFFFF))]
    if not mine:
        return None
    boot = selfprotect._boot_id()
    every = []
    for a in sorted(mine, key=lambda x: x["at"]):
        try:
            line = selfprotect.incident_line(a["id"], everywhere=True, strict=True)
            removed = line is None and logchain.removed_by_rule(response._incidents_path(), a["id"], strict=True)
        except logchain.Unread:
            every.append({**a, "line": False, "found": False, "removed": False, "unread": True})
            continue
        every.append({**a, "line": bool(line) and selfprotect.stop_digest(line["head"], boot) == a["digest"],
                      "found": bool(line), "removed": removed, "unread": False})
    # si varias discrepan (otro número u otra huella), se dicen todas: ninguna gana por ser la más reciente
    distinct = {(a["id"], a["digest"]) for a in every}
    return {**every[-1], "all": every if len(distinct) > 1 else [every[-1]]}


def _anchor_key(a: dict) -> tuple:
    """La clave de un ancla de parada: número de su línea, cuenta de soft-reboots y huella."""
    d = a.get("digest")
    return a.get("id"), a.get("aux"), bytes(d) if isinstance(d, (bytes, bytearray)) else str(d or "")


ANCHOR_STOP_TRIES = 3
ANCHOR_STOP_S = 2.0           # y en total: va dentro de la salida del guardián
ANCHOR_STOP_NO = ("peer", "no_set", "bad", "line")     # el gate contestó que no, y contestaría lo mismo otra vez


def _anchor_stop(info) -> bool:
    """La línea de la parada por apagado, anclada por el gate hasta reiniciar: lo pide el guardián que se va (goodbye), o
    el ExecStopPost si se fue sin decirlo. Solo cuenta un «sí» del gate: sin respuesta (el socket ocupado un instante), o
    si ahora no pudo leer el registro o escribir el mapa, se reintenta; un «no» de ANCHOR_STOP_NO es definitivo. Todo
    dentro de ANCHOR_STOP_S, conteste o no el gate, y lo que quede sin anclar se dice en el diario con su motivo. True si
    quedó."""
    if not isinstance(info, dict) or "seq" not in info or not info.get("head"):
        return False
    from arx.modules import selfprotect
    got = {"ok": False, "why": "no answer"}
    end = time.monotonic() + ANCHOR_STOP_S

    def ask() -> None:
        for n in range(ANCHOR_STOP_TRIES):
            if n:
                time.sleep(0.3)
            left = end - time.monotonic()
            if left <= 0:
                return
            try:
                r = selfprotect.ask_gate({"op": "stop_anchor", "seq": info["seq"], "head": info["head"]}, timeout=left)
                if isinstance(r, dict):
                    got["ok"] = r.get("ok") is True
                    got["why"] = str(r.get("why") or "no")[:40]
                    if got["ok"] or got["why"] in ANCHOR_STOP_NO:
                        return
            except Exception as _err:  # noqa: BLE001 - la parada sigue
                from arx.modules import vitals
                vitals.swallowed("service._anchor_stop", _err)

    try:                                # ask_gate reintenta por dentro: el tope lo pone quien espera
        t = threading.Thread(target=ask, name="arx-anchor", daemon=True)
        t.start()
        t.join(ANCHOR_STOP_S)
    except RuntimeError as _err:        # sin poder abrir un hilo: se queda sin anclar, y se dice
        from arx.modules import vitals
        vitals.swallowed("service._anchor_stop", _err)
    if got["ok"]:
        return True
    print(tr("⚠ the gate did not anchor this stop of Arx in the kernel ({why}): the next start compares it only with "
             "the incident log", why=got["why"]), flush=True)
    return False


def _drop(path: Path | None) -> None:
    if path is None:
        return
    try:
        treeops.remove(path, missing_ok=False)
    except OSError:
        pass


LEAVE_JOIN_S = 3.0            # lo que la salida espera, al final, a que el relevo oiga el adiós


def _tell_relay(why: str):
    """0.1.3 (A04): el adiós al relevo, a la vez que el del testigo propio: sin red, ninguno retrasa al otro."""
    try:
        from arx.modules import extanchor, life
        life.LEAVING[0] = str(why)[:32]
        t = threading.Thread(target=extanchor.leave, args=(str(why)[:32],), name="arx-leave", daemon=True)
        t.start()
        return t
    except Exception as err:  # noqa: BLE001 - irse no depende de esto
        from arx.modules import vitals
        vitals.swallowed("service._tell_relay", err)
        return None


def goodbye(why: str) -> None:
    """0.1.2: el guardián que se va (una salida aceptada, o su reinicio por memoria) dice él lo que antes decía su
    ExecStopPost, con el código que ya tiene cargado: el último latido, el registro y los avisos. Primero deja su marca
    (el ExecStopPost ya no anota una parada sin decir) y todo va dentro del tope de su salida (selfprotect.exit_now)."""
    try:
        os.makedirs(os.path.dirname(GOODBYE), exist_ok=True)
        config.write_file(GOODBYE, f"{str(why)[:32]}\n")
    except OSError as _err:
        from arx.modules import vitals
        vitals.counted("service.goodbye", _err)
    told = _tell_relay(why)
    try:
        if why == "memory":
            _final_beat("memory")   # lo demás ya lo registró y avisó el guardián (guard._memory_restart)
            _log_confirmed()
        else:
            stopped(in_guardian=True, left=why)
    finally:
        if told is not None:        # el adiós al relevo se espera también si algo de lo anterior falló
            told.join(LEAVE_JOIN_S)


def _why_it_left(left: str) -> str:
    """Por qué se fue el guardián (el motivo de StopPolicy), en palabras."""
    return {"unlocked": tr("while the window an account opened was open (arx protect unlock)"),
            "off": tr("self-protection is off (arx protect off)"),
            "package": tr("for a transaction of the Arx package"),
            "shutdown": tr("systemd is stopping the system")}.get(left, str(left)[:40])


def _off_by_an_account() -> bool:
    """¿Apagó la autoprotección una cuenta, según el gate que Arx reconoce? Un ajuste que solo dice el disco, o un gate
    que no contesta, no: la parada queda crítica."""
    from arx.modules import selfprotect
    try:
        st = selfprotect.gate_status()
        return isinstance(st, dict) and st.get("off_vouched") is True and bool(selfprotect.gate_trusted(st))
    except Exception:  # noqa: BLE001 - la parada se dice igual, en crítico
        return False


def report_unsaid() -> dict | None:
    """Al arrancar el guardián: una parada que el anterior no dijo (murió, o lo mataron) y que su ExecStopPost dejó
    anotada, en crítico, con lo que systemd contó de ella. None si no hubo."""
    try:
        with open(UNSAID, "rb") as f:
            raw = f.read(256)
        os.unlink(UNSAID)
    except OSError:
        return None
    parts = [p for p in raw.decode("ascii", "replace").split() if p][:3]
    safe = [p if (p.isascii() and p.replace("-", "").isalnum() and len(p) <= 24) else "?" for p in parts]
    result, code, status = (safe + ["?", "?", "?"])[:3]
    from arx.modules import response
    rec = {"kind": "self_stopped", "sev": "crit", "result": result, "exit_code": code, "exit_status": status,
           "detail": tr("Arx's guardian stopped before without saying why (systemd: {result}, {code} {status}): it died "
                        "or was killed", result=result, code=code, status=status),
           "fp_key": f"self_stopped|unsaid|{result}|{code}|{status}"}
    response.record(rec)
    return rec


def _log_confirmed() -> None:
    """0.1.3 (fsseal): lo último de la parada: quien guarda las llaves del registro anota que sus líneas están escritas."""
    from arx.modules import logchain
    try:
        logchain.confirm()
    except Exception as _err:  # noqa: BLE001 - la parada sigue; lo confirma la línea siguiente
        from arx.modules import vitals
        vitals.counted("service.log_confirmed", _err)


def stopped(env=None, notify_send=None, in_guardian: bool = False, left: str | None = None) -> int:
    """ExecStopPost: Arx se ha parado. Fuera de su desinstalación o de un apagado, se avisa fuera del host."""
    try:
        return _stopped(env, notify_send, in_guardian, left)
    finally:
        _log_confirmed()


def _stopped(env, notify_send, in_guardian: bool, left: str | None) -> int:
    import socket
    env = os.environ if env is None else env
    try:   # 0.1.2 · lim-red (revisión, ronda 2): lo que una prueba de Landlock cortada dejó en la auditoría del núcleo
        from arx.modules import auditnl, landlock
        auditnl.remove_key(landlock.TRIAL_KEY)
        auditnl.restore_held()
    except Exception:  # noqa: BLE001 - la parada sigue aunque esto falle
        pass
    try:  # Prometheus: el último fichero diría arx_up 1 mientras Arx está parado
        from arx.export import prom
        prom.mark_down()
    except Exception:  # noqa: BLE001 - la parada sigue aunque esto falle
        pass
    try:
        planned = time.time() - os.stat(PLANNED_STOP).st_mtime < PLANNED_STOP_S
        os.unlink(PLANNED_STOP)
    except OSError:
        planned = False
    if planned:  # una marca vieja no se traga una parada de verdad
        # la deja la desinstalación o una actualización del paquete (que además deja su marca y vuelve a arrancarlo)
        _final_beat("upgrade" if os.path.exists(UPGRADE_MARK) else "uninstall")
        return 0
    # el reinicio por memoria que el propio guardián ya registró y avisó (desde el guardián lo dice él: goodbye)
    memory, bad_mark = (False, None) if in_guardian else _memory_restart(env)
    if memory:
        _final_beat("memory")
        return 0
    if memory is None:
        # todo cuadra menos la confirmación del gate (parado, sin instalar, no contesta): baja de tono, no se calla
        from arx.modules import response
        response.record({"kind": "self_restarted", "sev": "med",
                         "detail": tr("Arx restarted, by its own account because of its memory, but its gate could not "
                                      "confirm it: it is coming back")})
        _final_beat("memory")
        return 0
    from arx.modules import response, witness
    pause = witness.pause_info()
    if pause:
        # La pausa que declaraste (`arx witness pause`, con tu palabra): el testigo ya te la anunció. El aviso de aquí
        # baja de tono pero NO se calla: un fichero de pausa lo puede escribir cualquiera que ya sea root.
        import socket
        until = datetime.fromtimestamp(pause["until"], timezone.utc).isoformat(timespec="minutes")
        response.record({"kind": "self_stopped", "sev": "med",
                         "detail": tr("Arx stopped during the declared pause ({why}) until {until} UTC",
                                      why=pause["reason"] or "—", until=until)})
        _final_beat("pause")
        _notify_and_record("self_stopped", tr("⏸ Arx stopped on {host} during the declared pause ({why}) until "
                                              "{until} UTC. If you didn't declare it, someone with root may be "
                                              "blinding it.", host=socket.gethostname(), why=pause["reason"] or "—",
                                              until=until), notify_send)
        return 0
    if _restart_job():
        # systemctl restart (needrestart tras actualizar Python o una librería, o un administrador): Arx vuelve en
        # segundos. u24, 2026-12-03: unattended-upgrades subió python3.12 y needrestart reinició Arx dos veces; cada
        # una salía como crítica «Arx se detuvo» y se enviaba. Una parada de verdad (systemctl stop, kill) sigue crítica.
        response.record({"kind": "self_restarted", "sev": "med",
                         "detail": tr("Arx was restarted by systemd (systemctl restart, e.g. needrestart after an "
                                      "update): it is coming back")})
        _final_beat("restart")
        return 0
    try:
        state = runcmd.run(["systemctl", "is-system-running"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        state = ""
    if left:   # lo dice el propio guardián al irse: systemd no le da a él el resultado del servicio
        why = _why_it_left(left)
    else:
        why = f"{env.get('SERVICE_RESULT', '?')} ({env.get('EXIT_CODE', '?')} {env.get('EXIT_STATUS', '')})".strip()
    if bad_mark:   # una marca de reinicio por memoria que no cuadra: ya es una señal de manipulación
        why += " · " + tr("with a memory-restart mark that does not match ({why})", why=bad_mark)
    if state == "stopping":  # un apagado (o un reinicio): se anota, y el testigo sabe que es un apagado
        # «stopping» es también un apagado pedido que aún se puede cancelar: si el sistema sigue en marcha después, se
        # dice (shutdown_stop_check: al volver el guardián, o a los 10 min si no ha vuelto)
        from arx.modules import selfprotect
        info = response.record({"kind": "self_stopped", "sev": "crit" if bad_mark else "low",
                                "detail": tr("Arx stopped: {why}", why=why) if bad_mark else
                                tr("Arx stopped for a system shutdown: {why}", why=why),
                                "stop": "shutdown", "boot": selfprotect._boot_id(), "soft": _soft_reboots()})
        _mark_shutdown_stop(why)
        _anchor_stop(info)            # ANCHOR_STOP_S como mucho
        _final_beat("shutdown")       # lo último: espera a la red, testigo a testigo
        return 0
    # la parada que una cuenta permitió (su ventana, o la autoprotección que apagó), comprobada con el gate por el propio
    # guardián antes de irse: se anota y se avisa igual, pero no es la crítica de una parada que nadie permitió
    allowed = left == "unlocked" or (left == "off" and _off_by_an_account())
    response.record({"kind": "self_stopped", "sev": "med" if allowed else "crit",
                     "detail": tr("Arx stopped: {why}", why=why)})
    _final_beat(why)  # antes del aviso: el testigo avisa por su lado aunque aquí falle la red hacia tus canales
    _notify_and_record("self_stopped",
                       tr("⚠ Arx stopped on {host}: {why}. If it wasn't you, someone may be trying "
                          "to blind it.", host=socket.gethostname(), why=why), notify_send)
    return 0


def own_dropins_now() -> dict[str, str]:
    """{ruta: sha256} de los drop-ins de las unidades de Arx (también los del gate, sellado aparte) que dicen
    exactamente lo que escribe Arx (la autoprotección, los topes que aceptó una cuenta): son de Arx por su contenido, no
    por cómo se llaman. Uno con otra cosa dentro no está aquí."""
    return own_dropins_scan()[0]


def own_dropins_scan() -> tuple[dict[str, str], list[str]]:
    """(lo de own_dropins_now, los que ahora no se pueden juzgar: uno de topes con el gate sin contestar ni nada
    recordado de lo que aceptó una cuenta). Se juzgan los mismos bytes que se cuentan: una sola lectura."""
    import glob
    import hashlib

    from arx.modules import gate
    own, unjudged = {}, []
    for d in (*DROPIN_DIRS, gate.UNIT_PATH + ".d"):
        for path in glob.glob(f"{d}/*.conf"):
            try:
                with open(path, "rb") as f:
                    raw = f.read(1 << 16)
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            got = own_dropin_text(path, text)
            if got is True:
                own[path] = hashlib.sha256(raw).hexdigest()
            elif got is None:
                unjudged.append(path)
    return own, unjudged


def own_links(sealed: dict) -> dict[str, str]:
    """{enlace: «link:destino»} de los que habilitan las unidades de Arx de `sealed`, también las selladas aparte (arx-gate, el
    temporizador de `learn --auto`)."""
    import glob

    from arx.modules import integrity
    out = {}
    names = {os.path.basename(p): p for p in (*_units(), *sealed) if os.path.basename(p).startswith("arx")}
    for d in integrity._SYSTEMD_DIRS:
        for link in glob.glob(f"{d}/*.wants/*") + glob.glob(f"{d}/*.requires/*"):
            target = names.get(os.path.basename(link))
            try:
                if target and os.readlink(link) == target and target in sealed:
                    out[link] = "link:" + target
            except OSError:
                continue
    return out


def own_dropin_text(path: str, text: str, unknown_plausible: bool = False) -> bool | None:
    """¿Ese texto (leído una vez) es lo que escribe Arx en ese drop-in? Los topes: lo que aceptó una cuenta; sin
    saberlo (el gate sin contestar ni nada recordado), None, o con `unknown_plausible` si tiene la forma exacta de Arx
    y vale para la unidad (lo que hace self_check)."""
    from arx.modules import selfprotect
    if os.path.basename(path) == selfprotect.LIMITS_DROPIN_NAME:
        unit = os.path.basename(os.path.dirname(path))[:-2]
        accepted = selfprotect.accepted_limits(selfprotect.gate_status())
        if accepted is None:   # F1-b: sin respuesta del gate ni nada recordado
            if not unknown_plausible:
                return None
            return selfprotect.plausible_limits(unit, path, text=text) is not None
        props = accepted.get(unit)
        return bool(props) and text == selfprotect.limits_text(props)
    own = selfprotect.dropins()
    return path in own and text == own[path]


def _own_dropin(path: str) -> bool:
    """B4: el drop-in de la autoprotección es de Arx si dice exactamente lo que escribe Arx (solo niega la parada
    manual); con cualquier otra cosa dentro, es de otro. Los topes, los que aceptó una cuenta (arx protect limits);
    sin saberlo, los que tienen la forma de Arx (F1-b: se juzgan de verdad cuando conteste el gate)."""
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return False
    return bool(own_dropin_text(path, text, unknown_plausible=True))


UNINSTALL_PROTECTED = 3
UNINSTALL_STILL_RUNNING = 4   # 0.1.2: el guardián (o el vigía del DNS) negó la parada y sigue: no se quitó nada


def needs_account() -> bool:
    """¿Pide una cuenta volver a escribir las unidades instaladas? Sí, salvo desde el paquete: ahí lo decide el gate."""
    from arx.modules import upgrade_permit
    return _is_root() and os.path.exists(UNIT_PATH) and not _in_package_script() \
        and upgrade_permit.asking_manager(os.getpid()) is None


def _own_to_take() -> list[str]:
    """Lo apuntado como de Arx que la retirada quita con el gate ya parado: su regla de auditd y los drop-ins de
    vigilancia y de confinamiento. Lo que se queda en el servidor (endurecimiento, sshd, GRUB) sigue apuntado."""
    from arx.modules import integrity, profile, sensors
    from arx.modules.response import confinement
    names = (profile.DROPIN, confinement._CONFINE_DROPIN, confinement._NFTSET_DROPIN)
    return [p for p in integrity.own_artifacts() if p == str(sensors.ARX_AUDIT_RULES) or os.path.basename(p) in names]


def _taken(path, left: list[str], rmdir: bool = False) -> None:
    """Quita algo de Arx; si no se pudo, a la lista de lo que queda."""
    try:
        (treeops.rmdir if rmdir else treeops.remove)(path, missing_ok=True)
    except OSError as e:
        if e.errno != errno.ENOTEMPTY:   # un directorio con drop-ins de otros se queda
            left.append(f"{path} ({e.strerror or type(e).__name__})")


def _in_package_script() -> bool:
    """¿Lo lanza el script del paquete?"""
    from arx import hostns
    return hostns.from_package()


def _nothing_to_hold() -> bool:
    """¿Sin cuentas y con el guardián y el gate ya quitados? Entonces nadie puede abrir la ventana (la abre el gate) ni
    queda nada en marcha que proteger: el paquete se puede ir."""
    from arx.modules import gate, selfprotect, upgrade_permit
    return not upgrade_permit.governed() and not any(map(os.path.lexists, (UNIT_PATH, gate.UNIT_PATH))) \
        and all(map(selfprotect.unit_gone, ("arx.service", "arx-gate.service")))


def _gate_holds_removal() -> bool:
    try:
        from arx.modules import upgrade_permit
        ruled, p = upgrade_permit._gate_permit("remove", None)
        return bool(ruled and p)
    except Exception:  # noqa: BLE001 - sin poder preguntarlo, se para como siempre
        return False


def uninstall() -> int:
    from arx import stateseal
    with stateseal.removing():
        return _uninstall()


def _uninstall() -> int:
    if not (_systemd_available() and _is_root()):
        print(tr("Requires Linux + root with systemd. On the server:"))
        print(f"  sudo systemctl disable --now arx arx-gate arx-dnsearly arx-firewall arx-revive.timer && sudo rm -f "
              f"{' '.join(_units())} /etc/systemd/system/arx-gate.service {DNSEARLY_UNIT_PATH} && "
              f"sudo systemctl daemon-reload")
        return 0
    from arx.modules import selfprotect
    if selfprotect.settings(config.load_config())["enabled"] and not selfprotect.window_open() \
            and not _nothing_to_hold():
        # B4: quitar Arx también pide la palabra (el prerm del paquete aborta la desinstalación con esto)
        print(tr("Arx's self-protection is on: open it first with your word (arx protect unlock, or arx protect "
                 "off), then uninstall."))
        return UNINSTALL_PROTECTED
    selfprotect.remove_dropin()
    try:   # 0.1.2 · lim-red (revisión #7): ninguna regla de auditoría temporal de una prueba de Landlock interrumpida
        from arx.modules import auditnl, landlock
        auditnl.remove_key(landlock.TRIAL_KEY)
        auditnl.restore_held()
    except Exception:  # noqa: BLE001
        pass
    try:  # la parada que viene es la de su propia desinstalación: no es un ataque
        os.makedirs(os.path.dirname(PLANNED_STOP), exist_ok=True)
        Path(PLANNED_STOP).touch()
    except OSError:
        pass
    # 0.1.2: el vigía del DNS se va con el guardián, mientras el gate (que dice si la ventana está abierta) sigue
    systemctl("disable", "--now", "arx-revive.timer", "arx-txwatch.timer", "arx", "arx-firewall", "arx-dnsearly",
              check=False)
    systemctl("stop", "arx-down.service", check=False)      # un aviso que se repetía hasta salir
    # 0.1.2: el código de `systemctl` no dice si se fue (sale con 0 aunque el proceso negara la parada y siga): sin el
    # guardián de verdad parado, no se quita nada más y la autoprotección vuelve a quedar como estaba
    alive = [u for u in ("arx.service", "arx-dnsearly.service") if not selfprotect.unit_gone(u)]
    if alive:
        try:
            os.unlink(PLANNED_STOP)
        except OSError:
            pass
        for unit in ("arx-revive.timer", "arx-txwatch.timer", "arx", "arx-firewall", "arx-dnsearly"):   # cada una
            systemctl("enable", unit, check=False, capture_output=True)                 # a las demás
            if unit != "arx":
                systemctl("start", unit, check=False, capture_output=True)
        if selfprotect.settings(config.load_config())["enabled"]:
            selfprotect.write_dropin()
        print(tr("⚠ {units} did not stop (still running): nothing was removed. Open the window first:  sudo arx protect "
                 "unlock", units=", ".join(alive)))
        return UNINSTALL_STILL_RUNNING
    # y el gate, todavía en marcha, deja de recordarlo (si no, una instalación posterior sin vigía lo echaría en falta)
    left: list[str] = []      # lo de Arx que no se pudo quitar
    _taken(DNSEARLY_UNIT_PATH, left)
    _seal_extra([DNSEARLY_UNIT_PATH], add=False)
    selfprotect.ask_gate({"op": "forget_dns_watch"})
    # el proceso de permisos (W5): sin Arx nadie lo gestionaría, y retendría aperturas y execs por su cuenta. Salvo
    # que lo lance una persona con un permiso de retirada en el gate (lab de systemd, 0.1.2): el permiso vive en su
    # memoria, y sin él el `apt remove` que viene después se negaba (fallo cerrado). Sigue hasta el paquete, cuyo
    # prerm comprueba el permiso y lo para
    try:   # 0.1.2 (gatepin, revisión M5): el relevo de una actualización que siguiera esperando se va ANTES de parar el
        # gate (decide con la ventana o el permiso que el gate, o él mismo, comprueban), y lo que quede sin nadie
        selfprotect.release_relay()
    except Exception:  # noqa: BLE001
        pass
    keep_gate = _gate_holds_removal() and not _in_package_script()
    if keep_gate:
        print(tr("arx-gate keeps running until the package is removed: it holds the permit to remove Arx. Now:  sudo "
                 "apt remove arx  (or dnf remove arx)"))
    # lo que Arx apunta de sí mismo lo firma el gate: se olvida antes de pararlo, o quedaría como estaba. También lo que se
    # quita más abajo, ya sin gate
    from arx.modules import bpflsm, custodyboot, custodyready, gate, tpmlock
    left += custodyready.release_all()
    taken = _own_to_take()
    _seal_extra([*(() if keep_gate else (gate.UNIT_PATH,)), tpmlock.UNIT_PATH, custodyboot.UNIT_PATH, *taken], add=False)
    remove_auto_timer(left)   # el temporizador de learn --auto apuntaría cada hora a un programa que ya no está
    try:   # rc8: los cebos contra ransomware son de Arx: sin Arx no quedan ficheros ocultos en tus carpetas
        from arx.modules import ransomcanary
        n = ransomcanary.remove_all()
        if n:
            print(tr("✓ {n} ransomware bait file(s) removed from your data folders.", n=n))
        if left_out := len(ransomcanary.load()):
            print(tr("  {n} more in a disk or folder that is not here now: small hidden documents whose name starts with "
                     "«.!»; delete them when it comes back.", n=left_out))
    except Exception:  # noqa: BLE001
        pass
    if not keep_gate:
        systemctl("disable", "--now", "arx-gate", check=False)
        if not selfprotect.unit_gone("arx-gate.service"):
            # 0.1.2: el gate negó su parada y sigue: lo suyo (el conjunto, el linaje en bpffs) no se suelta bajo él
            print(tr("⚠ arx-gate did not stop (still running): what it holds stays; remove the package with the window "
                     "open:  sudo arx protect unlock"))
        else:
            try:   # y, ya sin gate, los conjuntos que quedaron sin nadie
                selfprotect.release_relay(wait=0.0)
            except Exception:  # noqa: BLE001
                pass
            try:   # revisión de L1 (#11): sin el gate, el linaje que dejó clavado en bpffs se suelta (y sus rastreadores)
                from arx.modules import kept
                pinned = kept.clear_pins()
                if pinned:
                    print(tr("⚠ still pinned in the kernel: {names}; a restart of the server clears it",
                             names=", ".join(pinned)))
            except Exception:  # noqa: BLE001
                pass
            try:   # y lo que dejó en /run de sus directorios: otra instalación en este arranque toma los suyos
                selfprotect.leave_places()
            except Exception:  # noqa: BLE001
                pass
    maintenance.stop_all()
    try:  # la marca vale solo para esta parada: si Arx ya estaba parado, no puede tragarse la siguiente
        os.unlink(PLANNED_STOP)
    except OSError:
        pass
    from arx.modules import profile, response
    profile.release_all()  # sin Arx, los drop-ins de vigilancia no tienen sentido
    released = response.release_all_confinements()
    if released:
        print(tr("  {n} confined service(s) or program(s) got their network back.", n=released))
    from arx.modules import sensors
    for p in taken:        # drop-ins apuntados que su estado ya no nombra, o que no se dejaron quitar
        if p != str(sensors.ARX_AUDIT_RULES):
            _taken(p, left)
            _taken(os.path.dirname(p), left, rmdir=True)
    if runcmd.tool("nft"):  # bloqueos, sets y reglas: sin Arx, nadie los gestionaría
        try:
            runcmd.run(["nft", "delete", "table", "inet", "arx"], capture_output=True, check=False, timeout=30)
        except subprocess.TimeoutExpired:
            print(tr("  nftables did not answer: remove Arx's table by hand with  sudo nft delete table inet arx"))
        except OSError as e:
            print(tr("  could not run nft ({e}): remove Arx's table by hand with  sudo nft delete table inet arx", e=e))
    systemctl("disable", "--now", tpmlock.UNIT, custodyboot.UNIT, check=False)       # las que corren antes que el gate
    for unit in (*_units(), *(() if keep_gate else (gate.UNIT_PATH,)), DNSEARLY_UNIT_PATH, tpmlock.UNIT_PATH,
                 custodyboot.UNIT_PATH):
        _taken(unit, left)
    for unit in selfprotect.LIMITS_UNITS.values():   # los topes que aceptó una cuenta (arx protect limits)
        _taken(selfprotect.dropin_limits(unit), left)
    # y los de sus slices, y el drop-in de su proxy: sin ellos, sus directorios vacíos tampoco quedan
    for path in (PROXY_DROPIN, *(os.path.join(f"{s}.d", selfprotect.LIMITS_DROPIN_NAME)
                                 for s in (SLICE_PATH, MAINTENANCE_SLICE_PATH))):
        _taken(path, left)
    for d in (*DROPIN_DIRS, *(() if keep_gate else (gate.UNIT_PATH + ".d",))):   # sin sus drop-ins, sus directorios
        _taken(d, left, rmdir=True)                                                # vacíos tampoco quedan
    try:   # lo que vio el vigía del DNS es de esta instalación: una posterior empieza de cero
        treeops.remove(config.state_dir() / 'dns_early.json', missing_ok=False)
    except OSError:
        pass
    try:   # lo que se cierra al arrancar, y lo cerrado así que ningún gate recogió
        custodyboot.forget()
        if not keep_gate:
            bpflsm.drop_early_custody()
    except OSError:
        pass
    sensors.remove_loaded_rules()      # las de Arx cargadas en el núcleo, por su clave (las de otros se quedan)
    sensors.remove_audit_rules_file()
    if not keep_gate:   # el gate que sigue anota ahí; con él se va
        from arx.modules.response import intentmap
        intentmap.remove()
    systemctl("daemon-reload", check=False)
    # ninguna unidad de Arx queda «not-found failed», y sus slices, vacías, se paran (de dentro afuera)
    systemctl("reset-failed", *UNIT_PATTERNS, *(() if keep_gate else ("arx-gate.service",)), check=False,
              capture_output=True)   # la que systemd ya no conoce no es un fallo que decir
    if not keep_gate:
        _stop_empty_slices()
    left = list(dict.fromkeys(left))
    if left:
        print(tr("⚠ Arx no longer runs, but this could not be removed:"))
        for what in left:
            print(f"  {what}")
        print(tr("  Remove it by hand, and then:  sudo systemctl daemon-reload"))
        return 1
    print(tr("✓ Arx service removed."))
    return 0


UNIT_PATTERNS = ("arx.service", "arx-firewall.service", "arx-down.service", "arx-revive.service", "arx-revive.timer",
                 "arx-txwatch.service", "arx-txwatch.timer", "arx-codes-scrub.service",
                 "arx-dnsearly.service", "arx-tpm-lock.service", "arx-early-custody.service", "arxhold.service",
                 "arx-maint-*.scope", "arx-custody-*.service", "arxconfine-*.scope")
ARX_SLICES = ("arx-maintenance.slice", "arxconfine.slice", "arx.slice")   # de dentro afuera
CGROUP_FS = "/sys/fs/cgroup"


def _stop_empty_slices() -> list[str]:
    """Las slices de Arx que siguen activas y sin ningún proceso dentro, paradas. Devuelve cuáles."""
    stopped = []
    for unit in ARX_SLICES:
        r = systemctl("show", "-p", "ControlGroup", "--value", unit, capture_output=True, text=True, check=False)
        cg = str(getattr(r, "stdout", None) or "").strip()
        if not cg.startswith("/") or ".." in cg:
            continue
        from arx.modules import selfprotect
        try:   # desde la copia del árbol: un cgroup.events tapado no hace parar una slice con procesos
            events = selfprotect._cg_text(f"{CGROUP_FS}{cg}/cgroup.events").split("\n")
        except OSError:
            continue
        if "populated 0" in events:
            systemctl("stop", unit, check=False)
            stopped.append(unit)
    return stopped


def status() -> int:
    if not _systemd_available():
        print(tr("Service status: requires systemd (systemctl). On the server:  systemctl status "
                 "arx"))
        return 0
    systemctl("status", "arx", "--no-pager", check=False)
    return 0


def _rest_if_away() -> None:
    """`arx service stopped` y `arx service down` corren cuando arx.service se para o falla, también con los
    directorios de Arx desmontados tras un apagado cancelado: entonces, con el disco en reposo, como el guardián (lo que
    escribirían espera en memoria y en /run; en su lugar, nada)."""
    try:
        if os.geteuid() != 0:
            return
        from arx.modules import selfprotect
        selfprotect.service_places()
        config.enforce_rest()
        if config.places_away():
            config.degrade_when_unwritable(True)
            config.disk_rest(True)
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, como siempre
        from arx.modules import vitals
        vitals.swallowed("service._rest_if_away", _err)


def run(action: str, exec_start: str | None = None, enforce: bool = False) -> int:
    if action == "restore":
        from arx.modules import response
        print(response.boot_restore())
        try:
            mend_at_boot()
        except Exception as _err:  # noqa: BLE001 - la contención ya está puesta: de esto se ocupa después el guardián
            from arx.modules import vitals
            vitals.swallowed("service.mend_at_boot", _err)
        record_programs()
        return 0
    if action == "mend":
        mend_units()
        return 0
    if action in ("stopped", "down"):
        _rest_if_away()
        return stopped() if action == "stopped" else down()
    if action == "revive-due":
        due = revive_due()   # primero, si hay que reanimar
        record_programs()
        return due
    if action == "scrub-codes":
        return scrub_codes()
    if action == "revive-tx":
        return revive_tx()
    if action == "revive-dns":
        return 0 if not dns_watch_left_down() else runcmd.run([runcmd.tool("systemctl") or "/usr/bin/systemctl", "start",
                                                                "arx-dnsearly.service"], timeout=60).returncode
    if action == "shutdown-check":
        shutdown_stop_check()
        return 0
    if action == "install":
        return install(exec_start, enforce)
    if action == "uninstall":
        return uninstall()
    if action == "refresh-maintenance":
        return refresh_maintenance()
    if action == "dns-watch":
        from arx.modules import dnsearly
        return dnsearly.run_service()
    return status()

"""Arx · doctor: ¿está protegiendo de verdad este servidor? (M6, v0.0.9.1)

Una orden, solo lectura (salvo las opciones explícitas `--model` y `--send-test`), rápida (< 5 s sin red): una línea por
comprobación con ✓ / ⚠ / ✗, lo que se vio y, si no es ✓, el arreglo en una orden. Código de salida 0 todo ✓, 1 hay ⚠,
2 hay ✗: apto para monitorización y cron.

Cada comprobación es independiente y NUNCA tumba a las demás: si una falla al ejecutarse, sale como ⚠ «no se pudo
comprobar», no como un ✓ y no como un traceback. Lo que doctor no pudo ver no se da por bueno.
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from arx import __version__, config, redact, runcmd
from arx.i18n import tr
from arx.textio import textlines, textread

OK, WARN, FAIL = "ok", "warn", "fail"
SYMBOL = {OK: "✓", WARN: "⚠", FAIL: "✗"}
COLOR = {OK: "32", WARN: "33", FAIL: "31;1"}
SWEEP_STALE_S = 300          # un guardián cuyo último barrido es más viejo está colgado o parado
MIN_FREE_BYTES = 50 * 1024 * 1024
AUDIT_LAG_BYTES = 8 * 1024 * 1024   # lo que el lector de auditd puede ir por detrás sin que sea un problema
SLICE = "arx-maintenance.slice"
DPKG_LOCK = "/var/lib/dpkg/lock-frontend"
REVIVE_TIMER = "/etc/systemd/system/arx-revive.timer"
CGROUP2_MARK = "/sys/fs/cgroup/cgroup.controllers"
BUDGET_S = 4.5               # plazo total de las comprobaciones locales: lo que no conteste a tiempo sale ⚠ «sin respuesta»
BUSY_MAX_S = 25.0            # y lo que se añade, como mucho, en un host ocupado o mientras siguen llegando respuestas
STALL_S = 1.0                # sin respuestas ni trabajo propio en este rato, y con el host libre: lo que falta está colgado
KEY_SETS = ("block_ipv4", "block_ipv6")   # sin ellos la tabla `inet arx` existe pero no contiene nada de lo que hace falta
CUT_SETS = ("ok4", "watched2")   # y estos, desde que hay un servicio en marcha al que se corta la salida (cutchain)
AUDIT_KEYS = ("arx_ident", "arx_denied", "arx_cfg")   # arx_canary solo si hay señuelos plantados


# ── costuras (las pruebas las sustituyen) ────────────────────────────────────
def _run(argv: list[str], timeout: float = 8) -> tuple[int, str] | None:
    """(código, salida) de una orden del sistema, en inglés y sin shell. None si no se pudo ejecutar."""
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace",
                           env={"LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.returncode, r.stdout or ""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uptime_s() -> float | None:
    try:
        return float(textread(Path("/proc/uptime")).split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _dpkg_busy() -> bool | None:
    """¿Otra operación de paquetes tiene el cerrojo de dpkg ahora? dpkg y apt lo toman con `fcntl` (no con `flock`).
    None si no se puede saber (sin root, sin dpkg)."""
    try:
        import fcntl
        fd = os.open(DPKG_LOCK, os.O_RDWR)
    except (ImportError, OSError):
        return None
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(fd, fcntl.LOCK_UN)
        return False
    except OSError as e:
        return True if isinstance(e, (BlockingIOError, PermissionError)) or e.errno in (errno.EAGAIN, errno.EACCES) else None
    finally:
        os.close(fd)


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _check(id_: str, status: str, detail: str, fix: str = "") -> dict:
    # última frontera: un error de un proveedor, una URL con credenciales o un informe fallido pueden traer secretos, y
    # el --json de doctor se comparte
    return {"id": id_, "status": status, "detail": redact.scrub(detail),
            "fix": redact.scrub(fix) if status != OK else ""}


def _human_age(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return tr("{n} s", n=seconds)
    if seconds < 3600:
        return tr("{n} min", n=round(seconds / 60))
    if seconds < 172800:
        return tr("{n} h", n=round(seconds / 3600))
    return tr("{n} d", n=round(seconds / 86400))


def _show(unit: str, *props: str) -> dict | None:
    """`systemctl show` como diccionario; None si no se pudo preguntar."""
    argv = ["systemctl", "show", unit] + [x for p in props for x in ("-p", p)]
    out = _run(argv)
    if out is None or out[0] != 0:
        return None
    return {k: v for k, _, v in (line.partition("=") for line in textlines(out[1]))}


def _systemd() -> bool:
    from arx.modules import service
    return service._systemd_available()


def _worst(*statuses: str) -> str:
    return FAIL if FAIL in statuses else WARN if WARN in statuses else OK


# ── 1. version ───────────────────────────────────────────────────────────────
def check_version(c: dict) -> dict:
    from arx.modules import pkgdb, service
    major, minor, micro = tuple(sys.version_info[:3])
    form = tr("package ({fmt})", fmt="rpm" if pkgdb.backend() == "rpm" else "deb") if service._runs_from_package() else (
        tr("zipapp (pyz)") if str(sys.argv[0]).endswith(".pyz") else tr("source code"))
    detail = tr("Arx {v} · {form} · Python {py}", v=__version__, form=form, py=f"{major}.{minor}.{micro}")
    if (major, minor) < (3, 10):
        return _check("version", WARN, detail + tr(" · Python older than 3.10 is not supported"),
                      tr("install Python 3.10 or newer"))
    pkg = check_package(c)
    if pkg["status"] != OK:   # corte 1: el paquete a medio instalar, con la orden exacta
        return _check("version", FAIL, detail + " · " + pkg["detail"], pkg["fix"])
    return _check("version", OK, detail)


def check_package(c: dict) -> dict:
    """Corte 1: una transacción del paquete de Arx muerta a mitad deja a dpkg con el paquete a medio instalar, y el gestor
    de paquetes no instala nada más hasta que se vuelve a instalar: la orden exacta."""
    from arx.modules import selfprotect
    if selfprotect.package_half_installed():
        return _check("package", FAIL, tr("the package of Arx is half installed after a package transaction died: the "
                                          "package manager installs nothing else until it is installed again"),
                      selfprotect.repair_command())
    return _check("package", OK, tr("the package of Arx is whole"))


def _restart_order() -> str:
    from arx.modules import service
    return service.restart_order()


# ── 2. service ───────────────────────────────────────────────────────────────
def check_service(c: dict) -> dict:
    from arx.modules import guard
    if not _systemd():
        return _check("service", WARN, tr("systemd is not available here: the 24/7 service cannot be checked"),
                      tr("run it under a supervisor, or on a systemd host:  arx service install"))
    state = _show("arx", "ActiveState", "SubState", "NRestarts", "ActiveEnterTimestampMonotonic")
    if state is None:
        return _check("service", WARN, tr("could not ask systemd about arx.service"), "systemctl status arx")
    active = state.get("ActiveState", "")
    seen = guard.mode_seen()
    mode = tr("protect (--enforce)") if seen else tr("observe") if seen is False else tr("has not run yet")
    if active != "active":
        from arx.modules import service
        if active in ("inactive", "") and service.start_pending():
            return _check("service", WARN, tr("arx.service is installed and waits for the baseline to be sealed"),
                          tr("it starts by itself when the baseline is sealed:  sudo arx learn --seal  (or wait for "
                             "arx learn --auto)"))
        return _check("service", FAIL, tr("arx.service is {state} · {mode}", state=active or tr("unknown"), mode=mode),
                      tr("sudo systemctl start arx  ·  if it does not stay up:  journalctl -u arx -n 50"))
    parts = [tr("active"), mode]
    up = _uptime_s()
    try:
        started = int(state.get("ActiveEnterTimestampMonotonic", "0")) / 1e6
    except ValueError:
        started = 0
    if up is not None and started:
        parts.append(tr("up {age}", age=_human_age(up - started)))
    restarts = int(state["NRestarts"]) if str(state.get("NRestarts", "")).isdigit() else 0
    last = _parse_iso(guard.watch_status().get("at"))
    status = OK
    fix = ""
    if last is None:
        status, fix = WARN, tr("wait one sweep (30 s) and run doctor again; if it persists: journalctl -u arx -n 50")
        parts.append(tr("the guard has not reported a sweep yet"))
    else:
        age = (c["now"] - last).total_seconds()
        parts.append(tr("last sweep {age} ago", age=_human_age(age)))
        if age > SWEEP_STALE_S:
            status, fix = FAIL, tr("the guard is stuck:  {cmd}  ·  journalctl -u arx -n 50", cmd=_restart_order())
        elif age < -60:  # el último barrido es del «futuro»: el reloj retrocedió (o salta)
            status, fix = WARN, tr("the clock is behind the last sweep: it moved backwards.  sudo timedatectl set-ntp true")
            parts.append(tr("the clock moved backwards"))
    if restarts > 0:
        parts.append(tr("{n} automatic restart(s)", n=restarts))
        if status == OK:
            status, fix = WARN, tr("find out why it restarted:  journalctl -u arx | grep -i -E 'error|killed|oom'")
    return _check("service", status, " · ".join(parts), fix)


def _parse_iso(text) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── 3 y 4. exec_watch, file_watch ────────────────────────────────────────────
_MODE_STATUS = {"full": OK, "netlink": OK, "gate": OK, "partial": WARN, "degraded": WARN, "scan": WARN,
                "unavailable": FAIL, "off": FAIL}


def _watch_status(mode) -> str:
    return _MODE_STATUS.get(str(mode), WARN)


def _not_reported_fix() -> str:
    """El guardián aún no informó: si el servicio espera el sellado, arrancarlo a mano sería volver al bucle."""
    from arx.modules import service
    if service.start_pending():
        return tr("it starts by itself when the baseline is sealed:  sudo arx learn --seal  (or wait for "
                  "arx learn --auto)")
    return tr("wait one sweep and run doctor again; if the service is not running:  sudo systemctl start arx")


def _baseline_sealed() -> bool:
    from arx.modules import baseline
    try:
        base = baseline.load()
    except Exception:  # noqa: BLE001 (una línea base ilegible la diagnostica su propia comprobación)
        return True
    return bool(base and (base.get("meta") or {}).get("sealed"))


def _origin_notes(st: dict | None) -> tuple[str, int]:
    """(lo que el núcleo no cuenta aquí y por dónde va entonces, cuántos apuntes no cupieron)."""
    if not isinstance(st, dict):
        return "", 0
    names = {"exec": tr("the arguments of very short programs"), "fork": tr("the parent of a process that has ended"),
             "listen": tr("who opens a port"), "files": tr("who holds a port"), "closed": tr("calls to closed ports"),
             "dates": tr("which of two programs of the same moment changed a file")}
    works = ("on", "tracepoint", "fentry", "kprobe")
    missing: dict[str, list[str]] = {}
    for part, name in names.items():
        if st.get(part, "on") not in works:
            missing.setdefault(str(st[part]), []).append(name)
    return "".join(tr(" · without the kernel's help ({why}): {what}", why=why, what=", ".join(what))
                   for why, what in missing.items()), int(st.get("lost") or 0)


def _authors_note(st: dict | None) -> tuple[str, str]:
    """(quién dice quién cambió cada fichero, y el estado de eso)."""
    mode = st.get("mode") if isinstance(st, dict) else None
    if not mode or mode == "off":
        return "", OK
    if mode == "auditd":
        return tr(" · who changes files: auditd"), OK
    if mode not in ("on", "swept"):
        return tr(" · who changes files is not known: neither auditd nor fanotify ({why})", why=mode), WARN
    note, status = tr(" · who changes files: fanotify, {n} folder(s)", n=st.get("dirs", 0)), OK
    if st.get("unmarked"):
        note += tr(" · {n} folder(s) could not be watched", n=st["unmarked"])
    if st.get("overflow") or st.get("dropped"):
        note += tr(" · changes that came too fast to note who made them: {n} in Arx, {o} overflow(s) in the kernel",
                   n=st.get("dropped") or 0, o=st.get("overflow") or 0)
        status = WARN
    return note, status


def check_exec_watch(c: dict) -> dict:
    from arx.modules import guard
    w = guard.watch_status()
    process = (w.get("process") or {})
    if not process:
        return _check("exec_watch", WARN, tr("the guard has not reported its process watch yet"), _not_reported_fix())
    capture = process.get("capture") or {}
    mode, cap = process.get("mode"), capture.get("mode")
    status = _worst(_watch_status(mode), _watch_status(cap))
    detail = tr("exec watch: {mode} · identity capture: {cap} · {n} captured, {d} dropped, {o} overflow(s)",
                mode=mode or tr("unknown"), cap=cap or tr("unknown"), n=capture.get("captured", 0),
                d=capture.get("dropped", 0), o=capture.get("overflow", 0))
    if process.get("lost"):
        detail += tr(" · {n} lost event(s)", n=process["lost"])
        status = _worst(status, WARN)
    if (process.get("connector") or {}).get("deaf"):
        detail += tr(" · the kernel is not telling Arx about new processes now")
        status = _worst(status, FAIL)
    fix = ""
    if status == FAIL:
        fix = tr("the kernel connector or fanotify is not available here (a container or a locked-down kernel?): "
                 "run Arx on the host, as root")
    elif status == WARN:
        fix = tr("partial coverage: see which marks failed with  journalctl -u arx | grep -i fanotify")
    note, lost = _origin_notes(w.get("origin"))
    detail += note
    if lost:
        detail += tr(" · {n} program(s) or port(s) not noted in detail: too many at once", n=lost)
        status, fix = _worst(status, WARN), fix or tr("Arx still saw them, with fewer details; if the number keeps "
                                                      "growing, see what starts so many programs:  arx status")
    return _check("exec_watch", status, detail, fix)


def check_file_watch(c: dict) -> dict:
    from arx.modules import guard
    w = guard.watch_status()
    files = (w.get("sensitive_files") or {})
    if not files:
        return _check("file_watch", WARN, tr("the guard has not reported its sensitive-file watch yet"),
                      _not_reported_fix())
    mode = files.get("mode")
    status = _watch_status(mode)
    detail = tr("sensitive files: {mode}", mode=mode or tr("unknown"))
    failed = files.get("failed") or []
    if failed:
        detail += tr(" · {n} mark(s) failed", n=len(failed))
        status = _worst(status, WARN)
    fix = "" if status == OK else tr("fanotify could not watch everything: run Arx as root on the host, not in a container")
    note, how = _authors_note(w.get("authors"))
    detail += note
    if how != OK and not fix:
        from arx.modules import pkgdb
        fix = "sudo dnf install audit" if pkgdb.backend() == "rpm" else "sudo apt-get install auditd"
    status = _worst(status, how)
    return _check("file_watch", status, detail, fix)


# ── 4b. la salud del propio guardián (revisión 0.1.2: 04-A1, A2, A3) ─────────
def check_vitals(c: dict) -> dict:
    """Sensores muertos o relanzados, detectores que fallan, barridos fallidos y disco: lo que antes solo se veía en el
    journal, si alguien lo miraba."""
    from arx.modules import gate, guard, netcover, vitals
    w = guard.watch_status()
    v = w.get("vitals") if isinstance(w, dict) else None
    if not v:
        return _check("vitals", WARN, tr("the guard has not reported its health yet"), _not_reported_fix())
    v = vitals.with_live_memory(v)   # la memoria de su cgroup, leída ahora
    bad, warn = vitals.problems(v)
    try:   # 05-B R7: lo que el gate apartó sin decir nada (lo guarda en su estado)
        gate_silenced = gate.status().get("silenced")
    except Exception:  # noqa: BLE001 - sin el estado del gate, solo lo del guardián
        gate_silenced = None
    if rules := netcover.rules_problem(w):
        warn = [*warn, rules]
    net = _net_watch_problems(w)
    note = vitals.silenced_note(v, gate_silenced)
    if note and (bad or warn or net):
        warn = warn + [note]
    if net and not bad:
        return _check("vitals", FAIL, " · ".join(net + warn),
                      tr("another program may hold that NFLOG group (ulogd?):  sudo ss -A netlink  ·  Arx retries on "
                         "its own; if it persists:  {cmd}", cmd=_restart_order()))
    bad += net
    if bad:
        disk = (v.get("disk") or {})
        mem_bad = bool(vitals.memory_problems(v.get("memory"))[0])
        fix = tr("free space where Arx keeps its state (/var/lib/arx): it keeps what it could not write in memory and "
                 "writes it when there is room") if disk.get("full") else \
            tr("Arx restarts itself in an orderly way before its cap; to profile what grows:  sudo arx profile "
               "--memory --seconds 3600") if mem_bad else \
            tr("see what failed:  journalctl -u arx -n 100  ·  if it persists:  {cmd}", cmd=_restart_order())
        return _check("vitals", FAIL, " · ".join(bad + warn), fix)
    if warn:
        return _check("vitals", WARN, " · ".join(warn),
                      tr("usually passing; if it repeats:  journalctl -u arx -n 100"))
    return _check("vitals", OK, vitals.summary(v, gate_silenced))


# ── 4c. DNS y conexiones nuevas en vivo (NFLOG) — verificación G-N1 ──────────
def _net_watch_problems(w: dict) -> list[str]:
    """Los dos vigías de red por NFLOG. Si su suscripción falló al arrancar (ENOBUFS, sin respuesta del kernel, el grupo
    de otro programa como ulogd) antes quedaban apagados hasta reiniciar Arx, sin aviso y sin línea en doctor. Ahora
    son parte de la salud del guardián: lo que no escucha y debería, es ✗."""
    dns = w.get("dns_watch") or {}
    conn = w.get("conn_watch") or {}
    bad = []
    if dns.get("wanted") and not dns.get("on"):
        bad.append(tr("DNS watch is not listening (NFLOG group {g}: {error})", g=dns.get("group") or 7,
                      error=dns.get("error") or "?"))
    if conn.get("mode") in ("failed", "restarting"):
        bad.append(tr("new connections watch is not listening (NFLOG group {g}: {error})", g=8,
                      error=conn.get("error") or "?"))
    return bad


# ── 5. auditd ────────────────────────────────────────────────────────────────
def _audit_rules_unfit(planted: list[str]) -> dict | None:
    """rev auditreglas (1): las reglas de Arx que no cargan en esta máquina (una llamada que no existe en su
    arquitectura, una carpeta que no está), y si el fichero de reglas del arranque tiene alguna. None si ninguna."""
    from arx.modules import auditrules, sensors
    try:
        sensors._wanted_rules(planted)
    except Exception as e:  # noqa: BLE001 - doctor dice lo que puede
        return _check("auditd", WARN, tr("Arx's audit rules could not be checked against this machine ({e})",
                                         e=type(e).__name__), "sudo arx doctor")
    dropped = sensors.dropped_rules()
    every = sensors.rule_problems_everywhere()
    own = [x for x in every if x["ours"] and not x["ignored"]]
    if own:
        x = own[0]
        return _check("auditd", FAIL, tr("{path} has {k} rule(s) that do not load on this machine (line {n}: {why}): "
                                         "{effect}", path=sensors.ARX_AUDIT_RULES, k=len(own), n=x["line"],
                                         why=auditrules.problem_text(x["problem"]), effect=sensors.boot_effect_text()),
                      tr("the guard rewrites it within a minute; now:  sudo arx service install"))
    foreign = [x for x in every if not x["ours"] and not x["ignored"]]
    if foreign:   # B5: una regla ajena que no carga también deja sin auditd al arrancar; Arx no la toca
        x = foreign[0]
        files = {y["path"] for y in foreign}
        return _check("auditd", WARN, tr("{path}, line {n}: a rule that does not load on this machine ({why}: {rule}); "
                                         "{effect}", path=x["path"], n=x["line"],
                                         why=auditrules.problem_text(x["problem"]), rule=" ".join(x["rule"])[:120],
                                         effect=sensors.boot_effect_text())
                      + (tr(" ({k} more, in {f} file(s))", k=len(foreign) - 1, f=len(files)) if len(foreign) > 1
                         else ""),
                      tr("fix or remove that line (Arx does not touch other rules), then:  sudo augenrules --load"))
    other = {r: p for r, p in dropped.items() if p[0] != "syscall"}   # por la arquitectura: es lo normal, se dice al final
    if other:
        first, p = next(iter(other.items()))
        return _check("auditd", WARN, tr("{k} of Arx's audit rules do not load on this machine and are left out "
                                         "({why}: {rule})", k=len(other), why=auditrules.problem_text(p),
                                         rule=first[:120]),
                      tr("nothing to do: the rest are loaded and written for the next boot"))
    return None


def _audit_arch_note() -> str:
    """Las reglas que no existen en esta arquitectura (open en arm64), dichas en la línea buena de auditd; y (remate 2)
    las que no cargan pero un «-i» deja pasar al arrancar, en informativo."""
    from arx.modules import auditrules, sensors
    calls = sorted({p[1] for p in sensors.dropped_rules().values() if p[0] == "syscall"})
    out = tr(" · left out here, by architecture: {calls}", calls=", ".join(calls)) if calls else ""
    try:
        ignored = [x for x in sensors.rule_problems_everywhere() if x["ignored"]]
    except Exception:  # noqa: BLE001 - doctor dice lo que puede
        ignored = []
    if ignored:
        x = ignored[0]
        out += tr(" · {k} rule(s) do not load but -i lets auditd start (first: {path}, line {n}: {why})",
                  k=len(ignored), path=x["path"], n=x["line"], why=auditrules.problem_text(x["problem"]))
    return out


def check_auditd(c: dict) -> dict:
    from arx.modules import canaries, pkgdb, sensors
    if not runcmd.tool("auditctl"):
        return _check("auditd", FAIL, tr("auditd is not installed: install it and Arx also sees who opens identity files, canaries and denied reads"),
                      "sudo dnf install audit" if pkgdb.backend() == "rpm" else "sudo apt-get install auditd")
    if _systemd():
        out = _run(["systemctl", "is-active", "auditd"])
        if out is None or out[1].strip() != "active":
            return _check("auditd", FAIL, tr("auditd is not running: start it and Arx also sees who opens identity files, "
                                             "canaries and denied reads, and who wrote what"), "sudo systemctl enable --now auditd")
    if not _is_root():
        return _check("auditd", WARN, tr("auditd is running; its rules cannot be read without root"),
                      tr("run doctor with sudo"))
    rules = _run(["auditctl", "-l"])
    if rules is None or rules[0] != 0:
        return _check("auditd", WARN, tr("could not read the audit rules"), "sudo auditctl -l")
    wanted = list(AUDIT_KEYS)
    planted = [str(c.get("path")) for c in canaries._load().get("canaries") or [] if isinstance(c, dict) and c.get("path")]
    unfit = _audit_rules_unfit(planted)
    if unfit and unfit["status"] == FAIL:   # rev auditreglas (1): lo que no carga en esta máquina no se escribe ni se carga
        return unfit
    gone = [p for p in planted if not os.path.exists(p)]
    if len(gone) < len(planted):  # el guardián solo vigila los señuelos que existen: sin ninguno, no hay regla que pedir
        wanted.append("arx_canary")
    missing = [k for k in wanted if f"key={k}" not in rules[1] and f"-k {k}" not in rules[1]]
    if missing and sensors.audit_immutable():
        # -e 2 (perfiles STIG/CIS): nada cambia las reglas hasta reiniciar; el fichero de Arx las trae en el arranque
        persisted = os.path.exists(sensors.ARX_AUDIT_RULES)
        return _check("auditd", WARN if persisted else FAIL,
                      tr("the audit rules are locked until reboot (-e 2) and Arx's are not loaded: {keys}",
                         keys=", ".join(missing)),
                      tr("they load at the next boot from {path}", path=sensors.ARX_AUDIT_RULES) if persisted
                      else tr("write them for the next boot:  sudo arx service install  (then reboot)"))
    if missing:
        return _check("auditd", FAIL, tr("auditd is running but Arx's rules are not loaded: {keys}", keys=", ".join(missing)),
                      tr("the guard installs them when it starts:  {cmd}", cmd=_restart_order()))
    log = sensors._audit_log_path()
    if not os.access(log, os.R_OK):
        return _check("auditd", FAIL, tr("the audit log {log} cannot be read", log=log),
                      tr("check its permissions and that auditd writes there:  sudo ls -l {log}", log=log))
    lag = _audit_lag(log)
    if lag is not None and lag > AUDIT_LAG_BYTES:
        return _check("auditd", WARN, tr("auditd rules loaded; the reader is {mb} MiB behind the log", mb=lag // (1 << 20)),
                      tr("the guard may be stalled:  {cmd}", cmd=_restart_order()))
    if gone:  # borrar un señuelo ya dio su alerta alta; reiniciar no lo devuelve (doctor-lab tras files-lab, 0.0.9.1)
        return _check("auditd", WARN, tr("auditd running · rules loaded · {n} canary file(s) are gone: {paths}",
                                         n=len(gone), paths=", ".join(gone[:3])),
                      tr("Arx already raised a high alert; if it was not you, investigate. New ones:  "
                         "sudo arx canaries plant"))
    if unfit:   # un aviso de reglas (las ajenas que no cargan, las de Arx que se quedan fuera), si lo demás va bien
        return unfit
    return _check("auditd", OK, tr("auditd running · rules loaded ({keys}) · log readable", keys=", ".join(wanted))
                  + _audit_arch_note())


def _audit_lag(log: str) -> int | None:
    try:
        saved = json.loads(textread((config.state_dir() / "audit-tail.json")))
        size = os.stat(log)
        if (int(saved["dev"]), int(saved["ino"])) != (size.st_dev, size.st_ino):
            return None  # rotado: lo lee el lector en su siguiente vuelta
        return max(0, size.st_size - int(saved["off"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


# ── 6. maintenance ───────────────────────────────────────────────────────────
def check_maintenance(c: dict) -> dict:
    if not _systemd():
        return _check("maintenance", WARN, tr("without systemd, Arx's helpers cannot be isolated from the memory limit"),
                      tr("run Arx on a systemd host"))
    state = _show(SLICE, "LoadState", "FragmentPath", "MemoryMax")
    # Sin su fichero de unit, systemd genera un slice implícito: «loaded», pero sin los límites de memoria que son
    # justo para lo que existe (lab: con el fichero borrado seguía «loaded»).
    limited = state is not None and state.get("MemoryMax") not in (None, "", "infinity")
    if state is None or state.get("LoadState") != "loaded" or not state.get("FragmentPath") or not limited:
        return _check("maintenance", FAIL, tr("the isolation slice {slice} is missing or has no memory limit: a heavy "
                                              "dpkg query could take the guard down (out of memory)", slice=SLICE),
                      "sudo arx service refresh-maintenance")
    probe = _run(["systemd-run", "--system", "--scope", "--quiet", "--collect", f"--slice={SLICE}", "--", "true"],
                 timeout=10)
    if probe is None or probe[0] != 0:
        return _check("maintenance", FAIL, tr("{slice} exists but a test scope cannot be created in it", slice=SLICE),
                      tr("sudo arx service refresh-maintenance  ·  journalctl -u arx -n 30"))
    if _dpkg_busy():
        return _check("maintenance", WARN, tr("{slice} present, but dpkg is busy now: another package operation holds "
                                              "its lock and Arx's package checks wait for it", slice=SLICE),
                      tr("wait for it to finish; if it hangs:  ps aux | grep -E 'apt|dpkg'"))
    return _check("maintenance", OK, tr("{slice} present · a test scope was created and collected", slice=SLICE))


# ── 7. baseline ──────────────────────────────────────────────────────────────
LEARN_LATE_X = 4   # aprendiendo más de cuatro veces lo previsto (12 días con los 3 de serie): no se va a sellar sola


def check_baseline(c: dict) -> dict:
    from arx.modules import baseline, response, service
    base = baseline.load()
    if not base:
        return _check("baseline", FAIL, tr("there is no baseline: Arx does not know what is normal here"),
                      tr("sudo arx learn  (a few times, over days)  then  sudo arx learn --seal"))
    meta = base.get("meta") or {}
    if not meta.get("sealed") and os.path.exists(service.AUTO_TIMER_PATH):   # recién instalado: aprende y se sella solo
        mt = baseline.maturity(base)
        auto = baseline.auto_state()
        since = _parse_iso(auto.get("started_at"))
        days = (c.get("now") or datetime.now(timezone.utc)) - since if since else timedelta(0)
        if days > timedelta(days=LEARN_LATE_X * int(auto.get("days") or baseline.AUTO_DAYS_DEFAULT)):   # no madura: hace falta alguien
            return _check("baseline", FAIL, tr("still learning after {d} days and it does not seal itself (missing: {missing}): "
                                               "nothing is being compared yet", d=days.days,
                                               missing="; ".join(mt.get("missing") or []) or "—"),
                          tr("if the server already does what it normally does:  sudo arx learn --seal"))
        return _check("baseline", WARN, tr("still learning ({pct} %, {n} samples): it seals itself when it is mature "
                                           "(missing: {missing})", pct=mt["pct"], n=meta.get("samples", 0),
                                           missing="; ".join(mt.get("missing") or []) or "—"),
                      tr("nothing to do: until then Arx acts on what is unequivocal and does not compare with what is normal"))
    if not meta.get("sealed"):
        return _check("baseline", FAIL, tr("the baseline is not sealed ({n} samples): nothing is being compared yet",
                                           n=meta.get("samples", 0)), "sudo arx learn --seal")
    parts = [tr("sealed · {n} samples", n=meta.get("samples", 0))]
    status, fix = OK, ""
    watched = len(base.get("integrity_files") or {})
    parts.append(tr("{n} integrity file(s) watched", n=watched))
    vault = config.state_dir() / "vault" / "manifest.json"
    backed = len(config.read_json(vault, {}) or {}) if vault.exists() else 0
    if watched and backed < watched // 2:
        parts.append(tr("only {n} have a known-good copy in the vault", n=backed))
        status, fix = WARN, tr("sudo arx learn --seal  (it backs the files up again)")

    pending = meta.get("integrity_pending") or []
    waiting = response.acceptable_findings()
    if pending:
        parts.append(tr("{n} group(s) waiting for your decision after the migration: {names}", n=len(pending),
                        names=", ".join(pending[:4])))
        status, fix = WARN, tr("review them:  arx accept   (nothing is accepted on its own)")
    elif waiting:
        parts.append(tr("{n} finding(s) you can accept as normal", n=len(waiting)))
    updated = _parse_iso(meta.get("updated"))
    if updated:
        parts.append(tr("updated {age} ago", age=_human_age((c["now"] - updated).total_seconds())))
    return _check("baseline", status, " · ".join(parts), fix)


# ── 8. self ──────────────────────────────────────────────────────────────────
def check_self(c: dict) -> dict:
    from arx.modules import service
    findings = service.self_check()
    tamper = [f for f in findings if f.get("kind") == "self_tamper"]
    if tamper:
        cmd = ("dnf reinstall ./arx.noarch.rpm" if service.host_pkg_kind() == "rpm"
               else "apt install --reinstall ./arx_all.deb")
        return _check("self", FAIL, tr("Arx itself was changed: {what}", what=tamper[0].get("detail", "")),
                      tr("reinstall it from a source you trust ({cmd}) and look at what changed it:  arx forensics",
                         cmd=cmd))
    unavailable = [f for f in findings if f.get("kind") == "self_check_unavailable"]
    if unavailable:
        return _check("self", WARN, unavailable[0].get("detail", tr("the integrity check could not run")),
                      unavailable[0].get("fix") or "sudo arx service refresh-maintenance")
    if not config.read_json(config.state_dir() / "self.json", {}):
        return _check("self", WARN, tr("Arx's units are not sealed yet: seal them and Arx checks on every sweep that it was not changed"),
                      "sudo arx service install")
    parts = [tr("units sealed and intact")]
    if any(f.get("kind") == "self_unsigned_build" for f in findings) and service.host_pkg_kind() == "rpm":
        parts.append(tr("files compared with the rpm header Arx sealed when it first ran this build"))
    else:
        parts.append(tr("files match their package") if service._runs_from_package()
                     else tr("file check skipped: this is not the packaged copy"))
    if _systemd() and os.path.exists(REVIVE_TIMER):
        out = _run(["systemctl", "is-active", "arx-revive.timer"])
        if out is None or out[1].strip() != "active":
            return _check("self", WARN, tr("the revive timer is not active: turn it on and the guard is brought back if it ever dies"),
                          "sudo arx service install")
        parts.append(tr("revive timer active"))
    return _check("self", OK, " · ".join(parts))


# ── 9. model ─────────────────────────────────────────────────────────────────
def check_model(c: dict) -> dict:
    from arx.modules import guard, metrics
    cfg = c["cfg"]
    providers = list(cfg.get("fallback_order") or cfg.get("providers") or [])
    if not providers:
        return _check("model", WARN, tr("no model configured: Arx works without one (it only loses the second opinion "
                                        "on new logins)"), tr("optional:  sudo arx setup"))
    keyless = [p for p in providers if p != "local" and not config.has_api_key(p)]
    total = int(cfg.get("llm_daily_budget", guard.LLM_DAILY_BUDGET))
    from arx import engine
    from arx.ai import usage
    hard = usage.hard_state(cfg, None)
    parts = [tr("providers: {names}", names=", ".join(providers)),
             tr("budget used today: {used}/{total}", used=total - guard._budget_left(cfg), total=total),
             tr("daily cap: {u}/{cu} USD · {t}/{ct} tokens · {c}/{cc} queries", u=usage.money(hard["spent"]["usd"]),
                cu=usage.money(hard["caps"]["usd"]), t=hard["spent"]["tokens"], ct=hard["caps"]["tokens"],
                c=hard["spent"]["calls"], cc=hard["caps"]["calls"])]
    if not usage.priced(cfg):
        parts.append(tr("no price known for your models: the cap in force is the tokens one (ai.daily_tokens)"))
    status, fix = OK, ""
    if keyless:
        parts.append(tr("no key for {names}", names=", ".join(keyless)))
        status, fix = WARN, tr("sudo arx setup  (step: model keys)")
    if not hard["allowed"]:   # 02-H1: el tope duro de hoy, agotado (la defensa sigue; el modelo, no)
        parts.append(usage.hard_text(hard))
        status = _worst(status, WARN)
        fix = fix or tr("if nothing explains the spend, look at  arx ai spend ; to raise the cap:  arx config set "
                        "{key} …", key={"usd": "ai.daily_usd", "tokens": "ai.daily_tokens",
                                        "calls": "ai.daily_calls"}.get(hard["dim"], "ai.daily_usd"))
    if "local" in providers:   # 02-H2: el modelo local, por http en claro solo al propio servidor
        problem = engine.local_url_problem(cfg)
        if problem:
            parts.append(problem)
            status = _worst(status, FAIL)
            fix = fix or tr("set local_url to https, or to http://127.0.0.1:<port> on this server; or, knowing the risk "
                            "(whoever is in between reads and writes what the model sees and says):  arx config set "
                            "ai.local_insecure_http true")
        elif engine.local_url_insecure(cfg):
            parts.append(tr("the local model is reached over plain http on the network (ai.local_insecure_http): "
                            "whoever is in between reads the dossier and can write the verdicts"))
            status = _worst(status, WARN)
            fix = fix or tr("serve the local model over https, or run it on this server (127.0.0.1)")
    # B106: lo que el proveedor contestó de verdad en la última llamada (señuelo: Kimi suspendida por saldo 36 h con
    # el doctor en verde). El saldo y la clave son un fallo a la primera; lo transitorio, a partir de dos seguidos
    from arx.ai import health
    for prov, st in health.failing(cfg):   # ya filtrado: saldo o clave a la primera, lo transitorio repetido
        parts.append(health.describe(prov, st))
        status = _worst(status, FAIL)
        if not fix or fix.startswith("sudo arx setup  (step"):
            fix = health.fix_for(prov, st)
    if health.down(cfg):
        parts.append(tr("no provider is answering: the AI does not hunt, judge or resolve; the rules go on"))
        status = FAIL
    m = metrics.compute(7)
    if m["model_verdicts_asked"]:
        rate = m["model_verdict_valid_rate"]
        parts.append(tr("valid verdicts, last 7 days: {valid}/{asked}", valid=m["model_verdicts_valid"],
                        asked=m["model_verdicts_asked"]))
        if rate is not None and rate < 1:
            status = _worst(status, WARN)
            fix = fix or tr("some verdicts did not come back valid: try  arx doctor --model  and check the provider")
    if c["opts"].get("model"):
        result = _live_verdict(cfg) if not c["opts"].get("no_key") else {
            "status": WARN, "detail": tr("live test not done: Arx's gate keeps the key and this order has no Arx account"),
            "fix": tr("run it in a terminal with your Arx account:  sudo arx doctor --model")}
        parts.append(result["detail"])
        status = _worst(status, result["status"])
        fix = result["fix"] or fix
    return _check("model", status, " · ".join(parts), fix)


def _live_verdict(cfg: dict) -> dict:
    """Una consulta real de veredicto estructurado (gasta una del presupuesto diario)."""
    from arx import engine
    from arx.modules import guard
    asked = "doctor-test"
    messages = [{"role": "user", "content": 'This is a connectivity test. Reply with the JSON object {"verdicts": '
                 f'[{{"id": "{asked}", "verdict": "unknown", "confidence": 0, "reason": "test"}}]}}.'}]
    if guard._budget_left(cfg) <= 0:
        return {"status": WARN, "detail": tr("live check skipped: the daily budget is spent"),
                "fix": tr("raise llm_daily_budget or try again tomorrow")}
    guard._spend_budget()
    started = time.monotonic()
    try:
        obj, prov, how = engine.Engine(cfg).ask_json(messages, system=guard.SYSTEM_PROMPT, schema=guard.VERDICT_SCHEMA,
                                                     name="verdicts")
    except engine.ProviderError as e:
        return {"status": FAIL, "detail": tr("live check: no provider answered ({why})", why=redact.scrub(str(e))[:160]),
                "fix": tr("check the keys and the network:  sudo arx setup")}
    took = time.monotonic() - started
    if not guard.checked_verdicts(obj, {asked}):
        return {"status": WARN, "detail": tr("live check: {prov} answered but not with a valid verdict ({how})",
                                             prov=prov, how=how),
                "fix": tr("this model does not follow the verdict format: try another provider  ·  sudo arx setup")}
    return {"status": OK, "detail": tr("live check: valid verdict from {prov} ({how}) in {s:.0f} s", prov=prov, how=how,
                                       s=took), "fix": ""}


# ── 10. alerts ───────────────────────────────────────────────────────────────
def _chat_accounts_unbound() -> list[str]:
    """The Arx accounts that act through Telegram and may contain, with no account of this server bound to them."""
    try:
        from arx import accounts
        from arx.modules import contain
        d = accounts.load()
        bound = contain.bindings()
        out = set()
        for chan, name in (d.get("channels") or {}).items():
            a = (d.get("accounts") or {}).get(name) or {}
            if str(chan).startswith("telegram") and a.get("status") == "active" and \
                    "decide" in accounts.perms_of(a) and not bound.get(name):
                out.add(str(name))
        return sorted(out)
    except Exception:  # noqa: BLE001 - without the accounts, nothing to say (their own check says why)
        return []


def check_alerts(c: dict) -> dict:
    from arx import notify
    from arx.modules import selfprotect
    if selfprotect.held_back():
        return _check("alerts", WARN, tr("Arx's gate cannot vouch the configuration yet: the alerts wait and go out "
                                         "once it does; meanwhile only a fixed notice goes by the channels "
                                         "config.json names"),
                      tr("look at  sudo arx protect status  and  journalctl -u arx-gate"))
    channels = notify.channels(c["cfg"])
    if not channels:
        return _check("alerts", WARN, tr("no alert channel configured: nobody is told when Arx finds something"),
                      tr("sudo arx setup  (step 6)  ·  then  arx notify test"))
    status, parts, fixes = OK, [], []
    last = notify.last_results()
    for ch in channels:
        r = last.get(ch)
        if not r:
            parts.append(tr("{ch}: no delivery recorded yet", ch=ch))
            continue
        age = _human_age((c["now"] - (_parse_iso(r.get("at")) or c["now"])).total_seconds())
        if r.get("ok"):
            parts.append(tr("{ch}: delivered {age} ago", ch=ch, age=age))
        else:
            status = WARN
            parts.append(tr("{ch}: last delivery FAILED {age} ago ({why})", ch=ch, age=age, why=r.get("error", "?")))
            fixes.append(tr("check the {ch} settings and run  arx notify test", ch=ch))
    from arx.modules import telegram
    api = str((c["cfg"].get("notify") or {}).get("telegram_api") or "")
    if "telegram" in channels and api[:7].lower() == "http://":
        status = WARN
        parts.append(tr("telegram: the bot API address is http://: the bot token and every alert travel unencrypted"))
        fixes.append(tr("give notify.telegram_api an https:// address in the Arx configuration, or remove it to use "
                        "api.telegram.org"))
    if "telegram" in channels and (unbound := _chat_accounts_unbound()):   # 0.1.3: containing from the chat
        status = WARN
        parts.append(tr("telegram: Arx does not know which accounts of this server are {names}'s: containing from the "
                        "chat would ask which ones are not yours", names=", ".join(unbound)))
        fixes.append(tr("from a session of that person:  sudo arx account bind"))
    if "telegram" in channels and telegram.nobody_commands(c["cfg"]):   # T1-b
        status = WARN
        parts.append(tr("telegram: the alerts go to a group and nobody can give orders from it"))
        fixes.append(telegram.allow_command("<id>", c["cfg"]))
    if c["opts"].get("send_test"):
        results = notify.send(tr("Arx doctor: test message. If you can read this, alerts reach you. ✓"), c["cfg"])
        bad = {ch: r for ch, r in results.items() if r not in ("ok", notify.WAITING)}
        parts.append(tr("test message: {r}", r=", ".join(
            f"{ch} {'FAILED' if ch in bad else 'ok' if r == 'ok' else tr('kept: the guardian sends it')}"
            for ch, r in results.items())))
        if bad:
            status = WARN
            fixes.append(tr("a test message did not arrive: sudo arx setup (step 6)"))
    from arx.modules import telegram
    if "telegram" in channels and telegram.shared_token():
        status = WARN
        parts.append(tr("another program reads the messages of the Telegram bot: its token is in other hands"))
        fixes.insert(0, telegram.renew_text())
    return _check("alerts", status, " · ".join(parts), fixes[0] if fixes else "")


# ── 10b. testigo externo y registro sellado (W8, 0.1.0) ───────────────────────
WITNESS_STALE_S = 300


def check_accounts(c: dict) -> dict:
    """alta12 (5): con cuentas, ¿lo crítico pide una llave? (accounts.require_key) Si no, se propone, con la orden."""
    from arx import accounts
    if not accounts.exist():
        return _check("accounts", OK, tr("no Arx accounts yet:  sudo arx setup"))
    if (advice := accounts.require_key_advice()):
        return _check("accounts", WARN, advice, accounts.REQUIRE_KEY_ON if not accounts.keyless()
                      else "sudo arx account key add")
    return _check("accounts", OK, tr("what is critical asks for a security key (accounts.require_key)"))


def _tpm_of_the_gate() -> dict | None:
    """Con la protección puesta, el TPM lo abre solo el gate: que lo abra esta orden, el núcleo lo niega o lo apunta como de
    alguien de fuera. Lo que dice el gate de su mitad; {} si no contesta; None si esta orden sí lo abre, o si aquí no hay
    TPM 2.0."""
    from arx import tpmseal
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    if not st.get("loaded") and not tpmseal.refused():
        return None
    said = st.get("tpm_half")
    return said if isinstance(said, dict) else {}


def check_tpm_half(c: dict) -> dict:
    """La mitad del valor de autorización que guarda el TPM: en uso aquí, cerrada en este arranque, y su unidad de
    cierre temprano puesta. Sin TPM, o con un TPM que no la admite, una línea y nada más."""
    from arx import tpmseal
    from arx.modules import tpmlock
    try:
        if (said := _tpm_of_the_gate()) is not None:
            if said.get("state") in ("ok", "created"):
                return _half_unit() or _check("tpm_half", OK, tr("the TPM half of the authorization value is read once "
                                                                 "and closed in this boot"))
            if said.get("state") == "none" and not tpmseal.refused():
                return _check("tpm_half", OK, tr("no TPM here: what Arx seals stays as before"))
            if said.get("state") == "unused":
                return _half_unused()
            if said.get("state") == "gone":
                return _half_gone()
            if said.get("state") == "denied":
                if said.get("taking_over"):
                    return _check("tpm_half", OK, tr("the gate has just started: it is taking over the authorization value "
                                                     "from the gate before it"))
                return _check("tpm_half", WARN, tr("the kernel keeps the TPM authorization value for a set that an earlier "
                                                   "gate left behind: what Arx seals waits, and it opens after a restart of "
                                                   "the server"), "sudo reboot")
            if f"0x{tpmseal.RC_NV_SPACE:x}" in str(said.get("why") or ""):
                return _check("tpm_half", WARN, tr("the TPM has no room left for Arx's half of the authorization value: "
                                                   "what Arx seals stays as before, and Arx tries again every hour"),
                              tr("look at what fills it (tpm2_getcap handles-nv-index) and remove what nothing uses"))
            return _check("tpm_half", WARN, tr("the TPM is here and does not answer to Arx ({e})", e=str(
                said.get("why") or said.get("state") or tpmseal._state.get("why") or "?")[:120]),
                "journalctl -u arx-gate -b")
        if not tpmseal.available():
            return _check("tpm_half", OK, tr("no TPM here: what Arx seals stays as before"))
        if not tpmseal.half_record_path().exists():
            return _half_unused()
        state = tpmseal.half_lock_state()
    except (OSError, ValueError, tpmseal.TPMError) as e:
        return _check("tpm_half", WARN, tr("the TPM did not answer now ({e})", e=str(e)[:120]))
    if state == "absent":
        return _half_gone()
    if (line := tpmlock.doctor_line()) is not None:
        return _check("tpm_half", WARN, line, f"sudo systemctl enable {tpmlock.UNIT}")
    return _half_unit() or _check("tpm_half", OK, tr("the TPM half of the authorization value is read once and closed in "
                                                     "this boot"))


def _half_unused() -> dict:
    from arx.modules import selfprotect
    if not selfprotect._half_create_here():
        return _check("tpm_half", OK, tr("the TPM half of the authorization value goes with self-protection, which is off: "
                                         "what Arx seals opens with the key on disk"))
    return _check("tpm_half", OK, tr("the TPM half of the authorization value is not in use here (the TPM did not take the "
                                     "index): what Arx seals stays as before"))


def _half_gone() -> dict:
    return _check("tpm_half", FAIL, tr("the TPM index with half of Arx's authorization value is gone"),
                  "sudo arx account recover <account>")


def _half_unit() -> dict | None:
    from arx.modules import service, tpmlock
    if not service._systemd_available():
        return None
    enabled = service.systemctl("is-enabled", tpmlock.UNIT, capture_output=True, text=True, check=False)
    if str(getattr(enabled, "stdout", "") or "").strip() not in ("enabled", "static"):
        return _check("tpm_half", WARN, tr("{u} is not enabled: the TPM half is read later in the boot", u=tpmlock.UNIT),
                      f"sudo systemctl enable {tpmlock.UNIT}")
    return None


def check_tpm_chip(c: dict) -> dict:
    """0.1.3 (A33): si el TPM es el chip que dice su certificado de fábrica, y qué cambia si no lo trae."""
    from arx.modules import tpmchip
    got = tpmchip.last()
    if got is None or got["state"] == "unknown":
        gate = _tpm_of_the_gate() is not None
        if got is None and gate:
            return _check("tpm_chip", OK, tr("Arx looks at which chip answers a few minutes after each start: not yet in "
                                             "this one"))
        got = tpmchip.update(net=True, tpm=not gate)
    state, maker = got["state"], str(got.get("maker") or "?")
    if state == "program":
        return _check("tpm_chip", WARN, tr("a program on this server answers as its TPM: it does not answer for a restart"),
                      tr("if you did not set up an emulator (swtpm), look at which program has /dev/vtpmx open"))
    if state == "foreign":
        return _check("tpm_chip", WARN, tr("the TPM does not hold the key of its own factory certificate"),
                      tr("look at what changed in the hardware or in the hypervisor"))
    return _check("tpm_chip", OK, {
        "none": tr("no TPM here: what Arx seals stays as before"),
        "busy": tr("the TPM did not answer now ({e})", e=str(got.get("why") or "?")),
        "bare": tr("the TPM brings no factory certificate, as in many clouds: Arx uses it the same and keeps its fingerprint"),
        "closed": tr("the TPM does not let its factory key be used: Arx uses it the same and keeps its fingerprint"),
        "unknown": tr("the TPM holds the key of its certificate, which names {who}; Arx could not follow it up to a known maker",
                      who=maker),
        "vouched": tr("the TPM is the chip that its maker certified ({who})", who=maker)}[state])


def check_boot(c: dict) -> dict:
    """0.1.3: quién respondió por este arranque (el TPM, alguien de fuera o una cuenta) y lo que espera a que responda."""
    from arx.modules import bootclock, extanchor, selfprotect, witness
    got = (selfprotect.ask_gate({"op": "status"}) or {}).get("boot")
    if not isinstance(got, dict):
        return _check("boot", OK, tr("the gate does not say who answered for this boot (self-protection is off, or an older gate)"))
    by = {"tpm": tr("the TPM: its count of starts and the sealed state agree"),
          "relay": tr("the network relay: what this server says agrees with what it said before the restart"),
          "witness": tr("your witness: what this server says agrees with what it said before the restart"),
          "account": tr("an Arx account"), "first": tr("nothing to compare yet: it is the first one Arx keeps")}.get(got.get("by"))
    if by:
        return _check("boot", OK, tr("this boot was answered for by {who}", who=by))
    line = tr("nobody has answered for this boot: Arx protects as always, and a maintenance pause from before the restart waits")
    if got.get("back"):
        return _check("boot", WARN, line + " · " + tr("a witness says that this server's state is older than what it saw"),
                      bootclock.ADOPT)
    if extanchor.status()["enabled"] or witness.status()["targets"]:      # contestará solo: nada que hacer
        return _check("boot", WARN if got.get("held") else OK, line, bootclock.ADOPT if got.get("held") else "")
    return _check("boot", WARN if got.get("held") else OK, line + " · " +
                  tr("with a TPM or a witness outside, a restart is answered for by itself (sudo arx config set "
                     "log.public_anchor true, or arx witness add)"), bootclock.ADOPT if got.get("held") else "")


def check_witness(c: dict) -> dict:
    """¿Alguien de fuera notaría que Arx se para? Y ¿el registro de incidentes sigue intacto?"""
    from arx.modules import logchain, natmap, response, witness
    st = witness.status()
    parts, fixes, status = [], [], OK
    head = logchain.head()
    if head:
        rep = logchain.verify(response._incidents_path())
        if rep.get("ok"):
            parts.append(tr("incident log sealed and intact ({n} lines)", n=rep.get("sealed", 0)))
        else:
            status = FAIL
            parts.append(tr("the incident log does not add up: {p} problem(s), {t} tampering noted",
                            p=len(rep.get("problems") or []), t=len(rep.get("tampers") or [])))
            fixes.append(tr("sudo arx log verify  (and compare with your witness:  arx witness verify)"))
    if not st["targets"] and not st["deadman"].get("url"):
        status = _worst(status, WARN)
        parts.append(tr("no external witness configured: pair one so another machine also tells you if Arx stops"))
        fixes.append(tr("another host:  sudo arx witness install  ·  here:  sudo arx witness add …  "
                        "(or a dead-man URL:  sudo arx witness deadman <url>)"))
    now = c["now"].timestamp()
    stale = max(WITNESS_STALE_S, 3 * int(st.get("interval_s") or 60))   # un intervalo de 600 s no es un testigo caído
    for t in st["targets"]:
        name = t.get("name") or t["url"]
        ok_at = t.get("last_ok")
        if t.get("last_error") or not isinstance(ok_at, (int, float)) or now - ok_at > stale:
            status = _worst(status, FAIL)
            parts.append(tr("witness {w}: no beat accepted for {age} ({why})", w=name,
                            age=_human_age(now - ok_at) if isinstance(ok_at, (int, float)) else tr("ever"),
                            why=t.get("last_error") or tr("no error recorded")))
            fixes.append(tr("sudo arx witness test  ·  is the guard running? is the witness reachable?"))
        else:
            parts.append(tr("witness {w}: beat accepted {age} ago", w=name, age=_human_age(now - ok_at)))
            if isinstance(t.get("nat"), dict) and not t["nat"].get("on"):     # 0.1.3: podría mirar desde fuera, y nadie se lo ha pedido
                parts.append(natmap.told(t))
    dm = st["deadman"]
    if dm.get("url"):
        if dm.get("ok") is False:
            status = _worst(status, WARN)
            parts.append(tr("dead-man URL: last call failed"))
            fixes.append(tr("check the dead-man URL:  arx witness deadman"))
        else:
            parts.append(tr("dead-man URL: on"))
    return _check("witness", status, " · ".join(parts), fixes[0] if fixes else "")


# ── 11. telemetry ────────────────────────────────────────────────────────────
def check_telemetry(c: dict) -> dict:
    from arx import telemetry
    cfg = c["cfg"]
    consent = telemetry.consent(cfg)
    if consent != "yes":
        detail = tr("not joined: nothing leaves this host") if consent == "no" else tr("not asked yet")
        parts = [detail]
        status, fix = OK, ""
    else:
        st = config.read_json(telemetry._state_path(), {}) or {}
        parts = [tr("joined")]
        status, fix = OK, ""
        if st.get("last_sent"):
            parts.append(tr("last report {age} ago", age=_human_age(time.time() - st["last_sent"])))
        elif st.get("since"):
            parts.append(tr("no report sent yet (the first waits a day)"))
        if str(st.get("last_result", "ok")) not in ("ok", ""):
            result = redact.scrub(str(st["last_result"]))
            status, fix = WARN, tr("the last report failed ({r}); it retries by itself. Check the network, or: arx telemetry",
                                   r=result)
            parts.append(tr("last result: {r}", r=result))
    if c["opts"].get("network"):
        health = _healthz(telemetry.ENDPOINT)
        parts.append(health["detail"])
        status = _worst(status, health["status"])
        fix = health["fix"] or fix
    return _check("telemetry", status, " · ".join(parts), fix)


def _net_why(e: Exception) -> str:
    """Por qué no se llegó, en palabras: el nombre de la clase del error no le dice nada a quien lo lee."""
    cause = getattr(e, "reason", e)
    if isinstance(cause, socket.gaierror):
        return tr("the name does not resolve")
    if isinstance(cause, TimeoutError):
        return tr("no answer in time")
    if isinstance(cause, ConnectionRefusedError):
        return tr("connection refused")
    if isinstance(cause, ssl.SSLError):
        return tr("no secure connection was possible")
    return tr("the connection failed")


def _healthz(endpoint: str) -> dict:
    parts = urllib.parse.urlsplit(endpoint)
    url = f"{parts.scheme}://{parts.netloc}/healthz"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": f"arx/{__version__}"}),
                                    timeout=5) as r:  # noqa: S310 (https fijo)
            code = r.status
    except (urllib.error.URLError, OSError, ValueError) as e:
        return {"status": WARN, "detail": tr("collector unreachable ({why})", why=_net_why(e)),
                "fix": tr("check this host's outbound network; Arx works without the collector")}
    if code != 200:
        return {"status": WARN, "detail": tr("collector answered {code}", code=code),
                "fix": tr("try again later; Arx works without the collector")}
    return {"status": OK, "detail": tr("collector reachable"), "fix": ""}


# ── 12. host ─────────────────────────────────────────────────────────────────
def _missing_key_sets() -> list[str] | None:
    """Los sets clave que faltan en la tabla `inet arx`; None si no se pudieron listar (solo nombres, sin elementos)."""
    out = _run(["nft", "-t", "list", "sets"])
    if out is None or out[0] != 0:
        return None
    block = re.search(r"table inet arx \{(.*?)\n\}", out[1], re.S)
    names = set(re.findall(r"\bset (\w+) \{", block.group(1))) if block else set()
    from arx.modules import profile
    return [k for k in KEY_SETS + (CUT_SETS if profile.enforced_now() else ()) if k not in names]


def _tool_effects() -> dict[str, str]:
    """Lo que Arx deja de hacer sin cada programa del sistema que usa (para decirlo si solo está fuera de SYSTEM_PATH)."""
    return {
        "docker": tr("the containers are not inspected"),
        "nft": tr("no blocks nor confinement in the firewall"),
        "auditctl": tr("no kernel audit rules"),
        "ausearch": tr("the kernel audit log is not read"),
        "sshd": tr("the SSH settings are neither checked nor proposed"),
        "sudo": tr("what sudo grants is read from sudoers only"),
        "zfs": tr("no recovery snapshots of ZFS"),
        "zpool": tr("the ZFS pools are not checked"),
        "btrfs": tr("no recovery snapshots of Btrfs"),
        "lvcreate": tr("no recovery snapshots of LVM"),
        "yara": tr("arx scan uses its own YARA engine"),
        "osqueryi": tr("osquery is not queried"),
        "ufw": tr("ufw is not used for blocks"),
        "journalctl": tr("the journal is not read"),
        "systemctl": tr("services are not managed"),
        "arx": tr("Arx runs itself with its own Python interpreter instead (python -m arx.cli)"),
    }


OUTSIDE_PLACES = "/usr/local/sbin:/usr/local/bin:/snap/bin:/opt/bin"


def outside_tools() -> list[tuple[str, str, str]]:
    """[(programa, dónde está, qué deja de hacer Arx)] de lo que Arx usa y no está en las carpetas del sistema
    (runcmd.SYSTEM_PATH) pero sí fuera: en el PATH del proceso, /usr/local, /snap/bin u /opt/bin. Arx no lo ejecuta
    desde ahí (un programa de esas carpetas se podría poner delante del del sistema)."""
    places = os.pathsep.join([OUTSIDE_PLACES, os.environ.get("PATH", "")])
    out = []
    for name, effect in _tool_effects().items():
        if runcmd.tool(name):
            continue
        where = shutil.which(name, path=places)
        if where:
            out.append((name, where, effect))
    return out


def check_host(c: dict) -> dict:
    from arx.modules import guard
    parts, statuses, fixes = [], [OK], []
    free = shutil.disk_usage(config.state_dir()).free
    parts.append(tr("{mb} MiB free in the state directory", mb=free // (1 << 20)))
    if free < MIN_FREE_BYTES:
        statuses.append(FAIL)
        fixes.append(tr("free some disk space: Arx cannot write its state (incidents, baseline) without it"))
    if _systemd():
        out = _run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
        synced = out is not None and out[0] == 0 and out[1].strip() == "yes"
        parts.append(tr("clock synchronized") if synced else tr("clock NOT synchronized"))
        if not synced:
            statuses.append(WARN)
            fixes.append(tr("a wrong clock breaks incident times and licenses:  sudo timedatectl set-ntp true"))
    tables = _run(["nft", "list", "tables"])
    has_nft = tables is not None and tables[0] == 0
    has_table = has_nft and "table inet arx" in tables[1]
    enforce = bool(guard.mode_seen())
    if not has_nft:
        parts.append(tr("nftables not available"))
        from arx.modules import flowwatch
        if (closes := flowwatch.can_close()) is not None:
            parts.append(tr("Arx closes the open connections of an address in the kernel") if closes else
                         tr("this kernel cannot close the open connections of an address (CONFIG_INET_DIAG_DESTROY)"))
        if enforce:
            statuses.append(FAIL)
            fixes.append(tr("sudo apt-get install nftables  (without it --enforce cannot contain anything)"))
        else:
            statuses.append(WARN)
            fixes.append(tr("sudo apt-get install nftables  (needed to block and confine)"))
    else:
        if not has_table and not _baseline_sealed():
            # la tabla nace con el sellado: antes no falta nada (y reiniciar arx sin línea base sellada no la crea)
            parts.append(tr("nftables: Arx's table is created when the baseline is sealed"))
        elif not has_table:
            parts.append(tr("nftables: Arx's table is missing"))
            statuses.append(FAIL if enforce else WARN)
            fixes.append(tr("the guard recreates it within one sweep:  {cmd}", cmd=_restart_order()))
        else:
            parts.append(tr("nftables: table inet arx present"))
            missing = _missing_key_sets()
            if missing is None:
                parts.append(tr("could not list the sets of Arx's table"))
                statuses.append(WARN)
                fixes.append(tr("sudo nft -t list sets"))
            elif missing:
                parts.append(tr("Arx's table exists but its sets are missing (emptied?): {names}", names=", ".join(missing)))
                statuses.append(FAIL if enforce else WARN)
                fixes.append(tr("the guard rebuilds it within one sweep:  {cmd}", cmd=_restart_order()))
            from arx.modules import response as _resp
            if (mig := _resp.migration_problem()):   # R3: los sets de bloqueo de antes, sin su techo
                parts.append(tr("the block sets could not be rebuilt with their element ceiling ({tries} tries, last "
                                "{at}): {error}", tries=mig.get("tries") or 1, at=str(mig.get("at") or "?")[:16],
                                error=str(mig.get("error") or "?")[:200]))
                statuses.append(WARN)
                fixes.append(tr("Arx retries every hour; send this line to support if it keeps failing"))
    cgroup2 = os.path.exists(CGROUP2_MARK)
    parts.append(tr("cgroup v2") if cgroup2 else tr("cgroup v1 (per-service rules need v2)"))
    try:   # rev-cgvista2 (3): dentro de un contenedor, la vista de los cgroups de Arx no aplica (informativo)
        from arx.modules import selfprotect as _sp
        if _sp.cg_kind() == "ns":
            parts.append(tr("in a cgroup namespace (a container): Arx's own cgroup view does not apply"))
    except Exception as _err:  # noqa: BLE001
        from arx.modules import vitals as _vitals
        _vitals.swallowed("doctor.cg_kind", _err)
    if not cgroup2:
        statuses.append(WARN)
        fixes.append(tr("boot with systemd.unified_cgroup_hierarchy=1"))
    parts.append(tr("kernel {k}", k=platform.release()))
    # 0.1.2 (contención-acciones): un vault lleno ya no copia evidencia (lo que hay que retirar se neutraliza o se
    # aparta en su sitio). Aquí y no con la base: también sin la base sellada (tercera ronda, O-11)
    from arx.modules import response
    if (config.state_dir() / "vault" / "manifest.json").exists():
        quota, _cap = response._vault_limits()
        used = response.vault_usage(fresh=True)
        if used >= quota * 0.8:
            parts.append(tr("the vault uses {used} of its {quota} MiB", used=used >> 20, quota=quota >> 20))
            statuses.append(WARN)
            fixes.append(tr("see what is in it:  sudo arx restore  ·  free evidence you no longer need:  sudo arx "
                            "restore --forget <id>  ·  or raise it:  sudo arx config set vault.quota_mb <MB>"))
    from arx.modules import safepath   # 0.1.2 (contención-acciones): cómo abre Arx lo que puede tocar otro
    o2 = safepath.openat2_status()
    parts.append(tr("paths opened with openat2") if o2["mode"] == "openat2"
                 else tr("paths opened by walking them (no openat2: {why})", why=o2["reason"] or "?"))
    for path in runcmd.untrusted_env_files():   # el proxy o el idioma de un fichero que no es solo de root: fuera
        target = runcmd.root_link(path)
        if target:   # R4 (rev-sudopath4): un enlace de root (un /etc hecho de enlaces, NixOS): a salvo, pero se dice
            parts.append(tr("{file} is a link (to {target}): Arx does not follow links to take the proxy or the "
                            "language, so it uses neither; that whole path is root's, so on a system whose /etc is "
                            "made of links (NixOS) this is expected", file=path, target=target))
            statuses.append(WARN)
            fixes.append(tr("nothing to do if your /etc is made of links (NixOS); otherwise, make {file} a regular file "
                            "of root", file=path))
            continue
        parts.append(tr("{file} is not only root's: Arx does not take the proxy nor the language from it", file=path))
        statuses.append(WARN)
        fixes.append(tr("sudo chown root:root {file} && sudo chmod go-w {file}", file=path))
    from arx.modules import service
    mine = service.install_writers()
    if mine:      # B1 (rev-sudopath3): con pip, el intérprete o el paquete de Arx que puede escribir otro
        parts.append(tr("others than root can write Arx's interpreter or package ({who}): they would be root through "
                        "Arx's service and arx remote", who="; ".join(mine[:3])))
        statuses.append(FAIL)   # R3 (rev-sudopath4): quien pueda escribir ahí es root
        fixes.append(tr("leave Arx's interpreter and package (and the folders above them) to root only: chown root, "
                        "chmod go-w"))
    writers = runcmd.usr_local_writers()
    if writers:   # el gestor de paquetes, sin /usr/local en su PATH
        parts.append(tr("others than root can write in /usr/local ({who}): the package manager runs with the system "
                        "folders only", who="; ".join(writers[:3])))
        statuses.append(WARN)
        fixes.append(tr("leave /usr/local, /usr/local/bin and /usr/local/sbin to root only (chown root, chmod go-w)"))
    for name, where, effect in outside_tools():   # una línea por programa: dónde está y qué deja de hacer Arx
        parts.append(tr("{name} is at {path}, outside the system folders: Arx does not run it from there ({effect})",
                        name=name, path=where, effect=effect))
        statuses.append(WARN)
        fixes.append(tr("install {name} from your distribution's packages: Arx runs system programs from /usr/sbin, "
                        "/usr/bin, /sbin and /bin", name=name))
    status = _worst(*statuses)
    return _check("host", status, " · ".join(parts), fixes[0] if fixes else "")


# ── 14. mac ──────────────────────────────────────────────────────────────────
AVC_TAIL_BYTES = 8 << 20


def _service_context() -> str | None:
    """La etiqueta SELinux con la que corre arx.service (la de su proceso principal)."""
    state = _show("arx", "MainPID")
    pid = (state or {}).get("MainPID", "0")
    if not pid.isdigit() or pid == "0":
        return None
    try:
        with open(f"/proc/{pid}/attr/current", "rb") as f:
            ctx = f.read(256).rstrip(b"\0\n").decode("ascii", "replace")
    except OSError:
        return None
    from arx.modules import selinux
    return ctx if selinux.valid(ctx) else None


def _avc_denials(ctx: str) -> int | None:
    """Cuántas denegaciones de SELinux sufrió ese contexto en lo último del log de auditd (None si no se lee)."""
    from arx.modules import sensors
    try:
        with open(sensors._audit_log_path(), "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - AVC_TAIL_BYTES))
            data = f.read()
    except OSError:
        return None
    needle = f"scontext={ctx} ".encode()
    return sum(1 for line in textlines(data) if line.startswith(b"type=AVC ") and b" denied " in line
               and needle in line + b" ")


def check_mac(c: dict) -> dict:
    """W9: SELinux y AppArmor siguen defendiendo, y la política no le niega nada a Arx (sin AVC suyos)."""
    from arx.modules import mac, selinux
    detail = mac.summary()
    if selinux.mode() == "permissive":
        return _check("mac", WARN, detail + tr(" · the policy only logs"),
                      tr("if nobody set it on purpose:  sudo setenforce 1  (and SELINUX=enforcing in /etc/selinux/config)"))
    if selinux.mode() == "enforcing":
        ctx = _service_context()
        if ctx:
            n = _avc_denials(ctx)
            if n is None:
                return _check("mac", OK, detail + tr(" · Arx runs as {ctx}", ctx=ctx.split(":")[2]))
            if n:
                return _check("mac", WARN, detail + tr(" · {n} SELinux denial(s) for Arx itself", n=n),
                              tr("see what it was denied:  sudo ausearch -m AVC -ts today | grep {t}",
                                 t=ctx.split(":")[2]))
            return _check("mac", OK, detail + tr(" · no SELinux denial for Arx ({t})", t=ctx.split(":")[2]))
    return _check("mac", OK, detail)


def check_hardening(c: dict) -> dict:
    """W6: la puntuación de endurecimiento, con lo que más la sube."""
    from arx.modules import hardening, imaplan
    sc = hardening.score()
    if sc["score"] is None:
        return _check("hardening", OK, tr("nothing to measure on this host"))
    status = OK if sc["score"] >= 70 else WARN
    detail = tr("{s}/100", s=sc["score"])
    fix = ""
    if sc["todo"]:
        top = sc["todo"][0]
        detail += tr(" · biggest gain: {t} (+{g})", t=top["title"], g=top["gain"])
        fix = top["fix"] or ""
        if status == WARN:
            fix = (fix + "  ·  " if fix else "") + tr("the full list:  arx proposals")
    if why := imaplan.refused():
        detail += tr(" · the record of what starts is not kept: {why}", why=why)
    return _check("hardening", status, detail, fix)


EXPORT_STALE_S = 15 * 60


def check_export(c: dict) -> dict:
    """W11: los destinos de exportación reciben lo que toca (y lo que no valida, se dice)."""
    from arx import export
    rows = export.status()
    if not rows:
        return _check("export", OK, tr("no destinations: events stay on this host (arx export add …)"))
    parts, fixes, status = [], [], OK
    now = c["now"].timestamp()
    for r in rows:
        name, st = r["name"], r["state"]
        if r["errors"]:
            status = _worst(status, FAIL)
            parts.append(tr("{n}: not valid ({e})", n=name, e="; ".join(r["errors"])))
            fixes.append(tr("arx export rm {n}  and add it again:  arx export add -h", n=name))
            continue
        if r["disabled"]:
            parts.append(tr("{n}: disabled", n=name))
            continue
        lag = r["lag"] or 0
        last_ok = st.get("last_ok")
        if st.get("broken") or (st.get("last_error") and lag and (not isinstance(last_ok, (int, float))
                                                                    or now - last_ok > EXPORT_STALE_S)):
            status = _worst(status, FAIL if st.get("broken") else WARN)
            parts.append(tr("{n}: failing ({e}), {b} bytes of the log waiting", n=name,
                            e=st.get("last_error") or "?", b=lag))
            fixes.append(tr("sudo arx export test {n}", n=name))
        elif "offset" not in st:
            parts.append(tr("{n}: not started yet (the guard picks it up within a minute)", n=name))
        else:
            parts.append(tr("{n}: up to date · {k} sent", n=name, k=int(st.get("sent") or 0)) if not lag
                         else tr("{n}: {b} bytes behind · {k} sent", n=name, b=lag, k=int(st.get("sent") or 0)))
        if st.get("dropped"):
            status = _worst(status, WARN)
            parts.append(tr("{n}: {d} event(s) refused by the destination", n=name, d=st["dropped"]))
    return _check("export", status, " · ".join(parts), fixes[0] if fixes else "")


def check_repo_keys(c: dict) -> dict:
    """0.1.2 (O-H3): el llavero del repositorio de Arx (apt) y su llave en la base de rpm (dnf) son los que trae esta
    versión. Si no, cuando la llave anterior se retire, el servidor dejará de recibir versiones sin enterarse."""
    from arx.modules import repokeys
    status, detail, fix = repokeys.status()
    return _check("repo_keys", OK if status == "ok" else WARN, detail, fix)


def check_packages(c: dict) -> dict:
    """0.1.2 · lim-confianza (L3-1, L3-4): los manifiestos de paquete contra lo que firmó la distribución, y las llaves y
    fuentes de apt/dnf que Arx no reconoce."""
    from arx.modules import pkgseal
    st = pkgseal.load()
    pkgs = pkgseal.packages(st)
    if not st.get("sealed"):
        return _check("packages", OK, tr("package manifests not sealed yet (the guard does it in the background)"))
    levels: dict[str, int] = {}
    for r in pkgs.values():
        levels[r.get("lvl") or "?"] = levels.get(r.get("lvl") or "?", 0) + 1
    bad = pkgseal.findings()
    detail = tr("{s} package(s) verified against the distribution's signature · {t} sealed, still to verify · "
                "{l} not from a signed repository · {k} pinned repository key(s)", s=levels.get("signed", 0),
                t=levels.get("tofu", 0) + levels.get("pending", 0),
                l=levels.get("local", 0) + levels.get("self_unsigned", 0),
                k=len(st.get("anchors") or {}))
    if levels.get("tofu") and not pkgseal.snapshot_enabled():
        detail += " · " + tr("versions no signed index keeps any more stay sealed on first use; to check them against "
                             "the distribution's archives (it tells those services which versions you run):  sudo arx "
                             "config set pkgseal.snapshot true")
    if levels.get("launchpad"):
        # revisión de L3: otro nivel, dicho aparte: no lo firmó la distribución con OpenPGP, lo publica Launchpad por TLS
        detail += " · " + tr("{n} verified only against Launchpad over TLS (Ubuntu versions from before Arx that no "
                             "signed index keeps)", n=levels["launchpad"])
    if bad:
        return _check("packages", FAIL if any(b["sev"] == "crit" for b in bad) else WARN,
                      detail + " · " + "; ".join(b["detail"] for b in bad[:3]),
                      tr("look at it:  sudo arx status  (if it is yours:  sudo arx accept)"))
    return _check("packages", OK, detail)


def check_tpm(c: dict) -> dict:
    """Revisión de L3 (R6): el estado del gate, sellado al TPM; y si el arranque lo ata (Secure Boot). Tercera revisión
    (T1): lo pregunta al gate (arx doctor abriendo el TPM sería, para el LSM, alguien de fuera) y dice qué otros
    usuarios del TPM hay aquí y si el LSM los deja pasar."""
    from arx import tpmseal
    from arx.modules import selfprotect, tpmusers
    gate = (selfprotect.ask_gate({"op": "status"}) or {}).get("tpm")
    st = gate if isinstance(gate, dict) and "tpm2" in gate else tpmseal.status()
    if not st["tpm2"]:   # es el hardware, no una configuración: se dice sin pedir nada
        return _check("tpm", OK, tr("no TPM2 here: the gate keeps its state without sealing it to the hardware; with or "
                                     "without it, no code from before the gate started is accepted"))
    try:
        users = tpmusers.detect()
    except Exception:  # noqa: BLE001
        users = []
    extra = ""
    if users:
        names = ", ".join(sorted({u["detail"] for u in users}))[:300]
        extra = " · " + tr("other TPM users here: {names}", names=names)
        left = sorted({u["detail"] for u in users if not u.get("excepted")})
        if left:
            extra += " · " + (tr("protect.tpm_strict DENIES them: {names}", names=", ".join(left)[:200])
                              if st.get("strict") else
                              tr("Arx warns when they open it (with protect.tpm_strict it would deny them): {names}",
                                 names=", ".join(left)[:200]))
    try:
        nogen = tpmusers.no_generation()
    except Exception:  # noqa: BLE001
        nogen = []
    if nogen:   # rev-gatepin14 (N2): sin la generación del inodo, lo que no se distingue de un inodo reutilizado no pasa
        extra += " · " + tr("on its filesystem Arx cannot tell these from a reused inode, so the kernel never lets "
                            "them open the TPM{strict}: {paths}", paths=", ".join(nogen)[:200],
                            strict="" if st.get("strict") else tr(" (with protect.tpm_strict)"))
    if st.get("srk"):   # cuarta revisión de L3 (M2): la llave primaria, confiada al primer uso; su huella, a la vista
        extra += " · " + tr("TPM storage key {fpr} (trusted on first use)", fpr=st["srk"])
    if nogen and st.get("strict"):
        # rev-gatepin15 (N2-a): con el estricto puesto, esos usuarios del TPM no abren nunca (ZFS, tmpfs, overlayfs):
        # se dice como aviso, con la salida (quitar el estricto o llevarlos a un sistema de ficheros con generación)
        return _check("tpm", WARN, tr("with protect.tpm_strict, these TPM users never open the TPM: their filesystem "
                                     "does not give the inode generation (ZFS, tmpfs, overlayfs): {paths}",
                                     paths=", ".join(nogen)[:200]) + extra,
                      tr("turn protect.tpm_strict off for them, or keep their programs on a filesystem that gives it "
                         "(ext4, xfs, btrfs)"))
    if not st["nv"]:
        return _check("tpm", WARN, tr("TPM2 without a usable monotonic counter ({why}): the gate state is sealed "
                                     "without it", why=st.get("nv_why") or "?") + extra)
    if st.get("secure_boot") is not True:
        return _check("tpm", WARN, tr("gate state sealed to the TPM, but with no boot binding: Secure Boot is off, so "
                                     "PCR 7 does not tell a trusted boot from another") + extra,
                      tr("turn Secure Boot on in the firmware (before:  sudo arx protect reseal)"))
    return _check("tpm", OK, tr("gate state sealed to the TPM and to the measured boot (Secure Boot, PCR 7), with a "
                                "monotonic counter") + extra)


def _places_note() -> str:
    """lo que el gate dejó en /run de sus directorios, de un Arx de antes (sin las líneas de
    /etc/fstab de este arranque)."""
    with contextlib.suppress(Exception):
        doc = config.published_doc()
        if doc is not None and doc.get("inner") is None and doc.get("schema") is None:
            return tr("the record of this boot's directories comes from a previous version of Arx: it is completed "
                      "when the server restarts")
    return ""


def check_kernel_hooks(c: dict) -> dict:
    """0.1.3: dónde deciden los programas de Arx en este núcleo."""
    from arx.modules import bpflsm, hookmode, selfprotect
    lsms, how = bpflsm.lsm_list(), hookmode.mode()
    if how == hookmode.NONE:                    # el gate sabe dónde deciden los suyos
        said = (selfprotect.ask_gate({"op": "status"}) or {}).get("hooks")
        if said in (hookmode.LSM, hookmode.FMODRET):
            how = said
        elif hookmode.unasked():
            return _check("kernel_hooks", OK, tr("where Arx's programs decide in the kernel: not checked (needs root)"))
    if how == hookmode.NONE and not lsms:
        return _check("kernel_hooks", OK, tr("where Arx's programs decide in the kernel: not checked ({why})",
                                             why=tr("cannot read which security modules are active ({p})", p=bpflsm.LSM_LIST)))
    want = bpflsm.recommended_lsm(lsms)
    add = tr("the bpf LSM is not active (now: {l}); add it at boot, keeping the list: lsm={want}", l=",".join(lsms), want=want)
    said = tr("Arx's programs decide {where}", where=hookmode.text(how))
    if how == hookmode.NONE:
        return _check("kernel_hooks", WARN, said, add if "bpf" not in lsms else "")
    if how == hookmode.FMODRET and lsms and hookmode.preempts():
        said += tr(". A suggestion, not a need: this kernel is set to preempt fully, and with that setting the LSM hooks "
                   "are the better place for them: lsm={want}", want=want)
    return _check("kernel_hooks", OK, said)


def check_gate_pin(c: dict) -> dict:
    """0.1.2 (gatepin): con el backend bpf-lsm en el núcleo y la autoprotección, el backend queda fijado en su conjunto
    (el núcleo mantiene la protección mientras el gate vuelve) y el gate escribe su latido. Si no, se dice. Y lo que
    el gate dejó en /run, si es de un Arx de antes (_places_note)."""
    got = _gate_pin(c)
    note = _places_note()
    if note:
        got = dict(got, detail=f"{got['detail']}; {note}")
    from arx.modules import kept, selfprotect
    st = (selfprotect.ask_gate({"op": "status"}) or {}).get("kept")
    if isinstance(st, dict):           # 0.1.3: qué sigue negando el núcleo mientras el gate no está
        got = dict(got, detail=f"{got['detail']}; " + tr("without the gate: {v}", v=kept.describe(st)))
        if kept.failing(st) and got["status"] == OK:
            got.update(status=WARN, fix=tr("look at  arx gate status  and  journalctl -u arx-gate"))
    return got


def _gate_pin(c: dict) -> dict:
    from arx.modules import gate
    st = config.read_json(gate._state_path(), {}) or {}
    b = st.get("backend") or {}
    sealed = [str(x) for x in (st.get("programs_sealed") or []) if x]
    if sealed:          # gate-vuelve (2): lo que no se vuelve a cargar en este arranque, y qué deja de cubrir
        from arx.modules import bpflsm
        covers = [tr(c) for c in (bpflsm.program_covers(n) for n in sealed) if c]
        return _check("gate_pin", FAIL,
                      tr("not loaded in this boot (the kernel failed with them): {names}; not covered until the server "
                         "restarts or Arx or the kernel is updated: {covers}", names=", ".join(sealed),
                         covers="; ".join(covers) or tr("what those programs do")),
                      tr("look at  journalctl -k -b | grep -i bpf; a restart of the server loads them again"))
    from arx.modules import selfprotect
    gst = selfprotect.ask_gate({"op": "status"}) or {}
    if gst.get("self_missing"):         # gate-vuelve: la autoprotección sin sus programas LSM, y lo que sigue
        what = tr("self-protection not in the kernel ({why}); not covered: {missing}; in force: {kept}",
                  why=str(gst.get("why") or "?")[:200], missing="; ".join(gst["self_missing"]),
                  kept="; ".join(gst.get("self_kept") or []))
        if gst.get("why_code") == "no_attach":
            return _check("gate_pin", WARN, what, tr("a kernel that attaches LSM programs (BPF trampolines) loads them; "
                                                     "this one is looked at once per gate start"))
        return _check("gate_pin", WARN, what, tr("the gate tries again by itself; look at  journalctl -u arx-gate  and "
                                                 "at the policy of the security modules listed"))
    lim = st.get("limits") if isinstance(st.get("limits"), dict) else {}
    limits = tr("the gate cannot put back its limits nor those of Arx's slice: {why}", why=str(lim["why"])[:160]) \
        if lim.get("why") else None    # H1 de rev-clase7: sin su copia de escritura del árbol de cgroups
    if not b.get("kernel"):
        if limits:
            return _check("gate_pin", WARN, limits, tr("look at  arx gate status  and  journalctl -u arx-gate"))
        return _check("gate_pin", OK, tr("the gate does not decide in the kernel here (bpf-lsm backend off)"))
    problems = [limits] if limits else []
    if b.get("pin_why"):
        problems.append(tr("not pinned in the self-protection set: {why}", why=str(b["pin_why"])[:160]))
    if b.get("beat_why"):
        problems.append(tr("heartbeat not written: {why}", why=str(b["beat_why"])[:160]))
    if problems:
        return _check("gate_pin", WARN, "; ".join(problems),
                      tr("look at  arx gate status  and  journalctl -u arx-gate"))
    if b.get("pinned"):
        return _check("gate_pin", OK, tr("bpf-lsm backend pinned in the self-protection set: the kernel keeps the "
                                         "protection while the gate comes back"))
    return _check("gate_pin", OK, tr("bpf-lsm backend lives with the gate (self-protection off or not pinned yet)"))
SECRETS_OLD = re.compile(r"^kernel \((?:old programs|not mended): (.*)\)$", re.S)


def check_peer_identity(c: dict) -> dict:
    """V1 (peerid): ¿puede el gate saber quién tiene de verdad el otro extremo de una conexión? Cómo lo comprueba en este
    núcleo (peerid.method: exacto; de solo lectura con ptrace_scope=3; por eco sin unix_diag; o de ninguna forma) y lo
    último que el gate no pudo comprobar. Sin poder comprobarlo, lo que solo puede pedir un proceso de Arx concreto (el
    guardián, la parada de su unidad, el relevo, el canal de un equipo) se niega: FAIL, con la salida."""
    if not sys.platform.startswith("linux"):
        return _check("peer_identity", OK, tr("not checked here (Linux only)"))
    from arx.modules import peerid, selfprotect
    try:
        how = peerid.method()
    except Exception as e:  # noqa: BLE001 - sin poder probarlo, se dice
        how = f"{type(e).__name__}: {e}"
    st = selfprotect.ask_gate({"op": "status"}) or {}
    last = str(st.get("peer_why") or "")
    if how not in ("exact", "read-only", "name") or last.startswith("unverifiable"):
        why = last[len("unverifiable: "):] if last.startswith("unverifiable") else how
        return _check("peer_identity", FAIL, tr("the gate cannot tell who holds the other end of its connections ({why}): "
                                                "what only Arx's guardian, the stop of its unit or its relay may ask "
                                                "is refused", why=why),
                      tr("it needs pidfd_getfd (kernel 5.6 or later) or unix_diag:  modprobe unix_diag  (with "
                         "kernel.modules_disabled=1 it is loaded at the next boot: restart the server)"))
    if how == "name" or st.get("peer_method") == "pidfd":
        return _check("peer_identity", WARN, tr("the gate checks who holds the other end of its connections without "
                                                "unix_diag ({how}): it still works, with less certainty for the roles "
                                                "systemd gives", how=tr("by naming its end") if how == "name" else
                                                tr("by the pidfd of the connection")),
                      tr("load it:  modprobe unix_diag  (with kernel.modules_disabled=1, at the next boot: Arx leaves it "
                         "in modules-load.d)"))
    note = tr(" (read-only: kernel.yama.ptrace_scope=3)") if how == "read-only" else \
        tr(" (read-only: the gate's unit may not use unshare ({why}))", why=st["peer_no_table"]) if st.get("peer_no_table") else ""
    return _check("peer_identity", OK, tr("who is at the other end of each connection of the gate is checked") + note)


def check_dest_keys(c: dict) -> dict:
    """0.1.3: quién guarda las claves y los testigos de los destinos (IA, bot, exportaciones), y si algún aviso espera
    al del bot. Solo nombres."""
    from arx import notify
    from arx.modules import destkeys, selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    lost = destkeys.missing(st)
    got = destkeys.where(st)
    status, parts, fix = OK, [], ""
    if got:
        who, held, here = got
        if held:
            parts.append(tr("Arx's gate keeps the ones of {n}, out of /etc/arx/secrets.json", n=", ".join(held[:12])))
        if who == "silent":
            status, fix = WARN, tr("look at  sudo arx protect status  and  journalctl -u arx-gate")
            parts.append(tr("the gate cannot give them now: the guardian goes on with what it has in memory. If it stays "
                            "like this and the change is yours, an Arx account puts them back with  sudo arx protect adopt"))
        if here:
            parts.append(tr("in /etc/arx/secrets.json (0600): {n}", n=", ".join(here[:12])))
    if lost:
        status, fix = WARN, tr("set it again with the usual command:  arx setup, arx ai key set, arx export add")
        parts.append(tr("Arx's gate no longer has {n}: its file is missing or cannot be read", n=", ".join(lost[:12])))
    if (n := notify.waiting_count()):
        status, fix = WARN, fix or tr("look at  sudo arx protect status  and  journalctl -u arx-gate")
        parts.append(tr("{n} alerts could not go out by Telegram yet: the guardian sends them as soon as it can", n=n))
    return _check("dest_keys", status, "; ".join(parts) or tr("no keys or tokens of destinations"), fix)


def _exit_lacking(st: dict) -> dict | None:
    """0.1.3 (setrecover): las cuentas de antes, que aún no tienen con qué recuperar ese conjunto sin reiniciar."""
    box = st.get("set_exit") if isinstance(st.get("set_exit"), dict) else {}
    names = [str(n) for n in box.get("without") or []] if box.get("ready") else []
    if not names:
        return None
    return _check("gate_secrets", WARN, tr("the accounts' code secrets are guarded in the kernel; these accounts are from "
                                           "an earlier version and their 12 words do not serve yet to recover that set "
                                           "without a restart: {names}", names=", ".join(names)),
                  tr("low priority: each of them gets it the next time it renews its words:  sudo arx account recover "
                     "<name>"))


def check_gate_secrets(c: dict) -> dict:
    """0.1.2 (gatepin): el conjunto que guarda en el núcleo los secretos de los códigos de las cuentas, según el gate
    (status.secrets): con los programas de ahora, esperando a que se lo pasen, o con los de un gate anterior que aún no
    pudo sustituir (lo reintenta solo)."""
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    if not st:
        return _check("gate_secrets", OK, tr("not checked: the gate does not answer (see the service check)"))
    state = str(st.get("secrets") or "")
    # con la autoprotección apagada el gate no guarda ni espera ninguno, pero uno que quedó de un gate anterior, sin
    # nadie vivo que lo sujete, le sigue negando los secretos
    if state in ("", "off") and not (st.get("totp_wait") and st.get("totp_wait_why") not in ("tpm", "sealed")
                                     and selfprotect.orphaned_seen(st)):
        return _check("gate_secrets", OK, tr("the accounts' code secrets are not guarded in the kernel here "
                                             "(self-protection off, or its programs are not in the kernel)"))
    full = st.get("keys_full") if isinstance(st.get("keys_full"), dict) else None
    if full:
        # 0.1.2 (gatesign): un conjunto de antes (de este arranque, adoptado en una actualización) más pequeño
        return _check("gate_secrets", WARN, tr("the set that guards Arx's secrets in the kernel has room for {n} files "
                                               "and one of Arx's signing keys did not fit: it stays out of it until the "
                                               "next reboot", n=full.get("cap") or "?"),
                      tr("reboot when you can: the set made after it has room for all of them"))
    left = int(st.get("left_gate_tries") or 0)
    if state == "kernel" and left:
        # rev-integra2 (G1): el gate anterior, ya sin registro al irse, intentó abrirlos y el núcleo se lo negó
        return _check("gate_secrets", WARN, tr("the accounts' code secrets are guarded in the kernel; the previous gate, "
                                               "already out of its set as it left, tried to open them {n} time(s) and "
                                               "the kernel refused it", n=left),
                      tr("if it repeats, look at  journalctl -u arx-gate  around the last restart"))
    lacking = _exit_lacking(st) if state == "kernel" else None
    if lacking:
        return lacking
    if state == "kernel":
        from arx.modules import secretreads
        told = secretreads.summary_line()
        return _check("gate_secrets", OK, (tr("the accounts' code secrets are guarded in the kernel, also with the gate "
                                              "stopped (pinned set)") if st.get("secrets_pinned") else
                                           tr("the accounts' code secrets are guarded in the kernel while the gate runs"))
                      + (f"  ·  {told}" if told else ""))
    m = SECRETS_OLD.match(state)
    if m:
        return _check("gate_secrets", WARN, tr("the set that guards the accounts' code secrets keeps programs of a "
                                               "previous gate ({why}); the gate tries again by itself", why=m.group(1)),
                      tr("if it lasts, look at  journalctl -u arx-gate"))
    if state in ("", "off") or state.startswith("waiting"):
        orphaned = selfprotect.orphaned_seen(st)
        if orphaned:   # pinroot (lab): nadie vivo lo sujeta, nadie se lo va a pasar
            from arx.modules import setrecover
            return _check("gate_secrets", FAIL, tr("the gate waits for the set that guards the accounts' code secrets, "
                                                   "and nobody alive holds it ({sets}): nobody is going to hand it "
                                                   "over, and meanwhile no account code can be checked",
                                                   sets=", ".join(os.path.basename(p) for p in orphaned)),
                          setrecover.way_out(st))
        if not selfprotect.guard_running():
            return _check("gate_secrets", FAIL, tr("the gate waits for the set that guards the accounts' code secrets "
                                                   "and Arx's guard, the one that hands it over, is not running: no "
                                                   "account code can be checked"), selfprotect.guard_fix())
        return _check("gate_secrets", WARN, tr("the gate waits for the guardian to hand over the set that guards the "
                                               "accounts' code secrets ({state}): meanwhile no account code can be "
                                               "checked", state=state), tr("look at  arx protect status"))
    if state.startswith("unpinned"):
        if "PermissionError" in state or "Errno 1]" in state:   # pinroot: otro guardaba el sitio al crearlo
            return _check("gate_secrets", WARN, tr("the accounts' code secrets are guarded in the kernel only while the "
                                                   "gate runs ({state}): another process held the place of those sets "
                                                   "when it made its own; the gate tries again by itself",
                                                   state=state),
                          tr("look at who made the sets:  ls -l /sys/fs/bpf  and the critical about them in  "
                             "journalctl -u arx"))
        return _check("gate_secrets", WARN, tr("the accounts' code secrets are guarded in the kernel only while the gate "
                                               "runs ({state})", state=state),
                      tr("mount bpffs at /sys/fs/bpf to keep them guarded when it stops"))
    return _check("gate_secrets", WARN, tr("the set that guards the accounts' code secrets: {state}", state=state),
                  tr("look at  journalctl -u arx-gate"))


def check_kshield(c: dict) -> dict:
    """El escudo del núcleo (kguard, kshield y su linaje) según el gate: si un programa que este núcleo admite no cargó
    (el verificador lo rechazó, un enlace que no engancha), se dice cuál y por qué; no basta con que el gate esté vivo."""
    from arx.modules import kcover, selfprotect
    gst = config.read_json(config.state_dir() / "gate_state.json", {}) or {}
    brake, still = gst.get("brake") or {}, gst.get("still") or {}
    note = (" · " + tr("kernel brake: this kernel's BTF does not name {args}; it uses their usual place",
                       args=", ".join(str(a) for a in brake["assumed"][:4]))) if brake.get("assumed") else ""
    lack = [tr("kernel brake: this kernel has the {h} hook but not what Arx reads from it ({what})", h=h, what=str(w)[:120])
            for h, w in sorted((brake.get("incomplete") or {}).items())]
    if still.get("missing"):
        lack.append(tr("keeping stopped processes stopped: this kernel lacks the hooks {h}",
                       h=", ".join(map(str, still["missing"]))))
    note += "".join(" · " + x for x in lack)
    level, fix = (WARN, tr("send this report (arx doctor --json)")) if lack else (OK, "")
    st = selfprotect.ask_gate({"op": "status"}) or {}
    if not st:
        return _check("kshield", level, tr("not checked: the gate does not answer (see the service check)") + note, fix)
    if st.get("kcover") is None and not st.get("kcover_failed") and not st.get("modguard_failed"):
        # apagado en la configuración o sin LSM bpf: no aplica aquí (lo dicen hardening y `arx protect`)
        why = st.get("kcover_why") or tr("the gate did not load it")
        return _check("kshield", level, tr("kernel shield not active: {why}", why=str(why)[:200]) + note, fix)
    rep = kcover.shield_report(st)
    parts = kcover.shield_parts(rep)
    count = tr("{n} programs loaded", n=rep["loaded"]) + note
    if (st.get("memlock") or {}).get("memory"):
        count += " · " + tr("reading the kernel's memory and hibernating need a window")
    if rep.get("total"):
        count += " · " + tr("shield {ok}/{total} verified", ok=rep.get("verified"), total=rep.get("total"))
    if parts:
        return _check("kshield", WARN, count + " · " + "; ".join(parts),
                      tr("what did not load leaves that limit open on this server; send this report "
                         "(arx doctor --json) and look at: sudo arx protect modules status"))
    return _check("kshield", level, count, fix)


def check_privileged(c: dict) -> dict:
    """0.1.2: los programas que dan poderes se comparan antes de que corran (gate en «prevent»). Avisa si alguno sigue con
    otro contenido, o si el servidor no da para compararlos a tiempo y se repite."""
    from arx.modules import gate
    st = config.read_json(gate._state_path(), {}) or {}
    content = st.get("content") or {}
    if content.get("stuck"):
        return _check("privileged", WARN, tr("nobody can run {paths} until its content is the checked one again",
                                             paths=", ".join(map(str, content["stuck"][:5]))),
                      tr("end the processes that have it loaded or reboot, and reinstall its package if it still does not "
                         "match"))
    if int(content.get("load_episodes") or 0) >= 2:
        by = ", ".join(f"{gate._account_name(a)} ({n})" for a, n in content.get("load_accounts") or [])
        return _check("privileged", WARN, tr("{n} runs of programs that give root or part of it went ahead before Arx "
                                             "compared them, {times} times in a day, because the server was too busy: "
                                             "{accounts}", n=content.get("load_recent"), times=content["load_episodes"],
                                             accounts=by),
                      tr("look at what is using the disk or the processor; Arx compares them just the same while they run"))
    if st.get("mode") != "prevent" or not content:
        return _check("privileged", OK, tr("programs that give root are compared on every run"))
    return _check("privileged", OK, tr("programs that give root are compared before they run"))


def check_kernel_switches(c: dict) -> dict:
    """Los interruptores del núcleo que usan los programas de Arx (ftguard), según el gate."""
    from arx.modules import ftguard, selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    if not st:
        return _check("switches", OK, tr("not checked: the gate does not answer (see the service check)"))
    if st.get("switches") is None:
        return _check("switches", OK, tr("no kernel program of Arx is used here"))
    bad = ftguard.problems(st) or ftguard.runs_problems(st)
    if bad:
        return _check("switches", FAIL, "; ".join(t for t, _ in bad), bad[0][1])
    bad = ftguard.sysctl_problems(st)
    if bad:
        return _check("switches", WARN, "; ".join(t for t, _ in bad), bad[0][1])
    keys = ", ".join(sorted(st["switches"]))
    if (st.get("runs") or {}).get("ok"):
        return _check("switches", OK, tr("Arx keeps at 1 what its kernel programs need ({keys}), and checks every second "
                                         "that they run", keys=keys))
    return _check("switches", OK, tr("Arx keeps at 1 what its kernel programs need ({keys})", keys=keys))


def check_own_sockets(c: dict) -> dict:
    """¿Pasan las conexiones de Arx por delante de sus propios bloqueos (ownmark)? Lo que el guardián le dice al gate."""
    from arx.modules import ownmark, selfprotect
    st = (selfprotect.ask_gate({"op": "status"}) or {}).get("own_sockets")
    if not isinstance(st, dict):
        return _check("own_sockets", OK, tr("not checked: the gate has not heard from the guardian yet"))
    if st.get("active"):
        return _check("own_sockets", OK, tr("Arx's own connections go ahead of its blocks"))
    if st.get("why") == ownmark.NO_CGROUP:
        return _check("own_sockets", WARN, tr("Arx's own connections do not go ahead of its blocks: this system does not "
                                              "give each service its own cgroup v2"),
                      tr("boot with systemd.unified_cgroup_hierarchy=1; meanwhile Arx does not block the addresses it uses"))
    return _check("own_sockets", WARN, tr("Arx's own connections do not go ahead of its blocks: {why}",
                                          why=str(st.get("why") or "?")[:200]),
                  tr("Arx tries again on its own, and meanwhile it does not block the addresses it uses; if it lasts, send "
                     "this report (arx doctor --json)"))


def check_valuable(c: dict) -> dict:
    """Los árboles valiosos (kernel.valuable): en qué punto está el presupuesto de cada uno (aprendiendo, día n de 7;
    fijado; o el suyo propio)."""
    from arx.modules import vbudget
    rows = vbudget.status_from_disk(c.get("cfg"))
    if not rows:
        return _check("valuable", OK, tr("no valuable trees configured (kernel.valuable)"))
    parts = []
    for r in rows:
        if r["mode"] == "explicit":
            parts.append(tr("{tree}: its own budget, {n}", tree=r["tree"], n=r["budget"]))
        elif r["mode"] == "learning":
            parts.append(tr("{tree}: learning, day {d} of {of} (ceiling {c})", tree=r["tree"], d=r["day"],
                            of=r["of"], c=r["ceiling"]))
        elif r["mode"] == "fixed":
            parts.append(tr("{tree}: fixed at up to {n} ({a} account(s); any other, {floor})", tree=r["tree"],
                            n=r["budget"], a=r["actors"], floor=r["floor"]))
        elif r["mode"] == "general":
            parts.append(tr("{tree}: the general budget, {n}", tree=r["tree"], n=r["budget"]))
        else:
            parts.append(tr("{tree}: starts learning when the service takes it", tree=r["tree"]))
        if r.get("live_day"):
            parts.append(tr("{tree}: also learning what each account keeps mapped, day {d} of {of}", tree=r["tree"],
                            d=r["live_day"], of=7))
    from arx.modules import kshield
    if not kshield.live_supported():   # ktrees-map: sin bpf_for_each_map_elem, lo proyectado cuenta solo por ventana
        parts.append(tr("writable shared mappings count once per file and window (this kernel cannot go through the "
                        "live ones)"))
    blind = vbudget.btrfs_blind([r["tree"] for r in rows])
    if blind:
        return _check("valuable", WARN, "; ".join(parts) + ". " +
                      tr("this kernel does not describe btrfs to Arx (no BTF for it): for {trees}, files of the other "
                         "subvolumes of the same disk count as files of the tree", trees=", ".join(blind)),
                      tr("load the btrfs module with its BTF (a kernel of your distribution has it) or give each of "
                         "those trees its own disk"))
    return _check("valuable", OK, "; ".join(parts))


def check_process_guard(c: dict) -> dict:
    """Los programas de procguard (señales por E/S, límites, /proc, ficheros del núcleo) y los de coreguard, según el gate."""
    from arx.modules import coreguard, procguard, selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    if not st:
        return _check("process_guard", OK, tr("not checked: the gate does not answer (see the service check)"))
    if st.get("procguard") is None:
        return _check("process_guard", OK, tr("self-protection in the kernel is not in use here (arx protect status)"))
    bad = procguard.problems(st) + coreguard.problems(st)
    if bad:
        return _check("process_guard", WARN,
                      tr("{n} kernel hook(s) that guard Arx's processes are not in use: {names}", n=len(bad),
                         names="; ".join(f"{hook} ({why})" for hook, why in bad)),
                      tr("send this report (arx doctor --json); the rest of the self-protection keeps working"))
    return _check("process_guard", OK, tr("the kernel keeps the limits, the priority and the /proc files of Arx's "
                                          "processes, and the signals that files send"))


def check_log_anchor(c: dict) -> dict:
    """0.1.2 · lim-confianza (L3-2): la pública del sello del registro está fuera del servidor desde el principio."""
    from arx.modules import extanchor
    st = extanchor.status()
    if not st.get("public"):
        return _check("log_anchor", OK, tr("the incident log's public seal starts with the next incident"))
    if st.get("conflict"):
        return _check("log_anchor", FAIL, tr("the Arx network relay already has another public key for this log's "
                                            "chain: someone registered it first"),
                      tr("compare  arx log anchor --public  with what you noted; ask for help if they differ"))
    if st.get("anchored"):
        return _check("log_anchor", OK, tr("the public key of the incident log is anchored off this server"))
    if not st.get("enabled"):
        return _check("log_anchor", WARN, tr("the public anchor is off: only a witness or what you note protects the "
                                            "log written before it"),
                      tr("sudo arx config set log.public_anchor true  (or note  arx log anchor --public  off the "
                         "server)"))
    return _check("log_anchor", WARN, tr("the public key of the incident log is not anchored off this server yet "
                                        "({e})", e=st.get("last_error") or tr("no answer yet")),
                  tr("note it yourself meanwhile:  arx log anchor --public"))


def check_life(c: dict) -> dict:
    """0.1.3: el latido de vida llega al relevo, y hay por dónde avisar a la persona si este servidor calla."""
    from arx.modules import extanchor, life, witness
    st = extanchor.status()
    own = bool(witness.status()["targets"])
    if not st["enabled"]:
        if own:
            return _life_unsaid() or _check("life", OK, tr("your witness follows this server; the network relay is off"))
        return _check("life", WARN, tr("nobody outside notices if this server goes silent"),
                      tr("sudo arx config set log.public_anchor true  (or pair a witness: arx witness add)"))
    got = st["life"]
    at = got.get("at")
    if not at or time.time() - at > 3 * life.QUIET_S:
        why = got.get("error") or tr("no answer yet")
        return _check("life", WARN, tr("the network relay has not heard this server since {a} ({e})", a=life.clock(at), e=why)
                      if at else tr("the network relay has not heard this server yet ({e})", e=why),
                      tr("check that this server can reach the internet over https; Arx retries by itself"))
    if not got.get("alerts") and not own:
        return _check("life", WARN, tr("the network relay follows this server, but it has no way to tell you if it goes "
                                       "silent"), tr("sudo arx witness alerts <https URL> | telegram"))
    return _life_unsaid() or \
        _check("life", OK, tr("this server is followed from outside, and you are told if it goes silent"))


def _life_unsaid() -> dict | None:
    """El Arx de antes acabó sin dejar en el disco por qué: quien sigue a este servidor lo verá como una parada sin
    anunciar."""
    from arx.modules import life
    got = life.unsaid()
    if got is None:
        return None
    if got["e"]:
        return _check("life", WARN, tr("Arx stopped for {why} and could not save it on the disk ({e}, {a}; {n} so far): "
                                       "outside it looks like a stop without notice", why=life.why_words(got["why"] or "stop"),
                                       e=got["e"], a=life.clock(got["at"]), n=got["count"]),
                      tr("check the disk where Arx keeps its state:  df -h /var/lib/arx"))
    return _check("life", WARN, tr("the Arx before this one ended without saying why (this one started {a})",
                                   a=life.clock(got["at"])),
                  tr("if it was not a power cut or a stop you know about, look at it:  journalctl -u arx -u arx-gate"))


def check_blocks(c: dict) -> dict:
    """0.1.2 (contención-identidad, revisión O9): con ufw (sin nftables), un bloqueo «sin plazo» (el origen de una
    intrusión que espera tu decisión) es una regla de ufw sin caducidad: si Arx deja de funcionar, se queda para
    siempre. Con nftables lleva siete días que Arx renueva. Se listan para que no queden olvidados."""
    from arx.modules import response
    lasting = [b for b in response._load_blocks() if isinstance(b.get("revert"), dict)
               and b["revert"].get("tool") == "ufw_ip" and b.get("expires_at") is None]
    if not lasting:
        return _check("blocks", OK, tr("no block that would outlive Arx"))
    ips = ", ".join(str(b["revert"].get("ip")) for b in lasting[:8]) + (" …" if len(lasting) > 8 else "")
    return _check("blocks", WARN, tr("{n} ufw block(s) with no time limit: they stay even if Arx stops ({ips})",
                                     n=len(lasting), ips=ips),
                  tr("decide on them:  sudo arx blocks  (or install nftables: there they expire 7 days after Arx "
                     "stops)"))


def check_fuse(c: dict) -> dict:
    """0.1.2 · límites (L4-7): `user_allow_other` deja a cualquier usuario montar un FUSE que root también lee."""
    from arx.modules import fusefence
    conf = fusefence.conf_allows_other()
    mounts = [m for m in fusefence.untrusted_mounts() if fusefence.is_fuse(m)]
    if not conf and not mounts:
        return _check("fuse", OK, tr("no user may mount a FUSE filesystem that root can read"))
    detail = tr("{conf} lets any user mount a FUSE filesystem that root can enter ({n} such mount(s) now)",
                conf=conf or tr("a FUSE mount option"), n=len(mounts))
    return _check("fuse", WARN, detail, tr("unless a user needs it, remove the line user_allow_other from {conf}",
                                           conf=conf or "/etc/fuse.conf"))


# ── 0.1.2: el DNS desde el arranque (arx-dnsearly) ───────────────────────────
def _dns_watch_units() -> tuple[bool, bool]:
    """(¿está instalado el servicio 24/7?, ¿y el vigía del DNS desde el arranque?)"""
    from arx.modules import dnsearly, service
    return os.path.exists(service.UNIT_PATH), dnsearly.installed()


def check_dns_boot(c: dict) -> dict:
    """El vigía del DNS (arx-dnsearly.service): escucha las respuestas DNS desde antes de que haya red y el guardián
    juzga con ello las conexiones abiertas antes de que él arrancara."""
    from arx.modules import dnsearly, vitals
    if not _systemd():
        return _check("dns_boot", WARN, tr("the DNS watch from boot runs as a systemd service, and this host has no systemd"),
                      tr("run Arx as a systemd service:  arx service install"))
    service_on, watch_on = _dns_watch_units()
    if not service_on:
        return _check("dns_boot", WARN, tr("the 24/7 service is not installed"), "sudo arx service install")
    if not watch_on:
        return _check("dns_boot", WARN, tr("the DNS watch from boot is not installed"),
                      "sudo arx service refresh-maintenance")
    if dnsearly.sealed() and not os.path.exists(dnsearly.UNIT_PATH):
        return _check("dns_boot", FAIL, tr("the unit of Arx's DNS watch is missing ({path}): Arx installed it",
                                           path=dnsearly.UNIT_PATH), "sudo arx service refresh-maintenance")
    state = _show(dnsearly.UNIT, "ActiveState")
    if state is None:
        return _check("dns_boot", WARN, tr("could not ask systemd about {unit}", unit=dnsearly.UNIT),
                      f"systemctl status {dnsearly.UNIT}")
    if state.get("ActiveState") != "active":
        return _check("dns_boot", FAIL, tr("{unit} is {state}", unit=dnsearly.UNIT,
                                           state=state.get("ActiveState") or tr("unknown")),
                      tr("sudo systemctl start arx-dnsearly  ·  if it does not stay up:  journalctl -u arx-dnsearly -n 50"))
    data = dnsearly.store(force=True)
    now = c["now"].timestamp()
    if not data or not data["same_boot"] or data["at"] is None \
            or not -dnsearly.FUTURE_S <= now - data["at"] <= dnsearly.LIVE_S:   # escrito mientras se mira: es de ahora
        age = tr("this boot") if not data or data["at"] is None else _human_age(now - data["at"])
        return _check("dns_boot", FAIL, tr("the DNS watch has not written what it sees for {age}", age=age),
                      "journalctl -u arx-dnsearly -n 50")
    if not data["bound"]:
        return _check("dns_boot", FAIL, tr("the DNS watch is not listening yet (NFLOG group {g}: {error})", g=dnsearly.GROUP,
                                           error=data["error"] or "?"),
                      tr("another program may hold that NFLOG group (ulogd?):  sudo ss -A netlink"))
    if not data["rule"]:
        return _check("dns_boot", FAIL, tr("the rule of the DNS watch is not in the inet arx table"),
                      tr("the guard puts it back within a minute; if it does not:  journalctl -u arx -n 50"))
    parts = [tr("listening"), tr("{n} DNS answer(s) since it started", n=data["answers"])]
    if data.get("boot_s") is not None:   # medido con el reloj del núcleo (el de pared se corrige al arrancar)
        parts.append(tr("since {age} after boot", age=_human_age(data["boot_s"])))
    note = vitals.silenced_note(None, dns=data.get("silenced"))   # 05-B R7: lo que el vigía apartó sin decir nada
    if note:
        parts.append(note)
    if data.get("new_code_since"):
        return _check("dns_boot", WARN, " · ".join(parts + [tr("it still runs the code from before the update ({age})",
                                                              age=_human_age(now - data["new_code_since"]))]),
                      tr("it moves to the new code by itself when the guard watches DNS (at most in 15 min):  "
                         "systemctl status arx"))
    if data["net_up"]:
        return _check("dns_boot", WARN, " · ".join(parts + [tr("it started when this boot already had network")]),
                      tr("from the next boot on it starts before the network"))
    return _check("dns_boot", OK, " · ".join(parts))


def check_logins(c: dict) -> dict:
    """0.1.3 · B50: cada acceso por SSH, entre lo que dice sshd, lo que ve el núcleo y lo que responde libcrypt."""
    from arx.modules import accessbook, cryptprobe
    st = accessbook.status()
    if not st.get("rules"):
        return _check("logins", OK, tr("no SSH login to compare yet"))
    blind = st.get("passwords") and not cryptprobe.status().get("active")
    return _check("logins", WARN if blind else OK, " · ".join(accessbook.lines(st)))


def check_samba(c: dict) -> dict:
    """S4 (cuarta revisión de detección): con Samba, ¿se cuentan sus rechazos dentro de smbd (smbprobe), y cómo? Si no,
    la auditoría de Samba es lo que los nombra todos, se vean o no en la red. T7: el porqué, traducido."""
    from arx.modules import smbprobe, smbwatch
    if not smbwatch.served():
        return _check("samba", OK, tr("no Samba on this server"))
    st = smbprobe.status()
    text = smbwatch._read(smbwatch.SMB_CONF) or ""
    want = smbwatch.needs(text)
    if st.get("active"):
        parts = [tr("Samba's refused logins are counted inside smbd ({lib}): {mode}",
                    lib=os.path.basename(str(st.get("lib"))), mode=smbprobe.mode_text(st))]
        if "audit" not in want:
            parts.append(tr("Samba also writes every login attempt and Arx reads it"))
        if want:
            return _check("samba", WARN, " · ".join(parts + [tr("smb.conf: {what}", what=", ".join(want))]),
                          "sudo arx proposals apply smb-auth-audit")
        return _check("samba", OK, " · ".join(parts))
    if not want:
        return _check("samba", OK, tr("Samba writes every login attempt and Arx reads it (counting inside smbd: {why})",
                                      why=smbprobe.why_text(st)))
    return _check("samba", WARN, tr("Samba's refused logins are counted on their way out to the network (counting "
                                    "inside smbd: {why}); with Samba's auditing, every attempt is named",
                                    why=smbprobe.why_text(st)),
                  "sudo arx proposals apply smb-auth-audit")


def check_yara(c: dict) -> dict:
    """rev-cierre (yara, remate 3): con qué juzga arx scan las reglas YARA importadas: el programa yara encerrado (sin
    privilegios, red ni más ficheros que los suyos) o el motor propio, y por qué."""
    from arx.modules import yara
    fs = yara.files()
    if not fs:
        return _check("yara", OK, tr("no YARA rules imported (arx yara import <file|folder>)"))
    stale = yara.stored_includes()
    if stale:
        return _check("yara", WARN, tr("{f} still uses include: with it, arx scan does not declare a file clean",
                                       f=os.path.basename(stale[0])),
                      tr("import the original file again:  sudo arx yara import <file>"))
    if not runcmd.tool("yara"):
        return _check("yara", OK, tr("{n} YARA rules file(s), judged by Arx's own engine (the yara program is not "
                                     "installed)", n=len(fs)))
    why = yara.confinement_problem()
    if why:
        return _check("yara", WARN, tr("{n} YARA rules file(s), judged by Arx's own engine: the yara program cannot "
                                       "run confined here ({why})", n=len(fs), why=why),
                      tr("arx scan as root, outside a container that forbids namespaces:  sudo arx scan <file>"))
    return _check("yara", OK, tr("{n} YARA rules file(s), judged by the yara program, without privileges, network or "
                                 "other files", n=len(fs)))


DNF5 = "/usr/bin/dnf5"
DNF5_ACTIONS = "/etc/dnf/libdnf5-plugins/actions.d/arx.actions"


def check_dnf5(c: dict) -> dict:
    """0.1.3: dnf5 pregunta a Arx por su complemento de acciones (packaging/dnf5-actions). Lo que falte, dicho."""
    if not os.path.exists(DNF5) or not runcmd.tool("rpm") or not (_run(["rpm", "-q", "arx"]) or (1,))[0] == 0:
        return _check("dnf5", OK, tr("nothing to check: Arx was not installed here with dnf5"))
    try:
        with open(DNF5_ACTIONS, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(65536)
    except OSError:
        return _check("dnf5", WARN, tr("dnf5 does not ask Arx before it installs an Arx package (the plugin "
                                       "libdnf5-plugin-actions is not installed); the Arx package itself still checks it"),
                      "sudo dnf install libdnf5-plugin-actions")
    if "raise_error" not in text:
        return _check("dnf5", WARN, tr("dnf5 asks Arx before it installs an Arx package, but this version of "
                                       "libdnf5-plugin-actions cannot stop the transaction (5.2.11 or newer can); the Arx "
                                       "package itself still checks it"), "sudo dnf upgrade dnf5 libdnf5-plugin-actions")
    return _check("dnf5", OK, tr("dnf5 asks Arx before it installs an Arx package"))


def _custody_unit() -> dict | None:
    from arx.modules import custodyboot, service
    if not service._systemd_available():
        return None
    enabled = service.systemctl("is-enabled", custodyboot.UNIT, capture_output=True, text=True, check=False)
    if str(getattr(enabled, "stdout", "") or "").strip() not in ("enabled", "static"):
        return _check("custody", WARN, tr("{u} is not enabled: at the next start what is in custody is closed later, when the "
                                          "gate starts", u=custodyboot.UNIT), f"sudo systemctl enable {custodyboot.UNIT}")
    return None


def check_custody(c: dict) -> dict:
    """What is in custody is closed since this start, in its place and on an encrypted disk."""
    from arx.modules import custody, custody_cli, selfprotect
    from arx.redact import printable
    r = selfprotect.ask_gate({"op": "custody_list"}, limit=1 << 20) if os.path.exists(selfprotect.SOCK) else None
    if not isinstance(r, dict) or not r.get("ok"):
        if not custody.roots_now():
            return _check("custody", OK, tr("no folder is in custody"))
        return _check("custody", WARN, tr("there are folders in custody and the gate does not answer: they stay closed, and "
                                          "no room can be opened"), "sudo arx gate status")
    roots = r.get("roots") or []
    left = _check("custody", WARN, custody.left_text(), "sudo arx custody status") if r.get("orphaned") else None
    if not roots and left is not None:
        return left
    if not roots:
        return _check("custody", OK, tr("no folder is in custody"))
    if not r.get("armed"):
        return _check("custody", WARN, tr("what is in custody is NOT closed yet since this start: {why}",
                                          why=printable(str(r.get("why_not") or "?"))), "sudo arx custody status")
    for x in roots:
        if x.get("absent"):
            return _check("custody", WARN, tr("{path} is in custody and is not in its place: {why}", path=printable(x["path"]),
                                              why=printable(str(x["absent"]))), "sudo arx custody status")
    if left is not None:
        return left
    if (late := _custody_unit()) is not None:
        return late
    for x in roots:
        if x.get("note"):
            return _check("custody", WARN, printable(str(x["note"])), "sudo arx custody status")
    for x in roots:
        if x.get("lacking"):
            return _check("custody", WARN, f"{printable(x['path'])}: {custody.lacking_text(x['lacking'])}",
                          "sudo arx custody status")
    for x in roots:
        if (plain := custody_cli.unencrypted(x["path"])) is not None:
            return _check("custody", WARN, plain, tr("move the folder to an encrypted volume"))
    return _check("custody", OK, tr("{n} folder(s) in custody, closed", n=len(roots)))


CHECKS = (("version", check_version), ("service", check_service), ("kernel_hooks", check_kernel_hooks), ("gate_pin", check_gate_pin),
          ("gate_secrets", check_gate_secrets),
          ("dest_keys", check_dest_keys), ("peer_identity", check_peer_identity), ("exec_watch", check_exec_watch),
          ("file_watch", check_file_watch), ("vitals", check_vitals), ("auditd", check_auditd), ("maintenance", check_maintenance),
          ("baseline", check_baseline), ("self", check_self), ("model", check_model), ("alerts", check_alerts),
          ("accounts", check_accounts), ("tpm_half", check_tpm_half), ("boot", check_boot),
          ("tpm_chip", check_tpm_chip),
          ("witness", check_witness), ("export", check_export), ("hardening", check_hardening),
          ("telemetry", check_telemetry), ("mac", check_mac), ("host", check_host), ("repo_keys", check_repo_keys),
          ("blocks", check_blocks), ("fuse", check_fuse), ("packages", check_packages), ("log_anchor", check_log_anchor),
           ("life", check_life),
           ("tpm", check_tpm), ("switches", check_kernel_switches), ("process_guard", check_process_guard),
           ("kshield", check_kshield),
           ("privileged", check_privileged), ("valuable", check_valuable), ("own_sockets", check_own_sockets),
           ("dns_boot", check_dns_boot), ("samba", check_samba), ("logins", check_logins), ("yara", check_yara),
           ("dnf5", check_dnf5), ("custody", check_custody))


# ── ejecución y salida ───────────────────────────────────────────────────────
def _budget(model: bool, send_test: bool, network: bool) -> float:
    """El plazo total: 4,5 s para lo local; más solo para las opciones que salen a la red."""
    return BUDGET_S + (40.0 if model else 0.0) + (15.0 if send_test else 0.0) + (8.0 if network else 0.0)


def _host_busy() -> bool:
    """¿Hay más trabajo que procesadores? Entonces una orden sana puede tardar varios segundos en contestar."""
    try:
        with open("/proc/pressure/cpu", encoding="ascii", newline="\n") as fh:
            m = re.search(r"some avg10=([\d.]+)", fh.read())
        if m and float(m.group(1)) >= 20.0:
            return True
    except (OSError, ValueError):
        pass
    try:
        return os.getloadavg()[0] > (os.cpu_count() or 1)
    except OSError:
        return False


def _wait(threads: list, deadline: float, answered) -> None:
    """Hasta que contesten todas o se acabe el plazo; pasado el plazo, solo mientras avanza o el host está ocupado."""
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    last, moved = (answered(), time.process_time()), time.monotonic()
    while any(t.is_alive() for t in threads) and (now := time.monotonic()) < deadline + BUSY_MAX_S:
        seen = (answered(), time.process_time())
        if seen[0] != last[0] or seen[1] - last[1] >= 0.05:
            last, moved = seen, now
        elif now - moved >= STALL_S and not _host_busy():
            return
        next(t for t in threads if t.is_alive() or t is threads[-1]).join(0.1)


def run_checks(model: bool = False, send_test: bool = False, network: bool = False, no_key: bool = False) -> list[dict]:
    """Todas las comprobaciones, en orden y a la vez, con un plazo total (más largo en un host ocupado). Ninguna tumba a las demás: una que falla al
    ejecutarse es un ⚠, y una que no contesta a tiempo es un ⚠ «sin respuesta» (no se espera a la colgada)."""
    ctx = {"cfg": config.load_config() or {}, "now": _now(),
           "opts": {"model": model, "send_test": send_test, "network": network, "no_key": no_key}}
    results: dict[str, dict] = {}

    def work(id_: str, fn) -> None:
        try:
            results[id_] = fn(ctx)
        except Exception as e:  # noqa: BLE001 (doctor no puede caerse por lo que va a diagnosticar)
            results[id_] = _check(id_, WARN, tr("this check could not run ({name})", name=type(e).__name__),
                                  tr("run it again; if it persists, report it: arx doctor --json"))

    threads = [threading.Thread(target=work, args=(id_, fn), name=f"arx-doctor-{id_}", daemon=True)
               for id_, fn in CHECKS]
    for t in threads:
        t.start()
    deadline = time.monotonic() + _budget(model, send_test, network)
    _wait(threads, deadline, lambda: len(results))
    done = dict(results)  # lo que llegue tarde ya no cuenta
    return [done.get(id_) or _check(id_, WARN, tr("no answer within the time limit"),
                                    tr("run it again; if it persists, look at what that check asks the system"))
            for id_, _ in CHECKS]


def exit_code(checks: list[dict]) -> int:
    statuses = {c["status"] for c in checks}
    return 2 if FAIL in statuses else 1 if WARN in statuses else 0


def summary(checks: list[dict]) -> dict:
    counts = {s: sum(c["status"] == s for c in checks) for s in (OK, WARN, FAIL)}
    return {**counts, "exit": exit_code(checks)}


def render(checks: list[dict], color: bool = False) -> str:
    width = max(len(c["id"]) for c in checks)
    lines = [tr("\n▸ Arx: doctor")]
    for c in checks:
        sym = SYMBOL[c["status"]]
        if color:
            sym = f"\033[{COLOR[c['status']]}m{sym}\033[0m"
        lines.append(f"  {sym} {c['id']:<{width}}  {c['detail']}")
        if c["fix"]:
            lines.append(f"    {tr('fix:')} {c['fix']}")
    s = summary(checks)
    lines.append(tr("\n  {ok} ok · {warn} warning(s) · {fail} failure(s)", ok=s[OK], warn=s[WARN], fail=s[FAIL]))
    return "\n".join(lines) + "\n"


def run(as_json: bool = False, model: bool = False, send_test: bool = False, network: bool = False,
        no_key: bool = False) -> int:
    checks = run_checks(model=model, send_test=send_test, network=network, no_key=no_key)
    if as_json:
        print(json.dumps({"checks": checks, "summary": summary(checks)}, ensure_ascii=False, indent=1))
    else:
        print(render(checks, color=sys.stdout.isatty()))
    return exit_code(checks)

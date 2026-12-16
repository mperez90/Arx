"""Arx · noexec: el bloqueo nativo del kernel para los servicios expuestos (W5, 0.1.0)

Antes que nada de Arx en el camino de un exec, lo del propio sistema: `NoExecPaths=` de systemd monta /tmp, /var/tmp y
/dev/shm sin ejecución dentro del espacio de montaje del servicio. El kernel lo aplica; no hay proceso que pueda
colgarse ni coste por exec. Es la mejor defensa contra el webshell que suelta un binario en /tmp y lo ejecuta.

Arx lo PROPONE (`arx proposals`), nunca lo aplica solo, para cada servicio que escucha en la red y que, mientras Arx
lo observó, jamás ejecutó nada de esos sitios (sus ejecutables aprendidos y lo que el gate habría denegado). Se
aplica con tu palabra como un drop-in reversible, y tiene efecto en el siguiente reinicio del servicio (Arx no
reinicia tu servicio por su cuenta).
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from arx import runcmd
from arx.i18n import tr

ZONES = ("/tmp", "/var/tmp", "/dev/shm")
DROPIN_NAME = "arx-noexec.conf"
UNITS_DIR = "/etc/systemd/system"
# lo que nunca se propone: quien te deja entrar, y el propio Arx
SKIP_UNITS = re.compile(r"^(ssh|sshd|arx|arx-.*|systemd-.*|dbus|cron|crond|atd|getty@.*|serial-getty@.*)\.service$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$")


def dropin_path(unit: str) -> str:
    return os.path.join(UNITS_DIR, f"{unit}.d", DROPIN_NAME)


def dropin_text(unit: str) -> str:
    return (f"# Arx: proposal approved by the operator. Undo it with: arx proposals revert noexec:{unit}\n"
            "[Service]\n" f"NoExecPaths={' '.join(ZONES)}\n")


def _systemctl(*args: str, timeout: int = 20) -> subprocess.CompletedProcess | None:
    try:
        return runcmd.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


EXPOSED_EVERY_S = 300.0
_exposed_cache: dict = {"key": None, "at": 0.0, "value": None}


def exposed_units(now: float | None = None) -> dict[str, list[int]]:
    """{servicio: [puertos]} de lo que escucha en todas las interfaces o en una IP concreta (no solo en localhost).
    rc12: el dueño de cada oyente se buscaba recorriendo los descriptores de todos los procesos (13 ms, cada minuto
    desde exfil); los mismos sockets (sus inodos) tienen el mismo dueño: se reutiliza mientras no cambien y como mucho
    EXPOSED_EVERY_S."""
    import time
    from arx.modules import portwatch, provenance, recon
    now = time.monotonic() if now is None else now
    out: dict[str, list[int]] = {}
    try:
        listeners = portwatch.listening()
    except (OSError, AttributeError):
        return {}
    key = frozenset(listeners.items())
    c = _exposed_cache
    if key == c["key"] and c["value"] is not None and 0 <= now - c["at"] < EXPOSED_EVERY_S:
        return {u: list(p) for u, p in c["value"].items()}
    for (host, port, inode), _uid in listeners.items():
        local = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if recon._classify_exposure(local) == "local":
            continue
        owner = portwatch._owner(inode)
        if not owner.get("pid") or owner.get("container"):
            continue
        u = provenance.unit_of(owner["pid"])
        if not u:
            continue
        name = u[1]
        if not _UNIT_RE.match(name) or SKIP_UNITS.match(name):
            continue
        out.setdefault(name, [])
        if port not in out[name]:
            out[name].append(port)
    c.update(key=key, at=now, value={u: list(p) for u, p in out.items()})
    return out


def _execs_of(unit: str) -> list[str] | None:
    """Lo que el servicio ejecutó mientras Arx lo observaba (todas sus entradas), o None si Arx no lo ha observado
    lo bastante (sin perfil, o aún aprendiendo qué ejecuta): de lo que no se sabe, no se propone nada."""
    from datetime import datetime, timezone

    from arx.modules import profile
    subjects = (profile.load() or {}).get("subjects") or {}
    mine = [s for path, s in subjects.items()
            if isinstance(s, dict) and (s.get("unit") == unit or str(path).endswith("/" + unit))]
    now = datetime.now(timezone.utc)
    learned = []
    for s in mine:
        until = s.get("exec_until")
        try:
            done = until is not None and datetime.fromisoformat(str(until)) <= now and s.get("status") != "observing"
        except ValueError:
            done = False
        if done:
            learned.append(s)
    if not learned:
        return None
    return sorted({str(e) for s in mine for e in s.get("execs") or []})


def _gate_habits(unit: str) -> int:
    from arx.modules import gate_cli
    return sum(n for (u, _shape), n in gate_cli._observed_habits(365).items() if u == unit)


def _in_zone(path: str) -> bool:
    return any(path == z or path.startswith(z + "/") for z in ZONES)


def already(unit: str) -> bool:
    if os.path.exists(dropin_path(unit)):
        return True
    r = _systemctl("show", "-p", "NoExecPaths", "--value", unit)
    return bool(r and r.returncode == 0 and any(z in r.stdout.split() for z in ZONES))


def proposals() -> list[dict]:
    out = []
    for unit, ports in sorted(exposed_units().items()):
        if already(unit):
            continue
        execs = _execs_of(unit)
        if execs is None:
            continue  # aún no se sabe qué ejecuta: no se propone a ciegas
        risky = [e for e in execs if _in_zone(e)]
        if risky or _gate_habits(unit):
            continue  # alguna vez ejecutó de ahí: no se propone lo que lo rompería
        out.append({"id": f"noexec:{unit}", "kind": "posture",
                    "title": tr("{unit} can no longer run files from /tmp, /var/tmp or /dev/shm (NoExecPaths)",
                                unit=unit),
                    "why": tr("it listens on the network (port {ports}) and never ran anything from there while Arx "
                              "observed it: a web shell that drops a binary in /tmp could no longer run it",
                              ports=", ".join(str(p) for p in sorted(ports)))})
    return out


def applied() -> list[str]:
    try:
        dirs = [d for d in os.listdir(UNITS_DIR) if d.endswith(".service.d")]
    except OSError:
        return []
    return sorted(f"noexec:{d[:-2]}" for d in dirs if os.path.exists(os.path.join(UNITS_DIR, d, DROPIN_NAME)))


def apply(pid: str) -> str:
    from arx.modules import integrity, response
    unit = pid.removeprefix("noexec:")
    if not _UNIT_RE.match(unit) or SKIP_UNITS.match(unit):
        return tr("unknown proposal {pid}", pid=pid)
    execs = _execs_of(unit)
    if execs is None:
        return tr("not applied: Arx has not observed {unit} long enough to know what it runs", unit=unit)
    if any(_in_zone(e) for e in execs):
        return tr("not applied: {unit} has run files from those places; it would break", unit=unit)
    path = dropin_path(unit)
    text = dropin_text(unit)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    integrity.register_own(path, text)  # un drop-in nuevo de un servicio es persistencia vigilada: este es tuyo
    r = _systemctl("daemon-reload")
    shown = _systemctl("show", "-p", "NoExecPaths", "--value", unit)
    if not (r and r.returncode == 0 and shown and all(z in shown.stdout.split() for z in ZONES)):
        _remove(path)
        return tr("not applied: systemd did not take it. It was left as it was")
    response.record({"kind": "proposal_applied", "detail": tr("NoExecPaths for {unit}", unit=unit),
                     "result": path})
    return tr("done: {unit} can no longer run files from /tmp, /var/tmp or /dev/shm. It takes effect the next time it "
              "restarts (systemctl restart {unit} when it suits you). Undo with:  arx proposals revert {pid}",
              unit=unit, pid=pid)


def _remove(path: str) -> None:
    from arx.modules import integrity
    integrity.retire_own(path)   # antes de borrar: su desaparición no es un aviso
    try:
        os.unlink(path)
    except OSError:
        pass
    try:
        os.rmdir(os.path.dirname(path))  # solo si quedó vacío
    except OSError:
        pass
    _systemctl("daemon-reload")


def revert(pid: str) -> str:
    from arx.modules import response
    unit = pid.removeprefix("noexec:")
    if not _UNIT_RE.match(unit) or not os.path.exists(dropin_path(unit)):
        return tr("proposal {pid} is not applied", pid=pid)
    _remove(dropin_path(unit))
    response.record({"kind": "proposal_reverted", "detail": tr("NoExecPaths for {unit}", unit=unit)})
    return tr("undone: NoExecPaths for {unit} (from its next restart)", unit=unit)


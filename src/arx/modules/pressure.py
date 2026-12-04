"""Arx · pressure — un host saturado, y sobre todo un Arx que pierde eventos, se dicen (0.0.9.1).

Laboratorio de saturación (field-stress 47105042460): CPU, disco y miles de procesos no cegaban a Arx; una tormenta de
exec de un usuario sin privilegios sí: Arx llegaba a su techo (medio núcleo) y descartaba decenas de miles de avisos de
exec, y netlink perdía mensajes. Un programa malicioso escondido en esa tormenta podía pasar sin verse. En u24 y d13,
27 h de uso normal con unos 46.000 exec cada uno: cero eventos perdidos en todos los sensores. Así que perder eventos
es una anomalía clara:

  · sensor_loss (alto): algún sensor perdió eventos desde el barrido anterior. Dice cuáles, cuántos y quién consumía
    la CPU en ese momento (el origen probable de la tormenta). Con --enforce, response limita la CPU de ese origen de
    forma reversible si no es un servicio del sistema (una sesión de usuario, un contenedor, un ámbito transitorio).
  · saturation (medio): presión sostenida del núcleo (PSI) en CPU, memoria o disco, con los que más consumen. Solo
    aviso: una copia de seguridad o una transcodificación también saturan.

Un aviso por episodio (termina tras EPISODE_QUIET_S sin pérdidas o sin presión), no uno por barrido.
"""
from __future__ import annotations

import os
import pwd
import re
import time

from arx.i18n import tr

PSI_ROOT = "/proc/pressure"
CGROUP_ROOT = "/sys/fs/cgroup"
PSI_LIMITS = {"cpu": ("some", 80.0), "memory": ("full", 10.0), "io": ("full", 30.0)}  # avg60, en %
SUSTAIN_SWEEPS = 2
EPISODE_QUIET_S = 300
DROPPED_MIN = 500         # snapshots de exec descartados por barrido que cuentan como pérdida (normal: 0)
CGROUP_SCAN_MAX = 4000    # cgroups que se miran como mucho para atribuir
TOP = 3
_state: dict = {"prev": None, "usage": None, "usage_at": None, "hot": 0,
                "loss_ep": None, "loss_last": None, "sat_ep": None, "sat_last": None}


def reset() -> None:
    _state.update(prev=None, usage=None, usage_at=None, hot=0, loss_ep=None, loss_last=None, sat_ep=None,
                  sat_last=None)


def psi() -> dict[str, float] | None:
    out = {}
    for res, (kind, _) in PSI_LIMITS.items():
        try:
            with open(f"{PSI_ROOT}/{res}") as f:
                for line in f:
                    if line.startswith(kind + " "):
                        out[res] = float(line.split("avg60=")[1].split()[0])
        except (OSError, IndexError, ValueError):
            continue
    return out or None


def _usage() -> dict[str, int]:
    """usage_usec de cada cgroup hoja (o de profundidad 3): lo que de verdad corre, no sus padres."""
    out, seen = {}, 0
    stack = [("", 0)]
    while stack and seen < CGROUP_SCAN_MAX:
        rel, depth = stack.pop()
        base = os.path.join(CGROUP_ROOT, rel)
        try:
            kids = [e.name for e in os.scandir(base) if e.is_dir(follow_symlinks=False)]
        except OSError:
            continue
        seen += 1
        if rel and (not kids or depth >= 3):
            try:
                with open(os.path.join(base, "cpu.stat")) as f:
                    for line in f:
                        if line.startswith("usage_usec "):
                            out[rel] = int(line.split()[1])
                            break
            except (OSError, ValueError):
                pass
            continue
        stack.extend((os.path.join(rel, k), depth + 1) for k in kids)
    return out


def top_consumers(now: float) -> list[tuple[str, float]]:
    """[(cgroup, % de un núcleo)] desde la medición anterior; la primera vez, nada (falta con qué comparar)."""
    cur, prev, at = _usage(), _state["usage"], _state["usage_at"]
    _state.update(usage=cur, usage_at=now)
    if not prev or not at or now <= at:
        return []
    span = (now - at) * 1e6
    deltas = [(cg, 100.0 * (u - prev.get(cg, u)) / span) for cg, u in cur.items()]
    return [(cg, round(p, 1)) for cg, p in sorted(deltas, key=lambda x: -x[1])[:TOP] if p >= 1.0]


_USER_RE = re.compile(r"user-(\d+)\.slice")


def describe(cg: str) -> str:
    """«usuario intruder (session-3.scope)», «contenedor web (nginx:alpine)», «servicio nginx.service»."""
    from arx.modules import containers
    m = re.search(r"docker-([0-9a-f]{64})\.scope", cg)
    if m:
        box = containers._summary(m.group(1))
        if box:
            return tr("container {container}", container=containers.describe(box))
    u = _USER_RE.search(cg)
    if u:
        try:
            name = pwd.getpwuid(int(u.group(1))).pw_name
        except (KeyError, ValueError):
            name = u.group(1)
        return tr("user {user} ({unit})", user=name, unit=cg.rsplit("/", 1)[-1])
    return cg.rsplit("/", 1)[-1] or cg


def throttleable(cg: str) -> bool:
    """¿Se le puede limitar la CPU sin tocar un servicio del sistema? Sesiones y servicios de usuario, contenedores y
    ámbitos transitorios, sí; un *.service de system.slice, init o el propio Arx, nunca (solo se avisa)."""
    if not cg or ".." in cg.split("/") or cg.startswith("/"):
        return False
    if cg.startswith("user.slice/") or cg.startswith("machine.slice/"):
        return True
    leaf = cg.rsplit("/", 1)[-1]
    return cg.startswith("system.slice/") and leaf.endswith(".scope") and not leaf.startswith("arx")


def _episode(name: str, active: bool, now: float) -> bool:
    """¿Empieza ahora un episodio? Uno sigue abierto mientras dure, y se cierra tras EPISODE_QUIET_S de calma."""
    ep, last = f"{name}_ep", f"{name}_last"
    if active:
        _state[last] = now
        if _state[ep] is None:
            _state[ep] = now
            return True
        return False
    if _state[ep] is not None and now - (_state[last] or now) >= EPISODE_QUIET_S:
        _state[ep] = None
    return False


def check(counters: dict[str, int], now: float | None = None) -> list[dict]:
    """`counters`: los contadores de pérdida de los sensores (netlink, fanotify, ficheros, auditd)."""
    now = time.time() if now is None else now
    prev, _state["prev"] = _state["prev"], dict(counters)
    findings: list[dict] = []
    lost = {}
    if prev:
        for key, value in counters.items():
            if isinstance(value, int) and isinstance(prev.get(key), int) and value > prev[key]:
                lost[key] = value - prev[key]
    real = {k: v for k, v in lost.items() if k != "exec_dropped" or v >= DROPPED_MIN}
    pressure = psi() or {}
    hot = {res: v for res, v in pressure.items() if v >= PSI_LIMITS[res][1]}
    _state["hot"] = _state["hot"] + 1 if hot else 0
    top = top_consumers(now) if (real or hot) else []
    who = ", ".join(f"{describe(cg)} {pct} %" for cg, pct in top) or tr("unknown")
    if _episode("loss", bool(real), now):
        what = ", ".join(f"{k} {v}" for k, v in sorted(real.items()))
        source = next((cg for cg, _ in top if throttleable(cg)), None)
        findings.append({
            "sev": "high", "kind": "sensor_loss", "fp_key": f"sensor_loss|{int(now)}",
            "detail": tr("Arx is losing events ({what}): a flood can hide a program among them · using the CPU: {who}",
                         what=what, who=who),
            "why": tr("in normal use no sensor loses a single event; a flood that makes them overflow is how Arx "
                      "would be blinded"),
            "target": {"cgroup": source, "consumers": [cg for cg, _ in top], "lost": real}})
    if _episode("sat", _state["hot"] >= SUSTAIN_SWEEPS, now):
        what = ", ".join(f"{res} {v:.0f} %" for res, v in sorted(hot.items()))
        findings.append({
            "sev": "med", "kind": "saturation", "fp_key": f"saturation|{int(now)}",
            "detail": tr("host saturated ({what} of the time stalled, last minute) · using the CPU: {who}",
                         what=what, who=who),
            "why": tr("a backup or a transcode also saturate; an attacker exhausting the host too: who it is "
                      "decides"),
            "target": {"consumers": [cg for cg, _ in top], "psi": pressure}})
    return findings

"""Arx · pressure — un host saturado, y sobre todo un Arx que pierde eventos, se dicen (0.0.9.1).

Laboratorio de saturación (field-stress 47105042460): CPU, disco y miles de procesos no cegaban a Arx; una tormenta de
exec de un usuario sin privilegios sí: Arx llegaba a su techo (medio núcleo) y descartaba decenas de miles de avisos de
exec, y netlink perdía mensajes. Un programa malicioso escondido en esa tormenta podía pasar sin verse. En u24 y d13,
27 h de uso normal con unos 46.000 exec cada uno: cero eventos perdidos en todos los sensores. Así que perder eventos
es una anomalía clara:

  · sensor_loss (alto): algún sensor perdió eventos desde el barrido anterior. Dice cuáles, cuántos y quién consume
    la CPU en ese momento (el origen probable de la tormenta). Con --enforce, response limita la CPU de ese origen de
    forma reversible si se puede: un usuario sin privilegios (todo su slice: abrir otra sesión no lo esquiva), un
    contenedor o un ámbito transitorio. Nunca un servicio del sistema, ni root, ni un administrador (sudo, admin,
    wheel): de ellos solo se avisa.
  · saturation (medio): presión sostenida del núcleo (PSI) en CPU, memoria o disco, con quién más usa cada recurso.
    Solo aviso: una copia de seguridad o una transcodificación también saturan.

Quién consume se mide en el momento del aviso, en una ventana corta (PROBE_WINDOW_S), y no contra una medición de hace
minutos: la segunda vuelta del laboratorio (47355193534) nombró a Arx en vez de a la tormenta, que había empezado
después de la medición anterior. Un aviso por episodio (termina tras EPISODE_QUIET_S sin pérdidas o sin presión), no uno
por barrido; dentro de un episodio de pérdidas, cada REPROBE_S se vuelve a medir y un origen nuevo que se pueda frenar
da otro aviso (el primero pudo no tener a quién frenar).
"""
from __future__ import annotations

import grp
import os
import pwd
import re
import time

from arx.i18n import tr
from arx.textio import textlines

PSI_ROOT = "/proc/pressure"
CGROUP_ROOT = "/sys/fs/cgroup"
PSI_LIMITS = {"cpu": ("some", 80.0), "memory": ("full", 10.0), "io": ("full", 30.0)}  # avg60, en %
SUSTAIN_SWEEPS = 2
EPISODE_QUIET_S = 300
DROPPED_MIN = 500         # snapshots de exec descartados por barrido que cuentan como pérdida (normal: 0)
CGROUP_SCAN_MAX = 4000    # cgroups que se miran como mucho para atribuir
PROBE_WINDOW_S = 1.0      # quién consume AHORA: dos lecturas separadas por esto
REPROBE_S = 60            # dentro de un episodio de pérdidas, cada cuánto se busca un origen nuevo
SOURCE_MIN_PCT = 10.0     # (ya no decide: el origen es quien lanza los programas, ver EXEC_FLOOD_*)
EXEC_FLOOD_RATE = 50.0    # exec por segundo de un mismo origen para tomarlo por la inundación (normal: < 1)
EXEC_FLOOD_SHARE = 0.5    # y al menos la mitad de todos los exec del momento
_EXEC_LOSSES = {"netlink_lost", "exec_overflow", "exec_dropped", "origin_lost"}
TOP = 3
ADMIN_GROUPS = ("sudo", "admin", "wheel")
_STAT_FILES = {"cpu": "cpu.stat", "io": "io.stat", "memory": "memory.current"}
_MIN_SHOWN = {"cpu": 1.0, "io": 1.0, "memory": 50.0}  # % de un núcleo, MB/s, MB
_state: dict = {"prev": None, "hot": 0, "loss_ep": None, "loss_last": None, "sat_ep": None, "sat_last": None,
                "named": set(), "probed": None, "execs_at": None}
_sleep = time.sleep


def reset() -> None:
    _state.update(prev=None, hot=0, loss_ep=None, loss_last=None, sat_ep=None, sat_last=None, named=set(),
                  probed=None, execs_at=None)


def _exec_counts() -> dict[str, int]:
    from arx.modules import execfanwatch
    return execfanwatch.take_exec_counts()


def exec_rates(now: float) -> list[tuple[str, float]]:
    """[(quién, exec/s)] desde la llamada anterior (lo cuenta el hilo de fanotify), de mayor a menor."""
    counts, at = _exec_counts(), _state["execs_at"]
    _state["execs_at"] = now
    if at is None or now <= at:
        return []
    return sorted(((u, n / (now - at)) for u, n in counts.items()), key=lambda p: -p[1])


def flood_source(rates: list[tuple[str, float]]) -> str | None:
    """Quién inunda de programas: el que más lanza, si lanza muchos y la mayoría, y se le puede frenar. Por CPU no:
    en la tercera vuelta del laboratorio se frenaron contenedores que solo calculaban (una transcodificación legítima
    también lo haría) mientras la tormenta de exec venía de otro sitio."""
    if not rates:
        return None
    total = sum(r for _, r in rates)
    unit, rate = rates[0]
    if rate >= EXEC_FLOOD_RATE and rate >= EXEC_FLOOD_SHARE * total and throttleable(unit):
        return unit
    return None


def psi() -> dict[str, float] | None:
    out = {}
    for res, (kind, _) in PSI_LIMITS.items():
        try:
            with open(f"{PSI_ROOT}/{res}", newline="\n") as f:
                for line in f:
                    if line.startswith(kind + " "):
                        out[res] = float(line.split("avg60=")[1].split()[0])
        except (OSError, IndexError, ValueError):
            continue
    return out or None


def _leaves() -> list[str]:
    """Los cgroups hoja (o de profundidad 3): lo que de verdad corre, no sus padres. Acotado a CGROUP_SCAN_MAX."""
    from arx.modules import selfprotect
    out, seen = [], 0
    stack = [("", 0)]
    while stack and seen < CGROUP_SCAN_MAX:
        rel, depth = stack.pop()
        try:   # desde la copia del árbol: un cgroup tapado por un montaje sigue contando
            kids = [n for n, isdir in selfprotect._cg_list(os.path.join(CGROUP_ROOT, rel)) if isdir]
        except OSError:
            continue
        seen += 1
        if rel and (not kids or depth >= 3):
            out.append(rel)
            continue
        stack.extend((os.path.join(rel, k), depth + 1) for k in kids)
    return out


def _unreclaimable(rel: str) -> int | None:
    """La memoria que se atribuye es la que no se puede devolver sin swap: memory.current menos la caché de ficheros
    que no es tmpfs y menos el slab recuperable. Queda la anónima, tmpfs y lo del núcleo (tuberías, sockets con el búfer
    lleno, slab sin recuperar, tablas de páginas); la caché de leer ficheros, no. Sin memory.stat, memory.current."""
    from arx.modules import selfprotect
    try:
        text = selfprotect._cg_text(os.path.join(CGROUP_ROOT, rel, "memory.stat"), 1 << 16)
        current = int(selfprotect._cg_text(os.path.join(CGROUP_ROOT, rel, "memory.current")).strip())
    except (OSError, ValueError):
        return None
    vals = {}
    for line in textlines(text):
        parts = line.split()
        if len(parts) == 2 and parts[0] in ("file", "shmem", "slab_reclaimable"):
            try:
                vals[parts[0]] = int(parts[1])
            except ValueError:
                return None
    if "file" not in vals:
        return None
    cache = max(0, vals["file"] - vals.get("shmem", 0))
    return max(0, current - cache - vals.get("slab_reclaimable", 0))


def _read_stat(rel: str, kind: str) -> int | None:
    """cpu: usage_usec · io: bytes leídos y escritos (todos los discos) · memory: bytes que no se pueden devolver
    (anónima + tmpfs; sin memory.stat, en uso)."""
    if kind == "memory" and (v := _unreclaimable(rel)) is not None:
        return v
    from arx.modules import selfprotect
    try:
        text = selfprotect._cg_text(os.path.join(CGROUP_ROOT, rel, _STAT_FILES[kind]), 1 << 16)
    except OSError:
        return None
    try:
        if kind == "cpu":
            return next(int(line.split()[1]) for line in textlines(text) if line.startswith("usage_usec "))
        if kind == "io":
            return sum(int(tok.split("=", 1)[1]) for tok in text.split() if tok.startswith(("rbytes=", "wbytes=")))
        return int(text.strip())
    except (StopIteration, ValueError, IndexError):
        return None


def _sample(kinds) -> dict[str, dict[str, int]]:
    out = {}
    for rel in _leaves():
        vals = {k: v for k in kinds if (v := _read_stat(rel, k)) is not None}
        if vals:
            out[rel] = vals
    return out


def unit_of(cg: str) -> str:
    """A quién se atribuye un cgroup: el slice entero de un usuario (user.slice/user-1001.slice, todas sus sesiones y
    servicios: abrir otra no lo esquiva) o la unidad de primer nivel (system.slice/docker-….scope, nginx.service)."""
    parts = [p for p in cg.split("/") if p]
    if len(parts) >= 2 and parts[0] == "user.slice" and re.fullmatch(r"user-\d+\.slice", parts[1]):
        return "/".join(parts[:2])
    return "/".join(parts[:2]) if len(parts) >= 2 else "/".join(parts)


def measure(kinds=("cpu",), window: float | None = None) -> dict[str, list[tuple[str, float]]]:
    """{recurso: [(a quién, cuánto)]} de mayor a menor, agrupado con `unit_of`. cpu: % de un núcleo en la ventana;
    io: MB/s en la ventana; memory: MB ahora. Lo que nace dentro de la ventana no cuenta (no hay con qué comparar)."""
    kinds = [k for k in kinds if k in _STAT_FILES]
    if not kinds:
        return {}
    window = PROBE_WINDOW_S if window is None else window
    rated = [k for k in kinds if k != "memory"]
    a, t0 = (_sample(rated), time.monotonic()) if rated else ({}, 0.0)
    if rated:
        _sleep(window)
    b = _sample(kinds)
    span = max(1e-3, time.monotonic() - t0) if rated else 1.0
    agg: dict[str, dict[str, float]] = {k: {} for k in kinds}
    for rel, vals in b.items():
        unit = unit_of(rel)
        for k, v in vals.items():
            if k == "memory":
                amount = v / 1e6
            elif k in (a.get(rel) or {}):
                delta = max(0, v - a[rel][k])
                amount = 100.0 * delta / (span * 1e6) if k == "cpu" else delta / span / 1e6
            else:
                continue
            agg[k][unit] = agg[k].get(unit, 0.0) + amount
    return {k: [(u, round(x, 1)) for u, x in sorted(agg[k].items(), key=lambda p: -p[1])[:TOP]
                if x >= _MIN_SHOWN[k]] for k in kinds}


_USER_RE = re.compile(r"user-(\d+)\.slice")


def describe(cg: str) -> str:
    """«usuario intruder (user-1001.slice)», «contenedor web (nginx:alpine)», «nginx.service»."""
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


def is_admin(uid: int) -> bool:
    """root o miembro de sudo/admin/wheel: quien puede arreglar el servidor no se queda sin CPU por Arx."""
    if uid == 0:
        return True
    try:
        pw = pwd.getpwuid(uid)
    except (KeyError, OverflowError):
        return False
    for name in ADMIN_GROUPS:
        try:
            g = grp.getgrnam(name)
        except KeyError:
            continue
        if pw.pw_gid == g.gr_gid or pw.pw_name in g.gr_mem:
            return True
    return False


def throttleable(cg: str) -> bool:
    """¿Se le puede limitar la CPU sin tocar el sistema ni a quien lo administra? Un usuario sin privilegios (su slice
    entero), un contenedor y un ámbito transitorio, sí; un *.service de system.slice, init, root, un administrador o el
    propio Arx (sus servicios y su slice de mantenimiento), nunca (solo se avisa). Un ámbito no es de Arx por llamarse
    como él: los suyos están en su slice."""
    if not cg or ".." in cg.split("/") or cg.startswith("/"):
        return False
    m = re.match(r"^user\.slice/user-(\d+)\.slice(?:/|$)", cg)
    if m:
        return not is_admin(int(m.group(1)))
    if cg.startswith("machine.slice/"):
        return True
    leaf = unit_of(cg).rsplit("/", 1)[-1]
    return cg.startswith("system.slice/") and leaf.endswith(".scope")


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


def _who(rows: list[tuple[str, float]], unit: str) -> str:
    return ", ".join(f"{describe(cg)} {v} {unit}" for cg, v in rows) or tr("unknown")


def check(counters: dict[str, int], now: float | None = None) -> list[dict]:
    """`counters`: los contadores de pérdida de los sensores (netlink, fanotify, ficheros)."""
    now = time.time() if now is None else now
    prev, _state["prev"] = _state["prev"], dict(counters)
    findings: list[dict] = []
    lost = {}
    if prev:
        for key, value in counters.items():
            if isinstance(value, int) and isinstance(prev.get(key), int) and value > prev[key]:
                lost[key] = value - prev[key]
    real = {k: v for k, v in lost.items() if k != "exec_dropped" or v >= DROPPED_MIN}
    rates = exec_rates(now)  # cada barrido, para que la ventana sea la del barrido
    pressure = psi() or {}
    hot = {res: v for res, v in pressure.items() if v >= PSI_LIMITS[res][1]}
    _state["hot"] = _state["hot"] + 1 if hot else 0
    probe: dict[str, list] = {}

    def top(kinds) -> dict[str, list]:  # una sola medición por barrido, y solo cuando hay algo que decir
        missing = [k for k in kinds if k not in probe]
        if missing:
            probe.update(measure(missing))
        return probe

    starts = _episode("loss", bool(real), now)
    if starts:
        _state.update(named=set(), probed=None)
    if real and (starts or now - (_state["probed"] or now) >= REPROBE_S):
        _state["probed"] = now
        cpu = top(("cpu",))["cpu"]
        source = flood_source(rates) if _EXEC_LOSSES & set(real) else None
        if starts or (source and source not in _state["named"]):
            _state["named"].add(source)
            what = ", ".join(f"{k} {v}" for k, v in sorted(real.items()))
            who = _who(cpu, "%")
            detail = tr("Arx is losing events ({what}): a flood can hide a program among them · using the CPU: {who}",
                        what=what, who=who) if starts else \
                tr("Arx is still losing events ({what}) · now using the CPU: {who}", what=what, who=who)
            if rates and rates[0][1] >= 1:
                detail += " · " + tr("starting the most programs: {who}", who=", ".join(
                    f"{describe(u)} {r:.0f}/s" for u, r in rates[:TOP] if r >= 1))
            findings.append({
                "sev": "high", "kind": "sensor_loss", "fp_key": f"sensor_loss|{int(_state['loss_ep'])}|{source or '-'}",
                "detail": detail,
                "why": tr("in normal use no sensor loses a single event; slowing the flood's source lets them see "
                          "everything again"),
                "target": {"cgroup": source, "consumers": [cg for cg, _ in cpu], "lost": real,
                           "exec_rates": {u: round(r, 1) for u, r in rates[:TOP]}}})
    if _episode("sat", _state["hot"] >= SUSTAIN_SWEEPS, now):
        what = ", ".join(f"{res} {v:.0f} %" for res, v in sorted(hot.items()))
        rows = top(sorted(hot))
        parts = []
        if "cpu" in hot:
            parts.append(tr("using the CPU: {who}", who=_who(rows.get("cpu") or [], "%")))
        if "io" in hot:
            parts.append(tr("using the disk: {who}", who=_who(rows.get("io") or [], "MB/s")))
        if "memory" in hot:
            parts.append(tr("using the memory: {who}", who=_who(rows.get("memory") or [], "MB")))
        findings.append({
            "sev": "med", "kind": "saturation", "fp_key": f"saturation|{int(now)}",
            "detail": tr("host saturated ({what} of the time stalled, last minute)", what=what) + " · " +
            " · ".join(parts),
            "why": tr("a backup or a transcode also saturate; an attacker exhausting the host too: who it is "
                      "decides"),
            "target": {"consumers": {res: [cg for cg, _ in rows.get(res) or []] for res in hot}, "psi": pressure}})
    return findings

"""0.1.3 (M2): qué servicios arrancaron enteros con los programas de unitpowers puestos, y lo que ya tenían cargado los que
estaban en marcha cuando se pusieron.

Mucho de lo poco común se hace una sola vez, al arrancar: cargar las bibliotecas, preparar la memoria. De un servicio que ya
corría cuando se puso el programa no se ha visto nada de eso, por mucho que lleve observado. Por eso:
  · mientras se aprende, lo que ya tiene proyectado cada servicio se apunta como si se le hubiera visto hacerlo (`present`);
  · a un servicio no se le niega un poder hasta haberle visto un arranque completo con su programa puesto (`sweep`, que lo
    guarda en disco: vale para siempre, también tras reiniciar la máquina); y lo que haga en ese arranque se aprende
    (`starting`), aunque el resto de la base ya esté madura.
Los tiempos son los de systemd (monotónicos, los mismos que los del gate) y se le preguntan sin lanzar ningún proceso."""
from __future__ import annotations

import os
import re
import time

from arx.modules import fusefence

SEEN = "unit-powers-seen.json"
FULL_S = 180.0               # lo que se le da a un servicio que se queda en marcha para terminar de arrancar
SETTLE_S = 30.0              # lo que puede tardar en llegar lo último que hizo
LONGEST_S = 86400.0          # una tarea que no termina en un día no está arrancando
EVERY_S = 120.0
PROPS = ("Type", "ActiveState", "Result", "InactiveExitTimestampMonotonic", "InactiveEnterTimestampMonotonic",
         "ExecMainStartTimestampMonotonic")
_NAME = re.compile(r"[A-Za-z0-9:_.\\@-]{1,247}\.service")   # lo que systemd admite como nombre de un servicio
_asked: dict = {"at": None, "since": None}


def key(level: str, service: str) -> str:
    """Un servicio de una unidad de segundo nivel; las instancias de una plantilla son una."""
    from arx.modules import unitpowers
    return f"{unitpowers.stable(level)}|{unitpowers.stable(service)}"


def load() -> dict[str, list[str]]:
    from arx import config
    got = config.read_json(config.state_dir() / SEEN, {})
    units = got.get("units") if isinstance(got, dict) else None
    return {k: [str(n) for n in v] for k, v in units.items() if isinstance(v, list)} if isinstance(units, dict) else {}


def _secs(row: dict, name: str) -> float:
    try:
        return int(row.get(name) or 0) / 1e6
    except (TypeError, ValueError):
        return 0.0


def phase(row: dict, since: float, now: float) -> str:
    """«before»: arrancó antes de que se mirara (o no se sabe); «during»: está en el arranque que se mira; «done»: ese arranque
    se vio entero."""
    start, main = _secs(row, "InactiveExitTimestampMonotonic"), _secs(row, "ExecMainStartTimestampMonotonic")
    state = row.get("ActiveState")
    if not start or start < since:
        return "before"
    if state in ("inactive", "failed"):
        end = _secs(row, "InactiveEnterTimestampMonotonic")
        if now - end < SETTLE_S or end < start:
            return "during"
        return "done" if row.get("Result") == "success" or end - start >= FULL_S else "before"
    if row.get("Type") == "oneshot" and state == "activating":
        return "during" if now - start < LONGEST_S else "before"
    return "done" if now - max(start, main) >= FULL_S + SETTLE_S else "during"


def _rows(units) -> dict:
    """Lo que systemd dice de cada uno. Un nombre que systemd no admite (el de un cgroup que no es de una unidad) no se le
    pregunta: haría fallar la consulta entera."""
    from arx import sdbus
    units = tuple(u for u in units if _NAME.fullmatch(u))
    return {u: r for u, r in (sdbus.show_many(units, PROPS) or {}).items() if r} if units else {}


def sweep(services: dict, since: dict, now: float | None = None, rows=_rows) -> bool:
    """Apunta los servicios que ya se vieron arrancar enteros con cada programa puesto. `services`: unitpowers.services();
    `since`: desde cuándo está puesto cada uno. Lo de un servicio que ya no está en el perfil se olvida. ¿Hay alguno nuevo?"""
    now = time.monotonic() if now is None else now
    if not since or (_asked["since"] == since and _asked["at"] is not None and now - _asked["at"] < EVERY_S):
        return False
    _asked.update(at=now, since=dict(since))
    seen, names, listed = load(), {}, set()
    for level, kinds in services.items():
        for service, (units, _watching) in kinds.items():
            k = key(level, service)
            listed.add(k)
            if set(since) - set(seen.get(k, ())):
                names.update(dict.fromkeys(units[:32], k))
    new = False
    for unit, row in rows(tuple(names)).items():
        k = names[unit]
        for name, at in since.items():
            if name not in seen.get(k, ()) and phase(row, at, now) == "done":
                seen.setdefault(k, []).append(name)
                new = True
    gone = set(seen) - listed if listed else ()      # sin ninguno, es que el perfil no se pudo leer
    if new or gone:
        from arx import config
        config.write_json(config.state_dir() / SEEN, {"v": 1, "units": {k: v for k, v in seen.items() if k not in gone}})
    return new


def unseen(services: dict, levels, names) -> set[tuple[str, str]]:
    """(unidad, poder) a los que todavía no se les ha visto un arranque completo: basta con que le falte a uno de los
    servicios que hay dentro."""
    from arx.modules import unitpowers
    seen = load()
    return {(unitpowers.stable(level), name) for level in levels for name in names
            if any(name not in seen.get(key(level, s), ()) for s in services.get(level) or {"": None})}


def _service_of(pid) -> tuple[str, str]:
    """(unidad de segundo nivel, servicio) de un proceso; vacío si no es de un servicio."""
    from arx.modules import unitpowers
    try:
        with open(f"/proc/{int(pid)}/cgroup", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            text = f.read(65536)
    except (OSError, TypeError, ValueError):
        return "", ""
    cg = next((ln[3:] for ln in text.split("\n") if ln.startswith("0::")), "")
    parts = [p for p in cg.split("/") if p]
    service = next((p for p in reversed(parts) if p.endswith(".service")), "")
    level = unitpowers.second_level(cg)
    return (level, service) if service and parts[0] != "user.slice" and not unitpowers.is_container(level) else ("", "")


def starting(unit: str, name: str, pid, since: dict, now: float | None = None, rows=_rows) -> bool:
    """¿Está ese servicio en el primer arranque suyo que se ve con el programa de `name` puesto?"""
    level, service = _service_of(pid)
    if level != unit or not service:
        if not unit.endswith(".service"):
            return False
        level, service = unit, unit
    if name in load().get(key(level, service), ()):
        return False
    row = rows((service,)).get(service)
    return bool(row) and phase(row, since.get(name, 0.0), time.monotonic() if now is None else now) == "during"


# ── lo que ya estaba proyectado ──────────────────────────────────────────────
_MAP_RE = re.compile(r"^([0-9a-f]+-[0-9a-f]+) ..x. [0-9a-f]+ [0-9a-f]+:[0-9a-f]+ (\d+) *(.*)$")
_KERNEL_MAPS = ("[vdso]", "[vsyscall]", "[uprobes]", "[vectors]", "[sigpage]")


def _others(pid: int, rng: str, path: str) -> bool | None:
    """¿Puede cambiar ese fichero proyectado alguien que no es root? None: es el propio ejecutable, o no se sabe."""
    try:
        st = fusefence.proc_stat(f"/proc/{pid}/map_files/{rng}")
    except OSError:
        st = fusefence.safe_stat(f"/proc/{pid}/root{path}")
    exe = fusefence.stat_proc_exe(pid)
    if st is None or exe is None or (st.st_dev, st.st_ino) == (exe.st_dev, exe.st_ino):
        return None
    return bool(st.st_uid or st.st_mode & 0o022)


def present(pid: int, plain: bool) -> set[str]:
    """Los poderes que ese proceso ya usó, por lo que tiene proyectado como código: memoria sin fichero, si su intérprete no
    la genera por su cuenta (`plain`), y bibliotecas que puede cambiar otra cuenta."""
    try:
        with open(f"/proc/{pid}/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            text = f.read(1 << 22)
    except OSError:
        return set()
    out: set[str] = set()
    for line in text.split("\n"):
        m = _MAP_RE.match(line)
        if not m or m[3] in _KERNEL_MAPS:
            continue
        if m[2] == "0" or m[3].startswith("/memfd:") or m[3].endswith(" (deleted)"):
            if plain:
                out.add("execmem")
        elif "libw" not in out and _others(pid, m[1], m[3]):
            out.add("libw")
    return out


def running(proc: str = "/proc") -> set[str]:
    """Los elementos de unitpowers.SET de lo que los servicios en marcha ya tienen proyectado."""
    from arx.modules import kshield, proctrace, profile, unitpowers
    plain = {p for p, bits in unitpowers.interpreters().items() if bits & kshield.X_INTERP}
    out: set[str] = set()
    try:
        pids = [int(n) for n in os.listdir(proc) if n.isdigit()]
    except OSError:
        return out
    tracers = proctrace.holding(pids, proc)
    for pid in pids:
        level, service = _service_of(pid)
        if not level or profile._EXEC_FREE.match(service):
            continue
        try:
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        exe = unitpowers.real_exe(pid, exe)
        out |= {unitpowers.item(level, exe, n) for n in (*present(pid, exe in plain), *((proctrace.NAME,) if pid in tracers else ()))}
    return {i for i in out if unitpowers.split_item(i)}

"""Arx · response · freezer: el congelador: la zona de retención, sus celdas y los cgroups congelados (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import contextlib
import os
import re
import secrets
import signal
import subprocess
import time

from arx import fswalk, runcmd
from arx.i18n import tr
from arx.modules import procsig, vitals
from arx.modules.response import _base, actuators, confinement, ending, policy
from arx.textio import kernel_set, textlines


HOLD_BUDGET_S = 3.0   # el plazo de los repasos al retener
HOLD_STOP_S = 20   # lo que se espera a que systemd pare la zona antes de matarla


def _stop_hold_area() -> None:
    """Para la zona de retención al desinstalar, sin colgarse nunca (lab systemd, release/0.1.2 con systemd 249).

    Una celda sin bloqueo que la nombre (un estado borrado o perdido: el lab lo vacía entre escenarios) seguía congelada:
    el SIGTERM de `systemctl stop` no llega a un proceso congelado, systemd esperaba su TimeoutStopSec (90 s) y el
    TimeoutExpired de los 30 s tumbaba `arx service uninstall`. Ahora, antes de parar: cada celda se descongela; lo que
    queda dentro (sin bloqueo no se sabe su origen) se termina por pidfd y nacimiento, como habría hecho parar la zona;
    las celdas vacías se quitan; y la parada tiene plazo: si no basta, `systemctl kill --signal=SIGKILL`. Un plazo
    vencido se dice, nunca lanza."""
    area = confinement._confine_root() + _HOLD_UNIT
    base = f"{_cgfs()}/{area}"
    if not os.path.isdir(base):
        return
    try:
        cells = sorted(f"{area}/{d}" for d in os.listdir(base) if d.startswith("h-") and os.path.isdir(f"{base}/{d}"))
    except OSError:
        cells = []
    ended: set[int] = set()
    for cell in cells:   # el núcleo termina la celda entera sin soltarla; donde no sabe, uno a uno tras descongelarla
        inside = _cell_procs(cell)
        if ending.kill_cgroup(cell):
            ended.update(inside)
        _freeze_cgroup(cell, False)
    deadline = time.monotonic() + 3
    for cell in cells:
        while (left := _cell_procs(cell)):
            for pid in left:
                if pid not in ended and _end_inside(cell, pid):
                    ended.add(pid)
            if time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        _drop_cell(cell)
    if ended:
        _base.record({"kind": "hold_ended_orphan", "sev": "med", "detail": _HOLD_UNIT,
                "result": tr("{n} held process(es) with no block left (the state was lost or emptied): ended when "
                             "uninstalling, as stopping the holding area would have done", n=len(ended))})
    try:
        ok = runcmd.run(["systemctl", "stop", _HOLD_UNIT], capture_output=True,
                            timeout=HOLD_STOP_S).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    if not ok:
        for argv in (["systemctl", "kill", "--signal=SIGKILL", _HOLD_UNIT], ["systemctl", "stop", _HOLD_UNIT]):
            try:
                runcmd.run(argv, capture_output=True, timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                pass
        _base.record({"kind": "hold_area_stop_slow", "sev": "high", "detail": _HOLD_UNIT,
                "result": tr("the holding area did not stop within {s} s: everything in it was ended with SIGKILL",
                             s=HOLD_STOP_S)})
    try:
        runcmd.run(["systemctl", "reset-failed", _HOLD_UNIT], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _end_inside(cell: str, pid: int) -> bool:
    """SIGKILL a ese proceso, por su descriptor, si de verdad está en la celda."""
    b = procsig.birth_of(pid)
    proc = procsig.acquire(pid, birth=b) if isinstance(b, int) else None
    if proc is None:
        return False
    try:
        inside = (confinement._cgroup_of(pid) or "") == cell or any(_task_cgroup(pid, t) == cell for t in _live_tasks(pid))
        return bool(inside and proc.send(signal.SIGKILL))
    finally:
        proc.close()


def _cell_procs(cell: str) -> list[int]:
    try:
        with open(f"{_cgfs()}/{cell}/cgroup.procs", encoding="ascii", newline="\n") as f:
            return [int(p) for p in f.read().split() if p.isdigit()]
    except OSError:
        return []


# ── retener de verdad (revisión 0.1.2, 03-H10) ──────────────────────────────────────────────────────────────────
# Una suspensión retenida era un SIGSTOP: la misma cuenta lo deshacía con `kill -CONT` cuando quisiera, y Arx solo lo
# volvía a parar en el barrido siguiente una vez retenido (antes de la hora, nunca). Ahora lo retenido (señales claras
# de daño: lo que corre desde memoria, un minero, un `ptrace`, una reverse shell, una herramienta de intrusión, un
# dropper señalado) pasa a una celda congelada de Arx: el congelador de cgroup v2 no lo despierta ninguna señal salvo
# las que matan, su fichero es de root y sacar un proceso de ahí exige escribir en el ancestro común (la raíz).
#
# Revisión de la pista: la primera versión movía con systemd (por número de pid) a un scope que congelaba DESPUÉS, y
# esperaba solo al primer pid. Un zombi entre los pids (su cuenta mata a uno parado y no lo recoge: en cgroup v2 conserva
# su cgroup y systemd no lo mueve) hacía esperar 2 s y no congelar nada; y entre el SIGSTOP y el congelado, un
# `kill -CONT` + fork escapaba. Ahora hay UNA zona de retención delegada (`arxhold.service`, Delegate=yes, creada una vez
# por systemd con un `sleep infinity` guardián) y cada retención es una celda propia dentro (`h-<pid>-<nacimiento>-…`) que se congela ANTES
# de que entre nadie; cada pid se mueve escribiendo en su `cgroup.procs` (microsegundos, la regla de delegación de
# systemd) con su pidfd y su nacimiento comprobados antes y después, nunca un zombi; lo que ya hubiera lanzado se para y
# entra también. Cada bloqueo tiene su celda (deshacer uno no descongela otro) y al soltarlo (`arx undo`) cada proceso
# vuelve a su cgroup de origen si sigue existiendo y es el mismo proceso. Sin systemd o en un contenedor, el SIGSTOP de
# siempre (re-suspendido en cada barrido una vez retenido).
_HOLD_UNIT = "arxhold.service"
_ORIGIN_RE = re.compile(r"[A-Za-z0-9@_.:\\-]{1,200}(?:/[A-Za-z0-9@_.:\\-]{1,200}){0,15}")


def _can_freeze() -> bool:
    """Linux + root + systemd + cgroup v2 con congelador (cgroup.freeze llegó en Linux 5.2: con un 4.18 de cgroup v2 se
    creaba la zona para nada; tercera ronda, O-N5)."""
    if not (_base._is_linux_root() and hasattr(os, "geteuid") and os.geteuid() == 0 and bool(runcmd.tool("busctl"))
            and os.path.isdir("/run/systemd/system") and os.path.exists(f"{_cgfs()}/cgroup.controllers")):
        return False
    own = confinement._cgroup_of(os.getpid()) or "init.scope"
    return any(os.path.exists(f"{_cgfs()}/{c}/cgroup.freeze") for c in (own, "init.scope") if c)


def _ours_frozen_path(path: str) -> bool:
    """¿Es un cgroup de Arx de verdad? Bajo el arxconfine.slice de la raíz del sistema (no uno con ese nombre que un
    usuario se fabrique en su parte delegada) y su `cgroup.freeze` de root (lo delegado a un usuario es suyo)."""
    if not (isinstance(path, str) and confinement._CGROUP_PATH_RE.match(path) and ".." not in path.split("/")
            and path.startswith(confinement._confine_root())):
        return False
    try:
        return os.stat(f"{_cgfs()}/{path}/cgroup.freeze").st_uid == 0
    except OSError:
        return False


_CGROUP_REL_RE = re.compile(r"[A-Za-z0-9@_.:/\\-]{1,512}")


def _cgroup_frozen(path: str) -> bool:
    """¿Está congelado este cgroup (su cgroup.freeze dice 1)? Revisión 0.1.2, 05-B P1: había dos definiciones con este
    nombre; valía la segunda (la última que se carga), sin comprobar la ruta, y la primera, con la comprobación, no la
    usaba nadie. Queda una sola: solo rutas relativas al árbol de cgroups (las mismas que aceptan `_freeze_container` y
    `_freeze_cgroup`), nunca un segmento «..»; lo que no es una ruta así no está congelado por Arx (False), igual que
    una ruta que no existe o no se puede leer."""
    if not isinstance(path, str) or not _CGROUP_REL_RE.fullmatch(path) or ".." in path.split("/"):
        return False
    try:
        with open(f"{_cgfs()}/{path}/cgroup.freeze", encoding="ascii", newline="\n") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


_TRANSIENT_DIR = "/run/systemd/transient"
_HOLD_DIRS = ("/etc/systemd/system.control", "/run/systemd/system.control", "/etc/systemd/system", "/run/systemd/system",
              "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
_HOLD_KEYS = frozenset({"Description", "Slice", "Delegate", "RemainAfterExit", "SuccessExitStatus", "ExecStart"})


def _hold_uid(st: os.stat_result) -> int:
    return st.st_uid


def hold_is_ours() -> bool:
    """¿El arxhold.service que hay es la zona de retención que crea Arx? Por lo que es, no por su nombre: su cgroup está en
    el sitio de la zona, su unidad es la transitoria de root, solo lleva lo que Arx le pone y no arranca más que el
    guardián, y nadie ha puesto encima un fichero o un añadido con ese nombre. No la crea."""
    import shlex
    path = confinement._confine_root() + _HOLD_UNIT
    try:
        if _hold_uid(os.stat(f"{_cgfs()}/{path}/cgroup.procs")) != 0:
            return False
        with open(f"{_TRANSIENT_DIR}/{_HOLD_UNIT}", encoding="utf-8", errors="replace", newline="\n") as f:
            st = os.fstat(f.fileno())
            lines = f.read(65536).split("\n")
    except OSError:
        return False
    if _hold_uid(st) != 0 or st.st_mode & 0o022 or os.path.lexists(f"{_TRANSIENT_DIR}/{_HOLD_UNIT}.d") or \
            any(os.path.lexists(f"{d}/{_HOLD_UNIT}{tail}") for d in _HOLD_DIRS for tail in ("", ".d")):
        return False
    starts = []
    for line in (ln.strip() for ln in lines):
        if not line or line[0] in "#;[":
            continue
        key, _, value = line.partition("=")
        if key not in _HOLD_KEYS:
            return False
        if key == "ExecStart" and value:
            starts.append(value)
    if len(starts) != 1:
        return False
    try:
        argv = shlex.split(starts[0])
    except ValueError:
        return False
    sleep = runcmd.tool("sleep")
    return bool(sleep) and len(argv) in (2, 3) and argv[0].lstrip("@:+-!|") == sleep and argv[-1] == "infinity"


def _hold_area() -> str | None:
    """La zona de retención (`<raíz>/arxconfine.slice/arxhold.service`, delegada a root), creándola si no está. None si
    aquí no se puede.

    Tercera ronda (O-N5): el guardián lo arranca systemd, no Arx. Antes era un `sleep` hijo de Arx: nacía dentro del
    sandbox de arx.service (mantenía vivo su espacio de montajes) y, si moría con Arx en marcha, quedaba de zombi. Ahora
    es un servicio transitorio (`ExecStart=sleep infinity`, Delegate=yes, RemainAfterExit=yes) y su `sleep` pasa al
    subgrupo `keep` para que las celdas cuelguen limpias. Parar arxhold.service (o arxconfine.slice) termina todo lo
    retenido.

    Verificación final (N1): RemainAfterExit solo bastaba si el guardián salía «bien» (SIGTERM, SIGHUP…). Con un
    `killall -9 sleep` o el OOM, systemd daba la unidad por fallida, la paraba y se llevaba todo lo retenido (en systemd
    255, en dos segundos). Por eso cualquier salida del guardián cuenta como éxito (SuccessExitStatus con todas las
    señales): la unidad queda «active (exited)» y la zona y lo retenido siguen. ExitType=cgroup (systemd >= 250) se
    valoró y no se usa: con él la unidad sigue viva, pero anota el fallo, y una propiedad que un systemd 247 o 249
    (Debian 11, Ubuntu 22.04) no conoce haría fallar StartTransientUnit y dejaría ese servidor sin congelador."""
    path = confinement._confine_root() + _HOLD_UNIT
    try:
        if os.stat(f"{_cgfs()}/{path}/cgroup.procs").st_uid == 0:
            return path
    except OSError:
        pass
    sleep = runcmd.tool("sleep")
    if not sleep:
        return None
    sigs = [str(int(s)) for s in sorted(signal.valid_signals()) if 0 < int(s) < 65]
    start = ["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
             "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", _HOLD_UNIT, "fail", "6",
             "Description", "s", "Arx holding area: held processes (stopping it ends them)",
             "Slice", "s", confinement._CONFINE_SLICE, "Delegate", "b", "true", "RemainAfterExit", "b", "true",
             "SuccessExitStatus", "(aiai)", "0", str(len(sigs)), *sigs,   # muera como muera el guardián (N1)
             "ExecStart", "a(sasb)", "1", sleep, "2", sleep, "infinity", "false", "0"]
    try:
        r = runcmd.run(start, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            # una zona anterior que se quedó «activa (exited)» sin cgroup (ya sin nada retenido): fuera y otra vez
            runcmd.run(["systemctl", "stop", _HOLD_UNIT], capture_output=True, timeout=30)
            runcmd.run(["systemctl", "reset-failed", _HOLD_UNIT], capture_output=True, timeout=15)
            r = runcmd.run(start, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        procs: list[str] = []
        for _ in range(30):
            try:
                with open(f"{_cgfs()}/{path}/cgroup.procs", encoding="ascii", newline="\n") as f:
                    procs = f.read().split()
            except OSError:
                procs = []
            if procs:
                break
            time.sleep(0.1)
        if not procs:
            return None
        os.makedirs(f"{_cgfs()}/{path}/keep", exist_ok=True)
        for pid in procs:   # el guardián, a su subgrupo (Delegate: la zona es nuestra)
            kernel_set(f"{_cgfs()}/{path}/keep/cgroup.procs", pid)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return path


def _task_field(pid: int, tid: int, name: str) -> str:
    try:
        with open(f"/proc/{pid}/task/{tid}/{name}", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read()
    except OSError:
        return ""


def _live_tasks(pid: int) -> list[int]:
    """Los hilos vivos de `pid` (los de /proc/<pid>/task que no son zombis). Revisión de la pista (S-A): un proceso cuyo
    hilo principal hace pthread_exit sale «Z» en /proc/<pid>/stat pero sigue trabajando en otro hilo; tratarlo como un
    zombi lo dejaba fuera del congelador. Sin /proc/<pid>/task legible, el propio pid si no es zombi."""
    try:
        tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task") if t.isdigit())
    except (OSError, ValueError):
        return [pid] if actuators._proc_state(pid) not in ("Z", "X", "") else []
    live = []
    for tid in tids[:4096]:
        stat_ = _task_field(pid, tid, "stat")
        state = stat_.rsplit(")", 1)[1].split()[0] if ")" in stat_ else ""
        if state and state not in ("Z", "X"):
            live.append(tid)
    return live


def _task_cgroup(pid: int, tid: int) -> str:
    for line in textlines(_task_field(pid, tid, "cgroup")):
        if line.startswith("0::"):
            return line[3:].strip().strip("/")
    return ""


def _move_into(cell: str, pid: int, birth: int | None) -> str | None:
    """Mete ESE proceso (pid + nacimiento, por su pidfd) en `cell` escribiendo en su cgroup.procs, y comprueba después
    que es el mismo y que TODOS sus hilos vivos están dentro. Devuelve su cgroup de origen, o None (zombi sin hilos
    vivos, recogido, otro, sin permiso). Un líder zombi con hilos vivos entra: cgroup.procs mueve sus hilos."""
    if not isinstance(birth, int):
        return None
    proc = procsig.acquire(pid, birth=birth)
    if proc is None:
        return None
    try:
        live = _live_tasks(pid)
        if not live:
            return None   # un zombi de verdad conserva su cgroup: ni se mueve ni cuenta como retenido
        origin = _task_cgroup(pid, live[0]) or confinement._cgroup_of(pid)
        if not origin or confinement._in_container(pid):
            return None
        try:
            kernel_set(f"{_cgfs()}/{cell}/cgroup.procs", pid)
        except OSError:
            return None
        alive = proc.fd is None or procsig._unreaped(proc.fd)
        live = _live_tasks(pid)
        if not (alive and procsig.birth_of(pid) == birth and live
                and all(_task_cgroup(pid, t) == cell for t in live)):
            return None
        return origin
    finally:
        proc.close()


def _freeze_held(revert: dict) -> list[str]:
    """Los procesos de una suspensión retenida, a una celda congelada propia de la zona de retención. Anota la celda en
    `revert["frozen"]` y los cgroups de origen en `revert["origins"]`, y añade lo que ya hubieran lanzado (parado y
    dentro). Devuelve las celdas (vacío si aquí no se puede: sigue el SIGSTOP)."""
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    pids = [p for p in revert.get("pids") or [] if isinstance(p, int) and not isinstance(p, bool) and p > 1
            and p != os.getpid() and not actuators._spared(p)]
    if not pids or not _can_freeze():
        return []
    area = _hold_area()
    if area is None:
        return []
    cell = f"{area}/h-{pids[0]}-{births.get(str(pids[0])) or 0}-{secrets.token_hex(2)}"
    try:
        os.mkdir(f"{_cgfs()}/{cell}")
    except OSError:
        return []
    if not (_ours_frozen_path(cell) and _freeze_cgroup(cell, True)):   # congelada ANTES de que entre nadie
        _drop_cell(cell)
        return []
    origins = dict(revert.get("origins") or {}) if isinstance(revert.get("origins"), dict) else {}
    held: list[int] = []

    def enter(p: int, b) -> bool:
        origin = _move_into(cell, p, b)
        if origin:
            origins[str(p)] = origin
            held.append(p)
            births[str(p)] = b
            if p not in (revert.get("pids") or []):
                revert["pids"] = list(revert.get("pids") or []) + [p]
        return bool(origin)

    mark = revert.get("hold_mark")
    whole = _freeze_origins(pids)   # los cgroups que son enteros de lo retenido: quietos mientras se vacían
    try:
        for p in pids:
            enter(p, births.get(str(p)))
        from arx.modules import execwatch
        for p in list(held):   # lo que lanzó entre el SIGSTOP y la celda: parado (por pidfd y nacimiento) y dentro
            for m in execwatch.freeze_family(p):
                if isinstance(m.get("pid"), int) and m["pid"] not in held:
                    enter(m["pid"], m.get("start"))
        # y otra vez hasta que dos vueltas seguidas no encuentren a nadie
        quiet, tried = 0, set()
        deadline = time.monotonic() + HOLD_BUDGET_S
        while held and quiet < ending.QUIET and time.monotonic() < deadline:
            fresh = [x for x in _hold_leftovers(held, whole, origins, mark, revert.get("hold_marked_at")) if x not in tried]
            quiet = 0 if fresh else quiet + 1
            for c, b in fresh:
                tried.add((c, b))
                if procsig.birth_of(c) == b and procsig.send(c, signal.SIGSTOP, birth=b):
                    enter(c, b)
    finally:
        for path in whole:
            _freeze_moving(path, False)
    if isinstance(mark, int):
        _hold_unmark(mark)
    if not held:
        _drop_cell(cell)
        return []
    revert["births"] = births
    revert["origins"] = origins
    revert["frozen"] = list(dict.fromkeys([*(revert.get("frozen") or []), cell]))
    return [cell]


def _hold_leftovers(held: list[int], whole: list[str], origins: dict, mark, since) -> list[tuple[int, int]]:
    """[(pid, nacimiento)] de lo que es de la familia retenida y aún no está dentro: sus descendientes, lo que quede en
    los cgroups que eran enteros suyos, lo que el núcleo marcó al nacer (0.1.2 · lim-kernel, L1-8: hijos y nietos de lo
    marcado antes del SIGSTOP, aunque hayan quedado huérfanos) y, para el resto del hueco, los huérfanos nacidos después
    de la marca en ese cgroup."""
    births: dict[int, int] = {}
    found: dict[int, int | None] = {p: births.get(p) for p in ending.family(held, births)}
    for path in whole:
        found.update({p: births.get(p) for p in ending.members(path)})
    if isinstance(mark, int):
        found.update(_hold_marked(mark))
        found.update(_presumed_orphans(origins, held, since))
    out = []
    for c, b in found.items():
        if not isinstance(c, int) or c in held or c <= 1 or actuators._spared(c) or policy.protected_daemon(None, c):
            continue
        b = b if isinstance(b, int) else procsig.birth_of(c)
        if isinstance(b, int):
            out.append((c, b))
    return out


def _freeze_origins(pids: list[int]) -> list[str]:
    """Congela, mientras dura el traslado, cada cgroup de `pids` que sea entero de ellos y de lo que lanzaron: ahí no puede
    nacer nada mientras se vacía. Uno compartido con otros no se toca. Devuelve los congelados."""
    family = ending.family(pids)
    out: list[str] = []
    for path in dict.fromkeys(confinement._cgroup_of(p) or "" for p in pids if not confinement._in_container(p)):
        if path and f"{confinement._CONFINE_SLICE}/" not in f"{path}/" and not _cgroup_frozen(path) \
                and ending.own(path, family.__contains__) and _freeze_moving(path, True):
            out.append(path)
    return out


def _freeze_moving(path: str, on: bool) -> bool:
    """El congelado de paso de `_freeze_origins`, con su marca en el propio cgroup puesta antes y quitada después: si
    Arx muere en medio, `sweep_moving` lo suelta al arrancar."""
    where = f"{_cgfs()}/{path}"
    try:
        if os.stat(f"{where}/cgroup.freeze").st_uid != 0:
            return False
        if on:
            os.setxattr(where, _FROZEN_MARK, _MOVING)   # sin marca posible no se congela
        kernel_set(f"{where}/cgroup.freeze", int(on))
        if not on:
            os.removexattr(where, _FROZEN_MARK)
        return True
    except (OSError, AttributeError):
        if on:   # no quedó congelado: tampoco su marca
            with contextlib.suppress(OSError, AttributeError):
                os.removexattr(where, _FROZEN_MARK)
        return False


def sweep_moving() -> list[dict]:
    """Los cgroups que Arx congeló de paso y no llegó a soltar (murió en medio): se sueltan. [{what, unit}]."""
    out: list[dict] = []
    if not _can_freeze():
        return out
    tree = _cgfs()
    for d, _dirs, _files in fswalk.tree(tree):
        try:
            if os.getxattr(d, _FROZEN_MARK) != _MOVING:
                continue
        except (OSError, AttributeError):
            continue
        path = d[len(tree) + 1:]
        if path and _freeze_moving(path, False):
            out.append({"what": "cgroup", "unit": path.rsplit("/", 1)[-1]})
    return out


def _drop_cell(cell: str) -> None:
    """Una celda vacía se quita (rmdir de un cgroup sin procesos)."""
    if isinstance(cell, str) and cell.startswith(confinement._confine_root() + _HOLD_UNIT + "/"):
        try:
            os.rmdir(f"{_cgfs()}/{cell}")
        except OSError:
            pass


def _release_cells(revert: dict) -> set[int]:
    """Al soltar lo retenido (`arx undo`, caducidad de lo no retenido): cada celda se descongela, cada proceso vuelve a su
    cgroup de origen si sigue existiendo y sigue siendo ese proceso, y la celda vacía se quita.

    Tercera ronda (O-N2): si su cgroup de origen ya no existe (su servicio se paró, su sesión terminó mientras estaba
    retenido), no se reanuda como huérfano fuera de toda unidad: se termina, que es lo que habría hecho su
    `systemctl stop`, y se registra. Devuelve los pids terminados (quien llama no les manda SIGCONT)."""
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    origins = revert.get("origins") if isinstance(revert.get("origins"), dict) else {}
    cells = [c for c in revert.get("frozen") or [] if isinstance(c, str) and _ours_frozen_path(c)]
    for cell in cells:
        if cell not in (revert.get("shared") or ()):   # con procesos que siguen retenidos: salen los demás, sin descongelarla
            _freeze_cgroup(cell, False)
    ended: set[int] = set()
    for key, origin in origins.items():
        b = births.get(key)
        try:
            pid = int(key)
        except ValueError:
            continue
        if not (isinstance(origin, str) and _ORIGIN_RE.fullmatch(origin) and ".." not in origin.split("/")
                and isinstance(b, int)):
            continue
        proc = procsig.acquire(pid, birth=b)
        if proc is None:
            continue
        try:
            if (confinement._cgroup_of(pid) or "") not in cells and not any(_task_cgroup(pid, t) in cells
                                                                 for t in _live_tasks(pid)):
                continue
            if not os.path.isdir(f"{_cgfs()}/{origin}"):
                if proc.send(signal.SIGKILL):
                    ended.add(pid)
                    _base.record({"kind": "hold_ended_origin_gone", "sev": "med", "detail": str(revert.get("exe") or pid),
                            "result": tr("released, but its service or session ({origin}) no longer exists: ended "
                                         "instead of resuming it outside any unit", origin=origin)})
                continue
            kernel_set(f"{_cgfs()}/{origin}/cgroup.procs", pid)
        except OSError:
            pass
        finally:
            proc.close()
    for cell in cells:
        _drop_cell(cell)
    return ended


def _hold(finding: dict, revert: dict) -> str:
    """Si esta suspensión se retiene (`_hold_worthy`), al congelador. Lo que añadir al estado («y congelado»)."""
    if not policy._hold_worthy(finding, revert):
        return ""
    if isinstance(finding.get("_hold_mark"), int):   # 0.1.2 · lim-kernel (L1-8): la marca del núcleo
        revert["hold_mark"] = finding["_hold_mark"]
        revert["hold_marked_at"] = finding.get("_hold_marked_at")
    return tr(" · frozen in its cgroup: a kill -CONT does not resume it") if _freeze_held(revert) else ""


def _prepare_hold(finding: dict) -> None:
    """Antes del SIGSTOP de algo que se va a retener: la zona de retención ya creada (la primera vez tarda lo que
    systemd), para que entre el SIGSTOP y la celda congelada pasen microsegundos.

    0.1.2 · lim-kernel (L1-8): y la MARCA de retención en el núcleo (el linaje del gate: tracepoint sched_process_fork).
    Desde este instante, todo lo que lancen esos procesos la hereda ANTES de correr: un hijo que haga doble fork y quede
    huérfano en el microsegundo entre el SIGSTOP y la celda sigue siendo de la familia, aunque el conector de procesos
    no haya contado aún su fork. Sin linaje (sin BTF), queda lo de siempre (padre de nacimiento y /proc)."""
    if not policy._hold_worthy(finding, {"tool": "sigstop"}):
        return
    if _can_freeze():
        _hold_area()
    target = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    pids = [p for p in (target.get("pids") or [target.get("pid")]) if isinstance(p, int) and not isinstance(p, bool)
            and p > 1 and p != os.getpid()]
    if pids:
        mark = _hold_mark(pids)
        if mark is not None:
            finding["_hold_mark"] = mark
            finding["_hold_marked_at"] = _boot_ticks()


def _hold_mark(pids) -> int | None:
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "hold_mark", "pids": list(pids)[:4096]}, timeout=1.0) or {}
    except Exception as _err:  # noqa: BLE001 - sin gate: lo de siempre
        vitals.swallowed("response._hold_mark", _err)
        return None
    return r.get("id") if r.get("ok") and isinstance(r.get("id"), int) else None


def _hold_marked(mark: int) -> list[tuple[int, int | None]]:
    """[(pid, nacimiento en ticks o None)] de lo que el núcleo marcó con ese id (los marcados y lo que lanzaron)."""
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "hold_family", "id": mark}, timeout=1.0) or {}
    except Exception:  # noqa: BLE001
        return []
    out = []
    hz = _clk_tck()
    for item in list(r.get("family") or [])[:4096] if r.get("ok") else []:
        if isinstance(item, list) and len(item) == 2 and all(isinstance(x, int) for x in item):
            out.append((item[0], item[1] * hz // 1_000_000_000 if item[1] else None))
    return out


def _hold_unmark(mark: int) -> None:
    try:
        from arx.modules import selfprotect
        selfprotect.ask_gate({"op": "hold_clear", "id": mark}, timeout=1.0)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._hold_unmark", _err)
        pass


def _clk_tck() -> int:
    try:
        return os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, AttributeError):
        return 100


def _boot_ticks() -> int | None:
    """Ahora, en ticks desde el arranque (la misma escala que el nacimiento de /proc/<pid>/stat)."""
    try:
        return int(time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", 7)) * _clk_tck())
    except (OSError, AttributeError, ValueError):
        return None


def _presumed_orphans(origins: dict, held: list[int], since: int | None) -> list[tuple[int, int]]:
    """Los huérfanos de la familia retenida (un hijo que ya existía antes de marcar y que, en esos microsegundos,
    lanza otro y muere): huérfanos (su padre es 1 o un subreaper que no es de la familia) que nacieron DESPUÉS de la
    marca, en el mismo cgroup de origen y con la misma cuenta que lo retenido. [(pid, nacimiento)]."""
    if since is None or not held:
        return []
    cgs = {o for o in origins.values() if isinstance(o, str)}
    uids = set()
    for p in held:
        st = _proc_status_uid(p)
        if st is not None:
            uids.add(st)
    out = []
    for cg in cgs:
        unit = _unit_pids(cg)   # revisión de L1 (#21): el proceso principal que systemd relanzó no es un huérfano
        for pid in _cgroup_procs(cg)[:4096]:
            if pid in held or pid <= 1 or pid in unit or actuators._spared(pid):
                continue
            birth = procsig.birth_of(pid)
            if not isinstance(birth, int) or birth < since:
                continue
            ppid = policy._ppid_of(pid)
            if ppid is None:
                continue
            if ppid != 1 and ppid in held:
                continue   # un hijo directo ya lo recoge la familia
            if ppid != 1 and not _subreaper(ppid):
                continue
            if _proc_status_uid(pid) in uids:
                out.append((pid, birth))
    return out


def _unit_pids(cg: str) -> set[int]:
    """MainPID y ControlPID de la unidad de servicio de ese cgroup (systemd los relanza al reiniciar el servicio:
    nacen después de la marca con padre 1 y no son lo que lanzó lo retenido)."""
    unit = str(cg).rstrip("/").rsplit("/", 1)[-1]
    if not unit.endswith(".service"):
        return set()
    try:
        out = runcmd.run(["systemctl", "show", "-p", "MainPID", "-p", "ControlPID", "--value", "--", unit],
                             capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    return {int(x) for x in out.split() if x.isdigit() and int(x) > 1}


def _proc_status_uid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[2])   # el efectivo
    except (OSError, ValueError, IndexError):
        return None
    return None


def _subreaper(pid: int) -> bool:
    """¿Recoge huérfanos ese proceso? (systemd --user y los gestores de sesión lo son: PR_SET_CHILD_SUBREAPER). No hay
    campo en /proc: se juzga por su nombre de proceso de sesión (systemd, init de un contenedor)."""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            comm = f.read().strip()
    except OSError:
        return False
    return comm in ("systemd", "init", "tini", "dumb-init", "catatonit", "s6-svscan", "runit", "supervisord")


def _cgroup_procs(cg: str) -> list[int]:
    try:
        with open(f"{_cgfs()}/{cg}/cgroup.procs", encoding="ascii", newline="\n") as f:
            return [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return []


def _pid_held(pid: int, revert: dict) -> bool:
    """¿Este proceso sigue retenido? Cada hilo vivo, parado por SIGSTOP o dentro de un cgroup de Arx congelado (un
    congelado que recibió SIGCONT ya no sale como «T», pero sigue sin correr). Se mira hilo a hilo: un líder zombi con
    otro hilo trabajando no está retenido por estar «Z» (revisión de la pista, S-A)."""
    frozen = [c for c in revert.get("frozen") or [] if isinstance(c, str)]
    live = _live_tasks(pid)
    if not live:
        return False
    for tid in live:
        stat_ = _task_field(pid, tid, "stat")
        state = stat_.rsplit(")", 1)[1].split()[0] if ")" in stat_ else actuators._proc_state(pid)
        if state in ("T", "t"):
            continue
        cg = _task_cgroup(pid, tid) or (confinement._cgroup_of(pid) if tid == pid else "")
        if not (cg in frozen and _cgroup_frozen(cg)):
            return False
    return True


def _freeze_cgroup(path: str, on: bool) -> bool:
    """cgroup.freeze del scope de Arx: lo que hay dentro, y lo que se cree después, queda congelado; a
    diferencia de SIGSTOP, otro proceso no lo puede deshacer con un SIGCONT."""
    if not (confinement._CGROUP_PATH_RE.match(path) and ".." not in path and f"{confinement._CONFINE_SLICE}/" in f"{path}/"):
        return False
    try:
        kernel_set(f"{_cgfs()}/{path}/cgroup.freeze", int(on))
        return True
    except OSError:
        return False


CGROUP_FS = _base.CGROUP_FS
_OWN_CG: list = [None]   # rev-cgvista3 (3b): la raíz de cgroup2 en un montaje propio de escritura del guardián


def use_cgroup_root(path: str | None) -> None:
    """rev-cgvista3 (3b): la contención lee y escribe los cgroups por `path` (/proc/self/fd/N de un montaje propio de
    escritura, sin colgar); None: por la copia del árbol que dé selfprotect.cg_tree_dir."""
    _OWN_CG[0] = path


def _cgfs() -> str:
    """Por dónde lee y escribe la contención: la copia de escritura del guardián o, en otro proceso (una orden suelta),
    la raíz abierta con open_tree (selfprotect.cg_tree_dir); nunca /sys/fs/cgroup por su ruta. Sin ninguna, una ruta
    que no lleva a nada (no se congela, y cg_tree_why lo dice). Un árbol de prueba (CGROUP_FS movido), donde está."""
    from arx.modules import selfprotect
    if _OWN_CG[0]:
        return _OWN_CG[0]
    return CGROUP_FS if CGROUP_FS != selfprotect.CGROUP_ROOT else selfprotect.cg_tree_dir()


_FROZEN_MARK = "trusted.arx_frozen"
_MOVING = b"2"   # congelado de paso (`_freeze_moving`); b"1", la sesión de una cuenta contenida
_SESSION_SCOPE_RE = re.compile(r"(?:[A-Za-z0-9@_.:\\-]{1,200}/){0,8}user\.slice/user-(\d{1,10})\.slice/session-\w{1,32}\.scope")


def _session_scopes(slice_path: str) -> list[str]:
    """Los scopes de las sesiones abiertas de una cuenta, por la ruta de su porción."""
    try:
        names = sorted(os.listdir(f"{_cgfs()}/{slice_path}"))
    except OSError:
        return []
    return [p for n in names if _SESSION_SCOPE_RE.fullmatch(p := f"{slice_path}/{n}")]


def _freeze_scope(path: str, uid: int, on: bool) -> bool:
    """Congela o suelta el scope de UNA sesión de esa cuenta. Solo un `session-*.scope`, con su `cgroup.freeze` de root:
    systemd crea procesos dentro de la porción `user-N.slice` y de los servicios que cuelgan de ella
    (`user-runtime-dir@N`, `user@N`) y espera a que arranquen, así que nada de eso se congela nunca; en el scope de una
    sesión no crea ninguno."""
    from arx.modules import provenance
    m = _SESSION_SCOPE_RE.fullmatch(str(path or ""))
    root = provenance.system_root()
    if not m or int(m.group(1)) != uid or not path.startswith(f"{root + '/' if root else ''}user.slice/user-{uid}.slice/"):
        return False
    target = f"{_cgfs()}/{path}/cgroup.freeze"
    try:
        if os.stat(target).st_uid != 0:
            return False
        kernel_set(target, "1" if on else "0")
    except OSError:
        return False
    try:   # quién lo congeló, en el propio cgroup: sin registro que lo nombre, el guardián lo suelta al arrancar
        if on:
            os.setxattr(f"{_cgfs()}/{path}", _FROZEN_MARK, b"1")
        else:
            os.removexattr(f"{_cgfs()}/{path}", _FROZEN_MARK)
    except (OSError, AttributeError):
        pass   # un núcleo sin atributos en cgroup2, o ya sin marca
    return True


def _frozen_by_arx(path: str) -> bool:
    try:
        return os.getxattr(f"{_cgfs()}/{path}", _FROZEN_MARK) == b"1" and _cgroup_frozen(path)
    except (OSError, AttributeError):
        return False


def _freeze_container(cgroup: str, on: bool) -> bool:
    """W2: congela o descongela un contenedor ENTERO (lo mismo que `docker pause`): solo una ruta que
    containers.identify() reconoce como contenedor, y nada que cuelgue de ella ni de fuera."""
    from arx.modules import containers
    path = str(cgroup or "").strip("/")
    box = containers.identify(path)
    if not box or box["cgroup"] != path or ".." in path.split("/") or not re.fullmatch(r"[A-Za-z0-9@_.:/\\-]{1,512}", path):
        return False
    try:
        kernel_set(f"{_cgfs()}/{path}/cgroup.freeze", int(on))
        return True
    except OSError:
        return False

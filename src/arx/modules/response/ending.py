"""Arx · response · ending: terminar procesos y lo que lanzan, hasta que no queda nadie."""
from __future__ import annotations

import signal
import time

from arx import fswalk
from arx.modules import born, procsig
from arx.modules.response import _base, actuators, confinement, freezer, identity, policy
from arx.textio import kernel_set

BUDGET_S = 10.0   # el plazo de toda la vuelta
QUIET = 2         # vueltas seguidas sin nadie nuevo: una lista de /proc no es una foto de un instante
STUCK = 10        # vueltas en las que solo quedan los ya señalados (uno en espera ininterrumpible no muere hasta salir)
PAUSE_S = 0.05


def members(path: str) -> list[int]:
    """Los procesos de un cgroup y de todo lo que cuelga de él."""
    if not (isinstance(path, str) and freezer._CGROUP_REL_RE.fullmatch(path) and ".." not in path.split("/")):
        return []
    tree = freezer._cgfs()
    out: list[int] = []
    for d, _dirs, files in fswalk.tree(f"{tree}/{path}"):
        if "cgroup.procs" in files:
            out += freezer._cgroup_procs(d[len(tree) + 1:])
    return out


def own(path: str, mine) -> bool:
    """¿Es ese cgroup, entero, de lo que se contiene? Tiene procesos y `mine(pid)` es cierto para todos."""
    pids = members(path)
    return bool(pids) and all(mine(p) and not actuators._spared(p) for p in pids)


def kill_cgroup(path: str) -> bool:
    """`cgroup.kill` (Linux 5.14): el núcleo termina a la vez todo lo que hay en ese cgroup, también lo que esté naciendo.
    False donde no existe o no se pudo: quien llama sigue proceso a proceso."""
    if not (isinstance(path, str) and freezer._CGROUP_REL_RE.fullmatch(path) and path.strip("/")
            and ".." not in path.split("/")):
        return False
    try:
        kernel_set(f"{freezer._cgfs()}/{path}/cgroup.kill", 1)   # sin el fichero no se crea: OSError
        return True
    except OSError:
        return False


def kill_own(paths, mine) -> list[int]:
    """`cgroup.kill` en cada uno de esos cgroups que sea entero de lo que se contiene. Los procesos que tenían."""
    out: list[int] = []
    for path in dict.fromkeys(p for p in paths if p):
        inside = members(path)
        if own(path, mine) and kill_cgroup(path):
            out += inside
    return out


def family(roots, births: dict[int, int] | None = None) -> set[int]:
    """`roots` y lo que nació de ellos, en una sola pasada por /proc: por el padre de ahora y por el de nacimiento (born),
    que no cambia cuando el padre muere."""
    seen = identity._tree(set(roots), births)
    with born._lock:
        born_of = [(tgid, e.get("parent")) for tgid, e in born._alive.items()]
    while True:
        more = {tgid for tgid, parent in born_of if parent in seen and tgid not in seen
                and (births is None or tgid in births)}
        if not more:
            return seen
        seen |= identity._tree(more)


def stop_family(targets: dict[int, dict], deadline: float | None = None) -> dict[int, procsig.Proc]:
    """Para (SIGSTOP) esos procesos ({pid: identidad}) y lo que hayan lanzado (menos lo de Arx y los demonios
    protegidos), repasando hasta QUIET vueltas seguidas sin nadie nuevo. Devuelve los descriptores, ya parados: quien
    llama los cierra."""
    deadline = time.monotonic() + BUDGET_S if deadline is None else deadline
    got: dict[int, procsig.Proc] = {}

    def take(pid: int, ident: dict) -> None:
        h = procsig.acquire(pid, **ident)
        if h is not None:
            _base._note_fallback(h)
            got[pid] = h
            h.send(signal.SIGSTOP)

    for pid, ident in targets.items():
        take(pid, ident)
    quiet, tried = 0, set()
    while got and quiet < QUIET and time.monotonic() < deadline:
        births: dict[int, int] = {}
        fresh = [p for p in sorted(family(got, births)) if (p, births.get(p)) not in tried and p not in got
                 and p in births and not actuators._spared(p) and not policy.protected_daemon(None, p)]
        for p in fresh:
            tried.add((p, births[p]))
            take(p, {"birth": births[p]})
        quiet = 0 if fresh else quiet + 1
    return got


def end(targets: dict[int, dict]) -> list[int]:
    """Termina esos procesos ({pid: identidad para procsig}) y lo que hayan lanzado: primero todos parados, hasta que una
    vuelta no encuentre a nadie nuevo; después el cgroup entero, si es solo suyo, y cada uno por su descriptor. Los pids
    que recibieron el fin."""
    got = stop_family(targets)
    try:
        cgroups = [confinement._cgroup_of(p) for p in got]
        ended = set(kill_own(cgroups, got.__contains__))
        ended |= {p for p, h in got.items() if h.send(signal.SIGKILL)}
        return sorted(ended)
    finally:
        for h in got.values():
            h.close()

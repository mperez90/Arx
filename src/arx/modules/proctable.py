"""Arx · proctable: una sola pasada por /proc por barrido (revisión 0.1.2, 04-M5).

Cada detector recorría /proc por su cuenta: la muestra de ejecutables, los contenedores, los programas sin fichero, los
mineros, los dueños de los sockets, los espacios de red… Con 2.000 procesos (un host con contenedores) eran ~215 ms de
CPU por barrido, casi todo `readlink` de /proc/<pid>/exe y lecturas de /proc/<pid>/stat repetidas. Aquí se lee la
lista de pids una vez y, de cada pid, su ejecutable, su `stat` y su cgroup la primera vez que alguien los pide en ese
barrido; el resto lo toma de aquí.

Mismas reglas que sweepcache: solo en el hilo del barrido y durante su parte de lectura (fuera, se lee de nuevo: nadie
ve un dato viejo); lo que no se pudo leer (el proceso ya no está) es None y no se reintenta en ese barrido. Solo para
el /proc de verdad: las pruebas que fijan otra raíz leen la suya como siempre.
"""
from __future__ import annotations

import os

from arx.modules import sweepcache

PROC = "/proc"
_MISSING = object()


def _table() -> dict | None:
    if not sweepcache.in_sweep():
        return None
    return sweepcache.memo(("proctable",), lambda: {"pids": None, "exe": {}, "stat": {}, "cgroup": {}})


def _list() -> list[int]:
    try:
        return [int(n) for n in os.listdir(PROC) if n.isdigit()]
    except OSError:
        return []


def pids() -> list[int]:
    """Los pids de /proc (una lectura por barrido)."""
    t = _table()
    if t is None:
        return _list()
    if t["pids"] is None:
        t["pids"] = _list()
    return list(t["pids"])


def new_pids() -> list[int]:
    """Lo que hay ahora en /proc y no estaba en la foto de este barrido (nació a mitad). Revisión G7: quien busca un
    dueño concreto (de un socket, de una conexión al sshd propio) y no lo encuentra en la foto mira aquí antes de
    rendirse. Fuera de un barrido no hay foto: nada."""
    t = _table()
    if t is None or t["pids"] is None:
        return []
    known = set(t["pids"])
    return [p for p in _list() if p not in known]


def _cached(kind: str, pid: int, read):
    t = _table()
    if t is None:
        return read(pid)
    hit = t[kind].get(pid, _MISSING)
    if hit is _MISSING:
        hit = t[kind][pid] = read(pid)
    return hit


def _read_exe(pid: int) -> str | None:
    try:
        return os.readlink(f"{PROC}/{pid}/exe")
    except OSError:
        return None


def exe_link(pid: int) -> str | None:
    """Lo que dice /proc/<pid>/exe tal cual (con « (deleted)» si es el caso); None si no se puede (hilo del kernel,
    proceso ya terminado, sin permiso)."""
    return _cached("exe", int(pid), _read_exe)


def _read_stat(pid: int) -> tuple | None:
    try:
        with open(f"{PROC}/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as fh:
            return tuple(fh.read().rsplit(")", 1)[1].split())
    except (OSError, IndexError):
        return None


def stat_fields(pid: int) -> tuple | None:
    """Los campos de /proc/<pid>/stat tras el nombre: [0] estado, [1] padre, [11]/[12] utime/stime, [19] arranque."""
    return _cached("stat", int(pid), _read_stat)


def _read_cgroup(pid: int) -> str | None:
    try:
        with open(f"{PROC}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
            return fh.read()
    except OSError:
        return None


def cgroup_text(pid: int) -> str | None:
    """El texto de /proc/<pid>/cgroup."""
    return _cached("cgroup", int(pid), _read_cgroup)

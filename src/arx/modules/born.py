"""Arx · born: los procesos que el kernel vio nacer y no ha visto morir (rc10, vista cruzada de procesos)

Un rootkit moderno (Singularity en kernels 6.x) esconde un proceso de todo lo que pregunta por él: /proc, getdents,
cgroup.procs, la lista `children` del padre, kill(pid, 0), pidfd_open, getsid, sched_*… Lo que no esconde es el aviso
que el kernel manda al nacer, al hacer exec y al terminar cada proceso por el conector de procesos (netlink), que Arx
ya escucha (execwatch). Si el kernel avisó de que nació y no de que terminó, y /proc dice que no existe, está
escondido.

El libro es pequeño: nacimientos (fork de un proceso nuevo, no de un hilo) y exec, borrados al salir. Si el kernel
tiró eventos (ENOBUFS), lo anterior deja de valer: una salida pudo ser de lo tirado.
"""
from __future__ import annotations

import os
import struct
import threading
import time
from collections import OrderedDict

CN_IDX_PROC = 1
PROC_EVENT_FORK, PROC_EVENT_EXEC, PROC_EVENT_EXIT = 0x1, 0x2, 0x80000000
MAX = 50_000
MIN_AGE_S = 5.0

_lock = threading.Lock()
_alive: "OrderedDict[int, dict]" = OrderedDict()
_state = {"since": None, "lost": 0, "events": 0}


def feed(data: bytes, now: float | None = None) -> None:
    """Los avisos de un datagrama del conector (pueden venir varios)."""
    now = time.monotonic() if now is None else now
    off = 0
    with _lock:
        if _state["since"] is None:
            _state["since"] = now
        while off + 16 <= len(data):
            length = struct.unpack_from("=I", data, off)[0]
            if length < 16 or off + length > len(data):
                break
            body = data[off + 16:off + length]
            off += (length + 3) & ~3
            if len(body) < 44 or struct.unpack_from("=I", body, 0)[0] != CN_IDX_PROC:
                continue
            what = struct.unpack_from("=I", body, 20)[0]
            if what == PROC_EVENT_FORK and len(body) >= 52:
                _parent_pid, parent, child_pid, child = struct.unpack_from("=IIII", body, 36)
                if child_pid == child:                       # un proceso nuevo; un hilo comparte el tgid
                    e = _add(child, now, parent)
                    box = (_alive.get(parent) or {}).get("box")
                    if box:   # 0.1.2 · lim-red (L2-12): el contenedor de nacimiento pasa al hijo, en el mismo aviso
                        e["box"] = box
            elif what == PROC_EVENT_EXEC:
                tgid = struct.unpack_from("=I", body, 40)[0]
                e = _alive.get(tgid) or _add(tgid, now, None)
                e["exec"] = now
            elif what == PROC_EVENT_EXIT:
                pid, tgid = struct.unpack_from("=II", body, 36)
                if pid == tgid:
                    _alive.pop(tgid, None)
            else:
                continue
            _state["events"] += 1


def _add(tgid: int, now: float, parent: int | None) -> dict:
    e = {"at": now, "parent": parent, "exec": None}
    _alive[tgid] = e
    _alive.move_to_end(tgid)
    while len(_alive) > MAX:
        _alive.popitem(last=False)
    return e


# 0.1.2 · lim-red (L2-12, coordinado con L1-9): el LINAJE DE NACIMIENTO. Un escape que entra en todos los espacios del
# host (nsenter -t 1 -a), sale del cgroup de su contenedor y hace doble fork ya no comparte nada con él: el huérfano lo
# adopta el init del HOST (find_new_reaper no cruza niveles de espacio de pids: el subreaper del shim no lo recoge,
# comprobado en el núcleo y en el lab). Lo que no puede borrar es de quién nació: el núcleo avisa de cada fork con su
# padre, y aquí el contenedor de nacimiento se hereda en el mismo aviso, sin leer /proc (sin carrera aunque el padre
# muera al microsegundo). Un proceso marcado que vive en el espacio de pids y de montaje del host salió.
def mark_box(pid: int, box_id: str) -> None:
    """Un proceso que se vio dentro de un contenedor (lo dice execwatch al verlo hacer exec ahí)."""
    if not box_id:
        return
    with _lock:
        e = _alive.get(pid)
        if e is None:
            e = _add(pid, time.monotonic(), None)
        e["box"] = str(box_id)


def box_of(pid: int) -> str | None:
    with _lock:
        return (_alive.get(pid) or {}).get("box")


def boxed() -> dict[int, str]:
    """{pid: contenedor de nacimiento} de lo vivo que nació en un contenedor (acotado como el libro)."""
    with _lock:
        return {pid: e["box"] for pid, e in _alive.items() if e.get("box")}


def lost(now: float | None = None) -> None:
    """El kernel tiró avisos: lo que se daba por vivo ya no se puede probar."""
    with _lock:
        _alive.clear()
        _state["lost"] += 1
        _state["since"] = time.monotonic() if now is None else now


def candidates(now: float | None = None, exists=None) -> dict[int, dict]:
    """Los que nacieron hace más de MIN_AGE_S, no han terminado y /proc dice que no existen."""
    now = time.monotonic() if now is None else now
    exists = exists or (lambda pid: os.path.exists(f"/proc/{pid}"))
    with _lock:
        snap = [(pid, dict(e)) for pid, e in _alive.items() if now - e["at"] >= MIN_AGE_S]
    out = {}
    for pid, e in snap:
        if not exists(pid):
            out[pid] = e
    return out


def still_alive(pid: int) -> bool:
    with _lock:
        return pid in _alive


def status() -> dict:
    with _lock:
        return {"tracked": len(_alive), "lost": _state["lost"], "events": _state["events"],
                "listening": _state["since"] is not None}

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
GONE_MAX, GONE_S = 4096, 600.0
_gone: "OrderedDict[int, tuple[float, object]]" = OrderedDict()   # etiquetas de los que ya salieron
_left: "OrderedDict[int, None]" = OrderedDict()   # los últimos que avisaron de su salida (el núcleo la da una sola vez)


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
                    box = _box_to_inherit(parent)
                    if box:   # 0.1.2 · lim-red (L2-12): el contenedor de nacimiento pasa al hijo, en el mismo aviso
                        e["box"] = box
                        e["ns"] = struct.unpack_from("=Q", body, 28)[0]   # su nacimiento (CLOCK_MONOTONIC)
                    _gone.pop(child, None)
                    _left.pop(child, None)
                    tag = _checked_tag(parent)
                    if tag is not None:   # 0.1.3 (depinstall): de qué instalación viene
                        e["tag"], e["ns"] = tag, struct.unpack_from("=Q", body, 28)[0]
            elif what == PROC_EVENT_EXEC:
                tgid = struct.unpack_from("=I", body, 40)[0]
                e = _alive.get(tgid) or _add(tgid, now, None)
                e["exec"] = now
            elif what == PROC_EVENT_EXIT:
                pid, tgid = struct.unpack_from("=II", body, 36)
                if pid == tgid:
                    left = _alive.pop(tgid, None)
                    _left[tgid] = None
                    _left.move_to_end(tgid)
                    while len(_left) > GONE_MAX:
                        _left.popitem(last=False)
                    if left and left.get("tag") is not None:
                        _gone[tgid] = (now, left["tag"])
                        while len(_gone) > GONE_MAX:
                            _gone.popitem(last=False)
            else:
                continue
            _state["events"] += 1


def parent_of(tgid: int) -> int | None:
    """De quién nació (el aviso de fork del núcleo), aunque ya no esté en /proc; None si no se vio nacer."""
    with _lock:
        e = _alive.get(tgid)
        return e.get("parent") if e else None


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
#
# Revisión #12: cada marca lleva con qué proceso va (su inicio en ticks, leído de /proc al marcar, o el instante del
# aviso de fork), y solo vale para ese proceso: un pid reutilizado no hereda nada aunque el aviso de su salida se
# perdiera. Por eso, si el núcleo tira avisos (ENOBUFS), las marcas ya no se borran: quedan «por comprobar» y se
# comprueban contra /proc antes de usarlas (como padre en un fork, o en el barrido). Y el barrido siembra cada proceso
# que hoy está en un contenedor: un exec que el tope por segundo no miró no deja a sus hijos sin linaje.
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
MATCH_TICKS = 3   # el aviso de fork y el inicio de /proc son del mismo instante, con la resolución de un tick


def _boot_offset_ns() -> int:
    """CLOCK_BOOTTIME − CLOCK_MONOTONIC (lo suspendido): /proc da el inicio en el primero, el aviso de fork en el otro."""
    boot = getattr(time, "CLOCK_BOOTTIME", None)
    if boot is None:
        return 0
    return time.clock_gettime_ns(boot) - time.clock_gettime_ns(time.CLOCK_MONOTONIC)


PROC = "/proc"


def _start_ticks(pid: int, proc: str | None = None) -> int | None:
    proc = PROC if proc is None else proc
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            raw = f.read(1024).decode("ascii", "replace")
        return int(raw.rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def _add_seen(pid: int, proc: str | None = None) -> dict:
    """Apunta (con `_lock`) un proceso que se vio en /proc y no está en el libro. Lo que se lee de /proc llega después de
    los avisos: ese proceso pudo terminar entre medias, y el núcleo no repite el aviso de su salida. Si ya la dio, o ya
    no corre, la marca vale para el linaje de sus hijos y no para decir que nació y no ha terminado."""
    proc = PROC if proc is None else proc
    e = _add(pid, time.monotonic(), None)
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            running = f.read(1024).rsplit(b")", 1)[1].split()[0] not in (b"Z", b"X")
    except (OSError, IndexError):
        running = False
    if not running or pid in _left:
        e["ended"] = True
    return e


def _matches(e: dict, start: int | None) -> bool | None:
    """¿Es la marca de ese proceso (inicio en ticks)? None: la marca no dice con cuál va."""
    if start is None:
        return False
    if e.get("start") is not None:
        return abs(int(e["start"]) - start) <= 1
    if e.get("ns"):
        want = (int(e["ns"]) + _boot_offset_ns()) * CLK_TCK // 1_000_000_000
        return abs(want - start) <= MATCH_TICKS
    return None


def _box_to_inherit(parent: int) -> str | None:
    """El contenedor del padre (con `_lock`); si su marca está por comprobar, se comprueba ahora contra /proc."""
    e = _alive.get(parent)
    if not e or not e.get("box"):
        return None
    if e.get("stale"):
        if _matches(e, _start_ticks(parent)):
            e.pop("stale", None)
        else:
            e.pop("box", None)
            return None
    return e["box"]


def _checked_tag(pid: int):
    """La etiqueta de un proceso vivo (con `_lock`); si está por comprobar, contra /proc."""
    e = _alive.get(pid)
    if not e or e.get("tag") is None:
        return None
    if e.get("stale"):
        if not _matches(e, _start_ticks(pid)):
            e.pop("tag", None)
            return None
        e.pop("stale", None)
    return e["tag"]


def tag(pid: int, value) -> None:
    """0.1.3 (depinstall): lo que se sabe de un proceso y pasa a los que nazcan de él. None lo quita."""
    start = _start_ticks(pid)
    with _lock:
        e = _alive.get(pid)
        if e is None:
            if start is None:                  # ya salió: lo que hizo se lee después
                if value is not None and pid in _gone:
                    _gone[pid] = (_gone[pid][0], value)
                return
            e = _add_seen(pid)
        if value is None:
            e.pop("tag", None)
            return
        if e.get("stale") and e.get("box") and not _matches(e, start):
            e.pop("box", None)
        e["tag"] = value
        if start is not None:
            e["start"] = start
            e.pop("ns", None)
            e.pop("stale", None)


def tag_of(pid: int):
    """La etiqueta de un proceso, también si salió hace poco (el aviso de lo que hizo llega después)."""
    with _lock:
        if pid in _alive:
            return _checked_tag(pid)
        at, value = _gone.get(pid) or (None, None)
        return value if at is not None and time.monotonic() - at < GONE_S else None


def tagged() -> dict:
    """{pid: etiqueta} de los vivos."""
    with _lock:
        return {pid: e["tag"] for pid, e in _alive.items() if e.get("tag") is not None}


def mark_box(pid: int, box_id: str, start: int | None = None, proc: str | None = None) -> None:
    """Un proceso que se vio dentro de un contenedor (execwatch al verlo hacer exec ahí, o la siembra del barrido)."""
    if not box_id:
        return
    start = _start_ticks(pid, proc) if start is None else start
    with _lock:
        e = _alive.get(pid)
        if e is None:
            e = _add_seen(pid, proc)
        e["box"] = str(box_id)
        e.pop("stale", None)
        e.pop("ns", None)
        e["start"] = start


def seed(procs) -> int:
    """Del barrido: cada proceso que está hoy en un contenedor [(pid, contenedor, inicio en ticks)]."""
    n = 0
    for pid, box_id, start in list(procs)[:MAX]:
        if isinstance(pid, int) and box_id and isinstance(start, int):
            with _lock:
                e = _alive.get(pid)
                same = e is not None and e.get("box") == str(box_id) and e.get("start") == start
            if not same:
                mark_box(pid, box_id, start)
                n += 1
    return n


def box_of(pid: int) -> str | None:
    with _lock:
        return (_alive.get(pid) or {}).get("box")


def boxed() -> dict[int, str]:
    """{pid: contenedor de nacimiento} de lo vivo que nació en un contenedor (acotado como el libro)."""
    with _lock:
        return {pid: e["box"] for pid, e in _alive.items() if e.get("box")}


def birth_box(pid: int, start: int | None) -> str | None:
    """El contenedor de nacimiento de ESE proceso (pid e inicio): nada si la marca es de otro que tuvo su número, o si
    está por comprobar y no dice con cuál va."""
    with _lock:
        e = _alive.get(pid)
        if not e or not e.get("box"):
            return None
        ok = _matches(e, start)
        if ok is None:
            ok = not e.get("stale")
        if not ok:
            if e.get("stale"):
                e.pop("box", None)
            return None
        e.pop("stale", None)
        return e["box"]


def watched_birth(pid: int, start: int | None) -> bool:
    """¿Vio el libro nacer a ESE proceso (pid e inicio en ticks) con el conector completo? Solo si escuchaba desde antes
    de su nacimiento sin que el núcleo tirara avisos desde entonces (`lost` adelanta `since`) y tiene su aviso de fork.
    Entonces, si nació de un proceso de un contenedor, su marca lo dice; si no, no la tiene."""
    if start is None:
        return False
    birth = start / CLK_TCK - _boot_offset_ns() / 1e9   # su nacimiento en el reloj monotónico (/proc: CLOCK_BOOTTIME)
    with _lock:
        since = _state["since"]
        e = _alive.get(pid)
        if since is None or e is None or e.get("stale") or e.get("parent") is None:
            return False
        at = e.get("at")
    # el aviso de fork llega después del nacimiento (truncado a ticks: un tick de tolerancia)
    return since < birth and isinstance(at, (int, float)) and at >= birth - 1.0 / CLK_TCK


def lost(now: float | None = None) -> None:
    """El kernel tiró avisos: lo que se daba por vivo ya no se puede probar. Las marcas de contenedor se quedan, por
    comprobar (cada una dice con qué proceso va)."""
    with _lock:
        keep = [(pid, e) for pid, e in _alive.items() if (e.get("box") or e.get("tag") is not None) and (e.get("start") is not None or e.get("ns"))]
        _alive.clear()
        for pid, e in keep:
            _alive[pid] = {**e, "stale": True}
        _gone.clear()
        _state["lost"] += 1
        _state["since"] = time.monotonic() if now is None else now


def candidates(now: float | None = None, exists=None) -> dict[int, dict]:
    """Los que nacieron hace más de MIN_AGE_S, no han terminado y /proc dice que no existen."""
    now = time.monotonic() if now is None else now
    exists = exists or (lambda pid: os.path.exists(f"/proc/{pid}"))
    with _lock:
        snap = [(pid, dict(e)) for pid, e in _alive.items() if now - e["at"] >= MIN_AGE_S
                and not e.get("stale") and not e.get("ended")]
    out = {}
    for pid, e in snap:
        if not exists(pid):
            out[pid] = e
    return out


def missed(proc: str = "/proc") -> dict[int, int]:
    """{pid: inicio en ticks} de los procesos vivos que nacieron con el libro abierto y no están en él: de su nacimiento no
    llegó aviso, o espera en la cola (cnsilence.Unseen lo distingue). Un zombi ya avisó de que terminó."""
    with _lock:
        since, known = _state["since"], set(_alive)
    if since is None or len(known) >= MAX - 1:   # lleno: lo más viejo salió del libro
        return {}
    first = (since + 1.0 + _boot_offset_ns() / 1e9) * CLK_TCK
    out = {}
    try:
        names = os.listdir(proc)
    except OSError:
        return {}
    for pid in (int(n) for n in names if n.isdigit()):
        if pid in known:
            continue
        try:
            with open(f"{proc}/{pid}/stat", "rb") as f:
                fields = f.read(4096).rsplit(b")", 1)[1].split()
            if fields[0] not in (b"Z", b"X") and int(fields[19]) >= first:
                out[pid] = int(fields[19])
        except (OSError, IndexError, ValueError):   # terminó entre medias
            continue
    with _lock:
        return {pid: start for pid, start in out.items() if pid not in _alive}


def still_alive(pid: int) -> bool:
    with _lock:
        return pid in _alive


def status() -> dict:
    with _lock:
        return {"tracked": len(_alive), "lost": _state["lost"], "events": _state["events"],
                "listening": _state["since"] is not None}

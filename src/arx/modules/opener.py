"""Arx · opener — ¿para qué abre un fichero quien espera la respuesta del gate? (0.1.2)

Mientras el gate no contesta, el hilo que abre duerme dentro de su llamada. Se sabe para qué abre por dos caminos, los dos
con lo que dice el núcleo y sin seguir nunca una ruta del proceso, ni leer su memoria, ni preguntar a un sistema de
ficheros:

  · antes de contestar, por la llamada en la que duerme el hilo que espera al gate (`waiting`): de cada hilo, dónde duerme
    (stack) y con qué argumentos llamó (syscall). La llamada de otro hilo no cuenta;
  · después de contestar, con el proceso parado, por el descriptor nuevo (`already`, `got`): el que no tenía antes. De él,
    el texto de su enlace, su montaje, su inodo y el modo con que se abrió (fdinfo), comparados con los del evento.

Las dos tienen plazo. Lo que no se llega a saber se dice (None, «unknown»): quien pregunta toma entonces lo prudente.
"""
from __future__ import annotations

import os
import time

PROC = "/proc"
RUNNING = "running"
SETTLE_S = 0.004       # lo que se espera a que quien abre se duerma en la espera del permiso (microsegundos)
THREADS_S = 0.03       # lo que se dedica a mirar los hilos de un proceso
FDS_S = 0.1            # …y a listar sus descriptores, cada vez; más si puede tener muchos (FD_S por cada uno), con tope
FD_S = 5e-6
FDS_MAX_S = 0.5
QUIET_S = 0.05         # lo que se espera a que se paren sus otros hilos
ALL_S = 1.2            # todo lo del descriptor, desde que se empieza: por debajo de los 2 s que el gate da a una decisión
GOT_S = 0.25           # desde que se contesta hasta que su descriptor nuevo tiene que estar a la vista
# la función del núcleo en la que duerme quien espera la respuesta de fanotify, según la versión
_WAITS = (b"fanotify_handle_event", b"fanotify_get_response", b"fanotify_handle_permission")
_ACCMODE = 0o3                                  # los modos de fdinfo, en octal y como los da Linux
_APPEND = 0o2000


# ── la llamada en curso ──────────────────────────────────────────────────────
def syscall(path: str):
    """[nr, a0…a5] de la llamada en la que duerme el hilo; RUNNING si no duerme en una (aún, o ya no); None si no se
    puede leer. Una espera que no es de una llamada (un hilo del núcleo) es [-1]."""
    try:
        with open(path, "rb") as f:
            parts = f.read(512).split()
    except OSError:
        return None
    if parts[:1] == [b"-1"]:
        return [-1]
    if len(parts) < 7:
        return RUNNING
    try:
        return [int(parts[0])] + [int(p, 16) for p in parts[1:7]]
    except ValueError:
        return None


def _at_the_gate(task: str) -> bool | None:
    """¿Duerme ese hilo esperando la respuesta de fanotify? None si el núcleo no lo dice."""
    for name in ("stack", "wchan"):
        try:
            with open(f"{task}/{name}", "rb") as f:
                text = f.read(4096)
        except OSError:
            continue
        if text.strip() not in (b"", b"0"):
            return any(w in text for w in _WAITS)
    return None


def waiting(pid: int, proc: str = PROC, settle_s: float = SETTLE_S, budget_s: float = THREADS_S) -> list | None:
    """Las llamadas ([nr, a0…a5]) de los hilos de ese proceso que esperan la respuesta de fanotify. None si no se sabe:
    alguno sigue en marcha pasado `settle_s` (puede ser quien abre, aún sin dormirse), no se pudo leer, o hay demasiados."""
    start = time.monotonic()
    while True:
        try:
            with os.scandir(f"{proc}/{int(pid)}/task") as it:
                calls, sure = [], True
                for t in it:
                    if time.monotonic() - start > max(budget_s, settle_s):
                        return None
                    call = syscall(f"{t.path}/syscall")
                    if call == RUNNING:
                        sure = False
                        break
                    at = _at_the_gate(t.path) if call is not None else None
                    if at is None:
                        if os.path.isdir(t.path):
                            return None
                        continue                       # terminó entre medias
                    if at:
                        calls.append(call)
        except OSError:
            return None
        if sure and calls:
            return calls
        if time.monotonic() - start >= settle_s:
            return None
        time.sleep(0.0002)


# ── el descriptor que obtuvo ─────────────────────────────────────────────────
def _fdinfo(path: str) -> dict:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            return dict(line.split(":", 1) for line in f.read(1024).split("\n") if ":" in line)
    except OSError:
        return {}


def place(fd: int, proc: str = PROC) -> tuple[str, str | None, str | None] | None:
    """(texto del enlace, montaje, inodo) de un descriptor de este proceso: con lo que se reconoce el mismo fichero abierto
    por otro. El inodo, desde Linux 5.14."""
    try:
        link = os.readlink(f"{proc}/self/fd/{int(fd)}")
    except OSError:
        return None
    info = _fdinfo(f"{proc}/self/fdinfo/{int(fd)}")
    return link, (info.get("mnt_id") or "").strip() or None, (info.get("ino") or "").strip() or None


def _until(pid: int, proc: str, until: float | None = None) -> float:
    """Hasta cuándo se listan los descriptores de un proceso: más cuantos más pueda tener (FDSize), con un tope, y nunca más
    allá de `until`."""
    try:
        with open(f"{proc}/{int(pid)}/status", encoding="ascii", errors="replace", newline="\n") as f:
            size = next((int(line.split()[1]) for line in f if line.startswith("FDSize:")), 0)
    except (OSError, ValueError, IndexError):
        size = 0
    end = time.monotonic() + min(FDS_MAX_S, max(FDS_S, size * FD_S))
    return end if until is None else min(end, until)


def numbers(pid: int, proc: str = PROC, until: float | None = None) -> set[str] | None:
    """Los números de los descriptores que tiene abiertos, sin mirar ninguno. None si no se sabe: no se pudieron leer, o no
    dio tiempo."""
    end, out = _until(pid, proc, until), set()
    try:
        with os.scandir(f"{proc}/{int(pid)}/fd") as it:
            for e in it:
                out.add(e.name)
                if time.monotonic() > end:
                    return None
    except OSError:
        return None
    return out


def modes(pid: int, what: tuple | None, names, proc: str = PROC, until: float | None = None) -> dict | None:
    """{número: «write» o «read»} de los que, entre esos descriptores, son de ese fichero. None si no dio tiempo."""
    out, base, end = {}, f"{proc}/{int(pid)}", _until(pid, proc, until)
    for n in names if what is not None else ():
        if time.monotonic() > end:
            return None
        try:
            if os.readlink(f"{base}/fd/{n}") != what[0]:
                continue
        except OSError:
            continue                                   # se cerró entre medias
        info = _fdinfo(f"{base}/fdinfo/{n}")
        theirs = tuple((info.get(k) or "").strip() or None for k in ("mnt_id", "ino"))
        if any(a and b and a != b for a, b in zip(theirs, what[1:])):
            continue                                   # la misma ruta, en otro montaje: otro fichero
        try:
            flags = int(info["flags"], 8)
        except (KeyError, ValueError):
            continue
        out[n] = "write" if flags & (_ACCMODE | _APPEND) else "read"
    return out


def quiet(pid: int, proc: str = PROC, wait_s: float = QUIET_S) -> bool:
    """¿Están ya parados sus hilos, menos los que esperan al gate? Con eso, lo que tenga abierto no cambia hasta que se le
    conteste. Espera hasta `wait_s`."""
    end = time.monotonic() + wait_s
    while True:
        moving = False
        try:
            with os.scandir(f"{proc}/{int(pid)}/task") as it:
                for t in it:
                    if _state(t.path) not in ("T", "t", "Z", "X", None) and not _at_the_gate(t.path):
                        moving = True
                        break
                    if time.monotonic() > end:
                        return False
        except OSError:
            return False
        if not moving:
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.0005)


def _state(task: str) -> str | None:
    try:
        with open(f"{task}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return None


def already(pid: int, what: tuple | None, proc: str = PROC, until: float | None = None) -> set[str] | None:
    """Los números que no dicen nada de la apertura que espera, mirados antes de contestarle: con sus otros hilos parados,
    todos los que tiene (el nuevo será otro); si alguno sigue en marcha, un número puede cerrarse y volver a darse, y
    son solo los que ya son de ese fichero. None si no se sabe."""
    still = quiet(pid, proc)
    names = numbers(pid, proc, until)
    if still or names is None:
        return names
    on_it = modes(pid, what, names, proc, until)
    return None if on_it is None else set(on_it)


def got(pid: int, what: tuple | None, before: set | None, stopped=lambda pid: False, proc: str = PROC,
        wait_s: float = GOT_S, until: float | None = None) -> str:
    """«write» o «read»: el modo del descriptor que ese proceso, recién contestado, obtuvo sobre ese fichero. `before`: los
    números que no cuentan (`already`). «unknown» si no aparece: no se pudo mirar entero, o pasó `wait_s`, o está ya parado
    (`stopped`) y no lo tiene."""
    end = time.monotonic() + wait_s
    while before is not None and what is not None:
        still = stopped(pid)                           # antes de mirar: lo que abrió antes de pararse ya está puesto
        now = numbers(pid, proc, until)
        if now is None:
            break
        new = modes(pid, what, now - before, proc, until)
        if new is None:
            break
        if new:
            return "write" if "write" in new.values() else "read"
        if still or time.monotonic() >= end:
            break
        time.sleep(0.0005)
    return "unknown"

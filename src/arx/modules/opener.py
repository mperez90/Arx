"""Arx · opener — ¿para qué abre un fichero quien espera la respuesta del gate? (0.1.2)

Mientras el gate no contesta, el hilo que abre duerme dentro de su llamada. Se sabe para qué abre por dos caminos, los dos
con lo que dice el núcleo y sin seguir nunca una ruta del proceso, ni leer su memoria, ni preguntar a un sistema de
ficheros:

  · antes de contestar, por la llamada en la que duerme el hilo que espera al gate (`waiting`): de cada hilo, dónde duerme
    (stack) y con qué argumentos llamó (syscall). La llamada de otro hilo no cuenta;
  · después de contestar, con el proceso parado, por el descriptor nuevo (`on_file`, `got`): el texto de su enlace, su
    montaje, su inodo y el modo con que se abrió (fdinfo), comparados con los del descriptor del evento.

Las dos tienen plazo. Lo que no se llega a saber se dice (None, «unknown»): quien pregunta toma entonces lo prudente.
"""
from __future__ import annotations

import os
import time

PROC = "/proc"
RUNNING = "running"
SETTLE_S = 0.004       # lo que se espera a que quien abre se duerma en la espera del permiso (microsegundos)
THREADS_S = 0.03       # lo que se dedica a mirar los hilos de un proceso
FDS_S = 0.1            # …y sus descriptores, cada vez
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


def on_file(pid: int, what: tuple | None, proc: str = PROC, budget_s: float = FDS_S) -> dict[str, str] | None:
    """{descriptor: «write» o «read»} de los que ese proceso tiene sobre ese fichero. None si no se sabe: no se pudieron
    leer, o no dio tiempo."""
    if what is None:
        return None
    end, out = time.monotonic() + budget_s, {}
    base = f"{proc}/{int(pid)}"
    try:
        with os.scandir(f"{base}/fd") as it:
            for e in it:
                if time.monotonic() > end:
                    return None
                try:
                    if os.readlink(e.path) != what[0]:
                        continue
                except OSError:
                    continue                           # se cerró entre medias
                info = _fdinfo(f"{base}/fdinfo/{e.name}")
                theirs = tuple((info.get(k) or "").strip() or None for k in ("mnt_id", "ino"))
                if any(a and b and a != b for a, b in zip(theirs, what[1:])):
                    continue                           # la misma ruta, en otro montaje: otro fichero
                try:
                    flags = int(info["flags"], 8)
                except (KeyError, ValueError):
                    continue
                out[e.name] = "write" if flags & (_ACCMODE | _APPEND) else "read"
    except OSError:
        return None
    return out


def got(pid: int, what: tuple | None, before: dict | None, stopped=lambda pid: False, proc: str = PROC,
        wait_s: float = GOT_S) -> str:
    """«write» o «read»: el modo del descriptor que ese proceso, recién contestado, obtuvo sobre ese fichero. `before`: los
    que ya tenía (`on_file`). «unknown» si no aparece: no se pudo mirar entero, o pasó `wait_s`, o está ya parado
    (`stopped`) y no lo tiene."""
    end = time.monotonic() + wait_s
    while before is not None and what is not None:
        still = stopped(pid)                           # antes de mirar: lo que abrió antes de pararse ya está puesto
        now = on_file(pid, what, proc, max(0.0, min(FDS_S, end - time.monotonic())))
        if now is None:
            break
        new = {mode for n, mode in now.items() if before.get(n) != mode}
        if new:
            return "write" if "write" in new else "read"
        if still or time.monotonic() >= end:
            break
        time.sleep(0.0005)
    return "unknown"

"""Arx · turns: los hilos esenciales del gate, y cuándo dio cada uno su última vuelta útil.

Un hilo que recoge todos sus errores no muere, pero puede no hacer ya nada. Cada uno apunta aquí la vuelta que acabó bien
(`mark`) y la que no (`failed`); quien vigila (el vigía del gate, una vez por segundo) pregunta por los que pasan de su tope:

  · pasado una vez, es un episodio: se cuenta en el estado del gate, y el guardián lo avisa en alto;
  · si tampoco vuelve en otro tanto, y sin ese hilo el gate no hace lo suyo, `hopeless` dice cuál: el gate deja de latir y systemd
    lo arranca de nuevo.

Los que solo trabajan si alguien los llama (el que atiende conexiones) no tienen edad: cuentan desde su primer fallo seguido. Los
tiempos son del reloj monotónico, y un rato en que tampoco corrió quien vigila (la máquina parada) no es de nadie."""
from __future__ import annotations

import threading
import time

# hilo → (segundos sin una vuelta útil, si da vueltas aunque no pase nada, si sin él el gate no hace lo suyo)
RULES = {"fanotify": (20.0, True, True), "kcover": (60.0, True, True), "accept": (20.0, False, True),
         "watchdog": (30.0, True, False), "writer": (240.0, True, False), "rounds": (60.0, True, False),
         # ktrees-map: la pasada de /proc/*/maps (arx-vlive). Sin ella lo vivo se queda como estaba (se dice), pero el
         # gate hace lo suyo: no es esencial
         "vlive": (120.0, True, False)}
FIRST_S = {"kcover": 180.0}      # la primera vuelta carga los programas del núcleo
PAUSE_S = 10.0                   # sin que nadie mirara en esto: quien mira tampoco corría
TOLD_S = 3600.0                  # lo que se sigue contando de un episodio que ya acabó


class _Turn:
    __slots__ = ("thread", "began", "last", "since", "fails", "error", "episode")

    def __init__(self, now: float):
        self.thread: threading.Thread | None = None
        self.began = now
        self.last: float | None = None       # la última vuelta útil
        self.since: float | None = None      # el primer fallo desde ella
        self.fails = 0                       # y cuántos van
        self.error: str | None = None
        self.episode: dict | None = None     # {"since", "until", "error"}: en hora de pared, para decirlo


_turns: dict[str, _Turn] = {}
_looked = {"at": None, "from": float("-inf")}


def _of(name: str) -> _Turn:
    if name not in RULES:
        raise ValueError(name)
    return _turns.get(name) or _turns.setdefault(name, _Turn(time.monotonic()))


def essential(name: str, thread: threading.Thread) -> None:
    """Ese hilo lleva `name` desde ahora: al relanzarlo, el nuevo sustituye al anterior y lo que iba mal sigue contando."""
    _of(name).thread = thread


def essentials() -> dict[str, threading.Thread]:
    return {name: t.thread for name, t in list(_turns.items()) if t.thread is not None}


def mark(name: str) -> None:
    """Una vuelta que acabó bien."""
    t = _of(name)
    t.last, t.since, t.fails = time.monotonic(), None, 0


def failed(name: str, err: BaseException) -> None:
    """Una que no."""
    t = _of(name)
    t.fails, t.error = t.fails + 1, type(err).__name__
    if t.since is None:
        t.since = time.monotonic()


def _over(name: str, t: _Turn, now: float) -> tuple[float, float]:
    """(lo que lleva sin una vuelta útil, lo que pasa de su tope)."""
    limit, always, _ = RULES[name]
    start = t.last if always else t.since     # leídos una vez: su hilo los cambia
    if start is None:
        if not always:
            return 0.0, -limit
        start, limit = t.began, FIRST_S.get(name, limit)
    age = now - max(start, _looked["from"])
    return age, age - limit


def look(now: float | None = None) -> None:
    """Quien vigila, en cada vuelta: abre y cierra los episodios."""
    now = time.monotonic() if now is None else now
    if _looked["at"] is not None and now - _looked["at"] > PAUSE_S:
        _looked["from"] = now
    _looked["at"] = now
    for name, t in list(_turns.items()):
        age, over = _over(name, t, now)
        if over >= 0 and (t.episode is None or t.episode["until"] is not None):
            t.episode = {"since": time.time() - age, "until": None, "error": t.error if t.fails else None}
        elif over < 0 and t.episode is not None and t.episode["until"] is None:
            t.episode["until"] = time.time()


def late(now: float | None = None) -> dict[str, float]:
    """{hilo: segundos sin una vuelta útil} de los que pasan de su tope."""
    now = time.monotonic() if now is None else now
    return {name: age for name, t in list(_turns.items()) for age, over in [_over(name, t, now)] if over >= 0}


def hopeless(now: float | None = None) -> str | None:
    """El hilo sin el que el gate no hace lo suyo y que tampoco volvió en un segundo plazo, o None."""
    now = time.monotonic() if now is None else now
    for name, t in list(_turns.items()):
        limit, _, needed = RULES[name]
        if needed and _over(name, t, now)[1] >= limit:
            return name
    return None


def status() -> dict:
    """Para el estado del gate: de cada hilo, si vive, cuánto lleva sin una vuelta útil, los fallos seguidos y su último episodio (el
    abierto, o el de la última hora)."""
    now, wall, out = time.monotonic(), time.time(), {}
    for name, t in list(_turns.items()):
        row = {"alive": t.thread.is_alive() if t.thread is not None else None, "age": round(_over(name, t, now)[0], 1)}
        if t.fails:
            row.update(fails=t.fails, error=t.error)
        if (e := t.episode) is not None and (e["until"] is None or wall - e["until"] < TOLD_S):
            row["late"] = dict(e)
        out[name] = row
    return out

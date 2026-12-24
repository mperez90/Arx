"""Arx · piprun: cuándo corrió un instalador de paquetes de Python (0.1.2).

pip deja junto a lo que instala la lista de sus ficheros (RECORD), pero esa lista la puede escribir cualquiera que ponga los
ficheros. Que en ese momento corriera un pip lo dice el núcleo: el aviso de cada exec trae la ruta del fichero. Lo demás (su
fecha y, de un `python3 -m pip`, su línea de órdenes) se lee una vez, cuando el exec ya acabó y nadie espera por ello.
"""
from __future__ import annotations

import collections
import os
import re
import threading
import time

_TOOL = re.compile(r"^(?:pip|pipx|pipenv|uv|uvx|poetry|pdm|easy_install|conda|mamba|micromamba)-?[0-9.]*$")
_PYTHON = re.compile(r"^(?:platform-)?python3?(?:\.\d+)?t?$")
_VALUED = ("-W", "-X", "--check-hash-based-pycs")
SETTLE_S = 0.05                    # lo que tarda, de sobra, un exec en acabar desde su aviso
MAX = 64

_lock = threading.Lock()
_runs: collections.deque = collections.deque(maxlen=MAX)
_asked: collections.OrderedDict = collections.OrderedDict()    # (pid, ejecutable) → (cuándo, hora) de los que faltan por mirar


def reset() -> None:
    """Las pruebas: como recién arrancado."""
    with _lock:
        _runs.clear()
        _asked.clear()


def note(pid: int, exe: str) -> None:
    """Un exec (la ruta del fichero que se abre para ejecutarlo): si puede ser de un instalador, se apunta para mirarlo."""
    base = os.path.basename(exe)
    if _TOOL.match(base) or _PYTHON.match(base):
        with _lock:
            _asked[(pid, exe)] = (time.monotonic(), time.time())
            while len(_asked) > MAX:
                _asked.popitem(last=False)


def on_exec(pid: int | None = None, proc: str = "/proc") -> None:
    """Acabó el exec de `pid`: ¿era de un instalador? También los demás apuntados, si ya les dio tiempo a acabar."""
    if not _asked:
        return
    from arx.modules import fusefence
    now = time.monotonic()
    with _lock:
        ready = [(key, _asked.pop(key)[1]) for key in [k for k, (at, _t) in _asked.items() if k[0] == pid or now - at > SETTLE_S]]
    for (p, exe), when in ready:
        tool = exe if _TOOL.match(os.path.basename(exe)) else _what(_argv(p, proc))
        if tool:
            tool = exe if tool == "-m" else tool
            st = fusefence.safe_stat(tool)
            with _lock:
                _runs.append([when, tool, st.st_ctime_ns / 1e9 if st else None])


def _argv(pid: int, proc: str) -> list[str]:
    try:
        with open(f"{proc}/{pid}/cmdline", "rb") as f:
            return [os.fsdecode(a) for a in f.read(4096).split(b"\0")[1:]]
    except OSError:                        # ya acabó: no se sabe qué corría
        return []


def _what(argv: list[str]) -> str | None:
    """De los argumentos de un python: «-m» si corre un instalador como módulo, la ruta del guion si es uno por su nombre, None
    si no."""
    skip = False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif re.match(r"-[A-Za-z]*m", a) and "c" not in a.partition("m")[0]:
            name = a.partition("m")[2] or "".join(argv[i + 1:i + 2])
            return "-m" if _TOOL.match(name) else None
        elif a in _VALUED:
            skip = True
        elif not a.startswith("-"):
            return a if a.startswith("/") and _TOOL.match(os.path.basename(a)) else None
        elif re.match(r"-[A-Za-z]*c", a):
            return None
    return None


def runs() -> list[list]:
    """[[hora, ruta de lo que corrió, de cuándo es ese fichero]…], las últimas."""
    on_exec()
    with _lock:
        return [list(r) for r in _runs]

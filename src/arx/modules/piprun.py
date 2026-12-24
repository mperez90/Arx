"""Arx · piprun: cuándo corrió un instalador de paquetes de Python (0.1.2).

pip deja junto a lo que instala la lista de sus ficheros (RECORD), pero esa lista la puede escribir cualquiera que ponga los
ficheros. Que en ese momento corriera un pip lo dice el núcleo:

  · de un programa que se llama así (`/usr/bin/pip`, uv, poetry…), el aviso de su exec, que trae la ruta del fichero;
  · de un `python3 -m pip`, los argumentos que se le dieron en el exec: un programa en sched_process_exec los copia antes de
    que el proceso ejecute nada suyo, junto a cuándo nació y qué fichero corre. De /proc no se lee nada.

De lo que no se tiene esa copia (corría antes que Arx, o este núcleo no la da: `blind`) no se sabe si era un instalador, y no
cuenta como que lo fuera.
"""
from __future__ import annotations

import collections
import os
import re
import struct
import sys
import threading
import time

from arx.i18n import tr

_TOOL = re.compile(r"^(?:pip|pipx|pipenv|uv|uvx|poetry|pdm|easy_install|conda|mamba|micromamba)-?[0-9.]*$")
_PYTHON = re.compile(r"^(?:platform-)?python3?(?:\.\d+)?t?$")
_VALUED = ("-W", "-X", "--check-hash-based-pycs")
SETTLE_S = 0.05                    # lo que tarda, de sobra, un exec en acabar desde su aviso
MAX = 64
TRIES = 5                          # las veces que se intenta cargar el programa, una por vuelta de pymods
ARGS = 128                         # lo que se copia de los argumentos: da de sobra para saber qué corre un python
# lo apuntado de cada proceso: cuándo nació, cuándo fue el exec (ktime), su ejecutable (inodo, dispositivo y relleno), lo que
# miden sus argumentos (0 si no se pudieron copiar) y el principio de ellos
AT_BIRTH, AT_EXEC, AT_INODE, AT_DEV, AT_SIZE, AT_ARGS = 0, 8, 16, 24, 32, 40
VALUE, SEEN_MAX, LRU_HASH = AT_ARGS + ARGS, 1024, 9
HELPER_PROBE_READ_USER = 112
COMMS = (b"pyth", b"plat")         # python3…, platform-python

_kernel: dict = {"mode": None, "why": None, "tries": 0, "fds": {}}
_lock = threading.Lock()
_runs: collections.deque = collections.deque(maxlen=MAX)
_asked: collections.OrderedDict = collections.OrderedDict()    # (pid, ejecutable) → (cuándo, hora) de los que faltan por mirar


def reset() -> None:
    """Las pruebas: como recién arrancado."""
    with _lock:
        _runs.clear()
        _asked.clear()
    stop()
    _kernel.update(mode=None, why=None, tries=0)


# ── los argumentos, en el exec ───────────────────────────────────────────────
def offsets() -> dict | None:
    from arx.modules import bpflsm as b
    with open(b.BTF_PATH, "rb") as f:
        m = b.BTF(f.read()).member
    out = {"start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"), "mm": m("task_struct", "mm"),
           "exe_file": m("mm_struct", "exe_file"), "arg_start": m("mm_struct", "arg_start"),
           "arg_end": m("mm_struct", "arg_end"), "f_inode": m("file", "f_inode"), "i_ino": m("inode", "i_ino"),
           "i_sb": m("inode", "i_sb"), "s_dev": m("super_block", "s_dev")}
    return None if any(v is None for v in out.values()) else out


def program(off: dict, seen_fd: int) -> bytes:
    """sched_process_exec(p, …), en el proceso que acaba de hacer el exec: su memoria ya es la nueva y aún no ha ejecutado
    nada de ella. Solo de un python. r7 = p, r8 = su mm, r9 = lo que se va siguiendo."""
    from arx.modules import bpflsm as b, kshield
    tgid, ptr, comm, value = -4, -16, -32, -32 - VALUE

    def follow(base: int, field: str) -> list:
        return [b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, base, off[field]), b.ldx_dw(9, 10, ptr)]
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.st_dw(10, comm, 0), b.st_dw(10, comm + 8, 0),
        b.mov_reg(1, 10), b.add_imm(1, comm), b.mov_imm(2, 16), b.call(b.HELPER_COMM), b.ldx_w(1, 10, comm),
        *[("jeq_imm", 1, int.from_bytes(c, "little"), "it") for c in COMMS], ("ja", "out"),
        "it", *[b.st_dw(10, i, 0) for i in range(value, value + VALUE, 8)],
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, tgid),
        *kshield._pr(value + AT_BIRTH, 8, 7, off["start"]), b.call(b.HELPER_KTIME), b.stx_dw(10, 0, value + AT_EXEC),
        *follow(7, "mm"), ("jeq_imm", 9, 0, "put"), b.mov_reg(8, 9),
        *follow(8, "exe_file"), ("jeq_imm", 9, 0, "put"), *follow(9, "f_inode"), ("jeq_imm", 9, 0, "put"),
        *kshield._pr(value + AT_INODE, 8, 9, off["i_ino"]), *follow(9, "i_sb"), ("jeq_imm", 9, 0, "put"),
        *kshield._pr(value + AT_DEV, 4, 9, off["s_dev"]),
        *follow(8, "arg_end"), b.mov_reg(7, 9), *follow(8, "arg_start"), b.sub_reg(7, 9), b.mov_reg(2, 7),
        ("jgt_imm", 2, ARGS, "cut"), ("ja", "copy"), "cut", b.mov_imm(2, ARGS),
        "copy", b.and_imm(2, 0xFF), b.mov_reg(1, 10), b.add_imm(1, value + AT_ARGS), b.mov_reg(3, 9),
        b.call(HELPER_PROBE_READ_USER), ("jne_imm", 0, 0, "put"), b.stx_dw(10, 7, value + AT_SIZE),
        "put",                             # también si no se pudo: que no quede lo de otro exec de ese proceso
        b.ld_map_fd(1, seen_fd), b.mov_reg(2, 10), b.add_imm(2, tgid), b.mov_reg(3, 10), b.add_imm(3, value),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "out", b.mov_imm(0, 0), b.exit_()])


def start() -> bool:
    """Carga el programa, si no lo está. Si este núcleo no lo acepta, se vuelve a probar en unas cuantas vueltas."""
    from arx.modules import bpflsm as b, kshield, selfprotect
    if _kernel["mode"] == "on":
        return True
    if _kernel["tries"] >= TRIES:
        return False
    _kernel["tries"] += 1
    fds: dict = {}
    try:
        if not sys.platform.startswith("linux"):
            raise OSError("not Linux")
        off = offsets()
        if off is None:
            raise OSError("BTF")
        with selfprotect.creating_bpf():
            fds["seen"] = b.map_create(4, VALUE, SEEN_MAX, b"arx_py_exec", LRU_HASH)
            fds["prog"] = kshield._raw_load(program(off, fds["seen"]), b"arx_py_exec")
            fds["link"] = kshield._raw_attach(fds["prog"], "sched_process_exec")
    except Exception as e:  # noqa: BLE001 - sin el programa, lo dice blind; lo demás de pymods sigue
        for fd in fds.values():
            os.close(fd)
        _kernel.update(mode="off", why=(str(e) or type(e).__name__)[:120])
        return False
    _kernel.update(mode="on", why=None, fds=fds)
    return True


def stop() -> None:
    fds, _kernel["fds"] = _kernel["fds"], {}
    for fd in reversed(list(fds.values())):
        os.close(fd)


def blind() -> str | None:
    """Por qué no se ven los argumentos de cada exec; None si se ven."""
    return None if _kernel["mode"] == "on" else _kernel["why"] or tr("not loaded yet")


def _given(pid: int, exe: str) -> tuple[float, list[str]] | None:
    """(cuándo, los argumentos) del último exec de un python en ese proceso, si corre ese fichero; None si no consta."""
    from arx.modules import bpflsm as b, kshield
    if _kernel["mode"] != "on":
        return None
    try:
        raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, _kernel["fds"]["seen"], struct.pack("<I", pid), b"\0" * VALUE)
    except OSError:
        return None
    key = kshield.exe_key_of(exe)
    size, = struct.unpack_from("<Q", raw, AT_SIZE)
    if not size or key is None or key[:12] != raw[AT_INODE:AT_DEV + 4]:
        return None
    args = raw[AT_ARGS:AT_ARGS + min(size, ARGS)].split(b"\0")
    at = time.time() - max(0.0, time.monotonic() - struct.unpack_from("<Q", raw, AT_EXEC)[0] / 1e9)
    return at, [os.fsdecode(a) for a in args[1:-1]]        # el último, vacío, o a medias si no cupo entero


# ── los avisos de cada exec ──────────────────────────────────────────────────
def note(pid: int, exe: str) -> None:
    """Un exec (la ruta del fichero que se abre para ejecutarlo): si puede ser de un instalador, se apunta para mirarlo."""
    base = os.path.basename(exe)
    if _TOOL.match(base) or _PYTHON.match(base):
        with _lock:
            _asked[(pid, exe)] = (time.monotonic(), time.time())
            while len(_asked) > MAX:
                _asked.popitem(last=False)


def on_exec(pid: int | None = None) -> None:
    """Acabó el exec de `pid`: ¿era de un instalador? También los demás apuntados, si ya les dio tiempo a acabar."""
    if not _asked:
        return
    from arx.modules import fusefence
    now = time.monotonic()
    with _lock:
        ready = [(key, _asked.pop(key)[1]) for key in [k for k, (at, _t) in _asked.items() if k[0] == pid or now - at > SETTLE_S]]
    for (p, exe), when in ready:
        tool = exe if _TOOL.match(os.path.basename(exe)) else None
        if tool is None and (given := _given(p, exe)):
            when, tool = given[0], _what(given[1])
        if tool:
            tool = exe if tool == "-m" else tool
            st = fusefence.safe_stat(tool)
            with _lock:
                _runs.append([when, tool, st.st_ctime_ns / 1e9 if st else None])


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

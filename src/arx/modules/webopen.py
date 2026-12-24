"""Arx · webopen — quién abre para escribir un registro web, visto por el núcleo en ese momento (rev-caza-012d, W1).

Un `nginx -s reload` o un `apache2 -k graceful` es un proceso de root que abre los registros y sale en milisegundos:
cuando Arx lee el aviso de fanotify ya no existe y, con carga, ni el conector de procesos llega a leer su /proc. Aquí
un programa fentry en security_file_open apunta, para lo que se abre PARA ESCRIBIR dentro de un directorio de registros
vigilado (por el inodo del directorio: el fichero nuevo que deja logrotate ya está cubierto antes de que el servidor lo
reabra), quién lo abrió: su tgid y el arranque de su líder, su uid real y efectivo, su nombre y su ejecutable
(dispositivo e inodo), y cuándo (CLOCK_BOOTTIME). Lo guarda un mapa LRU, que se lee al juzgar un escritor que ya salió.

Necesita BTF, trampolines de BPF (fentry) y bpf_get_current_task_btf (Linux 5.11+). Sin eso, weblog sigue con su
registro de exec, y lo que no se pueda atribuir se dice así (sin atribuir), nunca como otro proceso que escribió.
"""
from __future__ import annotations

import os
import struct
import sys
import time

FUNC = "security_file_open"
FMODE_WRITE = 0x2
DIRS_MAX = 256
OPENERS_MAX = 2048
ROOTS_MAX = 512     # las de uid real 0, en su propio mapa: otra cuenta no lo llena ni echa lo de root
KEY = 16      # tgid, relleno, arranque del líder en ticks
VAL = 48      # cuándo (ns de CLOCK_BOOTTIME), uid real, uid efectivo, inodo y dispositivo del ejecutable, nombre
HELPER_KTIME_BOOT = 125
_state: dict = {"mode": None, "why": None, "dirs": None, "openers": None, "roots": None, "prog": None, "link": None,
                 "keys": set()}


def offsets() -> dict | None:
    """Lo que el programa necesita de ESTE núcleo (BTF); None sin BTF o sin alguno."""
    from arx.modules import bpflsm
    try:
        with open(bpflsm.BTF_PATH, "rb") as f:
            btf = bpflsm.BTF(f.read())
    except (OSError, ValueError, struct.error):
        return None
    m = btf.member
    out = {"f_mode": m("file", "f_mode"), "f_path": m("file", "f_path"), "dentry": m("path", "dentry"),
           "d_parent": m("dentry", "d_parent"), "d_inode": m("dentry", "d_inode"), "i_ino": m("inode", "i_ino"),
           "i_sb": m("inode", "i_sb"), "s_dev": m("super_block", "s_dev"), "f_inode": m("file", "f_inode"),
           "group_leader": m("task_struct", "group_leader"),
           "start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"),
           "real_cred": m("task_struct", "real_cred"), "cred": m("task_struct", "cred"), "uid": m("cred", "uid"),
           "euid": m("cred", "euid"), "mm": m("task_struct", "mm"), "exe_file": m("mm_struct", "exe_file"),
           "func": btf.find(bpflsm.BTF.KIND_FUNC, FUNC)}
    return out if all(isinstance(v, int) for v in out.values()) else None


def program(off: dict, dirs_fd: int, openers_fd: int, roots_fd: int | None = None) -> bytes:
    """El fentry: ctx[0] es el struct file que se abre. Con FMODE_WRITE y su directorio en `dirs`, apunta en `openers`
    a quien lo abre (current, por su puntero BTF: cargas directas, sin probe_read); lo de uid real 0, en `roots`, que
    ninguna otra cuenta puede llenar (sus ~2048 aperturas echaban del LRU común la de una recarga de root). Nunca cambia
    nada de la apertura."""
    from arx.modules import bpflsm as b
    nsec_per_tick = b.NSEC_PER_TICK
    return b.assemble([
        b.ldx_dw(7, 1, 0),                                             # el fichero
        ("jeq_imm", 7, 0, "out"),
        b.ldx_w(2, 7, off["f_mode"]), b.and_imm(2, FMODE_WRITE), ("jeq_imm", 2, 0, "out"),   # solo para escribir
        b.ldx_dw(1, 7, off["f_path"] + off["dentry"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_dw(1, 1, off["d_parent"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_dw(1, 1, off["d_inode"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -24),             # [-24] el directorio: inodo…
        b.ldx_dw(3, 1, off["i_sb"]), ("jeq_imm", 3, 0, "out"),
        b.ldx_w(4, 3, off["s_dev"]), b.stx_w(10, 4, -16), b.st_w(10, -12, 0),   # …y dispositivo
        b.ld_map_fd(1, dirs_fd), b.mov_reg(2, 10), b.add_imm(2, -24),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"),       # un directorio de registros vigilado
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -40), b.st_w(10, -36, 0),
        b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(8, 0),
        b.ldx_dw(1, 8, off["group_leader"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_dw(1, 1, off["start"]), b.div_imm(1, nsec_per_tick), b.stx_dw(10, 1, -32),   # [-40] clave
        b.ldx_dw(1, 8, off["real_cred"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_w(2, 1, off["uid"]), b.stx_w(10, 2, -80), b.mov_reg(9, 2),   # uid real (en r9: a qué mapa va)
        b.ldx_dw(1, 8, off["cred"]), ("jeq_imm", 1, 0, "out"),
        b.ldx_w(2, 1, off["euid"]), b.stx_w(10, 2, -76),                 # uid efectivo
        b.st_dw(10, -72, 0), b.st_w(10, -64, 0), b.st_w(10, -60, 0),
        b.ldx_dw(1, 8, off["mm"]), ("jeq_imm", 1, 0, "noexe"),
        b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, "noexe"),
        b.ldx_dw(1, 1, off["f_inode"]), ("jeq_imm", 1, 0, "noexe"),
        b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -72),             # su ejecutable: inodo…
        b.ldx_dw(3, 1, off["i_sb"]), ("jeq_imm", 3, 0, "noexe"),
        b.ldx_w(4, 3, off["s_dev"]), b.stx_w(10, 4, -64),               # …y dispositivo
        "noexe",
        b.call(HELPER_KTIME_BOOT), b.stx_dw(10, 0, -88),
        b.mov_reg(1, 10), b.add_imm(1, -56), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.ld_map_fd(1, openers_fd),
        *([] if roots_fd is None else [("jne_imm", 9, 0, "upd"), b.ld_map_fd(1, roots_fd)]),
        "upd",
        b.mov_reg(2, 10), b.add_imm(2, -40),
        b.mov_reg(3, 10), b.add_imm(3, -88), b.mov_imm(4, b.BPF_ANY),
        b.call(b.HELPER_MAP_UPDATE),
        "out", b.mov_imm(0, 0), b.exit_(),
    ])


def start() -> bool:
    """Carga el programa (una vez). False si este núcleo no lo deja (se dice en status)."""
    from arx.modules import bpflsm, selfprotect
    if _state["mode"] == "on":
        return True
    if not sys.platform.startswith("linux"):
        _state.update(mode="off", why="nolinux")
        return False
    off = offsets()
    if off is None:
        _state.update(mode="off", why="nobtf")
        return False
    fds: dict = {}
    try:
        with selfprotect.creating_bpf():
            fds["dirs"] = bpflsm.map_create(16, 4, DIRS_MAX, b"arx_web_dirs")
            fds["openers"] = bpflsm.map_create(KEY, VAL, OPENERS_MAX, b"arx_web_open", kind=9)   # BPF_MAP_TYPE_LRU_HASH
            fds["roots"] = bpflsm.map_create(KEY, VAL, ROOTS_MAX, b"arx_web_root", kind=9)
            fds["prog"], _log = bpflsm.prog_load(program(off, fds["dirs"], fds["openers"], fds["roots"]), off["func"],
                                                 b"arx_web_open",
                                                 prog_type=bpflsm.BPF_PROG_TYPE_TRACING,
                                                 attach_type=bpflsm.BPF_TRACE_FENTRY)
            fds["link"] = bpflsm.attach(fds["prog"])
    except Exception as e:  # noqa: BLE001 - sin el programa, el registro por exec de weblog
        for fd in fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        _state.update(mode="off", why=f"{type(e).__name__}: {str(e)[:120]}")
        return False
    _state.update(mode="on", why=None, keys=set(), **fds)
    return True


def set_dirs(dirs) -> None:
    """Los directorios de registros vigilados, en el filtro del programa (por su inodo y dispositivo del núcleo)."""
    from arx.modules import bpflsm, vitals
    if _state["mode"] != "on":
        return
    want = set()
    for d in dirs:
        try:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            want.add((st.st_ino, bpflsm.kernel_dev_of(fd, st.st_dev)))
        except OSError:
            continue
        finally:
            os.close(fd)
    for ino, dev in list(_state["keys"] - want):
        bpflsm.map_delete(_state["dirs"], struct.pack("<QII", ino, dev, 0))
        _state["keys"].discard((ino, dev))
    for ino, dev in want - _state["keys"]:
        if len(_state["keys"]) >= DIRS_MAX:
            break
        try:
            bpflsm.map_update(_state["dirs"], struct.pack("<QII", ino, dev, 0), struct.pack("<I", 1))
            _state["keys"].add((ino, dev))
        except Exception as e:  # noqa: BLE001 - ese directorio, sin quién abre: sin atribuir
            vitals.swallowed("webopen.set_dirs", e)


def _boot_offset() -> float:
    """time.time() - CLOCK_BOOTTIME: para pasar el instante del núcleo al reloj de pared."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.time() - time.clock_gettime(clock) if clock is not None else 0.0


def openers_of(pid: int) -> list[dict]:
    """[{start, at, ruid, euid, exe_ino, exe_dev, comm}] de lo que el núcleo vio abrir para escribir con ese tgid."""
    from arx.modules import bpflsm
    if _state["mode"] != "on":
        return []
    try:
        items = bpflsm.map_items(_state["openers"], KEY, VAL, limit=OPENERS_MAX)
        if _state.get("roots") is not None:   # el mismo proceso en los dos (abrió como root y luego como otra): la última
            for k, v in bpflsm.map_items(_state["roots"], KEY, VAL, limit=ROOTS_MAX).items():
                if k not in items or struct.unpack_from("<Q", v)[0] >= struct.unpack_from("<Q", items[k])[0]:
                    items[k] = v
    except Exception:  # noqa: BLE001 - sin poder leerlo: sin atribuir
        return []
    base = _boot_offset()
    out = []
    for k, v in items.items():
        tgid, _pad, start = struct.unpack("<IIQ", k)
        if tgid != pid:
            continue
        t, ruid, euid, exe_ino, exe_dev, _pad2 = struct.unpack_from("<QIIQII", v)
        out.append({"start": start, "at": base + t / 1e9, "ruid": ruid, "euid": euid, "exe_ino": exe_ino,
                    "exe_dev": exe_dev, "comm": v[32:48].split(b"\0", 1)[0].decode("utf-8", "replace")})
    return out


def status() -> dict:
    return {"mode": _state["mode"], "why": _state["why"], "dirs": len(_state["keys"])}

"""Arx · unithome: en qué unidad de systemd empezó cada proceso, dicho por el núcleo (0.1.2).

Un servicio es lo que systemd (el PID 1) arranca desde una de sus unidades, y lo que ese programa lanza después. Aquí se
apunta el cgroup en el que cada hijo del PID 1 ejecuta su programa, que es el de su unidad, y lo heredan los que nacen de
él. Queda apuntado una vez: moverse después a otro cgroup no lo cambia.

  · sched_process_fork: lo que lanza el PID 1 queda pendiente de su primer programa (NEW); lo que lanza el propio núcleo
    se apunta como suyo (KERNEL); los demás heredan lo de su padre. Un inicio de sesión (loginuid puesto) no deja nada en
    herencia: lo que sale de él es de la sesión, no del servicio que la abrió;
  · sched_process_exec: el pendiente ya corre su programa, y su cgroup es el de su unidad. systemd-executor (systemd 254+)
    es systemd preparando el servicio (PREP): cuenta el programa que ejecuta después;
  · sched_process_free: el proceso ya no existe.

Qué unidades conoce Arx, por el id de su cgroup, lo pone el gate (`units`, ver knownunits). `placed` lo pregunta desde un
programa del LSM. Los mapas y los programas quedan clavados en bpffs junto a los del linaje: un gate nuevo sigue donde lo
dejó el anterior. Lo que ya corría la primera vez se apunta desde /proc (`seed`).
"""
from __future__ import annotations

import os
import struct

from arx.modules import bpflsm as b
from arx.modules import execscript
from arx.modules.execscript import SINCE, _drop, _look, _lost, _put

VALUE = 24                         # nacimiento del proceso (8), el cgroup de su unidad (8) y cuándo la arrancó systemd (8)
NEW, KERNEL, PREP = 0, (1 << 64) - 1, (1 << 64) - 2     # en lugar del cgroup
UNIT_VALUE = 16                    # vale lo arrancado hasta (8) y lo arrancado desde (8), en ns desde el arranque
NO_GEN = 0xFFFFFFFF                # en `execs`: el sistema de ficheros no dice la generación del inodo
UNSET = 0xFFFFFFFF
UNITS_MAX, EXECS_MAX, SEEDS = 4096, 16, 32768
HELPER_CURRENT_CGROUP = 80
EXECUTORS = ("/usr/lib/systemd/systemd-executor", "/lib/systemd/systemd-executor")


def offsets(btf: b.BTF) -> dict | None:
    m = btf.member
    out = {"pid": m("task_struct", "pid"), "tgid": m("task_struct", "tgid"), "flags": m("task_struct", "flags"),
           "group_leader": m("task_struct", "group_leader"),
           "start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"),
           "mm": m("task_struct", "mm"), "exe_file": m("mm_struct", "exe_file"), "f_inode": m("file", "f_inode"),
           "i_ino": m("inode", "i_ino"), "i_sb": m("inode", "i_sb"), "i_gen": m("inode", "i_generation"),
           "s_dev": m("super_block", "s_dev")}
    # sin auditoría en el núcleo nadie tiene loginuid
    return None if any(v is None for v in out.values()) else {**out, "loginuid": m("task_struct", "loginuid")}


def _login(off: dict, task_reg: int, slot: int, yes: str) -> list:
    """A `yes` si esa tarea nació de un inicio de sesión. Usa r0-r3 y [slot, +4)."""
    from arx.modules import kshield
    if off["loginuid"] is None:
        return []
    return [b.st_w(10, slot, -1), *kshield._pr(slot, 4, task_reg, off["loginuid"]),
            b.ldx_w(1, 10, slot), ("jne32_imm", 1, UNSET, yes)]


def fork_program(off: dict, fds: dict) -> bytes:
    """sched_process_fork(quien lo lanza, hijo), antes de que el hijo corra. Los hilos no cuentan."""
    from arx.modules import kshield
    pid, tgid, ptgid, ptr, birth, value = -4, -8, -12, -24, -32, -32 - VALUE
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.ldx_dw(8, 1, 8), b.st_w(10, pid, 0), b.st_w(10, tgid, 0), b.st_w(10, ptgid, 0),
        *kshield._pr(pid, 4, 8, off["pid"]), *kshield._pr(tgid, 4, 8, off["tgid"]),
        b.ldx_w(1, 10, pid), b.ldx_w(2, 10, tgid), ("jne_reg", 1, 2, "out"), *kshield._pr(ptgid, 4, 7, off["tgid"]),
        b.st_dw(10, value, 0), *kshield._pr(value, 8, 8, off["start"]),
        b.ldx_dw(1, 10, value), b.stx_dw(10, 1, value + 16),
        b.st_dw(10, value + 8, NEW), b.ldx_w(1, 10, ptgid), ("jeq_imm", 1, 1, "put"),
        ("jeq_imm", 1, 2, "out"),                                              # kthreadd: el hijo es un hilo del núcleo
        b.st_w(10, ptr, 0), *kshield._pr(ptr, 4, 7, off["flags"]),
        b.ldx_w(1, 10, ptr), b.and_imm(1, kshield.PF_KTHREAD), ("jeq_imm", 1, 0, "user"),
        b.st_dw(10, value + 8, -1), ("ja", "put"),
        "user", *_login(off, 7, ptr, "out"),
        *_look(fds["homes"], ptgid), ("jeq_imm", 0, 0, "out"), b.mov_reg(9, 0),
        b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, 7, off["group_leader"]), b.ldx_dw(4, 10, ptr),
        b.st_dw(10, birth, 0), *kshield._pr(birth, 8, 4, off["start"]),
        b.ldx_dw(1, 9, 0), *kshield._birth_ne(birth, "out", "f"),              # lo apuntado es de otro, que ya terminó
        b.ldx_dw(1, 9, 8), b.stx_dw(10, 1, value + 8), b.ldx_dw(1, 9, 16), b.stx_dw(10, 1, value + 16),
        "put", *_put(fds["homes"], tgid, value), ("jeq_imm", 0, 0, "out"), *_lost(fds, pid),
        "out", b.mov_imm(0, 0), b.exit_()])


def exec_program(off: dict, fds: dict) -> bytes:
    """sched_process_exec(p, …), en el proceso que acaba de hacerlo: su ejecutable y su cgroup son ya los del programa."""
    from arx.modules import kshield
    tgid, slot, ptr, birth, key = -4, -8, -16, -24, -40

    def follow(reg: int, *fields) -> list:                                    # reg = *(*(reg + campo) + …)
        return [x for f in fields for x in (b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, reg, off[f]),
                                            b.ldx_dw(reg, 10, ptr), ("jeq_imm", reg, 0, "own"))]
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, tgid),
        *_login(off, 7, slot, "drop"),
        *_look(fds["homes"], tgid), ("jeq_imm", 0, 0, "out"), b.mov_reg(9, 0),
        b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, 7, off["group_leader"]), b.ldx_dw(4, 10, ptr),
        b.st_dw(10, birth, 0), *kshield._pr(birth, 8, 4, off["start"]),
        b.ldx_dw(1, 9, 0), *kshield._birth_ne(birth, "drop", "x"),
        b.ldx_dw(1, 9, 8), ("jeq_imm", 1, -2, "own"), ("jne_imm", 1, NEW, "out"),
        b.mov_reg(8, 7), *follow(8, "mm", "exe_file", "f_inode"),
        b.st_dw(10, key, 0), b.st_dw(10, key + 8, 0), *kshield._pr(key, 8, 8, off["i_ino"]),
        *kshield._pr(key + 12, 4, 8, off["i_gen"]), *follow(8, "i_sb"), *kshield._pr(key + 8, 4, 8, off["s_dev"]),
        *_look(fds["execs"], key), ("jne_imm", 0, 0, "prep"),
        b.st_w(10, key + 12, -1), *_look(fds["execs"], key), ("jeq_imm", 0, 0, "own"),
        "prep", b.st_dw(9, 8, -2), ("ja", "out"),
        "own", b.call(HELPER_CURRENT_CGROUP), b.stx_dw(9, 0, 8), ("ja", "out"),
        "drop", *_drop(fds["homes"], tgid),
        "out", b.mov_imm(0, 0), b.exit_()])


def free_program(off: dict, fds: dict) -> bytes:
    """sched_process_free(p): si es el proceso (no uno de sus hilos) y lo apuntado es suyo, fuera."""
    return execscript.free_program(off, {"scripts": fds["homes"]})


def placed(off: dict, fds: dict, at: int, yes: str, no: str, tag: str, kernel: str | None = None,
           start: str = "start_boottime") -> list:
    """Desde un programa del LSM: ¿viene quien llama de una unidad que Arx conoce (o es el propio PID 1)? A `yes` o a `no`;
    a `kernel`, si lo lanzó el núcleo. Usa r0-r5 y [r10+at, +16)."""
    from arx.modules import kshield
    return [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, yes), b.stx_w(10, 0, at + 8),
            b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no),
            b.ldx_dw(1, 0, off["group_leader"]), ("jeq_imm", 1, 0, no), b.ldx_dw(2, 1, off[start]), b.stx_dw(10, 2, at),
            *_look(fds["homes"], at + 8), ("jeq_imm", 0, 0, no),
            b.ldx_dw(1, 0, 0), *kshield._birth_ne(at, no, tag),
            b.ldx_dw(1, 0, 16), b.stx_dw(10, 1, at), b.ldx_dw(1, 0, 8),
            *([("jeq_imm", 1, -1, kernel)] if kernel else []), b.stx_dw(10, 1, at + 8),
            *_look(fds["units"], at + 8), ("jeq_imm", 0, 0, no),
            b.ldx_dw(3, 10, at),
            b.ldx_dw(1, 0, 0), ("jgt_reg", 3, 1, f"{tag}_late"), ("ja", yes),       # arrancado hasta entonces
            f"{tag}_late", b.ldx_dw(1, 0, 8), ("jgt_reg", 1, 3, no), ("ja", yes)]


def exec_key(path: str) -> bytes | None:
    """La clave de `execs` de ese fichero. None si no se puede leer."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        gen = b.file_generation_or_none(fd)
        return b.file_key(b.kernel_dev_of(fd, st.st_dev), st.st_ino, NO_GEN if gen is None else gen)
    except OSError:
        return None
    finally:
        os.close(fd)


class Homes(execscript.Kept):
    """Los mapas, los programas y sus enlaces. Construirlo puede lanzar BpfError: este núcleo no lo acepta."""

    MAPS = {"uh_homes": ("homes", 4, VALUE, 65536, 1, b.BPF_MAP_TYPE_HASH),                       # 1: BPF_F_NO_PREALLOC
            "uh_units": ("units", 8, UNIT_VALUE, UNITS_MAX, b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_HASH),
            "uh_execs": ("execs", 16, 4, EXECS_MAX, b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_HASH),
            "uh_state": ("state", 4, 8, 2, 0, b.BPF_MAP_TYPE_ARRAY)}
    LINKS = ("uh_fork", "uh_exec", "uh_free")

    def __init__(self, off: dict, store=None, seed: bool = True):
        from arx.modules import kshield
        self.off, self.seeded = off, 0
        try:
            self._open(store)
            self.executors()                       # antes de que corra el primer exec
            links: dict = {}
            self._trace(links, [("uh_fork", "sched_process_fork", fork_program(off, self.map_fds)),
                                ("uh_exec", "sched_process_exec", exec_program(off, self.map_fds)),
                                ("uh_free", "sched_process_free", free_program(off, self.map_fds))])
            if not self.reused:
                b.map_update(self.map_fds["state"], struct.pack("<I", SINCE), struct.pack("<Q", kshield.boottime_ns()))
                if seed:
                    self.seeded = self.seed()
            self.pinned = store is not None and self._pin(links)
        except BaseException:
            self.close()
            raise

    def lsm_fds(self) -> dict:
        """Lo que necesita `placed`."""
        return {k: self.map_fds[k] for k in ("homes", "units")}

    # ── systemd-executor ──
    def executors(self) -> None:
        """Con qué programa prepara systemd cada servicio: el instalado y, mientras el PID 1 siga con él, el de antes de
        actualizarse."""
        from arx.modules import tpmusers
        held = [p for p in tpmusers.pid1_held().values() if p.startswith("/proc/1/fd/")]
        want = {k for k in (exec_key(p) for p in (*EXECUTORS, *held)) if k is not None}
        have = set(b.map_items(self.map_fds["execs"], 16, 4, EXECS_MAX))
        for k in have - want:
            b.map_delete(self.map_fds["execs"], k)
        for k in sorted(want - have)[:EXECS_MAX]:
            b.map_update(self.map_fds["execs"], k, struct.pack("<I", 1))

    # ── las unidades conocidas ──
    def know(self, cg_id: int, until: int = 0, since: int = 0) -> None:
        """Lo que systemd arranque en ese cgroup, conocido: lo arrancado hasta `until` y desde `since`."""
        b.map_update(self.map_fds["units"], struct.pack("<Q", cg_id), struct.pack("<QQ", until, since))

    def forget(self, cg_id: int) -> None:
        b.map_delete(self.map_fds["units"], struct.pack("<Q", cg_id))

    def known(self) -> dict[int, tuple[int, int]]:
        return {struct.unpack("<Q", k)[0]: struct.unpack("<QQ", v[:16])
                for k, v in b.map_items(self.map_fds["units"], 8, UNIT_VALUE, UNITS_MAX).items()}

    def used(self) -> set[int]:
        """Los cgroups que aún nombra algún proceso."""
        return {struct.unpack_from("<Q", v, 8)[0] for v in b.map_items(self.map_fds["homes"], 4, VALUE, 65536).values()}

    def of(self, pid: int) -> dict | None:
        """Lo apuntado de ese proceso: {birth, home, launch}."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.map_fds["homes"], struct.pack("<I", pid), b"\0" * VALUE)
        except OSError:
            return None
        return dict(zip(("birth", "home", "launch"), struct.unpack("<QQQ", raw[:VALUE]))) if raw else None

    # ── lo que ya corría ──
    def seed(self, proc: str = "/proc") -> int:
        """Los servicios que ya corrían: cada proceso, con el cgroup del que lanzó el PID 1 (el primero de su cadena). Dos
        pasadas: lo que nació de uno sin apuntar mientras se miraba sale en la segunda. Devuelve cuántos."""
        from arx.modules import kshield
        done: set[int] = set()
        for _ in range(2):
            seen = {pid: got for pid in _pids(proc) if (got := _look_at(proc, pid)) is not None}
            for pid, (_pp, ticks, _cg, login) in seen.items():
                home = None if login or pid in done or len(done) >= SEEDS else _home(pid, seen)
                if home is None:
                    continue
                try:
                    b._elem(b.BPF_MAP_UPDATE_ELEM, self.map_fds["homes"], struct.pack("<I", pid),
                            struct.pack("<QQQ", kshield.TICKS | ticks, home, 0), execscript.NOEXIST)
                    done.add(pid)
                except OSError:
                    continue                       # lo apuntó ya el núcleo
        return len(done)


def _pids(proc: str) -> list[int]:
    try:
        return sorted(int(p) for p in os.listdir(proc) if p.isdigit() and int(p) > 2)
    except OSError:
        return []


def _look_at(proc: str, pid: int) -> tuple[int, int, str, bool] | None:
    """(su padre, su comienzo en ticks, su cgroup, ¿nació de un inicio de sesión?)."""
    def read(name: str) -> str:
        with open(f"{proc}/{pid}/{name}", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(8192)
    try:
        rest = read("stat").rsplit(")", 1)[1].split()
        cg = next((ln[3:] for ln in read("cgroup").split("\n") if ln.startswith("0::")), "")
        ppid, ticks = int(rest[1]), int(rest[19])
    except (OSError, IndexError, ValueError):
        return None
    try:
        login = int(read("loginuid").strip() or UNSET) != UNSET
    except (OSError, ValueError):
        login = False
    return ppid, ticks, cg, login


def _home(pid: int, seen: dict) -> int | None:
    """El id del cgroup de quien el PID 1 lanzó en su cadena; None si es un hilo del núcleo, si por medio hay un inicio de
    sesión, o si no se sabe."""
    for _ in range(64):
        got = seen.get(pid)
        if got is None or got[3]:
            return None
        if got[0] == 1:
            return None if got[2].startswith("/user.slice") else b.cgroup_id(got[2]) or None
        pid = got[0]
    return None

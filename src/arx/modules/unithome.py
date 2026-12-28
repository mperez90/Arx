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

Qué unidades conoce Arx, por el id de su cgroup, lo pone el gate (`units`, ver knownunits), y con qué programas llegó cada
proceso hasta donde está, unitchain. `placed` lo pregunta desde un programa del LSM. Los mapas y los programas quedan clavados en bpffs junto a los del linaje: un gate nuevo sigue donde lo
dejó el anterior. Lo que ya corría la primera vez se apunta desde /proc (`seed`).
"""
from __future__ import annotations

import os
import signal
import struct
import time

from arx.modules import bpflsm as b
from arx.modules import execscript, unitchain
from arx.modules.execscript import SINCE, _drop, _look, _lost, _put
from arx.modules.unitchain import KERNEL, NEW, PREP, VALUE  # noqa: F401 - lo que se apunta en lugar del cgroup

UNIT_VALUE = 16                    # vale lo arrancado hasta (8) y lo arrancado desde (8), en ns desde el arranque
NO_GEN = 0xFFFFFFFF                # en `execs`: el sistema de ficheros no dice la generación del inodo
UNSET = 0xFFFFFFFF
UNITS_MAX, EXECS_MAX, SEEDS = 4096, 16, 32768
HELPER_CURRENT_CGROUP = 80
EXIST = 2                          # BPF_EXIST
EXECUTORS = ("/usr/lib/systemd/systemd-executor", "/lib/systemd/systemd-executor")


def offsets(btf: b.BTF) -> dict | None:
    m = btf.member
    out = {"pid": m("task_struct", "pid"), "tgid": m("task_struct", "tgid"), "flags": m("task_struct", "flags"),
           "group_leader": m("task_struct", "group_leader"),
           "start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"),
           "mm": m("task_struct", "mm"), "exe_file": m("mm_struct", "exe_file"), "f_inode": m("file", "f_inode"),
           "i_ino": m("inode", "i_ino"), "i_sb": m("inode", "i_sb"), "i_gen": m("inode", "i_generation"),
           "s_dev": m("super_block", "s_dev")}
    # sin auditoría en el núcleo nadie tiene loginuid; sin lo de unitchain, cuenta la unidad y no lo que ejecuta
    return None if any(v is None for v in out.values()) else {**out, "loginuid": m("task_struct", "loginuid"),
                                                              "chain": unitchain.offsets(btf)}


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
        *[b.st_dw(10, value + i, 0) for i in range(0, VALUE, 8)], *kshield._pr(value, 8, 8, off["start"]),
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
        *(unitchain.fork_copy(fds, value, ptgid) if "umarks" in fds else [
            x for i in (8, 16) for x in (b.ldx_dw(1, 9, i), b.stx_dw(10, 1, value + i))]),
        "put", *_put(fds["homes"], tgid, value), ("jeq_imm", 0, 0, "out"), *_lost(fds, pid),
        "out", b.mov_imm(0, 0), b.exit_()])


def exec_program(off: dict, fds: dict) -> bytes:
    """sched_process_exec(p, el hilo que era, bprm), en el proceso que acaba de hacerlo: su ejecutable y su cgroup son ya los
    del programa. Con los mapas de unitchain, también lo que ha ejecutado."""
    from arx.modules import kshield
    tgid, old, ptr, birth, key = unitchain.TGID, unitchain.OLD, unitchain.PTR, unitchain.AGE, unitchain.KEY
    chain = "uprogs" in fds

    def follow(reg: int, *fields) -> list:                                    # reg = *(*(reg + campo) + …)
        return [x for f in fields for x in (b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, reg, off[f]),
                                            b.ldx_dw(reg, 10, ptr), ("jeq_imm", reg, 0, "own"))]
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.ldx_dw(6, 1, 16), b.ldx_dw(2, 1, 8), b.stx_w(10, 2, old), b.st_w(10, unitchain.FL, 0),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, tgid),
        *_login(off, 7, ptr, "drop"),
        *_look(fds["homes"], tgid), ("jeq_imm", 0, 0, "out"), b.mov_reg(9, 0),
        b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, 7, off["group_leader"]), b.ldx_dw(4, 10, ptr),
        b.st_dw(10, birth, 0), *kshield._pr(birth, 8, 4, off["start"]),
        b.ldx_dw(1, 9, 0), *kshield._birth_ne(birth, "drop", "x"),
        b.ldx_dw(1, 9, 8), ("jeq_imm", 1, -2, "own"), ("jne_imm", 1, NEW, "chain" if chain else "out"),
        b.mov_reg(8, 7), *follow(8, "mm", "exe_file", "f_inode"),
        b.st_dw(10, key, 0), b.st_dw(10, key + 8, 0), *kshield._pr(key, 8, 8, off["i_ino"]),
        *kshield._pr(key + 12, 4, 8, off["i_gen"]), *follow(8, "i_sb"), *kshield._pr(key + 8, 4, 8, off["s_dev"]),
        *_look(fds["execs"], key), ("jne_imm", 0, 0, "prep"),
        b.st_w(10, key + 12, -1), *_look(fds["execs"], key), ("jeq_imm", 0, 0, "own"),
        "prep", b.st_dw(9, 8, -2), ("ja", "out"),
        "own", b.call(HELPER_CURRENT_CGROUP), b.stx_dw(9, 0, 8), b.st_w(10, unitchain.FL, unitchain.F_FIRST),
        *(["chain", *unitchain.on_exec({**off, **off["chain"]}, fds)] if chain else [("ja", "out")]),
        "drop", *_drop(fds["homes"], tgid),
        "out", b.mov_imm(0, 0), b.exit_()])


def free_program(off: dict, fds: dict) -> bytes:
    """sched_process_free(p): si es el proceso (no uno de sus hilos) y lo apuntado es suyo, fuera."""
    return execscript.free_program(off, {"scripts": fds["homes"]})


def placed(off: dict, fds: dict, at: int, yes: str, no: str, tag: str, kernel: str | None = None,
           start: str = "start_boottime", chain: bool = False, wait: str | None = None, unless: tuple | list = ()) -> list:
    """Desde un programa del LSM: ¿viene quien llama de una unidad que Arx conoce (o es el propio PID 1)? A `yes` o a `no`;
    a `kernel`, si lo lanzó el núcleo. Con `chain`, además todo lo que ha ejecutado su cadena está comprobado, y lo que aún no
    está decidido espera al gate (`wait`: unitchain.cleared). Usa r0-r5 y [r10+at, +16); con `chain`, +24."""
    from arx.modules import kshield
    mine = [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, yes), b.stx_w(10, 0, at + 8),
            b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no),
            b.ldx_dw(1, 0, off["group_leader"]), ("jeq_imm", 1, 0, no), b.ldx_dw(2, 1, off[start]), b.stx_dw(10, 2, at),
            *_look(fds["homes"], at + 8), ("jeq_imm", 0, 0, no),
            b.ldx_dw(1, 0, 0), *kshield._birth_ne(at, no, tag)]
    if chain and "uprogs" in fds:
        return [*mine, b.ldx_dw(1, 0, 8), *[("jeq_imm", 1, n, no) for n in (0, -1, -2, -3)],
                *unitchain.cleared(fds, at, yes, no, tag, wait, unless)]
    return [*mine, b.ldx_dw(1, 0, 16), b.stx_dw(10, 1, at), b.ldx_dw(1, 0, 8),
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
            "uh_state": ("state", 4, 8, unitchain.STATE, 0, b.BPF_MAP_TYPE_ARRAY)}
    LINKS = ("uh_fork", "uh_exec", "uh_free")

    def __init__(self, off: dict, store=None, seed: bool = True, chain: bool = False):
        """`chain`: también lo que ha ejecutado cada uno (unitchain). Pide el LSM bpf."""
        from arx.modules import kshield
        self.off, self.seeded, self.chain, self.pinned = off, 0, chain, False
        if chain:
            self.MAPS, self.LINKS = {**self.MAPS, **unitchain.MAPS}, (*self.LINKS, *unitchain.LINKS)
        try:
            if store is not None:
                let_go(store)                      # a quien esperaba al gate anterior
            self._open(store)
            self.executors()                       # antes de que corra el primer exec
            links: dict = {}
            if chain:
                self._follow(links)
            self._trace(links, [("uh_fork", "sched_process_fork", fork_program(off, self.map_fds)),
                                ("uh_exec", "sched_process_exec", exec_program(off, self.map_fds)),
                                ("uh_free", "sched_process_free", free_program(off, self.map_fds))])
            if not self.reused:
                b.map_update(self.map_fds["state"], struct.pack("<I", SINCE), struct.pack("<Q", kshield.boottime_ns()))
                if seed:
                    self.seeded = self.seed()
            self.pinned = store is not None and self._pin(links)
            if store is not None and not chain:    # lo que dejase un gate que sí lo seguía
                for name in (*unitchain.LINKS, *unitchain.MAPS):
                    store.drop(name)
        except BaseException:
            self.close()
            raise

    def _follow(self, links: dict) -> None:
        """Los programas de unitchain. Van antes que los de aquí: sin nada apuntado, no hacen nada."""
        off, fds = {**self.off, **self.off["chain"]}, self.map_fds
        make = {"uh_first": unitchain.first_program, "uh_map": unitchain.map_program, "uh_open": unitchain.open_program,
                "uh_attr": unitchain.attr_program, "uh_trace": unitchain.trace_program,
                "uh_held": lambda off, fds: unitchain.held_program(off, fds, "bpf"),
                "uh_heldr": lambda off, fds: unitchain.held_program(off, fds, "locked_down")}

        def load(name: str, insns: bytes, variant: bytes = b"") -> int:
            return self._keep(b.prog_load(insns, off["hooks"][unitchain.LSM[name]]["id"], b"arx_" + os.fsencode(name),
                                          variant=variant)[0])
        for name, program in make.items():
            try:
                fd = load(name, program(off, fds))
            except b.BpfError:
                if name != "uh_map":
                    raise
                fd = load(name, unitchain.map_program(off, fds, path=False), b"nopath")   # sin bpf_d_path (Linux < 5.11)
            links[name] = self._keep(b.attach(fd))
        self._trace(links, [("uh_moved", "cgroup_attach_task", unitchain.moved_program(off, fds))])

    def lsm_fds(self) -> dict:
        """Lo que necesita `placed`."""
        return {**{k: self.map_fds[k] for k in ("homes", "units", *(unitchain.FOR_LSM if self.chain else ()))},
                **({"ustate": self.map_fds["state"]} if self.chain else {})}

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

    def known_as(self, cg_id: int) -> tuple[int, int] | None:
        """(hasta, desde) de ese cgroup, si es el de una unidad conocida."""
        raw = self._get("units", struct.pack("<Q", cg_id), UNIT_VALUE)
        return struct.unpack("<QQ", raw) if raw else None

    def used(self) -> set[int]:
        """Los cgroups que aún nombra algún proceso."""
        return {struct.unpack_from("<Q", v, 8)[0] for v in b.map_items(self.map_fds["homes"], 4, VALUE, 65536).values()}

    def of(self, pid: int) -> dict | None:
        """Lo apuntado de ese proceso: {birth, home, launch, node, cur, box, flags}."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.map_fds["homes"], struct.pack("<I", pid), b"\0" * VALUE)
        except OSError:
            return None
        return _told(raw) if raw else None

    def all(self) -> dict[int, dict]:
        """Lo mismo, de todos: {pid: …}."""
        return {struct.unpack("<I", k)[0]: _told(v)
                for k, v in b.map_items(self.map_fds["homes"], 4, VALUE, 65536).items()}

    # ── lo que ejecutan (unitchain) ──
    def _get(self, name: str, key: bytes, size: int) -> bytes | None:
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.map_fds[name], key, b"\0" * size)
        except OSError:
            return None
        return raw[:size] if raw else None

    def node(self, ident: int) -> dict | None:
        raw = self._get("unodes", struct.pack("<Q", ident), unitchain.NODE_VALUE)
        return {**unitchain.node(raw), "at": ident} if raw else None       # un nudo se llama como el instante en que nació

    def nodes(self) -> list[int]:
        """Los nudos sin juzgar, del más viejo al más nuevo."""
        return sorted(struct.unpack("<Q", k)[0] for k in b.map_items(self.map_fds["unodes"], 8, unitchain.NODE_VALUE, 8192))

    def settled(self, ident: int) -> dict | None:
        raw = self._get("usettled", struct.pack("<Q", ident), unitchain.SETTLED_VALUE)
        if not raw:
            return None
        verdict, code = struct.unpack_from("<II", raw, 0)
        return {"ok": verdict == unitchain.OK, "code": code, "skey": raw[unitchain.S_SKEY:unitchain.S_SVER],
                "sver": struct.unpack_from("<Q", raw, unitchain.S_SVER)[0],
                "path": os.fsdecode(raw[unitchain.S_NAME:].split(b"\0", 1)[0])}

    def settle(self, ident: int, ok: bool, code: int = 0, path: str = "", script: tuple[bytes, int] | None = None) -> None:
        """La respuesta de un nudo, para siempre. `script`: (su clave en `progs`, la versión con que se comprobó)."""
        skey, ver = script or (b"\0" * 16, 0)
        name = os.fsencode(path)[:unitchain.SETTLED_VALUE - unitchain.S_NAME - 1]
        value = struct.pack("<II", unitchain.OK if ok else unitchain.BAD, code) + skey + struct.pack("<Q", ver) + name
        b.map_update(self.map_fds["usettled"], struct.pack("<Q", ident), value.ljust(unitchain.SETTLED_VALUE, b"\0"))
        b.map_delete(self.map_fds["unodes"], struct.pack("<Q", ident))

    def forget_nodes(self, idents, settled: bool = False) -> None:
        for i in idents:
            b.map_delete(self.map_fds["usettled" if settled else "unodes"], struct.pack("<Q", i))

    def settled_ids(self) -> set[int]:
        return {struct.unpack("<Q", k)[0] for k in b.map_items(self.map_fds["usettled"], 8, unitchain.SETTLED_VALUE, 32768)}

    def prog(self, key: bytes) -> tuple[int, int] | None:
        """(P_*, versión) de ese fichero en `progs`."""
        raw = self._get("uprogs", key, unitchain.PROG_VALUE)
        return (struct.unpack_from("<I", raw, 0)[0], struct.unpack_from("<Q", raw, 16)[0]) if raw else None

    def watch(self, key: bytes, ct: tuple[int, int], ver: int) -> None:
        """Ese fichero, mientras se comprueba: aún no vale, y si alguien lo abre para escribir se cae de aquí."""
        b.map_update(self.map_fds["uprogs"], key, _prog(0, ct, ver, ""))

    def trust(self, key: bytes, ct: tuple[int, int], ver: int, flags: int, path: str = "") -> bool:
        """Comprobado. False: se cayó mientras tanto."""
        try:
            b.map_update(self.map_fds["uprogs"], key, _prog(unitchain.P_OK | flags, ct, ver, path), EXIST)
        except OSError:
            return False
        return True

    def hold(self, key: bytes, ver: int, flags: int, path: str, seq: int = 0, new: bool = False) -> bool:
        """Apunta un .snap (snapseal), con el número del disco que lo enseña. False: se cayó mientras tanto (sin `new`)."""
        try:
            b.map_update(self.map_fds["uprogs"], key, _prog(flags, (seq, 0), ver, path), 0 if new else EXIST)
        except OSError:
            if new:
                raise
            return False
        return True

    def distrust(self, key: bytes) -> None:
        b.map_delete(self.map_fds["uprogs"], key)

    def progs(self) -> dict[bytes, bytes]:
        return b.map_items(self.map_fds["uprogs"], 16, unitchain.PROG_VALUE, 16384)

    def opened(self, node: int, ino: int, dev: int) -> dict | None:
        """¿Abrió ese fichero, al empezar, el intérprete de ese nudo? Cuál era entonces (unitchain.file_id), y `at`, cuándo."""
        raw = self._get("uopens", struct.pack("<QQII", node, ino, dev, 0), unitchain.OPEN_VALUE)
        if not raw:
            return None
        ns, gen, sec, at = struct.unpack("<IIQQ", raw)
        return {"ino": ino, "dev": dev, "gen": gen, "ct": (sec, ns), "at": at}

    def seen(self, key: bytes) -> int | None:
        """Desde cuándo (ns, monotónico) no se abre ese fichero para escribir. None: no se miraba."""
        raw = self._get("useen", key, 8)
        return struct.unpack("<Q", raw)[0] if raw else None

    def taint(self) -> tuple[int, int]:
        """(cuándo se escribió por última vez en algo comprobado, hasta cuál de esas ha mirado el gate a quién le toca)."""
        last, done = (self._get(n, b"\0" * 4, 8) for n in ("utaint", "uhandled"))
        return struct.unpack("<Q", last or b"\0" * 8)[0], struct.unpack("<Q", done or b"\0" * 8)[0]

    def untaint(self, at: int) -> None:
        """Mirado hasta esa: nadie que siga en marcha lo tenía cargado. La última escritura la pone el núcleo."""
        b.map_update(self.map_fds["uhandled"], b"\0" * 4, struct.pack("<Q", at))

    def rule(self, pid: int, mine: dict, seconds: float, taint: int = 0) -> None:
        """Que no a ese proceso, tal como está (`mine`, de `of`), durante ese tiempo. Un sí no se escribe: lo decide el núcleo."""
        b.map_update(self.map_fds["uruled"], struct.pack("<I", pid),
                     struct.pack("<QQIIQQ", mine["birth"], mine["node"], mine["flags"], 0, taint,
                                 time.monotonic_ns() + int(seconds * 1e9)))

    def unrule(self, every: bool = True) -> None:
        """Fuera los noes: todos (algo cambió) o los que ya no valen."""
        now = time.monotonic_ns()
        for k, v in b.map_items(self.map_fds["uruled"], 4, unitchain.RULED_VALUE, 4096).items():
            if every or struct.unpack_from("<Q", v, unitchain.R_NO)[0] <= now:
                b.map_delete(self.map_fds["uruled"], k)

    def mark(self, pid: int, birth: int) -> None:
        """Ese proceso tiene cargado algo que se escribió después: ni él ni lo que salga de él vale ya."""
        b.map_update(self.map_fds["umarks"], struct.pack("<I", pid), struct.pack("<Q", birth))

    def marks(self) -> dict[int, int]:
        return {struct.unpack("<I", k)[0]: struct.unpack("<Q", v[:8])[0]
                for k, v in b.map_items(self.map_fds["umarks"], 4, 8, 4096).items()}

    def unmark(self, pid: int) -> None:
        b.map_delete(self.map_fds["umarks"], struct.pack("<I", pid))

    def nowait(self, cg_ids: set[int]) -> None:
        """Las unidades que no esperan nunca: el gate las necesita para contestar."""
        have = {struct.unpack("<Q", k)[0] for k in b.map_items(self.map_fds["unowait"], 8, 4, 256)}
        for i in have - cg_ids:
            b.map_delete(self.map_fds["unowait"], struct.pack("<Q", i))
        for i in sorted(cg_ids - have)[:256]:
            b.map_update(self.map_fds["unowait"], struct.pack("<Q", i), struct.pack("<I", 1))

    def asks(self) -> dict[int, tuple[int, int]]:
        """Los hilos que esperan: {hilo: (proceso, su nacimiento)}."""
        return _asks(self.map_fds["uasks"])

    def answered(self, tid: int) -> None:
        b.map_delete(self.map_fds["uasks"], struct.pack("<I", tid))

    def alive(self, seconds: float) -> None:
        """Hasta cuándo puede el núcleo dejar a alguien esperando al gate. 0, o sin clavar (nadie lo soltaría si el gate se
        cae): no espera nadie."""
        till = time.monotonic_ns() + int(seconds * 1e9) if seconds and self.pinned else 0
        b.map_update(self.map_fds["state"], struct.pack("<I", unitchain.ALIVE), struct.pack("<Q", till))

    def skipped(self) -> int:
        """Los nudos que no se dijeron, por ir demasiados en un segundo."""
        return self._state(unitchain.SKIPPED)

    # ── lo que ya corría ──
    def seed(self, proc: str = "/proc") -> int:
        """Los servicios que ya corrían: cada proceso, con el cgroup del que lanzó el PID 1 (el primero de su cadena). Dos
        pasadas: lo que nació de uno sin apuntar mientras se miraba sale en la segunda. Devuelve cuántos."""
        from arx.modules import kshield
        done: set[int] = set()
        for _ in range(2):
            seen = {pid: got for pid in _pids(proc) if (got := _look_at(proc, pid)) is not None}
            for pid, (_pp, ticks, cg, login) in seen.items():
                home = None if login or pid in done or len(done) >= SEEDS else _home(pid, seen)
                if home is None:
                    continue
                box = _box(cg, home[1]) if self.chain else 0
                try:
                    b._elem(b.BPF_MAP_UPDATE_ELEM, self.map_fds["homes"], struct.pack("<I", pid),
                            struct.pack("<QQQQQQQQQIIQQ", kshield.TICKS | ticks, home[0], 0, box, 0, box, 0, 0, 0,
                                        unitchain.H_INIT if box else 0, 0, 0, 0), execscript.NOEXIST)
                    done.add(pid)
                except OSError:
                    continue                       # lo apuntó ya el núcleo
        return len(done)


def _told(raw: bytes) -> dict:
    return {**dict(zip(("birth", "home", "launch", "node", "cur", "box"), struct.unpack_from("<QQQQQQ", raw, 0))),
            "skey": raw[unitchain.SKEY:unitchain.SVER], "sver": struct.unpack_from("<Q", raw, unitchain.SVER)[0],
            "exe": raw[unitchain.XKEY:unitchain.VALUE],
            "flags": struct.unpack_from("<I", raw, unitchain.FLAGS)[0]}


def _prog(flags: int, ct: tuple[int, int], ver: int, path: str) -> bytes:
    name = os.fsencode(path)[:unitchain.PROG_VALUE - unitchain.P_NAME - 1]
    return (struct.pack("<IIQQ", flags, ct[1], ct[0], ver) + name).ljust(unitchain.PROG_VALUE, b"\0")


def _asks(fd: int) -> dict[int, tuple[int, int]]:
    return {struct.unpack("<I", k)[0]: struct.unpack("<QI", v[:12])[::-1]
            for k, v in b.map_items(fd, 4, unitchain.ASK_VALUE, unitchain.ASKS).items()}


def resume(pid: int) -> None:
    """Sigue, si estaba detenido."""
    try:
        fd = os.pidfd_open(pid)
    except OSError:                                # ya terminó
        return
    try:
        signal.pidfd_send_signal(fd, signal.SIGCONT)
    except OSError:
        pass
    finally:
        os.close(fd)


def let_go(store=None, late: bool = False) -> int:
    """Sin gate: quien esperaba su respuesta sigue, y su llamada, al repetirse, recibe que no (unitchain.held_program, que
    sigue clavado). Lo hacen el gate que lo releva, el guardián si no vuelve, arx-revive y la desinstalación. Con `late`, solo
    si hubo un gate y ya pasó el plazo en que tenía que haber dicho algo. Devuelve a cuántos."""
    from arx.modules import kshield
    store = store or kshield.PinStore(create=False)
    state, asks = (store.get(n) for n in ("uh_state", "uh_asks"))
    try:
        if state is None or asks is None or not kshield._map_spec_ok(
                asks, b.BPF_MAP_TYPE_HASH, 4, unitchain.ASK_VALUE, unitchain.ASKS, 0):
            return 0
        if late:
            until = struct.unpack("<Q", b.map_items(state, 4, 8, 64).get(struct.pack("<I", unitchain.ALIVE)) or b"\0" * 8)[0]
            if not until or until > time.monotonic_ns():
                return 0
        b.map_update(state, struct.pack("<I", unitchain.ALIVE), b"\0" * 8)
        pids = {pid for pid, _birth in _asks(asks).values()}
        for pid in pids:
            resume(pid)
        return len(pids)
    except OSError:
        return 0
    finally:
        for fd in (state, asks):
            if fd is not None:
                os.close(fd)


def _box(cg: str, home: str) -> int:
    """El id del cgroup de ese proceso si está fuera del de su unidad (un contenedor); 0 si está dentro."""
    return 0 if cg == home or cg.startswith(home.rstrip("/") + "/") else b.cgroup_id(cg) or 0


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


def _home(pid: int, seen: dict) -> tuple[int, str] | None:
    """El cgroup (su id y su ruta) de quien el PID 1 lanzó en su cadena; None si es un hilo del núcleo, si por medio hay un inicio de
    sesión, o si no se sabe."""
    for _ in range(64):
        got = seen.get(pid)
        if got is None or got[3]:
            return None
        if got[0] == 1:
            cg = 0 if got[2].startswith("/user.slice") else b.cgroup_id(got[2])
            return (cg, got[2]) if cg else None
        pid = got[0]
    return None

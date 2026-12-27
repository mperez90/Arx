"""Arx · execscript: qué guion corre cada proceso, dicho por el núcleo en el exec (0.1.2).

Un guion con su primera línea `#!` se ejecuta en dos pasos: el núcleo abre primero el guion y después el intérprete que
ahí se nombra. En el primero se apunta qué fichero es (inodo, dispositivo, ctime y generación), y cuando el exec acaba
queda junto al proceso y lo heredan los que nazcan de él sin hacer otro exec. La línea de órdenes, que cada proceso puede
escribir como quiera, no interviene.

  · bprm_check_security: el primer paso (`filename` e `interp` son todavía el mismo). Si el intérprete es otro guion, se
    dice (CHAIN). Un exec que no es de un guion, hecho por un proceso que sí lo es, dice cuál lo hizo (VIA): el
    `exec python3 …` de una shell, la orden que lanza un guion que ya terminó, y lo que hay tras un `#!/usr/bin/env`;
  · sched_process_exec: el exec se completó: lo apuntado pasa a ser de ese proceso, o se quita lo que tuviera;
  · sched_process_fork: el hijo corre lo mismo que su padre;
  · sched_process_free: el proceso ya no existe.

Lo que no pasa por ahí no tiene guion atestiguado: `python3 /ruta`, `java -jar`, o un proceso de antes. Los guiones que ya
corrían al empezar se apuntan una vez desde /proc (SEED): dicen que ya corrían, no cuáles son. Los mapas y los programas quedan clavados en bpffs junto a los del linaje:
un gate nuevo sigue donde lo dejó el anterior.
"""
from __future__ import annotations

import os
import struct
import time

from arx.modules import bpflsm as b

CHAIN, SEED, VIA = 1, 2, 4         # flags de lo apuntado
KEY = 32                           # inodo (8), dispositivo (4), ctime (ns 4, s 8), generación (4) y 4 a cero
VALUE = 48                         # nacimiento del proceso (8), KEY con los flags al final, y cuándo fue el exec (ktime)
TOLD = VALUE - 8                   # lo que se copia de ahí a un aviso: todo menos el nacimiento
NAME = 224
SINCE, LOST = 0, 1                 # casillas de `state`
LINKS = ("scr_check", "scr_fork", "scr_exec", "scr_free")
LRU_HASH, HELPER_MAP_DELETE, HELPER_READ_STR, NOEXIST = 9, 3, 115, 1
MARK = 0x2123                      # «#!»
SEEDS = 4096


def offsets(btf: b.BTF) -> dict | None:
    from arx.modules import kshield
    m = btf.member
    out = {"check": btf.find(btf.KIND_FUNC, "bpf_lsm_bprm_check_security"), "file": m("linux_binprm", "file"),
           "filename": m("linux_binprm", "filename"), "interp": m("linux_binprm", "interp"),
           "buf": m("linux_binprm", "buf"), "f_inode": m("file", "f_inode"), "i_ino": m("inode", "i_ino"),
           "i_sb": m("inode", "i_sb"), "i_gen": m("inode", "i_generation"), "s_dev": m("super_block", "s_dev"),
           "pid": m("task_struct", "pid"), "tgid": m("task_struct", "tgid"),
           "group_leader": m("task_struct", "group_leader"),
           "start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"), **kshield._ctime(btf)}
    return None if any(v is None for v in out.values()) else out


def _look(fd: int, slot: int) -> list:
    return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, slot), b.call(b.HELPER_MAP_LOOKUP)]


def _put(fd: int, key: int, value: int) -> list:
    return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, key), b.mov_reg(3, 10), b.add_imm(3, value),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]


def _drop(fd: int, key: int) -> list:
    return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, key), b.call(HELPER_MAP_DELETE)]


def _lost(fds: dict, slot: int) -> list:
    """No cupo: se cuenta. El proceso queda sin guion atestiguado."""
    return [b.st_w(10, slot, LOST), *_look(fds["state"], slot), ("jeq_imm", 0, 0, "out"), b.mov_imm(1, 1),
            b.atomic_add_dw(0, 1, 0)]


def check_program(off: dict, fds: dict) -> bytes:
    """bprm_check_security(bprm): apunta el guion en `pending`, por hilo, y su ruta en `names`, por fichero. Siempre 0."""
    from arx.modules import kshield
    tid, tgid, key, birth, name = -4, -8, -40, -48, -48 - NAME
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.call(b.HELPER_PID_TGID), b.stx_w(10, 0, tid),
        b.ldx_w(6, 7, off["buf"]), b.and_imm(6, 0xFFFF),
        b.ldx_dw(1, 7, off["filename"]), b.ldx_dw(2, 7, off["interp"]), ("jne_reg", 1, 2, "again"),
        ("jne_imm", 6, MARK, "none"),
        b.ldx_dw(8, 7, off["file"]), ("jeq_imm", 8, 0, "none"), b.ldx_dw(8, 8, off["f_inode"]), ("jeq_imm", 8, 0, "none"),
        *kshield.inode_key(off, 8, key, "none"), b.ldx_w(2, 8, off["i_gen"]), b.stx_w(10, 2, key + 24),
        b.st_w(10, key + 28, 0), *_put(fds["pending"], tid, key),
        *[b.st_dw(10, i, 0) for i in range(name, name + NAME, 8)],
        b.ldx_dw(3, 7, off["filename"]), b.mov_reg(1, 10), b.add_imm(1, name), b.mov_imm(2, NAME),
        b.call(HELPER_READ_STR), *_put(fds["names"], key, name), ("ja", "out"),
        "again", ("jne_imm", 6, MARK, "out"), *_look(fds["pending"], tid), ("jeq_imm", 0, 0, "out"),
        b.st_w(0, 28, CHAIN), ("ja", "out"),
        "none",                            # quién hace este exec: el guion que corre, si no es a su vez lo que lanzó otro
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, tgid), b.st_dw(10, birth, 0),
        b.call(b.HELPER_CURRENT_TASK_BTF), b.ldx_dw(1, 0, off["group_leader"]), ("jeq_imm", 1, 0, "drop"),
        b.ldx_dw(2, 1, off["start"]), b.stx_dw(10, 2, birth), *_look(fds["scripts"], tgid), ("jeq_imm", 0, 0, "drop"),
        b.ldx_dw(1, 0, 0), *kshield._birth_ne(birth, "drop", "v"),
        b.ldx_w(3, 0, 8 + 28), ("jset_imm", 3, VIA, "drop"),
        *[x for i in range(0, KEY, 8) for x in (b.ldx_dw(1, 0, 8 + i), b.stx_dw(10, 1, key + i))],
        b.add_imm(3, VIA), b.stx_w(10, 3, key + 28), *_put(fds["pending"], tid, key), ("ja", "out"),
        "drop", *_drop(fds["pending"], tid),
        "out", b.mov_imm(0, 0), b.exit_()])


def exec_program(off: dict, fds: dict) -> bytes:
    """sched_process_exec(p, el pid que tenía ese hilo, bprm), en el proceso que acaba de hacerlo."""
    from arx.modules import kshield
    old, tgid, ptr, value = -4, -8, -16, -16 - VALUE
    return b.assemble([
        b.ldx_dw(2, 1, 8), b.stx_w(10, 2, old), b.ldx_dw(7, 1, 0),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, tgid),
        *_look(fds["pending"], old), ("jeq_imm", 0, 0, "bare"),
        *[x for i in range(0, KEY, 8) for x in (b.ldx_dw(1, 0, i), b.stx_dw(10, 1, value + 8 + i))],
        b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, 7, off["group_leader"]), b.ldx_dw(4, 10, ptr),
        b.st_dw(10, value, 0), *kshield._pr(value, 8, 4, off["start"]),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, value + 8 + KEY),
        *_put(fds["scripts"], tgid, value), b.mov_reg(8, 0), *_drop(fds["pending"], old), ("jeq_imm", 8, 0, "out"),
        *_drop(fds["scripts"], tgid), *_lost(fds, old), ("ja", "out"),
        "bare", *_drop(fds["scripts"], tgid),
        "out", b.mov_imm(0, 0), b.exit_()])


def fork_program(off: dict, fds: dict) -> bytes:
    """sched_process_fork(padre, hijo), antes de que el hijo corra. Los hilos no cuentan."""
    from arx.modules import kshield
    pid, tgid, ptgid, ptr, birth, value = -4, -8, -12, -24, -32, -32 - VALUE
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.ldx_dw(8, 1, 8), b.st_w(10, pid, 0), b.st_w(10, tgid, 0), b.st_w(10, ptgid, 0),
        *kshield._pr(pid, 4, 8, off["pid"]), *kshield._pr(tgid, 4, 8, off["tgid"]),
        b.ldx_w(1, 10, pid), b.ldx_w(2, 10, tgid), ("jne_reg", 1, 2, "out"), *kshield._pr(ptgid, 4, 7, off["tgid"]),
        *_look(fds["scripts"], ptgid), ("jeq_imm", 0, 0, "out"), b.mov_reg(9, 0),
        b.st_dw(10, ptr, 0), *kshield._pr(ptr, 8, 7, off["group_leader"]), b.ldx_dw(4, 10, ptr),
        b.st_dw(10, birth, 0), *kshield._pr(birth, 8, 4, off["start"]),
        b.ldx_dw(1, 9, 0), *kshield._birth_ne(birth, "out", "f"),       # lo apuntado es de otro, que ya terminó
        *[x for i in range(8, VALUE, 8) for x in (b.ldx_dw(1, 9, i), b.stx_dw(10, 1, value + i))],
        b.st_dw(10, value, 0), *kshield._pr(value, 8, 8, off["start"]),
        *_put(fds["scripts"], tgid, value), ("jeq_imm", 0, 0, "out"), *_lost(fds, pid),
        "out", b.mov_imm(0, 0), b.exit_()])


def free_program(off: dict, fds: dict) -> bytes:
    """sched_process_free(p): si es el proceso (no uno de sus hilos) y lo apuntado es suyo, fuera."""
    from arx.modules import kshield
    pid, tgid, birth = -4, -8, -16
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.st_w(10, pid, 0), b.st_w(10, tgid, 0),
        *kshield._pr(pid, 4, 7, off["pid"]), *kshield._pr(tgid, 4, 7, off["tgid"]),
        b.ldx_w(1, 10, pid), b.ldx_w(2, 10, tgid), ("jne_reg", 1, 2, "out"),
        b.st_dw(10, birth, 0), *kshield._pr(birth, 8, 7, off["start"]),
        *_look(fds["scripts"], tgid), ("jeq_imm", 0, 0, "out"),
        b.ldx_dw(1, 0, 0), *kshield._birth_ne(birth, "out", "r"), *_drop(fds["scripts"], tgid),
        "out", b.mov_imm(0, 0), b.exit_()])


def copy_told(off: dict, scripts_fd: int, task_reg: int, slot: int, tmp: int, tag: str) -> list:
    """Para el programa que apunta quién abre: [slot, slot + TOLD) = lo apuntado del proceso de esa tarea, si es suyo. Usa
    r0-r2 y 16 bytes en `tmp`."""
    from arx.modules import kshield
    return [b.ldx_dw(1, task_reg, off["group_leader"]), ("jeq_imm", 1, 0, f"{tag}_no"),
            b.ldx_dw(2, 1, off["start"]), b.stx_dw(10, 2, tmp), b.ldx_w(2, 1, off["tgid"]), b.stx_dw(10, 2, tmp + 8),
            *_look(scripts_fd, tmp + 8), ("jeq_imm", 0, 0, f"{tag}_no"),
            b.ldx_dw(1, 0, 0), *kshield._birth_ne(tmp, f"{tag}_no", tag),
            *[x for i in range(0, TOLD, 8) for x in (b.ldx_dw(1, 0, 8 + i), b.stx_dw(10, 1, slot + i))],
            f"{tag}_no"]


def told(raw: bytes) -> dict | None:
    """Lo apuntado de un proceso: {key (la de kshield.exe_key), gen, flags, at (ktime)}; None si nada."""
    if not any(raw):
        return None
    gen, flags, at = struct.unpack_from("<IIQ", raw, 24)
    return {"key": raw[:24], "gen": gen, "flags": flags, "at": at}


class Kept:
    """Unos mapas, sus programas y sus enlaces, clavados en `store` (kshield.PinStore) si lo hay: el gate siguiente sigue
    con los mismos si ninguno se soltó."""

    MAPS: dict = {}            # nombre con que se clava → (atajo en `map_fds`, clave, valor, entradas, flags, tipo)
    LINKS: tuple = ()

    def _open(self, store) -> None:
        self.store, self.map_fds = store, {}
        self.fds: list[int] = []
        self.reused = store is not None and all(store.exists(n) for n in self.LINKS) and self._reuse()
        if not self.reused:
            for name, (short, k, v, n, flags, kind) in self.MAPS.items():
                self.map_fds[short] = self._keep(b.map_create(k, v, n, f"arx_{name}".encode(), kind, flags=flags))

    def _keep(self, fd: int) -> int:
        self.fds.append(fd)
        return fd

    def _reuse(self) -> bool:
        """Los mapas del gate anterior, si están todos y son como los de ahora."""
        from arx.modules import kshield
        got = {}
        for name, (short, k, v, n, flags, kind) in self.MAPS.items():
            fd = self.store.get(name)
            if fd is None:
                break
            got[short] = fd
            if not kshield._map_spec_ok(fd, kind, k, v, n, flags):
                break
        else:
            self.map_fds = {short: self._keep(fd) for short, fd in got.items()}
            return True
        for fd in got.values():
            os.close(fd)
        return False

    def _trace(self, links: dict, programs) -> None:
        """Carga y engancha cada (nombre, tracepoint, instrucciones), y apunta su enlace."""
        from arx.modules import kshield
        for name, tp, insns in programs:
            links[name] = self._keep(kshield._raw_attach(self._keep(kshield._raw_load(insns, f"arx_{name}".encode())), tp))

    def _pin(self, links: dict) -> bool:
        ok = True
        if not self.reused:
            for name, (short, *_spec) in self.MAPS.items():
                ok = self.store.pin(self.map_fds[short], name) and ok
        for name, fd in links.items():
            ok = self.store.pin(fd, name) and ok
        return ok

    def _state(self, slot: int) -> int:
        raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.map_fds["state"], struct.pack("<I", slot), b"\0" * 8)
        return struct.unpack("<Q", raw[:8])[0] if raw else 0

    def since(self) -> int:
        """Desde cuándo se apunta sin interrupción (ns desde el arranque)."""
        return self._state(SINCE)

    def lost(self) -> int:
        return self._state(LOST)

    def close(self) -> None:
        fds, self.fds, self.map_fds = self.fds, [], {}
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass


class Scripts(Kept):
    """Qué guion corre cada proceso. Construirlo puede lanzar BpfError: este núcleo no lo acepta."""

    LINKS = LINKS

    MAPS = {"scr_scripts": ("scripts", 4, VALUE, 65536, 1, b.BPF_MAP_TYPE_HASH),      # 1: BPF_F_NO_PREALLOC
            "scr_pending": ("pending", 4, KEY, 4096, 0, LRU_HASH),
            "scr_names": ("names", KEY, NAME, 2048, 0, LRU_HASH),
            "scr_state": ("state", 4, 8, 2, 0, b.BPF_MAP_TYPE_ARRAY)}

    def __init__(self, off: dict, store=None, seed: bool = True):
        from arx.modules import kshield
        self.off, self.seeded = off, 0
        try:
            self._open(store)
            links = {"scr_check": self._keep(b.attach(self._keep(b.prog_load(
                check_program(off, self.map_fds), off["check"], b"arx_scr_check")[0])))}
            self._trace(links, [("scr_fork", "sched_process_fork", fork_program(off, self.map_fds)),
                                ("scr_exec", "sched_process_exec", exec_program(off, self.map_fds)),
                                ("scr_free", "sched_process_free", free_program(off, self.map_fds))])
            if not self.reused:
                b.map_update(self.map_fds["state"], struct.pack("<I", SINCE), struct.pack("<Q", kshield.boottime_ns()))
                if seed:
                    self.seeded = self.seed()
            self.pinned = store is not None and self._pin(links)
        except BaseException:
            self.close()
            raise

    def name(self, told_: dict) -> str | None:
        """La ruta con la que se ejecutó ese guion la última vez, tal como se escribió."""
        key = told_["key"] + struct.pack("<II", told_["gen"], 0)
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.map_fds["names"], key, b"\0" * NAME)
        except OSError:
            return None                    # la desalojaron otras
        return os.fsdecode(raw.split(b"\0", 1)[0]) or None if raw else None

    def seed(self, proc: str = "/proc") -> int:
        """Los guiones que ya corrían, por su línea de órdenes de ahora (la que deja el núcleo al ejecutar uno: su intérprete
        como lo dice su primera línea, y su ruta): una vez, al empezar. Devuelve cuántos."""
        from arx.modules import kshield, secretreads
        n = 0
        for pid in sorted(int(p) for p in os.listdir(proc) if p.isdigit()):
            image, ticks = secretreads._image(pid), kshield.proc_ticks(pid)
            line = secretreads._line(pid, image) if image else None
            script = secretreads.parse(*line).get("script") if line and ticks is not None else None
            if script and line[1][0] not in called_by(script):
                continue
            key = kshield.exe_key_of(script) if script else None
            if key is None or n >= SEEDS:
                continue
            value = struct.pack("<Q", kshield.TICKS | ticks) + key + struct.pack("<IIQ", generation(script), SEED,
                                                                                time.monotonic_ns())
            at = struct.pack("<I", pid)
            try:
                b._elem(b.BPF_MAP_UPDATE_ELEM, self.map_fds["scripts"], at, value, NOEXIST)
            except OSError:
                continue                       # lo apuntó ya el núcleo
            if secretreads._image(pid) != image:   # hizo otro exec mientras se miraba
                b.map_delete(self.map_fds["scripts"], at)
                continue
            n += 1
        return n


def generation(path: str) -> int:
    """La generación del inodo de ese fichero; 0 si su sistema de ficheros no la dice."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(path, os.O_RDONLY)
    if fd is None:
        return 0
    try:
        return b.file_generation(fd)
    finally:
        os.close(fd)


def is_it(path: str, told_: dict) -> bool:
    """¿Lo que hay en esa ruta es el fichero que el núcleo apuntó, sin cambios desde entonces? (`told`)"""
    from arx.modules import kshield
    gen = generation(path)
    return kshield.exe_key_of(path) == told_["key"] and (not gen or not told_["gen"] or gen == told_["gen"])


def shebang(path: str) -> list[str]:
    """[intérprete, su argumento] de la primera línea de un guion, como la parte el núcleo; [] si no tiene."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(path, os.O_RDONLY)
    if fd is None:
        return []
    try:
        head = os.read(fd, 256)
    except OSError:
        return []
    finally:
        os.close(fd)
    if not head.startswith(b"#!"):
        return []
    return [os.fsdecode(x) for x in head[2:].split(b"\n", 1)[0].strip(b" \t").split(None, 1)]


def called_by(path: str) -> set[str]:
    """Cómo se llama a sí mismo (argv[0]) el intérprete de ese guion cuando el núcleo lo ejecuta."""
    head = shebang(path)
    if len(head) == 2 and os.path.basename(head[0]) == "env":
        return set(head[1].split())        # env busca el que se le dice
    return set(head[:1])

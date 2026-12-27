"""Arx · landtrace — qué niega Landlock a un servicio mientras arranca, contado por los propios ganchos de Landlock.

El registro de Landlock en la auditoría es de Linux 6.15 (ABI 7). En los de antes, durante el arranque de prueba de una
unidad (landlock._trial), un programa fexit en cada gancho de Landlock apunta lo que ese gancho negó: su respuesta, la
ruta (los nombres desde el fichero hasta la raíz de su disco) o el puerto, y el proceso con su ejecutable. Es la respuesta
de Landlock en persona: ni el permiso normal ni otro módulo de seguridad pasan por ahí. No hace falta la auditoría del
núcleo, y no cambia nada de lo que se decide.

Solo se apunta lo de los hijos directos de systemd en el grupo (cgroup) de esa unidad: lo mira el programa. De esos, fuera
del núcleo, el proceso principal o quien ejecute el programa de la unidad o su lanzador (`exes`). Lo negado a lo que ellos
lanzaron se cuenta, sin su registro, entre lo que no cupo: la prueba no dice entonces que no se negara nada.

Un gancho de Landlock puede estar en el núcleo y no en su BTF, que deja fuera funciones según cómo las dejó el compilador.
Ese se mira en dos pasos: un kretprobe en él apunta lo que respondió a ese hilo, y el fexit va en la función que llama a
los ganchos (security_<gancho>), que tiene los mismos parámetros y recoge lo apuntado. Una respuesta de esa función sin la
de Landlock cuenta como perdida.

Se enganchan todos los ganchos que este núcleo tenga o ninguno: así «Landlock no negó nada» es una medida."""
from __future__ import annotations

import functools
import os
import platform
import struct
import sys

from arx.modules import bpflsm as b
from arx.modules.kguard import kernel_dev, sb_dev
from arx.textio import textlines

DEPTH, NAME = 32, 256                       # niveles de una ruta y lo que ocupa cada nombre (NAME_MAX y su cero)
HEAD = 64                                   # cabecera de cada registro; detrás, los nombres
RECORDS, SEEN_MAX = 64, 1024
GROUP = 112                                 # lo que se compara del nombre del grupo (con su cero); más largo, no se mide
KNOWN_ABI = 6                               # con una ABI mayor puede haber ganchos que no están en HOOKS
FMODE_READ, FMODE_WRITE, F_EXEC = 1, 2, 0x20            # file->f_mode, y __FMODE_EXEC en file->f_flags
SOCK_DGRAM = 2
AF_INET, AF_INET6 = 2, 10
BPF_FETCH_ADD = 0x01
# gancho → qué hace quien lo provoca, y de qué parámetros sale lo negado: (nombre, cómo se llega a su dentry)
HOOKS = {
    "file_open": ("open", (("file", "file"),)),
    "file_truncate": ("write", (("file", "file"),)),
    "file_ioctl": ("write", (("file", "file"),)),
    "file_ioctl_compat": ("write", (("file", "file"),)),
    "path_truncate": ("write", (("path", "path"),)),
    "path_mkdir": ("create", (("dentry", "dentry"),)),
    "path_mknod": ("create", (("dentry", "dentry"),)),
    "path_symlink": ("create", (("dentry", "dentry"),)),
    "path_unlink": ("create", (("dentry", "dentry"),)),
    "path_rmdir": ("create", (("dentry", "dentry"),)),
    "path_link": ("create", (("old_dentry", "dentry"), ("new_dentry", "dentry"))),
    "path_rename": ("create", (("old_dentry", "dentry"), ("new_dentry", "dentry"))),
    "sb_mount": ("other", (("path", "path"),)),
    "move_mount": ("other", (("to_path", "path"),)),
    "sb_pivotroot": ("other", (("new_path", "path"),)),
    "sb_umount": ("other", (("mnt", "mnt"),)),
    "sb_remount": ("other", (("sb", "sb"),)),
    "socket_bind": ("bind", (("address", "address"),)),
    "socket_connect": ("connect", (("address", "address"),)),
    "ptrace_access_check": ("other", ()),
    "ptrace_traceme": ("other", ()),
    "unix_stream_connect": ("other", ()),
    "unix_may_send": ("other", ()),
    "task_kill": ("other", ()),
}
NAMES = list(HOOKS)
FIELDS = {
    "tgid": ("task_struct", "tgid"), "real_parent": ("task_struct", "real_parent"), "mm": ("task_struct", "mm"),
    "cgroups": ("task_struct", "cgroups"), "dfl_cgrp": ("css_set", "dfl_cgrp"), "kn": ("cgroup", "kn"),
    "kn_name": ("kernfs_node", "name"), "exe_file": ("mm_struct", "exe_file"), "f_inode": ("file", "f_inode"),
    "f_mode": ("file", "f_mode"), "f_flags": ("file", "f_flags"), "f_path": ("file", "f_path"),
    "p_dentry": ("path", "dentry"), "d_parent": ("dentry", "d_parent"), "d_inode": ("dentry", "d_inode"),
    "d_sb": ("dentry", "d_sb"), "d_name": ("dentry", "d_name"), "q_name": ("qstr", "name"), "i_ino": ("inode", "i_ino"),
    "i_sb": ("inode", "i_sb"), "s_dev": ("super_block", "s_dev"), "s_root": ("super_block", "s_root"),
    "mnt_root": ("vfsmount", "mnt_root"), "sock_type": ("socket", "type"),
}
# cabecera: tgid, gancho y parámetro, respuesta, modo; inodo y disco del ejecutable; disco e inodo de lo negado; cuántos
# nombres; si llegan a la raíz; familia y puerto; opciones de la apertura; si está completo
HEADER = struct.Struct("<IIiIQIIQIIIII")
# pila de los programas
KEY, PEER, STR = -16, -24, -24 - GROUP - 16       # (tgid, gancho, qué) · dirección o tipo de un socket · nombre del grupo
MARK, ANSWER = STR - 16, STR - 24                 # (hilo, gancho) · lo que respondió Landlock, o UNSEEN
UNSEEN = 1                                        # ninguna respuesta de un gancho es positiva
PT_RETURN = {"x86_64": 80, "aarch64": 0}          # lo que devuelve una función, en pt_regs


def offsets(btf: b.BTF) -> dict | None:
    out = {k: btf.member(*v) for k, v in FIELDS.items()}
    return None if any(v is None for v in out.values()) else out


@functools.lru_cache(maxsize=1)
def _symbols(path: str = "/proc/kallsyms") -> frozenset[str]:
    """De HOOKS, los que este núcleo tiene, estén o no en su BTF."""
    want, out = {"hook_" + name for name in HOOKS}, set()
    with open(path, encoding="ascii", errors="replace", newline="\n") as f:
        for line in f:
            parts = line.split(None, 3)
            if len(parts) > 2 and parts[2] in want:
                out.add(parts[2][len("hook_"):])
    return frozenset(out)


def targets(btf: b.BTF, symbols=None) -> dict[str, tuple[int, list[str], bool]]:
    """{gancho: (id de la función donde va el fexit, sus parámetros, si es la que llama al gancho)} de los que tiene este
    núcleo. ValueError si de uno no se puede leer lo que hace falta."""
    from arx.modules import kbrake
    out = {}
    have = {name: btf.find(btf.KIND_FUNC, "hook_" + name) for name in HOOKS}
    if None in have.values() and symbols is None:
        symbols = _symbols()
    for name, (_op, what) in HOOKS.items():
        func, tid = "hook_" + name, have[name]
        if tid is None:
            if name not in symbols:
                continue
            func = "security_" + name
            tid = btf.find(btf.KIND_FUNC, func)
        params = (tid is not None and kbrake.func_params(btf, func)) or []
        if tid is None or not params or any(p not in params for p, _how in what):
            raise ValueError(f"{func}: {params}")
        out[name] = (tid, params, func.startswith("security_"))
    return out


def _whose(off: dict, parent: int, group: bytes | None, ctl_fd: int, asked: list) -> list:
    """r7 = la tarea; a «out» si no es hija directa de `parent` en el grupo que se llama `group`. De otra de ese grupo, lo
    negado (`asked`) se cuenta en LOST."""
    from arx.modules import kshield
    out = [b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(7, 0),
           b.ldx_dw(1, 7, off["real_parent"]), ("jeq_imm", 1, 0, "out"),
           b.ldx_w(1, 1, off["tgid"])]
    if group is None:
        return [*out, ("jne32_imm", 1, parent, "out")]
    out += [b.mov_imm(9, 1), ("jeq32_imm", 1, parent, "direct"), b.mov_imm(9, 0), *asked, "direct"]
    text = group.ljust((len(group) // 8 + 1) * 8 + 8, b"\0")    # sitio de sobra: uno más largo no pasa por este
    out += [b.st_dw(10, STR + i, 0) for i in range(0, len(text), 8)]
    out += [b.ldx_dw(1, 7, off["cgroups"]), ("jeq_imm", 1, 0, "out"),
            b.ldx_dw(1, 1, off["dfl_cgrp"]), ("jeq_imm", 1, 0, "out"),
            b.ldx_dw(8, 1, off["kn"]), ("jeq_imm", 8, 0, "out"),
            *kshield._pr(PEER, 8, 8, off["kn_name"]), ("jne_imm", 0, 0, "out"),
            b.mov_reg(1, 10), b.add_imm(1, STR), b.mov_imm(2, len(text)), b.ldx_dw(3, 10, PEER),
            b.call(b.HELPER_PROBE_READ_KERNEL_STR), ("jne_imm", 0, len(group) + 1, "out")]
    for i in range(0, len(text), 8):
        out += [b.ldx_dw(1, 10, STR + i), b.ld_imm64(2, struct.unpack_from("<Q", text, i)[0]), ("jne_reg", 1, 2, "out")]
    return [*out, ("jne_imm", 9, 0, "whose"), *_count(ctl_fd, LOST, "other"), ("ja", "out"), "whose"]


def _count(ctl_fd: int, slot: int, tag: str) -> list:
    """ctl[slot] += 1."""
    return [b.st_w(10, PEER, slot), b.ld_map_fd(1, ctl_fd), b.mov_reg(2, 10), b.add_imm(2, PEER),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, tag), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), tag]


NEXT, LOST, WATCHED = 0, 1, 2                # las cuentas de ctl


def _mark(name: str) -> list:
    """La clave de lo que respondió ese gancho a este hilo."""
    return [b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, MARK), b.st_dw(10, MARK + 8, NAMES.index(name))]


def answer_program(name: str, answers_fd: int, at: int) -> bytes:
    """El kretprobe de hook_<name>: apunta lo que respondió (`at`: dónde está en pt_regs)."""
    return b.assemble([b.mov_reg(6, 1), *_mark(name), b.ldx_dw(1, 6, at), b.stx_dw(10, 1, ANSWER),
                       b.ld_map_fd(1, answers_fd), b.mov_reg(2, 10), b.add_imm(2, MARK), b.mov_reg(3, 10), b.add_imm(3, ANSWER),
                       b.mov_imm(4, 0), b.call(b.HELPER_MAP_UPDATE), b.mov_imm(0, 0), b.exit_()])


def _take_answer(name: str, answers_fd: int) -> list:
    """ANSWER = lo que apuntó el kretprobe (y se borra), o UNSEEN."""
    return [*_mark(name), b.st_dw(10, ANSWER, UNSEEN), b.ld_map_fd(1, answers_fd), b.mov_reg(2, 10), b.add_imm(2, MARK),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "taken"), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, ANSWER),
            b.ld_map_fd(1, answers_fd), b.mov_reg(2, 10), b.add_imm(2, MARK), b.call(b.HELPER_MAP_DELETE), "taken"]


def _record(name: str, part: int, at: int, how: str, answer: list, off: dict, fds: dict) -> list:
    """Lo negado en el parámetro `at`, en su registro. Repetido por el mismo proceso, no ocupa otro."""
    from arx.modules import kshield
    end = f"end{part}"
    out = [b.ldx_dw(8, 6, 8 * at)] if how else [b.mov_imm(8, 0)]
    if how:
        out += [("jeq_imm", 8, 0, end)]
    if how == "file":
        out += [b.ldx_dw(8, 8, off["f_path"] + off["p_dentry"])]
    elif how == "path":
        out += [b.ldx_dw(8, 8, off["p_dentry"])]
    elif how == "mnt":
        out += [b.ldx_dw(8, 8, off["mnt_root"])]
    elif how == "sb":
        out += [b.ldx_dw(8, 8, off["s_root"])]
    elif how == "address":                   # familia (2 bytes) y puerto (2, en orden de red)
        out += [b.st_dw(10, PEER, 0), *kshield._pr(PEER, 4, 8, 0), ("jne_imm", 0, 0, end), b.ldx_w(8, 10, PEER)]
    if how not in ("", "address"):
        out += [("jeq_imm", 8, 0, end)]
    out += [b.ldx_w(1, 7, off["tgid"]), b.stx_w(10, 1, KEY), b.st_w(10, KEY + 4, NAMES.index(name) | part << 8)]
    if how == "file":                        # el mismo fichero abierto para otra cosa es otro registro
        out += [b.ldx_dw(1, 6, 8 * at), b.ldx_w(2, 1, off["f_mode"]), b.and_imm(2, 3), b.lsh_imm(2, 16),
                b.ldx_w(3, 1, off["f_flags"]), b.and_imm(3, F_EXEC), b.lsh_imm(3, 13), b.or_reg(2, 3),
                b.mov_imm(3, NAMES.index(name) | part << 8), b.or_reg(2, 3), b.stx_w(10, 2, KEY + 4)]
    out += [b.stx_dw(10, 8, KEY + 8), b.st_dw(10, PEER, 0),
            b.ld_map_fd(1, fds["seen"]), b.mov_reg(2, 10), b.add_imm(2, KEY), b.mov_reg(3, 10), b.add_imm(3, PEER),
            b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE), ("jeq32_imm", 0, -17, end), ("jne_imm", 0, 0, f"lost{part}"),
            b.st_w(10, PEER, NEXT), b.ld_map_fd(1, fds["ctl"]), b.mov_reg(2, 10), b.add_imm(2, PEER),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, end),
            b.mov_imm(1, 1), b.insn(0xDB, 0, 1, 0, BPF_FETCH_ADD), ("jgt_imm", 1, RECORDS - 1, f"lost{part}"),
            b.stx_w(10, 1, PEER), b.ld_map_fd(1, fds["records"]), b.mov_reg(2, 10), b.add_imm(2, PEER),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, end), b.mov_reg(9, 0),
            b.ldx_dw(1, 10, KEY), b.stx_dw(9, 1, 0), *answer, b.stx_w(9, 1, 8)]
    # el ejecutable de quien lo pidió
    out += [b.ldx_dw(1, 7, off["mm"]), ("jeq_imm", 1, 0, f"noexe{part}"),
            b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, f"noexe{part}"),
            b.ldx_dw(1, 1, off["f_inode"]), ("jeq_imm", 1, 0, f"noexe{part}"),
            b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(9, 2, 16), b.ldx_dw(1, 1, off["i_sb"]),
            ("jeq_imm", 1, 0, f"noexe{part}"), b.ldx_w(2, 1, off["s_dev"]), b.stx_w(9, 2, 24), f"noexe{part}"]
    if how == "address":
        out += [b.stx_w(9, 8, 48), b.ldx_dw(8, 6, 0), ("jeq_imm", 8, 0, f"done{part}"), b.st_dw(10, PEER, 0),
                *kshield._pr(PEER, 2, 8, off["sock_type"]), b.ldx_w(1, 10, PEER), b.stx_w(9, 1, 12)]
    elif how:
        if how == "file":
            out += [b.ldx_dw(1, 6, 8 * at), b.ldx_w(2, 1, off["f_mode"]), b.stx_w(9, 2, 12),
                    b.ldx_w(2, 1, off["f_flags"]), b.stx_w(9, 2, 52)]
        out += [b.ldx_dw(1, 8, off["d_sb"]), ("jeq_imm", 1, 0, f"nosb{part}"), b.ldx_w(2, 1, off["s_dev"]),
                b.stx_w(9, 2, 28), f"nosb{part}",
                b.ldx_dw(1, 8, off["d_inode"]), ("jeq_imm", 1, 0, f"noino{part}"), b.ldx_dw(2, 1, off["i_ino"]),
                b.stx_dw(9, 2, 32), f"noino{part}"]
        for i in range(DEPTH):
            out += [b.ldx_dw(3, 8, off["d_name"] + off["q_name"]), b.mov_reg(1, 9), b.add_imm(1, HEAD + i * NAME),
                    b.mov_imm(2, NAME), b.call(b.HELPER_PROBE_READ_KERNEL_STR), b.st_w(9, 40, i),
                    b.ldx_dw(1, 8, off["d_parent"]), ("jeq_reg", 1, 8, f"top{part}"), b.mov_reg(8, 1),
                    ("jeq_imm", 8, 0, f"done{part}")]
        out += [("ja", f"done{part}"), f"top{part}", b.st_w(9, 44, 1)]
    if how:
        out += [f"done{part}"]
    return [*out, b.st_w(9, 56, 1), ("ja", end), f"lost{part}", *_count(fds["ctl"], LOST, f"nolost{part}"), end]


def program(name: str, params: list[str], off: dict, fds: dict, parent: int = 1, group: bytes | None = None,
            caller: bool = False) -> bytes:
    """El fexit de hook_<name>: ctx lleva sus parámetros y, detrás, lo que respondió. `caller`: el de security_<name>, y lo
    que respondió el gancho es lo que apuntó `answer_program`."""
    answer = [b.ldx_dw(1, 10, ANSWER) if caller else b.ldx_dw(1, 6, 8 * len(params))]
    asked = [*answer, ("jeq32_imm", 1, 0, "out")]
    who = _whose(off, parent, group, fds["ctl"], asked)
    out = [b.mov_reg(6, 1), *(_take_answer(name, fds["answers"]) if caller else [])]
    if name == "file_open":                  # todo arranque abre algo: la cuenta dice que se estaba mirando a quien era
        out += [*who, *_count(fds["ctl"], WATCHED, "counted"), *asked]
    else:
        out += [*asked, *who]
    if caller:
        out += [*answer, ("jne32_imm", 1, UNSEEN, "seen"), *_count(fds["ctl"], LOST, "unseen"), ("ja", "out"), "seen"]
    for part, (param, how) in enumerate(HOOKS[name][1] or (("", ""),)):
        out += _record(name, part, params.index(param) if param else 0, how, answer, off, fds)
    return b.assemble([*out, "out", b.mov_imm(0, 0), b.exit_()])


class Trace:
    """Carga y engancha. OSError o ValueError si no se puede entero. Quien la abre la cierra: solo dura una prueba."""

    def __init__(self, unit: str | None, parent: int = 1, btf_path: str = b.BTF_PATH):
        from arx.modules import origin, selfprotect
        group = None if unit is None else os.fsencode(unit)
        if group is not None and not 0 < len(group) < GROUP:
            raise ValueError(f"unit name: {len(group)}")
        with open(btf_path, "rb") as f:
            btf = b.BTF(f.read())
        off, hooks = offsets(btf), targets(btf)
        if off is None or "file_open" not in hooks:
            raise ValueError("this kernel lacks what tracing Landlock needs: "
                             + ("hook_file_open" if off else "a field that Arx reads"))
        apart = [name for name, (_tid, _params, caller) in hooks.items() if caller]
        at = PT_RETURN.get(platform.machine())
        if apart and at is None:
            raise ValueError(f"hook_{apart[0]}: {platform.machine()}")
        self.grouped = group is not None         # sin su grupo no se distingue lo de la unidad de lo de otra
        self.fds: dict[str, int] = {}
        self.progs: list[int] = []
        self.links: list[int] = []
        try:
            with selfprotect.creating_bpf():
                self.fds["ctl"] = b.map_create(4, 8, 3, b"arx_ll_ctl", kind=b.BPF_MAP_TYPE_ARRAY)
                self.fds["seen"] = b.map_create(16, 8, SEEN_MAX, b"arx_ll_seen")
                self.fds["records"] = b.map_create(4, HEAD + DEPTH * NAME, RECORDS, b"arx_ll_rec", kind=b.BPF_MAP_TYPE_ARRAY)
                if apart:
                    self.fds["answers"] = b.map_create(16, 8, SEEN_MAX, b"arx_ll_ans")
                for name, (tid, params, caller) in hooks.items():
                    fd, _log = b.prog_load(program(name, params, off, self.fds, parent, group, caller), tid,
                                           prog_name(name), prog_type=b.BPF_PROG_TYPE_TRACING, attach_type=b.BPF_TRACE_FEXIT)
                    self.progs.append(fd)
                    self.links.append(b.attach(fd))
                for name in apart:
                    fd, _log = b.prog_load(answer_program(name, self.fds["answers"], at), 0, prog_name(name, "lr"),
                                           prog_type=origin.PROG_KPROBE, attach_type=0)
                    self.progs.append(fd)
                    self.links.append(origin._kprobe("hook_" + name, fd, True))
        except BaseException:
            self.close()
            raise

    def read(self) -> tuple[list[dict], int, int]:
        """(lo negado, cuánto no cupo o fue de quien lanzaron, cuántas aperturas se vieron de quien se miraba)."""
        ctl = [struct.unpack("<Q", v)[0] for _k, v in sorted(b.map_items(self.fds["ctl"], 4, 8, 3, True).items())]
        out = []
        for i in range(min(ctl[NEXT], RECORDS)):
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.fds["records"], struct.pack("<I", i), b"\0" * (HEAD + DEPTH * NAME))
            out.append(parse(raw))
        return [r for r in out if r], ctl[LOST] + sum(r is None for r in out), ctl[WATCHED]

    def close(self) -> None:
        fds, links = [*self.progs, *self.fds.values()], self.links
        self.progs, self.links, self.fds = [], [], {}
        b.close_fds(fds, links)


def prog_name(hook: str, kind: str = "ll") -> bytes:
    """Como mucho 15 letras y sin repetir: el principio del gancho y su número."""
    return f"arx_{kind}{NAMES.index(hook):02d}_{hook}".encode("ascii")[:15]


def parse(raw: bytes) -> dict | None:
    """Un registro; None si quedó a medias."""
    tgid, hook, ret, mode, exe_ino, exe_dev, dev, ino, depth, whole, peer, flags, done = HEADER.unpack_from(raw)
    if not done or hook & 0xFF >= len(NAMES):
        return None
    names = []
    if dev:
        for i in range(min(depth, DEPTH - 1) + 1 - bool(whole)):      # el de la raíz de un disco es «/»
            at = HEAD + i * NAME
            names.append(os.fsdecode(raw[at:at + NAME].split(b"\0", 1)[0]))
    return {"tgid": tgid, "hook": NAMES[hook & 0xFF], "ret": ret, "mode": mode, "exe": (exe_ino, exe_dev), "dev": dev,
            "ino": ino, "names": names[::-1], "whole": bool(whole), "family": peer & 0xFFFF,
            "port": struct.unpack(">H", struct.pack("<H", peer >> 16))[0], "flags": flags}


def _unescape(text: str) -> str:
    for code, char in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        text = text.replace(code, char)
    return text


def mounts(mountinfo: str) -> list[tuple[int, str, str]]:
    """[(s_dev, qué parte del disco, dónde)]; primero las que enseñan más disco y, de ellas, las más cerca de la raíz."""
    out = []
    for line in textlines(mountinfo):
        parts = line.split(" ")
        try:
            major, minor = (int(x) for x in parts[2].split(":"))
            out.append((kernel_dev(major, minor), _unescape(parts[3]), _unescape(parts[4])))
        except (IndexError, ValueError):
            continue
    return sorted(out, key=lambda m: (m[1].rstrip("/").count("/"), len(m[1]), len(m[2])))


def place(rec: dict, table: list[tuple[int, str, str]], create: bool = False, lstat=os.lstat) -> tuple[str, bool]:
    """(ruta en este equipo, si es seguro que es esa). Se comprueba con el inodo que vio el núcleo o, para algo que se crea o
    se borra, con que su carpeta esté. Lo que no se sabe colocar empieza por «…»."""
    inside = "/" + "/".join(rec["names"])
    if rec["whole"]:
        for dev, root, where in table:
            base = root.rstrip("/")
            if dev != rec["dev"] or not (inside == base or inside.startswith(base + "/")):
                continue
            path = (where.rstrip("/") + inside[len(base):]).rstrip("/") or "/"
            try:
                if create:
                    if os.path.isdir(os.path.dirname(path)):
                        return path, True
                elif lstat(path).st_ino == rec["ino"]:
                    return path, True
            except OSError:
                continue
    return "…" + inside, False


def denials(records: list[dict], main_pid, exes=(), table=None, lstat=os.lstat) -> list[dict]:
    """Lo negado al arranque de la unidad, con la forma que entiende landlock.heal_plan. `exes`: {(inodo, disco)}."""
    if table is None:
        from arx.modules import kguard
        table = mounts(kguard.own_mountinfo())
    out, seen = [], set()
    for r in records:
        if str(r["tgid"]) != str(main_pid) and r["exe"] not in exes:
            continue
        op = HOOKS[r["hook"]][0]
        d: dict = {"op": op, "landlock": True}
        if op in ("bind", "connect"):
            d["port"] = r["port"] if r["family"] in (0, AF_INET, AF_INET6) else None
            if r["mode"] & 0xFFFF == SOCK_DGRAM:
                d["proto"] = "udp"
        elif not HOOKS[r["hook"]][1]:
            d["path"] = r["hook"]
        else:
            create = op == "create"
            if op == "open":
                op = "exec" if r["flags"] & F_EXEC else "write" if r["mode"] & FMODE_WRITE else "read"
                if op != "read" and r["mode"] & FMODE_READ:
                    d["reads"] = True
            d["path"], sure = place(r, table, create, lstat)
            d.update(op="write" if create else op, create=create)
            if not sure:
                d["unsure"] = True
        key = (d["op"], d.get("path"), d.get("port"), d.get("proto"), d.get("create"), d.get("reads"))
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def ident(path: str) -> tuple[int, int] | None:
    """(inodo, disco) de un programa, como los da el núcleo."""
    try:
        fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        return st.st_ino, sb_dev(os.path.realpath(path))
    except OSError:
        return None
    finally:
        os.close(fd)


def start(unit: str) -> Trace | None:
    """La traza de esa unidad, o None si este equipo no puede medirlo."""
    if sys.platform != "linux" or os.geteuid() != 0 or not os.path.exists(b.BTF_PATH):
        return None
    try:
        with open("/proc/self/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
            unified = any(line.startswith("0::") for line in textlines(f.read()))
        return Trace(unit if unified else None)      # sin la jerarquía única, el grupo no lleva el nombre de la unidad
    except (OSError, ValueError, struct.error) as err:
        from arx.modules import vitals
        vitals.swallowed("landtrace.start", err)
        return None

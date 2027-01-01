"""0.1.3 · Arx — carpetas en custodia: el libro del núcleo.

Un fichero en custodia solo lo abre una sala de trabajo de su carpeta o un servicio lector declarado, y este solo para leer;
los demás reciben EPERM, sea cual sea su usuario. Listar nombres y tamaños sigue permitido. Aquí están los programas que lo
deciden y sus mapas, y la clase `Book`, que vive en el proceso del gate.

 · Una carpeta se conoce por su inodo, con su generación, y su disco. Para un fichero se sube por los padres de su entrada
   hasta encontrarla, así que vale para los ficheros nuevos y por cualquier montaje. El límite son MAX_DEPTH niveles, y no
   se crean más hondos.
 · Una sala se conoce por una marca que el gate pone en sus procesos al abrirla y que heredan sus hijos. En su cgroup solo
   mete procesos systemd; entrar en él no da la marca, y salir de él no la quita.
 · Sin nada en custodia no se carga ningún programa ni se crea ningún mapa.
 · Lo cargado queda fijado junto al conjunto del gate, con el prefijo PIN: sigue decidiendo mientras el gate no está, y el
   siguiente lo recoge. No caduca con el latido. Solo lo quita `release`.
"""
from __future__ import annotations

import contextlib
import errno
import os
import re
import select
import stat
import struct
import sys
import threading
import time
from typing import NamedTuple

from arx.modules import bpflsm as b
from arx.modules import btrfstree, fusefence, hookmode, vitals
from arx import fswalk, textio
from arx.i18n import tr

MAX_DEPTH = 48                     # niveles por debajo de la carpeta
LOOP = MAX_DEPTH + 2
MAX_ROOTS, MAX_ROOMS, MAX_READERS = 256, 256, 1024
TMP_BIT = 0x80000000               # en el id de una carpeta: es la temporal propia de una sala
PIN, PIN_MAP = b.CUSTODY_PIN, b.CUSTODY_MAPS
FS_OK = ("ext2", "ext3", "ext4", "xfs", "f2fs", "btrfs", "tmpfs")     # aquellas en que se sabe por dónde se llega a un fichero
TMP_DIRS = ("tmp", "var/tmp", "dev/shm")

# las marcas de lo negado (en el sitio de la señal de `tries`): libres por debajo de las de bpflsm
READ_MARK, WRITE_MARK, NAMES_MARK, ATTR_MARK = 231, 230, 229, 228
MOUNT_MARK, TRACE_MARK, LEAVE_MARK, SOCKET_MARK = 227, 226, 225, 224
OPS = {READ_MARK: "read", WRITE_MARK: "write", NAMES_MARK: "names", ATTR_MARK: "attr", MOUNT_MARK: "mount",
       TRACE_MARK: "trace", LEAVE_MARK: "leave", SOCKET_MARK: "socket"}

NO_ROOM = 1                        # el cgroup raíz, que no es de ninguna sala: el de quien está en el de una sin ser de ella
HELPER_TASK_STORAGE_GET = 156
STORAGE_CREATE = 1
S_IFMT, S_IFDIR, S_IFCHR = 0xF000, 0x4000, 0x2000
CG2_MAGIC = 0x63677270
PF_KTHREAD = 0x00200000
MODE_ATTACH_OR_REAL = 0x02 | 0x10          # PTRACE_MODE_ATTACH, o de lectura con las credenciales reales (perf, kcmp)
MODE_ATTACH = 0x02
MS_NOT_ON_TOP = 0x20 | 0xF << 17           # un remontaje o un cambio de propagación no pone nada encima
EOPENSTALE = 518                   # lo que fanotify espera de un descriptor que no se puede dar: deja el aviso, sin error
DUMP_SIGNALS = (3, 4, 5, 6, 7, 8, 11, 24, 25, 31)

NEAR = 4096                        # las entradas de una carpeta que se miran al buscar
HUNT_S = 600.0                     # lo que trabaja como mucho una búsqueda por el disco
PROBE_DIRS, PROBE_FILES = 256, 8   # lo que se mira para comprobar que una carpeta está cerrada
SWEEP_TURNS = 20

# claves de `roots` con valor 0, que no son de ninguna carpeta en custodia. En un btrfs con algo en custodia: que lo es, la
# carpeta de la que cuelga cada subvolumen que lo encierra, y la raíz de esos subvolúmenes
IS_BTRFS = 1                       # en el sitio de la generación, con el inodo a 0
HOLDS, AROUND = 1 << 63, 1 << 62   # en el inodo
WHOLE_DISK = 1                     # en una clave de `readers`: el número es el del disco, y no el de una carpeta
NAME_BIT = 1 << 31                 # in the disk of a key of `roots`: its name (`name_of`), and not its number
MAX_SUBVOLS = 256                  # los que puede tener dentro una carpeta

HOOKS = ("task_alloc", "file_open", "file_receive", "inode_unlink", "inode_rmdir", "inode_rename", "inode_link",
         "inode_setattr", "inode_create", "inode_mkdir", "inode_mknod", "inode_symlink", "sb_mount", "move_mount",
         "ptrace_access_check", "ptrace_traceme", "task_kill", "unix_stream_connect", "unix_may_send")
ENTER_HOOK = "inode_permission"            # el más llamado del núcleo: solo con alguna sala o algún lector
DISK_HOOKS = ("file_ioctl", "file_ioctl_compat")       # solo con algo en custodia en un btrfs; el segundo, si el núcleo lo tiene

# las órdenes de un btrfs que se miran, sin el tamaño de sus argumentos (con el de un proceso de 32 bits cambia)
IOC_MASK, IOC_BTRFS = 0xC000FFFF, 0x9400
IOC_TREE = 0xC0009411                      # buscar en sus tablas, donde va lo que ocupa un fichero pequeño
IOC_SEND = 0x40009426                      # el contenido de un subvolumen entero
IOC_MAKE = (0x40009401, 0x4000940E, 0x40009417, 0x40009418)        # un subvolumen o una instantánea en esa carpeta
IOC_DESTROY, IOC_DESTROY_ID = 0x4000940F, 0x4000943F               # quitarlo de ella; con el segundo, también por su número

# el estado: salas (abiertas o vaciándose), filtros de inodos y discos, lectores, el espacio de montajes y el cgroup de
# PID 1, y desde cuándo están puestas las listas
STATE = struct.Struct("<8Q")
ROOT_KEY, ROOM_VAL, READER_KEY = struct.Struct("<QII"), struct.Struct("<II"), struct.Struct("<QII")
MAPS = {"state": (b.BPF_MAP_TYPE_ARRAY, 4, STATE.size, 1), "roots": (b.BPF_MAP_TYPE_HASH, ROOT_KEY.size, 4, MAX_ROOTS * 8),
        "rooms": (b.BPF_MAP_TYPE_HASH, 8, ROOM_VAL.size, MAX_ROOMS), "readers": (b.BPF_MAP_TYPE_HASH, READER_KEY.size, 4,
                                                                                MAX_READERS),
        "marks": (b.BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0),
        "gates": (b.BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0), "tries": (b.BPF_MAP_TYPE_HASH, 4, b.TRIES_VALUE, b.MAX_DENIED)}

# la pila de los programas; de -88 a -40 y -16 son de _sec_tail
K32, MYCG, MYROOT, MYTMP, ROOT_A, DEPTH_A, ROOT_B, DEPTH_B = -96, -104, -112, -120, -128, -136, -144, -152
S_ROOMS, S_INO, S_DEV, S_READERS, S_NS, S_INIT, T_CG = -160, -168, -176, -184, -192, -200, -208
RK, RDK, TMP, CUR, DSK = -224, -240, -248, -256, -264       # DSK: the number of the disk, and its name
SLOTS = (MYCG, MYROOT, MYTMP, ROOT_A, DEPTH_A, ROOT_B, DEPTH_B, T_CG, TMP, CUR)


class Root(NamedTuple):
    id: int
    dev: int
    ino: int
    path: str
    is_dir: bool = True
    fs: str = ""                       # el UUID de su sistema de ficheros; "", si no se sabe


class Holder(NamedTuple):
    pid: int
    comm: str
    uid: int


# ── lo que piden al BTF ──────────────────────────────────────────────────────
def _event_in_mode() -> bool:
    """¿Va en f_mode la señal de que un descriptor lo abre fanotify para quien lee sus avisos? (desde Linux 6.14)."""
    return tuple(int(x) for x in re.findall(r"\d+", os.uname().release)[:2]) >= (6, 14)


def offsets(btf: b.BTF) -> dict:
    """Los desplazamientos y los ganchos. Lo que este núcleo no tenga, en `missing`."""
    from arx.modules import kbrake
    m = btf.member
    out = {"f_inode": m("file", "f_inode"), "f_mode": m("file", "f_mode"), "i_mode": m("inode", "i_mode"),
           "i_ino": m("inode", "i_ino"), "i_gen": m("inode", "i_generation"), "i_sb": m("inode", "i_sb"),
           "i_private": m("inode", "i_private"), "kn_name": m("kernfs_node", "name"),
           "s_dev": m("super_block", "s_dev"), "s_magic": m("super_block", "s_magic"),
           "d_inode": m("dentry", "d_inode"), "d_parent": m("dentry", "d_parent"), "d_sb": m("dentry", "d_sb"),
           "p_dentry": m("path", "dentry"), "nsproxy": m("task_struct", "nsproxy"), "mnt_ns": m("nsproxy", "mnt_ns"),
           "mntns_inum": b.mntns_inum(btf), "t_flags": m("task_struct", "flags"),
           "group_leader": m("task_struct", "group_leader"), "f_flags": m("file", "f_flags"), "event_in_mode": _event_in_mode(),
           "cgroups": m("task_struct", "cgroups"), "dfl_cgrp": m("css_set", "dfl_cgrp"), "cg_kn": m("cgroup", "kn"),
           "kn_id": m("kernfs_node", "id"), "sk_cgrp": m("sock", "sk_cgrp_data"), "sock_sk": m("socket", "sk")}
    parent = m("kernfs_node", "parent")
    out["kn_parent"] = parent if parent is not None else m("kernfs_node", "__parent")
    f_path = m("file", "f_path")
    out["f_dentry"] = None if f_path is None or out["p_dentry"] is None else f_path + out["p_dentry"]
    names = kbrake.func_params(btf, "bpf_lsm_inode_setattr") or []
    out["setattr_dentry"] = names.index("dentry") if "dentry" in names else None
    out["hooks"] = {h: btf.find(btf.KIND_FUNC, "bpf_lsm_" + h) for h in (*HOOKS, ENTER_HOOK)}
    out["missing"] = [k for k, v in out.items() if v is None] + [h for h, v in out["hooks"].items() if v is None]
    out["hooks"].update({h: btf.find(btf.KIND_FUNC, "bpf_lsm_" + h) for h in DISK_HOOKS})
    out["s_uuid"] = m("super_block", "s_uuid")
    return out


# ── las piezas de los programas ──────────────────────────────────────────────
def ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def _lookup(fd: int, slot: int) -> list:
    """r0 = la entrada del mapa con la clave de [r10+slot]. Gasta r1-r5."""
    return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, slot), b.call(b.HELPER_MAP_LOOKUP)]


def _probe(slot: int, size: int, src: int) -> list:
    """[r10+slot] = lo que hay en la dirección de `src` (ceros, si no se puede leer). Gasta r0-r5."""
    return [b.mov_reg(3, src), b.mov_reg(1, 10), b.add_imm(1, slot), b.mov_imm(2, size), b.call(b.HELPER_PROBE_READ_KERNEL)]


def _begin(m: dict) -> list:
    """r6 = el contexto, y el estado y los huecos de la pila. Sin estado, «allow»."""
    out = [b.mov_reg(6, 1), b.st_w(10, K32, 0), *_lookup(m["state"], K32), ("jeq_imm", 0, 0, "allow")]
    for i, slot in enumerate((S_ROOMS, S_INO, S_DEV, S_READERS, S_NS, S_INIT)):
        out += [b.ldx_dw(1, 0, 8 * i), b.stx_dw(10, 1, slot)]
    return out + [b.st_dw(10, s, 0) for s in SLOTS]


def _if_zero(slot: int, to: str) -> list:
    return [b.ldx_dw(1, 10, slot), ("jeq_imm", 1, 0, to)]


def _bit(value: int, bloom: int, no: str) -> list:
    """A `no`, si el bit value & 63 del filtro está a cero. Gasta `value`, r3 y r4."""
    return [b.and_imm(value, 63), b.mov_imm(3, 1), b.lsh_reg(3, value), b.ldx_dw(4, 10, bloom), b.and_reg(3, 4),
            ("jeq_imm", 3, 0, no)]


def _near(off: dict, dentry: int, no: str, tag: str) -> list:
    """The disk of the entry in the key of `roots` (its number) and in DSK (its number and its name, `name_of`). To `no`, if
    there is no folder on it by either. Uses r1-r4."""
    named = off.get("s_uuid")
    out = [b.ldx_dw(1, dentry, off["d_sb"]), ("jeq_imm", 1, 0, no)]
    if named is not None:
        out += [b.ldx_dw(2, 1, named), b.ldx_dw(3, 1, named + 8), b.insn(0xAF, 2, 3), b.mov_reg(3, 2), b.rsh_imm(3, 32),
                b.insn(0xAF, 2, 3), b.insn(0x44, 2, 0, 0, NAME_BIT - (1 << 32)), b.stx_w(10, 2, DSK + 4)]     # xor, or32
    out += [b.ldx_w(1, 1, off["s_dev"]), b.stx_w(10, 1, DSK), b.stx_w(10, 1, RK + 8), b.st_w(10, RK + 12, 0),
            b.mov_reg(2, 1), b.rsh_imm(2, 20), b.add_reg(2, 1), *_bit(2, S_DEV, no if named is None else f"{tag}_named")]
    if named is not None:
        out += [("ja", f"{tag}_near"), f"{tag}_named", b.ldx_w(1, 10, DSK + 4),
                b.mov_reg(2, 1), b.rsh_imm(2, 20), b.add_reg(2, 1), *_bit(2, S_DEV, no), f"{tag}_near"]
    return out


def _find(off: dict, m: dict, hit: str) -> list:
    """To `hit`, with its entry in r0, if the key of `roots` is there with the number of the disk or with its name. After
    `_near`. Uses r0-r5."""
    out = [*_lookup(m["roots"], RK), ("jne_imm", 0, 0, hit)]
    if off.get("s_uuid") is not None:
        out += [b.ldx_w(1, 10, DSK + 4), b.stx_w(10, 1, RK + 8), *_lookup(m["roots"], RK),
                b.ldx_w(1, 10, DSK), b.stx_w(10, 1, RK + 8), ("jne_imm", 0, 0, hit)]
    return out


def _walk(off: dict, m: dict, root: int, depth: int, tag: str) -> list:
    """Sube desde la entrada de r8 y deja en [r10+root] la carpeta en custodia que la contiene (0, ninguna) y en
    [r10+depth] a cuántos niveles está. Gasta r0-r5, r7, r8 y r9.
    El nivel pasa por bpf_probe_read_kernel: así el verificador no lo sigue como un número distinto en cada vuelta."""
    loop, up, done, hit = f"{tag}_loop", f"{tag}_up", f"{tag}_done", f"{tag}_hit"
    return [("jeq_imm", 8, 0, done), *_near(off, 8, done, tag), b.mov_imm(9, 0),
            loop, b.ldx_dw(1, 8, off["d_inode"]), ("jeq_imm", 1, 0, up),          # aún sin inodo: lo que se va a crear
            b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, RK), *_bit(2, S_INO, up),
            b.ldx_w(1, 1, off["i_gen"]), b.stx_w(10, 1, RK + 12), *_find(off, m, hit),
            up, b.ldx_dw(1, 8, off["d_parent"]), ("jeq_imm", 1, 0, done), ("jeq_reg", 1, 8, done),
            b.mov_reg(8, 1), b.add_imm(9, 1), ("jgt_imm", 9, LOOP - 1, done), ("ja", loop),
            hit, b.ldx_w(1, 0, 0), b.stx_dw(10, 1, root), b.stx_dw(10, 9, depth),
            b.mov_reg(7, 10), b.add_imm(7, depth), *_probe(depth, 8, 7),
            done]


def _mark_of(m: dict, task: list, slot: int, tag: str) -> list:
    """[r10+slot] = la sala de esa tarea (`task` deja su puntero en r2), o 0. Gasta r0-r5."""
    return [*task, b.ld_map_fd(1, m["marks"]), b.mov_imm(3, 0), b.mov_imm(4, 0), b.call(HELPER_TASK_STORAGE_GET),
            ("jeq_imm", 0, 0, f"{tag}_none"), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, slot), f"{tag}_none"]


def _target(off: dict, m: dict, arg: int) -> list:
    """T_CG = la sala de la tarea de ese argumento. Sin marca, la del cgroup en que está. Gasta r0-r5 y r7."""
    return [*_mark_of(m, [b.ldx_dw(2, 6, arg)], T_CG, "t"), b.ldx_dw(1, 10, T_CG), ("jne_imm", 1, 0, "t_done"),
            b.ldx_dw(1, 6, arg), ("jeq_imm", 1, 0, "t_done"), b.ldx_dw(1, 1, off["cgroups"]), ("jeq_imm", 1, 0, "t_done"),
            b.ldx_dw(1, 1, off["dfl_cgrp"]), ("jeq_imm", 1, 0, "t_done"), b.ldx_dw(7, 1, off["cg_kn"]),
            ("jeq_imm", 7, 0, "t_done"), b.add_imm(7, off["kn_id"]), *_probe(TMP, 8, 7),
            *_lookup(m["rooms"], TMP), ("jeq_imm", 0, 0, "t_done"), b.ldx_dw(1, 10, TMP), b.stx_dw(10, 1, T_CG),
            "t_done"]


def _whoami(m: dict, tag: str = "me") -> list:
    """La sala de quien llama y sus dos carpetas. Un proceso sin marca en el cgroup de una sala: como el de una cerrada."""
    done, room, plain = f"{tag}_done", f"{tag}_room", f"{tag}_plain"
    return [*_if_zero(S_ROOMS, done),
            *_mark_of(m, [b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(2, 0)], MYCG, tag),
            b.ldx_dw(1, 10, MYCG), ("jne_imm", 1, 0, room),
            b.call(b.HELPER_CGROUP_ID), b.stx_dw(10, 0, TMP), *_lookup(m["rooms"], TMP), ("jeq_imm", 0, 0, done),
            b.st_dw(10, MYCG, NO_ROOM), ("ja", done),
            room, *_lookup(m["rooms"], MYCG), ("jeq_imm", 0, 0, plain),
            b.ldx_w(1, 0, 0), b.stx_dw(10, 1, MYROOT), b.ldx_w(1, 0, 4), b.stx_dw(10, 1, MYTMP),
            plain, done]


def _mine(slot: int, yes: str) -> list:
    """A `yes`, si la carpeta de [r10+slot], que no es 0, es de la sala de quien llama."""
    return [b.ldx_dw(1, 10, slot), b.ldx_dw(2, 10, MYROOT), ("jeq_reg", 1, 2, yes), b.ldx_dw(2, 10, MYTMP),
            ("jeq_reg", 1, 2, yes)]


def _reader(m: dict, yes: str, no: str, disk: bool = False) -> list:
    """¿Es quien llama un lector de la carpeta ROOT_A? Su cgroup, o uno de los que lo contienen. `disk`: de todas las que hay
    en custodia en el disco de la clave de `roots`."""
    of = [b.ldx_w(1, 10, RK + 8)] if disk else [b.ldx_dw(1, 10, ROOT_A)]
    out = [*_if_zero(S_READERS, no), *of, b.stx_w(10, 1, RDK + 8), b.st_w(10, RDK + 12, WHOLE_DISK if disk else 0)]
    for level in range(7):
        out += [b.call(b.HELPER_CGROUP_ID)] if not level else [b.mov_imm(1, level), b.call(b.HELPER_ANCESTOR_CGROUP)]
        out += [("jeq_imm", 0, 0, no), b.stx_dw(10, 0, RDK), *_lookup(m["readers"], RDK), ("jne_imm", 0, 0, yes)]
    return out


def _deny(m: dict, mark: bytes, label: str, target: int | None = ROOT_A) -> list:
    """`label`: anota y niega. `mark` es el mov_imm(7, *_MARK). Acaba en «tail» (_end)."""
    return [label, mark, b.mov_imm(8, 0) if target is None else b.ldx_dw(8, 10, target), ("ja", "tail")]


def _end(m: dict, *denials: list) -> list:
    """Lo que falta de un programa: «allow» para lo que llega hasta aquí, cada negación, y anotar."""
    out: list = [("ja", "allow")]
    for d in denials:
        out += d
    return out + ["tail", b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -16), *b._sec_tail(m["tries"])]


def _outside(m: dict, to: str = "allow") -> list:
    """Fuera de toda carpeta: una sala no toca nada; los demás siguen en `to`."""
    return [*_if_zero(S_ROOMS, to), *_whoami(m, "out"), *_if_zero(MYCG, to), ("ja", "leave")]


def _leave(m: dict) -> list:
    return _deny(m, b.mov_imm(7, LEAVE_MARK), "leave", MYROOT)


def _asm(parts: list) -> bytes:
    """Ensambla sin lo que sigue a un salto fijo o a una salida hasta la etiqueta siguiente que alguien use: el verificador
    rechaza un programa con instrucciones a las que no se llega."""
    while True:
        used = {p[-1] for p in parts if isinstance(p, tuple)}
        out: list = []
        dead = False
        for p in parts:
            if isinstance(p, str):
                if p not in used:
                    continue
                dead = False
            elif dead:
                continue
            elif p == b.exit_() or isinstance(p, tuple) and p[0] == "ja":
                dead = True
            out.append(p)
        if len(out) == len(parts):
            return b.assemble(out)
        parts = out


# ── los programas ────────────────────────────────────────────────────────────
def _gate(off: dict, m: dict, yes: str, no: str) -> list:
    """¿Es el gate quien llama? Gasta r0-r5."""
    return [b.call(b.HELPER_CURRENT_TASK_BTF), b.ldx_dw(2, 0, off["group_leader"]), ("jeq_imm", 2, 0, no),
            b.ld_map_fd(1, m["gates"]), b.mov_imm(3, 0), b.mov_imm(4, 0), b.call(HELPER_TASK_STORAGE_GET),
            ("jne_imm", 0, 0, yes)]


def _event(off: dict, yes: str, no: str) -> list:
    """¿El fichero de r7 es el descriptor de un aviso de fanotify? El núcleo lo dice en f_flags (que quien abre no puede
    poner) y, desde 6.14, en f_mode, donde los dos bits juntos o solo el otro son de un fichero corriente."""
    out = [b.ldx_w(1, 7, off["f_flags"]), b.and_imm(1, 3 << 25), ("jne_imm", 1, 0, yes)]
    if off["event_in_mode"]:
        out += [b.ldx_w(1, 7, off["f_mode"]), b.and_imm(1, 3 << 25), ("jeq_imm", 1, 1 << 25, yes)]
    return [*out, ("ja", no)]


def open_program(off: dict, m: dict, receive: bool = False) -> bytes:
    """file_open y file_receive (un descriptor que llega de otro proceso)."""
    file, dentry = [b.ldx_dw(7, 6, 0)], [b.ldx_dw(8, 7, off["f_dentry"]), ("jeq_imm", 8, 0, "allow")]
    mode = [b.ldx_dw(1, 7, off["f_inode"]), ("jeq_imm", 1, 0, "allow"), ldx_h(1, 1, off["i_mode"]), b.and_imm(1, S_IFMT)]
    writes = [*file, b.ldx_w(1, 7, off["f_mode"]), b.and_imm(1, b.FMODE_WRITE)]
    room = [] if receive else [
        *_if_zero(S_ROOMS, "loose"), *_whoami(m, "out"), *_if_zero(MYCG, "loose"),
        *writes, ("jeq_imm", 1, 0, "loose"), *mode, ("jne_imm", 1, S_IFCHR, "leave")]
    # el descriptor de un aviso de fanotify lo abre quien lee los avisos: el gate, que decide sobre lo que abre una sala, y
    # un servicio lector. A los demás no les llega ese aviso, y su lectura sigue con el siguiente
    event = [] if receive else [
        *file, *_event(off, "event", "plain"), "event",
        *_gate(off, m, "allow", "drop"), *_reader(m, "allow", "drop"),
        "drop", b.mov_imm(0, -EOPENSTALE), b.exit_(),
        "plain"]
    return _asm([
        *_begin(m), *file, *mode, ("jeq_imm", 1, S_IFDIR, "allow"),               # listar
        *dentry, *_walk(off, m, ROOT_A, DEPTH_A, "a"),
        b.ldx_dw(1, 10, ROOT_A), ("jne_imm", 1, 0, "in"),
        *room,
        # una entrada suelta (abierta por su identificador, no por su nombre) en un disco con carpetas: no se sabe de cuál es
        "loose", *file, *dentry, b.ldx_dw(1, 8, off["d_parent"]), ("jne_reg", 1, 8, "allow"),
        *_near(off, 8, "allow", "l"), b.st_dw(10, RK, 0), *_find(off, m, "loose_in"), ("ja", "allow"), "loose_in",
        b.call(b.HELPER_CURRENT_TASK_BTF), b.ldx_w(1, 0, off["t_flags"]), b.and_imm(1, PF_KTHREAD),
        ("jeq_imm", 1, 0, "no_read"), ("ja", "allow"),
        "in", *_whoami(m), *_mine(ROOT_A, "allow"), *event,
        *writes, ("jne_imm", 1, 0, "no_write"), *_reader(m, "allow", "no_read"), ("ja", "no_read"),
        *_end(m, _deny(m, b.mov_imm(7, READ_MARK), "no_read"), _deny(m, b.mov_imm(7, WRITE_MARK), "no_write"),
                     *([] if receive else [_leave(m)]))])


def _cleaning(to: str) -> list:
    """Quien no es de ninguna sala puede quitar lo que hay en la carpeta temporal de una (systemd, al acabar)."""
    return [b.ldx_dw(1, 10, ROOT_A), b.rsh_imm(1, 31), ("jeq_imm", 1, 0, "clean_no"), *_if_zero(MYCG, to), "clean_no"]


def name_program(off: dict, m: dict, removes: bool = False, makes_dir: bool = False) -> bytes:
    """inode_unlink, rmdir, create, mkdir, mknod y symlink: (carpeta, entrada, …)."""
    mine = ["mine"]
    if removes:
        mine += _if_zero(DEPTH_A, "no")                                           # la propia carpeta
    if makes_dir:
        mine += [b.ldx_dw(1, 10, DEPTH_A), ("jgt_imm", 1, MAX_DEPTH, "no")]
    return _asm([
        *_begin(m), b.ldx_dw(8, 6, 8), *_walk(off, m, ROOT_A, DEPTH_A, "a"),
        b.ldx_dw(1, 10, ROOT_A), ("jne_imm", 1, 0, "in"), *_outside(m),
        "in", *_whoami(m), *_mine(ROOT_A, "mine"), *(_cleaning("allow") if removes else []), ("ja", "no"),
        *mine, *_end(m, _deny(m, b.mov_imm(7, NAMES_MARK), "no"), _leave(m))])


def attr_program(off: dict, m: dict) -> bytes:
    """inode_setattr: permisos, dueño, fechas y truncate(2)."""
    return _asm([
        *_begin(m), b.ldx_dw(8, 6, 8 * off["setattr_dentry"]), *_walk(off, m, ROOT_A, DEPTH_A, "a"),
        b.ldx_dw(1, 10, ROOT_A), ("jne_imm", 1, 0, "in"), *_outside(m),
        "in", *_whoami(m), *_mine(ROOT_A, "allow"), *_cleaning("allow"), ("ja", "no"),
        *_end(m, _deny(m, b.mov_imm(7, ATTR_MARK), "no"), _leave(m))])


def move_program(off: dict, m: dict, link: bool = False) -> bytes:
    """inode_rename y inode_link: los dos extremos, dentro de lo de la misma sala. Una carpeta que quedaría más honda o en
    otra: EXDEV, y mv la copia, con el límite de niveles de mkdir."""
    old, new = (0, 16) if link else (8, 24)

    def is_dir(at: int, no: str) -> list:
        return [b.ldx_dw(1, 6, at), ("jeq_imm", 1, 0, no), b.ldx_dw(1, 1, off["d_inode"]), ("jeq_imm", 1, 0, no),
                ldx_h(1, 1, off["i_mode"]), b.and_imm(1, S_IFMT), ("jne_imm", 1, S_IFDIR, no)]

    same = [b.ldx_dw(1, 10, ROOT_A), b.ldx_dw(2, 10, ROOT_B)]
    deep = [b.ldx_dw(1, 10, DEPTH_A), b.ldx_dw(2, 10, DEPTH_B)]
    if link:
        both = [*same, ("jne_reg", 1, 2, "no")]
    else:
        both = [*_if_zero(DEPTH_A, "no"), *_if_zero(DEPTH_B, "no"),
                *is_dir(old, "plain"), *same, ("jne_reg", 1, 2, "xdev"), *deep, ("jgt_reg", 2, 1, "xdev"), "plain"]
        swap = hookmode.exchange(6, 1, "allow")
        if swap is not None:
            both += [*swap, *is_dir(new, "allow"), *same, ("jne_reg", 1, 2, "xdev"), *deep, ("jgt_reg", 1, 2, "xdev")]
    return _asm([
        *_begin(m), *([] if link else _keeps_subvolumes(off, m, old, new)),
        b.ldx_dw(8, 6, old), *_walk(off, m, ROOT_A, DEPTH_A, "a"),
        b.ldx_dw(8, 6, new), *_walk(off, m, ROOT_B, DEPTH_B, "b"),
        b.ldx_dw(1, 10, ROOT_A), ("jne_imm", 1, 0, "in"), b.ldx_dw(1, 10, ROOT_B), ("jne_imm", 1, 0, "into"), *_outside(m),
        "into", b.stx_dw(10, 1, ROOT_A), ("ja", "no"),                            # de fuera hacia dentro
        "in", *_whoami(m), b.ldx_dw(1, 10, ROOT_B), ("jeq_imm", 1, 0, "no"),      # de dentro hacia fuera
        *_mine(ROOT_A, "one"), ("ja", "no"), "one", *_mine(ROOT_B, "two"), ("ja", "no"),
        "two", *both, ("ja", "allow"),
        *([] if link else ["xdev", b.mov_imm(0, -errno_exdev()), b.exit_()]),
        *_end(m, _deny(m, b.mov_imm(7, NAMES_MARK), "no"), _leave(m))])


def _keeps_subvolumes(off: dict, m: dict, old: int, new: int) -> list:
    """Un subvolumen con algo en custodia no pasa a otra carpeta: la que lo tiene es la que no lo deja quitar. Con otro nombre
    en la misma, sí."""
    out = [b.ldx_dw(1, 6, 0), b.ldx_dw(2, 6, 16), ("jeq_reg", 1, 2, "stays")]
    for at in (old, new):
        skip = f"stays_{at}"
        out += [b.ldx_dw(8, 6, at), ("jeq_imm", 8, 0, skip), b.ldx_dw(7, 8, off["d_inode"]), ("jeq_imm", 7, 0, skip),
                b.ldx_dw(1, 7, off["i_ino"]), ("jne_imm", 1, btrfstree.ROOT_INO, skip), *_near(off, 8, skip, skip),
                b.ldx_w(1, 7, off["i_gen"]), b.stx_w(10, 1, RK + 12), b.ld_imm64(1, btrfstree.ROOT_INO | AROUND),
                b.stx_dw(10, 1, RK), *_find(off, m, "no"), skip]
    return [*out, "stays"]


def disk_program(off: dict, m: dict) -> bytes:
    """file_ioctl, solo las órdenes de un btrfs que llegan a un fichero sin abrirlo, o que ponen y quitan subvolúmenes. Las que
    leen sus tablas o un subvolumen entero: el gate, y quien es lector de todo lo que hay en custodia en ese disco."""
    order = [b.ldx_dw(2, 6, 8), b.insn(0x54, 2, 0, 0, IOC_MASK - (1 << 32))]                  # and de 32 bits
    here = [b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"), b.ldx_dw(8, 7, off["f_dentry"]), ("jeq_imm", 8, 0, "allow")]
    return _asm([
        b.ldx_dw(2, 1, 8), b.and_imm(2, 0xFF00), ("jne_imm", 2, IOC_BTRFS, "allow"),
        *_begin(m), *order, *(("jeq32_imm", 2, c, "disk") for c in (IOC_TREE, IOC_SEND, IOC_DESTROY_ID)),
        *(("jeq32_imm", 2, c, "folder") for c in (*IOC_MAKE, IOC_DESTROY)), ("ja", "allow"),
        "disk", *here, *_near(off, 8, "allow", "d"), b.st_dw(10, RK, 0), b.st_w(10, RK + 12, IS_BTRFS),
        *_find(off, m, "disk_in"), ("ja", "allow"), "disk_in",
        *_gate(off, m, "allow", "other"), "other", *_whoami(m), b.ldx_dw(1, 10, MYCG), ("jne_imm", 1, 0, "leave"),
        *order, ("jeq32_imm", 2, IOC_DESTROY_ID, "no"), *_reader(m, "allow", "no_read", disk=True), ("ja", "no_read"),
        "folder", *here, *_walk(off, m, ROOT_A, DEPTH_A, "a"), b.ldx_dw(1, 10, ROOT_A), ("jne_imm", 1, 0, "no"),
        *order, ("jne32_imm", 2, IOC_DESTROY, "out"), *here, b.ldx_dw(7, 8, off["d_inode"]), ("jeq_imm", 7, 0, "out"),
        *_near(off, 8, "out", "f"), b.ldx_w(1, 7, off["i_gen"]), b.stx_w(10, 1, RK + 12),
        b.ldx_dw(1, 7, off["i_ino"]), b.ld_imm64(2, HOLDS), b.or_reg(1, 2), b.stx_dw(10, 1, RK),
        *_find(off, m, "no"),
        "out", *_outside(m),
        *_end(m, _deny(m, b.mov_imm(7, READ_MARK), "no_read", None), _deny(m, b.mov_imm(7, NAMES_MARK), "no"), _leave(m))])


def errno_exdev() -> int:
    return 18                                  # EXDEV de Linux, no el de donde se ensamble


def mount_program(off: dict, m: dict, flags_arg: int | None) -> bytes:
    """sb_mount y move_mount: nada encima de lo que está en custodia, en el espacio de montajes de PID 1. systemd prepara
    cada unidad en el suyo."""
    flags = [] if flags_arg is None else [b.ldx_dw(1, 6, 8 * flags_arg), b.and_imm(1, MS_NOT_ON_TOP), ("jne_imm", 1, 0, "allow")]
    return _asm([
        *_begin(m), *flags, b.ldx_dw(1, 6, 8), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(8, 1, off["p_dentry"]),
        *_walk(off, m, ROOT_A, DEPTH_A, "a"), *_if_zero(ROOT_A, "allow"),
        b.call(b.HELPER_CURRENT_TASK_BTF), b.ldx_dw(1, 0, off["nsproxy"]), ("jeq_imm", 1, 0, "no"),
        b.ldx_dw(1, 1, off["mnt_ns"]), ("jeq_imm", 1, 0, "no"), b.ldx_w(1, 1, off["mntns_inum"]), b.ldx_dw(2, 10, S_NS),
        ("jeq_reg", 1, 2, "no"), *_end(m, _deny(m, b.mov_imm(7, MOUNT_MARK), "no"))])


def _task_reader(off: dict, m: dict, task: list, none: str, tag: str) -> list:
    """CUR = el cgroup lector que contiene a esa tarea (`task` la deja en r1); a `none`, si no está en ninguno."""
    return [*task, ("jeq_imm", 1, 0, none), b.ldx_dw(1, 1, off["cgroups"]), ("jeq_imm", 1, 0, none),
            b.ldx_dw(1, 1, off["dfl_cgrp"]), ("jeq_imm", 1, 0, none), b.ldx_dw(7, 1, off["cg_kn"]),
            *_kn_reader(off, m, none, tag)]


def _kn_reader(off: dict, m: dict, none: str, tag: str, init: str | None = None) -> list:
    """Sube desde el nodo de cgroup de r7: CUR = el primero que es de un lector; a `none`, si ninguno. Con `init`, también vale
    el de una sala, y a `init`, si antes está el de PID 1. Gasta r0-r5 y r7-r9."""
    loop, hit = f"{tag}_loop", f"{tag}_hit"
    return [b.st_dw(10, RDK + 8, 0), b.mov_imm(9, 0),
            loop, ("jeq_imm", 7, 0, none),
            b.mov_reg(8, 7), b.add_imm(8, off["kn_id"]), *_probe(CUR, 8, 8),
            b.ldx_dw(1, 10, CUR), b.stx_dw(10, 1, RDK), ("jeq_imm", 1, 0, none),
            *([b.ldx_dw(2, 10, S_INIT), ("jeq_reg", 1, 2, init), *_lookup(m["rooms"], RDK), ("jne_imm", 0, 0, hit)]
              if init else []),
            *_lookup(m["readers"], RDK), ("jne_imm", 0, 0, hit),
            b.mov_reg(8, 7), b.add_imm(8, off["kn_parent"]), *_probe(TMP, 8, 8), b.ldx_dw(7, 10, TMP),
            b.add_imm(9, 1), ("jgt_imm", 9, 15, none), ("ja", loop),
            hit]


def _inside(slot: int, yes: str) -> list:
    """A `yes`, si el cgroup de [r10+slot] es el de quien llama o lo contiene."""
    out = [b.call(b.HELPER_CGROUP_ID), b.ldx_dw(1, 10, slot), ("jeq_reg", 0, 1, yes)]
    for level in range(1, 7):
        out += [b.mov_imm(1, level), b.call(b.HELPER_ANCESTOR_CGROUP), b.ldx_dw(1, 10, slot), ("jeq_reg", 0, 1, yes)]
    return out


def trace_program(off: dict, m: dict, traceme: bool = False) -> bytes:
    """ptrace_access_check (también /proc/PID/mem, pidfd_getfd, process_vm_readv y perf) y ptrace_traceme."""
    rooms = [*_if_zero(S_ROOMS, "no_rooms"), *_target(off, m, 0), *_whoami(m),
             b.ldx_dw(1, 10, T_CG), b.ldx_dw(2, 10, MYCG), ("jne_reg", 1, 2, "other"), ("jne_imm", 1, 0, "allow"), "no_rooms"]
    other = ["other"] if traceme else [
        "other", ("jne_imm", 1, 0, "no"), b.ldx_dw(1, 6, 8), b.and_imm(1, MODE_ATTACH), ("jeq_imm", 1, 0, "allow")]
    asks = [] if traceme else [b.ldx_dw(1, 6, 8), b.and_imm(1, MODE_ATTACH_OR_REAL), ("jeq_imm", 1, 0, "allow")]
    if traceme:                                # quien va a poder leerme es el otro
        readers = [*_task_reader(off, m, [b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(1, 0)], "allow", "r"),
                   b.ldx_dw(1, 10, CUR), b.stx_dw(10, 1, T_CG),
                   *_task_reader(off, m, [b.ldx_dw(1, 6, 0)], "no", "p"),
                   b.ldx_dw(1, 10, CUR), b.ldx_dw(2, 10, T_CG), ("jeq_reg", 1, 2, "allow"), ("ja", "no")]
    else:
        readers = [*_task_reader(off, m, [b.ldx_dw(1, 6, 0)], "allow", "r"), *_inside(CUR, "allow"), ("ja", "no")]
    return _asm([
        *_begin(m), *asks, *rooms, *_if_zero(S_READERS, "allow"), *readers, *other,
        ("ja", "no"), *_end(m, _deny(m, b.mov_imm(7, TRACE_MARK), "no", None))])


def signal_program(off: dict, m: dict) -> bytes:
    """task_kill: las señales que vuelcan la memoria de un proceso de sala, solo desde ella o de PID 1."""
    mask = sum(1 << s for s in DUMP_SIGNALS)
    return _asm([
        *_begin(m), *_if_zero(S_ROOMS, "allow"), b.ldx_dw(1, 6, 16), ("jgt_imm", 1, 31, "allow"),
        b.mov_imm(2, 1), b.lsh_reg(2, 1), b.ld_imm64(3, mask), b.and_reg(2, 3), ("jeq_imm", 2, 0, "allow"),
        *_target(off, m, 0), *_if_zero(T_CG, "allow"), *_whoami(m),
        b.ldx_dw(1, 10, T_CG), b.ldx_dw(2, 10, MYCG), ("jeq_reg", 1, 2, "allow"),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, "allow"), ("ja", "no"),
        *_end(m, _deny(m, b.mov_imm(7, TRACE_MARK), "no", None))])


def fork_program(off: dict, m: dict) -> bytes:
    """task_alloc: el hijo o el hilo nuevo lleva la marca de quien lo crea. Si no se le puede poner, no se crea (EAGAIN)."""
    return _asm([
        *_begin(m), *_if_zero(S_ROOMS, "allow"),
        *_mark_of(m, [b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(2, 0)], MYCG, "me"), *_if_zero(MYCG, "allow"),
        b.ldx_dw(2, 6, 0), b.ld_map_fd(1, m["marks"]), b.mov_reg(3, 10), b.add_imm(3, MYCG), b.mov_imm(4, STORAGE_CREATE),
        b.call(HELPER_TASK_STORAGE_GET), ("jne_imm", 0, 0, "allow"), b.mov_imm(0, -11), b.exit_(),
        "allow", b.mov_imm(0, 0), b.exit_()])


def socket_program(off: dict, m: dict, datagram: bool = False) -> bytes:
    """unix_stream_connect y unix_may_send: una sala solo habla consigo misma, y nadie de fuera con ella."""
    sk = [b.ldx_dw(7, 6, 8), ("jeq_imm", 7, 0, "allow")]
    if datagram:
        sk += [b.ldx_dw(7, 7, off["sock_sk"]), ("jeq_imm", 7, 0, "allow")]
    return _asm([
        *_begin(m), *_if_zero(S_ROOMS, "allow"), *sk,
        # el cgroup de un socket es el de quien lo creó; un valor impar no es un cgroup (sin él: de fuera)
        b.add_imm(7, off["sk_cgrp"]), *_probe(TMP, 8, 7), b.ldx_dw(7, 10, TMP), ("jeq_imm", 7, 0, "known"),
        b.mov_reg(1, 7), b.and_imm(1, 1), ("jne_imm", 1, 0, "known"),
        b.add_imm(7, off["cg_kn"]), *_probe(TMP, 8, 7), b.ldx_dw(7, 10, TMP), ("jeq_imm", 7, 0, "known"),
        b.add_imm(7, off["kn_id"]), *_probe(T_CG, 8, 7),
        "known", *_whoami(m), b.ldx_dw(1, 10, MYCG), b.ldx_dw(2, 10, T_CG), ("jeq_reg", 1, 2, "allow"),
        ("jne_imm", 1, 0, "no"), *_lookup(m["rooms"], T_CG), ("jeq_imm", 0, 0, "allow"), ("ja", "no"),
        *_end(m, _deny(m, b.mov_imm(7, SOCKET_MARK), "no", MYROOT))])


def cgroup_program(off: dict, m: dict) -> bytes:
    """inode_permission, solo la escritura en cgroup.procs y cgroup.threads, que también se pide al crear un proceso ya dentro:
    en el cgroup de una sala o de un lector no mete procesos más que systemd (PID 1 o lo que aún está en el cgroup de PID 1) o
    quien ya está dentro; en el de PID 1, solo él y los suyos."""
    return _asm([
        b.ldx_dw(2, 1, 8), b.and_imm(2, 2), ("jeq_imm", 2, 0, "allow"),                       # MAY_WRITE
        b.ldx_dw(2, 1, 0), ("jeq_imm", 2, 0, "allow"), b.ldx_dw(3, 2, off["i_sb"]), ("jeq_imm", 3, 0, "allow"),
        b.ldx_dw(3, 3, off["s_magic"]), ("jne_imm", 3, CG2_MAGIC, "allow"),
        *_begin(m), b.ldx_dw(1, 10, S_READERS), b.ldx_dw(2, 10, S_ROOMS), b.or_reg(1, 2), ("jeq_imm", 1, 0, "allow"),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, "allow"),
        b.ldx_dw(1, 6, 0), b.ldx_dw(7, 1, off["i_private"]), ("jeq_imm", 7, 0, "allow"),
        b.add_imm(7, off["kn_name"]), *_probe(TMP, 8, 7), b.ldx_dw(7, 10, TMP), ("jeq_imm", 7, 0, "allow"),
        b.add_imm(7, 4), *_probe(TMP, 8, 7), b.ldx_dw(1, 10, TMP),                             # tras «cgro»
        b.ld_imm64(2, int.from_bytes(b"up.procs", sys.byteorder)), ("jeq_reg", 1, 2, "enter"),
        b.ld_imm64(2, int.from_bytes(b"up.threa", sys.byteorder)), ("jne_reg", 1, 2, "allow"),
        "enter", b.ldx_dw(1, 6, 0), b.ldx_dw(7, 1, off["i_private"]),
        *_kn_reader(off, m, "allow", "k", "init"),
        *_inside(CUR, "allow"),
        "init", *_inside(S_INIT, "allow"), ("ja", "no"),
        *_end(m, _deny(m, b.mov_imm(7, TRACE_MARK), "no", None))])


def program(hook: str, off: dict, m: dict) -> bytes:
    """El programa de ese gancho."""
    if hook in ("file_open", "file_receive"):
        return open_program(off, m, hook == "file_receive")
    if hook in ("inode_rename", "inode_link"):
        return move_program(off, m, hook == "inode_link")
    if hook in ("sb_mount", "move_mount"):
        return mount_program(off, m, 3 if hook == "sb_mount" else None)
    if hook in ("ptrace_access_check", "ptrace_traceme"):
        return trace_program(off, m, hook == "ptrace_traceme")
    if hook in ("unix_stream_connect", "unix_may_send"):
        return socket_program(off, m, hook == "unix_may_send")
    if hook in DISK_HOOKS:
        return disk_program(off, m)
    one = {"inode_setattr": attr_program, "task_kill": signal_program, "task_alloc": fork_program, ENTER_HOOK: cgroup_program}
    if hook in one:
        return one[hook](off, m)
    return name_program(off, m, removes=hook in ("inode_unlink", "inode_rmdir"), makes_dir=hook == "inode_mkdir")


# ── lo que se mira fuera del núcleo ──────────────────────────────────────────
class Refused(OSError):
    """Una carpeta, una sala o un lector que no se puede poner. El motivo, ya traducido, en str()."""

    def __init__(self, why: str, code: int = errno.EINVAL):
        super().__init__(code, why)
        self.why = why

    def __str__(self) -> str:
        return self.why


# lo que el sistema necesita leer para arrancar y para dejar entrar: ni en custodia ni dentro de algo en custodia
NEEDED = ("/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/run", "/tmp", "/var/tmp",
          "/var/log", "/var/lib/dpkg", "/var/lib/rpm", "/var/lib/systemd", "/var/lib/dbus", "/var/cache", "/root", "/nix")
# de esos, los que tampoco admiten una carpeta en custodia dentro
WHOLE = ("/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/run", "/tmp", "/var/tmp",
         "/var/lib/dpkg", "/var/lib/rpm", "/var/lib/systemd", "/var/lib/dbus", "/nix")


def _ident(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def _above(path: str) -> list[tuple[int, int]]:
    """Las identidades de `path` y de todo lo que lo contiene, ya resuelto."""
    out, here = [], os.path.realpath(path)
    while True:
        got = _ident(here)
        if got is not None:
            out.append(got)
        if here == os.path.dirname(here):
            return out
        here = os.path.dirname(here)


def _homes() -> list[str]:
    """Las carpetas personales de las cuentas con las que se entra: de ahí lee sshd las llaves."""
    import pwd
    try:
        return [p.pw_dir for p in pwd.getpwall() if p.pw_dir and os.path.basename(p.pw_shell) not in
                ("nologin", "false", "true", "sync", "shutdown", "halt")]
    except OSError:
        return []


def _own_dirs() -> list[str]:
    from arx import config
    return [str(config.config_dir()), str(config.state_dir()), os.path.dirname(os.path.dirname(os.path.realpath(__file__)))]


def refused(path: str) -> str | None:
    """Por qué no se puede poner esa carpeta en custodia, aunque se pida: el servidor o Arx la necesitan. None, si se puede."""
    why = _reason(path)
    return why and tr("{p} cannot go into custody: {why}", p=path, why=why)


def _reason(path: str) -> str | None:
    mine = _ident(path)
    if mine is None:
        return tr("it cannot be read")
    own = _own_dirs()
    for need in (*NEEDED, *own, *_homes()):
        if mine in _above(need) and _ident(need) is not None:
            return tr("the server needs {n} to start or to let people in", n=need)
    around = _above(path)
    for whole in (*WHOLE, *own):
        if _ident(whole) in around:
            return tr("it is inside {n}, which the server needs", n=whole)
    return None


BTRFS_FID = 0x4D                   # el tipo de sus identificadores de fichero: inodo, subvolumen y generación
FS_MAGIC = {0xEF53: "ext4", 0x58465342: "xfs", 0xF2F52010: "f2fs", b.BTRFS_MAGIC: "btrfs", 0x01021994: "tmpfs"}


def _fs_of(fd: int) -> str | None:
    """El sistema de ficheros de lo abierto en `fd`, también si está en otro espacio de montajes. None: uno que no vale."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    buf = ctypes.create_string_buffer(256)
    if libc.fstatfs(int(fd), buf) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return FS_MAGIC.get(struct.unpack_from("@l", buf.raw)[0] & 0xFFFFFFFF)


def _disk_id(dev: int) -> str:
    """El UUID del sistema de ficheros del disco `dev`, que no cambia al arrancar como su número. "": no se sabe (tmpfs no
    tiene, y no pasa de un arranque a otro). `dev` es el del montaje, que en btrfs no es el de `stat`."""
    if not os.major(dev):
        return _btrfs_id(dev)
    try:
        with open(f"/run/udev/data/b{os.major(dev)}:{os.minor(dev)}", encoding="ascii", errors="replace", newline="\n") as f:
            return next((row[13:].strip() for row in f if row.startswith("E:ID_FS_UUID=")), "")
    except OSError:
        return ""


def name_of(uuid: str) -> int | None:
    """The disk with that UUID in a key of `roots` in place of its number, which can change each time it is mounted: the four
    words of super_block.s_uuid together, with the bit that no number has. None: the text is not a whole UUID, or is zero."""
    try:
        raw = bytes.fromhex(uuid.replace("-", ""))
    except ValueError:
        return None
    if len(raw) != 16 or not any(raw):
        return None
    one, two, three, four = struct.unpack("<4I", raw)
    return one ^ two ^ three ^ four | NAME_BIT


def _btrfs_id(dev: int) -> str:
    """El UUID del btrfs montado con ese número, preguntado en cualquiera de sus montajes. "": no es un btrfs, o no contesta."""
    top = {at: (disk, kind) for at, disk, _top, kind in _mounts("self")}       # the last one of each place, the one on top
    for at, seen in top.items():
        if seen != (f"{os.major(dev)}:{os.minor(dev)}", "btrfs"):
            continue
        with contextlib.suppress(OSError):
            fd = os.open(at, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                got = b.super_dev_of(fd)
                if got is None or _mount_dev(got) == dev:      # not what is mounted over a folder above it
                    return btrfstree.fsid(fd)
            finally:
                os.close(fd)
    return ""


def _handle(fd: int) -> tuple[int, bytes]:
    """El identificador de fichero de lo abierto en `fd` (vale con O_PATH): su tipo y sus datos."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    buf, mount = ctypes.create_string_buffer(struct.pack("<Ii", 128, 0), 136), ctypes.c_int()
    if libc.name_to_handle_at(int(fd), b"", buf, ctypes.byref(mount), 0x1000) != 0:            # AT_EMPTY_PATH
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    size, shape = struct.unpack_from("<Ii", buf.raw)
    return shape, buf.raw[8:8 + size]


def _generation(fd: int, kind: str, ino: int) -> int:
    """inode->i_generation de lo abierto en `fd`, de su identificador de fichero."""
    shape, raw = _handle(fd)
    size = len(raw)
    if kind == "tmpfs" and size >= 12:
        gen, low, high = struct.unpack_from("<III", raw)
        got = low | high << 32
    elif shape == 1 and size >= 8:                                                             # FILEID_INO32_GEN
        got, gen = struct.unpack_from("<II", raw)
    elif shape == 0x81 and size >= 12:                                                         # el de 64 bits de xfs
        got, gen = struct.unpack_from("<QI", raw)
    elif shape == BTRFS_FID and size >= 20:
        got, _sub, gen = struct.unpack_from("<QQI", raw)
    else:
        raise OSError(errno.EOPNOTSUPP, "unknown file handle")
    if got != ino:
        raise OSError(errno.ESTALE, "the file handle is of another file")
    return gen


def _key(fd: int) -> bytes:
    """La clave de `roots` de lo abierto en `fd`. Refused, si su sistema de ficheros no sirve."""
    kind = _fs_of(fd)
    if kind is None:
        from arx.modules import fusefence
        raise Refused(tr("custody does not work on {fs}: it has other ways to the same file ({ok} do work)",
                         fs=(fusefence.mount_of_fd(fd) or {}).get("fstype") or "?", ok=", ".join(FS_OK)), errno.EOPNOTSUPP)
    st = os.fstat(fd)
    return ROOT_KEY.pack(st.st_ino, b.kernel_dev_of(fd, st.st_dev) & 0xFFFFFFFF, _generation(fd, kind, st.st_ino))


def _subvolume(fd: int) -> int:
    """El id del subvolumen de lo abierto en `fd`, que es de un btrfs."""
    shape, raw = _handle(fd)
    if shape != BTRFS_FID or len(raw) < 20:
        raise OSError(errno.EOPNOTSUPP, "unknown file handle")
    return struct.unpack_from("<Q", raw, 8)[0]


def _on_btrfs(fd: int) -> bool:
    try:
        return _fs_of(fd) == "btrfs"
    except OSError:
        return False


def _mount_dev(dev: int) -> int:
    """A disk number of the kernel, as `stat` and the list of mounts give it."""
    return os.makedev(dev >> 20, dev & 0xFFFFF)


def _disk_of(key: bytes, now: Root) -> int:
    """El número del montaje de una carpeta: el de `stat`, o el que ve el núcleo si aquel es el de un subvolumen."""
    return now.dev if os.major(now.dev) else _mount_dev(ROOT_KEY.unpack(key)[1])


def _mounted(dev: int) -> bool:
    return any(disk == f"{os.major(dev)}:{os.minor(dev)}" for _at, disk, _top, _kind in _mounts("self"))


class Tree(NamedTuple):
    """Lo de una carpeta de un btrfs: su subvolumen, los de dentro (de cada uno, la clave de su raíz) y las claves de valor 0.
    `names`: the path of every subvolume inside, also of those that get no key."""
    sub: int
    inside: dict[int, bytes]
    marks: dict[bytes, int]
    names: dict[int, str] | None = None

    def without(self, have) -> list[str]:
        """The subvolumes inside whose key is not among those: closed by their path, and their snapshots are not."""
        names = self.names or {}
        return [names.get(x, str(x)) for x in {**self.inside, **names} if self.inside.get(x) not in have]


def _tree(fd: int, key: bytes, r: Root, ask: bool = False) -> tuple[Tree, list[str]]:
    """(lo que hay que saber de esa carpeta en su btrfs, dónde más está: los subvolúmenes que son copias suyas). Refused, si
    otro fichero ajeno tiene su mismo inodo y generación: su clave lo cerraría también. `ask` es al ponerla en custodia: Refused
    también si está en uso en otro subvolumen, y con todo ya escrito en el disco, porque la generación solo crece y después no
    puede aparecer otro igual."""
    ino, dev, _gen = ROOT_KEY.unpack(key)
    sub = _subvolume(fd)
    at = os.open(f"/proc/self/fd/{fd}" if r.is_dir else os.path.dirname(r.path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if ask:
            _sync(at)
        subs, refs = btrfstree.subvolumes(at), btrfstree.places(at)
        inside = btrfstree.under(at, refs, sub, ino) if r.is_dir else []
        if ask and len(inside) > MAX_SUBVOLS:
            raise Refused(tr("{p} has {n} btrfs subvolumes inside, and custody takes up to {max}", p=r.path, n=len(inside),
                             max=MAX_SUBVOLS), errno.E2BIG)
        live = _live_subvolumes(dev) if ask else set()
        copies, keys = [], {}
        names = {x: _subvolume_path(at, refs, x) for x in inside}
        for tree, number in ((sub, ino), *((x, btrfstree.ROOT_INO) for x in inside[:MAX_SUBVOLS])):
            same, other = btrfstree.twins(at, subs, tree, number)
            other = [x for x in other if x not in inside]                  # lo de dentro se cierra igual
            name = names.get(tree, r.path)
            if other and not ask and tree != sub:      # por su ruta está cerrado; sin su clave, sus instantáneas no
                continue
            if other:
                raise Refused(tr("{p} cannot be told apart from another file of its disk (in the subvolume {q}); create it again, "
                                 "move what it holds there and put the new one in custody", p=name,
                                 q=_subvolume_path(at, refs, other[0])), errno.EEXIST)
            for x in same:
                if x in inside:
                    continue
                where = _subvolume_path(at, refs, x)
                if ask and not btrfstree.descends(subs, x, tree) and (x in live or not (sub in live or subs[x].fixed)):
                    raise Refused(tr("{p} is a copy of what is in use in the subvolume {q}, and custody would close both; put that "
                                     "one in custody instead", p=name, q=where), errno.EEXIST)
                if where not in copies:
                    copies.append(where)
            if tree != sub:
                keys[tree] = ROOT_KEY.pack(btrfstree.ROOT_INO, dev, _gen_in(at, tree, btrfstree.ROOT_INO))
        marks = {ROOT_KEY.pack(0, dev, IS_BTRFS): 0}
        for tree, ref in btrfstree.around(refs, sub):
            marks[ROOT_KEY.pack(btrfstree.ROOT_INO | AROUND, dev, _gen_in(at, tree, btrfstree.ROOT_INO))] = 0
            marks[ROOT_KEY.pack(ref.dirid | HOLDS, dev, _gen_in(at, ref.parent, ref.dirid))] = 0
        return Tree(sub, keys, marks, names), copies
    finally:
        os.close(at)


def _gen_in(fd: int, tree: int, ino: int) -> int:
    got = btrfstree.inode(fd, tree, ino)
    if got is None:
        raise OSError(errno.ESTALE, "the inode is not in its subvolume")
    return got.gen & 0xFFFFFFFF


def _subvolume_path(fd: int, refs: dict, tree: int) -> str:
    """El nombre de un subvolumen desde el de arriba, como lo da `btrfs subvolume list`."""
    parts: list[bytes] = []
    for _sub, ref in btrfstree.around(refs, tree):
        parts.insert(0, (btrfstree.path_in(fd, ref.parent, ref.dirid) or b"") + ref.name)
    return os.fsdecode(b"/".join(parts)) or "/"


def _live_subvolumes(dev: int) -> set[int]:
    """Los subvolúmenes montados por su cuenta de ese disco (con el número que ve el núcleo)."""
    out: set[int] = set()
    want = f"{dev >> 20}:{dev & 0xFFFFF}"
    for table in ("self", "1"):
        with contextlib.suppress(OSError), open(f"/proc/{table}/mountinfo", encoding="utf-8", errors="surrogateescape",
                                                newline="\n") as f:
            for ln in f.read().split("\n"):
                row = ln.split(" ")
                if len(row) > 6 and row[2] == want:
                    out |= {int(x[9:]) for x in row[-1].split(",") if x.startswith("subvolid=") and x[9:].isdigit()}
    return out


def _sync(fd: int) -> None:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.syncfs(int(fd)) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _bits(keys) -> tuple[int, int]:
    """Los filtros de inodos y de discos de esas claves."""
    inos = devs = 0
    for k in keys:
        ino, dev, _gen = ROOT_KEY.unpack(k)
        devs |= 1 << ((dev + (dev >> 20)) & 63)
        if ino and not ino & (HOLDS | AROUND):
            inos |= 1 << (ino & 63)
    return inos, devs


def _cgroot() -> str:
    from arx import cgroupfs
    got = cgroupfs.cgroup2_mount()
    if got is None:
        raise Refused(tr("this server has no cgroup v2"), errno.EOPNOTSUPP)
    return got[0]


def _cgroup_dir(cgid: int) -> str | None:
    """La carpeta del cgroup con ese identificador, que es su inodo."""
    for here, dirs, _files in fswalk.tree(_cgroot()):
        try:
            if os.stat(here).st_ino == cgid:
                return here
        except OSError:
            dirs[:] = []
    return None


def _ints(path: str) -> list[int]:
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            return [int(x) for x in f.read().split("\n") if x]
    except (OSError, ValueError):
        return []


def _init_cgroup() -> int:
    """El id del cgroup de PID 1, si es uno solo suyo (/init.scope), o 0."""
    try:
        with open("/proc/1/cgroup", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            path = next(ln[3:] for ln in f.read().split("\n") if ln.startswith("0::"))
        return 0 if path in ("", "/") else os.stat(_cgroot() + path).st_ino
    except (OSError, StopIteration):
        return 0


def _pids() -> list[int]:
    return [int(x) for x in os.listdir("/proc") if x.isdigit()]


def _comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read().rstrip("\n")
    except OSError:
        return ""


def _mounts(who) -> list[tuple[str, str, str, str]]:
    """Los montajes que ve ese proceso: dónde, disco, raíz y tipo."""
    with open(f"/proc/{who}/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        rows = [ln.split(" ") for ln in f.read().split("\n") if ln]
    return [(fusefence._unescape(r[4]), r[2], fusefence._unescape(r[3]), r[r.index("-") + 1]) for r in rows]


def _own_tmp(pid: int) -> list[int]:
    """Las carpetas temporales que son solo de ese proceso (un tmpfs propio, o las de PrivateTmp): descriptores O_PATH. Solo
    esas se vacían al cerrar su sala; una del servidor, o una carpeta cualquiera puesta en su sitio, no es suya."""
    host = {dev for _at, dev, _top, _kind in _mounts(1)}
    mine = {at: (dev, top, kind) for at, dev, top, kind in _mounts(pid)}        # el último de cada sitio, el de encima
    out = []
    for name in TMP_DIRS:
        dev, top, kind = mine.get("/" + name, ("", "", ""))
        # la de un btrfs no se usa: una instantánea hecha mientras tanto guardaría lo que haya en ella
        if kind == "tmpfs" and top == "/" and dev not in host or \
                "/systemd-private-" in top and top.endswith("/tmp") and kind != "btrfs":
            fd = _open_tmp(pid, name)
            if fd is None:
                b.close_fds(out)
                raise Refused(tr("the temporary folder of the room could not be opened"), errno.EBUSY)
            out.append(fd)
    return out


def _open_tmp(pid: int, name: str) -> int | None:
    """La carpeta `name` como la ve ese proceso: un descriptor O_PATH, o None. No se sigue ningún enlace al final."""
    got = fusefence.resolve(f"/proc/{pid}/root", "/" + name, pid=pid, follow=False)
    if got is None:
        return None
    fd, st, _real = got
    if stat.S_ISDIR(st.st_mode):
        return fd
    os.close(fd)
    return None


def _empty_dir(fd: int) -> None:
    """Quita lo que hay en la carpeta de `fd`, por descriptores, sin seguir enlaces ni pasar a otro montaje. Lo que otro
    quite a la vez (systemd, al acabar la unidad) no es un error. OSError, si algo se queda."""
    def enter(at: int, name: str) -> tuple[int, str, list[str]]:
        """(descriptor, nombre, subcarpetas), ya sin lo que no es carpeta."""
        here = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=at)
        try:
            if textio.fd_mnt_id(here) != mount:
                raise OSError(errno.EBUSY, os.strerror(errno.EBUSY), name)
            with os.scandir(here) as it:
                names = [(e.name, e.is_dir(follow_symlinks=False)) for e in it]
            for n, is_dir in names:
                if not is_dir:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(n, dir_fd=here)
        except BaseException:
            os.close(here)
            raise
        return here, name, [n for n, is_dir in names if is_dir]
    mount = textio.fd_mnt_id(fd)
    levels = [enter(fd, ".")]
    try:
        while levels:
            here, name, todo = levels[-1]
            if todo:
                with contextlib.suppress(FileNotFoundError):
                    levels.append(enter(here, todo.pop()))
                continue
            os.close(levels.pop()[0])
            if levels:
                with contextlib.suppress(FileNotFoundError):
                    os.rmdir(name, dir_fd=levels[-1][0])
    finally:
        b.close_fds(at for at, _name, _todo in levels)


def orphaned_sets(skip: str | None = None) -> list[str]:
    """Los conjuntos del gate con programas de custodia cuyo gate ya no vive y que siguen ocupados: niegan lo mismo que
    cuando vivía, y no los recoge nadie. `skip`: uno que no se mira. Lo que no se puede leer no se cuenta aquí."""
    from arx.modules import selfprotect
    out = []
    try:
        sets = [p for p in b.secret_sets() if p != skip]
    except OSError as e:
        vitals.swallowed("custodybook.orphaned_sets", e)
        return out
    for path in sets:
        try:
            if any(n.startswith(PIN) and not n.startswith(PIN_MAP) for n in os.listdir(path)) and \
                    selfprotect._set_occupied(path) and not _owner_lives(path):
                out.append(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            vitals.swallowed("custodybook.orphaned_sets", e)
    return out


def _owner_lives(path: str) -> bool:
    """¿Vive alguno de los procesos que ese conjunto tiene por suyos?"""
    from arx.modules import selfprotect
    fd = b.obj_get(os.path.join(path, "who"), b.BPF_F_RDONLY)
    try:
        keys = list(b.map_items(fd, 16, 4, b.MAX_WHO))
    finally:
        b.close_fds([fd])
    for k in keys:
        tgid, _role, start = struct.unpack("<IIQ", k)
        st = selfprotect._stat(tgid)
        if st and st[1] == start:
            return True
    return False


# ── buscar lo que ya no está en su ruta ──────────────────────────────────────
def _beside(r: Root) -> list[str]:
    """Las rutas en que quedaría si alguna carpeta de las de su ruta, o ella misma, tuviera ahora otro nombre en el mismo
    sitio: solo las que tienen allí su inodo. No entra en los montajes de sistemas de ficheros que la custodia no admite."""
    try:
        skip = {at for at, _dev, _top, kind in _mounts("self") if kind not in FS_OK}
    except OSError:
        return []
    parts, out = [x for x in r.path.split("/") if x], []
    for i in range(len(parts)):
        top, rest = "/" + "/".join(parts[:i]), "/".join(parts[i + 1:])
        try:
            with os.scandir(top) as it:
                near = [e.name for _n, e in zip(range(NEAR), it) if e.name != parts[i]
                        and (e.is_dir(follow_symlinks=False) if rest or r.ino == btrfstree.ROOT_INO else e.inode() == r.ino)]
        except OSError:
            continue
        for name in near:
            at = os.path.join(top, name)
            if at in skip:
                continue
            at = os.path.join(at, rest) if rest else at
            try:
                st = os.lstat(at)
                if st.st_ino == r.ino and (rest or r.ino == btrfstree.ROOT_INO or st.st_dev == os.stat(top).st_dev):
                    out.append(at)
            except OSError:
                continue
    return out


def _disk_gone(r: Root) -> bool:
    """¿Se sabe que su disco no está montado? Solo si se sabe cuál es y todos los que hay dicen el suyo; uno
    que tapa del todo otro montaje no puede decirlo, y no cuenta."""
    if not r.fs:
        return False
    try:
        rows = _mounts("self")
        seen = set({at: disk for at, disk, _top, _kind in rows}.values())
        ids = {d: _disk_id(os.makedev(*map(int, d.split(":"))))
               for d in {d for _at, d, _top, kind in rows if kind in FS_OK and kind != "tmpfs"}}
        here = {i for d, i in ids.items() if i or d in seen}
    except (OSError, ValueError):
        return False
    return bool(here) and "" not in here and r.fs not in here


def _disks(r: Root) -> tuple[list[str], set[str]]:
    """(por dónde empezar a buscarla, los sitios donde hay otro montaje): su disco. Si no se sabe cuál es, el del número que
    tenía y el de lo que queda de su ruta."""
    rows = _mounts("self")
    disks = {where: os.makedev(*map(int, d.split(":"))) for where, d, _top, kind in rows if kind in FS_OK}
    here = r.path
    while True:
        here = os.path.dirname(here)
        got = _ident(here)
        if got is not None or here == "/":
            break
    tops = []
    same = [dev for dev in set(disks.values()) if _disk_id(dev) == r.fs] if r.fs else []
    for dev in dict.fromkeys(same or (r.dev, got[0] if got else r.dev)):
        at = sorted((len(top), len(where), where, top, kind) for where, _d, top, kind in rows if disks.get(where) == dev)
        seen: list[str] = []                           # en btrfs cada montaje puede enseñar otra parte del disco
        for _n, _m, where, top, _kind in at if at and at[0][4] == "btrfs" else at[:1]:
            if not any(top == x or top.startswith(x.rstrip("/") + "/") for x in seen):
                seen.append(top)
                tops.append(where)
    return tops, {where for where, _d, _t, _k in rows}


def _is_it(path: str, r: Root, sub: int | None) -> bool:
    """¿Lo de esa ruta es la carpeta, y no otra raíz de subvolumen ni la copia que guarda una instantánea? `sub`: el subvolumen
    en que se la vio; None: no se sabe, o no es de un btrfs."""
    if os.lstat(path).st_ino != r.ino:
        return False
    if sub is None:
        return True
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return _on_btrfs(fd) and _subvolume(fd) == sub
    finally:
        os.close(fd)


def _search(r: Root, stop, sub: int | None = None) -> str | None:
    """Su ruta de ahora, buscada por todo su disco: con su nombre, su inodo y su clase. Gasta como mucho una cuarta parte de
    un núcleo durante HUNT_S; `stop()`, si ya no hace falta. None: no aparece."""
    name = os.path.basename(r.path)
    tops, mounts = _disks(r)
    began = turn = time.monotonic()
    for top in tops:
        todo, n = [top], 0
        while todo:
            here = todo.pop()
            n += 1
            if n % 64 == 0:
                now = time.monotonic()
                if stop() or now - began > HUNT_S * 4:
                    return None
                time.sleep(min(3 * (now - turn), 1.0))
                turn = time.monotonic()
            try:
                with os.scandir(here) as it:
                    for e in it:
                        is_dir = e.is_dir(follow_symlinks=False)
                        if e.name == name and is_dir == bool(r.is_dir) and \
                                (e.inode() == r.ino or r.ino == btrfstree.ROOT_INO) and _is_it(e.path, r, sub):
                            return e.path
                        if is_dir and e.path not in mounts:
                            todo.append(e.path)
            except OSError:
                continue                               # se fue mientras se miraba
    return None


def _files_in(fd: int):
    """Unos cuantos ficheros normales de dentro de la carpeta de `fd`, en su mismo montaje: descriptores O_PATH, que cierra
    quien los pide. Mira como mucho PROBE_DIRS carpetas."""
    mount = textio.fd_mnt_id(fd)
    todo, seen = [os.dup(fd)], 0
    try:
        while todo and seen < PROBE_DIRS:
            seen += 1
            at = todo.pop(0)
            try:
                here = os.open(f"/proc/self/fd/{at}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            finally:
                os.close(at)
            try:
                with os.scandir(here) as it:
                    names = [(e.name, e.is_dir(follow_symlinks=False)) for _n, e in zip(range(NEAR), it)
                             if e.is_dir(follow_symlinks=False) or e.is_file(follow_symlinks=False)]
                for name, is_dir in sorted(names, key=lambda x: x[1]):
                    if is_dir and len(todo) >= PROBE_DIRS:
                        break
                    try:
                        got = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=here)
                    except FileNotFoundError:
                        continue
                    if textio.fd_mnt_id(got) != mount:
                        os.close(got)
                    elif is_dir:
                        todo.append(got)
                    elif stat.S_ISREG(os.fstat(got).st_mode):
                        yield got
                    else:
                        os.close(got)
            finally:
                os.close(here)
    finally:
        for at in todo:
            os.close(at)


def carry(old: str | None, new: str | None) -> None:
    """Pasa lo fijado de custodia de un conjunto del gate a otro, antes de quitar el viejo: el mismo objeto, con otro sitio,
    sin dejar de decidir. Lo que `new` ya tenga con ese nombre se queda. El viejo, si nadie está ya en él, se quita."""
    if not old or not new or old == new:
        return
    try:
        names = [n for n in os.listdir(old) if n.startswith(PIN)]
        there = set(os.listdir(new)) if names else set()
    except FileNotFoundError:
        return
    for n in sorted(names, key=lambda n: not n.startswith(PIN_MAP)):
        if n not in there:
            os.rename(os.path.join(old, n), os.path.join(new, n))
        else:
            os.unlink(os.path.join(old, n))
    from arx.modules import selfprotect
    if names and old != b.EARLY_CUSTODY and not selfprotect._set_occupied(old):
        b.discard_set(old)


def _open_all(fd: int) -> None:
    """Nothing in the map of folders: the programs that use it refuse nothing from this moment. The kernel takes its time
    to remove them, and who waits for them to go looks at what is pinned (custodyready.closed)."""
    with contextlib.suppress(OSError):
        for k in b.map_items(fd, ROOT_KEY.size, 4, MAPS["roots"][3], whole=True):
            b.map_delete(fd, k)


def let_early_go() -> None:
    """What custodyboot closed is open again."""
    if (path := b.early_custody()) is None:
        return
    fd = None
    with contextlib.suppress(OSError):
        fd = b.obj_get(os.path.join(path, PIN_MAP + "roots"))
    if fd is not None:
        try:
            _open_all(fd)
        finally:
            b.close_fds([fd])
    b.drop_early_custody()


# ── el libro ─────────────────────────────────────────────────────────────────
class Book:
    """Lo que está en custodia, en el proceso del gate. `keeper`: el selfprotect.Keeper, de donde salen el conjunto fijado
    (`sec`) y si la autoprotección decide (`sec_state`).

    Orden de los cerrojos: Desk.lock (el state_lock del Keeper) → _sweeping → _lock → Keeper._hold_lock → Keeper.lock. Lo que
    se llama desde dentro de Keeper.creating() (own_fds) no toma ninguno de aquí."""
    RETRY_S = 30.0                     # cada cuánto se vuelve a buscar lo que no estaba
    MOUNT_GAP_S = 10.0                 # lo que hay entre dos vueltas, como mínimo, por mucho que se monte: lo que llega con su
                                       # disco ya lo cierra el núcleo por el nombre del disco
    WAIT_S = 15.0                      # lo que más espera su hilo entre dos vueltas
    PROBE_S = 5.0                      # lo que se espera a la lectura de prueba de una carpeta
    HUNT_AGAIN_S, HUNT_MAX_S = 3600.0, 86400.0           # cuándo se repite la búsqueda por el disco: cada vez el doble

    def __init__(self, keeper=None):
        self.keeper = keeper
        self._lock = threading.RLock()
        self._sweeping = threading.Lock()              # una limpieza a la vez; se toma siempre antes que _lock
        self._wake = threading.Event()
        self._worker: threading.Thread | None = None
        self._over = False                             # ya se fue o lo soltó todo: su hilo no vuelve a poner nada
        self.roots: dict[int, Root] = {}
        self._away: dict[int, str] = {}
        self._at: dict[int, str] = {}                  # dónde está ahora la que no está en su ruta
        self._view: tuple[dict, dict, dict] = ({}, {}, {})   # lo de `look`: se sustituye entero
        self._new: tuple[dict, ...] = ()               # lo que se está cargando
        self._told: set[str] = set()
        self._subs: dict[int, int] = {}                # en qué subvolumen se vio cada una de las que están en un btrfs
        self._trees: dict[int, tuple[bytes, Tree]] = {}      # what was read from the tables of its disk, and with which key
        # the ones that cannot be told apart: key, reason, when the tables are read again, and the wait
        self._refused: dict[int, tuple[bytes, str, float, float]] = {}
        self._uuid: dict[int, str] = {}                # the file system behind each disk number that has no device
        self._was: dict[int, set[tuple[int, int]]] = {}      # inode and generation of what has been closed of each
        self._cut: dict[int, int] = {}                 # how many readers of each got no key for its whole disk: no room
        self._left: dict[int, list[str]] = {}          # the subvolumes inside each one that have no key of their own
        self._lost: dict[int, tuple[float, float]] = {}      # las que no están: cuándo se buscan por el disco, y la espera
        self._readers: dict[int, set[int]] = {}
        self._tmp: dict[int, list[int]] = {}           # temporal → sus carpetas abiertas: mientras, su inodo no se reutiliza
        self._ok = self._bad = None
        self._retry_at = 0.0
        self._turn, self._came = float("-inf"), False  # when the last turn was, and whether something was mounted since
        self._looked: str | None = None
        self._again: float | None = None               # cuándo se repite lo que falló al recoger lo del gate anterior
        self._names: dict[int, int] = {}               # disk number → its name (`name_of`)
        self._recalled: dict[bytes, int] = {}          # the named keys of the last start, until they are in the kernel
        self._named: tuple[tuple[int, int, int, int], ...] = ()      # the ones in the kernel now, for the next start
        self._mounts_fd = -1                           # /proc/self/mountinfo, that says when it changes
        self._settle_at = 0.0                          # y cuándo se vuelve a fijar todo en el conjunto de ahora, si falló
        self._signed = True
        self._forget()
        self._recover()

    def _forget(self) -> None:
        self.maps: dict[str, int] = {}
        self.links: dict[str, int] = {}
        self._stale: dict[str, int] = {}               # los que dejó otra versión, con mapas que esta no lee: niegan igual
        self._fresh = False                            # ¿los programas que deciden los cargó este proceso?
        self._home = self._listed = None               # dónde está fijado, y en qué `ids` están sus mapas
        self._seen: dict = {}

    # ── el sitio ──────────────────────────────────────────────────────────
    def _sec(self):
        return getattr(self.keeper, "sec", None)

    def _path(self) -> str | None:
        return getattr(self._sec(), "path", None)

    def _recover(self) -> None:
        """Lo que dejó fijado el gate anterior, que sigue decidiendo. No lanza: lo que falle se repite en `_follow`."""
        path = self._looked = self._path()
        if not path:
            return
        self._gather()
        try:
            names = [n for n in os.listdir(path) if n.startswith(PIN)]
        except OSError as e:
            vitals.swallowed("custodybook.recover", e)
            self._again = time.monotonic() + self.RETRY_S
            return
        if not names:
            return
        maps, links = {}, {}
        for hook in (*HOOKS, ENTER_HOOK, *DISK_HOOKS):
            if PIN + hook in names:
                try:
                    links[hook] = b.obj_get(os.path.join(path, PIN + hook))
                except OSError as e:
                    vitals.swallowed("custodybook.recover", e)
        from arx.modules import kshield
        try:
            for name, (kind, ks, vs, n) in MAPS.items():
                fd = maps[name] = b.obj_get(os.path.join(path, PIN_MAP + name))
                if kind != b.BPF_MAP_TYPE_TASK_STORAGE and not kshield._map_spec_ok(fd, kind, ks, vs, n, 0):
                    raise OSError(errno.EINVAL, "another shape")
        except OSError as e:
            # lo de otra versión, o a medias: sigue negando hasta que set_roots ponga lo suyo en su sitio
            vitals.swallowed("custodybook.recover", e)
            b.close_fds(maps.values())
            self._stale = links
            return
        self.maps, self.links, self._home = maps, links, path
        self._sign()
        try:
            self._settle()
            self._hold()
        except OSError as e:
            vitals.swallowed("custodybook.recover", e)
            self._again = time.monotonic() + self.RETRY_S

    def _hold(self) -> None:
        """Abre las temporales de las salas que haya y que aún no se tengan."""
        for cgid, (_root, tmp) in self._rooms().items():
            if tmp and tmp not in self._tmp:
                self._tmp[tmp] = self._find_tmp(cgid, tmp)

    def _gather(self) -> None:
        """Al conjunto de ahora, lo que quedó en los que ya no son de nadie. Se empieza por el último: lo que otro repita se
        quita. Uno que no se deja leer no impide los demás."""
        path = self._path()
        try:
            others = [p for p in reversed(b.secret_sets()) if p != path]
        except OSError as e:
            vitals.swallowed("custodybook.gather", e)
            self._again = time.monotonic() + self.RETRY_S
            return
        if (early := b.early_custody()) not in (None, path):        # what was closed before this gate started: the last to repeat it
            others.append(early)
        if others:
            from arx.modules import selfprotect
        for other in others:
            try:
                if other == early:
                    carry(other, path)
                    b.drop_early_custody()
                elif any(n.startswith(PIN) for n in os.listdir(other)) and not selfprotect._set_occupied(other):
                    carry(other, path)
            except FileNotFoundError:
                continue
            except OSError as e:
                vitals.swallowed("custodybook.gather", e)
                self._again = time.monotonic() + self.RETRY_S

    def _follow(self) -> None:
        """El conjunto del gate es otro y aquí aún no hay nada: lo que haya en él es de quien estaba antes. Y otra vez lo que
        falló al recogerlo."""
        empty = not self.maps and not self._stale
        if empty and self._path() != self._looked:
            self._recover()
        elif self._again is not None and time.monotonic() >= self._again:
            self._again = None
            if empty:
                self._recover()
                return
            if self._path():
                self._gather()
            if self.maps:
                try:
                    self._hold()
                except OSError as e:
                    vitals.swallowed("custodybook.follow", e)
                    self._again = time.monotonic() + self.RETRY_S
                if not self._signed:
                    self._sign()

    def _settle(self) -> None:
        """Los mapas, en `ids` del conjunto de ahora (solo el gate los abre para escribir), y todo fijado en él."""
        sec, path = self._sec(), self._path()
        if not self.maps or not path:
            return
        if self._listed is not sec:
            sec.guard_ids({PIN_MAP + n: b.map_info(fd)["id"] for n, fd in self.maps.items()})
            self._listed = sec
        if self._home != path and not self._stale:
            if self._home:
                try:
                    carry(self._home, path)
                except OSError as e:
                    vitals.swallowed("custodybook.settle", e)       # lo que falte se fija debajo
            here = set(os.listdir(path))
            pins = {PIN_MAP + n: fd for n, fd in self.maps.items()} | {PIN + h: fd for h, fd in self.links.items()}
            for name, fd in pins.items():
                if self._home is None or name not in here:       # sin sitio aún: son los de este proceso
                    b.replace_pin(fd, os.path.join(path, name))
            self._home = path

    def _sign(self) -> None:
        """Este proceso es el gate: le llegan los avisos de fanotify de lo que abre una sala."""
        try:
            me = os.pidfd_open(os.getpid())
            try:
                b.map_update(self.maps["gates"], struct.pack("<i", me), struct.pack("<Q", 1))
            finally:
                os.close(me)
            self._signed = True
        except OSError as e:
            vitals.swallowed("custodybook.sign", e)    # las salas no abren lo que el gate vigile: cerrado, nunca de más
            self._signed, self._again = False, time.monotonic() + self.RETRY_S

    def own_fds(self) -> list[int]:
        """Sus descriptores, también los que se están creando. Sin cerrojo: copia cada lista de una vez."""
        return [fd for d in (self.maps, self.links, self._stale, *self._new) for fd in dict(d).values()] + \
            [fd for fds in dict(self._tmp).values() for fd in list(fds)]

    # ── lo que dice ───────────────────────────────────────────────────────
    def active(self) -> bool:
        """¿Hay programas decidiendo?"""
        return bool(self.links or self._stale)

    def look(self) -> tuple[dict[int, str], dict[int, str], dict[int, str]]:
        """(absent, moved, notes) del mismo momento, sin esperar a nadie."""
        away, moved, notes = self._view
        cut = {i: text for i, text in self._unlisted().items() if i not in away}
        return away, moved, {**notes, **{i: " · ".join(x for x in (notes.get(i), text) if x) for i, text in cut.items()}}

    def _unlisted(self) -> dict[int, str]:
        """What did not get all its keys: the folders with readers that cannot use the commands that read a whole disk, and
        those with subvolumes inside that are only closed by their path. And what is said of each."""
        roots, cut, left = self.roots, self._cut, self._left
        out: dict[int, str] = {}
        for i in sorted({*cut, *left} & set(roots)):
            text = []
            if i in cut:
                text.append(tr("{n} of the services that read {p} cannot use the commands that read its whole disk: there are too "
                               "many reader services", n=cut[i], p=roots[i].path))
            if i in left:
                text.append(tr("{n} btrfs subvolumes inside {p} are closed there, but their snapshots are not: {where}",
                               n=len(left[i]), p=roots[i].path, where=", ".join(left[i][:5]) + (", ..." if left[i][5:] else "")))
            out[i] = " · ".join(text)
        return out

    def device(self, i: int) -> int | None:
        """The device number of a folder in custody as `stat` gives it now: it changes when the disk is mounted again and from
        one start of the machine to the next. None if what is at its path is not what is closed."""
        with self._lock:
            r = self.roots.get(i)
            if r is None or not self.maps:
                return None
            try:
                fd, key, now = self._resolve(r)
            except OSError:
                return None
            try:
                return now.dev if self._keys().get(key) == i else None
            finally:
                b.close_fds([fd])

    def absent(self) -> dict[int, str]:
        """Las carpetas pedidas que ahora no se protegen, con su motivo."""
        return dict(self._view[0])

    def moved(self) -> dict[int, str]:
        """Las que se protegen en otra ruta que la pedida: dónde están ahora."""
        return dict(self._view[1])

    def notes(self) -> dict[int, str]:
        """Las que se protegen con algo que el administrador debe saber: han cambiado de sitio o de disco, o el servidor las
        necesita."""
        return dict(self.look()[2])

    def disks(self) -> dict[int, str]:
        """El UUID del sistema de ficheros de cada una, para guardarlo con ella: el `fs` de su Root en el siguiente arranque."""
        return {i: r.fs for i, r in dict(self.roots).items() if r.fs}

    def orphaned(self) -> list[str]:
        """Los conjuntos de otros gates que ya no viven y siguen negando (ver orphaned_sets). Ninguno: lista vacía."""
        return orphaned_sets(self._path())

    def rooms(self) -> dict[int, int]:
        """cgroup → carpeta de cada sala abierta."""
        with self._lock:
            return {cg: root for cg, (root, _tmp) in self._rooms().items() if root}

    def closing(self) -> list[int]:
        """Los cgroups de las salas cerradas que aún tienen procesos o ficheros temporales."""
        with self._lock:
            return [cg for cg, (root, _tmp) in self._rooms().items() if not root]

    def since(self) -> int | None:
        """Desde cuándo están puestas las listas en este arranque (segundos de CLOCK_BOOTTIME). None: aún no lo están."""
        with self._lock:
            return (self._state()[6] or None) if self.maps else None

    def ready(self) -> str | None:
        """None si puede proteger; si no, el motivo, ya traducido. La primera vez carga y suelta los programas."""
        with self._lock:
            ok, why = b.available()
            if not ok:
                return why
            if self.keeper is not None and (self._path() is None or getattr(self.keeper, "sec_state", "") != "kernel"):
                return tr("custody needs Arx's self-protection, and it is not deciding in the kernel now")
            if self._ok or self.links:                 # lo recogido de otro gate ya decide: probar no diría nada más
                return None
            if self._bad and time.monotonic() < self._bad[1]:
                return self._bad[0]
            why = self._trial()
            self._ok, self._bad = why is None, None if why is None else (why, time.monotonic() + self.RETRY_S)
            return why

    def _trial(self) -> str | None:
        maps: dict[str, int] = {}
        progs: dict[str, int] = {}
        try:
            off = self._offsets()
            _cgroot()
            with self._creating():
                try:
                    self._make_maps(maps)
                    self._load(off, maps, (*HOOKS, ENTER_HOOK), progs)
                finally:
                    b.close_fds([*maps.values(), *progs.values()])
        except Refused as e:
            return str(e)
        except OSError as e:
            return tr("the kernel does not take custody's programs: {e}", e=e.strerror or e)
        return None

    # ── cargar ────────────────────────────────────────────────────────────
    def _creating(self):
        """Mientras se crean mapas, ninguno se da por su id a quien no es Arx: lo cuenta el gate, que es quien los crea."""
        hold = getattr(self.keeper, "creating", None)
        return hold() if hold is not None else contextlib.nullcontext()

    @staticmethod
    def _offsets() -> dict:
        off = offsets(b.kernel_btf())
        if off["missing"]:
            raise Refused(tr("this kernel lacks what custody needs: {w}", w=", ".join(off["missing"])), errno.EOPNOTSUPP)
        return off

    @staticmethod
    def _make_maps(maps: dict) -> None:
        for name, (kind, ks, vs, n) in MAPS.items():
            label = b"arx_c_" + bytes(name, "ascii")
            maps[name] = b.inode_storage_create(label, kind) if kind == b.BPF_MAP_TYPE_TASK_STORAGE \
                else b.map_create(ks, vs, n, label, kind)
        b.seed_tries(maps["tries"])

    @staticmethod
    def _load(off: dict, maps: dict, hooks, progs: dict) -> None:
        for hook in hooks:
            progs[hook] = b.prog_load(program(hook, off, maps), off["hooks"][hook],
                                      b"arx_c_" + hook.encode()[-9:])[0]

    def _engage(self, hooks) -> None:
        """Carga los programas de esos ganchos y los pone; los que hubiera se sueltan cuando los nuevos ya deciden. Si algo
        falla, se queda lo que había."""
        progs: dict[str, int] = {}
        links: dict[str, int] = {}
        off = self._offsets()
        path = self._path()
        before = {**self._stale, **self.links}
        self._new = (progs, links)
        try:
            with self._creating():
                self._load(off, self.maps, hooks, progs)
                for hook in hooks:
                    links[hook] = b.attach(progs[hook])
            if path:
                for hook in hooks:
                    b.replace_pin(links[hook], os.path.join(path, PIN + hook))
        except BaseException:
            for hook, fd in links.items():             # en el sitio de los nuevos, otra vez los de antes
                with contextlib.suppress(OSError):
                    if path and hook in before:
                        b.replace_pin(before[hook], os.path.join(path, PIN + hook))
                    elif path:
                        os.unlink(os.path.join(path, PIN + hook))
            self._new = ()
            b.close_fds(progs.values(), links=links.values())
            raise
        old = [before[h] for h in hooks if h in before]
        self._stale = {h: fd for h, fd in self._stale.items() if h not in hooks}
        self.links.update(links)
        self._new = ()
        b.close_fds(progs.values(), links=old)

    # ── el estado ─────────────────────────────────────────────────────────
    def _state(self) -> list[int]:
        return list(STATE.unpack(b.map_items(self.maps["state"], 4, STATE.size, 1, whole=False)[b"\0" * 4]))

    def _set_state(self, **new) -> None:
        now = self._state()
        for i, name in enumerate(("rooms", "inos", "devs", "readers", "ns", "init", "since")):
            now[i] = int(new.get(name, now[i]))
        b.map_update(self.maps["state"], b"\0" * 4, STATE.pack(*now))

    def _keys(self) -> dict[bytes, int]:
        """The ones by the number of their disk: the named ones are the same folders again."""
        return {k: v for k, v in self._all_keys().items() if not ROOT_KEY.unpack(k)[1] & NAME_BIT}

    def _all_keys(self) -> dict[bytes, int]:
        return {k: struct.unpack("<I", v)[0] for k, v in
                b.map_items(self.maps["roots"], ROOT_KEY.size, 4, MAPS["roots"][3], whole=True).items()}

    def _rooms(self) -> dict[int, tuple[int, int]]:
        if not self.maps:
            return {}
        return {struct.unpack("<Q", k)[0]: ROOM_VAL.unpack(v) for k, v in
                b.map_items(self.maps["rooms"], 8, ROOM_VAL.size, MAX_ROOMS, whole=True).items()}

    def _put_keys(self, want: dict[bytes, int], ids: set[int] | None = None, sure: bool = False) -> None:
        """`roots` y sus filtros. Primero los filtros con lo de antes y lo nuevo: en ningún momento se ve menos que uno u otro.
        The folders go in again with the name of their disk, so that they are closed from the moment it is mounted, with
        whatever number. `ids` and `sure`, as in `_put`: which named ones stay of those that are not in `want`; None, all."""
        have = self._all_keys()
        for k in list(want):
            want[ROOT_KEY.pack(0, ROOT_KEY.unpack(k)[1], 0)] = 0       # en ese disco hay algo
        want.update(self._with_name(want, {**self._recalled, **have}, ids, sure))
        inos, devs = _bits([*have, *want])
        self._set_state(inos=inos, devs=devs)
        for k, v in want.items():
            if have.get(k) != v:
                b.map_update(self.maps["roots"], k, struct.pack("<I", v))
        gone = [k for k in have if k not in want]
        for k in gone:
            b.map_delete(self.maps["roots"], k)
        if gone:
            inos, devs = _bits(want)
            self._set_state(inos=inos, devs=devs)
        self._recalled = {}
        named = tuple(sorted((*ROOT_KEY.unpack(k), v) for k, v in want.items() if ROOT_KEY.unpack(k)[1] & NAME_BIT))
        if named != self._named:
            self._named = named

    def _with_name(self, want: dict[bytes, int], have: dict[bytes, int], ids: set[int] | None, sure: bool) -> dict[bytes, int]:
        """The named keys: the ones of the folders of `want`, and of those in `have` the ones of a folder that stays."""
        out: dict[bytes, int] = {}
        disks = {ROOT_KEY.unpack(k)[1] for k, v in want.items() if v and not v & TMP_BIT}
        for k, v in want.items():
            ino, dev, gen = ROOT_KEY.unpack(k)
            if dev in disks and dev in self._names and not v & TMP_BIT:
                out[ROOT_KEY.pack(ino, self._names[dev], gen)] = v
        old = {k: v for k, v in have.items() if ROOT_KEY.unpack(k)[1] & NAME_BIT and k not in out}
        out.update({k: v for k, v in old.items() if v and (ids is None or v in ids)})
        seen = {self._names[d] for d in disks if d in self._names} if sure else set()       # with all its marks above
        there = {ROOT_KEY.unpack(k)[1] for k, v in out.items() if v} - seen
        out.update({k: 0 for k, v in old.items() if not v and ROOT_KEY.unpack(k)[1] in there})
        return out

    def recall(self, keys) -> None:
        """The named keys of the last start (`named`), for the folders whose disk is not mounted yet: they go in with the next
        `set_roots`, only for the folders that it has. ValueError, if they are not such keys."""
        got = {}
        for ino, name, gen, i in keys:
            if not (name & NAME_BIT and 0 <= i < TMP_BIT):
                raise ValueError("custody keys")
            got[ROOT_KEY.pack(ino, name, gen)] = i
        if len(got) > MAX_ROOTS * 4:
            raise ValueError("custody keys")
        with self._lock:
            self._recalled = got

    def named(self) -> tuple[tuple[int, int, int, int], ...]:
        """(inode, name of the disk, generation, folder) of what is closed by the name of its disk. Another tuple, if it changes."""
        return self._named

    # ── las carpetas ──────────────────────────────────────────────────────
    @staticmethod
    def copies_of(path: str, ino: int, is_dir: bool) -> list[str]:
        """Al poner una carpeta en custodia, antes de cerrarla: en qué otros subvolúmenes de su btrfs está ya, por ser
        instantáneas, que quedan cerradas con ella. Refused, si no se puede poner. En los demás sistemas de ficheros, nada."""
        fd, key, now = Book._resolve(Root(0, 0, ino, path, is_dir))
        try:
            return _tree(fd, key, now, ask=True)[1] if _on_btrfs(fd) else []
        except Refused:
            raise
        except OSError as e:
            raise Refused(tr("the subvolumes of the disk of {p} could not be read: {e}", p=path, e=e.strerror or e), e.errno) from e
        finally:
            os.close(fd)

    @staticmethod
    def _resolve(r: Root) -> tuple[int, bytes, Root]:
        """(descriptor O_PATH, clave, como está ahora) de una carpeta. El número de su disco puede cambiar de un arranque a
        otro: vale con que en su ruta esté su inodo. Si el servidor la necesita se decidió al ponerla; aquí ya está dentro."""
        try:
            fd = os.open(r.path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as e:
            raise Refused(tr("{p} is not there: {e}", p=r.path, e=e.strerror), errno.ENOENT) from e
        try:
            st = os.fstat(fd)
            if st.st_ino != r.ino or stat.S_ISDIR(st.st_mode) != bool(r.is_dir) or not (r.is_dir or stat.S_ISREG(st.st_mode)):
                raise Refused(tr("what is at {p} now is not what went into custody", p=r.path), errno.ESTALE)
            return fd, _key(fd), r._replace(dev=st.st_dev)
        except BaseException:
            os.close(fd)
            raise

    def _locate(self, r: Root, known: dict[int, set[bytes]]) -> tuple[int, bytes, Root]:
        """Como _resolve, y si no está en su ruta, donde se la vio por última vez o con otro nombre en el mismo sitio. `known`:
        las claves que ya decide el núcleo, que en este arranque dicen con certeza si es la misma. Sin ellas, fuera de su ruta
        solo vale en su mismo disco."""
        try:
            fd, key, now = self._resolve(r)
            if r.ino != btrfstree.ROOT_INO or not (r.id in known or r.id in self._was) or not _on_btrfs(fd) or \
                    self._same(fd, key, r, now, known):
                return fd, key, now
            b.close_fds([fd])                          # la raíz de otro subvolumen, que siempre tiene el mismo inodo
            raise Refused(tr("what is at {p} now is not what went into custody", p=r.path), errno.ESTALE)
        except Refused as e:
            if e.errno not in (errno.ENOENT, errno.ESTALE):
                raise
            gone = e
        last = self._at.get(r.id)
        near = _beside(r)
        if len(near) > 1 and r.id in self._subs:       # antes que la copia que guarde una instantánea
            near.sort(key=lambda at: not self._same_subvolume(at, r))
        for at in dict.fromkeys((*([last] if last else ()), *near)):
            try:
                fd, key, now = self._resolve(r._replace(path=at))
            except OSError:
                continue
            if self._same(fd, key, r, now, known):
                return fd, key, now
            disk = _disk_id(_disk_of(key, now))
            other = r.id in known or r.id in self._was or bool(r.fs and disk and disk != r.fs)
            why = None if other else _reason(at) or \
                (None if r.fs and disk else tr("it cannot be checked that it is on the same disk"))
            if not other and not why:
                return fd, key, now
            b.close_fds([fd])
            if why:
                gone = Refused(tr("{p} seems to be at {q} now, and it is not protected there: {why}", p=r.path, q=at, why=why),
                               errno.EPERM)
        raise gone

    def _same(self, fd: int, key: bytes, r: Root, now: Root, known: dict[int, set[bytes]]) -> bool:
        """Is it what was closed of that folder? By its key; on a btrfs, which can get another number when it is mounted again,
        by its inode and generation in the same file system."""
        if key in known.get(r.id, ()):
            return True
        ino, _dev, gen = ROOT_KEY.unpack(key)
        try:
            return bool(r.fs) and (ino, gen) in self._was.get(r.id, ()) and _on_btrfs(fd) and _disk_id(_disk_of(key, now)) == r.fs
        except OSError:
            return False

    def _same_subvolume(self, path: str, r: Root) -> bool:
        try:
            return _is_it(path, r, self._subs[r.id])
        except OSError:
            return False

    def set_roots(self, roots: list[Root]) -> None:
        """Las carpetas en custodia. Una que ahora no está (un disco sin montar) queda en `absent` y se busca de nuevo en
        `poll`. Una lista vacía con algo en custodia: ValueError, porque soltarlo todo es `release`."""
        roots = [Root(*r) for r in roots]
        ids = [r.id for r in roots]
        if len(set(ids)) != len(ids) or len(ids) > MAX_ROOTS or any(not 0 < i < TMP_BIT for i in ids):
            raise ValueError("custody ids")
        with self._lock:
            if roots:
                self._over = False
            self._follow()
            if not roots:
                if self.links or self.maps or self.roots or self._pinned():
                    raise ValueError("an empty list does not release custody")
                return
            self._refused = {}
            self._trees = {}                           # somebody asks for it: everything is read again
            self._mounted_now()                        # from here on, whatever is mounted is seen
            self._apply(roots)

    def _pinned(self) -> bool:
        path = self._path()
        try:
            return bool(path) and any(n.startswith(PIN) for n in os.listdir(path))
        except OSError:
            return False

    def _apply(self, roots: list[Root]) -> None:
        away: dict[int, str] = {}
        lost: set[int] = set()
        found: dict[int, tuple[int, bytes, Root]] = {}
        roots = [r._replace(fs=old.fs) if not r.fs and (old := self.roots.get(r.id)) and (old.path, old.ino) == (r.path, r.ino)
                 else r for r in roots]
        try:
            keys = self._keys() if self.maps else {}
            reused, now_of = self._reused(keys)
            known: dict[int, set[bytes]] = {}
            was = {r.id: set(self._was.get(r.id, ())) for r in roots}
            for key, i in keys.items():
                if i and not i & TMP_BIT:
                    was.setdefault(i, set()).add(ROOT_KEY.unpack(key)[::2])
                    if key not in reused:
                        known.setdefault(i, set()).add(key)
            self._was = {i: x for i, x in was.items() if x}
            for r in roots:
                try:
                    found[r.id] = self._locate(r, known)
                except OSError as e:
                    away[r.id] = str(e)
                    if e.errno in (errno.ENOENT, errno.ESTALE):
                        lost.add(r.id)
            trees: dict[int, Tree] = {}
            unread = {i for i, (fd, _key_, _r) in found.items() if _on_btrfs(fd)}
            disks_of = {ROOT_KEY.pack(0, ROOT_KEY.unpack(found[i][1])[1], IS_BTRFS): 0 for i in unread}
            refused: dict[int, tuple[bytes, str, float, float]] = {}
            error: dict[int, str] = {}
            disks = {i: _disk_id(_disk_of(key, now)) for i, (_fd, key, now) in found.items()}
            why = None
            # dos vueltas: las tablas de un disco no se leen mientras decida lo de otro gate, y con la primera ya decide este
            for last in (False, True):
                for i in sorted(unread):
                    fd, key, now = found[i]
                    try:
                        trees[i] = self._tree_of(i, fd, key, now, refused)
                        unread.discard(i)
                    except Refused as e:
                        away[i] = str(e)
                        unread.discard(i)
                        b.close_fds([found.pop(i)[0]])
                    except OSError as e:               # se queda lo que ya hubiera de ella
                        error[i] = e.strerror or str(e)
                        if last:
                            vitals.swallowed("custodybook.tree", e)
                want = {key: i for i, (_fd, key, _r) in found.items()}
                if len(want) != len(found):
                    raise ValueError("two custody ids for one folder")
                for tree in trees.values():
                    want = {**tree.marks, **want}
                want = {**disks_of, **want}
                self._names.update({ROOT_KEY.unpack(key)[1]: name for i, (_fd, key, _r) in found.items()
                                    if (name := name_of(disks[i])) is not None})
                if found or self.maps or self._recalled:
                    why = self._put(want, {r.id for r in roots}, not unread and len(found) == len(roots),
                                    lambda have: reused | self._moved_disk(have, found, disks),
                                    [(key, i) for i, tree in sorted(trees.items()) for key in tree.inside.values()])
                # only now: until its old keys are gone, the number is still the one they were made for
                self._uuid.update({**now_of, **{ROOT_KEY.unpack(key)[1]: disks[i] for i, (_fd, key, _r) in found.items() if disks[i]}})
                if not unread:
                    break
            have = self._keys() if any(t.inside for t in trees.values()) else {}
            left = {i: names for i, t in trees.items() if (names := t.without(have))}
            for i in left:
                if self.roots and i not in self.roots:         # being put in custody now: whole, or not at all
                    away[i] = tr("{p} has {n} btrfs subvolumes inside that do not fit in custody with the folders already there",
                                 p=found[i][2].path, n=len(left[i]))
            if why:                                    # as it is at the end, not after the first round
                away.update({i: why for i, (_fd, key, _r) in found.items()
                             if ROOT_KEY.pack(0, ROOT_KEY.unpack(key)[1], IS_BTRFS) in disks_of})
            self._unread, self._refused = bool(unread), refused
            self._trees = {i: (found[i][1], t) for i, t in trees.items()}
            for i, (fd, _key_, r) in found.items():
                why = self._check(fd, r)
                if why:
                    away[i] = why
            self._subs = {**self._subs, **{i: t.sub for i, t in trees.items()}}
            notes = self._say(roots, found, away, disks, {i: error[i] for i in unread})
            self.roots = {r.id: found[r.id][2]._replace(path=r.path, fs=r.fs or disks[r.id]) if r.id in found else r
                          for r in roots}
            self._left = {**{i: x for i, x in self._left.items() if i in unread}, **left}
            self._tell({i: text for i, text in self._unlisted().items() if i not in away})
            self._lost = {i: self._lost.get(i, (0.0, self.HUNT_AGAIN_S)) for i in lost}
            for i in lost:
                kept = self._kept(self.roots[i], known.get(i, ())) or self._kept_by_name(self.roots[i])
                away[i] = self._where_is(self.roots[i], kept, bool(self._lost[i][0])) or away[i]
            self._away, self._turn = away, time.monotonic()
            self._retry_at = self._turn + self.RETRY_S
            self._view = away, {r.id: self._at[r.id] for r in roots
                                if r.id not in away and self._at[r.id] != r.path}, notes
        finally:
            b.close_fds([fd for fd, _k, _r in found.values()])

    def _reused(self, keys: dict[bytes, int]) -> tuple[set[bytes], dict[int, str]]:
        """(the keys of a number that belongs to another file system now, which one it is for each of those numbers). Only the
        numbers without a device, as those of btrfs, change hands, and what these keys would close now is not what they were
        made for."""
        gone: dict[int, str] = {}
        for dev in {ROOT_KEY.unpack(k)[1] for k, i in keys.items() if not i & TMP_BIT}:
            now = "" if dev >> 20 else _disk_id(_mount_dev(dev))
            if now and self._uuid.setdefault(dev, now) != now:
                gone[dev] = now
        return {k for k, i in keys.items() if not i & TMP_BIT and ROOT_KEY.unpack(k)[1] in gone}, gone

    def _moved_disk(self, keys: dict[bytes, int], found: dict, disks: dict[int, str]) -> set[bytes]:
        """The old keys of the folders that are there: their disk was mounted again, with another number. A disk has one number
        at a time, so for a folder that is on the disk it went into custody with, any other number is an old one."""
        out = set()
        for k, i in keys.items():
            dev = ROOT_KEY.unpack(k)[1]
            if i in found and not dev >> 20 and dev != ROOT_KEY.unpack(found[i][1])[1] and disks[i] and \
                    disks[i] in (self._uuid.get(dev), found[i][2].fs):
                out.add(k)
        return out

    def _tree_of(self, i: int, fd: int, key: bytes, now: Root, refused: dict) -> Tree:
        """What its btrfs has about that folder. The tables are not read again while its key is the same; for one that could not
        be told apart from another, less and less often."""
        have = self._trees.get(i)
        if have and have[0] == key:
            return have[1]
        old = self._refused.get(i)
        if old and old[0] == key and time.monotonic() < old[2]:
            refused[i] = old
            raise Refused(old[1], errno.EEXIST)
        try:
            return _tree(fd, key, now)[0]
        except Refused as e:
            gap = min(old[3] * 2, self.HUNT_AGAIN_S) if old and old[0] == key else self.RETRY_S * 2
            refused[i] = key, str(e), time.monotonic() + gap, gap
            raise

    @staticmethod
    def _kept(r: Root, keys) -> bool:
        """Does one of those keys close the folder wherever it is on its disk? Only while the disk has that number."""
        for dev in {_mount_dev(d) for ino, d, _gen in map(ROOT_KEY.unpack, keys) if ino == r.ino}:
            with contextlib.suppress(OSError):
                now = _disk_id(dev)
                if now == r.fs if r.fs and (now or not os.major(dev)) else _mounted(dev):
                    return True
        return False

    def _kept_by_name(self, r: Root) -> bool:
        name = name_of(r.fs)
        return name is not None and any((ino, disk, i) == (r.ino, name, r.id) for ino, disk, _gen, i in self._named)

    @staticmethod
    def _where_is(r: Root, kept: bool, searched: bool) -> str:
        """Lo que se sabe de una que no está en su ruta. `kept`: su clave sigue en el núcleo, y esté donde esté está cerrada."""
        if _disk_gone(r):
            return tr("the disk of {p} is not mounted", p=r.path)
        if kept:
            return tr("{p} is somewhere else on its disk, still closed, and was not found", p=r.path) if searched else \
                tr("{p} is somewhere else on its disk, still closed; it is being looked for", p=r.path)
        return tr("{p} is not there and was not found anywhere else on its disk: it is not protected", p=r.path) \
            if searched else ""

    def _say(self, roots: list[Root], found: dict, away: dict, disks: dict[int, str], error: dict[int, str]) -> dict[int, str]:
        """Lo que hay que saber de las que se protegen; en el registro, una vez."""
        notes: dict[int, str] = {}
        for r in roots:
            if r.id not in found or r.id in away:
                continue
            at = found[r.id][2].path
            text = [tr("{p} is at {q} now, and it is protected there", p=r.path, q=at)] if at != r.path else []
            if r.fs and disks[r.id] and disks[r.id] != r.fs:
                text.append(tr("{p} is on another disk than the one that went into custody; what is there now is protected", p=at))
            why = _reason(at)
            if why:
                text.append(tr("{p} stays in custody, but the server needs it now: {why}", p=at, why=why))
            if r.id in error:
                text.append(tr("{p} is closed, but the subvolumes of its disk could not be read, and it will be tried again: {e}",
                               p=at, e=error[r.id]))
            if text:
                notes[r.id] = " · ".join(text)
        self._at = {**self._at, **{i: r.path for i, (_fd, _k, r) in found.items()}}
        self._tell(notes)
        return notes

    def _tell(self, notes: dict[int, str]) -> None:
        for text in notes.values():
            if text not in self._told:
                self._told.add(text)
                with contextlib.suppress(OSError, ValueError):
                    print(tr("⚠ custody: {what}", what=text), flush=True)

    def _fitting(self, inside: list[tuple[bytes, int]], base: dict[bytes, int]) -> dict[bytes, int]:
        """The keys of the subvolumes inside that fit next to `base`, the ones that are put anyway: half of the map is for the
        folders of the rooms, and the whole of it has to hold what is there now too, that is removed after."""
        size, now, base = MAPS["roots"][3] // 2, self._keys(), dict(base)       # the other half, for the named ones
        for k in [*base, *(k for k, _i in inside)]:
            base.setdefault(ROOT_KEY.pack(0, ROOT_KEY.unpack(k)[1], 0), 0)
        half, free = size // 2 - sum(not v & TMP_BIT for v in base.values()), size - len({*base, *now})
        out: dict[bytes, int] = {}
        for k, i in inside:
            if k not in base and k not in out:
                if half <= 0 or k not in now and free <= 0:
                    continue
                half, free = half - 1, free - (k not in now)
            out[k] = i
        return out

    def _put(self, want: dict[bytes, int], ids: set[int], sure: bool = True, old=None,
             inside: list[tuple[bytes, int]] | tuple = ()) -> str | None:
        """Las claves en el núcleo y los programas de este proceso decidiendo, o lo que había y el error. Lo que ya se decidía
        de las de `ids` se queda: otra cosa puesta en su ruta no suelta lo que entró en custodia. `sure`: están todas a la
        vista; si no, también se quedan las claves de valor 0, que no dicen de cuál son, de los discos con alguna carpeta.
        `old`: of the keys that are there, the ones of no folder any more. `inside`: the ones that are put if they fit, with their
        folder. Devuelve el motivo, si lo que hay en un btrfs no se cierra del todo."""
        first = not self.maps
        had = first and self._pinned()                 # fijado y sin recoger: sigue decidiendo si esto falla
        try:
            if first:
                maps: dict[str, int] = {}
                self.maps = maps
                with self._creating():
                    self._make_maps(maps)
                self._sign()
                self._set_ns()
            self._settle()
            have = self._real_keys()
            gone = old(have) if old else frozenset()
            keep = {k: v for k, v in have.items() if v & TMP_BIT or k not in gone and (v in ids or not v and not sure)}
            want = {**keep, **want}
            disks = {ROOT_KEY.unpack(k)[1] for k, v in want.items() if v and not v & TMP_BIT}
            want = {k: v for k, v in want.items() if v or ROOT_KEY.unpack(k)[1] in disks}
            for _ in range(2):                         # the second one, in the room that the removed ones leave
                fit = self._fitting(inside, want) if inside else {}
                self._put_keys({**fit, **want}, ids, sure)
                if all(k in fit for k, _i in inside):
                    break
            fresh = self._fresh
            if not fresh:
                self._engage((*HOOKS, ENTER_HOOK) if self._entering() else HOOKS)
                self._fresh = True
            guarded = self._guarding()
            why = self._guard_disks(not fresh)
            if self._stale:
                self._unhook(tuple(self._stale))
                self._settle()
            if not self._state()[6]:
                self._set_state(since=time.clock_gettime(time.CLOCK_BOOTTIME))
            if self._readers and (guarded or self._guarding() or not self._state()[3]):
                with contextlib.suppress(OSError):         # quien los da los vuelve a dar después, y ahí se sabe el motivo
                    self._put_readers(self._readers)
            return why
        except BaseException:
            if first and not self.links and (self._stale or had):      # sigue decidiendo lo de antes, con sus mapas
                b.close_fds(self.maps.values())
                self.maps, self._listed, self._home = {}, None, None
                if not self._stale:
                    self._again = time.monotonic() + self.RETRY_S
            elif first and not self.links:             # nada decide: no queda nada a medias
                self._drop()
            raise

    def _set_ns(self) -> None:
        self._set_state(ns=os.stat("/proc/1/ns/mnt").st_ino, init=_init_cgroup())

    def _check(self, fd: int, r: Root) -> str | None:
        """_read_it en un hilo aparte: si no estuviera cerrada, su lectura podría pasar por el fanotify de este mismo proceso, y
        nadie que tenga que contestarlo la espera más de PROBE_S."""
        out: list[str | None] = []
        own = self._dup(fd)
        def look():
            try:
                out.append(self._read_it(own, r))
            finally:
                os.close(own)
        t = threading.Thread(target=look, name="arx-custody-check", daemon=True)
        t.start()
        t.join(self.PROBE_S)
        return out[0] if out else tr("{p}: could not check that it is closed: {e}", p=r.path, e=os.strerror(errno.ETIMEDOUT))

    def _read_it(self, fd: int, r: Root) -> str | None:
        """¿Niega el núcleo leer lo que hay en ella? Lo prueba con este proceso, que tampoco puede: abre para leer un fichero
        suyo. En una sin ninguno no hay nada que leer todavía: vale con que el núcleo la tenga y sus programas decidan.
        None: sí."""
        code = None
        files = iter([os.dup(fd)]) if not r.is_dir else _files_in(fd)
        try:
            for _n, at in zip(range(PROBE_FILES), files):
                try:
                    os.close(os.open(f"/proc/self/fd/{at}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC))
                    return tr("{p}: the kernel let Arx read it, so it is not closed", p=r.path)
                except PermissionError as e:
                    if e.errno == errno.EPERM:
                        return None
                    code = e
                except OSError as e:
                    code = e
                finally:
                    os.close(at)
            if code is None and r.is_dir and r.id in self._keys().values() and set(HOOKS) <= set(self.links):
                return None
        except OSError as e:
            code = e
        finally:
            if r.is_dir:
                files.close()
        return tr("{p}: could not check that it is closed: {e}", p=r.path, e=(code and code.strerror) or "?")

    def holders(self, root: Root) -> list[Holder]:
        """Los procesos que ya tienen abierto o proyectado algún fichero de esa carpeta, menos este."""
        st = os.stat(root.path, follow_symlinks=False)
        files: set[tuple[int, int]] = set()
        if stat.S_ISDIR(st.st_mode):
            stack = [root.path]
            while stack:
                try:
                    here = stack.pop()
                    dev = os.stat(here, follow_symlinks=False).st_dev      # el de cada carpeta: un subvolumen tiene el suyo
                    it = os.scandir(here)
                except (FileNotFoundError, NotADirectoryError):    # la quitaron mientras se miraba
                    continue
                with it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif not e.is_symlink():
                            files.add((dev, e.inode()))
        else:
            files.add((st.st_dev, st.st_ino))
        out = []
        for pid in _pids():
            if pid != os.getpid() and (self._maps_any(pid, files) or self._opens_any(pid, files)):
                with contextlib.suppress(OSError):
                    out.append(Holder(pid, _comm(pid), os.stat(f"/proc/{pid}").st_uid))
        return out

    @staticmethod
    def _maps_any(pid: int, files: set) -> bool:
        disks = {f"{os.major(dev):02x}:{os.minor(dev):02x}": dev for dev in {dev for dev, _ino in files}}
        own = {ino for dev, ino in files if not os.major(dev)}         # aquí un btrfs no dice el subvolumen: se mira cada una
        try:
            with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
                for ln in f:
                    p = ln.split(None, 5)
                    if len(p) < 5 or p[4] == "0":
                        continue
                    if p[3] in disks and (disks[p[3]], int(p[4])) in files:
                        return True
                    if p[3].startswith("00:") and int(p[4]) in own:
                        ends = "-".join(f"{int(x, 16):x}" for x in p[0].split("-"))
                        try:
                            st = fusefence.proc_stat(f"/proc/{pid}/map_files/{ends}")
                        except FileNotFoundError:      # la soltó mientras se miraba
                            continue
                        except OSError:
                            return True
                        if (st.st_dev, st.st_ino) in files:
                            return True
        except (OSError, ValueError):
            pass
        return False

    @staticmethod
    def _opens_any(pid: int, files: set) -> bool:
        try:
            tids = os.listdir(f"/proc/{pid}/task")
        except OSError:
            return False
        for tid in tids:
            try:
                fds = os.listdir(f"/proc/{pid}/task/{tid}/fd")
            except OSError:
                continue
            for n in fds:
                at = f"/proc/{pid}/task/{tid}/fd/{n}"
                try:
                    if not os.readlink(at).startswith("/"):        # una tubería, un socket: no es de ningún disco
                        continue
                    st = fusefence.proc_stat(at)
                except OSError:
                    continue
                if (st.st_dev, st.st_ino) in files:
                    return True
        return False

    # ── los lectores ──────────────────────────────────────────────────────
    def _entering(self) -> bool:
        return ENTER_HOOK in self.links

    def _guard_entry(self) -> None:
        """El programa que mira quién entra en un cgroup, solo mientras hay alguna sala o algún lector."""
        state = self._state()
        if (state[0] or state[3]) and not self._entering():
            self._engage((ENTER_HOOK,))
        elif not state[0] and not state[3] and self._entering():
            self._unhook((ENTER_HOOK,))

    def _guarding(self) -> bool:
        return any(h in self.links for h in DISK_HOOKS)

    def _on_disks(self) -> dict[int, set[int]]:
        """Cada btrfs con algo en custodia → las carpetas que hay en él."""
        keys = [(ROOT_KEY.unpack(k), v) for k, v in self._keys().items()]
        return {dev: {v for (_i, d, _g), v in keys if d == dev and v and not v & TMP_BIT}
                for (ino, dev, gen), _v in keys if (ino, gen) == (0, IS_BTRFS)}

    def _guard_disks(self, renew: bool) -> str | None:
        """El programa que mira las órdenes de un btrfs, solo mientras hay algo suyo en custodia. `renew`: los que hubiera son de
        otro gate. El motivo, si no se pudo poner: lo demás sigue cerrado, y se prueba otra vez cada RETRY_S."""
        if not any(ROOT_KEY.unpack(k)[::2] == (0, IS_BTRFS) for k in self._all_keys()):
            if self._guarding():
                self._unhook(DISK_HOOKS)
            return None
        if self._guarding() and not renew:
            return None
        try:
            has = self._offsets()["hooks"]
            hooks = tuple(h for h in DISK_HOOKS if has.get(h) is not None)
            if DISK_HOOKS[0] not in hooks:
                raise Refused(tr("this kernel lacks what custody needs: {w}", w=DISK_HOOKS[0]), errno.EOPNOTSUPP)
            self._engage(hooks)
        except Refused as e:
            return str(e)
        except OSError as e:
            return tr("the kernel does not take custody's programs: {e}", e=e.strerror or e)
        return None

    def set_readers(self, readers: dict[int, set[int]]) -> None:
        """cgroup → las carpetas que puede leer. El cgroup de un servicio cambia cada vez que arranca: se da el de ahora."""
        readers = {int(cg): {int(i) for i in ids} for cg, ids in readers.items() if ids}
        if sum(len(ids) + 1 for ids in readers.values()) > MAX_READERS:
            raise Refused(tr("too many reader services"), errno.ENOSPC)
        with self._lock:
            if self.links:
                self._put_readers(readers)
            self._readers = readers

    def _put_readers(self, readers: dict[int, set[int]]) -> None:
        want = {READER_KEY.pack(cg, i, 0) for cg, ids in readers.items() for i in (0, *ids)}
        disks = self._on_disks()
        whole = [(cg, dev) for dev, there in disks.items() if there for cg, ids in readers.items() if there <= ids]
        room = max(0, MAX_READERS - len(want))
        want.update(READER_KEY.pack(cg, dev, WHOLE_DISK) for cg, dev in whole[:room])
        left = [i for _cg, dev in whole[room:] for i in disks[dev]]
        self._cut = {i: left.count(i) for i in set(left)}
        self._tell(self._unlisted())
        have = set(b.map_items(self.maps["readers"], READER_KEY.size, 4, MAX_READERS, whole=True))
        for k in have - want:
            b.map_delete(self.maps["readers"], k)
        if readers and not self._state()[5]:
            raise Refused(tr("systemd has no cgroup of its own here: a reader service cannot be told apart"), errno.EOPNOTSUPP)
        self._set_state(readers=len(readers))
        self._guard_entry()
        for k in want - have:
            b.map_update(self.maps["readers"], k, struct.pack("<I", 1))

    # ── las salas ─────────────────────────────────────────────────────────
    def open_room(self, cgid: int, root: int) -> None:
        """Los procesos que hay ahora en ese cgroup, y los que creen, pasan a ser una sala de esa carpeta. Tienen que estar
        esperando: lo que uno abriera antes no se mira."""
        with self._lock:
            if not self.links:
                raise Refused(tr("nothing is in custody"), errno.ENOENT)
            if root not in self.roots or root in self._away:
                raise Refused(self._away.get(root) or tr("that folder is not in custody"), errno.ENOENT)
            rooms = self._rooms()
            if cgid in rooms or len(rooms) >= MAX_ROOMS:
                raise Refused(tr("that room is already open") if cgid in rooms else tr("too many rooms open"), errno.EBUSY)
            at = _cgroup_dir(cgid)
            pids = _ints(os.path.join(at, "cgroup.procs")) if at else []
            if not pids:
                raise Refused(tr("the room has no processes"), errno.ESRCH)
            used = {t for _r, t in rooms.values()} | set(self._tmp)
            tmp = next(i for i in range(TMP_BIT + 1, TMP_BIT + 2 * MAX_ROOMS + 2) if i not in used)
            fds: list[int] = []
            try:
                fds += _own_tmp(pids[0])
                keys = {k: tmp for k in map(_key, fds)}
                if fds:
                    self._tmp[tmp] = fds
                    self._put_keys({**{k: v for k, v in self._real_keys().items() if v != tmp}, **keys})
                self._set_state(rooms=len(rooms) + 1)
                self._guard_entry()
                b.map_update(self.maps["rooms"], struct.pack("<Q", cgid), ROOM_VAL.pack(root, tmp if fds else 0))
                self._mark(at, cgid)
            except BaseException:
                kept = tmp in self._tmp                # desde ahí los cierra quien olvide la sala
                self._undo_room(cgid, tmp, len(rooms))
                if not kept:
                    b.close_fds(fds)
                raise

    def _real_keys(self) -> dict[bytes, int]:
        """Las claves de `roots` sin las de cada disco, que _put_keys pone."""
        return {k: v for k, v in self._keys().items() if v or any(ROOT_KEY.unpack(k)[::2])}

    def _mark(self, at: str, cgid: int) -> None:
        """La marca de la sala a todos los de su cgroup. Lo que un marcado cree ya nace con ella; se repite hasta que una
        vuelta entera no encuentre a nadie sin ella."""
        for _ in range(50):
            new, seen = 0, 0
            for pid in _ints(os.path.join(at, "cgroup.procs")):
                try:
                    if len(os.listdir(f"/proc/{pid}/task")) != 1:
                        raise Refused(tr("a process of the room has several threads before it opens"), errno.EBUSY)
                    pidfd = os.pidfd_open(pid)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                try:
                    seen += 1
                    if self._marked(pidfd) != cgid:
                        b.map_update(self.maps["marks"], struct.pack("<i", pidfd), struct.pack("<Q", cgid))
                        new += 1
                except OSError as e:
                    if e.errno != errno.ESRCH:
                        raise
                finally:
                    os.close(pidfd)
            if not seen:
                raise Refused(tr("the room has no processes"), errno.ESRCH)
            if not new:
                return
        raise Refused(tr("the room creates processes before it opens"), errno.EBUSY)

    def _marked(self, pidfd: int, marks: int | None = None) -> int:
        """La sala de ese proceso, o 0. `marks`: otro descriptor de su mapa, para quien pregunta sin el cerrojo."""
        try:
            got = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.maps["marks"] if marks is None else marks, struct.pack("<i", pidfd),
                          b"\0" * 8)
            return struct.unpack("<Q", got[:8])[0]
        except OSError as e:
            if e.errno in (errno.ENOENT, errno.ESRCH):
                return 0
            raise

    def _undo_room(self, cgid: int, tmp: int, before: int) -> None:
        """La que no se llegó a abrir: sin acceso, y a vaciar como una cerrada."""
        with contextlib.suppress(OSError):
            if cgid in self._rooms():
                b.map_update(self.maps["rooms"], struct.pack("<Q", cgid), ROOM_VAL.pack(0, tmp if tmp in self._tmp else 0))
                return
        with contextlib.suppress(OSError):
            if tmp in self._tmp:
                self._put_keys({k: v for k, v in self._real_keys().items() if v != tmp})
        b.close_fds(self._tmp.pop(tmp, []))
        with contextlib.suppress(OSError):
            self._set_state(rooms=before)
            self._guard_entry()

    def close_room(self, cgid: int) -> None:
        """Desde ya no abre nada. Sus procesos siguen sin poder sacar nada mientras vivan; lo demás, en el hilo del libro."""
        with self._lock:
            room = self._rooms().get(cgid)
            if room is None:
                return
            if room[0]:
                b.map_update(self.maps["rooms"], struct.pack("<Q", cgid), ROOM_VAL.pack(0, room[1]))
            self._wake.set()
            self._work_soon()

    # ── lo que tarda: en un hilo propio, solo mientras queda algo ─────────
    def _work_soon(self) -> None:
        with self._lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=vitals.keep, args=(self._work,), name="arx-custody-book", daemon=True)
                self._worker.start()

    def _work(self) -> None:
        """Vacía las salas cerradas y vuelve a buscar lo que no estaba. Acaba cuando no queda nada."""
        wait = 1.0
        while True:
            self._wake.clear()
            left = self._sweep()
            self._retry()
            self._hunt()
            with self._lock:
                if not self._wake.is_set() and (self._over or not left and not self._away):
                    self._worker = None
                    return
            wait = 1.0 if self._wake.wait(wait) else min(wait * 2, self.WAIT_S)

    def _retry(self) -> None:
        """Cada RETRY_S: busca otra vez lo que no estaba, y mira si lo que está ha cambiado de sitio."""
        with self._lock:
            if self._over or not self.roots or time.monotonic() < self._retry_at:
                return
            self._turn = time.monotonic()
            self._retry_at = self._turn + self.RETRY_S
            away, roots, at = self._away, list(self.roots.values()), self._at
            have = self._keys() if self.maps else {}
        if not away and not self._unread and not self._shifted(roots, at, have):
            return
        with self._lock:
            if self._over:
                return
            try:
                self._apply(list(self.roots.values()))
            except (OSError, ValueError) as e:
                vitals.swallowed("custodybook.retry", e)

    def _shifted(self, roots: list[Root], at: dict[int, str], have: dict[bytes, int]) -> bool:
        """¿Alguna no está donde se la protege? Abre como mucho dos rutas de cada una: la pedida y la de la última vez."""
        for r in roots:
            last = at.get(r.id, r.path)
            for path in dict.fromkeys((r.path, last)):
                try:
                    fd, key, _now = self._resolve(r._replace(path=path))
                except OSError:
                    continue
                b.close_fds([fd])
                if path != last or have.get(key) != r.id:
                    return True
                break
            else:
                return True
        return False

    def _hunt(self) -> None:
        """Busca por el disco las que no están en su ruta ni cerca. Sin el cerrojo: puede tardar minutos, y mientras sigue con lo
        demás de su hilo."""
        due = time.monotonic() + self.WAIT_S

        def stop() -> bool:
            nonlocal due
            if time.monotonic() >= due:
                self._sweep()
                due = time.monotonic() + self.WAIT_S
            self._retry()
            return self._over or self._wake.is_set() or i not in self._lost
        for i, (when, gap) in list(self._lost.items()):
            r = self.roots.get(i)
            if r is None or time.monotonic() < when or _disk_gone(r):
                continue                               # sin su disco no hay dónde: se busca en cuanto se monte
            try:
                at = _search(r, stop, self._subs.get(i))
            except (OSError, ValueError) as e:
                vitals.swallowed("custodybook.hunt", e)
                at = None
            if at is None and self._wake.is_set():
                return                                 # hay algo que vaciar: se empieza de nuevo después
            with self._lock:
                if self._over or i not in self._lost:
                    continue
                self._lost = {**self._lost, i: (time.monotonic() + gap, min(gap * 2, self.HUNT_MAX_S))}
                if at is None:
                    kept = self._kept_by_name(r) or \
                        self._kept(r, [k for k, v in self._keys().items() if v == i] if self.maps else ())
                    self._away = {**self._away, i: self._where_is(r, kept, True)}
                    self._view = self._away, *self._view[1:]
                else:
                    self._at = {**self._at, i: at}
                    self._retry_at = 0.0
            self._retry()

    @staticmethod
    def _dup(fd: int) -> int:
        return os.dup(fd)

    def _sweep(self) -> bool:
        """Las cerradas sin ningún proceso: se vacían sus temporales y se olvidan. El cerrojo, solo para leer y apuntar. ¿Queda
        alguna?"""
        with self._sweeping:
            with self._lock:
                closed = {cg: tmp for cg, (root, tmp) in self._rooms().items() if not root}
                if not closed:
                    return False
                marks = self._dup(self.maps["marks"])
            try:
                gone = self._deserted(set(closed), marks)
            except OSError as e:
                vitals.swallowed("custodybook.sweep", e)
                gone = set()
            finally:
                b.close_fds([marks])
            for cg in gone:
                try:
                    self._forget_room(cg, closed[cg])
                except OSError as e:
                    vitals.swallowed("custodybook.sweep", e)      # cerrada sigue; otra vez en la siguiente vuelta
            with self._lock:
                return any(not root for root, _tmp in self._rooms().values())

    def _deserted(self, closed: set[int], marks: int) -> set[int]:
        """De esas salas, las que ya no tienen ningún proceso. Uno que salió de su cgroup sigue siendo de la sala, y uno que
        nace mientras se mira hereda la marca: se repite con los nuevos hasta una vuelta en que ninguno se haya ido sin
        mirarlo. OSError, si alguno no se pudo mirar."""
        gone, seen = {cg for cg in closed if not self._alive(cg)}, set()
        for turn in range(SWEEP_TURNS):
            if not gone:
                break
            new, missed = [p for p in _pids() if p not in seen], False
            for pid in new:
                try:
                    pidfd = os.pidfd_open(pid)
                except ProcessLookupError:
                    missed = True
                    continue
                try:
                    gone.discard(self._marked(pidfd, marks))
                finally:
                    os.close(pidfd)
            if missed:
                seen.clear()                           # pudo dejar otro proceso: se miran todos de nuevo
                continue
            seen.update(new)
            if turn:
                return gone
        return set()

    def _forget_room(self, cg: int, tmp: int) -> None:
        """Vacía lo temporal de una sala ya sin procesos y la olvida. OSError: sigue cerrada."""
        room, bad = (0, tmp), None
        fds: list[int] = []
        try:
            with self._lock:
                if self._rooms().get(cg) != room:
                    return
                if tmp and tmp not in self._tmp:
                    self._tmp[tmp] = self._find_tmp(cg, tmp)
                held = list(self._tmp.get(tmp, ()))
                for fd in held:
                    fds.append(self._dup(fd))
            for fd in fds:
                try:
                    _empty_dir(fd)
                except FileNotFoundError:
                    continue                           # systemd ya la quitó
                except OSError as e:
                    bad = e
        finally:
            b.close_fds(fds)
        if bad is not None:
            raise bad
        with self._lock:
            if self._rooms().get(cg) != room or self._tmp.get(tmp, []) != held:
                return
            if tmp:
                self._put_keys({k: v for k, v in self._real_keys().items() if v != tmp})
                b.close_fds(self._tmp.pop(tmp, []))
            b.map_delete(self.maps["rooms"], struct.pack("<Q", cg))
            self._set_state(rooms=len(self._rooms()))
            self._guard_entry()

    @staticmethod
    def _alive(cgid: int) -> bool:
        at = _cgroup_dir(cgid)
        return bool(at and _ints(os.path.join(at, "cgroup.procs")))

    def _find_tmp(self, cgid: int, tmp: int) -> list[int]:
        """Las temporales de una sala que abrió el gate anterior: por un proceso suyo, o entre las de systemd."""
        import glob
        keys = {k for k, v in self._keys().items() if v == tmp}
        at = _cgroup_dir(cgid)
        out: list[int] = []
        pids = _ints(os.path.join(at, "cgroup.procs")) if at else []
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        tries = [lambda pid=pid, d=d: _open_tmp(pid, d) for pid in pids[:1] for d in TMP_DIRS]
        tries += [lambda path=path: os.open(path, flags) for top in ("/tmp", "/var/tmp")
                  for path in glob.glob(top + "/systemd-private-*/tmp")]
        for look in tries:
            if len(out) == len(keys):
                break
            try:
                fd = look()
            except OSError:
                continue
            if fd is None:
                continue
            try:
                if _key(fd) in keys and all(not os.path.samestat(os.fstat(fd), os.fstat(o)) for o in out):
                    out.append(fd)
                    continue
            except OSError:
                pass
            os.close(fd)
        return out

    # ── cada vuelta ───────────────────────────────────────────────────────
    def poll(self) -> list[dict]:
        """Lo negado desde la última vez: root (0, si no es de una), uid, comm, op, n, at y pid. No espera a nadie: si el libro
        está ocupado, en la siguiente vuelta. Lo que tarda lo hace su hilo. Sin nada en custodia no hace nada."""
        if not self._lock.acquire(blocking=False):
            return []
        try:
            self._follow()
            if self.roots and not self._over:
                if self._mounted_now():
                    self._came, self._retry_at = True, min(self._retry_at, self._turn + self.MOUNT_GAP_S)
                if self._came and time.monotonic() >= self._retry_at:
                    self._came = False
                    self._wake.set()
            if self.roots and not self._over and (self._away or time.monotonic() >= self._retry_at):
                self._work_soon()
            if not self.maps:
                return []
            if time.monotonic() >= self._settle_at:
                try:
                    self._settle()
                except OSError as e:
                    vitals.swallowed("custodybook.poll", e)
                    self._settle_at = time.monotonic() + self.RETRY_S
            rooms = self._rooms()
            tmps = {tmp: root for root, tmp in rooms.values() if tmp}
            got, lost = b.drain_tries(self.maps["tries"], self._seen)
            if any(not root for root, _t in rooms.values()):
                self._work_soon()
            now, me, out = time.time(), os.getpid(), []
            for t in got:
                if t["sender"] != me:
                    root = t["target"]
                    out.append({"root": tmps.get(root, 0) if root & TMP_BIT else root, "uid": t["uid"], "comm": t["comm"],
                                "op": OPS.get(t["sig"], "other"), "n": t["n"], "at": now, "pid": t["sender"]})
            if lost:
                out.append({"root": 0, "uid": -1, "comm": "", "op": "lost", "n": lost, "at": now, "pid": 0})
            return out
        finally:
            self._lock.release()

    def _mounted_now(self) -> bool:
        """Has anything been mounted or unmounted since the last call? What is there is looked at again soon (MOUNT_GAP_S)."""
        try:
            if self._mounts_fd < 0:
                self._mounts_fd = os.open("/proc/self/mountinfo", os.O_RDONLY | os.O_CLOEXEC)
            look = select.poll()
            look.register(self._mounts_fd, select.POLLPRI)
            return any(got & (select.POLLPRI | select.POLLERR) for _fd, got in look.poll(0))
        except (OSError, AttributeError):
            return False

    def _forget_mounts(self) -> None:
        fd, self._mounts_fd = self._mounts_fd, -1
        if fd >= 0:
            os.close(fd)

    def __del__(self, close=os.close) -> None:
        """One that is let go without handing over keeps nothing open."""
        fd, self._mounts_fd = getattr(self, "_mounts_fd", -1), -1
        if fd >= 0:
            with contextlib.suppress(OSError):
                close(fd)

    # ── irse ──────────────────────────────────────────────────────────────
    def handover(self) -> None:
        """Este gate se va: cierra lo suyo y lo fijado sigue decidiendo hasta que otro lo recoja."""
        with self._lock:
            self._over, self._again = True, None
            self._forget_mounts()
            self._wake.set()
            try:
                if self.maps:
                    self._settle()
            finally:
                b.close_fds([*self.maps.values(), *(fd for fds in self._tmp.values() for fd in fds)],
                            links=[*self.links.values(), *self._stale.values()])
                self._tmp = {}
                self._forget()

    def _unhook(self, hooks) -> None:
        """Quita esos programas del núcleo. OSError, si el conjunto no deja: siguen decidiendo."""
        path = self._path()
        for hook in hooks:
            if path:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(path, PIN + hook))
        b.close_fds((), links=[d.pop(h) for d in (self.links, self._stale) for h in hooks if h in d])

    def _drop(self) -> None:
        path, sec = self._path(), self._sec()
        try:
            names = [n for n in os.listdir(path) if n.startswith(PIN)] if path else []
        except FileNotFoundError:
            names = []
        for n in sorted(names, key=lambda n: n.startswith(PIN_MAP)):       # antes los programas que sus mapas
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(path, n))
        if self._listed is not None and self._listed is sec:
            sec.forget_ids([PIN_MAP + n for n in self.maps])
        b.close_fds([*self.maps.values(), *(fd for fds in self._tmp.values() for fd in fds)],
                    links=[*self.links.values(), *self._stale.values()])
        self._tmp = {}
        self._forget()

    def _drop_vacant(self) -> None:
        """Lo fijado en un conjunto que ya no es de nadie: con la protección apagada, este gate no tiene otro al que pasarlo."""
        from arx.modules import selfprotect
        path = self._path()
        for other in b.secret_sets():
            names = [n for n in os.listdir(other) if n.startswith(PIN)] if other != path else []
            if names and not selfprotect._set_occupied(other):
                for n in sorted(names, key=lambda n: n.startswith(PIN_MAP)):
                    os.unlink(os.path.join(other, n))
                b.discard_set(other)
        let_early_go()

    def release(self) -> None:
        """Suelta todo: solo tras la doble firma. Lo que estuviera en custodia queda como cualquier otra carpeta. Lo temporal de
        las salas ya sin procesos se vacía en un hilo aparte; lo de las demás lo quita systemd al acabar su unidad."""
        fds: list[int] = []
        with self._lock:
            rooms = self._rooms()
            for cg, (root, tmp) in rooms.items():
                if root:
                    b.map_update(self.maps["rooms"], struct.pack("<Q", cg), ROOM_VAL.pack(0, tmp))
            try:
                gone = self._deserted(set(rooms), self.maps["marks"]) if rooms else set()
            except OSError as e:
                vitals.swallowed("custodybook.release", e)
                gone = set()
            try:
                for cg in gone:
                    for fd in self._tmp.get(rooms[cg][1], ()):
                        fds.append(self._dup(fd))
                if "roots" in self.maps:
                    _open_all(self.maps["roots"])
                self._drop()
            except BaseException:
                b.close_fds(fds)
                raise
            if fds:
                threading.Thread(target=vitals.keep, args=(self._clean, fds), name="arx-custody-end", daemon=True).start()
            self._over, self._again = True, None
            self._forget_mounts()
            self._wake.set()
            self.roots, self._away, self._readers, self._lost, self._at, self._subs = {}, {}, {}, {}, {}, {}
            self._trees, self._refused, self._was, self._cut, self._left = {}, {}, {}, {}, {}
            self._names, self._recalled, self._named = {}, {}, ()
            self._view = {}, {}, {}
            self._drop_vacant()

    @staticmethod
    def _clean(fds: list[int]) -> None:
        while fds:
            fd = fds.pop()                             # de uno en uno: si su hilo vuelve a empezar, sigue por donde iba
            try:
                _empty_dir(fd)
            except OSError as e:
                vitals.swallowed("custodybook.release", e)
            finally:
                b.close_fds([fd])

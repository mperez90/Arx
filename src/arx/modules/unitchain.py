"""Arx · unitchain: con qué programas ha llegado cada servicio hasta donde está, dicho por el núcleo (0.1.2).

unithome dice en qué unidad empezó un proceso. Aquí se apunta lo que ha ejecutado su cadena desde entonces: cada programa,
cada guion y cada biblioteca. Los que el gate ya comprobó (de un paquete, o aceptados) están en `progs`, por el fichero que
son (inodo, dispositivo, generación y ctime). Lo que ejecuta un guion comprobado no deja nada si también lo está; lo demás
deja un nudo (`nodes`): qué fichero es, su guion, su línea de órdenes, el nudo del que viene y qué programa lo lanzó. El gate
(unitprogs) juzga cada nudo y deja la respuesta en `settled`.

  · un fichero sale de `progs` en el instante en que alguien lo abre para escribir, lo trunca o le cambia los atributos; se
    vuelve a comprobar la próxima vez que se use. `seen` dice desde cuándo no se escribe en uno que aún no está comprobado, y
    `taint`, que se ha escrito en uno que sí lo estaba: quien lo tenga cargado ya no es lo que se comprobó;
  · un intérprete vale por su guion, el fichero que abrió: siempre deja un nudo, salvo el guion con `#!` que ya está en `progs`;
  · lo que corre fuera del cgroup de su unidad (un contenedor) empieza su propia cadena, con lo que tenga dentro;
  · lo primero que arranca una unidad deja nudo siempre, con su entorno: lo que ponga ahí otro que no sea la unidad;
  · un proceso al que otro se engancha (ptrace, su memoria) queda marcado, y lo que salga de él; y al que tenía cargado algo
    que se ha escrito después lo marca el gate (`marks`).

`cleared` lo pregunta desde un programa del LSM. Lo que aún no está decidido espera: el núcleo detiene al proceso (SIGSTOP),
devuelve ERESTARTNOINTR y, cuando el gate lo suelta, la llamada se repite sola y se decide otra vez desde cero. El gate nunca
da un sí: completa lo que el núcleo sabe. El proceso se detiene al volver de la llamada, no dentro: no tiene cogido nada del
núcleo. Esperan como mucho ASKS a la vez, y nada de lo que el gate necesita (`nowait`). Si el gate no está, no espera nadie, y
a quien esperaba, `held_program`, que sigue clavado, le dice que no.
"""
from __future__ import annotations

import struct

from arx.modules import bpflsm as b
from arx.modules import bpfring, hookmode
from arx.modules.execscript import CHAIN, HELPER_READ_STR, LRU_HASH, MARK, NOEXIST, _drop, _look, _put

# ── lo apuntado de cada proceso (`homes`) ──
BIRTH, HOME, LAUNCH = 0, 8, 16     # su nacimiento, el cgroup de su unidad y cuándo la arrancó systemd
NODE, CUR = 24, 32                 # el último nudo de su cadena (0: nada que juzgar), y el del programa que corre
BOX = 40                           # el cgroup de fuera de su unidad en el que entró (un contenedor)
SKEY, SVER = 48, 64                # el guion que corre, si está en `progs`, y su versión de entonces
FLAGS, READS = 72, 76              # H_*, y cuántos ficheros que abra se apuntan todavía
XKEY = 80                          # el fichero del programa que corre (16)
VALUE = 96
NEW, KERNEL, PREP, STRAY = 0, (1 << 64) - 1, (1 << 64) - 2, (1 << 64) - 3      # en lugar del cgroup
# su guion cambió mientras corría; otro se enganchó a él; el primero de su BOX; el intérprete ya abrió SKEY
H_EDITED, H_TOUCHED, H_INIT, H_READ = 1, 2, 4, 8

PROG_VALUE, P_NAME = 256, 24       # P_* (4), ctime (ns 4, s 8), versión (8) y su ruta
P_OK, P_ARGS, P_BOX = 1, 2, 4      # comprobado; lo que hace lo dicen sus argumentos; vale solo en su contenedor
P_SEAL = 8                         # el fichero de un snap (snapseal): solo se vigila si alguien lo abre para escribir
SETTLED_VALUE = 256                # OK o BAD (4), por qué (4), el guion en `progs` (16) y su versión (8), y el fichero
OK, BAD = 1, 2
S_SKEY, S_SVER, S_NAME = 8, 24, 32
RULED_VALUE = 40                   # un no: nacimiento, nudo, H_* y `taint` de entonces, y hasta cuándo vale
R_FLAGS, R_TAINT, R_NO = 16, 24, 32
ASKS, ASK_VALUE = 64, 16           # los hilos que esperan a la vez: nacimiento (8) y proceso (4)
FIRST_VALUE = 32                   # la clave de un fichero (FILE), y si el intérprete es otro guion
FILE = 16                          # en las claves: inodo (8), dispositivo (4) y generación (4)

NODE_VALUE = 3072                  # un nudo:
N_PARENT, N_LAUNCHER, N_TGID, N_FLAGS, N_BIRTH = 0, 8, 16, 20, 24
N_FILE, N_CT, N_SCRIPT, N_SCT, N_BOX, N_HOME, N_BY = 32, 48, 64, 80, 96, 104, 112      # N_BY: el programa que lo lanzó (16)
N_NAME, N_INTERP, N_ARGC, N_ENVC, N_ARGS, N_ENV = 128, 368, 488, 492, 496, 1024
STEPS_UP = 64                      # carpetas y montajes que se suben para componer una ruta
NAME_MAX, INTERP_MAX, ARGS_MAX, ENV_MAX = N_INTERP - N_NAME, N_ARGC - N_INTERP, N_ENV - N_ARGS, NODE_VALUE - N_ENV
# lo lanzó systemd; desde un guion comprobado; es un guion (#!); su intérprete es otro guion; una biblioteca; el primero en
# esa caja; de la cadena del que la abrió (H_INIT)
F_FIRST, F_SCRIPTED, F_SHEBANG, F_CHAIN, F_LIB, F_ENTER, F_INIT = 1, 2, 4, 8, 16, 32, 64
LOST = (1 << 64) - 1               # en NODE: no cupo
SEEDED_MAX = 1 << 28               # en NODE, por debajo de esto: ya corría dentro de esa caja cuando se empezó a apuntar

ALIVE, SECOND, SKIPPED = 2, 3, 4   # casillas de `state` (0 y 1 son de execscript): hasta cuándo se espera al gate; los
#                                    nudos dichos en este segundo; y los que no se dijeron
STATE = 5
KIND_NODE, KIND_ASK, KIND_WRITTEN = 1, 2, 3       # lo que va por el ringbuf: (tipo, proceso, nudo) o (tipo, 0, fichero)
EVENT, WRITTEN = 16, 24
RING = 64 * 4096
SAY_MAX = 400                      # nudos que se dicen por segundo; los demás se miran cuando alguien pide algo
OPENS, OPEN_KEY, OPEN_VALUE = 512, 24, 24        # lo que abre un intérprete al empezar: (nudo, inodo, dispositivo) → cuál era
LEVELS = 6
ERESTARTNOINTR, EEXIST, EPERM = 513, 17, 1
BPF_PROG_LOAD = 5
SIGSTOP = 19
PROT_EXEC, FMODE_WRITE, ATTACH = 4, 2, 2
HELPER_CURRENT_CGROUP, HELPER_SEND_SIGNAL, HELPER_READ_USER, HELPER_D_PATH = 80, 109, 112, 147

MAPS = {"uh_progs": ("uprogs", FILE, PROG_VALUE, 16384, 1, b.BPF_MAP_TYPE_HASH),            # 1: BPF_F_NO_PREALLOC
        "uh_nodes": ("unodes", 8, NODE_VALUE, 8192, 1, b.BPF_MAP_TYPE_HASH),
        "uh_settled": ("usettled", 8, SETTLED_VALUE, 32768, 1 | b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_HASH),
        "uh_ruled": ("uruled", 4, RULED_VALUE, 4096, 1 | b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_HASH),
        "uh_asks": ("uasks", 4, ASK_VALUE, ASKS, 0, b.BPF_MAP_TYPE_HASH),               # hilo → quién es
        "uh_nowait": ("unowait", 8, 4, 256, b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_HASH),  # unidades que no esperan nunca
        "uh_marks": ("umarks", 4, 8, 4096, 1 | b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_HASH),     # proceso → su nacimiento
        "uh_boxes": ("uboxes", 8, 8, 4096, 0, LRU_HASH),
        "uh_first": ("ufirst", 4, FIRST_VALUE, 4096, 0, LRU_HASH),
        "uh_opens": ("uopens", OPEN_KEY, OPEN_VALUE, 16384, 0, LRU_HASH),
        "uh_seen": ("useen", FILE, 8, 16384, 0, LRU_HASH),
        "uh_taint": ("utaint", 4, 8, 1, 0, b.BPF_MAP_TYPE_ARRAY),                       # la última escritura en algo comprobado
        "uh_handled": ("uhandled", 4, 8, 1, b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_ARRAY),   # y hasta cuál ha mirado el gate
        "uh_zero": ("uzero", 4, NODE_VALUE, 1, b.BPF_F_RDONLY_PROG, b.BPF_MAP_TYPE_ARRAY),
        "uh_ring": ("uring", 0, 0, RING, 0, bpfring.BPF_MAP_TYPE_RINGBUF),
        "uh_ring_lost": ("ulost", 4, 8, 1, 0, b.BPF_MAP_TYPE_ARRAY)}
LSM = {"uh_first": "bprm_check_security", "uh_map": "mmap_file", "uh_open": "file_open", "uh_attr": "inode_setattr",
       "uh_trace": "ptrace_access_check", "uh_held": "bpf", "uh_heldr": "locked_down"}
LINKS = (*LSM, "uh_moved")
FOR_LSM = ("uprogs", "usettled", "uruled", "uasks", "unowait", "umarks", "utaint", "uhandled", "uring", "ulost")


def offsets(btf: b.BTF) -> dict | None:
    """Lo que hace falta además de lo de unithome. None: a este núcleo le falta algo."""
    from arx.modules import kbrake, kshield
    m = btf.member
    out = {"filename": m("linux_binprm", "filename"), "interp": m("linux_binprm", "interp"), "buf": m("linux_binprm", "buf"),
           "file": m("linux_binprm", "file"), "arg_start": m("mm_struct", "arg_start"), "arg_end": m("mm_struct", "arg_end"),
           "env_start": m("mm_struct", "env_start"), "env_end": m("mm_struct", "env_end"),
           "f_mode": m("file", "f_mode"), "f_path": m("file", "f_path"), "path_dentry": m("path", "dentry"),
           "d_inode": m("dentry", "d_inode"), "d_name": m("dentry", "d_name"), "qstr_name": m("qstr", "name"),
           **kshield._ctime(btf)}
    if not hookmode.sleepable():                   # ahí bpf_d_path no se admite en mmap_file: la ruta se compone aquí
        out |= {"d_parent": m("dentry", "d_parent"), "path_mnt": m("path", "mnt"), "task_fs": m("task_struct", "fs"),
                "fs_root": m("fs_struct", "root"), "mnt_root": m("vfsmount", "mnt_root"), "mount_mnt": m("mount", "mnt"),
                "mnt_parent": m("mount", "mnt_parent"), "mnt_mountpoint": m("mount", "mnt_mountpoint")}
    hooks: dict = {}
    for name, want in (("bprm_check_security", ()), ("mmap_file", ("file", "prot")), ("file_open", ("file",)),
                       ("inode_setattr", ("dentry",)), ("ptrace_access_check", ("child", "mode")), ("bpf", ("cmd",)),
                       ("locked_down", ("what",))):
        fid = btf.find(btf.KIND_FUNC, f"bpf_lsm_{name}")
        params = kbrake.func_params(btf, f"bpf_lsm_{name}") or []
        if fid is None or any(w not in params for w in want):
            return None
        hooks[name] = {"id": fid, **{w: 8 * params.index(w) for w in want}}
    lockdown = kshield.enum_values(btf, "lockdown_reason")
    out["reads"] = [lockdown[n] for n in ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM") if n in lockdown]
    return None if any(v is None for v in out.values()) else {**out, "hooks": hooks, **hookmode.map_offsets(btf)}


# ── trozos ──
def _or(reg: int, imm: int) -> bytes:
    return b.insn(0x47, reg, 0, 0, imm)


def _probe_id(off: dict, reg: int, key: int, ct: int, tmp: int, fail: str) -> list:
    """Desde un tracepoint: [key, +16) y [ct, +16) (ns 4, 0, s 8), del inodo en `reg`, que se gasta. Usa r0-r3 y [tmp, +8)."""
    from arx.modules import kshield
    pr = kshield._pr
    return [b.st_dw(10, key, 0), b.st_dw(10, key + 8, 0), b.st_dw(10, ct, 0), b.st_dw(10, ct + 8, 0),
            *pr(key, 8, reg, off["i_ino"]), *pr(key + 12, 4, reg, off["i_gen"]),
            *pr(ct, 4, reg, off["ctime_nsec"]), b.ldx_w(1, 10, ct), b.and_imm(1, 0x7FFFFFFF), b.stx_w(10, 1, ct),
            *pr(ct + 8, 8, reg, off["ctime_sec"]), b.st_dw(10, tmp, 0), *pr(tmp, 8, reg, off["i_sb"]),
            b.ldx_dw(reg, 10, tmp), ("jeq_imm", reg, 0, fail), *pr(key + 8, 4, reg, off["s_dev"])]


def _inode_id(off: dict, reg: int, key: int, ct: int | None, fail: str) -> list:
    """Lo mismo desde un programa del LSM. Usa r1 y r2."""
    from arx.modules import kshield
    when = [] if ct is None else [b.st_dw(10, ct, 0), *kshield._ctime_nsec(off, reg, ct),
                                  b.ldx_dw(2, reg, off["ctime_sec"]), b.stx_dw(10, 2, ct + 8)]
    return [b.ldx_dw(2, reg, off["i_ino"]), b.stx_dw(10, 2, key), b.ldx_w(2, reg, off["i_gen"]), b.stx_w(10, 2, key + 12),
            *when, b.ldx_dw(1, reg, off["i_sb"]), ("jeq_imm", 1, 0, fail), b.ldx_w(2, 1, off["s_dev"]),
            b.stx_w(10, 2, key + 8)]


def _in_map(fd: int, reg: int, at: int) -> list:
    """r0 = lo que hay en ese mapa con la clave que está en [reg + at], la pila o un valor de otro mapa."""
    return [b.mov_reg(2, reg), b.add_imm(2, at), b.ld_map_fd(1, fd), b.call(b.HELPER_MAP_LOOKUP)]


def _checked(fds: dict, key: int, ct: int, no: str) -> list:
    """r0 = lo que dice `progs` de ese fichero, y r1 sus P_*, si está comprobado y no ha cambiado; si no, a `no`."""
    return [*_in_map(fds["uprogs"], 10, key), ("jeq_imm", 0, 0, no),
            b.ldx_w(1, 0, 4), b.ldx_w(2, 10, ct), ("jne_reg", 1, 2, no),
            b.ldx_dw(1, 0, 8), b.ldx_dw(2, 10, ct + 8), ("jne_reg", 1, 2, no),
            b.ldx_w(1, 0, 0), ("jset_imm", 1, P_OK, f"{no}{key}"), ("ja", no), f"{no}{key}"]


def _inside(at_v, slow: str, here: str) -> list:
    """A `here` si quien llama sigue en el cgroup de su unidad (HOME) o en uno de dentro; si no, a `slow`. `at_v(reg)`: cómo
    se llega a lo apuntado de él. Usa r0-r5."""
    out = [b.call(HELPER_CURRENT_CGROUP), *at_v(1), b.ldx_dw(1, 1, HOME), ("jeq_reg", 0, 1, here)]
    for level in range(1, LEVELS + 1):
        out += [b.mov_imm(1, level), b.call(b.HELPER_ANCESTOR_CGROUP), ("jeq_imm", 0, 0, slow),
                *at_v(1), b.ldx_dw(1, 1, HOME), ("jeq_reg", 0, 1, here)]
    return [*out, ("ja", slow)]


def _edited(fds: dict, at_v, tmp: int, tag: str, yes: str) -> list:
    """¿Se ha abierto para escribir el guion que corre desde que se comprobó? A `yes`; si no, sigue. Usa r0-r5 y [tmp]."""
    return [*at_v(2), b.ldx_dw(1, 2, SKEY), ("jeq_imm", 1, 0, f"{tag}cur"),
            *_in_map(fds["uprogs"], 2, SKEY), ("jeq_imm", 0, 0, yes),
            b.ldx_dw(1, 0, 16), *at_v(2), b.ldx_dw(2, 2, SVER), ("jne_reg", 1, 2, yes),
            f"{tag}cur", *at_v(2), b.ldx_dw(1, 2, CUR), ("jeq_imm", 1, 0, f"{tag}same"),
            *_in_map(fds["usettled"], 2, CUR), ("jeq_imm", 0, 0, f"{tag}same"),
            b.ldx_dw(1, 0, S_SKEY), ("jeq_imm", 1, 0, f"{tag}same"),
            b.ldx_dw(1, 0, S_SVER), b.stx_dw(10, 1, tmp),
            *_in_map(fds["uprogs"], 0, S_SKEY), ("jeq_imm", 0, 0, yes),
            b.ldx_dw(1, 0, 16), b.ldx_dw(2, 10, tmp), ("jne_reg", 1, 2, yes),
            f"{tag}same"]


# la pila de los dos programas que hacen nudos
TGID, OLD, FL, PTR, AGE = -4, -8, -16, -24, -32
KEY, CT, SCRIPT, SCT, VER, ID, HERE, EV = -48, -64, -80, -96, -104, -112, -120, -136


def _r9(reg: int) -> list:
    return [b.mov_reg(reg, 9)]


def _enter(fds: dict) -> list:
    """¿Corre ya fuera del cgroup de su unidad? Ahí empieza su propia cadena, y se apunta quién fue el primero. r9 = lo suyo."""
    return [b.ldx_dw(1, 9, BOX), ("jne_imm", 1, 0, "home"), *_inside(_r9, "away", "home"),
            "away", b.call(HELPER_CURRENT_CGROUP), b.stx_dw(10, 0, HERE), b.stx_dw(9, 0, BOX), b.st_dw(9, NODE, 0),
            b.ldx_w(1, 10, FL), _or(1, F_ENTER), b.stx_w(10, 1, FL),
            b.ld_map_fd(1, fds["uboxes"]), b.mov_reg(2, 10), b.add_imm(2, HERE), b.mov_reg(3, 10), b.add_imm(3, AGE),
            b.mov_imm(4, NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("jne_imm", 0, 0, "home"),
            b.ldx_w(1, 9, FLAGS), _or(1, H_INIT), b.stx_w(9, 1, FLAGS),
            "home"]


def _since(fds: dict, key: int, at: int) -> list:
    """Ese fichero, mirado desde [at] (o desde antes, si ya lo estaba): si alguien lo abre para escribir, sale."""
    return [b.ld_map_fd(1, fds["useen"]), b.mov_reg(2, 10), b.add_imm(2, key), b.mov_reg(3, 10), b.add_imm(3, at),
            b.mov_imm(4, NOEXIST), b.call(b.HELPER_MAP_UPDATE)]


def _knot(fds: dict, done: str) -> list:
    """Un nudo nuevo, en r8, con lo que ya se sabe (de la pila y de r9). A `done` si la cadena ya no vale, o si no cabe."""
    tries = [x for i in range(3) for x in (
        b.ld_map_fd(1, fds["unodes"]), b.mov_reg(2, 10), b.add_imm(2, ID), b.mov_reg(3, 8), b.mov_imm(4, NOEXIST),
        b.call(b.HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, "tied"),
        b.ldx_dw(1, 10, ID), b.add_imm(1, 1), b.stx_dw(10, 1, ID))]                 # otro nació en el mismo instante
    copy = [x for frm, to in ((KEY, N_FILE), (CT, N_CT), (SCRIPT, N_SCRIPT), (SCT, N_SCT)) for i in (0, 8)
            for x in (b.ldx_dw(1, 10, frm + i), b.stx_dw(8, 1, to + i))]
    return [*_in_map(fds["usettled"], 9, NODE), ("jeq_imm", 0, 0, "tie"), b.ldx_w(1, 0, 0), ("jeq_imm", 1, BAD, done),
            "tie", b.st_w(10, PTR, 0), *_look(fds["uzero"], PTR), ("jeq_imm", 0, 0, "loose"), b.mov_reg(8, 0),
            b.call(b.HELPER_KTIME), b.stx_dw(10, 0, ID), *tries,
            "loose", b.st_dw(9, NODE, -1), ("ja", done),
            "tied", *_since(fds, KEY, ID), b.ldx_dw(1, 10, SCRIPT), ("jeq_imm", 1, 0, "alone"), *_since(fds, SCRIPT, ID),
            "alone", *_look(fds["unodes"], ID), ("jeq_imm", 0, 0, "loose"), b.mov_reg(8, 0),
            *[x for frm, to in ((NODE, N_PARENT), (CUR, N_LAUNCHER), (BIRTH, N_BIRTH), (BOX, N_BOX), (HOME, N_HOME),
                                (XKEY, N_BY), (XKEY + 8, N_BY + 8))
              for x in (b.ldx_dw(1, 9, frm), b.stx_dw(8, 1, to))],
            b.ldx_w(1, 10, TGID), b.stx_w(8, 1, N_TGID),
            b.ldx_w(1, 9, FLAGS), b.and_imm(1, H_INIT), b.mov_imm(2, 0), ("jeq_imm", 1, 0, "mine"), b.mov_imm(2, F_INIT),
            "mine", b.ldx_w(1, 10, FL), b.or_reg(1, 2), b.stx_w(8, 1, N_FLAGS), *copy]


def _say(fds: dict, done: str) -> list:
    """El nudo pasa a ser el de su cadena, y se dice al gate (hasta SAY_MAX por segundo). r8 y r9 se gastan."""
    return [b.ldx_dw(1, 10, ID), b.stx_dw(9, 1, NODE), b.stx_dw(10, 1, EV + 8),
            b.st_w(10, EV, KIND_NODE), b.ldx_w(1, 10, TGID), b.stx_w(10, 1, EV + 4),
            b.call(b.HELPER_KTIME), b.mov_reg(8, 0), b.rsh_imm(8, 30), b.lsh_imm(8, 32),
            b.st_w(10, PTR, SECOND), *_look(fds["state"], PTR), ("jeq_imm", 0, 0, done),
            b.ldx_dw(1, 0, 0), b.mov_reg(2, 1), b.rsh_imm(2, 32), b.lsh_imm(2, 32), ("jeq_reg", 2, 8, "same"),
            b.mov_reg(1, 8),
            "same", b.add_imm(1, 1), b.stx_dw(0, 1, 0), b.lsh_imm(1, 32), b.rsh_imm(1, 32), ("jgt_imm", 1, SAY_MAX, "many"),
            *bpfring.emit(fds["uring"], fds["ulost"], EV, EVENT), ("ja", done),
            "many", b.st_w(10, PTR, SKIPPED), *_look(fds["state"], PTR), ("jeq_imm", 0, 0, done),
            b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", done)]


# ── al ejecutar ──
def first_program(off: dict, fds: dict) -> bytes:
    """bprm_check_security(bprm): si es un guion (#!), qué fichero es, por hilo. Siempre 0."""
    tid, key, ct = -4, -40, -24                                 # [-40, -8): FIRST_VALUE
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.call(b.HELPER_PID_TGID), b.stx_w(10, 0, tid),
        b.ldx_w(6, 7, off["buf"]), b.and_imm(6, 0xFFFF),
        b.ldx_dw(1, 7, off["filename"]), b.ldx_dw(2, 7, off["interp"]), ("jne_reg", 1, 2, "again"),
        ("jne_imm", 6, MARK, "none"),
        b.ldx_dw(8, 7, off["file"]), ("jeq_imm", 8, 0, "none"), b.ldx_dw(8, 8, off["f_inode"]), ("jeq_imm", 8, 0, "none"),
        *_inode_id(off, 8, key, ct, "none"), *_put(fds["ufirst"], tid, key), ("ja", "out"),
        "again", ("jne_imm", 6, MARK, "out"), *_look(fds["ufirst"], tid), ("jeq_imm", 0, 0, "out"),
        b.st_w(0, FILE + 4, CHAIN), ("ja", "out"),
        "none", *_drop(fds["ufirst"], tid),
        "out", b.mov_imm(0, 0), b.exit_()])


def on_exec(off: dict, fds: dict) -> list:
    """Lo de esta parte en sched_process_exec, tras saber su unidad: r6 = bprm, r7 = la tarea, r9 = lo apuntado de él, y en la
    pila TGID, OLD (el hilo que hizo el exec), AGE (su nacimiento) y FL. Termina en «out»."""
    from arx.modules import kshield
    pr = kshield._pr

    def follow(reg: int, *fields) -> list:
        return [x for f in fields for x in (b.st_dw(10, PTR, 0), *pr(PTR, 8, reg, off[f]), b.ldx_dw(reg, 10, PTR),
                                            ("jeq_imm", reg, 0, "file"))]
    skey = [x for i in (0, 8) for x in (b.ldx_dw(1, 10, SCRIPT + i), b.stx_dw(9, 1, SKEY + i))]
    xkey = [x for i in (0, 8) for x in (b.ldx_dw(1, 10, KEY + i), b.stx_dw(9, 1, XKEY + i))]
    return [
        b.ldx_dw(1, 9, HOME), ("jeq_imm", 1, -1, "out"), ("jeq_imm", 1, -3, "out"),
        *[b.st_dw(10, i, 0) for i in (KEY, KEY + 8, CT, CT + 8, SCRIPT, SCRIPT + 8, SCT, SCT + 8, VER)],
        *_enter(fds),
        # el guion con #!: el fichero que vio el primer paso
        b.st_dw(10, PTR, 0), *pr(PTR, 8, 6, off["filename"]), b.ldx_dw(8, 10, PTR),
        b.st_dw(10, PTR, 0), *pr(PTR, 8, 6, off["interp"]), b.ldx_dw(1, 10, PTR), ("jeq_reg", 1, 8, "plain"),
        b.ldx_w(1, 10, FL), _or(1, F_SHEBANG), b.stx_w(10, 1, FL),
        *_look(fds["ufirst"], OLD), ("jeq_imm", 0, 0, "plain"),
        *[x for i in (0, 8) for x in (b.ldx_dw(1, 0, i), b.stx_dw(10, 1, SCRIPT + i))],
        b.ldx_w(1, 0, FILE), b.stx_w(10, 1, SCT), b.ldx_dw(1, 0, FILE + 8), b.stx_dw(10, 1, SCT + 8),
        b.ldx_w(1, 0, FILE + 4), ("jeq_imm", 1, 0, "whole"), b.ldx_w(1, 10, FL), _or(1, F_CHAIN), b.stx_w(10, 1, FL),
        "whole", *_drop(fds["ufirst"], OLD),
        "plain",
        # lo que corría hasta ahora: ¿un guion comprobado, y sin cambios desde entonces?
        b.ldx_dw(1, 9, SKEY), ("jeq_imm", 1, 0, "sort"), b.ldx_w(1, 9, FLAGS), b.and_imm(1, H_READ), ("jeq_imm", 1, 0, "bare"),
        ("ja", "guided"),
        "sort", b.ldx_dw(1, 9, CUR), ("jeq_imm", 1, 0, "bare"), *_in_map(fds["usettled"], 9, CUR), ("jeq_imm", 0, 0, "bare"),
        b.ldx_w(1, 0, 0), ("jne_imm", 1, OK, "bare"), b.ldx_dw(1, 0, S_SKEY), ("jeq_imm", 1, 0, "bare"),
        "guided", b.ldx_w(1, 10, FL), _or(1, F_SCRIPTED), b.stx_w(10, 1, FL),
        "bare", *_edited(fds, _r9, PTR, "x", "edited"), ("ja", "exe"),
        "edited", b.ldx_w(1, 9, FLAGS), _or(1, H_EDITED), b.stx_w(9, 1, FLAGS),
        "exe", b.ldx_w(1, 9, FLAGS), b.and_imm(1, ~H_READ), b.stx_w(9, 1, FLAGS),
        b.mov_reg(8, 7), *follow(8, "mm", "exe_file", "f_inode"), *_probe_id(off, 8, KEY, CT, PTR, "file"),
        "file",
        # lo lanza un guion comprobado, y él también lo está: no hay nada que juzgar. Dentro de una caja, solo lo que es de ella
        b.ldx_w(1, 10, FL), ("jset_imm", 1, F_FIRST | F_ENTER | F_CHAIN, "knot"), ("jset_imm", 1, F_SCRIPTED, "seen"),
        ("ja", "knot"), "seen",
        *_checked(fds, KEY, CT, "knot"), *_same_place("knot", "ex"),
        b.ldx_w(2, 10, FL), ("jset_imm", 2, F_SHEBANG, "script"), ("jset_imm", 1, P_ARGS, "knot"), ("ja", "clean"),
        "script", *_checked(fds, SCRIPT, SCT, "knot"), *_same_place("knot", "sc"), ("jset_imm", 1, P_ARGS, "knot"),
        b.ldx_dw(1, 0, 16), b.stx_dw(10, 1, VER),
        "clean", b.st_dw(9, CUR, 0), *skey, *xkey, b.ldx_dw(1, 10, VER), b.stx_dw(9, 1, SVER), b.st_w(9, READS, 0),
        ("ja", "out"),
        "knot", *_knot(fds, "gone"),
        b.st_dw(10, PTR, 0), *pr(PTR, 8, 6, off["filename"]), b.ldx_dw(3, 10, PTR),
        b.mov_reg(1, 8), b.add_imm(1, N_NAME), b.mov_imm(2, NAME_MAX), b.call(HELPER_READ_STR),
        b.st_dw(10, PTR, 0), *pr(PTR, 8, 6, off["interp"]), b.ldx_dw(3, 10, PTR),
        b.mov_reg(1, 8), b.add_imm(1, N_INTERP), b.mov_imm(2, INTERP_MAX), b.call(HELPER_READ_STR),
        *_line(off),
        b.ldx_dw(1, 10, ID), b.stx_dw(9, 1, CUR), b.st_dw(9, SKEY, 0), b.st_dw(9, SKEY + 8, 0), b.st_dw(9, SVER, 0),
        b.st_w(9, READS, OPENS), *xkey,
        *_say(fds, "out"),
        "gone", *xkey, b.st_dw(9, CUR, 0), b.st_dw(9, SKEY, 0), b.st_dw(9, SKEY + 8, 0), b.st_dw(9, SVER, 0), b.st_w(9, READS, 0),
        ("ja", "out")]


def _same_place(no: str, tag: str) -> list:
    """Lo comprobado en un contenedor vale ahí, y lo de fuera, fuera: P_BOX (en r1) como BOX. Conserva r0 y r1."""
    return [b.ldx_dw(3, 9, BOX), b.mov_reg(2, 1), b.and_imm(2, P_BOX), ("jeq_imm", 3, 0, f"{tag}host"),
            ("jeq_imm", 2, 0, no), ("ja", f"{tag}ok"), f"{tag}host", ("jne_imm", 2, 0, no), f"{tag}ok"]


def _line(off: dict) -> list:
    """La línea de órdenes, como la dejó el exec, y si no lo lanza un guion comprobado, su entorno: en el nudo de r8, con lo que
    miden de verdad. r7 = la tarea; se gastan r6 y r7."""
    from arx.modules import kshield
    pr = kshield._pr

    def text(start: str, end: str, size: int, at: int, most: int, done: str) -> list:
        return [b.st_dw(10, PTR, 0), *pr(PTR, 8, 7, off[end]), b.ldx_dw(6, 10, PTR),
                b.st_dw(10, PTR, 0), *pr(PTR, 8, 7, off[start]), b.ldx_dw(3, 10, PTR), ("jgt_reg", 3, 6, done),
                b.sub_reg(6, 3), b.stx_w(8, 6, size), ("jeq_imm", 6, 0, done),
                ("jgt_imm", 6, most, f"{done}l"), b.mov_reg(2, 6), ("ja", f"{done}r"),
                f"{done}l", b.mov_imm(2, most),
                f"{done}r", b.mov_reg(1, 8), b.add_imm(1, at), b.call(HELPER_READ_USER), done]
    return [b.st_dw(10, PTR, 0), *pr(PTR, 8, 7, off["mm"]), b.ldx_dw(7, 10, PTR), ("jeq_imm", 7, 0, "said"),
            *text("arg_start", "arg_end", N_ARGC, N_ARGS, ARGS_MAX, "args"),
            b.ldx_w(1, 10, FL), ("jset_imm", 1, F_SCRIPTED, "said"),
            *text("env_start", "env_end", N_ENVC, N_ENV, ENV_MAX, "envs"),
            "said"]


def fork_copy(fds: dict, value: int, parent: int) -> list:
    """Lo de quien lo lanza (r9), en el valor nuevo de la pila: todo menos el nacimiento y lo que aún va a abrir. Si el gate lo
    había marcado ([parent], su tgid), el hijo también. Usa r0-r5."""
    return [x for i in (*range(HOME, FLAGS, 8), XKEY, XKEY + 8) for x in (b.ldx_dw(1, 9, i), b.stx_dw(10, 1, value + i))] + [
        b.ldx_w(1, 9, FLAGS), b.stx_w(10, 1, value + FLAGS), b.st_w(10, value + READS, 0),
        *_look(fds["umarks"], parent), ("jeq_imm", 0, 0, "plain"), b.ldx_dw(1, 0, 0), b.ldx_dw(2, 9, BIRTH),
        ("jne_reg", 1, 2, "plain"), b.ldx_w(1, 9, FLAGS), _or(1, H_EDITED), b.stx_w(10, 1, value + FLAGS), "plain"]


# ── al cargar código, al abrir, al tocar ──
def _mine(off: dict, fds: dict, key: int, age: int) -> list:
    """r9 = lo apuntado de quien llama, si viene de una unidad; si no, a «out». Deja su tgid en [key] y su nacimiento en
    [age]."""
    from arx.modules import kshield
    return [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, key), *_look(fds["homes"], key),
            ("jeq_imm", 0, 0, "out"), b.mov_reg(9, 0),
            b.ldx_dw(1, 9, HOME), *[("jeq_imm", 1, n, "out") for n in (0, -1, -2, -3)],
            b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "out"), b.ldx_dw(1, 0, off["group_leader"]),
            ("jeq_imm", 1, 0, "out"), b.ldx_dw(2, 1, off["start"]), b.stx_dw(10, 2, age),
            b.ldx_dw(1, 9, BIRTH), *kshield._birth_ne(age, "out", "m")]


def _climbed(off: dict) -> list:
    """La ruta del fichero de r7 vista por quien lo carga, en trozos desde el final, donde un programa llevaría su entorno
    (N_ENV, y en N_ENVC cuánto): del nombre a la raíz del proceso, pasando de un montaje al que lo contiene. Si no cabe o no
    se llega, 0. Lo que va escrito se lleva en el propio nudo: así el verificador ve iguales todas las vueltas. r8 = el nudo. Gasta r6, r7 y los sitios de la pila que el nudo ya copió."""
    from arx.modules import kshield
    pr, rootm, rootd, n, tmp = kshield._pr, KEY, KEY + 8, CT, SCRIPT
    near = lambda reg, at: [b.st_dw(10, tmp, 0), *pr(tmp, 8, reg, at), b.ldx_dw(1, 10, tmp)]      # noqa: E731
    return [
        b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "named"), b.mov_reg(6, 0), *near(6, off["task_fs"]),
        ("jeq_imm", 1, 0, "named"), b.mov_reg(6, 1), *near(6, off["fs_root"] + off["path_mnt"]), b.stx_dw(10, 1, rootm),
        *near(6, off["fs_root"] + off["path_dentry"]), b.stx_dw(10, 1, rootd),
        *near(7, off["f_path"] + off["path_dentry"]), b.mov_reg(6, 1),
        *near(7, off["f_path"] + off["path_mnt"]), b.mov_reg(7, 1), b.st_dw(10, n, 0),
        "climb", b.ldx_dw(1, 10, n), b.add_imm(1, 1), b.stx_dw(10, 1, n), ("jgt_imm", 1, STEPS_UP, "lost"),
        b.ldx_dw(1, 10, rootd), ("jne_reg", 1, 6, "under"), b.ldx_dw(1, 10, rootm), ("jeq_reg", 1, 7, "top"),
        "under", *near(7, off["mnt_root"]), ("jne_reg", 1, 6, "inside"),
        b.add_imm(7, -off["mount_mnt"]), *near(7, off["mnt_mountpoint"]), b.mov_reg(6, 1), *near(7, off["mnt_parent"]),
        ("jeq_reg", 1, 7, "top"), b.mov_reg(7, 1), b.add_imm(7, off["mount_mnt"]), ("ja", "climb"),
        "inside", *near(6, off["d_name"] + off["qstr_name"]), b.mov_reg(3, 1),
        b.ldx_w(2, 8, N_ENVC), ("jgt_imm", 2, ENV_MAX - 256, "lost"),
        b.mov_reg(1, 8), b.add_imm(1, N_ENV), b.add_reg(1, 2), b.mov_imm(2, 256), b.call(HELPER_READ_STR),
        ("jgt_imm", 0, 256, "lost"), b.ldx_w(1, 8, N_ENVC), b.add_reg(1, 0), b.stx_w(8, 1, N_ENVC),
        *near(6, off["d_parent"]), ("jeq_reg", 1, 6, "lost"), b.mov_reg(6, 1), ("ja", "climb"),
        "lost", b.st_w(8, N_ENVC, 0),
        "top", "named"]


def map_program(off: dict, fds: dict, path: bool = True) -> bytes:
    """mmap_file(file, …, prot, …): un fichero que se carga para ejecutarlo y que aún no está comprobado deja un nudo, con su
    ruta (`path`: con bpf_d_path; si este núcleo no la da ahí, el nombre; en un programa que no es del LSM, _climbed).
    Siempre 0."""
    hook = off["hooks"]["mmap_file"]
    if not hookmode.sleepable():
        name = _climbed(off)
    elif path:
        name = [b.mov_reg(1, 7), b.add_imm(1, off["f_path"]), b.mov_reg(2, 8), b.add_imm(2, N_NAME), b.mov_imm(3, NAME_MAX),
                b.call(HELPER_D_PATH)]
    else:
        name = [b.ldx_dw(3, 7, off["f_path"] + off["path_dentry"]), ("jeq_imm", 3, 0, "named"),
                b.ldx_dw(3, 3, off["d_name"] + off["qstr_name"]), b.mov_reg(1, 8), b.add_imm(1, N_NAME),
                b.mov_imm(2, NAME_MAX), b.call(HELPER_READ_STR), "named"]
    if hookmode.mode() == hookmode.FMODRET:
        asked = [b.mov_reg(6, 1), b.ldx_dw(7, 6, hook["file"]), ("jeq_imm", 7, 0, "out"),
                 *hookmode.map_exec(off, 6, hook["prot"], hook["file"], "out")]
    else:
        asked = [b.ldx_dw(7, 1, hook["file"]), b.ldx_dw(2, 1, hook["prot"]), ("jeq_imm", 7, 0, "out"),
                 ("jset_imm", 2, PROT_EXEC, "exec"), ("ja", "out")]
    return b.assemble([
        *asked,
        "exec", b.st_dw(10, FL, F_LIB), *_mine(off, fds, TGID, AGE),
        b.ldx_dw(6, 7, off["f_inode"]), ("jeq_imm", 6, 0, "out"),
        b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "out"),              # su propio programa: lo dice el exec
        b.ldx_dw(1, 0, off["mm"]), ("jeq_imm", 1, 0, "out"), b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, "other"),
        b.ldx_dw(1, 1, off["f_inode"]), ("jeq_reg", 1, 6, "out"),
        "other", *[b.st_dw(10, i, 0) for i in (SCRIPT, SCRIPT + 8, SCT, SCT + 8)], *_enter(fds),
        *_inode_id(off, 6, KEY, CT, "out"),
        b.ldx_w(1, 10, FL), ("jset_imm", 1, F_ENTER, "knot"),
        *_checked(fds, KEY, CT, "knot"), *_same_place("knot", "ex"), ("ja", "out"),
        "knot", *_knot(fds, "out"), *name, *_say(fds, "out"),
        "out", b.mov_imm(0, 0), b.exit_()])


def open_program(off: dict, fds: dict) -> bytes:
    """file_open(file). Para escribir: deja de estar comprobado en este instante, y se dice. Para leer, si es de un intérprete
    que acaba de empezar: qué fichero es. Siempre 0."""
    # la clave de `opens`, [-24, 0): nudo y fichero; su valor, [-48, -24): ctime, generación y cuándo
    key, node, now, ct, tgid, age, told = -16, -24, -32, -48, -52, -64, -88
    return b.assemble([
        b.ldx_dw(7, 1, off["hooks"]["file_open"]["file"]), ("jeq_imm", 7, 0, "out"),
        b.ldx_dw(8, 7, off["f_inode"]), ("jeq_imm", 8, 0, "out"),
        b.ldx_w(6, 7, off["f_mode"]), ("jset_imm", 6, FMODE_WRITE, "write"),
        *_mine(off, fds, tgid, age), b.ldx_dw(6, 9, SKEY), ("jeq_imm", 6, 0, "first"),
        b.ldx_w(1, 9, FLAGS), ("jset_imm", 1, H_READ, "first"), ("ja", "which"),
        "first", b.ldx_w(1, 9, READS), ("jeq_imm", 1, 0, "out"),
        "which", *_inode_id(off, 8, key, ct, "out"),
        ("jeq_imm", 6, 0, "count"), b.ldx_dw(1, 10, key), ("jne_reg", 1, 6, "count"),
        b.ldx_dw(1, 10, key + 8), b.ldx_dw(2, 9, SKEY + 8), ("jne_reg", 1, 2, "count"),
        b.ldx_w(1, 9, FLAGS), _or(1, H_READ), b.stx_w(9, 1, FLAGS),
        "count", b.ldx_w(1, 9, READS), ("jeq_imm", 1, 0, "out"), b.add_imm(1, -1), b.stx_w(9, 1, READS),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, now), *_since(fds, key, now),
        b.ldx_dw(1, 9, CUR), b.stx_dw(10, 1, node), b.ldx_w(1, 10, key + 12), b.stx_w(10, 1, ct + 4), b.st_w(10, key + 12, 0),
        *_put(fds["uopens"], node, ct), ("ja", "out"),
        "write", *_inode_id(off, 8, key, None, "out"), *_drop(fds["useen"], key),
        *_look(fds["uprogs"], key), ("jeq_imm", 0, 0, "out"), b.ldx_w(6, 0, 0), *_drop(fds["uprogs"], key),
        b.and_imm(6, P_OK), ("jeq_imm", 6, 0, "out"),
        b.st_w(10, now, 0), *_look(fds["utaint"], now), ("jeq_imm", 0, 0, "out"), b.mov_reg(7, 0),
        b.call(b.HELPER_KTIME), b.stx_dw(7, 0, 0),
        b.st_dw(10, told, KIND_WRITTEN), *[x for i in (0, 8) for x in (b.ldx_dw(1, 10, key + i), b.stx_dw(10, 1, told + 8 + i))],
        *bpfring.emit(fds["uring"], fds["ulost"], told, WRITTEN),
        "out", b.mov_imm(0, 0), b.exit_()])


def attr_program(off: dict, fds: dict) -> bytes:
    """inode_setattr(…, dentry, …): truncar o cambiar los atributos: hay que volver a comprobarlo."""
    return b.assemble([
        b.ldx_dw(7, 1, off["hooks"]["inode_setattr"]["dentry"]), ("jeq_imm", 7, 0, "out"),
        b.ldx_dw(8, 7, off["d_inode"]), ("jeq_imm", 8, 0, "out"),
        *_inode_id(off, 8, -16, None, "out"), *_drop(fds["uprogs"], -16), *_drop(fds["useen"], -16),
        "out", b.mov_imm(0, 0), b.exit_()])


def trace_program(off: dict, fds: dict) -> bytes:
    """ptrace_access_check(child, mode): quien se engancha a un servicio (o abre su memoria) puede hacer que ejecute lo que
    quiera. Si no viene a su vez de una unidad conocida y de programas comprobados, el servicio queda marcado. Siempre 0."""
    child, me = -4, -8
    hook = off["hooks"]["ptrace_access_check"]
    return b.assemble([
        b.ldx_dw(7, 1, hook["child"]), b.ldx_dw(2, 1, hook["mode"]), ("jset_imm", 2, ATTACH, "attach"), ("ja", "out"),
        "attach", ("jeq_imm", 7, 0, "out"), b.ldx_w(1, 7, off["tgid"]), b.stx_w(10, 1, child),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, me), b.ldx_w(1, 10, child), ("jeq_reg", 0, 1, "out"),
        *_look(fds["homes"], me), ("jeq_imm", 0, 0, "touch"), b.ldx_dw(1, 0, BOX), ("jne_imm", 1, 0, "touch"),
        b.ldx_w(1, 0, FLAGS), ("jne_imm", 1, 0, "touch"), b.mov_reg(9, 0),
        *_in_map(fds["units"], 9, HOME), ("jeq_imm", 0, 0, "touch"), b.ldx_dw(1, 9, NODE), ("jeq_imm", 1, 0, "out"),
        *_in_map(fds["usettled"], 9, NODE), ("jeq_imm", 0, 0, "touch"), b.ldx_w(1, 0, 0), ("jeq_imm", 1, OK, "out"),
        "touch", *_look(fds["homes"], child), ("jeq_imm", 0, 0, "out"),
        b.ldx_w(1, 0, FLAGS), _or(1, H_TOUCHED), b.stx_w(0, 1, FLAGS),
        "out", b.mov_imm(0, 0), b.exit_()])


def moved_program(off: dict, fds: dict) -> bytes:
    """cgroup_attach_task(destino, su ruta, tarea, …): lo que systemd aún está preparando solo lo mueven él y systemd. Si lo
    mueve otro, su cgroup ya no dice de qué unidad es."""
    from arx.modules import kshield
    tgid, me = -4, -8
    return b.assemble([
        b.ldx_dw(7, 1, 16), b.st_w(10, tgid, 0), *kshield._pr(tgid, 4, 7, off["tgid"]),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, "out"),
        b.ldx_w(1, 10, tgid), ("jeq_reg", 0, 1, "out"), b.stx_w(10, 0, me),
        *_look(fds["homes"], tgid), ("jeq_imm", 0, 0, "out"),
        b.ldx_dw(1, 0, HOME), ("jeq_imm", 1, 0, "stray"), ("jeq_imm", 1, -2, "stray"), ("ja", "out"),
        "stray", b.st_dw(0, HOME, -3),
        "out", b.mov_imm(0, 0), b.exit_()])


# ── la pregunta ──
def cleared(fds: dict, at: int, yes: str, no: str, tag: str, wait: str | None, unless: tuple | list = ()) -> list:
    """Desde un programa del LSM, con r0 = lo apuntado de quien llama (es suyo, y viene de una unidad): ¿vale su unidad y todo lo
    que ha ejecutado su cadena? A `yes` o a `no`; con `wait`, lo que aún no está decidido queda detenido hasta que el gate lo
    mire, y va a `wait`, que devuelve -ERESTARTNOINTR (`unless`: instrucciones que van a `no` si la llamada no se puede
    repetir). Usa r0-r5 y [r10+at, +24)."""
    mine, tmp, two = at, at + 8, at + 16

    def v(reg: int) -> list:
        return [b.ldx_dw(reg, 10, mine)]

    def me(slot: int) -> list:
        return [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, slot)]
    t = tag
    out = [b.stx_dw(10, 0, mine),
           b.ldx_w(1, 0, FLAGS), b.and_imm(1, H_EDITED | H_TOUCHED), ("jne_imm", 1, 0, f"{t}slow"),
           *me(tmp), *_look(fds["umarks"], tmp), ("jeq_imm", 0, 0, f"{t}whole"),
           b.ldx_dw(1, 0, 0), *v(2), b.ldx_dw(2, 2, BIRTH), ("jeq_reg", 1, 2, f"{t}slow"),
           f"{t}whole", b.st_w(10, tmp, 0), *_look(fds["utaint"], tmp), ("jeq_imm", 0, 0, f"{t}slow"),
           b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, two), *_look(fds["uhandled"], tmp), ("jeq_imm", 0, 0, f"{t}slow"),
           b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, two), ("jne_reg", 1, 2, f"{t}slow"),        # se ha escrito en algo comprobado
           *v(1), b.ldx_dw(2, 1, SKEY), ("jeq_imm", 2, 0, f"{t}at"), b.ldx_w(2, 1, FLAGS), ("jset_imm", 2, H_READ, f"{t}at"),
           ("ja", f"{t}slow"),                                                            # aún no ha abierto su guion
           f"{t}at", b.ldx_dw(1, 1, BOX), ("jne_imm", 1, 0, f"{t}in"), *_inside(v, f"{t}slow", f"{t}in"),
           f"{t}in", *v(2), *_in_map(fds["units"], 2, HOME), ("jeq_imm", 0, 0, f"{t}slow"),
           *v(3), b.ldx_dw(3, 3, LAUNCH), b.ldx_dw(1, 0, 0), ("jgt_reg", 3, 1, f"{t}late"), ("ja", f"{t}unit"),
           f"{t}late", b.ldx_dw(1, 0, 8), ("jgt_reg", 1, 3, f"{t}slow"),
           f"{t}unit", *v(2), b.ldx_dw(1, 2, BOX), ("jne_imm", 1, 0, f"{t}node"),
           b.ldx_dw(1, 2, NODE), ("jeq_imm", 1, 0, f"{t}run"),
           f"{t}node", *_in_map(fds["usettled"], 2, NODE), ("jeq_imm", 0, 0, f"{t}slow"),
           b.ldx_w(1, 0, 0), ("jne_imm", 1, OK, f"{t}slow"),
           f"{t}run", *_edited(fds, v, tmp, t, f"{t}slow"), ("ja", yes),
           # el último no del gate a este proceso, si está como entonces
           f"{t}slow", *me(tmp), *_look(fds["uruled"], tmp), ("jeq_imm", 0, 0, f"{t}ask"), *v(4),
           *[x for i, j in ((0, BIRTH), (8, NODE)) for x in (b.ldx_dw(1, 0, i), b.ldx_dw(2, 4, j),
                                                             ("jne_reg", 1, 2, f"{t}ask"))],
           b.ldx_w(1, 0, R_FLAGS), b.ldx_w(2, 4, FLAGS), ("jne_reg", 1, 2, f"{t}ask"),
           b.ldx_dw(1, 0, R_TAINT), b.stx_dw(10, 1, two), b.ldx_dw(1, 0, R_NO), b.st_w(10, tmp, 0), b.stx_dw(10, 1, tmp),
           b.call(b.HELPER_KTIME), b.ldx_dw(1, 10, tmp), ("jgt_reg", 1, 0, f"{t}not"), ("ja", f"{t}ask"),
           f"{t}not", b.st_w(10, tmp, 0), *_look(fds["utaint"], tmp), ("jeq_imm", 0, 0, f"{t}ask"),
           b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, two), ("jeq_reg", 1, 2, no),
           f"{t}ask"]
    if wait is None:
        return [*out, ("ja", no)]
    return [*out, *unless,
            *v(2), *_in_map(fds["unowait"], 2, HOME), ("jne_imm", 0, 0, no),              # el gate lo necesita: sin esperar
            b.st_w(10, tmp, ALIVE), *_look(fds["ustate"], tmp), ("jeq_imm", 0, 0, no), b.ldx_dw(1, 0, 0),
            b.stx_dw(10, 1, tmp), b.call(b.HELPER_KTIME), b.ldx_dw(1, 10, tmp), ("jgt_reg", 1, 0, f"{t}there"), ("ja", no),
            f"{t}there", *v(1), b.ldx_dw(1, 1, BIRTH), b.stx_dw(10, 1, mine),
            b.call(b.HELPER_PID_TGID), b.mov_reg(1, 0), b.rsh_imm(1, 32), b.stx_dw(10, 1, tmp), b.stx_w(10, 0, two),
            b.ld_map_fd(1, fds["uasks"]), b.mov_reg(2, 10), b.add_imm(2, two), b.mov_reg(3, 10), b.add_imm(3, mine),
            b.mov_imm(4, NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, f"{t}hold"),
            ("jeq_imm", 0, -EEXIST, f"{t}hold"), ("ja", no),                              # ya esperan ASKS
            f"{t}hold", b.mov_imm(1, SIGSTOP), b.call(HELPER_SEND_SIGNAL), ("jeq_imm", 0, 0, f"{t}say"),
            *_drop(fds["uasks"], two), ("ja", no),
            f"{t}say", b.st_w(10, mine, KIND_ASK), b.ldx_w(1, 10, tmp), b.stx_w(10, 1, mine + 4),      # detenido antes de decirlo
            b.ldx_w(1, 10, two), b.stx_dw(10, 1, tmp),
            *bpfring.emit(fds["uring"], fds["ulost"], mine, EVENT), ("ja", wait)]


def held_program(off: dict, fds: dict, hook: str) -> bytes:
    """bpf(cmd, …) y locked_down(what): a quien esperaba al gate y vuelve sin que haya gate, que no, una vez. Con el gate en
    marcha, y para todos los demás, 0."""
    tid, slot, birth = -4, -8, -16
    if hook == "bpf":
        mine = [b.ldx_dw(1, 1, off["hooks"][hook]["cmd"]), ("jeq32_imm", 1, BPF_PROG_LOAD, "look"), ("ja", "out")]
    else:
        mine = [b.ldx_dw(1, 1, off["hooks"][hook]["what"]), *[("jeq32_imm", 1, n, "look") for n in off["reads"]], ("ja", "out")]
    return b.assemble([
        *mine, "look", b.call(b.HELPER_PID_TGID), b.stx_w(10, 0, tid),
        *_look(fds["uasks"], tid), ("jeq_imm", 0, 0, "out"), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, birth),
        b.ldx_w(1, 0, 8), b.stx_w(10, 1, slot), *_look(fds["homes"], slot), ("jeq_imm", 0, 0, "gone"),
        b.ldx_dw(1, 0, BIRTH), b.ldx_dw(2, 10, birth), ("jne_reg", 1, 2, "gone"),        # el hilo de otro, que ya terminó
        b.st_w(10, slot, ALIVE), *_look(fds["state"], slot), ("jeq_imm", 0, 0, "gone"), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, birth),
        b.call(b.HELPER_KTIME), b.ldx_dw(1, 10, birth), ("jgt_reg", 1, 0, "out"),
        *_drop(fds["uasks"], tid), b.mov_imm(0, -EPERM), b.exit_(),
        "gone", *_drop(fds["uasks"], tid),
        "out", b.mov_imm(0, 0), b.exit_()])


def wait_exit() -> list:
    """Lo que devuelve un programa del LSM para que la llamada se repita sola cuando el proceso vuelva a correr."""
    return [b.mov_imm(0, -ERESTARTNOINTR), b.exit_()]


# ── leer lo apuntado ──
def file_id(key: bytes, ct: bytes) -> dict:
    ino, dev, gen = struct.unpack("<QII", key)
    ns, _pad, sec = struct.unpack("<IIQ", ct)
    return {"ino": ino, "dev": dev, "gen": gen, "ct": (sec, ns)}


def node(raw: bytes) -> dict:
    """Un nudo, por sus nombres. `file` y `script`: None si no se supo."""
    import os
    parent, launcher, tgid, flags, birth = struct.unpack_from("<QQIIQ", raw, 0)
    box, home, by = struct.unpack_from("<QQ16s", raw, N_BOX)
    got = {n: file_id(raw[k:k + 16], raw[c:c + 16]) for n, k, c in (("file", N_FILE, N_CT), ("script", N_SCRIPT, N_SCT))}
    size, much = struct.unpack_from("<II", raw, N_ARGC)

    def words(at: int, n: int) -> list[str]:
        text = raw[at:at + n]
        return [os.fsdecode(a) for a in (text[:-1] if text.endswith(b"\0") else text).split(b"\0")] if text else []
    env, name = words(N_ENV, min(much, ENV_MAX)), os.fsdecode(raw[N_NAME:N_INTERP].split(b"\0", 1)[0])
    if flags & F_LIB and env:                      # lo que cargó otro no tiene entorno: es su ruta, del final al principio
        env, much, name = [], 0, "/" + "/".join(reversed(env))
    return {"parent": parent, "launcher": launcher, "tgid": tgid, "flags": flags, "birth": birth, "box": box, "home": home, "by": by,
            **{n: v if v["ino"] else None for n, v in got.items()}, "argv": words(N_ARGS, min(size, ARGS_MAX)), "cut": size > ARGS_MAX,
            "env": env, "env_cut": much > ENV_MAX, "name": name,
            "interp": os.fsdecode(raw[N_INTERP:N_ARGC].split(b"\0", 1)[0])}

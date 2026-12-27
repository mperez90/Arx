"""Arx · procguard: quién cambia lo de un proceso de Arx sin mandarle una señal con kill(2).

Los programas de este módulo los carga la autoprotección del gate (bpflsm.SelfGuard) con los suyos y miran sus mismos
mapas: quién es Arx, la ventana de una cuenta y los intentos. Deciden sobre:

  · las señales por E/S (F_SETOWN, F_SETSIG, arrendamientos, avisos de directorio) dirigidas a un proceso de Arx: no
    llegan, salvo las inofensivas, tampoco con una ventana abierta. Quien corre entonces es quien hizo la E/S, no quien
    la preparó: ese lo apunta aparte `fowner_program`, y es el que sale en el aviso;
  · sus límites (setrlimit), su prioridad, su planificación, su E/S y dónde está su memoria: solo Arx y pid 1;
  · escribir en los ficheros de /proc/<pid> de un proceso o un hilo suyo: igual (abrir su memoria lo decide ptrace);
  · escribir en unos pocos ficheros del núcleo que actúan sobre todos los procesos (`KERNEL_FILES`);
  · seguir con perf a un proceso de Arx, y copiar con perf las pilas de todos (esto solo se apunta);
  · los permisos de fanotify (quien los pone decide si se abre un fichero) sobre los ficheros de Arx, y sobre un sistema de
    ficheros entero en el que está Arx (esto solo se apunta: es lo que hace un antivirus).

Con una ventana de cuenta (arx protect unlock) pasa lo que no es una señal, perf ni fanotify. Cada programa se carga por su
cuenta: el que un núcleo no admite no quita a los demás, y `missing` dice cuál y por qué.
"""
from __future__ import annotations

import os
import struct
import time

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import vitals

# en `tries`, la clase de cada intento
SIGIO_MARK, LIMIT_MARK, PROCF_MARK, PERF_MARK, KFILE_MARK, NOTIFY_MARK = 243, 242, 240, 238, 237, 236
MARKS = (SIGIO_MARK, LIMIT_MARK, PROCF_MARK, PERF_MARK, KFILE_MARK, NOTIFY_MARK)
WIDE = 1 << 32              # en el «destino» de perf y de fanotify: sobre todo el servidor, no sobre lo de Arx: se apunta
STACKS = 1 << 12 | 1 << 13  # perf_event_attr.sample_type: PERF_SAMPLE_REGS_USER y PERF_SAMPLE_STACK_USER
PERMISSION = 0x10000 | 0x20000 | 0x40000 | 0x100000     # FAN_OPEN_PERM, ACCESS_PERM, OPEN_EXEC_PERM y PRE_ACCESS
MAX_OWN = 64
OWN_DEPTH = 8               # hasta cuántos directorios por encima se busca uno de Arx
SIGIO = 29
HARMLESS_IO = tuple(s for s in b.HARMLESS_SIGNALS if s)     # la 0, por E/S, es SIGIO
HELPER_TASK_PT_REGS = 175
BPF_MAP_TYPE_LRU_HASH = 9
MAX_OWNERS = 1024
OWNER_VALUE = 32            # tgid, relleno, uid/gid, comm[16]
PROC_MAGIC, SYSFS_MAGIC = 0x9FA0, 0x62656572
MEM_FILE = int.from_bytes(b"mem\0", "little")

HOOKS = {"sigio": "bpf_lsm_file_send_sigiotask", "fowner": "bpf_lsm_file_set_fowner",
         "rlimit": "bpf_lsm_task_setrlimit", "sched": "bpf_lsm_task_setscheduler", "nice": "bpf_lsm_task_setnice",
         "ioprio": "bpf_lsm_task_setioprio", "memory": "bpf_lsm_task_movememory", "files": "bpf_lsm_file_open",
         "perf": "bpf_lsm_perf_event_alloc", "notify": "bpf_lsm_path_notify"}
LIMITS = {"rlimit": 1, "sched": 2, "nice": 3, "ioprio": 4, "memory": 5}     # en los 32 bits de arriba del «destino»

# Los que actúan sobre todos los procesos: ruta → (código, ¿se niega?). El tercero mueve una página de sitio sin quitársela
# a nadie: solo se apunta
KERNEL_FILES = {"/proc/sysrq-trigger": (1, True),
                "/sys/devices/system/memory/hard_offline_page": (2, True),
                "/sys/devices/system/memory/soft_offline_page": (3, False)}
SYSRQ_FILE = 1
PAGE_FILES = (2, 3)
# Los de alta disponibilidad que reinician el servidor por /proc/sysrq-trigger, con el programa de cada uno: con uno en la
# base sellada de este servidor, escribir ahí se avisa y no se niega (HostBase)
HA_SERVICES = {"pacemaker": "/usr/sbin/pacemakerd", "sbd": "/usr/sbin/sbd", "corosync": "/usr/sbin/corosync",
               "drbd": "/usr/sbin/drbdadm"}
RUNNING = ("active", "activating", "reloading")
HOST_EVERY_S = 60
# Los servicios que retiran páginas de memoria con errores: pasan si los lanzó pid 1 y su fichero es el de su paquete
MEMORY_DAEMONS = ("/usr/sbin/rasdaemon", "/usr/sbin/mcelog")

# Las llamadas que escriben en un fichero, con el número de cada tabla de la máquina (la suya y la de 32 bits): activar un
# controlador en un cgroup (cgroup.subtree_control) pregunta por la planificación de los procesos que hay dentro
WRITES = {"x86_64": (1, 4, 18, 20, 40, 146, 181, 187, 239, 275, 296, 313, 328, 334, 379, 426),
          "aarch64": (4, 64, 66, 68, 70, 71, 76, 146, 181, 187, 239, 287, 340, 362, 393, 426)}
SYSCALL_FIELD = {"x86_64": ("orig_ax", b.ldx_dw), "aarch64": ("syscallno", b.ldx_w)}


def offsets(btf) -> dict:
    """Lo que estos programas necesitan de este núcleo; lo que falta, None (`_needs` dice a quién le hace falta)."""
    out = {name: btf.find(btf.KIND_FUNC, hook) for name, hook in HOOKS.items()}
    out.update({"tgid": btf.member("task_struct", "tgid"), "mm": btf.member("task_struct", "mm"),
                "real_parent": btf.member("task_struct", "real_parent"), "exe_file": btf.member("mm_struct", "exe_file"),
                "pid_links": btf.member("task_struct", "pid_links"), "tasks": btf.member("pid", "tasks"),
                "f_mode": btf.member("file", "f_mode"), "f_inode": btf.member("file", "f_inode"),
                "f_owner": btf.member("file", "f_owner"), "owner_file": btf.member("fown_struct", "file"),
                "i_sb": btf.member("inode", "i_sb"), "i_ino": btf.member("inode", "i_ino"),
                "i_generation": btf.member("inode", "i_generation"), "s_magic": btf.member("super_block", "s_magic"),
                "s_dev": btf.member("super_block", "s_dev"), "proc_pid": btf.member("proc_inode", "pid"),
                "proc_vfs": btf.member("proc_inode", "vfs_inode"), "f_path": btf.member("file", "f_path"),
                "p_dentry": btf.member("path", "dentry"), "d_name": btf.member("dentry", "d_name"),
                "q_name": btf.member("qstr", "name"), "d_inode": btf.member("dentry", "d_inode"),
                "d_parent": btf.member("dentry", "d_parent"), "p_hw": btf.member("perf_event", "hw"),
                "hw_target": btf.member("hw_perf_event", "target"), "p_attr": btf.member("perf_event", "attr"),
                "sample_type": btf.member("perf_event_attr", "sample_type")})
    machine = os.uname().machine
    out["machine"] = machine if machine in WRITES else None
    out["syscall"] = btf.member("pt_regs", SYSCALL_FIELD[machine][0]) if machine in WRITES else None
    return out


_NEEDS = {"sigio": ("tgid",), "fowner": ("f_owner",), "rlimit": ("tgid",), "nice": ("tgid",), "ioprio": ("tgid",),
          "memory": ("tgid",), "sched": ("tgid", "mm", "machine", "syscall"),
          "files": ("tgid", "pid_links", "tasks", "f_mode", "f_inode", "i_sb", "i_ino", "s_magic", "proc_pid",
                    "proc_vfs"), "perf": ("tgid", "p_hw", "hw_target", "p_attr", "sample_type"),
          "notify": ("p_dentry", "d_inode", "d_parent", "i_ino", "i_sb", "s_dev")}


def _absent(off: dict, name: str) -> list[str]:
    return [k for k in (name, *_NEEDS[name]) if off.get(k) is None]


# ── los programas ────────────────────────────────────────────────────────────
def fowner_program(off: dict, owners_fd: int) -> bytes:
    """file_set_fowner(file): apunta quién pone el dueño de las señales de ese fichero abierto (la clave: su fown_struct,
    dentro de `file` o, donde trae `file`, aparte)."""
    where = [b.ldx_dw(1, 1, off["f_owner"]), ("jeq_imm", 1, 0, "end")] if off.get("owner_file") is not None \
        else [b.add_imm(1, off["f_owner"])]
    return b.assemble([
        b.ldx_dw(1, 1, 0), *where, b.stx_dw(10, 1, -8),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -40), b.st_w(10, -36, 0),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, -32),
        b.mov_reg(1, 10), b.add_imm(1, -24), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.ld_map_fd(1, owners_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.mov_reg(3, 10), b.add_imm(3, -40),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "end", b.mov_imm(0, 0), b.exit_()])


def sigio_program(off: dict, protect_fd: int, tries_fd: int, owners_fd: int) -> bytes:
    """file_send_sigiotask(task, fown, sig): una señal por E/S a un proceso de Arx, negada salvo las inofensivas. Se
    apunta quién la preparó (0 si no se sabe); si fue el propio proceso (un arrendamiento suyo), nada que apuntar."""
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_w(7, 6, 16),                      # la señal; 0 = SIGIO
        *[("jeq_imm", 7, s, "allow") for s in HARMLESS_IO],
        *b._target(off, protect_fd),            # r8 = el proceso de Arx
        b.ldx_dw(1, 6, 8), b.stx_dw(10, 1, -40),
        b.ld_map_fd(1, owners_fd), b.mov_reg(2, 10), b.add_imm(2, -40), b.call(b.HELPER_MAP_LOOKUP),
        b.mov_reg(9, 0),
        b.st_w(10, -12, 0),
        ("jeq_imm", 9, 0, "note"),
        b.ldx_w(1, 9, 0),
        ("jeq_reg", 1, 8, "deny"),
        b.stx_w(10, 1, -12),
        "note",
        b.ldx_w(1, 10, -12), b.mov_imm(2, SIGIO_MARK << b.TRY_CLASS_SHIFT), b.or_reg(1, 2), b.stx_w(10, 1, -12),
        b.ld_map_fd(1, tries_fd), b.mov_reg(2, 10), b.add_imm(2, -12), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "deny"),
        "new",
        b.st_dw(10, -88, 1), b.st_dw(10, -80, SIGIO_MARK),
        b.lsh_imm(7, 32), b.or_reg(8, 7), b.stx_dw(10, 8, -72),      # el destino y, arriba, la señal
        *[b.st_dw(10, at, 0) for at in (-64, -56, -48)],
        ("jeq_imm", 9, 0, "put"),
        *[i for at in (8, 16, 24) for i in (b.ldx_dw(1, 9, at), b.stx_dw(10, 1, -72 + at))],
        "put",
        b.ld_map_fd(1, tries_fd), b.mov_reg(2, 10), b.add_imm(2, -12), b.mov_reg(3, 10), b.add_imm(3, -88),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        ("jeq_imm", 0, 0, "deny"),
        b.st_w(10, -12, b.TRIES_LOST),          # no cupo: se cuenta aparte
        b.ld_map_fd(1, tries_fd), b.mov_reg(2, 10), b.add_imm(2, -12), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "deny"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "deny", b.mov_imm(0, -b.EPERM), b.exit_(),
        "allow", b.mov_imm(0, 0), b.exit_()])


def _others(mark: int, code: int) -> list:
    """Sigue si quien corre no es el propio proceso (r8) ni pid 1. Deja r7 = la marca y ese código en los 32 bits de arriba
    de r8."""
    return [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_reg", 0, 8, "allow"), ("jeq_imm", 0, 1, "allow"),
            b.mov_imm(1, code), b.lsh_imm(1, 32), b.or_reg(8, 1), b.mov_imm(7, mark)]


def limit_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, what: str) -> bytes:
    """task_setrlimit, task_setnice, task_setioprio y task_movememory(task, …): cambiar eso de un proceso de Arx. En
    task_setscheduler, además, lo que pregunta un cgroup al activar un controlador (quien llama está en write, o es el
    núcleo) pasa."""
    caller = []
    if what == "sched":
        load = SYSCALL_FIELD[off["machine"]][1]
        caller = [b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(9, 0),
                  b.ldx_dw(1, 9, off["mm"]), ("jeq_imm", 1, 0, "allow"),          # un hilo del núcleo
                  b.mov_reg(1, 9), b.call(HELPER_TASK_PT_REGS), ("jeq_imm", 0, 0, "asked"),
                  load(1, 0, off["syscall"]),
                  *[("jeq_imm", 1, n, "allow") for n in WRITES[off["machine"]]],
                  "asked"]
    return b.assemble([b.mov_reg(6, 1), *b._target(off, protect_fd), *caller, *_others(LIMIT_MARK, LIMITS[what]),
                       *b._self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False, target_is_task=False)])


def _read(base: int, offset: int, size: int) -> list:
    """[r10-40] = `size` bytes de la memoria del núcleo en el registro `base` + offset; si no se puede leer, «allow»."""
    return [b.mov_reg(3, base), b.add_imm(3, offset), b.mov_reg(1, 10), b.add_imm(1, -40), b.mov_imm(2, size),
            b.call(b.HELPER_PROBE_READ_KERNEL), ("jne_imm", 0, 0, "allow")]


def files_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, kfiles_fd: int,
                  daemons_fd: int | None = None) -> bytes:
    """file_open: abrir PARA ESCRIBIR un fichero de /proc/<pid> de Arx (r8 = su tgid; el de un hilo lleva a su proceso) o
    uno de `kfiles` (r8 = su código; si su valor dice que no se niega, solo se apunta). Lo que abre el PID 1 puede ser para
    dárselo a una unidad: uno de `kfiles`, como de cualquiera; lo de /proc/<pid>, se apunta."""
    memory = [] if any(off.get(k) is None for k in ("f_path", "p_dentry", "d_name", "q_name")) else [
        b.ldx_dw(1, 6, 0), b.ldx_dw(1, 1, off["f_path"] + off["p_dentry"]),
        b.ldx_dw(7, 1, off["d_name"] + off["q_name"]),
        *_read(7, 0, 4), b.ldx_w(1, 10, -40), ("jeq_imm", 1, MEM_FILE, "allow")]      # lo decide el gancho de ptrace
    daemons = [] if daemons_fd is None or any(off.get(k) is None for k in ("mm", "exe_file", "real_parent", "s_dev")) \
        else [
            ("jeq_imm", 8, SYSRQ_FILE, "listed"),
            b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(7, 0),
            b.ldx_dw(1, 7, off["real_parent"]), ("jeq_imm", 1, 0, "listed"),
            b.ldx_w(1, 1, off["tgid"]), ("jne_imm", 1, 1, "listed"),
            *b._exe_in(off, 7, daemons_fd, "listed"),
            ("ja", "allow")]
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(1, 6, 0),                      # file
        b.ldx_w(2, 1, off["f_mode"]), b.and_imm(2, b.FMODE_WRITE), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(9, 1, off["f_inode"]), ("jeq_imm", 9, 0, "allow"),
        b.ldx_dw(3, 9, off["i_sb"]), b.ldx_dw(3, 3, off["s_magic"]),
        ("jeq_imm", 3, PROC_MAGIC, "proc"),
        ("jne_imm", 3, SYSFS_MAGIC, "allow"),
        ("ja", "kernel"),
        "proc",
        b.stx_dw(10, 3, -48),
        *_read(9, off["proc_pid"] - off["proc_vfs"], 8),           # proc_inode.pid
        b.ldx_dw(7, 10, -40),
        b.ldx_dw(3, 10, -48),
        ("jeq_imm", 7, 0, "kernel"),
        *_read(7, off["tasks"], 8),                                # pid->tasks[PIDTYPE_PID].first
        b.ldx_dw(7, 10, -40),
        ("jeq_imm", 7, 0, "allow"),                                # ya no está
        *_read(7, off["tgid"] - off["pid_links"], 4),              # el tgid de esa tarea
        b.ldx_w(8, 10, -40),
        b.stx_w(10, 8, -4),
        b.ld_map_fd(1, protect_fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(1, 0, 0), b.stx_w(10, 1, -8),
        b.st_w(10, -112, 1),
        *memory,
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_reg", 0, 8, "allow"),
        ("jne_imm", 0, 1, "marked"), b.st_w(10, -112, 0),
        "marked", b.mov_imm(7, PROCF_MARK),
        ("ja", "decide"),
        "kernel",
        b.stx_dw(10, 3, -120),                                     # qué sistema de ficheros
        b.ldx_dw(1, 9, off["i_ino"]), b.stx_dw(10, 1, -128),
        b.ld_map_fd(1, kfiles_fd), b.mov_reg(2, 10), b.add_imm(2, -128), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(8, 0, 0),                                          # el código
        b.ldx_w(1, 0, 4), b.stx_w(10, 1, -112),                    # ¿se niega?
        *daemons,
        "listed",
        b.st_w(10, -8, 0),                                         # ni los hijos de Arx
        b.mov_imm(7, KFILE_MARK),
        "decide",
        *b._self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False, target_is_task=False, strict_slot=-112)])


def _always(protect_fd: int, tries_fd: int) -> list:
    """Pasan pid 1 y Arx; lo demás se apunta (r7 = la marca, r8 = el destino) y, si en [r10-112] no hay un 0, se niega: con
    una ventana de cuenta también."""
    return [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, "allow"), b.stx_w(10, 0, -12),
            b.ld_map_fd(1, protect_fd), b.mov_reg(2, 10), b.add_imm(2, -12), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "outsider"),
            b.ldx_w(1, 0, 0), ("jne_imm", 1, b.ROLE_WATCH, "allow"),
            "outsider",
            *b._note_try(tries_fd, -12),
            b.ldx_w(1, 10, -112), ("jeq_imm", 1, 0, "allow"),
            b.mov_imm(0, -b.EPERM), b.exit_(),
            "allow", b.mov_imm(0, 0), b.exit_()]


def _wide(mark: int) -> list:
    """Sobre todo el servidor: se apunta, no se niega."""
    return [b.mov_imm(7, mark), b.mov_imm(8, 1), b.lsh_imm(8, 32), b.st_w(10, -112, 0)]


def perf_program(off: dict, protect_fd: int, tries_fd: int) -> bytes:
    """perf_event_alloc(event): seguir a un proceso de Arx se niega; uno sobre las CPU que copie la pila o los registros de
    lo que corra en ellas, se apunta."""
    return b.assemble([
        b.ldx_dw(6, 1, 0),                      # el evento
        b.ldx_dw(1, 6, off["p_hw"] + off["hw_target"]),
        ("jeq_imm", 1, 0, "cpus"),
        b.ldx_w(8, 1, off["tgid"]), b.stx_w(10, 8, -4),
        b.ld_map_fd(1, protect_fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.mov_imm(7, PERF_MARK), b.st_w(10, -112, 1),
        ("ja", "who"),
        "cpus",
        b.ldx_dw(1, 6, off["p_attr"] + off["sample_type"]), b.and_imm(1, STACKS), ("jeq_imm", 1, 0, "allow"),
        *_wide(PERF_MARK),
        "who", *_always(protect_fd, tries_fd)])


def notify_program(off: dict, protect_fd: int, tries_fd: int, own_fd: int) -> bytes:
    """path_notify(path, mask, obj_type): una marca de permiso sobre algo que está en `own` o debajo se niega (r8 = su
    código); sobre un montaje o un sistema de ficheros en el que está Arx, se apunta."""
    def look(found: str) -> list:
        return [b.ld_map_fd(1, own_fd), b.mov_reg(2, 10), b.add_imm(2, -104), b.call(b.HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, found)]
    up = []
    for i in range(OWN_DEPTH):
        up += [b.ldx_dw(1, 9, off["d_inode"]), ("jeq_imm", 1, 0, "allow"),
               b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -104),
               b.ldx_dw(2, 1, off["i_sb"]), b.ldx_w(2, 2, off["s_dev"]), b.stx_w(10, 2, -96),
               *look("own")]
        if i < OWN_DEPTH - 1:
            up += [b.ldx_dw(9, 9, off["d_parent"])]
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(1, 6, 8), b.and_imm(1, PERMISSION), ("jeq_imm", 1, 0, "allow"),
        b.ldx_dw(1, 6, 0), b.ldx_dw(9, 1, off["p_dentry"]),
        b.st_w(10, -92, 0),
        b.ldx_w(1, 6, 16), ("jne_imm", 1, 0, "whole"),             # 0: un fichero o un directorio
        *up,
        ("ja", "allow"),
        "own",
        b.ldx_w(8, 0, 0), b.mov_imm(7, NOTIFY_MARK), b.st_w(10, -112, 1),
        ("ja", "who"),
        "whole",
        b.ldx_dw(1, 9, off["d_inode"]), ("jeq_imm", 1, 0, "allow"),
        b.ldx_dw(2, 1, off["i_sb"]), b.ldx_w(2, 2, off["s_dev"]), b.stx_w(10, 2, -96),
        b.st_dw(10, -104, 0),
        *look("here"),
        ("ja", "allow"),
        "here", *_wide(NOTIFY_MARK),
        "who", *_always(protect_fd, tries_fd)])


# ── la carga ─────────────────────────────────────────────────────────────────
class ProcGuard:
    """Los programas de este módulo, enganchados con los mapas de una SelfGuard. Sus descriptores van en los de ella."""

    def __init__(self, sg, btf):
        self.sg = sg
        self.loaded: list[str] = []
        self.missing: dict[str, str] = {}
        self.owners_fd = self.kfiles_fd = self.daemons_fd = self.own_fd = None
        self.own: dict[bytes, int] = {}
        self.paths: list[str] = []
        self.kfiles: dict[bytes, tuple[int, bool]] = {}
        self.daemons: frozenset = frozenset()
        try:
            self.off = off = offsets(btf)
        except Exception as e:  # noqa: BLE001 - sin esto, la autoprotección sigue con lo suyo; y se dice
            vitals.swallowed("procguard.ProcGuard", e)
            self.missing = {name: f"{type(e).__name__}: {str(e)[:100]}" for name in HOOKS}
            return
        for name in HOOKS:
            absent = _absent(off, name)
            if absent:
                self.missing[name] = tr("this kernel does not have it")
                continue
            try:
                fd, _log = b.prog_load(self._build(name), off[name], b"arx_self_" + name.encode("ascii")[:6])
                sg.fds.append(fd)
                sg.fds.append(b.attach(fd))
                self.loaded.append(name)
            except OSError as e:
                vitals.swallowed("procguard.ProcGuard", e)
                self.missing[name] = str(e)[:120]

    def _map(self, *spec) -> int:
        fd = b.map_create(*spec)
        self.sg.fds.append(fd)
        return fd

    def _build(self, name: str) -> bytes:
        sg, maps = self.sg, (self.sg.protect_fd, self.sg.state_fd, self.sg.tries_fd)
        if name in ("sigio", "fowner") and self.owners_fd is None:
            self.owners_fd = self._map(8, OWNER_VALUE, MAX_OWNERS, b"arx_self_fown", BPF_MAP_TYPE_LRU_HASH)
        if name == "fowner":
            return fowner_program(self.off, self.owners_fd)
        if name == "sigio":
            return sigio_program(self.off, sg.protect_fd, sg.tries_fd, self.owners_fd)
        if name == "files":
            self.kfiles_fd = self._map(16, 8, 8, b"arx_self_kfile", b.BPF_MAP_TYPE_HASH, b.BPF_F_RDONLY_PROG)
            self.daemons_fd = self._map(16, 4, 4, b"arx_self_memd", b.BPF_MAP_TYPE_HASH, b.BPF_F_RDONLY_PROG)
            return files_program(self.off, *maps, self.kfiles_fd, self.daemons_fd)
        if name == "perf":
            return perf_program(self.off, sg.protect_fd, sg.tries_fd)
        if name == "notify":
            self.own_fd = self._map(16, 4, MAX_OWN, b"arx_self_owndir", b.BPF_MAP_TYPE_HASH, b.BPF_F_RDONLY_PROG)
            return notify_program(self.off, sg.protect_fd, sg.tries_fd, self.own_fd)
        return limit_program(self.off, *maps, name)

    def guard_own(self, paths) -> None:
        """`own`: lo de Arx (sus directorios y los ficheros de su programa) y, con inodo 0, los sistemas de ficheros en los
        que está. El valor es el sitio de cada ruta en `paths`, que dice cuál fue (`own_path`)."""
        if self.own_fd is None:
            return
        from arx.modules import tpmusers
        want: dict[bytes, int] = {}
        self.paths = list(paths)[:MAX_OWN // 2]
        for n, path in enumerate(self.paths, 1):
            try:
                ino, dev = os.stat(path).st_ino, tpmusers.kernel_dev_of(path)
            except OSError:
                continue
            if dev is not None:
                want.setdefault(b.file_key(dev, ino), n)
                want[b.file_key(dev, 0)] = 0
        for k in [k for k in self.own if k not in want]:
            b.map_delete(self.own_fd, k)
            del self.own[k]
        for k, n in want.items():
            if self.own.get(k) != n:
                b.map_update(self.own_fd, k, struct.pack("<I", n))
                self.own[k] = n

    def own_path(self, code: int) -> str | None:
        return self.paths[code - 1] if 0 < code <= len(self.paths) else None

    def noted(self, sig: int, target: int, sender: int | None = None) -> bool:
        """¿Ese intento solo se apuntó, sin negarlo?"""
        return sig == KFILE_MARK and not self.denies(target) or sig in (PERF_MARK, NOTIFY_MARK) and target >= WIDE \
            or sig == PROCF_MARK and sender == 1

    def guard_kernel_files(self, sysrq_allowed: bool = False) -> None:
        """Los de KERNEL_FILES que hay en este núcleo. `sysrq_allowed`: escribir en /proc/sysrq-trigger solo se apunta (un
        servidor de alta disponibilidad se reinicia así a sí mismo)."""
        if self.kfiles_fd is None:
            return
        want = {}
        for path, (code, deny) in KERNEL_FILES.items():
            try:
                ino = os.stat(path).st_ino
            except OSError:
                continue                        # este núcleo no lo tiene
            magic = PROC_MAGIC if path.startswith("/proc/") else SYSFS_MAGIC
            want[struct.pack("<QQ", ino, magic)] = (code, deny and not (sysrq_allowed and code == SYSRQ_FILE))
        for k in [k for k in self.kfiles if k not in want]:
            b.map_delete(self.kfiles_fd, k)
            del self.kfiles[k]
        for k, (code, deny) in want.items():
            if self.kfiles.get(k) != (code, deny):
                b.map_update(self.kfiles_fd, k, struct.pack("<II", code, int(deny)))
                self.kfiles[k] = (code, deny)

    def allow_daemons(self, keys) -> None:
        """Exactamente esos ejecutables (la clave de `files` de bpflsm) retiran páginas de memoria."""
        if self.daemons_fd is None:
            return
        want = frozenset(list(keys)[:4])
        for k in self.daemons - want:
            b.map_delete(self.daemons_fd, k)
        for k in want - self.daemons:
            b.map_update(self.daemons_fd, k, struct.pack("<I", 1))
        self.daemons = want

    def denies(self, code: int) -> bool:
        """¿Se niega escribir en el fichero del núcleo de ese código, o solo se apunta?"""
        return any(deny for c, deny in self.kfiles.values() if c == code)

    def status(self) -> dict:
        return {"loaded": sorted(self.loaded), "missing": dict(self.missing),
                "sysrq": self.denies(SYSRQ_FILE) if any(c == SYSRQ_FILE for c, _d in self.kfiles.values()) else None}


# ── lo propio de este servidor ───────────────────────────────────────────────
def ha_running() -> dict | None:
    """{servicio: ¿su programa es el de su paquete firmado?} de los HA_SERVICES en marcha (None: aún no se sabe); None si
    systemd no contesta."""
    from arx import sdbus
    from arx.modules import tpmusers
    got = sdbus.show_many(tuple(f"{n}.service" for n in HA_SERVICES), ("ActiveState",))
    if got is None:
        return None
    return {n: tpmusers.verdict(path) for n, path in HA_SERVICES.items()
            if (got.get(f"{n}.service") or {}).get("ActiveState") in RUNNING}


class HostBase:
    """Qué servicios de alta disponibilidad tenía este servidor al activar la autoprotección, y qué se permite por ellos.
    Lo guarda el gate con su estado sellado ({"ha": [...], "at": …}); solo crece con una ventana de cuenta abierta."""

    def __init__(self):
        self.at = None                  # cuándo se miró por última vez (monotonic)
        self.window = False
        self.passing: dict[str, bool] = {}

    def due(self, now: float, window: bool) -> bool:
        return self.at is None or window != self.window or now - self.at >= HOST_EVERY_S

    def look(self, base: dict | None, now: float, window: bool,
             trusted: bool) -> tuple[dict | None, bool, list[str]]:
        """(la base, ¿se deja escribir en /proc/sysrq-trigger?, lo que entra ahora en la base). `trusted`: ¿está comprobado
        el estado guardado del gate? Mientras no lo esté no se aprende nada: vale lo que corre ahora."""
        self.at, self.window = now, window
        added: list[str] = []
        if base is None or window:
            running = ha_running()
            if base is None and (not trusted or running is None or None in running.values()):
                return None, running is None or any(ok is not False for ok in running.values()), []     # otra vuelta
            had = list((base or {}).get("ha") or ())
            added = sorted(n for n, ok in (running or {}).items() if ok and n not in had)
            if base is None or added:
                base = {"ha": sorted([*had, *added]), "at": int(time.time())}
        from arx.modules import tpmusers
        for name in base["ha"]:                 # el paquete sigue puesto y es el suyo
            ok = tpmusers.verdict(HA_SERVICES[name])
            if ok is not None:
                self.passing[name] = ok
        return base, any(self.passing.get(n, True) for n in base["ha"]), added


def clean_base(d) -> dict | None:
    """La base guardada, si es de las que escribe HostBase."""
    if not isinstance(d, dict) or not isinstance(d.get("ha"), list):
        return None
    from arx.modules import coreguard
    at, core = d.get("at"), coreguard.clean_base(d.get("core"))
    return {"ha": sorted(n for n in HA_SERVICES if n in d["ha"]), "at": at if isinstance(at, int) else 0,
            **({"core": core} if core is not None else {}), **_units(d.get("units"))}


def _units(d) -> dict:
    """Cuánto lleva Arx mirando las unidades de este servidor (selfprotect._units_week)."""
    if not isinstance(d, dict) or type(d.get("ran")) is not int or d["ran"] < 0:
        return {}
    return {"units": {"ran": d["ran"], "on": d.get("on") is True}}


def own_places() -> list[str]:
    """Dónde vive Arx en este servidor: sus directorios y el fichero (o el directorio) de su programa."""
    from arx import config
    here = os.path.realpath(__file__)
    code = here.split(".pyz" + os.sep, 1)[0] + ".pyz" if ".pyz" + os.sep in here else os.path.dirname(os.path.dirname(here))
    got = [config.state_dir(), config.config_dir(), config.run_dir(), code]
    return [p for p in dict.fromkeys(os.path.realpath(str(g)) for g in got if g is not None) if os.path.exists(p)]


def permission_holders(proc: str = "/proc") -> list[dict]:
    """[{pid, comm}] de los procesos con un grupo de fanotify que decide si se abre un fichero (sus marcas de permiso están
    en su fdinfo)."""
    out = []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return []
    for pid in pids:
        try:
            fds = [fd for fd in os.listdir(f"{proc}/{pid}/fd") if "[fanotify]" in os.readlink(f"{proc}/{pid}/fd/{fd}")]
        except OSError:
            continue                    # se fue, o un hilo del núcleo
        for fd in fds:
            if _asks(f"{proc}/{pid}/fdinfo/{fd}"):
                out.append({"pid": int(pid), "comm": _comm(f"{proc}/{pid}/comm")})
                break
    return out


def _asks(path: str) -> bool:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            return any(int(word[5:], 16) & PERMISSION for line in f for word in line.split() if word.startswith("mask:"))
    except (OSError, ValueError):
        return False


def _comm(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(64).strip() or "?"
    except OSError:
        return "?"


def packaged_key(path: str) -> bytes | None:
    """La clave (dispositivo, inodo, generación) de ese ejecutable si lo instaló un paquete firmado, b"" si no, y None si
    aún no se sabe."""
    from arx.modules import tpmusers
    ok = tpmusers.verdict(path)
    if ok is None:
        return None
    got, dev = tpmusers._ident(path), tpmusers.kernel_dev_of(path)
    return b.file_key(dev, got[0], got[1]) if ok and got is not None and dev is not None else b""


def memory_daemons() -> tuple[frozenset, bool]:
    """(las claves de los MEMORY_DAEMONS que instaló un paquete firmado, ¿se sabe ya de todos?)."""
    got = [packaged_key(p) for p in MEMORY_DAEMONS if os.path.exists(p)]
    return frozenset(k for k in got if k), None not in got


# ── lo que ve la persona ─────────────────────────────────────────────────────
def _what(e: dict) -> tuple[str, str, str, str]:
    """(gravedad, qué hizo, por qué importa, de qué) de un intento de estas marcas."""
    sig, at = e.get("sig"), int(e.get("target") or 0)
    if sig == SIGIO_MARK:
        return ("crit", tr("have the kernel send signal {n} to a process of Arx (pid {pid}) when a file changes",
                           n=(at >> 32) or SIGIO, pid=at & 0xFFFFFFFF),
                tr("nothing on a server needs to signal Arx that way"), "sigio")
    if sig == LIMIT_MARK:
        code = at >> 32
        name = {1: tr("limits"), 2: tr("scheduling"), 3: tr("priority"), 4: tr("disk priority"),
                5: tr("memory placement")}.get(code, "?")
        return ("high", tr("change the {what} of a process of Arx (pid {pid})", what=name, pid=at & 0xFFFFFFFF),
                tr("Arx's processes keep what their systemd units declare; to change it: arx protect limits, or an open "
                   "window (sudo arx protect unlock)"), f"limit|{code}")
    if sig == PROCF_MARK:
        return ("high", tr("write into /proc/{pid}, which belongs to Arx", pid=at),
                tr("Arx's processes keep what their systemd units declare; to change it: arx protect limits, or an open "
                   "window (sudo arx protect unlock)"), "proc")
    if sig == PERF_MARK and at < WIDE:
        return ("crit", tr("follow a process of Arx (pid {pid}) with perf", pid=at),
                tr("nobody legitimate kills or traces the guard without the word"), "perf")
    if sig == PERF_MARK:
        return ("med", tr("copy with perf the stack or the registers of every process of the server, Arx's included"),
                tr("a profiler does this; if it is not yours, look at who started it"), "perf|all")
    if sig == NOTIFY_MARK and at < WIDE:
        return ("high", tr("decide through fanotify whether Arx's files open ({path})", path=e.get("path") or "?"),
                tr("nothing but Arx decides on its files; in an antivirus, leave Arx's directories out"), "fanotify")
    if sig == NOTIFY_MARK:
        return ("info" if e.get("packaged") else "med",
                tr("decide through fanotify whether the files of a whole filesystem open, the one Arx lives in"),
                tr("antivirus and application control do this; if it is not yours, look at who started it"), "fanotify|all")
    path = next((p for p, (code, _d) in KERNEL_FILES.items() if code == at), "?")
    return ("med" if at == 3 else "high", tr("write into {path}", path=path),
            tr("it acts on every process of the server; if it was you: sudo arx protect unlock first"), path)


def denied_finding(e: dict) -> dict:
    """El hallazgo de un intento de `MARKS` (`self_denied`); con `noted`, uno que se apuntó sin negarlo. Si lo pidió el PID 1,
    para qué unidad."""
    from arx.modules import heldfds
    sev, what, why, item = _what(e)
    if (units := heldfds.units_text(e)):
        why = f"{units}; {why}"
    out = {"kind": "self_tamper", "sev": sev, "why": why,
           "target": {"pid": e.get("sender") or None, "exe": e.get("exe"), "comm": e.get("comm")},
           "fp_key": f"self_tamper|procguard|{e.get('exe')}|{item}"}
    if not e.get("sender"):
        return {**out, "detail": tr("the kernel stopped an attempt to {what} ({n} time(s)); who set it up is not known",
                                    what=what, n=e.get("n"))}
    who = {"comm": e.get("comm") or "?", "pid": e.get("sender"), "uid": "?" if e.get("uid") is None else e["uid"],
           "what": what, "n": e.get("n")}
    if e.get("noted"):
        return {**out, "detail": tr("{comm} (pid {pid}, uid {uid}) asked the kernel to {what} ({n} time(s))",
                                    comm=who["comm"], pid=who["pid"], uid=who["uid"], what=what, n=who["n"])}
    return {**out, "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                                comm=who["comm"], pid=who["pid"], uid=who["uid"], what=what, n=who["n"])}


NAMES = {"sigio": "file_send_sigiotask", "fowner": "file_set_fowner", "rlimit": "task_setrlimit",
         "sched": "task_setscheduler", "nice": "task_setnice", "ioprio": "task_setioprio", "memory": "task_movememory",
         "files": "file_open", "perf": "perf_event_alloc", "notify": "path_notify"}


def problems(st: dict | None) -> list[tuple[str, str]]:
    """[(gancho, por qué)] de los programas de este módulo que el gate no pudo cargar, según su estado (`procguard`)."""
    got = (st or {}).get("procguard")
    missing = got.get("missing") if isinstance(got, dict) else None
    return [(NAMES.get(str(k), str(k)), str(v)) for k, v in sorted((missing or {}).items())]


def status_lines(st: dict | None) -> list[str]:
    """Lo mismo, para `arx protect status`, y por quién se deja escribir en /proc/sysrq-trigger."""
    out = [tr("  kernel hook    ⚠ {hook} is not in use: {why}", hook=hook, why=why) for hook, why in problems(st)]
    got = (st or {}).get("procguard")
    names = got.get("ha") if isinstance(got, dict) else None
    if names and got.get("sysrq") is False:
        out.append(tr("  sysrq          {names} may restart this server through /proc/sysrq-trigger: every write there is "
                      "told, not stopped", names=", ".join(names)))
    return out


def learned_finding(e: dict) -> dict:
    """El hallazgo de `self_host_ha`: lo que entró en la base de este servidor."""
    names = ", ".join(str(n) for n in e.get("added") or ())
    return {"kind": "self_tamper", "sev": "med" if e.get("later") else "info",
            "detail": tr("the high availability services of this server ({names}) may restart it through "
                         "/proc/sysrq-trigger: Arx tells every write there instead of stopping it", names=names),
            "why": tr("they were running, from their signed package, when an Arx account opened the window")
            if e.get("later") else tr("they were running, from their signed package, when self-protection was turned on"),
            "fp_key": f"self_tamper|host_ha|{names}"}

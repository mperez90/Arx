"""Arx · coreguard: la memoria del núcleo y el código que entra en él, también mientras el gate se reinicia.

Con la autoprotección puesta, leer la memoria del núcleo, cargar código en él e hibernar piden la ventana de una cuenta
(sudo arx protect modules unlock --minutes 10). Quién pide qué lo deciden kshield y modguard, que viven en el gate y saben
de qué sesión es la ventana. Aquí va lo mismo en el conjunto fijado (bpflsm.SEC_PROGRAMS), que sigue puesto sin él:

  · leer la memoria del núcleo por /proc/kcore, y la física por /dev/mem y /dev/port;
  · preparar otro núcleo con kexec (el de volcado de kdump, solo a una sesión) e hibernar;
  · cargar un programa de BPF que pueda leer la memoria del núcleo, por su clase (modguard.KMEM_TYPES) o por lo que pide;
  · poner una sonda, en el núcleo o en un programa: las dos leen memoria de donde se paran;

y lo que solo se decide aquí:

  · que esos programas o una sonda los ponga un servicio: los de este servidor que ya los cargaban, los agentes de su paquete
    y los que acepta una cuenta; y una sonda en un programa por la llamada perf_event_open, también en una sesión;
  · cargar un módulo sin una firma que el núcleo acepte, también si lo pide un servicio o el propio núcleo;
  · leer el swap, o el dispositivo del que el servidor se reanuda, también en la sesión de quien administra;
  · abrir en crudo el disco donde está el estado de Arx o el swap (rawdisk), también en esa sesión. La primera semana de
    funcionamiento solo se dice, y los servicios que lo hacen se apuntan.

Esa primera semana pasan también, y se apuntan, los servicios de paquetes comprobados: por su ejecutable o, si es un intérprete,
por su proceso principal con el guion de su paquete. Mientras se instalan paquetes comprobados, lo que haga esa instalación
pasa y se dice junto al acabar. De las dos cosas se ocupa corevouch.

La ventana de toda la autoprotección vale para todos; la de módulos, para la sesión que la abrió y para lo que no es de ninguna
(donde el núcleo no numera las sesiones, para todos). También pasan el gate y el guardián registrados, y cualquiera con el
conjunto vacante. Un gate o un guardián que acaban de arrancar cargan sus programas antes de estar registrados: los lanza el
PID 1 en su unidad, y por eso se les reconoce. Los ejecutables que kshield exceptúa pasan en un servicio; en una sesión, solo
para el swap y los discos, y solo los de serie. Qué se niega y a quién va en el mapa `core`; los ejecutables, en `coreok`; los
procesos de paquetes comprobados, en `corepid`; los dispositivos de swap y los discos, en `swaps`.

Lo que el servidor ya usaba al activar la autoprotección se queda como estaba: los módulos sin esa firma, los servicios y los
contenedores que cargan esos programas, e hibernar si ya lo había hecho. Lo aprende el gate una vez y lo guarda en su estado
sellado. Después, los módulos y quien carga programas solo entran con una ventana abierta, e hibernar lo cambia una cuenta
(arx protect hibernate).
"""
from __future__ import annotations

import contextlib
import math
import os
import re
import struct
import threading
import time

from arx import fswalk, redact, runcmd, textio
from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import vitals

CORE_MARK = 235                 # en `tries`: algo de lo de arriba; el destino es su código, y con WIDE, lo que se dejó pasar
WIDE = 1 << 32
KCORE, DEVMEM, MODULE, KEXEC, HIBERNATE, SWAP, CRASH = 1, 2, 3, 4, 5, 6, 7      # CRASH: el núcleo de volcado
TRACE, BPFREAD, BPFWRITE = 8, 9, 10      # un programa de BPF: de una clase de traza, que lee el núcleo, que escribe en procesos
PROBE = 11                      # una sonda en el núcleo (kprobe) o en un programa (uprobe)
DISK = 12                       # abrir en crudo un disco (rawdisk)
NAMES = {KCORE: "kcore", DEVMEM: "devmem", MODULE: "module", KEXEC: "kexec", HIBERNATE: "hibernate", SWAP: "swap",
         CRASH: "kdump", TRACE: "bpf", BPFREAD: "bpf-read", BPFWRITE: "bpf-write", PROBE: "probe", DISK: "disk"}
OBSERVES = (TRACE, PROBE)       # lo que también hacen los contenedores, los agentes de un servidor y Arx al arrancar
BOXED = (*OBSERVES, DISK)       # donde cuenta si lo pide un contenedor
# en el destino de lo apuntado, además del código (el byte de abajo): si lo pidió una sesión, un contenedor o lo que cuelga de
# un gestor de paquetes registrado y, desde INO_SHIFT, el número de inodo del ejecutable o, de un contenedor, de su cgroup
# (quien lo pide suele acabar enseguida)
IN_SESSION, IN_BOX, IN_TX, INO_SHIFT = 1 << 8, 1 << 9, 1 << 10, 33
SERVICE = 16                    # en `coreok`, el bit de un código más este: solo en un servicio
VOUCHED = 1 << 30               # y este: es de un paquete comprobado, sin tocar (corevouch)
# las clases de `corepid` (la clave: proceso, clase y comienzo en ticks): un gestor de paquetes con una transacción comprobada,
# que vale para lo que cuelga de él hasta CLIMB padres más arriba, y el proceso principal de un servicio que es un guion de un
# paquete comprobado, que solo vale para sí mismo
MANAGER, SCRIPT, CLIMB = 1, 2, 16
PROC = struct.Struct("<IIQ")
SWAP_CALLS = {"x86_64": (167, 168), "aarch64": (224, 225)}      # swapon y swapoff
# el valor de `core`: qué se hace, un dato de ese código (con PROBE, el tipo de la PMU de uprobes), hasta cuándo dura la ventana
# de toda la autoprotección, hasta cuándo la de módulos, y de quién es esta (loginuid | sesión de auditoría << 32)
RULE = struct.Struct("<IIQQQ")
NOBODY = 0xFFFFFFFF             # de ninguna sesión: ese loginuid no lo tiene ninguna
# qué se hace con cada código (el primer campo de su valor en `core`)
# negarlo a una sesión, a lo demás, sin contarlo; contar lo que pasa; si a una sesión también le valen los de `coreok`; y si
# lo de un contenedor pasa y se cuenta; LEARN: lo que se negaría pasa y se cuenta; y VOUCH: solo eso mismo de un servicio que
# lleva VOUCHED o es de la clase SCRIPT
SESSIONS, OTHERS, QUIET, TELL, TOOLS, CONTAINERS, LEARN, VOUCH = 1, 2, 4, 8, 16, 32, 64, 128
MAX_RULES, MAX_OK, MAX_SWAPS, MAX_PIDS = 16, 4096, 256, 256
MAPS = ("core", "coreok", "swaps", "corepid")
HOOKS = {"core": "bpf_lsm_locked_down", "kread": "bpf_lsm_kernel_read_file", "kload": "bpf_lsm_kernel_load_data",
         "swap": "bpf_lsm_file_open", "trace": "bpf_lsm_bpf", "probe": "bpf_lsm_perf_event_alloc"}
REASONS = {"LOCKDOWN_KCORE": KCORE, "LOCKDOWN_DEV_MEM": DEVMEM, "LOCKDOWN_MODULE_SIGNATURE": MODULE,
           "LOCKDOWN_HIBERNATION": HIBERNATE, "LOCKDOWN_BPF_READ_KERNEL": BPFREAD, "LOCKDOWN_BPF_WRITE_USER": BPFWRITE,
           "LOCKDOWN_KPROBES": PROBE}
BPF_PROG_LOAD = 5
UNITS = ("arx-gate.service", "arx.service")
NO_LOGIN = str(0xFFFFFFFF)       # /proc/<pid>/loginuid de lo que no nació de un inicio de sesión
S_SWAPFILE, S_IFMT, S_IFREG, S_IFBLK, S_IFCHR, FMODE_READ, FMODE_WRITE = 1 << 8, 0o170000, 0o100000, 0o060000, 0o020000, 0x1, 0x2
TRACEFS_MAGIC = 0x74726163
PROBE_FILES = ("uprobe_events", "dynamic_events")       # de tracefs: escribir en ellos pone sondas (los de kprobe, LOCKDOWN_KPROBES)
UPROBE_PMU = "/sys/bus/event_source/devices/uprobe/type"
LAST_FIXED_PMU = 5              # PERF_TYPE_BREAKPOINT: los números de las demás PMU los pone el núcleo al arrancar
# en la pila de _judge: hasta cuándo dura la ventana de módulos y de quién es (después, lo de bpflsm._exe_in)
AT_MINE, AT_WHOSE = -96, -104

LOOK_S = 60
SLACK_NS = 500_000_000
LAPTOPS = (8, 9, 10, 11, 14, 30, 31, 32)        # chassis_type de SMBIOS: los que systemd llama portátil, tableta o convertible
CHASSIS = "/sys/class/dmi/id/chassis_type"
CAN_HIBERNATE = "/sys/power/disk"
RESUME, RESUME_OFFSET = "/sys/power/resume", "/sys/power/resume_offset"
HIBERNATE_UNITS = ("systemd-hibernate.service", "systemd-hybrid-sleep.service", "systemd-suspend-then-hibernate.service")
MODULE_FILE = re.compile(r"^(.+)\.ko(\.(xz|zst|gz))?$")
MAX_MODULES, MAX_LOADERS = 32, 32
LISTS = {"modules": MAX_MODULES, "loaders": MAX_LOADERS, "boxes": MAX_LOADERS}      # lo que guarda la base, y cuántos
# y quién abre los discos en crudo (rawdisk): los ejecutables de los servicios y las imágenes de los contenedores
READERS = {"readers": MAX_LOADERS, "reader_boxes": MAX_LOADERS}
# y todo lo que se apunta en esa semana: también los servicios de un paquete comprobado que hicieron algo de lo demás
# («nombre del código, ruta»)
WEEKLY = {**READERS, "services": 64, "modules": MAX_MODULES}
KEEP_WEEK_S = 3600              # cada cuánto se guarda lo que lleva la semana en la que se apuntan
# los enlaces (link_type de su fdinfo) de los programas de esas clases
TRACE_LINKS = ("raw_tracepoint", "tracing", "iter", "perf", "kprobe_multi", "kretprobe_multi", "uprobe_multi", "uretprobe_multi",
               "struct_ops")


# ── los programas ────────────────────────────────────────────────────────────
WHERE = ("real_parent", "task_fs", "fs_root", "path_dentry", "thread_pid", "pid_level", "pid_numbers", "upid_ns", "child_reaper",
         "cgroups", "dfl_cgrp", "cg_level", "kn", "cg_self", "css_parent", "kn_name")      # lo de _starting y _apart
WHERE_UNIT = ("real_parent", "cgroups", "dfl_cgrp", "cg_level", "kn", "cg_self", "css_parent", "kn_name")   # lo de _starting
TRACEFS = ("f_path", "d_name", "qstr_name", "s_magic")                                     # lo de swap_program para PROBE_FILES


def needs(btf) -> tuple[dict, dict]:
    """(lo que hace falta para cada gancho, lo demás que usan si este núcleo lo tiene)."""
    from arx.modules import kshield, modguard
    m, typed = btf.member, hasattr(btf, "types")
    reasons = kshield.enum_values(btf, "lockdown_reason") if typed else {}
    where = {"real_parent": m("task_struct", "real_parent"), "task_fs": m("task_struct", "fs"),
             "fs_root": m("fs_struct", "root"), "path_dentry": m("path", "dentry"),
             "thread_pid": m("task_struct", "thread_pid"), "pid_level": m("pid", "level"),
             "pid_numbers": m("pid", "numbers"), "upid_ns": m("upid", "ns"),
             "child_reaper": m("pid_namespace", "child_reaper"), "cgroups": m("task_struct", "cgroups"),
             "dfl_cgrp": m("css_set", "dfl_cgrp"), "cg_level": m("cgroup", "level"), "kn": m("cgroup", "kn"),
             "cg_self": m("cgroup", "self"), "css_parent": m("cgroup_subsys_state", "parent"),
             "kn_name": m("kernfs_node", "name")}
    known = {name: reasons[name] for name, code in REASONS.items() if name in reasons
             and (code not in OBSERVES or None not in where.values())}
    return ({"core": {"reasons": known or None},
             "swap": {"f_mode": m("file", "f_mode"), "i_flags": m("inode", "i_flags"), "i_mode": m("inode", "i_mode"),
                      "i_rdev": m("inode", "i_rdev")},
             "trace": where,
             "probe": {**where, "event_attr": m("perf_event", "attr"), "attr_type": m("perf_event_attr", "type")}},
            {**where, "loginuid": m("task_struct", "loginuid"), "sessionid": m("task_struct", "sessionid"), "mm": m("task_struct", "mm"),
             "exe_file": m("mm_struct", "exe_file"), "kexec_regs": modguard.kexec_regs(btf) if typed else None,
             "f_path": m("file", "f_path"), "d_name": m("dentry", "d_name"), "qstr_name": m("qstr", "name"),
             "s_magic": m("super_block", "s_magic"), "swap_calls": SWAP_CALLS.get(os.uname().machine)})


def _has(off: dict, names) -> bool:
    return all(off.get(n) is not None for n in names)


def _get(base: int, offset: int, fail: str, size: int = 8) -> list:
    """[r10-40] = `size` bytes de la memoria del núcleo en el registro `base` + offset; si no se puede leer, a `fail`."""
    return [b.mov_reg(3, base), b.add_imm(3, offset), b.mov_reg(1, 10), b.add_imm(1, -40), b.mov_imm(2, size),
            b.call(b.HELPER_PROBE_READ_KERNEL), ("jne_imm", 0, 0, fail)]


def _follow(base: int, offset: int, fail: str) -> list:
    """r7 = el puntero que hay en ese campo."""
    return [*_get(base, offset, fail), b.ldx_dw(7, 10, -40)]


def _named(names, yes: str) -> list:
    """r7 = un kernfs_node: a `yes` si su nombre es uno de `names` (de menos de 24 bytes). Usa [r10-88, r10-64)."""
    from arx.modules import modguard, sysctlguard
    out = [*[b.st_dw(10, at, 0) for at in (-88, -80, -72)], b.mov_reg(3, 7), b.mov_reg(1, 10), b.add_imm(1, -88),
           b.mov_imm(2, 24), b.call(modguard.HELPER_PROBE_READ_KERNEL_STR)]
    for i, name in enumerate(names):
        for at in (0, 8, 16):
            out += [b.ldx_dw(1, 10, -88 + at), sysctlguard._imm64(2, sysctlguard._word(name.encode("ascii")[at:])),
                    ("jne_reg", 1, 2, f"not{i}_{yes}")]
        out += [("ja", yes), f"not{i}_{yes}"]
    return out


def _starting(off: dict, yes: str) -> list:
    """¿Es un gate o un guardián que acaba de arrancar? Lo lanzó el PID 1 y corre en su unidad, dentro del slice de Arx. r6 =
    la tarea; usa r7 y la pila [-88, -64) y [-56, -32)."""
    from arx.modules import vitals
    no = "foreign"
    return [*_follow(6, off["real_parent"], no), *_get(7, off["tgid"], no, 4), b.ldx_w(1, 10, -40), ("jne_imm", 1, 1, no),
            *_follow(6, off["cgroups"], no), *_follow(7, off["dfl_cgrp"], no), b.stx_dw(10, 7, -56),
            *_get(7, off["cg_level"], no, 4), b.ldx_w(1, 10, -40), ("jne_imm", 1, 2, no),
            *_follow(7, off["kn"], no), *_follow(7, off["kn_name"], no), *_named(UNITS, "unit"), ("ja", no),
            "unit", b.ldx_dw(7, 10, -56), *_follow(7, off["cg_self"] + off["css_parent"], no),
            *_follow(7, off["kn"] - off["cg_self"], no), *_follow(7, off["kn_name"], no),
            *_named((vitals.ARX_SLICE,), yes),
            no]


def _apart(off: dict, yes: str) -> list:
    """¿Corre en un contenedor? Con su propio espacio de procesos, o con otra raíz que la del PID 1. r6 = la tarea."""
    no, root = "with_us", off["fs_root"] + off["path_dentry"]
    return [*_follow(6, off["thread_pid"], no), *_get(7, off["pid_level"], no, 4), b.ldx_w(1, 10, -40), ("jne_imm", 1, 0, yes),
            *_follow(7, off["pid_numbers"] + off["upid_ns"], no), *_follow(7, off["child_reaper"], no),
            *_follow(7, off["task_fs"], no), *_follow(7, root, no), b.stx_dw(10, 7, -56),
            *_follow(6, off["task_fs"], no), *_follow(7, root, no), b.ldx_dw(1, 10, -56), ("jne_reg", 1, 7, yes),
            no]


def _registered(off: dict, m: dict, kind: int, yes: str, no: str) -> list:
    """A `yes` si la tarea de r7 está en `corepid` con esa clase; a `no` si es el PID 1, o no se puede leer. Usa la pila en
    [-88, -72)."""
    return [*_get(7, off["tgid"], no, 4), b.ldx_w(1, 10, -40), ("jeq_imm", 1, 0, no), ("jeq_imm", 1, 1, no),
            b.stx_w(10, 1, -88), b.st_w(10, -84, kind),
            *_get(7, off["group_leader"], no), b.ldx_dw(1, 10, -40), *_get(1, off["start"], no),
            b.ldx_dw(3, 10, -40), b.div_imm(3, b.NSEC_PER_TICK), b.stx_dw(10, 3, -80),
            b.ld_map_fd(1, m["corepid"]), b.mov_reg(2, 10), b.add_imm(2, -88), b.call(b.HELPER_MAP_LOOKUP),
            ("jne_imm", 0, 0, yes)]


def _vouched(off: dict, m: dict) -> list:
    """r6 = la tarea, a la que se le negaría lo que pide: a `told` si es de un servicio y su ejecutable es de un paquete
    comprobado, o es el guion de uno. Gasta r7."""
    if off.get("mm") is None or off.get("exe_file") is None:
        return []
    return [b.mov_reg(1, 9), b.and_imm(1, VOUCH), ("jeq_imm", 1, 0, "unvouched"),
            b.mov_reg(1, 9), b.and_imm(1, IN_SESSION | IN_BOX), ("jne_imm", 1, 0, "unvouched"),
            *b._exe_in(off, 6, m["coreok"], "script"), b.ldx_w(1, 0, 0), b.and_imm(1, VOUCHED), ("jne_imm", 1, 0, "told"),
            "script", b.mov_reg(7, 6), *_registered(off, m, SCRIPT, "told", "unvouched"), "unvouched"]


def _transaction(off: dict, m: dict) -> list:
    """r6 = esa misma tarea: a `told`, con IN_TX, si ella o uno de sus padres es un gestor de paquetes registrado."""
    if not _has(off, ("real_parent", "tgid", "group_leader", "start")):
        return []
    out = [b.mov_reg(7, 6)]
    for level in range(CLIMB + 1):
        out += [*(_follow(7, off["real_parent"], "alone") if level else []), *_registered(off, m, MANAGER, "with_tx", "alone")]
    return [*out, ("ja", "alone"), "with_tx", b.mov_imm(1, IN_TX), b.or_reg(9, 1), ("ja", "told"), "alone"]


def _only(codes, of, then: list, end: str) -> list:
    """Las instrucciones de `then` si r8 es uno de los códigos de `of` (de los de `codes`, que son los que puede ser)."""
    some = [c for c in codes if c in of]
    if len(some) == len(codes):
        return then
    return [*[("jeq_imm", 8, c, f"in_{end}") for c in some], ("ja", end), f"in_{end}", *then, end] if some else []


def _nr(regs: dict, unread: str) -> list:
    """r2 = el número de la llamada en la que está quien corre, y r0 = sus registros; a `unread` si no se pueden leer."""
    from arx.modules import modguard as mg
    return [b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(1, 0), b.call(mg.HELPER_TASK_PT_REGS), ("jeq_imm", 0, 0, unread),
            (b.ldx_w if regs["nr_size"] == 4 else b.ldx_dw)(2, 0, regs["nr"])]


def _init(off: dict, codes) -> list:
    """Lo que hace el PID 1 por sus unidades: cargar sus programas, y poner y quitar el swap, que lo abre dentro de esas dos
    llamadas (donde no se puede leer cuál es, siempre). Lo demás que abra es para dárselo a una unidad, y se juzga como lo de
    cualquier servicio."""
    first = [b.ldx_w(1, 10, -16)]
    regs, calls = off.get("kexec_regs"), off.get("swap_calls")
    swap = [("jeq_imm", 1, 1, "allow")] if not regs or not calls else [
        ("jne_imm", 1, 1, "started"), *_nr(regs, "started"), *[("jeq_imm", 2, n, "allow") for n in calls], "started"]
    return [*_only(codes, (TRACE,), [*first, ("jeq_imm", 1, 1, "allow")], "loader"),
            *_only(codes, (SWAP,), [*first, *swap], "swapper")]


def _whose(off: dict, yes: str, no: str) -> list:
    """Hay una ventana de módulos: a `yes` si es de la sesión de quien lo pide o no es de ninguna; si no, a `no`. r6 = la tarea."""
    if not _has(off, ("loginuid", "sessionid")):
        return [("ja", yes)]
    return [b.ldx_w(1, 6, off["loginuid"]), b.mov_reg(2, 1), b.add_imm(2, 1), b.lsh_imm(2, 32), ("jeq_imm", 2, 0, yes),
            b.ldx_w(2, 6, off["sessionid"]), b.lsh_imm(2, 32), b.or_reg(2, 1),
            b.ldx_dw(1, 10, AT_WHOSE), ("jeq_reg", 1, 2, yes), ("ja", no)]


def _which(off: dict) -> list:
    """r8 |= desde INO_SHIFT, el número de inodo del ejecutable de r6, la tarea; o, con IN_BOX, el de su cgroup."""
    from arx.modules import kshield
    if off.get("f_inode") is None or off.get("i_ino") is None:
        return []
    put, end = [b.lsh_imm(1, INO_SHIFT), b.or_reg(8, 1)], "which"
    return [b.mov_reg(1, 8), b.and_imm(1, IN_BOX), ("jne_imm", 1, 0, "its_box"),
            *([] if not _has(off, ("mm", "exe_file")) else [
                b.ldx_dw(1, 6, off["mm"]), ("jeq_imm", 1, 0, end), b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, end),
                b.ldx_dw(1, 1, off["f_inode"]), ("jeq_imm", 1, 0, end), b.ldx_dw(1, 1, off["i_ino"]), *put]), ("ja", end),
            "its_box", b.call(kshield.HELPER_CURRENT_CGROUP), b.mov_reg(1, 0), *put, end]


def _judge(off: dict, m: dict, codes) -> list:
    """r8 = el código de lo que se pide, uno de `codes`: pasa o se niega según `core`, quién lo pide y las ventanas. r9 = qué se
    hace con él; r7 = hasta cuándo dura la ventana de toda la autoprotección. Lo apuntado dice también quién fue."""
    boxed = _has(off, WHERE)
    mark = lambda bit: [b.mov_imm(1, bit), b.or_reg(9, 1)]  # noqa: E731
    # «sin sesión» es 0xFFFFFFFF: (x + 1) mod 2^32 == 0
    session = [] if off.get("loginuid") is None else [
        b.ldx_w(1, 6, off["loginuid"]), b.add_imm(1, 1), b.lsh_imm(1, 32), b.rsh_imm(1, 32), ("jeq_imm", 1, 0, "other"),
        *mark(IN_SESSION),
        b.mov_reg(1, 9), b.and_imm(1, SESSIONS), ("jeq_imm", 1, 0, "passes"),
        b.mov_reg(1, 9), b.and_imm(1, TOOLS), ("jne_imm", 1, 0, "listed"), ("ja", "refuse"),
        "other"]
    listed = [*(["listed"] if session else []), *([] if not _has(off, ("mm", "exe_file")) else [
        *b._exe_in(off, 6, m["coreok"], "refuse"),
        b.ldx_w(1, 0, 0),
        b.mov_reg(2, 9), b.and_imm(2, IN_SESSION | IN_BOX), ("jne_imm", 2, 0, "both"),
        b.mov_reg(2, 1), b.rsh_imm(2, SERVICE), b.or_reg(1, 2), "both",
        b.mov_imm(2, 1), b.lsh_reg(2, 8), b.insn(0x5F, 1, 2), ("jne_imm", 1, 0, "allow")])]
    who = [b.mov_reg(1, 9), b.and_imm(1, IN_SESSION | IN_BOX | IN_TX), b.or_reg(8, 1)]
    return [
        b.stx_w(10, 8, -60), b.ld_map_fd(1, m["core"]), b.mov_reg(2, 10), b.add_imm(2, -60), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(9, 0, 0), ("jeq_imm", 9, 0, "allow"),
        b.ldx_dw(7, 0, 8), b.ldx_dw(1, 0, 16), b.stx_dw(10, 1, AT_MINE), b.ldx_dw(1, 0, 24), b.stx_dw(10, 1, AT_WHOSE),
        *b._sec_vacant(m["occupied"], "allow"),
        *b._sec_who(off, m["who"], (b.ROLE_GATE, b.ROLE_GUARD), "allow"),       # [r10-16] = quién lo pide
        *_init(off, codes),
        b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(6, 0),
        b.call(b.HELPER_KTIME), ("jgt_reg", 7, 0, "window"),
        b.ldx_dw(1, 10, AT_MINE), ("jgt_reg", 1, 0, "open"), ("ja", "shut"), "open", *_whose(off, "window", "shut"),
        "window",                       # quién abre un disco con una ventana se apunta: así se queda para después
        *([("jne_imm", 8, DISK, "allow"), *mark(LEARN)] if DISK in codes else [("ja", "allow")]),
        "shut",
        *session,
        b.mov_reg(1, 9), b.and_imm(1, OTHERS), ("jeq_imm", 1, 0, "passes"),
        *([*_only(codes, OBSERVES, _starting(off, "allow"), "starting"), *_apart(off, "boxed")] if boxed else []),
        *([] if session else ["listed"]), *listed, ("ja", "refuse"),
        *(["boxed", *mark(IN_BOX), b.mov_reg(1, 9), b.and_imm(1, CONTAINERS), ("jne_imm", 1, 0, "told"),
           # si todos son de BOXED, tras ese salto no va otro: el verificador no admite instrucciones a las que no se llega
           *_only(codes, BOXED, [("ja", "refuse")], "own_rule"), *([] if set(codes) <= set(BOXED) else [("ja", "listed")])]
             if boxed else []),
        "passes",
        b.mov_reg(1, 9), b.and_imm(1, TELL), ("jeq_imm", 1, 0, "allow"),
        "told",
        *who, b.mov_imm(1, 1), b.lsh_imm(1, 32), b.or_reg(8, 1), b.mov_imm(9, 0), ("ja", "note"),
        "refuse",
        b.mov_reg(1, 9), b.and_imm(1, LEARN), ("jne_imm", 1, 0, "told"),
        *(_vouched(off, m) if boxed else []), *_transaction(off, m),
        b.mov_reg(1, 9), b.and_imm(1, QUIET), ("jne_imm", 1, 0, "eperm"), *who, b.mov_imm(9, 1),
        "note",
        *_which(off),
        b.mov_imm(7, CORE_MARK), *b._note_try(m["tries"], -16, label=None),
        ("jeq_imm", 9, 0, "allow"),
        "eperm", b.mov_imm(0, -b.EPERM), b.exit_(),
        "allow", b.mov_imm(0, 0), b.exit_()]


def _arg(n: int) -> list:
    """r1 = el argumento `n` del gancho, de 32 bits."""
    return [b.ldx_dw(1, 1, 8 * n), b.lsh_imm(1, 32), b.rsh_imm(1, 32)]


def _without_maps(m: dict) -> bool:
    return any(m.get(n) is None for n in MAPS)


def _nothing() -> bytes:
    return b.assemble([b.mov_imm(0, 0), b.exit_()])      # un conjunto de antes, que aún no tiene esos mapas


def reason_program(off: dict, m: dict) -> bytes:
    """locked_down(what): las razones salen del BTF de este núcleo (su número cambia entre versiones)."""
    if _without_maps(m):
        return _nothing()
    out = _arg(0)
    for name, number in off["reasons"].items():
        out += [b.mov_imm(8, REASONS[name]), ("jeq_imm", 1, number, "asked")]
    return b.assemble([*out, ("ja", "allow"), "asked", *_judge(off, m, [REASONS[name] for name in off["reasons"]])])


def _kexec_kind(regs: dict | None) -> list:
    """r8 = KEXEC, o CRASH si las banderas de la propia llamada dicen que es el núcleo de volcado. Sin poder leerlas
    (`regs`: modguard.kexec_regs), CRASH. Descargar uno no mete código en el núcleo: pasa."""
    from arx.modules import modguard as mg
    if regs is None:
        return [b.mov_imm(8, CRASH)]
    return [
        b.mov_imm(8, KEXEC), *_nr(regs, "typed"),
        ("jeq_imm", 2, regs["file_nr"], "byfile"), ("jne_imm", 2, regs["load_nr"], "typed"),
        b.ldx_dw(2, 0, regs["load_segs"]), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(2, 0, regs["load_flags"]), b.and_imm(2, mg.KEXEC_ON_CRASH), ("jne_imm", 2, 0, "crash"), ("ja", "typed"),
        "byfile", b.ldx_dw(2, 0, regs["file_flags"]), b.and_imm(2, mg.KEXEC_FILE_ON_CRASH), ("jeq_imm", 2, 0, "typed"),
        "crash", b.mov_imm(8, CRASH),
        "typed"]


def _kexec_program(off: dict, m: dict, arg: int) -> bytes:
    if _without_maps(m):
        return _nothing()
    from arx.modules import modguard as mg
    return b.assemble([*_arg(arg), ("jeq_imm", 1, mg.READING_KEXEC_IMAGE, "asked"),
                       ("jne_imm", 1, mg.READING_KEXEC_INITRAMFS, "allow"), "asked",
                       *_kexec_kind(off.get("kexec_regs")), *_judge(off, m, (KEXEC, CRASH))])


def read_program(off: dict, m: dict) -> bytes:
    """kernel_read_file(file, id, contents): kexec_file_load, con el núcleo o su initramfs."""
    return _kexec_program(off, m, 1)


def load_program(off: dict, m: dict) -> bytes:
    """kernel_load_data(id, contents): kexec_load."""
    return _kexec_program(off, m, 0)


def swap_program(off: dict, m: dict) -> bytes:
    """file_open: abrir para leer un fichero de swap en uso o un dispositivo de swap; de cualquier modo, uno de los discos de
    `swaps` (también se les habla con ioctl); y para escribir, uno de PROBE_FILES."""
    if _without_maps(m):
        return _nothing()
    from arx.modules import rawdisk
    probes = _has(off, (*WHERE, *TRACEFS))
    written = [] if not probes else [
        "written", b.ldx_w(1, 6, off["f_mode"]), b.and_imm(1, FMODE_WRITE), ("jeq_imm", 1, 0, "allow"),
        b.ldx_dw(1, 7, off["i_sb"]), b.ldx_dw(1, 1, off["s_magic"]), ("jne_imm", 1, TRACEFS_MAGIC, "allow"),
        b.ldx_dw(7, 6, off["f_path"] + off["path_dentry"]), b.ldx_dw(7, 7, off["d_name"] + off["qstr_name"]),
        b.mov_imm(8, PROBE), *_named(PROBE_FILES, "asked"), ("ja", "allow")]
    other = "written" if probes else "allow"
    return b.assemble([
        b.ldx_dw(6, 1, 0),
        b.ldx_dw(7, 6, off["f_inode"]), ("jeq_imm", 7, 0, "allow"),
        b.insn(0x69, 8, 7, off["i_mode"]), b.and_imm(8, S_IFMT), ("jeq_imm", 8, S_IFREG, "regular"),
        b.ldx_w(1, 7, off["i_rdev"]), ("jeq_imm", 8, S_IFBLK, "node"), ("jne_imm", 8, S_IFCHR, "allow"),
        b.mov_imm(2, 1), b.lsh_imm(2, rawdisk.CHAR.bit_length() - 1), b.or_reg(1, 2),
        "node", b.stx_w(10, 1, -60), b.ld_map_fd(1, m["swaps"]), b.mov_reg(2, 10), b.add_imm(2, -60),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(8, 0, 0), ("jeq_imm", 8, DISK, "asked"), ("jne_imm", 8, SWAP, "allow"),
        b.ldx_w(1, 6, off["f_mode"]), b.and_imm(1, FMODE_READ), ("jne_imm", 1, 0, "asked"), ("ja", "allow"),
        "regular",
        b.ldx_w(1, 6, off["f_mode"]), b.and_imm(1, FMODE_READ), ("jeq_imm", 1, 0, other),
        b.ldx_w(1, 7, off["i_flags"]), b.and_imm(1, S_SWAPFILE), ("jeq_imm", 1, 0, other), b.mov_imm(8, SWAP), ("ja", "asked"),
        *written,
        "asked", *_judge(off, m, (SWAP, DISK, PROBE) if probes else (SWAP, DISK))])


def trace_program(off: dict, m: dict) -> bytes:
    """bpf(cmd, attr, size): cargar un programa de una clase que sigue punteros del núcleo. `attr` es ya la copia del núcleo."""
    if _without_maps(m):
        return _nothing()
    from arx.modules import modguard as mg
    return b.assemble([
        b.ldx_dw(6, 1, 8), *_arg(0), ("jne_imm", 1, BPF_PROG_LOAD, "allow"), ("jeq_imm", 6, 0, "allow"),
        b.ldx_w(1, 6, 0), b.mov_imm(8, TRACE), *[("jeq_imm", 1, t, "asked") for t in mg.KMEM_TYPES], ("ja", "allow"),
        "asked", *_judge(off, m, (TRACE,))])


def probe_program(off: dict, m: dict) -> bytes:
    """perf_event_alloc(event): una sonda en un programa. El tipo de su PMU lo da el núcleo al arrancar: va en `core`."""
    if _without_maps(m):
        return _nothing()
    return b.assemble([
        b.ldx_dw(6, 1, 0), b.ldx_w(6, 6, off["event_attr"] + off["attr_type"]),
        ("jgt_imm", 6, LAST_FIXED_PMU, "numbered"), ("ja", "allow"), "numbered",
        b.mov_imm(8, PROBE), b.stx_w(10, 8, -60), b.ld_map_fd(1, m["core"]), b.mov_reg(2, 10), b.add_imm(2, -60),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(1, 0, 4), ("jne_reg", 1, 6, "allow"),
        *_judge(off, m, (PROBE,))])


# ── lo que este servidor ya usa ──────────────────────────────────────────────
def _text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(65536)
    except OSError:
        return ""


def foreign_modules(root: str = "/") -> list[str]:
    """Los módulos sin una firma que este núcleo acepte: los cargados (la marca E de su `taint`) y los de otros que hay para
    él en el disco y no están cargados con una buena."""
    from arx.modules import modguard
    sysdir, release = os.path.join(root, "sys/module"), os.uname().release
    loaded, bad = set(), set()
    try:
        names = os.listdir(sysdir)
    except OSError:
        names = []
    for name in names:
        taint = os.path.join(sysdir, name, "taint")
        if os.path.exists(taint):
            (bad if "E" in _text(taint) else loaded).add(name)
    there = set()
    for d in modguard.THIRD_PARTY_DIRS:
        for _dir, _dirs, files in fswalk.tree(os.path.join(root, "lib/modules", release, d)):
            there |= {found[1].replace("-", "_") for f in files if (found := MODULE_FILE.match(f))}
    return sorted(bad | there - loaded)[:MAX_MODULES]


def _fdinfo(path: str) -> dict[str, str]:
    return {k: v.strip() for k, _, v in (line.partition(":") for line in textio.textlines(_text(path)))}


def _loads(proc: str, pid: str) -> bool:
    """¿Tiene abierto ese proceso un programa de BPF de las clases de KMEM_TYPES, o un enlace de uno?"""
    from arx.modules import modguard
    for fd in os.listdir(f"{proc}/{pid}/fd"):
        try:
            what = os.readlink(f"{proc}/{pid}/fd/{fd}")
        except OSError:
            continue                    # ya no está
        if what == "anon_inode:bpf-prog" and _fdinfo(f"{proc}/{pid}/fdinfo/{fd}").get("prog_type") in map(str, modguard.KMEM_TYPES) \
                or what in ("anon_inode:bpf_link", "anon_inode:bpf-link") and \
                _fdinfo(f"{proc}/{pid}/fdinfo/{fd}").get("link_type") in TRACE_LINKS:
            return True
    return False


def box_of(pid: int, proc: str = "/proc") -> str | None:
    """La imagen del contenedor donde corre (o de qué clase es, si no se sabe la imagen). None si no es de ninguno."""
    from arx.modules import containers
    box = containers.identify(_text(f"{proc}/{pid}/cgroup"))
    return None if box is None else containers.image_name(box) or str(box["runtime"])


def _with_us(pid: str, proc: str) -> bool:
    """¿Corre en el sistema, y no en un contenedor? Lo mismo que mira _apart."""
    from arx.modules import fusefence
    try:
        here, there = os.stat(f"{proc}/1/root/"), fusefence.proc_stat(f"{proc}/{pid}/root")
    except OSError:
        return True
    levels = _fdinfo(f"{proc}/{pid}/status").get("NSpid", "").split()
    return len(levels) < 2 and (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino)


def _of_arx(pid: str, proc: str) -> bool:
    return any(part == vitals.ARX_SLICE or part in UNITS for part in re.split(r"[/\n]", _text(f"{proc}/{pid}/cgroup")))


def code_of(target: int) -> int:
    """El código de algo que apuntó uno de estos programas."""
    return target & 0xFF


def _box_with(ino: int, root: str = "/sys/fs/cgroup") -> str | None:
    """La imagen del contenedor de cuyo cgroup es ese número de inodo (sus INO_BITS de abajo), aunque el proceso ya no esté."""
    from arx.modules import containers, rawdisk, selfprotect
    rel = selfprotect.cg_path_of_id(ino, root, mask=(1 << rawdisk.INO_BITS) - 1)
    box = containers.identify(f"/{rel}") if rel else None
    return None if box is None else containers.image_name(box) or str(box["runtime"])


def known(a: dict) -> dict:
    """De un intento, lo que añadieron asker(), CoreGuard.tells_disk(), goes() y heldfds.denied_to_init()."""
    return {k: a[k] for k in ("box", "units", "session", "exe", "left", "checked", "unsigned")
            if a.get(k) is not None or k == "exe" and k in a}


def asker(a: dict, proc: str = "/proc") -> dict:
    """Quién lo pidió, de lo que apuntó el programa, siga corriendo o no: {"session": ¿en una sesión?, "exe": su programa,
    "box": la imagen de su contenedor, si es de uno (o "?"), "tx": True si cuelga de un gestor de paquetes registrado}. {} si el
    programa no apuntó quién era."""
    from arx.modules import fusefence, rawdisk
    at, pid = int(a.get("target") or 0), a["sender"]
    if at & IN_TX:
        return {**asker({**a, "target": at & ~IN_TX}, proc), "tx": True}
    if code_of(at) not in (SWAP, DISK) and not at & (IN_SESSION | IN_BOX) and not at >> INO_SHIFT:
        return {}
    ino, mask, out = at >> INO_SHIFT, (1 << rawdisk.INO_BITS) - 1, {"session": bool(at & IN_SESSION), "exe": None}
    if at & IN_BOX:
        return {**out, "box": box_of(pid, proc) or ino and _box_with(ino) or "?"}
    with contextlib.suppress(OSError):
        exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
        if fusefence.proc_stat(f"{proc}/{pid}/exe").st_ino & mask == ino:
            return {**out, "exe": exe}
    return {**out, "exe": rawdisk.path_of(ino, a.get("comm")) if ino else None}


def loaders(proc: str = "/proc", skip=()) -> tuple[list[str], list[str]]:
    """(los ejecutables de los servicios que tienen cargado un programa de esas clases, las imágenes de los contenedores que
    también), sin el PID 1, ni las sesiones, ni Arx (los de `skip` y lo que corre en su slice)."""
    from arx.modules import exeid, procid
    exes, boxes = set(), set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit() and int(p) not in (1, *skip)]
    except OSError:
        pids = []
    for pid in pids:
        try:
            if not _loads(proc, pid) or _of_arx(pid, proc) or _text(f"{proc}/{pid}/loginuid").strip() not in ("", NO_LOGIN):
                continue
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")      # su paquete se actualizó
        except OSError:
            continue                    # se fue, o un hilo del núcleo
        if not _with_us(pid, proc):
            boxes.add(box_of(int(pid), proc) or f"chroot:{os.path.basename(exe)}")
        elif not exeid.another(int(pid), exe, proc) and procid.trusted_file(exe) is not None:
            exes.add(exe)
    return sorted(exes)[:MAX_LOADERS], sorted(redact.printable(n)[:128] for n in boxes)[:MAX_LOADERS]


def in_own_units(path: str = "/proc/self/cgroup") -> bool:
    """¿Corre este gate en su unidad, dentro del slice de Arx? Así se reconoce en el núcleo al siguiente (_starting)."""
    return f"0::/{vitals.ARX_SLICE}/{UNITS[0]}" in textio.textlines(_text(path))


def laptop() -> bool:
    kind = _text(CHASSIS).strip()
    return kind.isdigit() and int(kind) in LAPTOPS


def can_hibernate() -> bool:
    """¿Está hecho este núcleo para hibernar? Sin leer nada: leer /sys/power/state ya es preguntarle si puede ahora."""
    return os.path.exists(CAN_HIBERNATE)


_journal: dict = {"got": None, "thread": None, "at": 0.0, "asked": 0}
ASK_JOURNAL_S, ASK_JOURNAL = 600, 6     # si el diario no contesta, cuándo se le vuelve a preguntar, y cuántas veces


def hibernated() -> bool | None:
    """En el guardián: ¿ha hibernado este servidor alguna vez, según su diario? Se pregunta en su hilo, y otra vez al rato si no
    contestó; None mientras no se sabe."""
    if not can_hibernate():
        return False
    t = _journal["thread"]
    if _journal["got"] is None and (t is None or not t.is_alive() and time.monotonic() - _journal["at"] >= ASK_JOURNAL_S):
        def go() -> None:
            _journal["asked"] += 1
            got = _in_journal()
            _journal["got"] = False if got is None and _journal["asked"] >= ASK_JOURNAL else got
        _journal["at"] = time.monotonic()
        _journal["thread"] = t = threading.Thread(target=go, name="arx-hibernated", daemon=True)
        t.start()
    return _journal["got"]


def _in_journal() -> bool | None:
    """None si el diario no contesta."""
    if runcmd.tool("journalctl") is None:
        return False
    try:
        r = runcmd.run(["journalctl", "--no-pager", "-q", "-o", "cat", "-n", "1",
                        *[f"--unit={u}" for u in HIBERNATE_UNITS]], timeout=120, capture_output=True, text=True)
    except (OSError, ValueError, runcmd.subprocess.SubprocessError) as e:
        vitals.swallowed("coreguard._in_journal", e)
        return None
    return True if (r.stdout or "").strip() else None if r.returncode else False


def wanted(cfg: dict | None) -> bool:
    """Lo que se contestó en setup: ¿puede hibernar sin ventana? Vale al activar la autoprotección, y no después."""
    k = (cfg or {}).get("kernel")
    return isinstance(k, dict) and k.get("hibernate") == "allow"


# por qué puede hibernar sin ventana: ya lo hacía, o lo aceptó una cuenta. En la base, "" es que no, y None, que el guardián
# aún no ha dicho si lo hacía (y mientras, puede)
HIBERNATES = ("used", "accepted")


def clean_base(d) -> dict | None:
    """La base guardada, si es de las que escribe CoreGuard."""
    if not isinstance(d, dict) or not isinstance(d.get("modules"), list):
        return None
    at, kept = d.get("at"), {k: d[k] if isinstance(d.get(k), list) else [] for k in ("loaders", "boxes")}
    return {"modules": sorted({str(n)[:64] for n in d["modules"]})[:MAX_MODULES],
            "loaders": sorted({n for n in kept["loaders"] if isinstance(n, str) and n.startswith("/")})[:MAX_LOADERS],
            "boxes": sorted({str(n)[:128] for n in kept["boxes"]})[:MAX_LOADERS],
            "hibernate": d.get("hibernate") if d.get("hibernate") in (None, *HIBERNATES) else "",
            "at": at if isinstance(at, int) else 0, **_clean_readers(d)}


def _clean_readers(d: dict) -> dict:
    """Lo de la base sobre la primera semana: cuántos segundos lleva, quién abre los discos y qué servicios hacen lo demás."""
    from arx.modules import rawdisk
    ran, kept = d.get("week"), {k: d[k] if isinstance(d.get(k), list) else [] for k in (*READERS, "services")}
    return {"week": min(max(ran, 0), rawdisk.WEEK_S) if type(ran) is int else 0,
            "readers": sorted({n for n in kept["readers"] if isinstance(n, str) and n.startswith("/")})[:MAX_LOADERS],
            "reader_boxes": sorted({str(n)[:128] for n in kept["reader_boxes"]})[:MAX_LOADERS],
            "services": sorted({n for n in kept["services"] if isinstance(n, str) and _service(n)})[:WEEKLY["services"]]}


def _service(item: str) -> tuple[int, str] | None:
    """(el código, el ejecutable) de una entrada de «services»."""
    name, _, path = item.partition(" ")
    code = next((c for c, n in NAMES.items() if n == name), None)
    return (code, path) if code is not None and path.startswith("/") else None


def _grown(old, new, most: int) -> list[str]:
    """Lo que ya había, que no se pierde, y de lo nuevo, lo que quepa."""
    return sorted([*old, *sorted(set(new) - set(old))[:max(0, most - len(old))]])


def rules(base: dict, strict_devmem: bool | None, memory: bool = True, code: bool = True, units: bool = True,
          disks: int = 0, week: bool = False) -> dict[int, int]:
    """{código: qué se hace}. `memory` y `code`: kernel.guard y modules.guard están en «enforce». Con CONFIG_STRICT_DEVMEM,
    /dev/mem no da la memoria: a un servicio lo juzga kshield. El núcleo de volcado de un servicio lo comprueba kdumpid, y lo
    que lee del núcleo uno de sus programas de red, kshield. `units`: in_own_units(); sin ellas el gate siguiente no se
    reconocería y no podría cargar los suyos. `disks`: lo que se hace con quien abre un disco en crudo; 0 si no hay ninguno.
    `week`: es la primera semana, y a un servicio de un paquete comprobado no se le niega nada de esto: se apunta."""
    out, observes = {}, SESSIONS | (OTHERS if units else 0) | (CONTAINERS if base["boxes"] else 0)
    if memory:
        out = {KCORE: SESSIONS | OTHERS, DEVMEM: SESSIONS | OTHERS if strict_devmem is False else SESSIONS,
               HIBERNATE: 0 if base["hibernate"] != "" else SESSIONS | OTHERS | QUIET, SWAP: SESSIONS | OTHERS | TOOLS,
               **dict.fromkeys(OBSERVES, observes), BPFREAD: SESSIONS, BPFWRITE: SESSIONS | OTHERS,
               **({DISK: disks} if disks else {})}
    if code:
        out |= {MODULE: SESSIONS | TELL if base["modules"] else SESSIONS | OTHERS, KEXEC: SESSIONS | OTHERS,
                CRASH: SESSIONS | TELL}
    if week:
        out = {c: f | VOUCH if f & OTHERS and c not in (HIBERNATE, DISK) else f for c, f in out.items()}
    return out


def file_ids(paths) -> dict[str, bytes]:
    """{ruta: su clave en `coreok`} (dispositivo, inodo y generación)."""
    from arx.modules import tpmusers
    out = {}
    for p in paths:
        got, dev = tpmusers._ident(p), tpmusers.kernel_dev_of(p)
        if got is not None and dev is not None:
            out[p] = b.file_key(dev, got[0], got[1])
    return out


def grants(learned: dict | None, trusted=(), readers=(), services=()) -> dict[str, int]:
    """{ejecutable: un bit por cada código que se le deja}: los de `trusted` (los de la base que cargan programas de BPF, que
    también ponen las sondas de esos programas), los de `readers` (los que abren los discos), los de `services` (lo apuntado en la
    primera semana) y los que kshield exceptúa, con lo aprendido o aceptado. El swap y los discos, a lo que no es de serie, y lo
    apuntado, solo en un servicio."""
    from arx.modules import kshield, procid
    observes = sum(1 << code for code in OBSERVES)
    want = {p: observes for p in trusted if procid.trusted_file(p) is not None}
    for p in readers:
        if procid.trusted_file(p) is not None:
            want[p] = want.get(p, 0) | 1 << DISK + SERVICE
    for code, p in filter(None, map(_service, services)):
        if procid.trusted_file(p) is not None:
            want[p] = want.get(p, 0) | 1 << code + SERVICE
    for exempt, only in zip(kshield.exempt_sets(learned), (0, SERVICE)):
        for p, bits in exempt.items():
            got = sum(codes for bit, codes in ((kshield.X_KCORE, 1 << KCORE), (kshield.X_DEVMEM, 1 << DEVMEM),
                                               (kshield.X_SWAP, 1 << SWAP + only), (kshield.X_DISK, 1 << DISK + only),
                                               (kshield.X_BPFREAD, observes)) if bits & bit)
            if got:
                want[p] = want.get(p, 0) | got
    return want


def allowed(learned: dict | None, trusted=(), readers=(), services=()) -> dict[bytes, int]:
    """Lo de grants(), por la clave de cada fichero en `coreok`: el que tiene varias rutas, con lo de todas."""
    return _by_key(grants(learned, trusted, readers, services))


def _by_key(want: dict[str, int]) -> dict[bytes, int]:
    out: dict[bytes, int] = {}
    for p, key in file_ids(want).items():
        out[key] = out.get(key, 0) | want[p]
    return out


def lets(bits: int, code: int, session: bool) -> bool:
    """¿Le dejan esos bits de `coreok` hacer eso, desde una sesión o desde un servicio?"""
    return bool(bits & (1 << code) or not session and bits & 1 << code + SERVICE)


def signature(paths) -> tuple:
    """Cambia en cuanto uno de esos ficheros es otro (la actualización de su paquete)."""
    from arx.modules import statsig
    return tuple(statsig.settling_at(p) for p in paths)


def swap_ids() -> set[int]:
    """Los dispositivos en uso como swap y aquel del que se reanuda, si es un swap (sin desplazamiento: con él, lo que hay
    en ese dispositivo es un sistema de ficheros)."""
    from arx.modules import kguard, kshield
    out, (dev, in_file) = set(kshield.swap_devices()), resumes_from()
    return out if dev is None or in_file else out | {kguard.kernel_dev(*dev)}


def resumes_from() -> tuple[tuple[int, int] | None, bool]:
    """(el dispositivo del que se reanuda este servidor tras hibernar, ¿está la imagen en un fichero de su sistema?)."""
    from arx.modules import rawdisk
    dev = rawdisk._pair(_text(RESUME))
    return dev if dev and dev[0] else None, (_text(RESUME_OFFSET).strip() or "0") != "0"


def uprobe_pmu() -> int:
    """El número que el núcleo le dio en este arranque a la PMU de uprobes; 0 si no la tiene."""
    kind = _text(UPROBE_PMU).strip()
    return int(kind) if kind.isdigit() and int(kind) > LAST_FIXED_PMU else 0


# ── el del gate ──────────────────────────────────────────────────────────────
class CoreGuard:
    """Lo que el gate les dice a esos programas, y la base de este servidor."""

    def __init__(self):
        self.told: bool | None = None           # lo que dijo el guardián: ¿ha hibernado?
        self.at: float | None = None
        self.window = False
        self.base: dict | None = None           # la que está en vigor (la guardada o, sin ella, lo de ahora)
        # hasta cuándo dura la ventana de toda la autoprotección y la de módulos (en ns del reloj del núcleo), y de quién es esta
        self.until, self.whose = (0, 0), NOBODY
        self.sec = None                         # el conjunto cuyos mapas se leyeron
        self.have: dict[str, dict[bytes, bytes]] = {}
        self._want: dict | None = None
        self.units = True                       # in_own_units()
        self.nodes: dict[int, int] = {}         # los dispositivos de swap y los discos: lo que va en `swaps`
        self.strict = False                     # hay ficheros en custodia: tampoco en la primera semana pasa nada de esto
        self.seen: tuple = (None, 0.0)          # (cómo estaban los discos cuando se miraron, cuándo)
        self.ran, self.counted = 0.0, None      # los segundos de la semana aún sin guardar, y hasta cuándo se contó
        self.new: dict[str, set[str]] = {k: set() for k in WEEKLY}      # lo apuntado en ella, aún sin guardar
        self.files: tuple[tuple, tuple] = ((), ())      # (los ejecutables que van en `coreok`, su firma cuando se leyeron)
        # lo de corevouch: {clave de `coreok`: sus bits} de lo comprobado, y lo que va en `corepid`. None: aún no lo ha dicho, y
        # se queda lo que lleven los mapas (el gate acaba de volver)
        self.vouched: dict[bytes, int] | None = None
        self.pids: dict[bytes, bytes] | None = None
        self.bits: dict[str, int] = {}          # {ejecutable: sus bits} de lo que decide grants()
        self.carried: dict[bytes, int] = {}     # {clave: sus bits} de los que cambia un paquete comprobado al instalarse
        self.over = 0                           # cuántos de los comprobados no cupieron en la lista de corevouch
        self.cut = 0                            # cuántos ejecutables no cupieron en `coreok`
        self.lock = threading.RLock()           # los mapas los escriben dos hilos del gate

    def due(self, now: float, window: bool) -> bool:
        return self.at is None or window != self.window or now - self.at >= LOOK_S or \
            self.told is not None and self.base is not None and self.base["hibernate"] is None or \
            self._want is not None and self._want["swaps"] != self._nodes()

    def stale(self) -> bool:
        """¿Es ya otro alguno de los ejecutables que van en `coreok`? Lo dice en la vuelta siguiente a la actualización de su
        paquete, y basta con prepare()."""
        return signature(self.files[0]) != self.files[1]

    def look(self, had: dict | None, now: float, window: bool, trusted: bool, wish: bool = False,
             skip=()) -> tuple[dict | None, dict]:
        """(la base que hay que guardar, lo que entra ahora en ella). `trusted`: ¿está comprobado el estado guardado del gate?
        Mientras no lo esté no se guarda nada: vale lo que este gate vio al empezar. `wish`: lo contestado en setup. Los
        módulos nuevos, y quien carga programas de BPF, entran con una ventana abierta o que se acaba de cerrar; hibernar,
        por hibernation(). `skip`: los procesos de Arx."""
        learning = window or self.window
        self.at, self.window = now, window
        how = "accepted" if wish else None if self.told is None else "used" if self.told else ""
        if had is None and (trusted or self.base is None):
            self.base = {**self._in_use(skip), "hibernate": how, "at": int(time.time()), **_clean_readers({})}
            return (self.base, {k: self.base[k] for k in (*LISTS, "hibernate") if self.base[k]}) if trusted else (None, {})
        was, added = had if had is not None else self.base, {}
        if learning:
            grown = {k: _grown(was[k], used, LISTS[k]) for k, used in self._in_use(skip).items()}
            added = {k: new for k, now_in in grown.items() if (new := [n for n in now_in if n not in was[k]])}
        if was["hibernate"] is None and how is not None:
            added["hibernate"] = how
        self.base = was
        if added:
            self.base = {**was, **{k: sorted([*was[k], *added.get(k, ())]) for k in LISTS},
                         "hibernate": added.get("hibernate", was["hibernate"]), "at": int(time.time())}
        return (self.base, {k: v for k, v in added.items() if v}) if had is not None else (None, {})

    @staticmethod
    def _in_use(skip) -> dict[str, list[str]]:
        exes, boxes = loaders(skip=skip)
        return {"modules": foreign_modules(), "loaders": exes, "boxes": boxes}

    def disks(self, now: float, places, zfs=()) -> None:
        """Mira cuáles son los discos de rawdisk: si cambiaron los del servidor, y cada LOOK_S. `places`: los directorios de Arx
        cuyo contenido no está sellado."""
        from arx.modules import rawdisk
        resume, in_file = resumes_from()
        at = (tuple(places), tuple(zfs), rawdisk.Disks().names(), rawdisk.swaps(), resume, in_file)
        if at != self.seen[0] or now - self.seen[1] >= LOOK_S:
            self.nodes = rawdisk.nodes(places, swap_ids(), resume if in_file else None, zfs)
            self.seen = at, now

    def _nodes(self) -> dict[bytes, bytes]:
        return {struct.pack("<I", d): struct.pack("<I", code) for d, code in self.nodes.items()}

    def left(self) -> int:
        """Los segundos que le quedan a la semana en la que se apunta lo que hacen los servicios de este servidor."""
        from arx.modules import rawdisk
        return rawdisk.WEEK_S if self.base is None else max(0, math.ceil(rawdisk.WEEK_S - self.base["week"] - self.ran))

    def lenient(self) -> int:
        """Los que le quedan de dejar pasar lo que solo se apunta: ninguno con ficheros en custodia (`strict`)."""
        return 0 if self.strict else self.left()

    def opened(self) -> bool:
        """¿Hay una ventana abierta, o la había en la vuelta anterior?"""
        return self.window or any(until > time.monotonic_ns() - b.timens_monotonic_offset_ns() for until in self.until)

    def met(self, exe: str | None, box: str | None) -> bool:
        """Un servicio que abrió un disco en esa semana, o con una ventana: ¿es de los que se apuntan?"""
        from arx.modules import rawdisk
        kind, name = ("reader_boxes", box if box != "?" else None) if box else ("readers", exe)
        if name is None or not (self.lenient() or self.opened()) or kind == "readers" and not rawdisk.usual(name):
            return False
        self.new[kind].add(name)
        return True

    def serves(self, code: int, exe: str | None) -> bool:
        """Un servicio que hizo en esa semana algo de lo demás: ¿es de un paquete comprobado? Se apunta, y de un módulo, cuál es."""
        from arx.modules import rawdisk
        if exe is None or code not in NAMES or not self.lenient() or not rawdisk.usual(exe):
            return False
        if code == MODULE:
            self.built()
        else:
            self.new["services"].add(f"{NAMES[code]} {exe}")
        return True

    def built(self) -> None:
        """Se cargó un módulo hecho aquí (un servicio de un paquete en la primera semana, o el guion de un paquete al instalarse)."""
        self.new["modules"].update(foreign_modules())

    def expected(self) -> bool:
        """¿Son los módulos sin firma que hay ahora de los que este servidor ya usaba?"""
        return self.base is not None and set(foreign_modules()) <= {*self.base["modules"], *self.new["modules"]}

    def week(self, had: dict | None, now: float, trusted: bool) -> tuple[dict | None, dict]:
        """(la base que hay que guardar, lo que entra en ella): lo apuntado y lo que lleva la semana, que cuenta mientras el
        servidor corre con estas reglas puestas. `had` y `trusted`: como en look()."""
        from arx.modules import rawdisk
        if self.counted is not None and self.flags() and self.left():
            self.ran += now - self.counted
        self.counted = now
        if had is None or self.base is None or not trusted:
            return None, {}
        grown = {k: _grown(had.get(k, ()), self.new[k], most) for k, most in WEEKLY.items()}
        added = {k: got for k, all_ in grown.items() if (got := [n for n in all_ if n not in had.get(k, ())])}
        ran = min(rawdisk.WEEK_S, had["week"] + int(self.ran))
        if not added and (ran == had["week"] or self.ran < KEEP_WEEK_S and self.left()):
            return None, {}
        return {**had, **grown, "week": ran}, added

    def kept(self, base: dict) -> None:
        """Ya está guardada la que dio week()."""
        self.base, self.ran = base, 0.0
        for k in WEEKLY:                        # lo que otro hilo apuntó mientras se guardaba, en la vuelta siguiente
            self.new[k] -= set(base.get(k) or ())
        self.at = None                          # y en los mapas, en esta misma vuelta

    def hibernates(self) -> bool:
        """¿Puede hibernar este servidor sin ventana? Mientras no se sepa, sí."""
        return self.base is None or self.base["hibernate"] != ""

    def prepare(self, learned: dict | None, memory: bool = True, code: bool = True) -> None:
        """Lo que va en los mapas con la base en vigor."""
        if self.base is None:
            return
        from arx.modules import kshield
        self.units = in_own_units()
        base = self.base
        of = (learned, base["loaders"], base["readers"], base.get("services") or ())
        # también los que ahora no están, o que un paquete tiene a medio poner
        named = (*base["loaders"], *base["readers"], *(p for _c, p in filter(None, map(_service, of[3]))))
        want = grants(*of)
        paths = tuple(dict.fromkeys((*want, *named)))
        self.files, self.bits = (paths, signature(paths)), {os.path.realpath(p): v for p, v in want.items()}
        asked = rules(base, kshield.strict_devmem(), memory, code, self.units, self._disk_rule(), self.lenient() > 0)
        self._want = {"coreok": _by_key(want), "swaps": self._nodes(),
                      "core": {struct.pack("<I", c): (f, uprobe_pmu() if c == PROBE else 0) for c, f in asked.items()}}

    def _disk_rule(self) -> int:
        if DISK not in self.nodes.values():
            return 0
        return SESSIONS | OTHERS | TOOLS | (LEARN if self.lenient() else 0) | (CONTAINERS if self.base["reader_boxes"] else 0)

    def open(self, whole_ns: int = 0, mine_ns: int = 0, session=None) -> None:
        """Hasta cuándo dura cada ventana, en CLOCK_MONOTONIC de este proceso (0: no hay): la de toda la autoprotección, y la de
        módulos, que es de `session` ((loginuid, sesión de auditoría); None: no se abrió desde ninguna)."""
        new = tuple(max(0, ns - b.timens_monotonic_offset_ns()) if ns > 0 else 0 for ns in (whole_ns, mine_ns))
        # el plazo se calcula de nuevo en cada vuelta: el mismo, con unos milisegundos de más o de menos, no se escribe otra vez
        self.until = tuple(was if at and was and abs(at - was) <= SLACK_NS else at for at, was in zip(new, self.until))
        self.whose = int(session[0]) | int(session[1]) << 32 if session and not {None, NOBODY} & set(session) else NOBODY

    def _values(self) -> dict[str, dict[bytes, bytes]]:
        """Lo que tienen que llevar los mapas. Sin nada decidido aún (un gate que acaba de volver), lo que ya llevan, con la
        ventana de ahora."""
        word = struct.Struct("<I")
        there = {k: word.unpack(v)[0] for k, v in self.have["coreok"].items()}
        want = self._want or {"coreok": there, "swaps": dict(self.have["swaps"]),
                              "core": {k: RULE.unpack(v)[:2] for k, v in self.have["core"].items()}}
        ok = dict(want["coreok"])
        for k, bits in ({k: v & VOUCHED for k, v in there.items() if v & VOUCHED} if self.vouched is None
                        else self.vouched).items():
            ok[k] = ok.get(k, 0) | bits
        for k, bits in self.carried.items():
            ok[k] = ok.get(k, 0) | bits
        self.cut = self.over + max(0, len(ok) - MAX_OK)     # caben primero los de grants()
        return {"coreok": {k: word.pack(v) for k, v in list(ok.items())[:MAX_OK]}, "swaps": want["swaps"],
                "corepid": dict(self.have["corepid"] if self.pids is None else self.pids),
                "core": {k: RULE.pack(*rule, *self.until, self.whose) for k, rule in want["core"].items()}}

    def apply(self, sec) -> bool:
        """Lo escribe en los mapas de ese conjunto. Los ejecutables que pasan van antes que lo que se niega."""
        with self.lock:
            return self._apply(sec)

    def _apply(self, sec) -> bool:
        if sec is None or _without_maps(getattr(sec, "fds", None) or {}):
            self.sec = None
            return False
        try:
            if self.sec is not sec:
                self.have = {name: b.map_items(sec.fds[name], *b.SEC_MAP_SPECS[name][:3]) for name in MAPS}
                self.sec = sec
            want = self._values()
            for name in ("corepid", "coreok", "swaps", "core"):
                have, new = self.have[name], want[name]
                for k in [k for k in have if k not in new]:
                    b.map_delete(sec.fds[name], k)
                    del have[k]
                for k, v in new.items():
                    if have.get(k) != v:
                        b.map_update(sec.fds[name], k, v)
                        have[k] = v
        except OSError as e:
            vitals.swallowed("coreguard.CoreGuard.apply", e)
            self.sec = None                     # la vuelta siguiente lee otra vez lo que hay
            return False
        return True

    def flags(self) -> dict[int, int]:
        """{código: qué se hace} de lo que está escrito."""
        if self.sec is None:
            return {}
        return {struct.unpack("<I", k)[0]: RULE.unpack(v)[0] for k, v in self.have["core"].items()}

    def tells(self, e: dict) -> bool:
        """Una lectura del swap que kshield apuntó y dejó pasar: sin una ventana que le valga, o la negó el programa de aquí, que
        ya lo dice, o es una de las herramientas de discos del sistema."""
        if e.get("hook") != "swapread" or e.get("denied") or not self.flags().get(SWAP):
            return False
        whole, mine = (until > time.monotonic_ns() - b.timens_monotonic_offset_ns() for until in self.until)
        return not whole and (not mine or e.get("loginuid") not in (None, self.whose & NOBODY))

    def usual(self, box: str | None, code: int = TRACE) -> bool:
        """¿Es la imagen de un contenedor que ya cargaba esos programas en este servidor o, con DISK, que ya abría los discos?"""
        return box is not None and self.base is not None and box in self.base["reader_boxes" if code == DISK else "boxes"]

    def tells_disk(self, a: dict) -> bool:
        """¿Se dice que alguien abrió un disco? No, si es de los que se apuntan, ni si pasó por una ventana. Le pone a `a` lo que se
        sabe de quién fue y, en la primera semana, cuánto le queda."""
        a.update(asker(a))
        told = int(a["target"]) & WIDE
        if told and not a["session"] and a["sender"] != 1 and \
                (self.usual(a.get("box"), DISK) or self.met(a["exe"], a.get("box"))):
            return False
        if told and (self.opened() or not self.flags().get(DISK, LEARN) & LEARN):
            return False
        if self.lenient():
            a["left"] = self.left()
        return True

    def goes(self, a: dict) -> bool:
        """Lo demás que se dejó pasar por ser la primera semana de un servicio: ¿se queda apuntado? Lo que no (el guion de un
        paquete: su ejecutable es el intérprete) se dice, con lo que le queda."""
        code = code_of(int(a["target"]))
        if a.get("session") or a.get("box") or not self.flags().get(code, 0) & VOUCH:
            return False
        if self.serves(code, a.get("exe")):
            return True
        a["left"] = self.left()
        return False

    def missing(self) -> list[str]:
        """Los ganchos de este módulo que el conjunto no lleva."""
        return [hook for hook in HOOKS if self.sec is not None and self.sec.fds.get(f"l_{hook}") is None]

    def status(self) -> dict:
        return {"on": self.sec is not None, "rules": {NAMES[c]: f for c, f in sorted(self.flags().items()) if c in NAMES},
                "missing": self.missing(), "base": self.base, "units": self.units, "left": self.left(), "cut": self.cut,
                "ask": can_hibernate() and laptop() and not self.hibernates()}


# ── lo que ve la persona ─────────────────────────────────────────────────────
def _asked(code: int) -> tuple[str, str]:
    """(qué se pidió, cómo hacerlo)."""
    window = tr("if it was you: sudo arx protect modules unlock --minutes 10, and do it again")
    return {
        KCORE: (tr("read the kernel's memory (/proc/kcore)"), window),
        DEVMEM: (tr("open the physical memory (/dev/mem or /dev/port)"), window),
        SWAP: (tr("read the swap"), tr("the swap holds parts of the memory of every process. A backup leaves the swap file out; "
                                       "if it was you: sudo arx protect modules unlock --minutes 10, and do it again")),
        MODULE: (tr("load a kernel module without a signature this kernel accepts"),
                 tr("if this server needs it (a driver built here): sudo arx protect modules unlock --minutes 10, load it, and "
                    "Arx keeps such modules for this server")),
        KEXEC: (tr("prepare another kernel with kexec"), window),
        CRASH: (tr("load a crash kernel (kdump)"), window),
        TRACE: (tr("load a BPF program that can read the kernel's memory"), window),
        PROBE: (tr("set a probe (kprobe or uprobe), which can read the memory of what it stops in"), window),
        DISK: (tr("open a whole disk in raw"), window),
        BPFREAD: (tr("load a BPF program that reads the kernel's memory"), window),
        BPFWRITE: (tr("load a BPF program that writes in the memory of other processes"), window)}.get(code, ("?", window))


KINDS = {MODULE: "kernel_code_denied", KEXEC: "kernel_code_denied", CRASH: "kernel_code_denied", TRACE: "bpf_load",
         DISK: "disk_read"}


def _only_asks(e: dict) -> str | None:
    """Por qué es normal que una sesión lo intente, si lo es: el bpftool del paquete, para poner nombres, y el gestor de la
    sesión de una cuenta, que al arrancar pregunta al núcleo qué clases de programa hay."""
    from arx.modules import modguard, procid
    exe = str(e.get("exe") or "")
    if os.path.basename(exe) == "bpftool" and procid.package_state(exe) not in ("modified", "foreign"):
        return tr("bpftool loads it to name the process that holds each program; what it lists does not depend on it")
    if exe in modguard.SESSION_MANAGERS and modguard.manager_intact(exe):
        return tr("the session manager asks which classes of program this kernel has; it works the same without them")
    return None


def _outsider(e: dict) -> bool:
    """¿Lo pidió la sesión de una cuenta que no administra este servidor (comprobado)?"""
    from arx.modules import privwatch
    return bool(e.get("session")) and privwatch._is_admin(e.get("loginuid")) is False


def _observes_finding(e: dict, out: dict, who: dict, name: str) -> dict:
    """Una carga de un programa de BPF o una sonda: negada, o la de un contenedor, que pasó."""
    from arx.modules import kshield, modguard
    told, box = int(e.get("target") or 0) & WIDE, e.get("box")
    out = {**out, "target": {**out["target"], **({"container": box} if box else {})}}
    window = tr("If this server needs it: sudo arx protect modules unlock --minutes 10, start it, and Arx keeps it for this "
                "server")
    if told:
        return {**out, "sev": "med", "fp_key": f"coreguard|{name}|told|{box or e.get('exe')}",
                "detail": tr("{comm} (pid {pid}, uid {uid}), in {place}, asked the kernel to {what} ({n} time(s))",
                             place=tr("the container {name}", name=box) if box else tr("another root directory"),
                             comm=who["comm"], pid=who["pid"], uid=who["uid"], what=who["what"], n=who["n"]),
                "why": tr("other containers of this server already did when self-protection was turned on, so it was let through; "
                          "this one is new")}
    detail = tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                comm=who["comm"], pid=who["pid"], uid=who["uid"], what=who["what"], n=who["n"])
    if e.get("session"):
        usual = _only_asks(e) if name == NAMES[TRACE] and not _outsider(e) else None
        return {**out, "sev": "info" if usual else "med", "detail": detail, "why": usual or modguard.kmem_why()}
    if box:
        return {**out, "sev": "high", "fp_key": f"coreguard|{name}|{box}", "why": window,
                "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}), in the container {name}, when it tried to {what} "
                             "({n} time(s))", name=box, comm=who["comm"], pid=who["pid"], uid=who["uid"], what=who["what"],
                             n=who["n"])}
    item = {}
    if e.get("session") is False:
        from arx.modules import snapwrote
        seller = snapwrote.program(str(e.get("exe") or ""))
        item = {"set": "unit_images", "item": seller.item} if seller else \
            kshield._exempt_item(e, "service", kshield.X_BPFREAD)
    # la ventana solo vale para la sesión que la abre: a un servicio se le acepta
    return {**out, **item, "sev": "high", "detail": detail,
            "why": tr("if this server needs it: sudo arx accept <id>") if item else window}


def _disk_finding(e: dict, out: dict, who: dict) -> dict:
    """Alguien abrió un disco en crudo: negado o, en la primera semana, dicho."""
    from arx.modules import kshield
    told, box, session = int(e.get("target") or 0) & WIDE, e.get("box"), e.get("session")
    days = -(-int(e.get("left") or 0) // 86400)
    gives = tr("a disk opened in raw gives every file in it, and what the swap keeps, to whoever reads it")
    if session:
        how = tr("if it was you: sudo arx protect modules unlock --minutes 10, and do it again; if it is a scheduled job, make "
                 "it a systemd timer and accept its program with sudo arx accept <id>")
    elif box:
        how = tr("if this server needs it: sudo arx protect modules unlock --minutes 10, and start it")
    else:
        how = tr("if this server needs it: sudo arx accept <id>")
    after = tr("Arx lets it through in its first week here ({n} day(s) left); after that, the kernel refuses it", n=days)
    where = tr(", in the container {name}", name=box) if box and box != "?" else tr(", in a container") if box else ""
    text = tr("{comm} (pid {pid}, uid {uid}){where} opened a whole disk in raw ({n} time(s))", where=where, comm=who["comm"],
              pid=who["pid"], uid=who["uid"], n=who["n"]) if told else \
        tr("the kernel stopped {comm} (pid {pid}, uid {uid}){where} when it tried to {what} ({n} time(s))", where=where,
           comm=who["comm"], pid=who["pid"], uid=who["uid"], what=who["what"], n=who["n"])
    item = kshield._exempt_item(e, "service", kshield.X_DISK) if session is False and not box else {}
    return {**out, **item, "target": {**out["target"], **({"container": box} if box else {})}, "detail": text,
            "sev": "med" if told or session else "high", "why": "; ".join([gives, *([after] if told and days else []), how]),
            "fp_key": f"coreguard|disk|{'told' if told else 'denied'}|{box or e.get('exe') or who['comm']}"}


def denied_finding(e: dict) -> dict:
    """El hallazgo de un intento con CORE_MARK (`self_denied`): lo que se negó (crítico si lo pidió una cuenta que no
    administra) o, con WIDE, lo que se dejó pasar. Si lo pidió el PID 1, para qué unidad."""
    from arx.modules import heldfds
    out = _finding(e)
    if (units := heldfds.units_text(e)):
        out["why"] = f"{units}; {out['why']}"
    if _outsider(e) and (not int(e.get("target") or 0) & WIDE or code_of(int(e.get("target") or 0)) == DISK):
        out.update(sev="crit", target={**out["target"], "session": "nonadmin", "loginuid": e["loginuid"]})
    return out


def _exempt(code: int) -> int:
    """Con qué bit de kshield se acepta para un servicio lo de ese código; 0 si no hay ninguno."""
    from arx.modules import kshield
    return {KCORE: kshield.X_KCORE, DEVMEM: kshield.X_DEVMEM, SWAP: kshield.X_SWAP, DISK: kshield.X_DISK,
            **dict.fromkeys(OBSERVES, kshield.X_BPFREAD)}.get(code, 0)


def _first_week(e: dict, out: dict, who: dict, code: int) -> dict:
    """El programa de un servicio, cuyo guion es de un paquete comprobado, que en la primera semana hizo algo de lo que después
    se niega."""
    from arx.modules import kshield
    item = kshield._exempt_item(e, "service", _exempt(code))
    return {**out, **item, "sev": "med", "fp_key": f"coreguard|{NAMES.get(code, code)}|week|{e.get('exe') or who['comm']}",
            "detail": tr("{comm} (pid {pid}, uid {uid}) asked the kernel to {what} ({n} time(s))", comm=who["comm"],
                         pid=who["pid"], uid=who["uid"], what=who["what"], n=who["n"]),
            "why": "; ".join([
                tr("Arx lets it through in its first week here ({n} day(s) left); after that, the kernel refuses it",
                   n=-(-int(e["left"]) // 86400)),
                tr("if this server needs it: sudo arx accept <id>") if item else
                tr("if this server needs it: sudo arx protect modules unlock --minutes 10, and start it")])}


def _refused(e: dict, code: int) -> list[str]:
    """Qué hacer con lo negado, cuando el gate sabe algo más de quien lo pidió."""
    if e.get("unsigned"):
        return [tr("it was started while installing a package that no repository of this server has signed; if you trust it: "
                   "sudo arx protect modules unlock --minutes 10, and install it again")]
    if e.get("checked"):
        return [tr("its program comes from a package that Arx has now checked: the next time, it goes through and Arx keeps it "
                   "for this server")]
    return []


def installed_finding(e: dict) -> dict:
    """El hallazgo de `self_host_tx`: lo que se dejó pasar a un gestor de paquetes mientras instalaba, una vez por instalación."""
    done = [d for d in e.get("done") or () if isinstance(d, (list, tuple)) and len(d) == 3]
    code_of_name = {n: c for c, n in NAMES.items()}
    what = "; ".join(sorted({f"{os.path.basename(str(exe or '?'))}: {_asked(code_of_name[n])[0]}" for n, exe, _k in done
                             if n in code_of_name})[:12])
    manager, packages = str(e.get("manager") or "?"), [str(p) for p in e.get("packages") or ()]
    # lo que hizo un intérprete, o un ejecutable que no es de un paquete: el guion lo lanzó, y no se sabe qué más es
    others = sorted({str(exe) for _n, exe, good in done if exe and good is False})
    why = tr("Arx checked those packages against the signature of their repository, so what they did while being installed was "
             "let through; each step is in the log")
    if others:
        why += ". " + tr("part of it was done by programs that are an interpreter or belong to no package: {names}. If you do not "
                         "know why, look at what those packages run when they are installed", names=", ".join(others[:8]))
    return {"kind": "kernel_code_load", "sev": "med" if others else "info", "target": {"pid": e.get("pid"), "comm": manager},
            "fp_key": f"coreguard|installed|{manager}|{','.join(packages[:8])}",
            "detail": tr("{manager}, installing {packages}, asked the kernel for this: {what}", manager=manager, what=what,
                         packages=", ".join(packages[:8]) + (f" +{len(packages) - 8}" if len(packages) > 8 else "")
                         if packages else tr("packages of this server's repositories")),
            "why": why}


def _finding(e: dict) -> dict:
    from arx.modules import kshield
    at = int(e.get("target") or 0)
    code, exe = code_of(at), e.get("exe")
    what, how = _asked(code)
    who = {"comm": e.get("comm") or "?", "pid": e.get("sender"), "uid": "?" if e.get("uid") is None else e["uid"],
           "what": what, "n": e.get("n")}
    out = {"target": {"pid": e.get("sender"), "exe": exe, "comm": e.get("comm"), "uid": e.get("uid")},
           "fp_key": f"coreguard|{NAMES.get(code, code)}|{exe}"}
    if at & WIDE and code != DISK and e.get("left") and not e.get("box") and not e.get("session"):
        return _first_week(e, {**out, "kind": KINDS.get(code, "memory_access")}, who, code)
    if not at & WIDE and (known_why := _refused(e, code)):
        got = _finding({k: v for k, v in e.items() if k not in ("unsigned", "checked")})
        return {**{k: v for k, v in got.items() if k not in ("set", "item")}, "why": "; ".join(known_why)}
    if code in OBSERVES:
        return _observes_finding(e, {**out, "kind": KINDS.get(code, "memory_access")}, who, NAMES[code])
    if code == DISK:
        return _disk_finding(e, {**out, "kind": KINDS[code]}, who)
    if at & WIDE:
        return {**out, "kind": "kernel_code_load", "sev": "info", "fp_key": out["fp_key"] + "|told",
                "detail": tr("{comm} (pid {pid}, uid {uid}) asked the kernel to {what} ({n} time(s))",
                             comm=who["comm"], pid=who["pid"], uid=who["uid"], what=what, n=who["n"]),
                "why": tr("it happened while Arx's gate was restarting, so nothing else looked at it")}
    item = kshield._exempt_item(e, "service", kshield.X_SWAP) if code == SWAP and e.get("session") is False else {}
    return {**out, **item, "kind": KINDS.get(code, "memory_access"), "sev": "med" if code == SWAP else "high",
            "fp_key": out["fp_key"],
            "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                         comm=who["comm"], pid=who["pid"], uid=who["uid"], what=what, n=who["n"]),
            "why": how}


def hibernation(base: dict | None, allow: bool) -> dict | None:
    """La base, con lo que decide una cuenta sobre hibernar sin ventana. None si aún no hay ninguna guardada."""
    return {**base, "hibernate": "accepted" if allow else "", "at": int(time.time())} if base is not None else None


def _uses(base: dict) -> list[str]:
    out = []
    if base.get("modules"):
        out.append(tr("modules without a signature this kernel accepts ({names})", names=", ".join(base["modules"][:8])))
    if base.get("loaders") or base.get("boxes"):
        out.append(tr("BPF programs that can read the kernel's memory, loaded by {names}",
                      names=", ".join([os.path.basename(p) for p in (base.get("loaders") or ())[:8]]
                                      + [tr("the container {name}", name=n) for n in (base.get("boxes") or ())[:8]])))
    if base.get("readers") or base.get("reader_boxes"):
        out.append(tr("whole disks opened in raw, by {names}",
                      names=", ".join([os.path.basename(p) for p in (base.get("readers") or ())[:8]]
                                      + [tr("the container {name}", name=n) for n in (base.get("reader_boxes") or ())[:8]])))
    if (does := [s for s in map(_service, base.get("services") or ()) if s]):
        out.append(tr("what these services of its packages do: {names}", names=", ".join(
            f"{os.path.basename(p)} ({_asked(c)[0]})" for c, p in does[:8])))
    if base.get("hibernate"):
        out.append(tr("hibernation"))
    return out


def learned_finding(e: dict) -> dict:
    """El hallazgo de `self_host_core`: lo que entró en la base de este servidor."""
    added = e.get("added") or {}
    names = "; ".join(_uses(added))
    return {"kind": "self_tamper", "sev": "med" if e.get("later") or added.get("reader_boxes") else "info",
            "detail": tr("Arx lets this server keep using: {names}", names=names),
            "why": tr("it was in use while an Arx account had the window open") if e.get("later")
            else tr("it did it in the first week of self-protection; to see what Arx keeps: sudo arx protect status")
            if e.get("week", set(added) & {*READERS, "services"}) else tr("it was already in use when self-protection was turned on"),
            "fp_key": f"self_tamper|host_core|{names}"}


def problems(st: dict | None) -> list[tuple[str, str]]:
    """[(gancho, por qué)] de los de este módulo que no están puestos, según el estado del gate (`coreguard`)."""
    got = (st or {}).get("coreguard")
    if not isinstance(got, dict) or not got.get("on"):
        return []
    out = [(HOOKS[h].removeprefix("bpf_lsm_"), tr("this kernel does not take it")) for h in got.get("missing") or ()
           if h in HOOKS]
    if got.get("units") is False:
        out.append((HOOKS["trace"].removeprefix("bpf_lsm_"), tr("for services: Arx is not running in its own unit")))
    return out


def status_lines(st: dict | None) -> list[str]:
    """Para `arx protect status`."""
    got = (st or {}).get("coreguard")
    if not isinstance(got, dict):
        return []
    out = [tr("  kernel memory  reading it or the swap, kexec, modules without a valid signature, probes and BPF programs that "
              "can read it wait for a window, also while the gate restarts")] if got.get("on") and got.get("rules") else []
    disks = (got.get("rules") or {}).get(NAMES[DISK]) if got.get("on") else None
    left = -(-int(got.get("left") or 0) // 86400)
    if left and any(int(f) & VOUCH for f in (got.get("rules") or {}).values()) and got.get("on"):
        out.append(tr("  first week     Arx is learning what the services of its packages do with the kernel ({n} day(s) left)",
                      n=left))
    if got.get("cut"):
        out.append(tr("  first week     {n} program(s) of its packages did not fit in the kernel's table; the first time one of "
                      "them asks, it is refused and Arx puts it in", n=got["cut"]))
    if disks:
        out.append(tr("  whole disks    Arx is learning which services open them in raw ({n} day(s) left); after that it waits for "
                      "a window", n=left) if disks & LEARN else
                   tr("  whole disks    opening the ones with Arx's files or the swap in raw waits for a window"))
    uses = _uses(got.get("base") or {})
    if uses:
        out.append(tr("  in use here    {names}", names="; ".join(uses)))
    if got.get("ask"):
        out.append(tr("  hibernation    waits for a window; to let this computer hibernate by itself: sudo arx protect "
                      "hibernate allow"))
    return out + [tr("  kernel hook    ⚠ {hook} is not in use: {why}", hook=hook, why=why) for hook, why in problems(st)]

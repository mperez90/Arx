"""0.1.3 (M2): los poderes por unidad. Qué ejecutable de qué unidad hace cada cosa poco común, aprendido mientras madura la
base: (unidad, ejecutable, poder). Los programas son los de kshield (sus ganchos, su registro y su política); aquí están los
trozos que comparten y lo que se decide fuera del núcleo. Un poder nuevo es una línea de POWERS y su `power()` donde ocurre.

La unidad va por su NOMBRE, no por el número de su cgroup: el nombre no cambia al reiniciar el servicio ni la máquina, y lo
aprendido vale desde la primera instrucción de un servicio recién arrancado, sin esperar a que nadie resuelva su número. Es el
cgroup de segundo nivel: `x.service` bajo system.slice; las instancias de una plantilla van juntas (`system-x.slice`).

Qué se hace con cada unidad:
  · un servicio que el perfil ya terminó de observar: lo no aprendido se avisa y, con enforce y la base madura, se niega;
  · una plantilla: lo aprendido por una instancia vale para todas;
  · una unidad que Arx no conoce (nueva, de systemd-run con nombre al azar, que nace y muere en segundos): se avisa, nunca se
    niega. El nombre lo apunta el propio programa, así que se sabe aunque ya no exista;
  · un contenedor: no pasa por aquí (su programa y su unidad son nuevos en cada arranque); lo juzga lo de su imagen;
  · una sesión: tampoco; ahí decide la política por cuenta.
Un ejecutable cambiado hace menos de FRESH_S no se niega: un paquete recién actualizado tiene otra clave hasta que el gate la
vuelve a calcular."""
from __future__ import annotations

import contextlib
import os
import re
import stat
import struct

from arx import fswalk
from arx.i18n import tr
from arx.memo import Memo
from arx.modules import bpfasks, bpflsm as b, fusefence, proctrace, rareasks, statsig

VERSION = 1
SET = "unit_powers"
SCRIPTS = "unit_scripts"     # «unidad|guion»: los guiones de otra cuenta que ya se saben de cron y at
MAPS = ("powers", "unit_names", "given", "links", "exe_names", "script_runs")      # sin ellos, cada programa se ensambla sin nada de esto
MARK = "unit-powers-accepted.json"
# poder: (bit en el mapa, tipo de registro, ¿se puede negar?)
POWERS = {"execmem": (1, 16, True), "scriptw": (2, 18, True), "libw": (3, 19, True), "netfam": (4, 20, True),
          "autoload": (5, 21, True), "bpfload": (6, 22, True), proctrace.NAME: (7, 23, True)}
HOOKS_OF = {"execmem": ("mmapx", "mprot", "heapx"), "libw": ("mmapx",), "scriptw": ("memopen", "mmapx"), **rareasks.HOOKS_OF,
            "bpfload": ("bpfask", "memdev", "bpfprog"), proctrace.NAME: (proctrace.HOOK,)}
ASKS = (*rareasks.VALUED, bpfasks.NAME)      # los que se aprenden por lo que se pide y no por el programa que lo pide
SLOW = (*ASKS, proctrace.NAME)               # los que se miran dos semanas (rareasks.DAYS), y no una
ASK_HOOKS = (*rareasks.HOOKS, "bpfprog")
HOOKS = ("mmapx", "memopen", "mprot", "heapx", proctrace.HOOK, *ASK_HOOKS)      # los programas de kshield donde ocurre alguno
NAME = 64                    # lo que cabe del nombre de la unidad en la clave (con su cero)
KEY = NAME + 8 + 24          # nombre | poder u64 | clave del ejecutable (kshield.exe_key)
MAX = 2048
UNITS_MAX = 512              # cgroup → nombre, de lo último apuntado
FRESH_S = 600
LEARN_DAYS = 7
ARGS_LEN, FNAME, FNAME_LEN, OWNER = 264, 264, 256, 520     # el hueco de trabajo por CPU: argumentos | nombre | de quién es
EXE_AT, EXE_DEPTH, EXE_PART, EXE_MAX = 616, 10, 48, 512     # la ruta de un ejecutable, de su nombre hacia arriba: niveles | octetos de cada uno
EXE_VALUE = 16 + EXE_DEPTH * EXE_PART      # s_dev u32, ctime nsec u32, ctime sec u64 (como en su clave) | los nombres
SCRATCH_LEN = EXE_AT + EXE_VALUE
FAM, LEN, TRUNC, INODE, START, RES, HELD = 560, 568, 576, 584, 592, 600, 608     # la familia del intérprete (por 128) | cuánto se leyó de su línea |
# ¿cortada? | inodo | dónde empieza el guion | en qué acabó una función | el fichero con nombre que ya estaba abierto
LOOP = ((528, 0), (536, 3), (544, 4), (552, 7))     # dónde guarda `_command_line` lo que lleva de una vuelta a otra (y su registro)
HELPER_READ_KERNEL_STR, HELPER_READ_USER = 115, 112
OFFSETS = ("cgroups", "dfl_cgrp", "cg_level", "cg_self", "css_parent", "cg_kn", "kn_name", "thread_pid", "pid_level")
SCRIPT_EXT3 = (".py", ".sh", ".pl", ".pm", ".rb", ".js")
SCRIPT_EXT4 = (".pyc", ".php", ".cjs", ".mjs", ".lua", ".tcl")
AWK_EXT = ".awk"            # a awk se le dan datos con cualquier otra


def offsets(btf) -> dict:
    m = btf.member
    return {"cgroups": m("task_struct", "cgroups"), "dfl_cgrp": m("css_set", "dfl_cgrp"),
            "cg_level": m("cgroup", "level"), "cg_self": m("cgroup", "self"),
            "cg_ancestors": m("cgroup", "ancestors"), "css_parent": m("cgroup_subsys_state", "parent"),
            "cg_kn": m("cgroup", "kn"), "kn_name": m("kernfs_node", "name"),
            "task_files": m("task_struct", "files"), "files_fdt": m("files_struct", "fdt"), "fdt_fd": m("fdtable", "fd"),
            "fdt_max": m("fdtable", "max_fds"), "fdt_cloexec": m("fdtable", "close_on_exec"), "fdt_open": m("fdtable", "open_fds"),
            "task_nameidata": m("task_struct", "nameidata"), "nd_name": m("nameidata", "name"), "filename_name": m("filename", "name"),
            "arg_start": m("mm_struct", "arg_start"), "arg_end": m("mm_struct", "arg_end"),
            "vma_anon": m("vm_area_struct", "anon_vma"), "personality": m("task_struct", "personality")}


def ready(off: dict, fds: dict) -> bool:
    return "powers" in fds and "unit_names" in fds and "exempt" in fds and all(off.get(f) is not None for f in OFFSETS)


def _shl(dst: int, imm: int) -> bytes:
    return b.insn(0x67, dst, 0, 0, imm)


# ── los trozos de programa ───────────────────────────────────────────────────
def _ks():
    from arx.modules import kshield
    return kshield


def cgroup2(off: dict, no: str, tag: str, task: list | None = None) -> list:
    """r9 = el cgroup de segundo nivel de quien llama, o de la tarea que `task` deja en r3. Sin él (init, un cgroup de primer nivel,
    sin jerarquía unificada), a `no`. Usa r0-r3 y r9, y [SC]."""
    ks = _ks()
    sc = ks.SC
    out = [*(task or [b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no), b.mov_reg(3, 0)]), b.add_imm(3, off["cgroups"]),
           *ks._probe(sc, 8, 3), ("jne_imm", 0, 0, no), b.ldx_dw(3, 10, sc), ("jeq_imm", 3, 0, no),
           b.add_imm(3, off["dfl_cgrp"]), *ks._probe(sc, 8, 3), ("jne_imm", 0, 0, no),
           b.ldx_dw(9, 10, sc), ("jeq_imm", 9, 0, no),
           b.mov_reg(3, 9), b.add_imm(3, off["cg_level"]), b.st_dw(10, sc, 0), *ks._probe(sc, 4, 3),
           b.ldx_w(1, 10, sc), ("jeq_imm", 1, 0, no), ("jeq_imm", 1, 1, no), ("jeq_imm", 1, 2, f"{tag}_l2")]
    if off.get("cg_ancestors") is not None:                                 # 6.1+: cada cgroup guarda a los suyos
        out += [b.mov_reg(3, 9), b.add_imm(3, off["cg_ancestors"] + 16), *ks._probe(sc, 8, 3), ("jne_imm", 0, 0, no),
                b.ldx_dw(9, 10, sc), ("jeq_imm", 9, 0, no)]
    else:
        for _ in range(10):
            out += [b.mov_reg(3, 9), b.add_imm(3, off["cg_self"] + off["css_parent"]), *ks._probe(sc, 8, 3),
                    ("jne_imm", 0, 0, no), b.ldx_dw(9, 10, sc), ("jeq_imm", 9, 0, no), b.add_imm(9, -off["cg_self"]),
                    b.mov_reg(3, 9), b.add_imm(3, off["cg_level"]), b.st_dw(10, sc, 0), *ks._probe(sc, 4, 3),
                    b.ldx_w(1, 10, sc), ("jeq_imm", 1, 2, f"{tag}_l2")]
        out += [("ja", no)]
    return out + [f"{tag}_l2"]


def unit_name(off: dict, no: str, tag: str) -> list:
    """[HB, HB+64) = el nombre del cgroup de segundo nivel de quien llama (cgroup2, que queda en r9), con ceros detrás. Sin él, a
    `no`. Usa r0-r3 y r9."""
    ks = _ks()
    sc = ks.SC
    return [*(b.st_dw(10, ks.HB + i, 0) for i in range(0, NAME, 8)), *cgroup2(off, no, tag),
            b.mov_reg(3, 9), b.add_imm(3, off["cg_kn"]), *ks._probe(sc, 8, 3), ("jne_imm", 0, 0, no),
            b.ldx_dw(3, 10, sc), ("jeq_imm", 3, 0, no), b.add_imm(3, off["kn_name"]), *ks._probe(sc, 8, 3),
            ("jne_imm", 0, 0, no), b.ldx_dw(3, 10, sc), ("jeq_imm", 3, 0, no),
            b.mov_reg(1, 10), b.add_imm(1, ks.HB), b.mov_imm(2, NAME), b.call(HELPER_READ_KERNEL_STR),
            # el núcleo deja lo que copia y nada detrás: el resto ya estaba a cero
            b.ldx_dw(1, 10, ks.HB), ("jeq_imm", 1, 0, no)]


def _find(fds: dict, no: str) -> list:
    ks = _ks()
    return [b.ld_map_fd(1, fds["powers"]), b.mov_reg(2, 10), b.add_imm(2, ks.HB), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, no)]


def _note_unit(fds: dict) -> list:
    """El nombre de [HB], a su cgroup: el gate lo dice aunque la unidad ya no exista."""
    ks = _ks()
    return [b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, ks.CV),
            b.ld_map_fd(1, fds["unit_names"]), b.mov_reg(2, 10), b.add_imm(2, ks.CV), b.mov_reg(3, 10), b.add_imm(3, ks.HB),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]


def _note_exe(off: dict, fds: dict, tag: str) -> list:
    """La ruta del ejecutable de quien llama (su clave, en [EK]) queda en `exe_names` por su inodo: sus nombres, del suyo hacia
    arriba, hasta la raíz de su sistema de ficheros. Es de ahora, cuando el programa existe: el gate lee el registro después, y
    uno que dura un instante ya no tiene /proc que mirar. Si ya está y el fichero no ha cambiado, no se repite. Usa r0-r5 y r9
    ([SC] lleva el poder: no se toca)."""
    ks = _ks()
    if "exe_names" not in fds or "script_buf" not in fds or any(off.get(f) is None for f in ("f_path", "path_dentry", "d_parent", "d_name", "qstr_name")):
        return []
    no = f"{tag}_xn"
    out = [b.ld_map_fd(1, fds["exe_names"]), b.mov_reg(2, 10), b.add_imm(2, ks.EK), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, f"{tag}_xw"),
           *(i for n in (0, 8) for i in (b.ldx_dw(1, 0, n), b.ldx_dw(2, 10, ks.EK + 8 + n), ("jne_reg", 1, 2, f"{tag}_xw"))), ("ja", no),
           f"{tag}_xw",
           b.st_w(10, ks.CK, 0), b.ld_map_fd(1, fds["script_buf"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, no), b.stx_dw(10, 0, ks.CK),
           *(i for n in (0, 8) for i in (b.ldx_dw(1, 10, ks.EK + 8 + n), b.stx_dw(0, 1, EXE_AT + n))),
           *(b.st_dw(0, EXE_AT + 16 + EXE_PART * n, 0) for n in range(EXE_DEPTH)),
           b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no), b.mov_reg(9, 0)]
    for at in (off["mm"], off["exe_file"], off["f_path"] + off["path_dentry"]):
        out += [*_read(ks.CV, 8, at, 9, no), b.ldx_dw(9, 10, ks.CV), ("jeq_imm", 9, 0, no)]
    for n in range(EXE_DEPTH):
        out += [*_read(ks.CV, 8, off["d_name"] + off["qstr_name"], 9, no), b.ldx_dw(3, 10, ks.CV),
                b.ldx_dw(1, 10, ks.CK), b.add_imm(1, EXE_AT + 16 + EXE_PART * n), b.mov_imm(2, EXE_PART), b.call(HELPER_READ_KERNEL_STR),
                *_read(ks.CV, 8, off["d_parent"], 9, no), b.ldx_dw(1, 10, ks.CV), ("jeq_reg", 1, 9, f"{tag}_xs"), b.mov_reg(9, 1)]
    return [*out, f"{tag}_xs",
            b.ld_map_fd(1, fds["exe_names"]), b.mov_reg(2, 10), b.add_imm(2, ks.EK), b.ldx_dw(3, 10, ks.CK), b.add_imm(3, EXE_AT),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            no, b.st_dw(10, ks.CK, 0)]


def power(off: dict, fds: dict, name: str, tag: str, done: str, keyed: bool = True, placed: tuple = ()) -> list:
    """Lo que hace quien llama es el poder `name`: si su (unidad, ejecutable) lo tiene aprendido, a «allow»; si no, queda en la
    pila lo que hay que apuntar y la política ([P]: se niega a un servicio solo si su unidad está observada, el ejecutable no
    acaba de cambiar y la política lo pide) y salta a `done`. Fin de rama: usa r0-r5 y r9. `keyed`: la clave del ejecutable ya
    está en [EK]. `placed`: lo que se mira con el cgroup de la unidad en r9 (solo r1 y r2)."""
    ks = _ks()
    from arx.modules import kguard as k
    bit, kind, deny = POWERS[name]
    if not ready(off, fds):
        return [("ja", "allow")]
    out = [*([] if keyed else ks.exe_key(off, ks.EK, "allow")),
           # en un espacio de pids propio (un contenedor) no: su ejecutable y su unidad son otros en cada arranque
           b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
           b.ldx_dw(1, 0, off["thread_pid"]), ("jeq_imm", 1, 0, "allow"),
           b.ldx_w(2, 1, off["pid_level"]), ("jne_imm", 2, 0, "allow"),
           b.ldx_dw(2, 10, ks.EK), b.stx_dw(10, 2, k.V + k.O_B),            # b = el inodo del ejecutable
           *unit_name(off, "allow", tag), *placed,
           b.mov_imm(2, bit), b.stx_dw(10, 2, ks.SC),
           *_find(fds, f"{tag}_new"), ("ja", "allow"),
           f"{tag}_new", *_note_exe(off, fds, tag), *_note_unit(fds), *ks._kind(kind)]
    if not deny:
        return out + [b.mov_imm(2, ks.PX_SVC), b.stx_dw(10, 2, ks.P), ("ja", done)]
    return out + [
        *ks._policy(fds, ks.F_POWERS, ks.C_SERVICE, tag),
        b.ldx_dw(2, 10, ks.P), ("jeq_imm", 2, 0, f"{tag}_note"),
        b.ldx_dw(9, 10, ks.EK + 16),                                         # r9 = el ctime (s) del ejecutable
        b.st_dw(10, ks.EK, 0), b.st_dw(10, ks.EK + 8, 0), b.st_dw(10, ks.EK + 16, 0),
        *_find(fds, f"{tag}_note"),                                          # ¿una unidad ya observada?
        *(b.st_dw(10, ks.HB + i, 0) for i in range(0, NAME, 8)), b.st_dw(10, ks.SC, 0),
        *_find(fds, f"{tag}_note"),                                          # desde cuándo un ejecutable es reciente
        b.ldx_dw(1, 0, 0), ("jgt_reg", 9, 1, f"{tag}_note"),
        b.mov_imm(2, ks.PX_SVC | ks.C_SERVICE), b.stx_dw(10, 2, ks.P), ("ja", done),
        f"{tag}_note",
        b.mov_imm(2, ks.PX_SVC), b.stx_dw(10, 2, ks.P), ("ja", done)]


SCRIPT_OFFSETS = ("arg_start", "arg_end", "mm", "i_nlink", "i_uid", "i_mode", "f_mode", "task_nameidata", "nd_name", "filename_name")
FD_OFFSETS = ("task_files", "files_fdt", "fdt_fd", "fdt_max", "fdt_cloexec", "fdt_open")


def script_ready(off: dict, fds: dict) -> bool:
    return ready(off, fds) and "script_buf" in fds and "script_opts" in fds and all(off.get(f) is not None for f in SCRIPT_OFFSETS)


def stdin_ready(off: dict, fds: dict) -> bool:
    return script_ready(off, fds) and all(off.get(f) is not None for f in FD_OFFSETS)


def _word(text: str) -> int:
    return int.from_bytes(text.encode(), "little")


# ── la línea de órdenes de un intérprete ─────────────────────────────────────
# Lo que hace cada letra de una opción (execwatch._FAMILIES dice cuáles llevan valor y cuáles, el programa), por familia:
REST, PEND, LONG, INLINE, SHELL_S, CODE, ARITY = 1, 2, 4, 8, 16, 32, 64     # el resto de la palabra es su valor | si no hay
# resto, el argumento siguiente | (opción larga) | el programa va en la orden | las órdenes vienen por la entrada (sh -s) |
# lleva código y puede seguirle un guion (lua -e) | no se sabe si lleva valor
HIDDEN = 128                                                                 # con otros: el valor no es un fichero (awk -F, -v)
SHELL_O, SCRIPT_NEXT, ONE_MORE = 128, 129, 130                               # `-o`/`-O` de una shell | lo que sigue es el guion (php -f)
#                                                                              | se lleva solo el carácter que la sigue (ruby -Ku)
STDIN, NOMORE, UNKNOWN, HADCODE, HIDE, SKIP = 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 1 << 24     # lo que queda de una palabra a otra
ONE = 0x200000                                                               # (la letra siguiente es de la anterior)
PERL, PHP, NODE, AWK, SERVER = 2, 3, 5, 8, 9          # la familia de php, y la de los que sirven peticiones (php-fpm, php-cgi): su entrada son datos
FAMILIES = 16
MULT = 16777619
_LETTERS = {0: {"o": SHELL_O, "O": SHELL_O, "s": SHELL_S}, 2: dict.fromkeys("xiFCDV:", REST),
            3: {"f": SCRIPT_NEXT, "F": SCRIPT_NEXT},
            4: {**dict.fromkeys("iFx:", REST), "K": ONE_MORE}, 6: {"e": REST | PEND | CODE},
            7: dict.fromkeys("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", ARITY),
            8: {**dict.fromkeys("Fve", HIDDEN | REST | PEND), **dict.fromkeys("dDLop", HIDDEN | REST), "f": 3, "E": 3, "i": 3, "l": 3, "W": 3}}
_LONG_INLINE = ("command", "eval", "print", "run", "process-code", "process-begin", "process-end")
_LONG_VALUE = ("rcfile", "init-file", "emulate", "check-hash-based-pycs", "require", "import", "loader", "experimental-loader",
               "conditions", "input-type", "env-file", "title", "php-ini", "define", "zend-extension", "docroot", "server",
               "encoding", "external-encoding", "internal-encoding")
_LONG_SCRIPT = ("file", "process-file")
_AWK_HIDDEN = ("assign", "field-separator", "source")       # las largas de awk: su valor no es un fichero | sí lo es
_AWK_VALUE = ("file", "exec", "include", "load")


def family(name: str) -> int:
    """La familia de un intérprete por su nombre: su sitio en execwatch._FAMILIES."""
    from arx.modules import execwatch
    if name.startswith("php-"):
        return SERVER
    for i, (names, *_rest) in enumerate(execwatch._FAMILIES):
        if any(name == n or (n in ("python", "perl", "php", "ruby", "lua", "tclsh") and name.startswith(n)) for n in names):
            return i
    return FAMILIES - 1


def option_table() -> bytes:
    """El mapa `script_opts`: 128 letras por familia, y qué hace cada una."""
    from arx.modules import execwatch
    out = bytearray(FAMILIES * 128)
    for i, (_names, letters, takes, _script) in enumerate(execwatch._FAMILIES):
        row = {c: INLINE for c in letters}
        row.update({o[1]: REST | PEND for o in takes if len(o) == 2 and o[0] == "-"})
        row.update(_LETTERS.get(i, {}))
        for c, bits in row.items():
            out[i * 128 + ord(c)] = bits
    out[SERVER * 128:(SERVER + 1) * 128] = out[PHP * 128:(PHP + 1) * 128]
    return bytes(out)


def digest(text: bytes) -> int:
    """El resumen de una palabra, como lo hace el programa."""
    out = 0
    for c in text:
        out = (out * MULT + c) & 0xFFFFFFFFFFFFFFFF
    return out


def _own_buffer(fds: dict, no: str) -> list:
    """r9 = el hueco de trabajo de esta CPU, ya a nombre de quien llama. Usa r0-r3."""
    ks = _ks()
    return [b.st_w(10, ks.CK, 0), b.ld_map_fd(1, fds["script_buf"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, no), b.mov_reg(9, 0), b.call(b.HELPER_PID_TGID), b.stx_dw(9, 0, OWNER)]


def _family_of(ptr: int, to: int) -> list:
    """`to` = la familia (por 128) del valor del mapa `exempt` al que apunta `ptr`."""
    return [b.ldx_dw(to, ptr, 0), b.rsh_imm(to, _ks().X_FAMILY_SHIFT), b.and_imm(to, FAMILIES - 1), _shl(to, 7)]


def _command_line(off: dict, fds: dict, t: str, hit: str, other: str, inline: str, fin: str, cut: str, cutw: str, none: str,
                  given: bool = False) -> list:
    """Lee la línea de órdenes de quien llama como la lee su intérprete, y sale por: `hit`, [CV] es el resumen de la última parte
    de su guion o de un valor de sus opciones (`bash --rcfile X`, `node -r X`); `other`, su guion es otro; `inline`, el programa
    va en la orden; `fin`, no hay guion: lo lee de su entrada; `cut`, no cabe y aún no había salido; `cutw`, no cabe su propio
    nombre; `none`, no se puede leer. A awk se le mira cada `-f`; `given`: si dice «-» o /dev/fd/N, el fichero ya lo tiene
    abierto (`fin`, `other`). r9 = el hueco, con FAM puesto. Usa SC y todos los registros menos r6."""
    ks = _ks()
    ends = {"hit": hit, "other": other, "inline": inline, "fin": fin, "cut": cut, "cutw": cutw}
    return [
        b.st_w(10, ks.CK, 0), b.ld_map_fd(1, fds["script_opts"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, none), b.stx_dw(10, 0, ks.SC),
        # hasta 255 octetos y dos ceros detrás
        b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, none), b.ldx_dw(1, 0, off["mm"]), ("jeq_imm", 1, 0, none),
        b.ldx_dw(3, 1, off["arg_start"]), ("jeq_imm", 3, 0, none), b.ldx_dw(8, 1, off["arg_end"]),
        ("jgt_reg", 8, 3, f"{t}_len"), ("ja", none), f"{t}_len", b.insn(0x1F, 8, 3),
        b.st_dw(9, TRUNC, 0), ("jgt_imm", 8, 255, f"{t}_long"), ("ja", f"{t}_read"),
        f"{t}_long", b.st_dw(9, TRUNC, 1), b.mov_imm(8, 255), f"{t}_read", b.stx_dw(9, 8, LEN),
        b.mov_reg(1, 9), b.mov_reg(2, 8), b.call(HELPER_READ_USER), ("jne_imm", 0, 0, none),
        b.mov_reg(1, 9), b.insn(0x0F, 1, 8), b.insn(0x72, 1, 0, 0, 0), b.insn(0x72, 1, 0, 1, 0),
        # r0: 0 el programa, 1 empieza un argumento, 2 una opción, 3 el guion, 4 el valor de una opción; r7: el resumen de su
        # última parte; r3: cuántas letras lleva la opción; r4: lo que se sabe de ella y lo que queda de las anteriores
        # (van en el hueco, no en registros: así el verificador junta los caminos en cada vuelta y no los multiplica)
        b.mov_imm(8, 0), *(b.st_dw(9, at, 0) for at, _r in LOOP),
        *([f"{t}_l", *_letter(t, 10, ends, f"{t}_step", given), f"{t}_step", b.add_imm(8, 1), ("jne_imm", 8, 257, f"{t}_l"), ("ja", cut)]
          if "steps" not in fds else _by_steps(fds, f"{t}_f0", ends, cut, [
              b.ldx_w(8, 2, 0), ("jgt_imm", 8, 256, f"{t}_f0_cut"),
              *_letter(t, 6, {k: f"{t}_f0_{k}" for k in ends}, f"{t}_f0_on", given)]))]


def _by_steps(fds: dict, func: str, ends: dict, over: str, body: list, times: int = 1) -> list:
    """Un bucle como función (bpf_for_each_map_elem): `body` recibe r2 = la clave (la vuelta), r6 = la pila de quien la llama y
    r9 = el hueco, y sale a `func`_on para seguir o a `func`_X para acabar en `ends`[X]. Sin acabar en `times` llamadas (lo que
    guarda en el hueco sigue de una a otra), a `over`."""
    ks = _ks()
    call = [*b.for_each(fds["steps"], func), b.ldx_dw(1, 9, RES), *(("jeq_imm", 1, n, to) for n, to in enumerate(ends.values(), 1))]
    return [
        b.stx_dw(10, 9, ks.CK), b.st_dw(9, RES, 0), *call * times, ("ja", over),
        ("sub", [func, b.mov_reg(6, 4), b.ldx_dw(9, 6, ks.CK), *body, f"{func}_on", b.mov_imm(0, 0), b.exit_(),
                 *(i for n, k in enumerate(ends, 1) for i in (f"{func}_{k}", b.st_dw(9, RES, n), ("ja", f"{func}_stop"))),
                 f"{func}_stop", b.mov_imm(0, 1), b.exit_()])]


def _letter(t: str, fp: int, ends: dict, on: str, given: bool = False) -> list:
    """La letra r8 de la línea (r9 = el hueco, `fp` = la pila donde están SC y CV): o acaba en uno de `ends` o va a `on`."""
    ks = _ks()
    hit, other, inline, fin, cut, cutw = ends.values()

    def add(char: int) -> list:
        return [b.insn(0x27, 7, 0, 0, MULT), b.insn(0x0F, 7, char)]

    def names(which, to: str) -> list:
        return [("jeq32_imm", 7, digest(n.encode()) & 0xFFFFFFFF, to) for n in which]

    start = [b.mov_reg(1, 8), b.add_imm(1, 1), b.stx_dw(9, 1, START)] if given else []
    from arx.modules import execwatch
    longs = {o[2:] for _n, _l, takes, _s in execwatch._FAMILIES for o in takes if o.startswith("--")}
    value = sorted(longs | set(_LONG_VALUE) | execwatch._SHELL_LONG_ARG)
    flags = sorted(execwatch._SHELL_LONG - set(value))
    return [
        *(b.ldx_dw(reg, 9, at) for at, reg in LOOP),
        b.mov_reg(2, 9), b.insn(0x0F, 2, 8), ks._ldx_b(2, 2, 0), ("jeq_imm", 2, 0, f"{t}_nul"),
        ("jeq_imm", 0, 0, f"{t}_next"), ("jeq_imm", 0, 2, f"{t}_opt"), ("jne_imm", 0, 1, f"{t}_part"),
        b.mov_reg(1, 4), b.rsh_imm(1, 24), ("jne_imm", 1, 0, f"{t}_val"), ("jset_imm", 4, NOMORE, f"{t}_w"),
        ("jeq_imm", 2, ord("-"), f"{t}_dash"), ("jne_imm", 2, ord("+"), f"{t}_w"),
        b.ldx_dw(5, 9, FAM), ("jne_imm", 5, 0, f"{t}_w"),
        f"{t}_dash", b.mov_imm(0, 2), ("ja", f"{t}_next"),
        f"{t}_val", b.mov_imm(0, 4), *([b.stx_dw(9, 8, START)] if given else []), ("ja", f"{t}_part"),
        f"{t}_w", ("jset_imm", 4, STDIN, fin), b.ldx_dw(5, 9, FAM), ("jne_imm", 5, AWK << 7, f"{t}_w1"),
        ("jset_imm", 4, UNKNOWN, f"{t}_w1"), ("ja", inline),                                      # el programa de awk, o sus datos
        f"{t}_w1", b.mov_imm(0, 3), b.stx_dw(9, 8, START),
        f"{t}_part", ("jne_imm", 2, ord("/"), f"{t}_add"), b.mov_imm(7, 0), ("ja", f"{t}_next"),
        f"{t}_opt",
        ("jset_imm", 4, REST, f"{t}_rest"), ("jset_imm", 4, LONG, f"{t}_lch"), ("jne_imm", 3, 0, f"{t}_let"),
        ("jne_imm", 2, ord("-"), f"{t}_let"), ks._or_imm(4, LONG), ("ja", f"{t}_next"),
        f"{t}_rest", b.and_imm(4, ~PEND), ("ja", f"{t}_part"),
        f"{t}_lch", b.add_imm(3, 1), ("jne_imm", 2, ord("="), f"{t}_add"),
        b.ldx_dw(5, 9, FAM), ("jne_imm", 5, AWK << 7, f"{t}_lq"), *names(_AWK_HIDDEN, f"{t}_lqh"), ("ja", f"{t}_lq"),
        f"{t}_lqh", ks._or_imm(4, HIDDEN),
        f"{t}_lq", ks._or_imm(4, REST), *start, b.mov_imm(7, 0), ("ja", f"{t}_next"),
        f"{t}_let",
        b.add_imm(3, 1), *add(2), b.ldx_dw(5, 9, FAM), b.and_imm(5, (FAMILIES - 1) << 7), b.and_imm(2, 127), b.insn(0x0F, 5, 2),
        b.ldx_dw(1, fp, ks.SC), b.insn(0x0F, 1, 5), ks._ldx_b(1, 1, 0),
        ("jset_imm", 4, ONE, f"{t}_k1"),
        ("jeq_imm", 1, 0, f"{t}_next"), ("jeq_imm", 1, SHELL_O, f"{t}_o"), ("jeq_imm", 1, SCRIPT_NEXT, f"{t}_f"),
        ("jeq_imm", 1, ONE_MORE, f"{t}_k"),
        b.insn(0x4F, 4, 1), b.and_imm(1, REST), ("jeq_imm", 1, 0, f"{t}_next"), *start, b.mov_imm(7, 0), ("ja", f"{t}_next"),
        f"{t}_k", ks._or_imm(4, ONE), ("ja", f"{t}_next"), f"{t}_k1", b.and_imm(4, ~ONE), ("ja", f"{t}_next"),
        f"{t}_o", b.add_imm(4, 0x100), ("ja", f"{t}_next"),
        f"{t}_f", ks._or_imm(4, NOMORE), b.mov_imm(0, 3), b.mov_imm(7, 0), b.stx_dw(9, 8, START), ("ja", f"{t}_next"),
        f"{t}_add", *add(2),
        f"{t}_next", *(b.stx_dw(9, reg, at) for at, reg in LOOP), ("ja", on),
        # se acabó una palabra
        f"{t}_nul",
        b.ldx_dw(5, fp, ks.CV), b.ldx_dw(1, 9, LEN), ("jgt_reg", 1, 8, f"{t}_end"),
        b.ldx_dw(1, 9, TRUNC), ("jeq_imm", 1, 0, f"{t}_last"),
        b.ldx_dw(2, 9, FAM), ("jne_imm", 2, AWK << 7, f"{t}_tc"), ("jset_imm", 4, HIDDEN | HIDE, inline),      # awk: solo si se
        ("jset_imm", 4, REST, cut), b.mov_reg(1, 4), b.rsh_imm(1, 24), ("jne_imm", 1, 0, cut), ("ja", inline),  # corta un `-f`
        f"{t}_tc", ("jeq_imm", 0, 3, cutw), ("jne_imm", 0, 2, cut),
        ("jset_imm", 4, LONG, cut), ("jset_imm", 4, INLINE, inline), ("ja", cut),
        f"{t}_last", ("jne_imm", 0, 1, f"{t}_end"), ("jset_imm", 4, HADCODE, inline), b.ldx_dw(2, 9, FAM),
        ("jeq_imm", 2, AWK << 7, inline), ("ja", fin),
        f"{t}_end",
        ("jeq_imm", 0, 0, f"{t}_arg"), ("jeq_imm", 0, 1, f"{t}_empty"), ("jeq_imm", 0, 2, f"{t}_oe"),
        ("jeq_imm", 0, 4, f"{t}_cmp"), ("jeq_reg", 7, 5, hit),
        ("jne_imm", 7, 0, f"{t}_miss"), ("jset_imm", 4, NOMORE, f"{t}_arg"),
        f"{t}_miss", ("jset_imm", 4, UNKNOWN, f"{t}_unk"), ("ja", other),
        f"{t}_unk", b.and_imm(4, ~UNKNOWN), ("ja", f"{t}_arg"),
        f"{t}_empty", b.mov_reg(1, 4), b.rsh_imm(1, 24), ("jne_imm", 1, 0, f"{t}_used"), ("jset_imm", 4, STDIN, fin), ("ja", f"{t}_miss"),
        f"{t}_used", b.and_imm(4, ~HIDE), b.add_imm(4, -SKIP), ("ja", f"{t}_arg"),
        # el valor de una opción, en su palabra o en la siguiente
        f"{t}_cmp", ("jset_imm", 4, HIDDEN | HIDE, f"{t}_cmd"), ("jeq_reg", 7, 5, hit),
        b.ldx_dw(2, 9, FAM), ("jne_imm", 2, AWK << 7, f"{t}_cmd"), *names(("exec",), f"{t}_cx"),               # mawk -W exec X
        *([*names(("-", "stdin"), fin), b.ldx_dw(1, 9, START), ("jgt_imm", 1, 240, f"{t}_cmd"), b.insn(0x0F, 1, 9),
           b.ldx_dw(1, 1, 0), b.ld_imm64(2, _word("/dev/fd/")), ("jeq_reg", 1, 2, other)] if given else []),
        f"{t}_cmd", ("jeq_imm", 0, 4, f"{t}_used"), ("jset_imm", 4, LONG, f"{t}_arg"), ("ja", f"{t}_short"),
        f"{t}_cx", ("jeq_imm", 0, 4, f"{t}_arg"), ("ja", f"{t}_skip"),
        # y era una opción
        f"{t}_oe",
        b.ldx_dw(2, 9, FAM), ("jset_imm", 4, LONG, f"{t}_lo"), ("jne_imm", 3, 0, f"{t}_so"),
        ("jeq_imm", 2, 0, f"{t}_stop"), ("jeq_imm", 2, AWK << 7, inline), ("ja", fin),                                              # «-»
        f"{t}_lo", ("jset_imm", 4, REST, f"{t}_cmp"), ("jne_imm", 3, 0, f"{t}_name"),
        ("jeq_imm", 2, PHP << 7, fin),                                                            # «--»
        f"{t}_stop", ks._or_imm(4, NOMORE), ("ja", f"{t}_arg"),
        f"{t}_name", ("jeq_imm", 2, AWK << 7, f"{t}_awk"),
        *names(_LONG_INLINE, inline), *names(_LONG_SCRIPT, f"{t}_stop"),
        f"{t}_nam2", *names(value, f"{t}_skip"), *names(flags, f"{t}_arg"),
        ("jset_imm", 4, LONG, f"{t}_ua"), ("ja", f"{t}_short"),
        f"{t}_awk", *names(_AWK_HIDDEN, f"{t}_skh"), *names(_AWK_VALUE, f"{t}_skip"), ("ja", f"{t}_ua"),
        f"{t}_so", ("jeq_imm", 2, 0, f"{t}_nam2"), ("jset_imm", 4, REST, f"{t}_cmp"),
        f"{t}_short",
        ("jset_imm", 4, INLINE, inline), b.mov_reg(1, 4), b.rsh_imm(1, 8), b.and_imm(1, 0xFF), _shl(1, 24), b.insn(0x0F, 4, 1),
        ("jset_imm", 4, SHELL_S, f"{t}_s"), ("jset_imm", 4, CODE, f"{t}_code"), ("jset_imm", 4, ARITY, f"{t}_ua"),
        f"{t}_sp", ("jset_imm", 4, PEND, f"{t}_skip"), ("ja", f"{t}_arg"),
        f"{t}_s", ks._or_imm(4, STDIN), ("ja", f"{t}_arg"),
        f"{t}_code", ks._or_imm(4, HADCODE), ("ja", f"{t}_sp"),
        f"{t}_ua", ks._or_imm(4, UNKNOWN), ("ja", f"{t}_arg"),
        f"{t}_skip", ("jset_imm", 4, HIDDEN, f"{t}_skh"), ("ja", f"{t}_sks"),
        f"{t}_skh", ks._or_imm(4, HIDE),
        f"{t}_sks", b.add_imm(4, SKIP),
        f"{t}_arg", b.mov_imm(0, 1), b.and_imm(4, -0x10000 & ~ONE), b.mov_imm(3, 0), b.mov_imm(7, 0), ("ja", f"{t}_next")]


def script(off: dict, fds: dict, file_arg: int, done: str) -> list:
    """file_open de un fichero normal que puede escribir alguien que no es root, o que ya no tiene nombre, en un intérprete que
    lee su programa de un fichero: ¿es su programa? Se mira por el texto con que se abre (el del enlace, /dev/fd/N…), no por el
    nombre del fichero al que lleva: lo es por su extensión o porque es el guion de su línea de órdenes (`_command_line`).
    `-c`, `-m` y la entrada estándar no dicen ningún fichero. Uno sin nombre se niega a servicios y a cuentas que no
    administran (kind anonscript); el resto es el poder `scriptw`. r7 = fichero, r8 = su inodo."""
    ks = _ks()
    from arx.modules import kguard as k
    return [
        ks._ldx_h(2, 8, off["i_mode"]), b.and_imm(2, 0o170000), ("jne_imm", 2, 0o100000, "allow"),
        b.ldx_w(2, 7, off["f_mode"]), b.and_imm(2, ks.FMODE_WRITE | ks.FMODE_EXEC), ("jne_imm", 2, 0, "allow"),
        b.ldx_w(2, 8, off["i_uid"]), ("jne_imm", 2, 0, "ms_go"),
        ks._ldx_h(2, 8, off["i_mode"]), b.and_imm(2, 0o022), ("jne_imm", 2, 0, "ms_go"),
        b.ldx_w(2, 8, off["i_nlink"]), ("jne_imm", 2, 0, "allow"),
        "ms_go",
        *ks.exempt(off, fds, ks.X_SCRIPT, "ms_sx", "ms1"), ("ja", "allow"),
        "ms_sx",
        *_family_of(0, 1), b.stx_dw(10, 1, ks.CV),
        *ks._arx_itself(off, fds, ks.PV, "allow"),                                  # lo que lee el propio Arx al mirar ficheros
        b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, ks._v("O_A")), *ks._name_to_comm2(off, 7, "msn"),
        # su dueño y sus permisos, encima de donde irán la decisión y la clase
        b.ldx_w(2, 8, off["i_uid"]), _shl(2, 16), ks._ldx_h(1, 8, off["i_mode"]), _shl(1, 48), b.insn(0x4F, 2, 1),
        b.stx_dw(10, 2, ks._v("O_DEC")),
        *_own_buffer(fds, "allow"), b.ldx_dw(1, 10, ks.CV), b.stx_dw(9, 1, FAM),
        # el texto con que se abre (sin él, no lo abre una llamada con nombre), y su extensión
        b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, off["task_nameidata"]), ("jeq_imm", 1, 0, "allow"),
        b.ldx_dw(1, 1, off["nd_name"]), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(7, 1, off["filename_name"]), ("jeq_imm", 7, 0, "allow"),
        *_text("ms", "allow"),
        b.mov_reg(1, 9), b.insn(0x0F, 1, 0), b.ldx_dw(2, 1, FNAME - 9),                           # sus 8 últimos caracteres
        b.ldx_dw(3, 9, FAM), ("jne_imm", 3, AWK << 7, "ms_ext"),
        b.rsh_imm(2, 32), ("jeq_imm", 2, _word(AWK_EXT), "ms_match"), ("ja", "ms_nx"),
        "ms_ext",
        b.mov_reg(3, 2), b.rsh_imm(3, 40), *(("jeq_imm", 3, _word(e), "ms_match") for e in SCRIPT_EXT3),
        b.rsh_imm(2, 32), *(("jeq_imm", 2, _word(e), "ms_match") for e in SCRIPT_EXT4),
        "ms_nx",
        *_last_part("ms"),
        b.stx_dw(10, 7, ks.CV),
        *_command_line(off, fds, "mc", hit="ms_match", other="ms_other" if links_ready(off, fds) else "allow",
                       inline="allow", fin="allow", cut="ms_match", cutw="ms_match", none="allow"),
        *(["ms_other", b.ldx_dw(2, 9, FAM), ("jne_imm", 2, NODE << 7, "allow"), *_linked(off, fds, "allow")] if links_ready(off, fds) else []),
        "ms_match",
        b.ldx_dw(7, 6, file_arg), ("jeq_imm", 7, 0, "allow"), b.ldx_dw(8, 7, off["f_inode"]), ("jeq_imm", 8, 0, "allow"),
        b.ldx_w(2, 8, off["i_nlink"]), ("jne_imm", 2, 0, "ms_pw"),
        b.ldx_w(2, 10, k.V + k.O_COMM2), ("jeq_imm", 2, _word("memf"), "ms_deny"), b.and_imm(2, 0xFF),     # en memoria («memfd:…»)
        ("jne_imm", 2, ord("#"), "ms_pw"),                                                                 # u O_TMPFILE («#…»)
        "ms_deny", *ks._anon_ok(off, fds, 8, "allow", "ms"),
        *_own_scratch(fds, "ms_d", "allow"),
        *ks._kind(ks.KIND["anonscript"]), *ks._policy(fds, ks.F_FILELESS, ks.C_SERVICE | ks.C_NONADMIN | ks.C_UNPROVEN, "msd"),
        ("ja", done),
        "ms_pw",
        *_own_scratch(fds, "ms_p", "allow"),
        *power(off, fds, "scriptw", "msx", done, keyed=False)]


# ── un registro por proceso, y no por lectura ────────────────────────────────
# Quien lee guiones como datos (una copia, un índice, un antivirus) abre miles; el núcleo no ve para qué los lee. De lo que se
# deja pasar se apunta el primero de cada cuenta y, después, solo uno que sea más de otros que los ya apuntados de ella: el que
# solo escribe su dueño, el que puede escribir su grupo y el que puede escribir cualquiera. Lo que se niega se apunta siempre.
RUNS_MAX, RUN_VALUE = 2048, 32      # pid | dueño del guion << 32 → cuándo nació, inodo de su ejecutable, cuándo, cuánto era de otros
RUN_AGAIN_NS = 600 * 10**9          # y otra vez pasado esto: quien aprende de los registros puede haber empezado después


def once(fds: dict, silent: str) -> list:
    """A `silent` si este proceso ya se apuntó por un guion así de esa cuenta. Con el registro ya compuesto en la pila
    (kguard.program): r7 = la decisión. Usa r0-r5 y r8, y el hueco HB."""
    if "script_runs" not in fds:
        return []
    ks = _ks()
    from arx.modules import kguard as k
    at, who = ks.HB, ks.HB + RUN_VALUE
    return [
        ("jne_imm", 7, 0, "ru_go"), b.ldx_w(2, 10, k.KEY + 4), ("jne_imm", 2, POWERS["scriptw"][1], "ru_go"),
        # O_DEC lleva su dueño en los bits 16-47 y sus permisos encima; r8 = cuánto es de otros
        b.ldx_dw(8, 10, k.V + k.O_DEC), b.mov_reg(1, 8), _shl(1, 16), b.rsh_imm(1, 32), _shl(1, 32),
        b.ldx_w(2, 10, k.KEY), b.insn(0x4F, 1, 2), b.stx_dw(10, 1, who),
        b.rsh_imm(8, 48), b.and_imm(8, 0o022), b.mov_reg(1, 8), b.and_imm(1, 0o002), ("jeq_imm", 1, 0, "ru_how"), b.mov_imm(8, 0o022),
        "ru_how",
        b.ld_map_fd(1, fds["script_runs"]), b.mov_reg(2, 10), b.add_imm(2, who), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "ru_new"),
        *(i for n, slot in ((0, k.O_BIRTH), (8, k.O_B))
          for i in (b.ldx_dw(1, 0, n), b.ldx_dw(2, 10, k.V + slot), ("jne_reg", 1, 2, "ru_new"))),
        b.ldx_dw(1, 0, 24), ("jgt_reg", 8, 1, "ru_new"),
        b.ldx_dw(1, 0, 16), b.ldx_dw(2, 10, k.V + k.O_KT), b.insn(0x1F, 2, 1), b.ld_imm64(3, RUN_AGAIN_NS), ("jgt_reg", 3, 2, silent),
        "ru_new",
        *(i for n, slot in ((0, k.O_BIRTH), (8, k.O_B), (16, k.O_KT)) for i in (b.ldx_dw(1, 10, k.V + slot), b.stx_dw(10, 1, at + n))),
        b.stx_dw(10, 8, at + 24),
        b.ld_map_fd(1, fds["script_runs"]), b.mov_reg(2, 10), b.add_imm(2, who), b.mov_reg(3, 10), b.add_imm(3, at), b.mov_imm(4, b.BPF_ANY),
        b.call(b.HELPER_MAP_UPDATE),
        "ru_go"]


def by_owner() -> list:
    """El registro de un guion, también por la cuenta de su dueño: el de otra, leído antes de que el gate los vacíe, no pisa
    al primero. Va detrás de `once`, que busca por el pid entero. Usa r1 y r2."""
    from arx.modules import kguard as k
    return [b.ldx_w(2, 10, k.KEY + 4), ("jne_imm", 2, POWERS["scriptw"][1], "ow_go"),
            b.ldx_dw(2, 10, k.V + k.O_DEC), b.rsh_imm(2, 16), b.and_imm(2, rareasks.SLOTS - 1), _shl(2, rareasks.PID_BITS),
            b.ldx_dw(1, 10, k.KEY), b.insn(0x4F, 1, 2), b.stx_dw(10, 1, k.KEY), "ow_go"]


# ── un guion que es un enlace ────────────────────────────────────────────────
# node resuelve él mismo los enlaces y abre el fichero al que llevan: ese nombre ya no es el de su línea de órdenes. Al leer
# el enlace (el gancho inode_readlink) se apunta a dónde lleva, si es el guion de su línea o la continuación de uno apuntado
LINKS_MAX, LINK_VALUE = 1024, 16        # hilo → (el resumen de la última parte del destino, cuándo empezó el hilo)
LINK_HOOK, LINK_TEXT = "bpf_lsm_inode_readlink", "readlink_copy"      # quién lee qué enlace | con qué texto se le contesta
UNREAD = 1          # a dónde lleva se sabe cuando el sistema de ficheros lo lee (no lo tiene ya en el inodo)


def links_ready(off: dict, fds: dict) -> bool:
    return "links" in fds and script_ready(off, fds) and off.get("start_boottime") is not None


def _text(tag: str, no: str) -> list:
    """En FNAME, el texto que empieza en r7 (de uno largo, sus últimos 255), y r0 = cuánto ocupa. Usa r0-r3, r7 y r8."""
    return [
        b.mov_imm(8, 0),
        f"{tag}_rd",
        b.mov_reg(1, 9), b.add_imm(1, FNAME), b.mov_imm(2, FNAME_LEN), b.mov_reg(3, 7), b.call(HELPER_READ_KERNEL_STR),
        ("jeq_imm", 0, 0, no), ("jgt_imm", 0, FNAME_LEN, no), ("jeq_imm", 8, 99, f"{tag}_rx"),
        ("jne_imm", 0, FNAME_LEN, f"{tag}_rl"), b.add_imm(7, FNAME_LEN - 1), b.add_imm(8, 1), ("jne_imm", 8, 18, f"{tag}_rd"), ("ja", no),
        f"{tag}_rl", ("jeq_imm", 8, 0, f"{tag}_rx"),
        b.insn(0x0F, 7, 0), b.add_imm(7, -FNAME_LEN), b.mov_imm(8, 99), ("ja", f"{tag}_rd"),
        f"{tag}_rx"]


def _last_part(tag: str) -> list:
    """r7 = el resumen de la última parte de la ruta que hay en FNAME. Usa r1 y r8."""
    return [
        b.mov_imm(7, 0), b.mov_imm(8, 0),
        f"{tag}_h",
        b.mov_reg(1, 9), b.insn(0x0F, 1, 8), _ks()._ldx_b(1, 1, FNAME), ("jeq_imm", 1, 0, f"{tag}_hd"),
        b.insn(0x27, 7, 0, 0, MULT), b.insn(0x0F, 7, 1), ("jne_imm", 1, ord("/"), f"{tag}_h1"), b.mov_imm(7, 0), f"{tag}_h1",
        b.add_imm(8, 1), ("jne_imm", 8, FNAME_LEN - 1, f"{tag}_h"),
        f"{tag}_hd"]


def _linked(off: dict, fds: dict, no: str) -> list:
    """¿Es [CV] el resumen de a dónde llevaba el último enlace que este hilo leyó de su guion? Si no, a `no`. Usa r0-r3 y [CK]."""
    ks = _ks()
    return [
        b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, ks.CK), b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no),
        b.ldx_dw(1, 0, off["start_boottime"]), b.stx_dw(10, 1, ks.SC),
        b.ld_map_fd(1, fds["links"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, no),
        b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, ks.CV), ("jne_reg", 1, 2, no),
        b.ldx_dw(1, 0, 8), b.ldx_dw(2, 10, ks.SC), ("jne_reg", 1, 2, no)]


def _note_link(off: dict, fds: dict) -> list:
    """Apunta r7 como a dónde lleva el enlace que lee este hilo. Usa r0-r5."""
    ks = _ks()
    return [
        b.stx_dw(10, 7, ks.HB), b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
        b.ldx_dw(1, 0, off["start_boottime"]), b.stx_dw(10, 1, ks.HB + 8), b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, ks.CK),
        b.ld_map_fd(1, fds["links"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK), b.mov_reg(3, 10), b.add_imm(3, ks.HB),
        b.mov_imm(4, 0), b.call(b.HELPER_MAP_UPDATE)]


def link_program(off: dict, fds: dict) -> bytes:
    """inode_readlink(dentry): node lee un enlace. No decide nada: si es el guion de su línea, o a donde llevaba el anterior,
    apunta a dónde lleva este."""
    ks = _ks()
    out = [
        b.mov_reg(6, 1),
        *ks.exempt(off, fds, ks.X_SCRIPT, "lk_x", "lk1"), ("ja", "allow"),
        "lk_x", *_family_of(0, 1), ("jne_imm", 1, NODE << 7, "allow"),
        *_own_buffer(fds, "allow"), b.st_dw(9, FAM, NODE << 7),
        b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"), b.ldx_dw(7, 7, off["d_name"] + off["qstr_name"]), ("jeq_imm", 7, 0, "allow"),
        *_text("ln", "allow"), *_last_part("ln"), b.stx_dw(10, 7, ks.CV),
        *_command_line(off, fds, "lc", hit="lk_new", other="lk_old", inline="allow", fin="allow", cut="allow", cutw="allow", none="allow"),
        "lk_old", *_linked(off, fds, "allow"),
        "lk_new", b.mov_imm(7, UNREAD)]
    if off.get("i_link") is not None:
        out += [
            b.ldx_dw(8, 6, 0), ("jeq_imm", 8, 0, "lk_put"), b.ldx_dw(8, 8, off["d_inode"]), ("jeq_imm", 8, 0, "lk_put"),
            *_read(ks.SC, 8, off["i_link"], 8, "lk_put"), b.ldx_dw(1, 10, ks.SC), ("jeq_imm", 1, 0, "lk_put"), b.mov_reg(7, 1),
            *_own_scratch(fds, "lk_o", "allow"), *_text("lt", "allow"), *_last_part("lt"), "lk_put"]
    return b.assemble([*out, *_note_link(off, fds), "allow", b.mov_imm(0, 0), b.exit_()])


def link_text_program(off: dict, fds: dict, arg: int) -> bytes:
    """fentry de readlink_copy: el texto con que se contesta a quien leyó un enlace que quedó sin leer (`arg`: su argumento)."""
    ks = _ks()
    return b.assemble([
        b.ldx_dw(7, 1, 8 * arg), ("jeq_imm", 7, 0, "allow"),
        b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, ks.CK), b.ld_map_fd(1, fds["links"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, 0), ("jne_imm", 1, UNREAD, "allow"),
        *_own_buffer(fds, "allow"), *_text("lt", "allow"), *_last_part("lt"), *_note_link(off, fds),
        "allow", b.mov_imm(0, 0), b.exit_()])


INHERITED = 1024    # hasta qué descriptor se mira cuando la línea no cabe, en un núcleo sin bpf_for_each_map_elem
BITS, WORD = LOOP[0][0], LOOP[1][0]     # con él, los heredados que quedan por mirar de 64 en 64 | los 64 siguientes
TIMES = 4           # cuántas veces se recorre `steps`: tantos descriptores heredados como `steps` por esto. Con más, decide
                    # el último: ningún programa le pasa tantos a un perl con una línea que no cabe
BY_STDIN = 1        # el campo b del registro: el guion ya estaba abierto (la entrada estándar, /dev/fd/N)


def _read(dst: int, size: int, at: int, reg: int, no: str) -> list:
    """[dst] = lo que hay en r`reg` + `at`; si no se puede leer, a `no`. Usa r0-r3."""
    return [b.mov_reg(3, reg), *([b.add_imm(3, at)] if at else []), *_ks()._probe(dst, size, 3), ("jne_imm", 0, 0, no)]


def _nameless(off: dict, tag: str, no: str, keep: int) -> list:
    """r7 = un fichero abierto. Si es normal, sin nombre y en memoria (u O_TMPFILE): [O_A] = su inodo, r`keep` = su
    `struct inode`; si no, a `no`."""
    ks = _ks()
    from arx.modules import kguard as k
    return [
        *_read(ks.SC, 8, off["f_inode"], 7, no), b.ldx_dw(keep, 10, ks.SC), ("jeq_imm", keep, 0, no),
        *_read(ks.SC, 4, off["i_nlink"], keep, no), b.ldx_w(2, 10, ks.SC), ("jne_imm", 2, 0, no),
        *_read(ks.SC, 2, off["i_mode"], keep, no), ks._ldx_h(2, 10, ks.SC), b.and_imm(2, 0o170000), ("jne_imm", 2, 0o100000, no),
        *_read(ks._v("O_A"), 8, off["i_ino"], keep, no),
        *ks._name_to_comm2(off, 7, tag),
        b.ldx_w(2, 10, k.V + k.O_COMM2), ("jeq_imm", 2, _word("memf"), f"{tag}_an"), b.and_imm(2, 0xFF), ("jne_imm", 2, ord("#"), no),
        f"{tag}_an"]


# ── la entrada que trae escrita una unidad (StandardInputText=, StandardInputData=) ──
GIVEN_MAX = 4096
GIVEN_NAME = ("memf", "d:da", "ta-f")
GIVEN_OFFSETS = ("real_parent", "thread_pid", "pid_level", "pid_numbers", "upid_nr", "d_parent", "exe_file", "mm")


def given_ready(off: dict, fds: dict) -> bool:
    return "given" in fds and stdin_ready(off, fds) and all(off.get(f) is not None for f in GIVEN_OFFSETS)


def _is_word(at: int, text: str, no: str) -> list:
    """¿Dice eso la pila desde `at`? (de cuatro en cuatro letras)"""
    return [i for n in range(0, len(text), 4) for i in (b.ldx_w(2, 10, at + n), ("jne_imm", 2, _word(text[n:n + 4]), no))]


def note_given(off: dict, fds: dict) -> list:
    """Al ejecutar un programa: si quien lo hace es el propio systemd (un hijo directo del proceso 1 de su espacio de pids que
    aún corre su programa, o su systemd-executor) y su entrada es el fichero en memoria que preparó con lo que trae escrito la
    unidad, su inodo queda en `given`. No decide nada y termina en su final. Usa r0-r5 y r7-r9, y deja [O_A] y comm2 sucios."""
    if not given_ready(off, fds):
        return []
    ks = _ks()
    from arx.modules import kguard as k
    no = "gv_no"

    def go(dst: int, at: int, reg: int) -> list:
        return [*_read(ks.SC, 8, at, reg, no), b.ldx_dw(dst, 10, ks.SC), ("jeq_imm", dst, 0, no)]

    exe = off["f_path"] + off["path_dentry"]
    return [
        b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no), b.mov_reg(8, 0),
        *go(7, off["task_files"], 8), *go(7, off["files_fdt"], 7), *go(7, off["fdt_fd"], 7), *go(7, 0, 7),    # su descriptor 0
        b.st_dw(10, k.V + k.O_COMM2, 0), b.st_dw(10, k.V + k.O_COMM2 + 8, 0),
        *_nameless(off, "gv", no, 9),
        *_read(ks.SC, 4, off["i_uid"], 9, no), b.ldx_w(2, 10, ks.SC), ("jne_imm", 2, 0, no),
        *_is_word(k.V + k.O_COMM2, "".join(GIVEN_NAME), no),
        *go(9, off["real_parent"], 8),                                                              # ¿su padre es el proceso 1?
        *go(7, off["thread_pid"], 9), *_read(ks.SC, 4, off["pid_level"], 7, no), b.ldx_w(1, 10, ks.SC), ("jgt_imm", 1, 32, no),
        _shl(1, 4), b.insn(0x0F, 7, 1), *_read(ks.SC, 4, off["pid_numbers"] + off["upid_nr"], 7, no),
        b.ldx_w(1, 10, ks.SC), ("jne_imm", 1, 1, no),
        *go(9, off["mm"], 9), *go(9, off["exe_file"], 9), *go(8, off["mm"], 8), *go(8, off["exe_file"], 8),   # r9, r8 = los dos programas
        *go(7, exe, 9), *go(7, off["d_name"] + off["qstr_name"], 7), *_read(ks.HB, 8, 0, 7, no), *_is_word(ks.HB, "systemd\0", no),
        *go(7, off["f_inode"], 9), b.stx_dw(10, 7, ks.CK), *go(7, off["f_inode"], 8),
        b.ldx_dw(1, 10, ks.CK), ("jeq_reg", 1, 7, "gv_yes"),
        *go(8, exe, 8), *go(7, off["d_name"] + off["qstr_name"], 8), *_read(ks.HB, 17, 0, 7, no),
        *_is_word(ks.HB, "systemd-executor", no), ks._ldx_b(2, 10, ks.HB + 16), ("jne_imm", 2, 0, no),
        *go(9, exe, 9), *go(9, off["d_parent"], 9), *go(8, off["d_parent"], 8), ("jne_reg", 8, 9, no),
        "gv_yes",
        b.ld_map_fd(1, fds["given"]), b.mov_reg(2, 10), b.add_imm(2, ks._v("O_A")), b.mov_reg(3, 2),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        no]


def given_before(dirs=None, proc: str = "/proc") -> set[int]:
    """Los inodos de esas entradas en lo que ya corría: las de root cuya unidad dice que la trae, o ya no está."""
    from arx.modules import fusefence, sensors
    out = set()
    for pid in _names(proc):
        if not pid.isdigit():
            continue
        try:
            if not os.readlink(f"{proc}/{pid}/fd/0").startswith("/memfd:data-fd "):
                continue
            st = fusefence.proc_stat(f"{proc}/{pid}/fd/0")       # puede no ser ya lo que se leyó
        except OSError:
            continue
        e = {"b": BY_STDIN, "comm2": "memfd:data-fd", "unit": sensors._unit_of_pid(pid)}
        if st.st_uid == 0 and (own_input(e) if dirs is None else own_input(e, dirs)) is not False:
            out.add(st.st_ino)
    return out


def stdin_script(off: dict, fds: dict, file_arg: int, done: str) -> list:
    """Al proyectar una biblioteca del sistema (r7, r8 = su inodo), cuando el proceso ya tiene su línea de órdenes y aún no ha
    leído nada: un intérprete que va a ejecutar un fichero que ya le dieron abierto. Es su entrada estándar si su línea no dice
    ningún guion (o es awk con `-f -`); perl y gawk, además, usan el descriptor N de `/dev/fd/N` sin abrirlo (y si su guion no
    cabe en lo que se lee, vale cualquiera de los que heredó, si no tiene nombre). Se mira lo que tiene abierto, no lo que diga
    la línea. Uno sin nombre es `anonscript`; uno que puede escribir alguien que no es root, el poder `scriptw`, igual que si lo
    dijera la línea. A `done` con el tipo y la política puestos; si no, sigue con r7 y r8 como estaban. La entrada que prepara
    systemd (StandardInputText=, StandardInputData=; `note_given`) solo se apunta: la unidad dice cuál es."""
    ks = _ks()
    from arx.modules import kguard as k
    if not stdin_ready(off, fds):
        return []

    read = _read

    def nameless(tag: str, no: str, keep: int) -> list:
        return _nameless(off, tag, no, keep)

    def named(tag: str, no: str) -> list:
        """r7 = un fichero abierto: ¿normal y de alguien que no es root, o que pueden escribir otros? Si no, a `no`. Uno ya
        borrado solo si es de otra cuenta: el de la propia es lo que una shell guarda para un <<. Usa r8 y [CV]."""
        return [
            *read(ks.SC, 8, off["f_inode"], 7, no), b.ldx_dw(8, 10, ks.SC), ("jeq_imm", 8, 0, no),
            *read(ks.SC, 2, off["i_mode"], 8, no), ks._ldx_h(1, 10, ks.SC), b.stx_dw(10, 1, ks.CV),
            b.and_imm(1, 0o170000), ("jne_imm", 1, 0o100000, no),
            *read(ks.SC, 4, off["i_nlink"], 8, no), b.ldx_w(1, 10, ks.SC), b.stx_dw(10, 1, ks.CK),
            *read(ks.SC, 4, off["i_uid"], 8, no), b.ldx_dw(1, 10, ks.CK), ("jeq_imm", 1, 0, f"{tag}_gone"),
            b.ldx_w(1, 10, ks.SC), ("jne_imm", 1, 0, f"{tag}_yes"),
            b.ldx_dw(1, 10, ks.CV), b.and_imm(1, 0o022), ("jeq_imm", 1, 0, no), ("ja", f"{tag}_yes"),
            f"{tag}_gone", b.call(b.HELPER_UID_GID), _shl(0, 32), b.rsh_imm(0, 32),
            b.ldx_w(1, 10, ks.SC), ("jeq_imm", 1, 0, no), ("jeq_reg", 1, 0, no),
            f"{tag}_yes"]

    def inherited(tag: str, no: str, end: str, by_name: bool = False) -> list:
        """El descriptor r8, si lo heredó (perl marca los que abre él para cerrarlos al ejecutar otra cosa): `nameless` con su
        inodo en el hueco. Fuera de la tabla, a `end`. Cada salida va detrás de su salto: así el verificador acaba primero
        esa rama y no guarda pendientes todas las de las vueltas anteriores. `by_name`: vale también uno con nombre."""
        n = iter(range(99))

        def some(reg: int, to: str, test: tuple | None = None) -> list:
            ok = f"{tag}_k{next(n)}"
            return [(*(test or ("jne_imm", reg, 0)), ok), ("ja", to), ok]

        return [
            b.call(ks.HELPER_CURRENT_TASK_BTF), *some(0, end), b.ldx_dw(1, 0, off["task_files"]), *some(1, end),
            b.ldx_dw(1, 1, off["files_fdt"]), *some(1, end),
            b.ldx_w(2, 1, off["fdt_max"]), *some(2, end, ("jgt_reg", 2, 8)),
            b.ldx_dw(7, 1, off["fdt_fd"]), *some(7, end), b.mov_reg(2, 8), _shl(2, 3), b.insn(0x0F, 7, 2),
            b.ldx_dw(3, 1, off["fdt_cloexec"]), *some(3, end), b.mov_reg(2, 8), b.rsh_imm(2, 3), b.insn(0x0F, 3, 2),
            *ks._probe(ks.SC, 1, 3), *some(0, no, ("jeq_imm", 0, 0)),
            ks._ldx_b(1, 10, ks.SC), b.mov_reg(2, 8), b.and_imm(2, 7), b.insn(0x7F, 1, 2), b.and_imm(1, 1), *some(1, no, ("jeq_imm", 1, 0)),
            b.mov_reg(3, 7), *ks._probe(ks.SC, 8, 3), *some(0, no, ("jeq_imm", 0, 0)), b.ldx_dw(7, 10, ks.SC), *some(7, no),
            b.stx_dw(10, 8, ks.CV), *nameless(tag, f"{tag}_no", 8), b.stx_dw(9, 8, INODE), ("ja", "si_yes"),
            f"{tag}_no", *([*named(f"{tag}_w", no), b.stx_dw(9, 7, HELD), ("ja", "si_named")] if by_name else
                           [b.ldx_dw(8, 10, ks.CV), ("ja", no)])]

    def candidate() -> list:
        """Una función: el siguiente descriptor heredado (abierto y sin la marca de cerrarlo al ejecutar), ¿es normal, sin
        nombre y en memoria (u O_TMPFILE)? Lo deja en START. Es `inherited` con su propia pila (16 octetos)."""
        no, end = "sf_f_on", "sf_f_end"

        def get(size: int, at: int, reg: int) -> list:
            return [b.mov_reg(3, reg), *([b.add_imm(3, at)] if at else []), *ks._probe(-8, size, 3), ("jne_imm", 0, 0, no)]

        def more(n: int) -> list:
            """Los 64 siguientes: r8 = los que son, con r7 = la tabla."""
            return [
                b.ldx_dw(8, 9, WORD), b.ldx_w(2, 7, off["fdt_max"]), b.mov_reg(3, 8), _shl(3, 6), ("jgt_reg", 2, 3, f"sf_f_m{n}"), ("ja", end),
                f"sf_f_m{n}", _shl(8, 3), b.st_dw(10, -16, -1),
                b.ldx_dw(3, 7, off["fdt_cloexec"]), ("jeq_imm", 3, 0, end), b.insn(0x0F, 3, 8), *ks._probe(-16, 8, 3), ("jne_imm", 0, 0, end),
                b.ldx_dw(3, 7, off["fdt_open"]), ("jeq_imm", 3, 0, end), b.insn(0x0F, 3, 8), *ks._probe(-8, 8, 3), ("jne_imm", 0, 0, end),
                b.ldx_dw(1, 9, WORD), b.add_imm(1, 1), b.stx_dw(9, 1, WORD),
                b.ldx_dw(8, 10, -16), b.insn(0xA7, 8, 0, 0, -1), b.ldx_dw(1, 10, -8), b.insn(0x5F, 8, 1), ("jne_imm", 8, 0, "sf_f_bit")]

        return [
            b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, end), b.ldx_dw(1, 0, off["task_files"]), ("jeq_imm", 1, 0, end),
            b.ldx_dw(7, 1, off["files_fdt"]), ("jeq_imm", 7, 0, end),
            b.ldx_dw(8, 9, BITS), ("jne_imm", 8, 0, "sf_f_bit"),
            *(i for n in range(4) for i in more(n)), ("ja", no),
            "sf_f_bit",                                                                           # r3 = cuál es el primero de r8
            b.mov_reg(1, 8), b.mov_imm(3, 0),
            *(i for s in (32, 16, 8, 4, 2, 1)
              for i in (b.mov_reg(2, 1), _shl(2, 64 - s), ("jne_imm", 2, 0, f"sf_f_b{s}"), b.rsh_imm(1, s), b.add_imm(3, s), f"sf_f_b{s}")),
            b.mov_reg(1, 8), b.add_imm(1, -1), b.insn(0x5F, 8, 1), b.stx_dw(9, 8, BITS),          # ese ya no
            b.ldx_dw(8, 9, WORD), b.add_imm(8, -1), _shl(8, 6), b.insn(0x0F, 8, 3), ("jgt_imm", 8, 2, "sf_f_in"), ("ja", no),
            "sf_f_in", b.stx_dw(9, 8, START),
            b.ldx_dw(7, 7, off["fdt_fd"]), ("jeq_imm", 7, 0, end), _shl(8, 3), b.insn(0x0F, 7, 8),
            *get(8, 0, 7), b.ldx_dw(7, 10, -8), ("jeq_imm", 7, 0, no), b.stx_dw(9, 7, HELD),
            *get(8, off["f_inode"], 7), b.ldx_dw(8, 10, -8), ("jeq_imm", 8, 0, no),
            *get(4, off["i_nlink"], 8), b.ldx_w(2, 10, -8), ("jne_imm", 2, 0, no),
            *get(2, off["i_mode"], 8), ks._ldx_h(2, 10, -8), b.and_imm(2, 0o170000), ("jne_imm", 2, 0o100000, no),
            *get(8, off["f_path"] + off["path_dentry"], 7), b.ldx_dw(7, 10, -8), ("jeq_imm", 7, 0, no),
            *get(8, off["d_name"] + off["qstr_name"], 7), b.ldx_dw(7, 10, -8), ("jeq_imm", 7, 0, no),
            *get(4, 0, 7), b.ldx_w(2, 10, -8), ("jeq_imm", 2, _word("memf"), "sf_f_go"), b.and_imm(2, 0xFF), ("jne_imm", 2, ord("#"), no),
            ("ja", "sf_f_go")]

    each = [
        "si_each", *inherited("sh", "si_more", "si_go"),
        "si_more", b.add_imm(8, 1), ("jne_imm", 8, INHERITED, "si_each"), ("ja", "si_go")]
    if "steps" in fds:
        each = [*_by_steps(fds, "sf_f", {"end": "si_go", "go": "si_one"}, "si_many", candidate(), TIMES),
                "si_many", b.ldx_dw(7, 9, HELD), ("jeq_imm", 7, 0, "si_go"),
                *read(ks.SC, 8, off["f_inode"], 7, "si_go"), b.ldx_dw(8, 10, ks.SC), ("jeq_imm", 8, 0, "si_go"), b.stx_dw(9, 8, INODE),
                *read(ks._v("O_A"), 8, off["i_ino"], 8, "si_go"),
                b.st_dw(10, k.V + k.O_COMM2, 0), b.st_dw(10, k.V + k.O_COMM2 + 8, 0), *ks._name_to_comm2(off, 7, "simn"), ("ja", "si_yes"),
                "si_one", b.ldx_dw(8, 9, START), ("jgt_imm", 8, 1 << 30, "si_go"), *inherited("sh", "si_go", "si_go")]
    return [
        b.ldx_w(2, 8, off["i_nlink"]), ("jeq_imm", 2, 0, "si_out"), b.ldx_w(2, 8, off["i_uid"]), ("jne_imm", 2, 0, "si_out"),
        ks._ldx_h(2, 8, off["i_mode"]), b.and_imm(2, 0o022), ("jne_imm", 2, 0, "si_out"),
        *ks.exempt(off, fds, ks.X_SCRIPT, "si_in", "si0"), ("ja", "si_out"),                      # casi nadie lee guiones
        "si_in", b.st_dw(10, ks._v("O_B"), 0),                                                    # [O_B] = su entrada, si tiene nombre
        b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "si_out"), b.ldx_dw(1, 0, off["task_files"]), ("jeq_imm", 1, 0, "si_out"),
        b.ldx_dw(1, 1, off["files_fdt"]), ("jeq_imm", 1, 0, "si_out"), b.ldx_dw(7, 1, off["fdt_fd"]), ("jeq_imm", 7, 0, "si_go"),
        *read(ks.SC, 8, 0, 7, "si_pl"), b.ldx_dw(7, 10, ks.SC), ("jeq_imm", 7, 0, "si_pl"),       # r7 = el fichero de su descriptor 0
        *named("si_w", "si_nl"), b.stx_dw(10, 7, ks._v("O_B")),
        "si_nl", *nameless("si", "si_pl", 8), ("ja", "si_who"),
        "si_pl",                                                                                  # ¿se llama perl o gawk?
        b.mov_imm(8, 0), b.ldx_dw(1, 10, ks._v("O_B")), ("jne_imm", 1, 0, "si_who"),
        b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "si_go"), b.ldx_dw(1, 0, off["mm"]), ("jeq_imm", 1, 0, "si_go"),
        b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, "si_go"), b.ldx_dw(1, 1, off["f_path"] + off["path_dentry"]), ("jeq_imm", 1, 0, "si_go"),
        b.ldx_dw(7, 1, off["d_name"] + off["qstr_name"]), ("jeq_imm", 7, 0, "si_go"),
        *read(ks.SC, 4, 0, 7, "si_go"), b.ldx_w(2, 10, ks.SC), ("jeq_imm", 2, _word("gawk"), "si_who"),
        ("jne_imm", 2, _word("perl"), "si_go"),
        "si_who",
        *ks.exempt(off, fds, ks.X_SCRIPT, "si_x", "si1"), ("ja", "si_go"),
        "si_x",
        *_family_of(0, 7), ("jeq_imm", 7, SERVER << 7, "si_go"),
        *ks._arx_itself(off, fds, ks.PV, "si_go"),
        *_own_buffer(fds, "si_go"), b.stx_dw(9, 7, FAM), b.stx_dw(9, 8, INODE), b.st_dw(10, ks.CV, -1),
        b.ldx_dw(1, 10, ks._v("O_B")), b.stx_dw(9, 1, HELD), b.st_dw(10, ks._v("O_B"), 0),
        *_command_line(off, fds, "sc", hit="si_go", other="si_num", inline="si_go", fin="si_fin", cut="si_cut", cutw="si_go", none="si_go", given=True),
        "si_num",                                                                                 # /dev/fd/N, y perl o gawk
        b.ldx_dw(2, 9, FAM), ("jeq_imm", 2, AWK << 7, "si_fd"), ("jne_imm", 2, PERL << 7, "si_go"),
        "si_fd",
        b.ldx_dw(1, 9, START), ("jgt_imm", 1, 240, "si_go"), b.mov_reg(7, 9), b.insn(0x0F, 7, 1),
        *(i for n in range(8) for i in (ks._ldx_b(2, 7, n), ("jne_imm", 2, ord("/dev/fd/"[n]), "si_go"))),
        b.mov_imm(8, 0),
        *(i for n in range(8, 15) for i in (ks._ldx_b(2, 7, n), b.add_imm(2, -ord("0")), ("jgt_imm", 2, 9, "si_nf"),
                                            b.insn(0x27, 8, 0, 0, 10), b.insn(0x0F, 8, 2))),
        "si_nf", ("jgt_imm", 8, 1 << 20, "si_go"),
        *inherited("sn", "si_go", "si_go", by_name=True),
        "si_cut", b.ldx_dw(1, 9, INODE), ("jne_imm", 1, 0, "si_yes"),
        b.ldx_dw(2, 9, FAM), ("jeq_imm", 2, AWK << 7, "si_any"), ("jne_imm", 2, PERL << 7, "si_go"),
        "si_any", b.mov_imm(8, 3), *([b.st_dw(9, BITS, 0), b.st_dw(9, WORD, 0)] if "steps" in fds else []),
        *each,
        "si_fin", b.ldx_dw(1, 9, INODE), ("jne_imm", 1, 0, "si_yes"), b.ldx_dw(1, 9, HELD), ("jeq_imm", 1, 0, "si_go"),
        "si_named",
        *_own_scratch(fds, "si_n", "si_go"), b.ldx_dw(7, 9, HELD),
        *read(ks.SC, 8, off["f_inode"], 7, "si_go"), b.ldx_dw(8, 10, ks.SC), ("jeq_imm", 8, 0, "si_go"),
        *read(ks._v("O_A"), 8, off["i_ino"], 8, "si_go"),
        *read(ks.SC, 4, off["i_uid"], 8, "si_go"), b.ldx_w(2, 10, ks.SC), _shl(2, 16), b.stx_dw(10, 2, ks._v("O_DEC")),
        *read(ks.SC, 2, off["i_mode"], 8, "si_go"), ks._ldx_h(1, 10, ks.SC), _shl(1, 48),
        b.ldx_dw(2, 10, ks._v("O_DEC")), b.insn(0x4F, 2, 1), b.stx_dw(10, 2, ks._v("O_DEC")),
        b.st_dw(10, k.V + k.O_COMM2, 0), b.st_dw(10, k.V + k.O_COMM2 + 8, 0), *ks._name_to_comm2(off, 7, "sinn"),
        *_elsewhere(power(off, fds, "scriptw", "sip", done, keyed=False), "allow", "si_go"),
        "si_yes",
        *_own_scratch(fds, "si_o", "si_go"), b.ldx_dw(8, 9, INODE),
        *([b.stx_dw(10, 8, ks.CK), b.ld_map_fd(1, fds["anon_ok"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK),      # ya aceptado (kshield._anon_ok)
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "si_new"), b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, ks._v("O_A")),
           ("jeq_reg", 1, 2, "si_go"), "si_new"] if "anon_ok" in fds else []),
        *ks._kind(ks.KIND["anonscript"]), b.st_dw(10, ks._v("O_B"), BY_STDIN),
        *ks._policy(fds, ks.F_FILELESS, ks.C_SERVICE | ks.C_NONADMIN | ks.C_UNPROVEN, "sid"),
        *read(ks.SC, 4, off["i_uid"], 8, done), b.ldx_w(2, 10, ks.SC), ("jne_imm", 2, 0, done),
        *_is_word(k.V + k.O_COMM2, "".join(GIVEN_NAME), done),
        *([b.ld_map_fd(1, fds["given"]), b.mov_reg(2, 10), b.add_imm(2, ks._v("O_A")), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, done)] if given_ready(off, fds) else []),
        b.st_dw(10, ks.P, 0), *unit_name(off, done, "siu"), *_note_unit(fds), ("ja", done),
        "si_go",
        *ks._zero_out(), b.st_dw(10, ks._v("O_DEC"), 0), *ks._kind(ks.KIND["memmap"]), b.st_dw(10, ks.P, 0),
        b.ldx_dw(7, 6, file_arg), ("jeq_imm", 7, 0, "allow"), b.ldx_dw(8, 7, off["f_inode"]), ("jeq_imm", 8, 0, "allow"),
        "si_out"]


def _elsewhere(code: list, old: str, new: str) -> list:
    """Los mismos pasos, con los saltos a `old` puestos hacia `new`."""
    return [tuple(new if x == old else x for x in i) if isinstance(i, tuple) else i for i in code]


def _own_scratch(fds: dict, tag: str, no: str) -> list:
    """¿Sigue siendo mío el hueco de trabajo? (en un núcleo que deja dormir a este programa, otro pudo usarlo entre medias).
    Deja r9 en él."""
    ks = _ks()
    return [b.st_w(10, ks.CK, 0), b.ld_map_fd(1, fds["script_buf"]), b.mov_reg(2, 10), b.add_imm(2, ks.CK),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, no), b.mov_reg(9, 0), b.call(b.HELPER_PID_TGID),
            b.ldx_dw(1, 9, OWNER), ("jne_reg", 1, 0, no)]


# ── fuera del núcleo: nombres y elementos ────────────────────────────────────
_RANDOM_RE = re.compile(r"^run-(?:[ur][0-9a-f]+|p\d+-i\d+)\.(service|scope)$")
_INSTANCE_RE = re.compile(r"@[^/]+\.service$")
_CONTAINER_RE = re.compile(r"^(?:kubepods|docker|libpod|crio|cri-containerd|machine|lxc|nerdctl)[-.]|^[0-9a-f]{32,}$|\.scope$")


def raw_name(name: str) -> bytes:
    """El nombre como queda en la clave: recortado igual que lo recorta el núcleo."""
    return os.fsencode(name)[:NAME - 1].ljust(NAME, b"\0")


def stable(name: str) -> str:
    """El nombre con el que se aprende: las instancias de una plantilla son una, y las de systemd-run sin nombre, otra."""
    m = _RANDOM_RE.match(name)
    return f"run-*.{m.group(1)}" if m else _INSTANCE_RE.sub("@.service", name)


def is_container(name: str) -> bool:
    return bool(_CONTAINER_RE.search(name))


def second_level(cgroup: str) -> str:
    """El segundo nivel de una ruta de cgroup (system.slice/system-x.slice/x@1.service → system-x.slice)."""
    parts = [p for p in str(cgroup).split("/") if p]
    return parts[1] if len(parts) > 1 else ""


def item(unit: str, exe: str, power_name: str) -> str:
    return f"{stable(unit)}|{snap_path(exe)}|{power_name}"


_SNAP_RE = re.compile(r"^((?:/var/lib/snapd)?/snap/[a-z0-9_-]+)/(x?[1-9][0-9]*|current)/(.+)$")


def snap_path(path: str) -> str:
    """El programa de un snap, sin su revisión: cambia en cada actualización y lo aprendido vale para la siguiente."""
    m = _SNAP_RE.match(path)
    return f"{m[1]}/current/{m[3]}" if m else path


def real_exe(pid, exe):
    """La ruta aquí de lo que ejecuta un proceso. Dentro de la caja de un snap, /usr/bin/python3 es el de su snap base."""
    there = fusefence.stat_proc_exe(pid) if isinstance(exe, str) and exe.startswith("/") else None
    here = fusefence.safe_stat(exe) if there else None
    if there is None or here and (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino):
        return exe
    from arx.modules import snapwrote
    for row in snapwrote._rows():
        if len(row) > 9 and row[2] == f"{os.major(there.st_dev)}:{os.minor(there.st_dev)}" and row[3] == "/" \
                and _SNAP_RE.match(path := row[4] + exe):
            st = fusefence.safe_stat(path)
            if st and st.st_ino == there.st_ino:
                return path
    return exe


def unnamed(comm) -> str:
    """El programa que acabó antes de que se pudiera saber su ruta, por el nombre con que corría."""
    return "?" + re.sub(r"[^\w.:+-]", "_", str(comm or ""))[:16]


def not_refused(items) -> set[tuple[str, str]]:
    """(unidad, poder) que se sabe que usa un programa sin ruta: no se podría dejar pasar solo a él, así que ahí se apunta."""
    return {(p[0], p[2]) for p in map(split_item, items) if p and p[1].startswith("?")}


def split_item(it) -> tuple[str, str, str] | None:
    if not isinstance(it, str) or len(it) > 4400 or "\n" in it:
        return None
    unit, _, rest = it.partition("|")
    exe, _, name = rest.rpartition("|")
    if not unit or "/" in unit or name not in POWERS:
        return None
    if bpfasks.is_image(unit) and name != bpfasks.NAME:
        return None
    fits = rareasks.asked(exe, name) is not None if name in rareasks.VALUED else bpfasks.asked(exe) is not None \
        if name == bpfasks.NAME else exe.startswith(("/", "?"))
    return (unit, exe, name) if fits else None


def split_script(it) -> tuple[str, str] | None:
    """(unidad, guion) de un elemento de SCRIPTS; el guion es su ruta o, si no se supo, su nombre."""
    if not isinstance(it, str) or len(it) > 4400 or "\n" in it:
        return None
    unit, _, path = it.partition("|")
    return (unit, path) if path and _FOR_OTHERS_RE.match(unit) else None


# ── los servicios que ejecutan lo que cada cuenta les deja ───────────────────
_FOR_OTHERS_RE = re.compile(r"^(?:cron|crond|anacron|atd)\.service$")
_CRON_FILES = ("/etc/crontab", "/etc/anacrontab")
_CRON_DIRS = ("/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron")
_CRON_PARTS = ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")


def runs_for_others(unit: str) -> bool:
    return bool(_FOR_OTHERS_RE.match(unit))


def others_script(e: dict) -> bool:
    """¿El guion que leyó puede cambiarlo una cuenta que no es la que lo ejecuta (ni root)? El de cada cuenta en su crontab, no."""
    owner, mode, uid = e.get("owner"), e.get("fmode"), e.get("uid")
    if owner is None or mode is None:
        return False
    if owner not in (0, uid) or mode & 0o002:
        return True
    gid = e.get("fgid")                      # sin saber el grupo: el suyo propio, si el fichero es de la cuenta
    return bool(mode & 0o020) and (gid not in (0, owner) if gid is not None else owner == 0)


def _named_by(pid: int, name: str) -> list[str]:
    """Lo que nombra la línea de órdenes de ese proceso y se llama así, con su directorio de trabajo."""
    try:
        with open(f"/proc/{int(pid)}/cmdline", "rb") as f:
            args = f.read(65536).decode("utf-8", "surrogateescape").split("\0")[1:]
        cwd = os.readlink(f"/proc/{int(pid)}/cwd")
    except OSError:
        return []
    return [os.path.normpath(os.path.join(cwd, a)) for a in args if a.rpartition("/")[2][:15] == name]


def _named_by_cron(name: str, root: str = "") -> list[str]:
    from arx.modules import users
    from arx.textio import textlines
    files, out = [*_CRON_FILES], [f"{d}/{n}" for d in _CRON_PARTS for n in _names(root + d) if n[:15] == name]
    files += [f"{d}/{n}" for d in _CRON_DIRS for n in _names(root + d)[:256]]
    for file in files:
        for line in textlines(users._read(root + file) or ""):
            if name in line and not line.lstrip().startswith("#"):
                out += [p for p in users.cron_command_paths(line) if p.rpartition("/")[2][:15] == name]
    return list(dict.fromkeys(out))


def script_path(e: dict, root: str = "") -> tuple[str | None, int | None]:
    """(ruta, grupo) del guion que leyó, si se sabe: lo que nombra su línea de órdenes, si aún vive, o los crontabs, y que sea
    ese mismo fichero (su inodo)."""
    from arx.modules import fusefence
    name, ino = str(e.get("comm2") or ""), e.get("a")
    if not name or not ino:
        return None, None
    for get in ((lambda: _named_by(e.get("pid") or 0, name)), (lambda: _named_by_cron(name, root))):
        for p in get():
            st = fusefence.safe_stat(root + p)
            if st is not None and st.st_ino == ino:
                return p, st.st_gid
    return None, None


_seen_runs: dict[tuple, None] = {}           # (pid, nacimiento, programa): el primer guion de cada uno es el suyo


def _script_known(unit: str, path: str) -> bool:
    if f"{unit}|{path}" in _known:
        return True
    if path.startswith("/"):
        return False
    return any((got := split_script(i)) and got[0] == unit and got[1].rpartition("/")[2][:15] == path for i in _known)


def _script_finding(e: dict, target: dict, who: str, user) -> list[dict]:
    """Un guion que cron o at ejecutan y que puede cambiar otra cuenta: se aprende y se avisa, uno por guion; no se niega."""
    unit = stable(e["unit"])
    run = (e.get("pid"), e.get("birth_ns"), e.get("exe"))
    if run in _seen_runs or not others_script(e):
        return []
    if e.get("birth_ns"):
        _seen_runs[run] = None
        while len(_seen_runs) > 512:
            _seen_runs.pop(next(iter(_seen_runs)))
    path = e.get("script") if isinstance(e.get("script"), str) else None
    path = path if path and path.startswith("/") and "\n" not in path else str(e.get("comm2") or "")
    if not path or _script_known(unit, path) or told(e, "profile"):
        return []
    tell(e, "kernel")
    return [{"kind": "unit_power", "sev": "low",
             "detail": tr("{who} ran {name} from {unit}: a file that an account other than the one it runs as can change",
                          who=who, name=path, unit=unit),
             "why": tr("whoever can change that file decides what the scheduled job does, with the permissions of the account it "
                       "runs as") + ". " + tr("If it is yours, arx accept keeps that script as known; if not, give the file to "
                                              "the account that runs it and take the write permission from the rest"),
             "target": {**target, "unit": unit, "power": "scriptw", "file": path},
             "fp_key": f"unit_power|script|{unit}|{path}", "set": SCRIPTS, "item": f"{unit}|{path}"}]


def since_key(name: str) -> str:
    return f"power_{name}_since"


def matured(base: dict, name: str, now=None) -> bool:
    """¿Terminó de aprenderse ese poder? La base sellada y madura, y LEARN_DAYS desde que se mira ese poder en esta máquina:
    al actualizar, un poder nuevo se aprende igual que se aprendió lo demás."""
    from datetime import datetime, timedelta, timezone
    from arx.modules import baseline
    meta = base.get("meta") or {}
    if not meta.get("sealed") or baseline.in_maturation(base):
        return False
    since = baseline._parse(meta.get(since_key(name)))
    if since is None:
        return False
    days = rareasks.DAYS if name in SLOW else LEARN_DAYS
    return baseline._maturation_hwm(now or datetime.now(timezone.utc)) - since > timedelta(days=days)


def learning(base: dict, f: dict) -> bool:
    """¿Es de un poder que aún se está aprendiendo? Sin `item` no se aprende, pero tampoco se avisa."""
    if f.get("kind") != "unit_power":
        return False
    got = split_item(f.get("item")) if f.get("set") != SCRIPTS else None
    name = got[2] if got else (f.get("target") or {}).get("power")
    if name not in POWERS:
        return False
    if not matured(base, name):
        return True
    if got is None:
        return False
    from arx.modules import unitstart
    target = f.get("target") or {}
    unit = str(target.get("unit") or got[0])
    if name == bpfasks.NAME and (told := bpfasks.learning(unit)) is not None:
        return told
    return observing(unit) or unitstart.starting(unit, name, target.get("pid"), _live["since"])


SEED_S = 6 * 3600.0
_seeded: dict = {"at": None, "since": None}


def already(base: dict) -> list[str]:
    """Con los programas ya puestos, lo que los servicios en marcha hicieron antes: se apunta como aprendido lo de los poderes
    que aún se aprenden y lo de las unidades que se siguen observando. Devuelve lo nuevo. De paso, qué servicios ya se vieron
    arrancar (unitstart)."""
    import time
    from arx.modules import baseline, profile, response, unitstart
    since = _live["since"]
    if not since:
        return []
    prof = profile.load()
    unitstart.sweep(services(prof), since)
    now = time.monotonic()
    if _seeded["since"] == since and now - _seeded["at"] < SEED_S:
        return []
    open_, known, new = {n for n in POWERS if not matured(base, n)}, set((base.get("sets") or {}).get(SET) or ()), []
    for it in sorted(unitstart.running() - known):
        unit, _exe, name = split_item(it)
        if name in since and (name in open_ or observing(unit, prof)) and baseline.accept(SET, it):
            keep_key(it)
            new.append(it)
    if new:
        response.record({"kind": "adopted_while_maturing", "sev": "info", "detail": tr(
            "adopted while the baseline matures, already in use by running services: {items}", items=", ".join(new[:8]) +
            (f" +{len(new) - 8}" if len(new) > 8 else ""))})
    _seeded.update(at=now, since=dict(since))         # al final: lo que no se llegó a apuntar se repite en la vuelta siguiente
    return new


def mark_since(base: dict) -> None:
    from arx.modules import baseline
    for name in POWERS:
        if not (base.get("meta") or {}).get(since_key(name)):
            baseline.mark_cobred_since(since_key(name))


def services(prof: dict | None = None) -> dict[str, dict[str, list]]:
    """{unidad de segundo nivel: {servicio: [sus unidades, ¿terminó de observarse?]}}, según el perfil. Las instancias de una
    plantilla son un servicio, y basta con haber observado una."""
    from arx.modules import profile
    out: dict[str, dict[str, list]] = {}
    for cg, s in ((prof if prof is not None else profile.load()).get("subjects") or {}).items():
        unit, level = str((s or {}).get("unit") or cg.rpartition("/")[2]), second_level(cg)
        if not level or is_container(level):
            continue
        row = out.setdefault(level, {}).setdefault(stable(unit), [[], False])
        row[0].append(unit)
        row[1] = row[1] or s.get("status") == "watching" and not profile._OBSERVE_ONLY.match(unit) \
            and not profile._EXEC_FREE.match(unit)
    return out


def observed(prof: dict | None = None) -> list[str]:
    """Las unidades que el perfil ya terminó de observar, con todos los servicios que tienen dentro: solo a esas se les niega
    algo."""
    return sorted(level for level, kinds in services(prof).items() if all(done for _units, done in kinds.values()))


def observing(unit: str, prof: dict | None = None) -> bool:
    """¿Sigue el perfil observando algún servicio de esa unidad? El que se acaba de instalar aún no está en él: cuenta si su
    unidad está escrita en la máquina; una de systemd-run no se aprende."""
    from arx.modules import profile
    if not unit or is_container(unit) or stable(unit).startswith("run-"):
        return False
    known = [k for level, k in services(prof).items() if stable(level) == stable(unit)]
    if known:
        return any(not done and not profile._OBSERVE_ONLY.match(n) and not profile._EXEC_FREE.match(n)
                   for kinds in known for n, (_units, done) in kinds.items())
    return unit.endswith(".service") and not profile._OBSERVE_ONLY.match(unit) and not profile._EXEC_FREE.match(unit) \
        and bool(_unit_texts(unit, tuple(d for d in _UNIT_DIRS if not d.endswith("/transient"))))


def state(base: dict, prof: dict | None = None) -> dict:
    """Lo que se manda al gate: lo aprendido, las unidades observadas, los poderes que ya no se están aprendiendo y, en `hold`,
    «unidad|poder|por qué» de lo que todavía no se puede negar: sin un arranque visto, o porque lo aprendido no cabe."""
    from arx.modules import profile, unitstart
    prof = prof if prof is not None else profile.load()
    on = [n for n in POWERS if matured(base, n)]
    items = {i for i in ((base.get("sets") or {}).get(SET) or ()) if split_item(i)}
    items |= _profile_items(prof)
    if proctrace.NAME in on:
        items |= proctrace.engines(services(prof))
    items = sorted(items)
    _known.clear()
    _known.update(items)
    _known.update(i for i in ((base.get("sets") or {}).get(SCRIPTS) or ()) if split_script(i))
    units = observed(prof)[:MAX] if on else []
    boxes = bpfasks.sweep(_live["since"][bpfasks.NAME]) if bpfasks.NAME in _live["since"] else {}
    hold = {(u, n, "start") for u, n in unitstart.unseen(services(prof), units, on)} if units else set()
    if bpfasks.NAME in on:
        units = (units + bpfasks.observed())[:MAX]
        hold |= bpfasks.waits(units, items)
    hold |= {(p[0], p[2], "room") for p in map(split_item, items[MAX:]) if p}
    return {"v": VERSION, "items": items[:MAX], "units": units, "on": on, "hold": sorted("|".join(h) for h in hold),
            "keys": {p: k for p, k in kept_keys().items() if any(f"|{p}|" in i for i in items)},
            "boxes": {str(n): u for n, u in sorted(boxes.items())}}


def _profile_items(prof: dict) -> set[str]:
    """Los intérpretes con los que el perfil ya sabe (aprendido o aceptado) que un servicio lee guiones de un sitio escribible:
    lo que se decidió allí vale aquí."""
    pairs = {(cg, k) for cg, s in (prof.get("subjects") or {}).items() for k in (s or {}).get("writable_scripts") or ()}
    pairs |= {(cg, k) for cg, keys in (prof.get("writable_scripts") or {}).items() for k in keys or ()}
    pairs = {(second_level(cg), k) for cg, k in pairs if isinstance(k, str) and not k.startswith("|") and second_level(cg)}
    if not pairs:
        return set()
    paths: dict[str, list] = {}
    for p, bits in interpreters().items():
        if bits & _ks().X_SCRIPT:
            paths.setdefault(p.rpartition("/")[2], []).append(p)
    return {item(unit, p, "scriptw") for unit, k in pairs for p in paths.get(k, ()) if not is_container(unit)}


_live: dict = {"units": frozenset(), "refuses": frozenset(), "hold": frozenset(),
               "since": {}}      # lo que el gate dijo que niega, a quién, y desde cuándo tiene puesto cada programa
_told: dict[tuple, float] = {}                                    # (pid, programa) → cuándo se avisó, y quién (perfil o núcleo)
TOLD_S = 120.0


def answered(msg: dict | None, reply) -> None:
    """La respuesta del gate a lo que se le mandó: qué poderes niega ahora mismo."""
    names = reply.get("powers_refused") if isinstance(reply, dict) else None
    _live.update(units=frozenset((msg or {}).get("units") or ()),
                 refuses=frozenset(n for n in names if n in POWERS) if isinstance(names, list) else frozenset(),
                 hold=held(msg))
    since = reply.get("powers_since") if isinstance(reply, dict) else None
    if isinstance(since, dict):
        _live["since"] = {n: float(at) for n, at in since.items() if n in POWERS and isinstance(at, (int, float))}


def held(msg) -> frozenset:
    """(unidad, poder) de lo que el mensaje dice que todavía no se niega."""
    return frozenset(tuple(str(h).split("|")[:2]) for h in (msg or {}).get("hold") or ())


def decides(ev: dict) -> bool | None:
    """¿Decide el núcleo este guion, al abrirlo el intérprete? Entonces el perfil no lo juzga después: si no lo negó es que
    vale, y si lo negó ya hay un hallazgo. Solo si consta que niega a esa unidad y que mira ese intérprete y ese fichero.
    None: el proceso ya terminó y no se sabe (el perfil espera un barrido al registro del núcleo)."""
    unit, exe, path = second_level(ev.get("unit") or ""), str(ev.get("exe") or ""), str(ev.get("script") or "")
    if "scriptw" not in _live["refuses"] or unit not in _live["units"] or not path.startswith("/") \
            or not exe.startswith(_DIRS):
        return False
    if item(unit, exe, "scriptw") in _known or (stable(unit), "scriptw") in not_refused(_known) | _live["hold"]:
        return False                                      # el núcleo lo deja pasar: el perfil juzga como siempre
    import stat
    import time
    pid = ev.get("pid")
    try:
        prog, root = os.stat(exe), f"/proc/{int(pid)}/root"
    except (OSError, TypeError, ValueError):
        return False
    runs = fusefence.stat_proc_exe(int(pid))
    if runs is not None and (runs.st_dev, runs.st_ino) != (prog.st_dev, prog.st_ino):
        return False                                      # el de su caja, que se llama igual que el de aquí
    st = fusefence.safe_stat(root + path)
    if st is None:
        try:
            os.readlink(f"/proc/{int(pid)}/exe")
        except OSError:
            return None
        return False
    return stat.S_ISREG(st.st_mode) and bool(st.st_uid or st.st_mode & 0o022) and prog.st_ctime < time.time() - FRESH_S - 60


def tell(ev: dict, who: str) -> None:
    """`who` («profile» o «kernel») ya avisó de lo que hizo este proceso."""
    import time
    now = time.monotonic()
    for k in [k for k, at in _told.items() if now - at > TOLD_S] if len(_told) > 256 else ():
        del _told[k]
    _told[ev.get("pid"), str(ev.get("exe") or "").rpartition("/")[2], who] = now


def told(ev: dict, who: str) -> bool:
    import time
    at = _told.get((ev.get("pid"), str(ev.get("exe") or "").rpartition("/")[2], who))
    return at is not None and time.monotonic() - at <= TOLD_S


def mark(new: bool = False) -> str:
    """El fichero que cambia al aceptar un poder: el guardián lo vigila y se lo manda al gate sin esperar al barrido."""
    import time
    from arx import config
    path = config.state_dir() / MARK
    if new or not path.exists():
        config.write_json(path, {"at": time.time(), "keys": kept_keys()})
    return str(path)


def kept_keys() -> dict[str, str]:
    """{ejecutable: su clave cuando se aceptó o se aprendió}: lo que ya no es el fichero de su paquete vale mientras no cambie."""
    from arx import config
    got = config.read_json(config.state_dir() / MARK, {})
    keys = got.get("keys") if isinstance(got, dict) else None
    return {str(p): str(k) for p, k in keys.items()} if isinstance(keys, dict) else {}


def keep_key(it: str) -> None:
    """Apunta la clave de ahora del ejecutable de ese elemento, si es de los que se comparan con su paquete."""
    import time
    from arx import config
    got = split_item(it)
    if got is None or not got[1].startswith(_SYSTEM) and not _SNAP_RE.match(got[1]):
        return
    k, keys = _ks().exe_key_of(got[1]), kept_keys()
    if k is not None and keys.get(got[1]) != k.hex():
        keys.pop(got[1], None)
        keys[got[1]] = k.hex()
        config.write_json(config.state_dir() / MARK, {"at": time.time(), "keys": dict(list(keys.items())[-MAX:])})


def accept(it: str) -> bool:
    """Lo acepta una persona: a la base y, si es de guiones, también al perfil, que mira lo mismo después."""
    from arx.modules import baseline, profile
    if split_script(it):                                  # aquí no hay nada que dejar de negar
        if not baseline.accept(SCRIPTS, it):
            return False
        _known.add(it)
        return True
    got = split_item(it)
    if got is None or not baseline.accept(SET, it):
        return False
    if got[2] == "scriptw":
        profile.accept_power(got[0], got[1].rpartition("/")[2])
    try:
        keep_key(it)
        mark(True)
    except OSError:
        pass                                              # llega con el barrido siguiente
    return True


def valid(msg) -> dict | None:
    """El mismo mensaje, ya mirado; None si falta, está roto o es de otra versión (entonces solo se apunta)."""
    if not isinstance(msg, dict) or msg.get("v") != VERSION \
            or not all(isinstance(msg.get(k), list) for k in ("items", "units", "on")):
        return None
    if not all(split_item(i) for i in msg["items"]) or not all(n in POWERS for n in msg["on"]) \
            or not all(isinstance(u, str) and u and "/" not in u for u in msg["units"]):
        return None
    hold, keys, boxes = msg.get("hold") or [], msg.get("keys") or {}, bpfasks.valid_boxes(msg.get("boxes") or {})
    if boxes is None or not isinstance(hold, list) or not isinstance(keys, dict) \
            or not all(isinstance(h, str) and h.count("|") == 2 and h.split("|")[1] in POWERS for h in hold):
        return None
    if len(msg["items"]) > MAX:                           # lo que no cabe no se puede dejar pasar: ahí no se niega
        hold = [*hold, *(f"{p[0]}|{p[2]}|room" for p in map(split_item, msg["items"][MAX:]))]
    return {"v": VERSION, "items": msg["items"][:MAX], "units": msg["units"][:MAX], "on": list(msg["on"]),
            "hold": sorted(set(hold)), "keys": {str(p): str(k) for p, k in list(keys.items())[:MAX]},
            "boxes": boxes}


_known: set[str] = set()           # lo aprendido, en el proceso del guardián: lo que ya no es un hallazgo


_VERSIONED = re.compile(r"^([a-z][a-z.+-]*?)(\d+(?:\.\d+)*)$")


def successor(path: str, wait: dict | None = None) -> str | None:
    """El mismo programa en su versión siguiente (python3.11 → python3.12) cuando el de antes ya no está: solo si hay uno, en
    el mismo directorio, y su paquete lo instaló tal cual. Si eso aún no se sabe, lo dice en `wait`."""
    d, _, base = path.rpartition("/")
    m = _VERSIONED.match(base)
    if not m or os.path.lexists(path):
        return None
    try:
        near = [f"{d}/{n}" for n in os.listdir(d or "/")
                if (g := _VERSIONED.match(n)) and g.group(1) == m.group(1) and g.group(2).count(".") == m.group(2).count(".")]
    except OSError:
        return None
    near = [p for p in near if not os.path.islink(p)]
    said = _ks().file_verdicts(near).get(near[0]) if len(near) == 1 else ""
    if said is None and wait is not None:
        wait[path] = "package"
    return near[0] if said == "ok" else None


_SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")
_good: dict[str, frozenset] = {}      # ruta → sus claves, la última vez que se supo que valían


def snap_dirs(paths) -> dict[str, tuple]:
    """{directorio del snap: sus revisiones montadas}: cambia antes de que arranque nada de la nueva."""
    dirs = {m[1] for m in map(_SNAP_RE.match, paths) if m}
    return {d: tuple(sorted(n for n in _names(d) if re.fullmatch(r"x?[1-9][0-9]*", n))) for d in sorted(dirs)}


def _candidates(path: str, wait: dict) -> list[tuple[str, str | None]]:
    """[(fichero de ahora, qué dice quien lo instaló)] de una ruta aprendida: «ok», «altered», «unowned» (de ningún paquete) o
    None si todavía no se sabe. De un snap, el de cada revisión montada, que verifica snapwrote."""
    m = _SNAP_RE.match(path)
    if not m:
        real = successor(path, wait) or path
        if not real.startswith(_SYSTEM) or real.startswith("/usr/local/"):
            return [(real, "unowned")]
        return [(real, _ks().file_verdicts([real]).get(real))]
    from arx.modules import snapwrote
    out = []
    for rev in snap_dirs([path])[m[1]]:
        real = os.path.realpath(f"{m[1]}/{rev}/{m[3]}")
        if rev.startswith("x"):                           # instalada a mano desde un fichero: no la firma nadie
            out.append((real, "unowned"))
        elif os.path.lexists(real):
            who = snapwrote.program(real, wait=False)
            out.append((real, "ok" if who else "altered" if who is False and snapwrote.summed(real) else None))
    return out


def exe_keys(paths, key_of, kept: dict | None = None, wait: dict | None = None) -> dict[str, frozenset]:
    """{ruta: sus claves de ahora}. La clave cambia con cada actualización y se recalcula en cada pasada: lo aprendido vale para
    el fichero nuevo si es el que instaló su paquete (o la tienda de snaps); lo que no es de un paquete vale por su ruta, y lo
    que ya no es como lo instaló su paquete, mientras sea el que se aceptó (`kept`). Lo que ahora no se puede comprobar vale si
    es el mismo de la última vez; si no, sale en `wait`: ruta → por qué."""
    kept, wait, paths = kept or {}, {} if wait is None else wait, set(paths)
    out: dict[str, frozenset] = {}
    if paths:                                             # todos de una vez: se recuerda junto
        _ks().file_verdicts(sorted(p for p in paths if p.startswith(_SYSTEM) and not p.startswith("/usr/local/")))
    for p in sorted(paths):
        good = set()
        for real, said in _candidates(p, wait):
            k = key_of(real)
            if k is None:
                if os.path.lexists(real):
                    wait[p] = "package"
            elif said in ("ok", "unowned") or kept.get(p) == k.hex() or said is None and k in _good.get(p, ()):
                good.add(k)
            elif said is None:
                wait[p] = "snap" if _SNAP_RE.match(p) else "package"
        if good:
            out[p] = frozenset(good)
    for p in set(_good) - paths:
        del _good[p]
    _good.update(out)
    return out


def entries(msg: dict | None, key_of, seen=(), now: float = 0.0, notes: set | None = None) -> dict[bytes, int]:
    """Lo que va al mapa `powers`: lo aprendido, las unidades observadas (clave de ejecutable a cero) y, en la clave toda a
    cero, desde cuándo un ejecutable es reciente. `seen`: los nombres que apuntó el núcleo, para las instancias sueltas. En
    `notes`, (unidad, poder, por qué) de lo que por ahora no se niega."""
    msg, notes = valid(msg), set() if notes is None else notes
    if msg is None:
        return {}
    alias: dict[str, set] = {}
    for n in seen:
        if stable(n) != n and not _RANDOM_RE.match(n):
            alias.setdefault(stable(n), set()).add(n)
    parts, wait = [split_item(i) for i in msg["items"]], {}
    keys = exe_keys({p[1] for p in parts if p[1].startswith("/")}, key_of, msg["keys"], wait)
    notes.update(tuple(h.split("|")) for h in msg["hold"])
    notes.update((unit, name, wait[exe]) for unit, exe, name in parts if exe in wait)
    out: dict[bytes, int] = {}
    for unit, name, key, how in (*rareasks.learned(parts, alias), *bpfasks.learned(parts, msg["boxes"], alias)):
        if len(out) + 1 >= 2 * MAX:
            notes.add((unit, name, "room"))
        else:
            out[key] = how
    for unit, exe, name in parts:
        for u in {unit} | alias.get(unit, set()) if exe in keys else ():
            new = {raw_name(u) + struct.pack("<Q", POWERS[name][0]) + k for k in keys[exe]}
            if len(out) + len(new) >= 2 * MAX:
                notes.add((unit, name, "room"))
            else:
                out.update(dict.fromkeys(new, 1))
    noted = not_refused(msg["items"]) | {n[:2] for n in notes}
    rows = [(u, n) for u in msg["units"] for n in msg["on"] if n == bpfasks.NAME or not bpfasks.is_image(u)]
    rows += [(u, n) for u in rareasks.judged() for n in msg["on"] if n in rareasks.VALUED]
    for u, name in rows:
        for raw in {u} | alias.get(u, set()) if (stable(u), name) not in noted else ():
            if len(out) + 1 >= 2 * MAX:
                notes.add((stable(u), name, "room"))
            else:
                out[bpfasks.observed_key(raw) if bpfasks.is_image(raw) else
                    raw_name(raw) + struct.pack("<Q", POWERS[name][0]) + bytes(24)] = 1
    if now:
        out[bytes(KEY)] = int(now) - FRESH_S
    return out


def notes_text(notes) -> list[str]:
    """Lo que por ahora solo se apunta, y qué hace falta para que se niegue."""
    by: dict[str, set] = {}
    for n in notes or ():
        if isinstance(n, (list, tuple)) and len(n) == 3:
            by.setdefault(str(n[2]), set()).add(str(n[0]))
    said = {"start": tr("only recorded until their next start is seen whole"),
            "snap": tr("only recorded while the snap they run from is checked"),
            "package": tr("only recorded until their package answers for the program they run"),
            "version": tr("only recorded for a day, as they or the kernel have just been updated"),
            "room": tr("only recorded: what they were learned doing does not fit in the kernel table")}
    out = []
    for why in (w for w in said if w in by):
        units = sorted(by[why])
        out.append(f"{said[why]}: {', '.join(units[:8])}" + (f" +{len(units) - 8}" if len(units) > 8 else ""))
    return out


# ── los intérpretes ──────────────────────────────────────────────────────────
_DIRS = ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin")
_INTERP_RE = re.compile(r"^(?:python(?:\d(?:\.\d+)?)?|perl[0-9.]*|ruby[0-9.]*|php(?:-fpm|-cgi)?[0-9.]*|bash|dash|sh|lua[0-9.]*|"
                        r"tclsh[0-9.]*|gawk|mawk|nawk|original-awk|awk)$")
_MODPHP = ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules")
_inside = Memo(ttl=86400, retry=300, retry_max=3600, size=256)      # (ruta, texto, versión del fichero) → ¿está?


def _contains(path: str, needle: bytes) -> bool:
    """¿Está ese texto en el fichero? Por trozos, y una vez por versión del fichero. Lo que no se puede saber, que sí: es no
    mirar a ese programa."""
    def look() -> bool:
        fd = fusefence.safe_open(path)
        if fd is None:
            raise OSError(path)
        with open(fd, "rb") as fh:
            tail, hit = b"", False
            while not hit and (block := fh.read(1 << 18)):
                hit, tail = needle in tail + block, block[-len(needle):]
        return hit

    st = fusefence.safe_stat(path)
    return st is None or bool(_inside.get((path, needle, statsig.sig(st)), look, unknown=True))


_listed = Memo(ttl=86400, size=64)      # (directorio, qué se busca, versión del directorio) → los nombres que hay


def _names_in(d: str, what, wanted) -> tuple[str, ...]:
    """Los nombres de ese directorio que cumplen `wanted` (`what` lo identifica). Se lista una vez por versión del directorio:
    crear, borrar o cambiar de nombre una entrada la mueve, y uno que acaba de cambiar se lista siempre."""
    st = fusefence.safe_stat(d)
    if st is None:
        return ()
    return _listed.get((d, what, statsig.sig(st)), lambda: tuple(n for n in os.listdir(d) if wanted(n)), unknown=())


def _like(d: str, start: str, end: str = "") -> list[str]:
    return [f"{d}/{n}" for n in _names_in(d, (start, end), lambda n: n.startswith(start) and n.endswith(end))]


def _libs(stem: str) -> list[str]:
    where = [*_like("/usr/lib", "", "-linux-gnu"), "/usr/lib64", "/usr/lib", "/usr/local/lib"]
    return [p for d in where for p in _like(d, stem) if not os.path.islink(p)]


_PHP_INI = ("/etc/php", "/etc/php.d", "/etc/php.ini", "/etc/php-fpm.d", "/etc/php-fpm.conf", "/usr/local/etc")
_PHP_LINE = re.compile(r"^\s*(?:php_(?:admin_)?(?:value|flag)\s*\[)?\s*opcache\.(jit|jit_buffer_size)\s*\]?\s*=\s*[\"']?([\w.-]*)", re.I)


def php_jit(roots=_PHP_INI) -> bool:
    """¿Enciende alguien el JIT de php? Hace falta un hueco para él (opcache.jit_buffer_size) y no haberlo apagado."""
    size = jit = None
    files = []
    for root in roots:
        if os.path.isfile(root):
            files.append(root)
        for d, _dirs, names in fswalk.tree(root, 4096):
            files += [os.path.join(d, n) for n in names if n.endswith((".ini", ".conf"))]
    for path in files[:512]:
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read(1 << 20)
        except OSError:
            continue
        for line in text.split("\n"):
            m = _PHP_LINE.match(line)
            if m and m.group(1).lower() == "jit":
                jit = bool(jit) or m.group(2).lower() not in ("0", "off", "disable", "no", "false", "")
            elif m:
                size = bool(size) or m.group(2).strip("0KkMmGg") != ""
    return bool(size) and jit is not False or bool(jit) and size is not False


def _jit_off(path: str) -> bool:
    """¿Se compiló ese python con el JIT dentro pero apagado (`yes-off`, lo que traen las distribuciones)?"""
    stem = re.search(r"3\.\d+", path.rpartition("/")[2])
    root = path.rpartition("/bin/")[0]
    homes = [h for lib in ("lib", "lib64")
             for h in ([f"{root}/{lib}/python{stem.group(0)}"] if stem else _like(f"{root}/{lib}", "python3"))]
    conf = [p for h in homes for p in _like(h, "_sysconfigdata_", ".py")]
    return bool(conf) and all(_contains(p, b"experimental-jit=yes-off") for p in conf)


def _jits(path: str, name: str) -> bool:
    if name.startswith("python"):
        m = re.search(r"3\.(\d+)", path.rpartition("/")[2])
        if m and int(m.group(1)) < 13:
            return False
        return any(_contains(p, b"PYTHON_JIT") for p in (path, *_libs("libpython3."))) and not _jit_off(path)
    if name.startswith("ruby"):
        return any(_contains(p, b"--yjit") for p in (path, *_libs("libruby")))
    return name.startswith("php") and php_jit()


def _running(proc: str = "/proc") -> set[str]:
    """Los intérpretes que corren ahora desde otro sitio (el venv de un servicio con su copia de python, uv, conda). Solo si
    esa ruta es aquí el mismo fichero que corre: la de un contenedor nombra otra cosa."""
    out: set[str] = set()
    try:
        pids = [n for n in os.listdir(proc) if n.isdigit()]
    except OSError:
        return out
    for n in pids:
        try:
            exe = os.readlink(f"{proc}/{n}/exe")
        except OSError:
            continue
        if exe in out or exe.startswith(_DIRS) or not _INTERP_RE.match(exe.rpartition("/")[2]):
            continue
        here, there = fusefence.safe_stat(exe), fusefence.safe_stat(f"{proc}/{n}/exe")
        if here and there and (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino):
            out.add(exe)
    return out


def interpreters(dirs=_DIRS) -> dict[str, int]:
    """{ruta: X_INTERP | X_SCRIPT} de los intérpretes instalados. X_INTERP, los que no generan código por su cuenta; X_SCRIPT,
    los que leen su programa de un fichero (con su familia, que dice cómo se lee su línea de órdenes). Aquí no se comprueba el paquete: estar en la lista es que se le mire, no una
    excepción."""
    ks = _ks()
    from arx.modules import execwatch

    def reads(n: str) -> bool:
        return bool(execwatch._SCRIPT_INTERPRETER_RE.match(n)) or n.startswith("php-")

    out: dict[str, int] = {}
    for d in dirs:
        for n in _names_in(d, "interpreters", lambda n: _INTERP_RE.match(n) or reads(n)):
            interp, script = _INTERP_RE.match(n), reads(n)
            p = os.path.realpath(f"{d}/{n}")
            if not os.path.isfile(p) or p.rpartition("/")[2] in ("busybox", "coreutils", "pypy3", "luajit"):
                continue
            bits = (ks.X_INTERP if interp and not _jits(p, n) else 0) | (ks.X_SCRIPT if script else 0)
            if script and not out.get(p, 0) & ks.X_SCRIPT:
                bits |= family(n) << ks.X_FAMILY_SHIFT
            if bits:
                out[p] = out.get(p, 0) | bits
    for p in sorted(_running())[:64]:
        n = p.rpartition("/")[2]
        out[p] = (0 if _jits(p, n) else ks.X_INTERP) | (ks.X_SCRIPT | family(n) << ks.X_FAMILY_SHIFT if reads(n) else 0)
    for d in _MODPHP:
        try:
            if any(n.startswith("libphp") for n in os.listdir(d)) and not php_jit():
                for p in ("/usr/sbin/apache2", "/usr/sbin/httpd"):
                    if os.path.isfile(p):
                        out[os.path.realpath(p)] = ks.X_INTERP
        except OSError:
            continue
    return out


# ── el programa de un proceso que ya acabó ──────────────────────────────────
_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient", "/run/systemd/generator",
              "/usr/lib/systemd/system", "/lib/systemd/system")
_INPUT_RE = re.compile(r"^\s*StandardInput(?:Text|Data)\s*=\s*\S", re.M)
_EXEC_RE = re.compile(r"^\s*Exec(?:Start|Reload|Stop)\w*\s*=\s*[-@:+!|]*(/\S+)", re.M)
_found: dict[tuple, str | None] = {}


def _unit_dirs(unit: str, dirs=_UNIT_DIRS) -> list[str]:
    """Los directorios de los programas que arranca esa unidad, según sus ficheros."""
    return list(dict.fromkeys(os.path.dirname(m) for text in _unit_texts(unit, dirs) for m in _EXEC_RE.findall(text)))


def _unit_texts(unit: str, dirs=_UNIT_DIRS) -> list[str]:
    """Lo que dicen los ficheros de esa unidad."""
    out = []
    for name in dict.fromkeys((unit, stable(unit))):
        for d in dirs:
            for path in [f"{d}/{name}"] + sorted(f"{d}/{name}.d/{n}" for n in _names(f"{d}/{name}.d") if n.endswith(".conf")):
                try:
                    with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
                        out.append(fh.read(1 << 18))
                except OSError:
                    continue
    return out


def own_input(e: dict, dirs=_UNIT_DIRS) -> bool | None:
    """¿Lo que leyó ese servicio por su entrada estándar es lo que trae escrito su unidad? None: su unidad ya no está."""
    if e.get("b") != BY_STDIN or not str(e.get("comm2") or "").startswith("memfd:data-fd") or not e.get("unit"):
        return False
    texts = _unit_texts(e["unit"], dirs)
    return any(_INPUT_RE.search(t) for t in texts) if texts else None


def _names(d: str) -> list[str]:
    try:
        return os.listdir(d)
    except OSError:
        return []


def exe_path(raw: bytes | None, ino: int, mountinfo: str | None = None) -> str | None:
    """La ruta que apuntó el núcleo de un ejecutable (`_note_exe`), vista desde aquí: sus nombres llegan hasta la raíz de su
    sistema de ficheros, y dónde está montado (entero o un directorio suyo) lo dice mountinfo. Solo si ahí sigue ese inodo."""
    from arx.modules import kguard
    from arx.textio import textlines
    if not raw or not ino:
        return None
    dev, names = struct.unpack_from("<I", raw)[0], []
    for at in range(16, 16 + EXE_DEPTH * EXE_PART, EXE_PART):
        part = raw[at:at + EXE_PART].split(b"\0", 1)[0]
        if part == b"/":
            break
        if not part or b"/" in part:
            return None
        names.insert(0, part)
    else:
        return None
    hits = []
    for line in textlines(kguard.own_mountinfo() if mountinfo is None else mountinfo):
        f = line.split(" ")
        try:
            major, minor = (int(x) for x in f[2].split(":"))
            root, point = (os.fsencode(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), x)) for x in f[3:5])
        except (ValueError, IndexError):
            continue
        top = [x for x in root.split(b"/") if x]
        if kguard.kernel_dev(major, minor) != dev or len(top) >= len(names) or \
                not all(_same_part(a, c) for a, c in zip(top, names, strict=False)):
            continue
        got = _descend(point, names[len(top):], ino)
        if got is not None:
            hits.append((len(top), got))
    return os.fsdecode(min(hits)[1]) if hits else None


def _same_part(name: bytes, noted: bytes) -> bool:
    """¿Es ese nombre el que se apuntó? Uno largo se apuntó cortado."""
    return name == noted or len(noted) == EXE_PART - 1 and name.startswith(noted)


def _descend(d: bytes, names: list, ino: int) -> bytes | None:
    """El fichero con ese inodo bajando por esos nombres; por cada uno que se apuntó cortado, los que empiezan así."""
    if not names:
        try:
            st = os.lstat(d)
        except OSError:
            return None
        return d if st.st_ino == ino and stat.S_ISREG(st.st_mode) else None
    here = [names[0]] if len(names[0]) < EXE_PART - 1 else sorted(n for n in _names(d) if n.startswith(names[0]))[:64]
    return next((got for n in here if (got := _descend(os.path.join(d, n), names[1:], ino)) is not None), None)


def find_exe(ino, unit: str = "", dirs=(*_DIRS, "/usr/libexec", "/usr/lib/systemd"), unit_dirs=_UNIT_DIRS) -> str | None:
    """El programa con ese inodo donde suelen estar y junto a los que arranca la unidad (dos niveles). Solo si hay uno."""
    if not ino:
        return None
    if (ino, unit) in _found and _found[ino, unit] is not None:
        path = _found[ino, unit]
        try:
            if os.stat(path).st_ino == ino:
                return path
        except OSError:
            pass
    hits, left = set(), 20000
    level = list(dict.fromkeys([*dirs, *_unit_dirs(unit, unit_dirs)]))
    for deep in (True, False):
        below = []
        for d in level:
            try:
                with os.scandir(d) as it:
                    for e in it:
                        left -= 1
                        if e.inode() == ino and e.is_file(follow_symlinks=False) and os.access(e.path, os.X_OK):
                            hits.add(os.path.realpath(e.path))
                        elif e.is_symlink():              # /usr/bin/java, que apunta a /usr/lib/jvm
                            with contextlib.suppress(OSError):
                                if e.stat().st_ino == ino and e.is_file():
                                    hits.add(os.path.realpath(e.path))
                        elif deep and e.is_dir(follow_symlinks=False):
                            below.append(e.path)
            except OSError:
                continue
            if left < 0:
                break
        level = below
    if len(_found) > 512:
        _found.clear()
    _found[ino, unit] = min(hits) if len({os.stat(h).st_dev for h in hits if os.path.exists(h)}) == 1 else None
    return _found[ino, unit]


# ── el hallazgo ──────────────────────────────────────────────────────────────
def findings_for(e: dict, target: dict, who: str, user, verdict: str, cls: str) -> list[dict]:
    name, unit = e["hook"], e.get("unit") or ""
    if name in rareasks.VALUED:
        return rareasks.findings_for(e, target, who, user, verdict, cls)
    if name == bpfasks.NAME:
        return bpfasks.findings_for(e, target, who, user, verdict, cls)
    exe = e.get("exe")
    if cls != "service" or e.get("package_tx") or not unit or is_container(unit):
        return []
    if name == "scriptw" and runs_for_others(unit):
        return _script_finding(e, target, who, user)
    if name != "execmem":
        from arx.modules import profile
        if name == proctrace.NAME and not e.get("denied") and proctrace.watched(e):
            return []                                # la memoria de uno de los que se vigilan: eso ya lo dice kguard
        if profile._EXEC_FREE.match(unit):
            return []                                # lo que corre ahí es de cada cuenta: ni se niega ni es noticia
    what = proctrace.whom(e) if name == proctrace.NAME else e.get("comm2") or "?"
    detail = {
        proctrace.NAME: tr("{who} took hold of another process ({name}), to read its memory or change it, something this service had "
                           "not done before: {verdict}", who=who, name=what, verdict=verdict),
        "execmem": tr("{who} turned memory into code, something this service had not done before: {verdict}", who=who,
                      verdict=verdict),
        "scriptw": tr("{who} read its program from {name}, a file that someone other than root can write, something this "
                      "service had not done before: {verdict}", who=who, name=what, verdict=verdict),
        "libw": tr("{who} loaded {name}, a library that someone other than root can write, something this service had not "
                   "done before: {verdict}", who=who, name=what, verdict=verdict)}[name]
    why = {
        proctrace.NAME: tr("a service has no business in the memory of another one: that is where its passwords and keys are, and a "
                           "way to run code as it"),
        "execmem": tr("this interpreter does not generate code on its own: memory that becomes code is how a program is run "
                      "without ever being a file"),
        "scriptw": tr("a service runs the programs that were installed for it; one that others can write is how an intruder "
                      "gets theirs run"),
        "libw": tr("a service loads the libraries that were installed for it; one that others can write is how an intruder "
                   "gets code into a program that is trusted")}[name]
    exe = exe if isinstance(exe, str) and exe.startswith("/") else unnamed(e.get("comm"))
    out = {"kind": "unit_power", "sev": "high" if e.get("denied") or not _RANDOM_RE.match(unit) else "med", "detail": detail,
           "why": why + ". " + tr("If it is yours, arx accept adds it to this service"),
           "target": {**target, "unit": unit, "power": name, **proctrace.target_of(e, name),
                      **({"file": what} if name not in ("execmem", proctrace.NAME) else {})},
           "fp_key": f"unit_power|{name}|{stable(unit)}|{exe}"}
    out.update(set=SET, item=item(unit, exe, name))
    if e.get("denied"):
        out["why"] += ". " + tr("If the service stopped because of this, start it again after accepting it (systemctl restart "
                                "{unit})", unit=unit)
    elif out["item"] in _known:
        return []                                    # ya aprendido o aceptado: el núcleo aún no lo tenía, o es de systemd-run
    if name == "scriptw":
        if not e.get("denied") and told({**e, "exe": exe}, "profile"):
            return []                                # el perfil ya lo juzgó, y lo paró si tocaba
        tell({**e, "exe": exe}, "kernel")
    return [out]

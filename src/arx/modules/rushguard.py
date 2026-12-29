"""0.1.3 · la primera ráfaga: que lo que se reescribe o se borra deprisa espere a que Arx lo haya mirado.

fanotify solo hace esperar en las carpetas que ya están marcadas, y se marcan cuando algo dio la señal: para entonces quien
va deprisa lleva decenas de ficheros. Estos programas (del gate, en file_open, inode_unlink, inode_rename e inode_setattr; sin
clavar, así que se van con él) cuentan, por proceso y por su padre, los ficheros de las carpetas de datos que ya existían
y que se abren para escribir, se borran, se sustituyen o se acortan por su ruta (truncate). Al llegar a FIRST en WINDOW_S
dejan en un anillo cuáles eran, y la misma llamada espera ahí a la respuesta del gate (BurstGate), WAIT_MS como mucho:

  CLEAR   lo anterior está entero: sigue, y se vuelve a preguntar EVERY ficheros después
  KNOWN   es alguien que trabaja así (git, un servidor de bases de datos de un paquete): no se le cuenta más
  WATCH   no se sabe, o ya hay algo destruido: sus carpetas quedan marcadas (firstcopy) o el fichero abierto para guardarlo
          antes de que se vaya, y cada carpeta nueva y cada borrado preguntan. Entre los demás hijos de su padre, solo los
          borrados: que uno borre no hace sospechoso lo que reescribe otro
  WATCH_KIN  lo mismo, y también para lo que cambien los demás hijos: hay algo destruido, o cambiado que no se sabe
  WATCH_LOSS  lo mismo, y lo que se espere por una respuesta así no gasta el tope de abajo: algo legible ya se perdió

Es una espera dentro de la llamada: nadie queda parado por ella, así que no hay nada que reanudar. Donde el programa no puede
dormir la llamada se repite, y para eso el hilo recibe una parada que se retira en el acto; la que otro mandara (un depurador,
la terminal, systemd, el propio gate) se queda como estaba (`_spin`). Si el gate no contesta, la llamada sigue sola al acabar el
plazo, y tras MISSES seguidas sin respuesta nadie más pregunta durante MUTE_MS (hasta que una llegue a tiempo, de una en una).
Donde no puede dormir y lo pide un anillo de io_uring, que no es una llamada que se pueda repetir, esa operación no se hace: el
anillo recibe EAGAIN tras RING_WAIT_MS, y se dice.
Un proceso, o todos los hijos de otro, no esperan más de SPENT_MS por ventana al borrar y otro tanto con lo demás, contado de
reloj: pasado eso siguen sin esperar, y el gate mira y guarda lo que alcance. Al acortar por la ruta (truncate) solo suma la
espera que se quedó sin respuesta: no hay otro momento en que guardar ese fichero, y casi nadie acorta documentos seguidos. Lo
mismo cuando ya se ha visto perder algo (WATCH_LOSS): un documento o un texto que dejó en su lugar algo ilegible. A
quien ya van a matar no se le hace esperar: su llamada no se hace. Nada pregunta por lo que está fuera de las
carpetas de datos, por lo que el mismo proceso creó ni por lo que solo se lee; un borrado cuenta si es de un documento (DOCS)
o de quien también está creando.

Quien ya destruyó algo se para como siempre (gate.Gate._destroyer_found), también si cada fichero lo cambia un hijo distinto
o si son textos, que no prometen cabecera: se comparan con lo que se guardó de ellos justo antes (GONE_MIN).

La espera da vueltas. En cada una lee un byte del propio proceso con bpf_copy_from_user_task (Linux 5.18), que pasa por el
cond_resched del núcleo: el gate corre aunque solo haya una CPU. Antes de 5.18 es el fallo de página de bpf_copy_from_user
el que cede. Lo demás de la vuelta son los microsegundos que tarda esa función en poner a cero ROOM bytes. Hacen falta
bucles (Linux 5.3) y un anillo en programas que puedan dormir (5.12).
"""
from __future__ import annotations

import collections
import contextlib
import ctypes
import errno
import itertools
import os
import queue
import re
import struct
import threading
import time
import zlib

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import bpfring, exeid, fusefence, hookmode, kbrake, kshield, rushjob

FIRST = 3                 # el tercero en la ventana pregunta: como mucho dos cambiaron sin mirar
FIRST_CHILDREN = 4        # contando lo de todos los hijos de un proceso (uno por fichero)
EVERY = 16                # tras «lo anterior está entero», cada cuántos se vuelve a preguntar
WINDOW_S = 10             # como la de los documentos destruidos (ransomware.DESTROYED_WINDOW_S)
WATCH_S = 120             # como firstcopy.DESTROYER_S
WAIT_MS = 40              # el plazo de la espera
CUT_WAIT_MS = 160         # acortar por la ruta: el fichero entero se copia dentro de la espera
RING_WAIT_MS = 80         # lo de un anillo de io_uring: sus hilos preguntan muchos a la vez, y sin respuesta no se hace
MUTE_MS = 1000            # tras MISSES plazos sin respuesta, nadie pregunta en este rato
MISSES = 3                # plazos seguidos sin respuesta
SIBLING_S = 60            # lo que creó otro hijo del mismo padre hace menos: tampoco es de antes
SPENT_MS = 1000           # lo que se espera como mucho por ventana, y otro tanto para los borrados
CLEAR, WATCH, KNOWN, WATCH_KIN, WATCH_LOSS = 1, 2, 3, 4, 5
OPEN, UNLINK, RENAME, CUT = 1, 2, 3, 4
HOOKS = {"open": OPEN, "unlink": UNLINK, "rename": RENAME, "setattr": CUT}
FMODE_WRITE, FMODE_CREATED = 0x2, 0x100000
ATTR_SIZE, ATTR_FILE, ATTR_OPEN = 1 << 3, 1 << 13, 1 << 15   # iattr.ia_valid: cambia el tamaño; por un descriptor; al abrir
LEVELS = 48               # carpetas que se suben buscando la de datos
SPINS, ROOM = 1800, 1 << 21   # vueltas, y lo que se pide en cada una; manda WAIT_MS
NAMES = 1024              # la ruta desde la carpeta de datos: los nombres, del fichero hacia arriba, con un 0 tras cada uno
NAME_MAX = 256
# tipo, qué, hora (y número de la pregunta), pid, padre, nace, inodo, disco, largo, raíz (inodo, disco), su programa (la clave de
# kshield.exe_key; ceros si no se sabe)
HEAD = struct.Struct("<IIQIIQQIIQQ24s")
RECORD = HEAD.size + NAMES + NAME_MAX
RING = 128 * 4096
# nace, ventana, cuántos, pregunta en, creados, conocido, último, vigilado, carpeta, vigilado al borrar, esperado (borrados y lo
# demás), fin de la última espera
SEEN = struct.Struct("<QQIIIIQQQQQQQ")
KIND_BURST = 6
ROOTS_MAX = 256
LRU_HASH = 9
BPF_F_SLEEPABLE = 1 << 4
HELPER_COPY_FROM_USER_TASK = 191
HELPER_TASK_PT_REGS = 175
HELPER_COPY_FROM_USER, HELPER_RESERVE, HELPER_SUBMIT = 148, 131, 132
ASKS = 1 << 8             # en «qué»: la llamada espera respuesta
KEEPS = 1 << 9            # tocaba preguntar, pero ya esperó bastante: sigue sin esperar
REFUSES = 1 << 10         # la pregunta de ese número acabó sin respuesta, y la operación no se hizo (la de un anillo de io_uring)
SIGKILL_BIT, EINTR = 1 << 8, 4
# donde el gancho no admite un programa que duerme, la llamada se repite hasta la respuesta (`_spin`)
CONT_BIT = 1 << kshield.SIGCONT - 1
NO_REPEAT = 0x200000 | 0x4000 | 0x400 | 0x4     # task.flags: del núcleo (dos clases), volcándose o acabando
IO_WORKER = 0x10          # task.flags: uno de los hilos que el núcleo le pone a un anillo de io_uring
BY_RING = 1 << 11         # en la clave de `waits`
IS_RING, UNSURE = 1, 2    # [RINGED]: lo pide un anillo; la tarea tiene uno, y este núcleo no deja saber si es él quien lo pide
# las llamadas que abren un fichero, en 64 y en 32 bits: open, creat, openat, open_by_handle_at y openat2
OPENS_X86, OPENS_ARM = (2, 85, 257, 304, 437, 5, 8, 295, 342), (56, 265, 437, 5, 8, 322, 371)
RINGS = (425, 426, 427)          # io_uring_setup, io_uring_enter e io_uring_register, en todas las arquitecturas
ENOSYS, ESTALE, EAGAIN = 38, 116, 11     # los de Linux
PAUSE_NS = 400_000        # lo que se mira la respuesta sin soltar la CPU antes de repetir
HOLD_NS = 10_000_000      # y si a la tarea, o a quien la depura, le llega el SIGCONT de cada repetición
# las vueltas de quien no puede dormir: el verificador las recorre una a una, y son las que hay. Manda el plazo: pasada la mitad,
# cada una lee ROOM otras LONGER veces (CUT_LONGER al acortar, que espera más). Medido en 6.8 (41 us por lectura): las primeras,
# 25 ms; con las largas, 270 más
TURNS, LONGER, CUT_LONGER = 600, 20, 30
AFTER = TURNS + 1         # la cuenta de las vueltas (TURNS // 2, largas) si la llamada no se pudo repetir
REPEAT_MS = 1000          # más vieja que el plazo y esto, no es la misma llamada
SWAP = 8                  # en la clave de `waits`: el otro sentido de un intercambio
WAITS = struct.Struct("<QQIIQ")   # número de la pregunta, inodo, disco, qué, ¿ya contestada?
KIDS = 1 << 31            # el bit de la clave de «los hijos de»
# borrar muchos de estos es perderlos, cree o no algo quien los borra. Los que un árbol de dependencias o de compilación trae
# a montones (PLAIN) no cuentan si están en uno (REBUILT)
DOCS = (".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".odg",
        ".msg", ".pst", ".jpg", ".jpeg", ".tif", ".tiff", ".psd", ".heic", ".raw", ".cr2", ".nef", ".dwg", ".mp4", ".mov",
        ".m4a", ".avi", ".mkv", ".zip", ".7z", ".rar", ".kdbx", ".mdb", ".accdb", ".sqlite", ".db", ".bak", ".dump",
        ".vmdk", ".qcow2", ".vhdx", ".vdi", ".txt", ".csv", ".rtf", ".eml")
PLAIN = (".txt", ".csv")


def ext_key(ext: str) -> bytes:
    """«.docx» como lo ve el programa: los últimos bytes del nombre, en minúsculas, en un número de 64 bits."""
    raw = bytes(c | 0x20 for c in ext.encode())
    return struct.pack("<Q", int.from_bytes(raw, "little"))


EXT_LENS = tuple(sorted({len(e) for e in DOCS if len(e) <= 8}))


def _regs(btf: b.BTF) -> tuple | None:
    """Dónde está el número de la llamada en curso de una tarea, y qué dice que sigue en curso: en x86 el resultado es todavía
    -ENOSYS; en arm64 el primer argumento sigue sin cambiar por el resultado. None si este núcleo no lo deja leer."""
    if "BPF_FUNC_task_pt_regs" not in kshield.enum_values(btf, "bpf_func_id"):
        return None
    for number, now, same in (("orig_ax", "ax", None), ("syscallno", "regs", "orig_x0")):
        at = btf.member("pt_regs", number), btf.member("pt_regs", now), same and btf.member("pt_regs", same)
        if None not in at[:2] and (same is None) == (at[2] is None):
            return at
    return None


def offsets(btf: b.BTF) -> dict | None:
    """Lo que hace falta de ESTE núcleo, o None."""
    base, brake = b.offsets(btf), kbrake.offsets(btf)
    cut, params = btf.find(btf.KIND_FUNC, b.SETATTR_HOOK), kbrake.func_params(btf, b.SETATTR_HOOK) or []
    if base is None or brake is None or base["walk"] is None or cut is None or "dentry" not in params:
        return None
    brake = {**brake, "hooks": {**brake["hooks"], "setattr": cut}, "setattr_dentry": params.index("dentry")}
    if not all(h in brake["hooks"] for h in HOOKS):
        return None
    out = {**base, **brake, **base["walk"], "cedes": "BPF_FUNC_copy_from_user_task" in kshield.enum_values(btf, "bpf_func_id"),
           "i_size": btf.member("inode", "i_size"), "i_nlink": btf.member("inode", "i_nlink"),
           "d_name": btf.member("dentry", "d_name"), "q_name": btf.member("qstr", "name"), "q_len": btf.member("qstr", "len"),
           "ia_valid": btf.member("iattr", "ia_valid"), "ia_size": btf.member("iattr", "ia_size"),
           "pending": btf.member("task_struct", "pending"), "sig": btf.member("sigpending", "signal"),
           "mm": btf.member("task_struct", "mm"), "arg_start": btf.member("mm_struct", "arg_start"),
           "exe_file": btf.member("mm_struct", "exe_file"), **kshield._ctime(btf)}
    if not hookmode.sleepable():
        out.update(cedes=False, t_flags=btf.member("task_struct", "flags"), t_ring=btf.member("task_struct", "io_uring"),
                   **kshield.stop_offsets(btf),
                   traced=btf.member("task_struct", "ptrace"), blocked=btf.member("task_struct", "blocked"),
                   sighand=btf.member("task_struct", "sighand"))
        out["regs"] = _regs(btf)
        action = (btf.member("sighand_struct", "action"), btf.size("k_sigaction"), btf.member("sigaction", "sa_handler"))
        out["on_cont"] = None if None in action else action[0] + (kshield.SIGCONT - 1) * action[1] + action[2]
        if any(out[k] is None for k in ("t_flags", "signal", "shared", "stopping", "s_flags", "traced", "blocked", "sighand",
                                        "on_cont")):
            return None
    need = ("i_size", "i_nlink", "d_name", "q_name", "q_len", "mm", "arg_start", "pending", "sig", "ia_valid", "ia_size")
    return None if any(out.get(k) is None for k in need) else out


# la pila de los programas
TGID, PPID, ID, NOW, START, PSTART, INO, DEV, WHAT = -4, -8, -16, -24, -32, -40, -48, -52, -56
ROOT, SCRATCH, TURN, IS_BTRFS, DUE, DENTRY, SEEN_AT, BUF, SELF, KIN = -72, -80, -88, -96, -104, -112, -296, -192, -200, -208
FOLDER, PROG = -120, -320
AGAIN, RINGED, UNTIL, SOFT, CALL = -328, -336, -344, -352, -360


def _lookup(fd: int, at: int) -> list:
    return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, at), b.call(b.HELPER_MAP_LOOKUP)]


def _plus(reg: int, n: int) -> list:
    return [b.ld_imm64(5, n), b.add_reg(reg, 5)]


def _update(fd: int, key: int, value: int) -> list:
    return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, key), b.mov_reg(3, 10), b.add_imm(3, value),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]


def _climb(off: dict, roots_fd: int, p: str, yes: str, no: str, names: bool) -> list:
    """De [DENTRY] hacia arriba hasta una carpeta de `roots`: a `yes`, con su clave en [ROOT]; si no, a `no`. Con `names`,
    r8 = el registro, y r9 acaba en lo que ocupan los nombres."""
    bt = off.get("btrfs")
    out = [b.ldx_dw(7, 10, DENTRY), b.st_dw(10, TURN, 0)]
    if names:
        out += [b.mov_imm(9, 0)]
    out += [f"{p}loop", b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, no),
            b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, ROOT)]
    if bt is not None:
        out += [b.mov_reg(3, 1), b.add_imm(3, bt["btrfs_root"] - bt["btrfs_vfs_inode"]),
                b.st_dw(10, SCRATCH, 0), b.mov_reg(1, 10), b.add_imm(1, SCRATCH), b.mov_imm(2, 8),
                b.call(b.HELPER_PROBE_READ_KERNEL),
                b.ldx_dw(3, 10, SCRATCH), b.ldx_dw(1, 10, IS_BTRFS), b.and_reg(3, 1), b.add_imm(3, bt["btrfs_anon_dev"]),
                b.st_dw(10, SCRATCH, 0), b.mov_reg(1, 10), b.add_imm(1, SCRATCH), b.mov_imm(2, 4),
                b.call(b.HELPER_PROBE_READ_KERNEL),
                b.ldx_w(1, 10, SCRATCH), b.ldx_dw(2, 10, IS_BTRFS), b.and_reg(1, 2), b.stx_w(10, 1, ROOT + 12)]
    out += [*_lookup(roots_fd, ROOT), ("jne_imm", 0, 0, yes)]
    if names:
        out += [b.and_imm(9, 0x7FFFFFFF), ("jgt_imm", 9, NAMES, no),
                b.mov_reg(1, 8), b.add_imm(1, HEAD.size), b.add_reg(1, 9), b.mov_imm(2, NAME_MAX),
                b.ldx_dw(3, 7, off["d_name"] + off["q_name"]), b.call(b.HELPER_PROBE_READ_KERNEL_STR),
                ("jset_imm", 0, 1 << 31, no), b.and_imm(0, 0x1FF), b.add_reg(9, 0)]
    out += [b.ldx_dw(2, 7, off["d_parent"]), ("jeq_reg", 2, 7, no), ("jeq_imm", 2, 0, no), b.mov_reg(7, 2),
            b.ldx_dw(1, 10, TURN), b.add_imm(1, 1), b.stx_dw(10, 1, TURN), ("jgt_imm", 1, LEVELS - 1, no),
            ("ja", f"{p}loop")]
    return out


def _entry(fds: dict, p: str, key: int, start: int, first: int, slot: int) -> list:
    """La cuenta de esa clave, en r0 y en [slot]: nueva si no estaba o si era de otro proceso con el mismo número, y vuelta a
    empezar si pasó la ventana."""
    return [*_lookup(fds["seen"], key), ("jne_imm", 0, 0, f"{p}have"),
            b.ldx_dw(1, 10, start), b.stx_dw(10, 1, SEEN_AT), b.ldx_dw(1, 10, NOW), b.stx_dw(10, 1, SEEN_AT + 8),
            b.st_w(10, SEEN_AT + 16, 0), b.st_w(10, SEEN_AT + 20, first),
            *(b.st_dw(10, SEEN_AT + i, 0) for i in range(24, SEEN.size, 8)),
            *_update(fds["seen"], key, SEEN_AT), *_lookup(fds["seen"], key), ("jeq_imm", 0, 0, "allow"),
            f"{p}have",
            b.stx_dw(10, 0, slot),
            b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, start), ("jeq_reg", 1, 2, f"{p}same"),
            b.stx_dw(0, 2, 0), b.st_dw(0, 32, 0), b.st_dw(0, 40, 0), b.st_dw(0, 48, 0), b.st_dw(0, 56, 0),
            b.st_w(0, 28, 0),
            ("ja", f"{p}fresh"),
            f"{p}same",
            b.ldx_dw(1, 0, 8), *_plus(1, WINDOW_S * 10**9),
            b.ldx_dw(2, 10, NOW), ("jgt_reg", 1, 2, f"{p}ok"),
            f"{p}fresh",
            b.ldx_dw(2, 10, NOW), b.stx_dw(0, 2, 8), b.st_w(0, 16, 0), b.st_w(0, 20, first), b.st_w(0, 24, 0),
            b.st_dw(0, 64, 0), b.st_dw(0, 72, 0),
            f"{p}ok"]


def _due(p: str, slot: int, what: int) -> list:
    """Suma uno a la cuenta de [slot] y pone [DUE] si toca preguntar."""
    return [b.ldx_dw(1, 10, slot), ("jeq_imm", 1, 0, f"{p}no"),
            b.ldx_w(2, 1, 16), b.add_imm(2, 1), b.stx_w(1, 2, 16),
            b.ldx_w(3, 1, 20), ("jgt_reg", 3, 2, f"{p}watch"), b.st_dw(10, DUE, 1), ("ja", f"{p}no"),
            f"{p}watch",
            b.ldx_dw(3, 10, NOW),
            *([b.ldx_dw(2, 1, 56), ("jgt_reg", 2, 3, f"{p}yes")] if what == UNLINK else []),
            b.ldx_dw(2, 1, 40), ("jgt_reg", 3, 2, f"{p}no"),
            *([b.ldx_dw(2, 1, 48), b.ldx_dw(3, 10, FOLDER), ("jeq_reg", 2, 3, f"{p}no")]
              if what == OPEN else []),
            f"{p}yes",
            b.st_dw(10, DUE, 1),
            f"{p}no"]


def _blur(at: int, size: int) -> list:
    """Ese trozo de la pila, copiado sobre sí mismo: el verificador deja de saber cuánto vale, y recorre lo que sigue una vez y no
    una por cada combinación. Un puntero guardado ahí ya no sirve como tal."""
    return [b.mov_reg(1, 10), b.add_imm(1, at), b.mov_reg(3, 1), b.mov_imm(2, size),
            b.call(b.HELPER_PROBE_READ_KERNEL), ("jne_imm", 0, 0, "allow")]


def _settle(fds: dict, p: str, slot: int, what: int, spent: int) -> list:
    """Tras la espera: lo esperado (de reloj: lo que se solapa con otra no se suma dos veces; [TURN] es ahora), cuándo toca
    volver a preguntar y, con respuesta en r7, a quién se vigila. La cuenta se busca otra vez por su clave: mientras se esperaba, su
    sitio puede haber pasado a ser de otro."""
    until = [b.ldx_dw(2, 10, NOW), *_plus(2, WATCH_S * 10**9)]
    key, start = (TGID, START) if slot == SELF else (PPID, PSTART)
    out = [*([] if slot == SELF else                                       # hijo de init: no hay cuenta del padre
             [b.ldx_w(1, 10, PPID), ("jgt_imm", 1, 1, f"{p}kin"), ("ja", f"{p}no"), f"{p}kin"]),
           *_lookup(fds["seen"], key), ("jeq_imm", 0, 0, f"{p}no"), b.mov_reg(1, 0),
           b.ldx_dw(2, 1, 0), b.ldx_dw(3, 10, start), ("jne_reg", 2, 3, f"{p}no"),
           # sin respuesta, el siguiente vuelve a preguntar: lo que pasara mientras tanto no lo guardaría nadie
           b.ldx_w(2, 1, 16), b.add_imm(2, 1), ("jeq_imm", 7, 0, f"{p}soon"), b.add_imm(2, EVERY - 1), f"{p}soon", b.stx_w(1, 2, 20),
           b.ldx_dw(3, 10, NOW), b.ldx_dw(4, 1, 80), ("jgt_reg", 3, 4, f"{p}alone"), b.mov_reg(3, 4), f"{p}alone",
           b.ldx_dw(2, 10, TURN), ("jgt_reg", 3, 2, f"{p}told"), b.stx_dw(1, 2, 80),
           # vaciado, solo queda lo que se guardó antes; y donde ya se pierde algo, cada espera es una copia
           ("jne_imm", 7, 0, f"{p}told") if what == CUT else ("jeq_imm", 7, WATCH_LOSS, f"{p}told"),
           b.sub_reg(2, 3), b.atomic_add_dw(1, 2, spent),
           f"{p}told",
           ("jeq_imm", 7, 0, f"{p}no"), b.ldx_dw(2, 10, FOLDER), b.stx_dw(1, 2, 48)]
    if slot == SELF:
        out += [("jne_imm", 7, KNOWN, f"{p}w"), b.st_w(1, 28, 1), f"{p}w", ("jeq_imm", 7, WATCH, f"{p}on")]
    else:
        out += [("jne_imm", 7, WATCH, f"{p}all"), *until, b.stx_dw(1, 2, 56), ("ja", f"{p}no"), f"{p}all",
                *([b.st_dw(1, 56, 0)] if what == UNLINK else [])]
    return out + [("jeq_imm", 7, WATCH_KIN, f"{p}on"), ("jeq_imm", 7, WATCH_LOSS, f"{p}on"), b.st_dw(1, 40, 0), ("ja", f"{p}no"),
                  f"{p}on", *until, b.stx_dw(1, 2, 40), f"{p}no"]


def _ringed(off: dict, what: int) -> list:
    """[RINGED] = IS_RING si esto lo pide un anillo de io_uring; UNSURE si podría pedirlo y no se puede saber.

    Lo que hace un hilo del anillo lleva su marca. Borrar, renombrar y acortar por la ruta solo lo hacen esos: el núcleo no lo
    intenta en la propia tarea. Abrir sí, dentro de las llamadas del anillo o al salir de cualquier otra, y entonces no hay marca: la
    apertura es corriente si la llamada en curso es de las que abren y no ha acabado, y es del anillo si es una de las suyas o ya
    ha acabado. Otra que abre un fichero por su cuenta (acct, swapon, un ioctl) queda en UNSURE. Mirar solo si la
    llamada sigue en curso no basta: el resultado de una acabada puede valer lo mismo que lo que había antes."""
    out = [b.st_dw(10, RINGED, 0), b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "notring"),
           b.ldx_w(1, 0, off["t_flags"]), ("jset_imm", 1, IO_WORKER, "isring")]
    if what == OPEN and off.get("t_ring") is not None:
        out += [("jset_imm", 1, NO_REPEAT, "notring"),
                b.ldx_dw(1, 0, off["t_ring"]), ("jeq_imm", 1, 0, "notring"), b.ldx_dw(1, 0, off["mm"]), ("jeq_imm", 1, 0, "notring")]
        if off.get("regs") is not None:
            number, now, same = off["regs"]
            out += [b.mov_reg(1, 0), b.call(HELPER_TASK_PT_REGS), ("jeq_imm", 0, 0, "unsure"),
                    b.ldx_dw(1, 0, now), *([b.mov_imm(2, -ENOSYS)] if same is None else [b.ldx_dw(2, 0, same)]),
                    ("jne_reg", 1, 2, "isring"),
                    b.ldx_w(1, 0, number), b.and_imm(1, 0xFFFFFF),
                    *[("jeq_imm", 1, n, "notring") for n in (OPENS_X86 if same is None else OPENS_ARM)],
                    *[("jeq_imm", 1, n, "isring") for n in RINGS]]
        out += ["unsure", b.st_dw(10, RINGED, UNSURE)]
    return out + [("ja", "notring"), "isring", b.st_dw(10, RINGED, IS_RING), "notring"]


def _waits_key(what: int) -> list:
    """[SCRATCH] = la clave de este hilo y este programa en `waits`; al abrir, la que dejó `_call`."""
    if what == OPEN:
        return [b.ldx_dw(1, 10, CALL), b.stx_dw(10, 1, SCRATCH)]
    return [b.call(b.HELPER_PID_TGID), b.lsh_imm(0, 32), b.add_imm(0, what), b.stx_dw(10, 0, SCRATCH)]


def _call(what: int) -> list:
    """[CALL] = la clave de esta llamada. Lo que un anillo empieza a abrir en la propia tarea puede acabarlo un hilo suyo: ahí la
    clave es la del proceso y el inodo (el valor también lleva el inodo: dos distintos no se confunden)."""
    if what != OPEN:
        return []
    return [b.call(b.HELPER_PID_TGID), b.ldx_dw(1, 10, RINGED), ("jeq_imm", 1, IS_RING, "ofring"),
            b.lsh_imm(0, 32), b.add_imm(0, OPEN), ("ja", "ofcall"),
            "ofring", b.rsh_imm(0, 32), b.lsh_imm(0, 32), b.add_imm(0, OPEN | BY_RING),
            b.ldx_dw(1, 10, INO), b.lsh_imm(1, 12), b.add_reg(0, 1),
            "ofcall", b.stx_dw(10, 0, CALL)]


def _again(off: dict, fds: dict, what: int, key: int) -> list:
    """¿Es la misma llamada, que vuelve a entrar mientras espera? [AGAIN] = 1 y [NOW] = el número de su pregunta: ni se
    cuenta ni se pregunta otra vez."""
    return [b.st_dw(10, AGAIN, 0), *_ringed(off, what), *_call(what),
            *_waits_key(key), *_lookup(fds["waits"], SCRATCH), ("jeq_imm", 0, 0, "newcall"),
            b.ldx_dw(1, 0, 8), b.ldx_dw(2, 10, INO), ("jne_reg", 1, 2, "newcall"),
            b.ldx_w(1, 0, 16), b.ldx_w(2, 10, DEV), ("jne_reg", 1, 2, "newcall"),
            b.ldx_dw(1, 0, 0), b.mov_reg(3, 1), *_plus(3, ((CUT_WAIT_MS if what == CUT else WAIT_MS) + REPEAT_MS) * 10**6),
            b.ldx_dw(2, 10, NOW), ("jgt_reg", 2, 3, "newcall"),
            b.ldx_dw(2, 0, 24), ("jne_imm", 2, 0, "allow"),
            b.stx_dw(10, 1, NOW), b.st_dw(10, AGAIN, 1),
            "newcall"]


def _waits(fds: dict, what: int, key: int, done: int) -> list:
    return [b.ldx_dw(1, 10, NOW), b.stx_dw(10, 1, SEEN_AT), b.ldx_dw(1, 10, INO), b.stx_dw(10, 1, SEEN_AT + 8),
            b.ldx_w(1, 10, DEV), b.stx_w(10, 1, SEEN_AT + 16), b.st_w(10, SEEN_AT + 20, what),
            b.st_dw(10, SEEN_AT + 24, done), *_waits_key(key), *_update(fds["waits"], SCRATCH, SEEN_AT)]


def _spin(off: dict, fds: dict, what: int, key: int) -> list:
    """La espera de un programa que no puede dormir. Mira la respuesta un momento y, si no está, la llamada se repite: devuelve
    -ERESTARTNOINTR con una parada que se retira en el acto (kshield.repeat_call), y el hilo vuelve a entrar en ella desde el
    principio, tras pasar por el planificador. Puesta la parada ya no se vuelve a la espera: el verificador recorre lo que
    sigue una vez, y no una por vuelta. Quien no puede repetirla (un hilo del núcleo, quien se está acabando) mira hasta el final
    del plazo, y lo mismo quien no se sabe si puede (UNSURE): sin respuesta, sigue. r6 = la tarea, r8 = hasta cuándo, r9 = vueltas.

    Lo que se pide por un anillo de io_uring (`_ringed`) no es una llamada que se pueda repetir. Ahí se mira HOLD_NS y se devuelve
    una vez -ESTALE, con el que el núcleo vuelve a buscar la ruta desde el principio (retry_estale, do_filp_open) y por el camino
    cede la CPU; a la vuelta se mira hasta el final del plazo, y sin respuesta la operación no se hace (-EAGAIN).
    Solo se puede una vez, y solo sirve si el planificador ya ha decidido el relevo, cosa que hace en el tic del reloj: por eso
    HOLD_NS y no PAUSE_NS. Medido en 6.8 con una CPU, 2400 operaciones: mirando 1 ms no se hacían 25; mirando 10, todas.
    La respuesta a una apertura suya se queda en `answers` al leerla: puede estar esperándola otra del mismo fichero.

    A quien atiende SIGCONT o la tiene bloqueada, y a quien depura al proceso, le llega la de cada repetición. Con esos se mira
    la respuesta HOLD_NS antes de la primera, que es bastante más de lo que tarda el gate si tiene otra CPU, y entonces no reciben
    ninguna. No se mira hasta el final del plazo: con una sola CPU el gate no corre hasta que la llamada se repite."""
    out = [b.ldx_dw(1, 10, RINGED), ("jeq_imm", 1, IS_RING, "ring"), ("jne_imm", 1, 0, "stay"),
           b.ldx_dw(1, 6, off["mm"]), ("jeq_imm", 1, 0, "stay"),
           b.ldx_w(1, 6, off["t_flags"]), ("jset_imm", 1, NO_REPEAT, "stay"), ("ja", "repeats"),
           "ring", b.ldx_dw(1, 10, AGAIN), ("jne_imm", 1, 0, "stay")]
    if key != what:                                # el otro sentido de un intercambio: ¿ya se repitió por el primero?
        out += [*_waits_key(what), *_lookup(fds["waits"], SCRATCH), ("jeq_imm", 0, 0, "yields"),
                b.ldx_dw(1, 0, 0), *_plus(1, (WAIT_MS + REPEAT_MS) * 10**6), b.ldx_dw(2, 10, NOW), ("jgt_reg", 1, 2, "stay"),
                "yields"]
    look = [b.mov_reg(1, 7), b.mov_reg(3, 7), b.mov_imm(2, ROOM), b.call(b.HELPER_PROBE_READ_KERNEL)]
    return out + [
        b.call(b.HELPER_KTIME), b.mov_reg(7, 0), b.add_imm(7, PAUSE_NS), ("ja", "held"),
        "repeats",
        b.call(b.HELPER_KTIME), b.mov_reg(7, 0), b.add_imm(7, PAUSE_NS),
        b.ldx_w(1, 6, off["traced"]), ("jne_imm", 1, 0, "held"),
        b.ldx_dw(1, 6, off["blocked"]), ("jset_imm", 1, CONT_BIT, "held"),
        b.ldx_dw(2, 6, off["sighand"]), ("jeq_imm", 2, 0, "soon"),
        b.ldx_dw(1, 2, off["on_cont"]), ("jgt_imm", 1, 1, "held"), ("ja", "soon"),       # ni el de serie ni SIG_IGN
        "held", b.add_imm(7, HOLD_NS - PAUSE_NS),
        "soon", b.stx_dw(10, 7, UNTIL), ("ja", "same"),
        "stay", b.ld_imm64(1, (1 << 63) - 1), b.stx_dw(10, 1, UNTIL),
        # toda la pila, y el plazo con ella (recuerda de qué suma salió): a las vueltas se llega de una sola forma
        "same", b.stx_dw(10, 8, TURN), *_blur(CALL, -CALL), b.ldx_dw(8, 10, TURN),
        "spin",
        *_lookup(fds["answers"], NOW), ("jeq_imm", 0, 0, "again"),
        b.ldx_dw(7, 0, 0), *([b.ldx_dw(1, 10, RINGED), ("jeq_imm", 1, IS_RING, "answered")] if what == OPEN else []),
        b.ld_map_fd(1, fds["answers"]), b.mov_reg(2, 10), b.add_imm(2, NOW), b.call(b.HELPER_MAP_DELETE), ("ja", "answered"),
        "again",
        b.ldx_dw(1, 6, off["pending"] + off["sig"]), ("jset_imm", 1, SIGKILL_BIT, "dying"),
        b.st_w(10, WHAT, 0), *_lookup(fds["room"], WHAT), ("jeq_imm", 0, 0, "allow"),
        b.mov_reg(7, 0),
        *look * (6 if what == CUT else 2),
        ("jgt_imm", 9, TURNS // 2, "longer"), ("ja", "looked"), "longer", *look * (CUT_LONGER if what == CUT else LONGER), "looked",
        b.call(b.HELPER_KTIME), ("jgt_reg", 8, 0, "more"), ("ja", "late"),
        "more",
        b.ldx_dw(1, 10, UNTIL), ("jgt_reg", 0, 1, "repeat"),
        "on",
        b.add_imm(9, 1), ("jeq_imm", 9, TURNS + 1, "late"), ("jeq_imm", 9, AFTER + 1 + TURNS // 2, "late"), ("ja", "spin"),
        "repeat",
        *_waits(fds, what, key, 0), ("jne_imm", 0, 0, "kept"),
        b.ldx_dw(1, 10, RINGED), ("jne_imm", 1, 0, "stale"),
        *kshield.repeat_call(off, 6, SOFT, "kept"),
        "stale", b.mov_imm(0, -ESTALE), b.exit_(),
        # no se pudo: se mira hasta el final del plazo, y no se vuelve a intentar (ningún reloj pasa de ese [UNTIL], y el verificador
        # lo sabe). Estas vueltas llevan su propia cuenta y son todas largas: da igual en cuál se dejaron las otras
        "kept", *_blur(CALL, -CALL),
        b.ld_imm64(1, (1 << 64) - 1), b.stx_dw(10, 1, UNTIL), b.mov_imm(9, AFTER), ("ja", "spin")]


def program(hook: str, off: dict, fds: dict, cedes: bool = True, swap: bool = False) -> bytes:
    """r6 = ctx. `fds`: conf (array: ¿encendido?, el gate, callado hasta, plazos agotados en total y seguidos), roots, seen,
    made, docs, answers, room, ring, lost; y `waits`, donde el programa no puede dormir. `swap`: el otro sentido de un
    intercambio de nombres, donde el núcleo no llama una segunda vez."""
    what, repeats = HOOKS[hook], not hookmode.sleepable()
    key = what | (SWAP if swap else 0)
    spent = 64 if what == UNLINK else 72
    cede = [b.ldx_dw(3, 6, off["mm"]), ("jeq_imm", 3, 0, "ceded"),
            b.ldx_dw(3, 3, off["arg_start"]), b.mov_reg(4, 6),
            b.mov_reg(1, 10), b.add_imm(1, SEEN_AT), b.mov_imm(2, 1), b.mov_imm(5, 0),
            b.call(HELPER_COPY_FROM_USER_TASK), "ceded"] if cedes else []
    out = [b.mov_reg(6, 1), b.mov_imm(9, 0), *((hookmode.exchange(6, 2, "allow") or []) if swap else [])]
    if what == OPEN:
        out += [b.ldx_dw(2, 6, 0), ("jeq_imm", 2, 0, "allow"), b.ldx_w(3, 2, off["f_mode"]),
                b.mov_reg(1, 3), b.and_imm(1, FMODE_WRITE), ("jeq_imm", 1, 0, "allow"),
                b.ldx_dw(8, 2, off["f_path"] + off["path_dentry"])]
    elif what == CUT:
        out += [b.ldx_dw(2, 6, 8 * (off["setattr_dentry"] + 1)), ("jeq_imm", 2, 0, "allow"), b.ldx_w(3, 2, off["ia_valid"]),
                b.mov_reg(1, 3), b.and_imm(1, ATTR_SIZE), ("jeq_imm", 1, 0, "allow"),
                b.and_imm(3, ATTR_FILE | ATTR_OPEN), ("jne_imm", 3, 0, "allow"),      # abierto para escribir: ya se miró
                b.ldx_dw(9, 2, off["ia_size"]), b.ldx_dw(8, 6, 8 * off["setattr_dentry"])]
    else:
        out += [b.ldx_dw(8, 6, 8 * (1 if what == UNLINK or swap else off.get("rename_new", kbrake.RENAME_NEW_DEFAULT)))]
    out += [("jeq_imm", 8, 0, "allow"), b.ldx_dw(7, 8, off["d_inode"]), ("jeq_imm", 7, 0, "allow"),
            kbrake.ldx_h(1, 7, off["i_mode"]), b.and_imm(1, kbrake.S_IFMT), ("jne_imm", 1, kbrake.S_IFREG, "allow")]
    if what == OPEN:
        out += [b.mov_imm(9, 1), ("jset_imm", 3, FMODE_CREATED, "conf"), b.mov_imm(9, 0)]
    elif what == CUT:                              # crece o se queda igual: no se pierde nada
        out += [b.ldx_dw(1, 7, off["i_size"]), ("jgt_reg", 1, 9, "less"), ("ja", "allow"), "less", b.mov_imm(9, 0)]
    else:
        out += [b.ldx_w(1, 7, off["i_nlink"]), ("jgt_imm", 1, 1, "allow")]     # le queda otro nombre: no se pierde
    out += [b.ldx_dw(1, 7, off["i_size"]), ("jeq_imm", 1, 0, "allow"),
            "conf",
            b.stx_dw(10, 8, DENTRY), b.st_dw(10, SELF, 0), b.st_dw(10, KIN, 0), b.stx_dw(10, 9, DUE),   # mientras, «es nuevo»
            b.st_w(10, WHAT, 0), *_lookup(fds["conf"], WHAT), ("jeq_imm", 0, 0, "allow"), b.mov_reg(8, 0),
            b.ldx_w(1, 8, 0), ("jeq_imm", 1, 0, "allow"),
            b.call(b.HELPER_KTIME), b.stx_dw(10, 0, NOW),
            b.ldx_dw(1, 8, 8), ("jgt_reg", 1, 0, "allow"),
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, TGID),
            b.ldx_w(1, 8, 4), ("jeq_reg", 0, 1, "allow"),
            b.ldx_dw(1, 7, off["i_ino"]), b.stx_dw(10, 1, INO), b.ldx_dw(1, 7, off["i_sb"]), ("jeq_imm", 1, 0, "allow"),
            b.ldx_w(2, 1, off["s_dev"]), b.stx_w(10, 2, DEV), b.stx_dw(10, 2, ROOT + 8), b.st_dw(10, IS_BTRFS, 0),
            b.ldx_dw(1, 1, off["s_magic"]), b.ld_imm64(2, b.BTRFS_MAGIC), ("jne_reg", 1, 2, "climb"),
            b.st_dw(10, IS_BTRFS, -1),
            "climb", *(_again(off, fds, what, key) if repeats else [])]
    out += [*_climb(off, fds["roots"], "a", "inside", "allow", False),
            "inside",
            b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
            b.ldx_dw(1, 0, off["group_leader"]), ("jeq_imm", 1, 0, "allow"),
            b.ldx_dw(1, 1, off["start_boottime"]), b.stx_dw(10, 1, START),
            b.ldx_dw(1, 0, off["real_parent"]), ("jeq_imm", 1, 0, "allow"),
            b.ldx_w(9, 1, off["tgid"]), b.stx_w(10, 9, PPID),
            b.ldx_dw(1, 1, off["group_leader"]), ("jeq_imm", 1, 0, "allow"),
            b.ldx_dw(1, 1, off["start_boottime"]), b.stx_dw(10, 1, PSTART),
            *_entry(fds, "s", TGID, START, FIRST, SELF),
            b.ldx_w(1, 0, 28), ("jne_imm", 1, 0, "allow"),                 # conocido
            ("jgt_imm", 9, 1, "kin"), ("ja", "counted"),                   # hijo de init: no hay de quién
            "kin",
            b.ld_imm64(1, KIDS), b.or_reg(9, 1), b.stx_w(10, 9, PPID),
            *_entry(fds, "k", PPID, PSTART, FIRST_CHILDREN, KIN),
            "counted",
            *([b.ldx_dw(1, 10, AGAIN), ("jeq_imm", 1, 0, "first"),
               b.ldx_dw(1, 10, DENTRY), b.ldx_dw(1, 1, off["d_parent"]), b.stx_dw(10, 1, FOLDER), ("ja", "wait"),
               "first"] if repeats else [])]
    if what == OPEN:                               # uno nuevo: se apunta de quién es
        out += [b.ldx_dw(1, 10, DUE), ("jeq_imm", 1, 0, "before"),
                b.st_dw(10, DUE, 0),
                b.ldx_dw(1, 10, SELF), ("jeq_imm", 1, 0, "allow"), b.ldx_w(2, 1, 24), b.add_imm(2, 1), b.stx_w(1, 2, 24),
                b.ldx_dw(1, 10, KIN), ("jeq_imm", 1, 0, "mine"), b.ldx_w(2, 1, 24), b.add_imm(2, 1), b.stx_w(1, 2, 24),
                "mine",
                b.ldx_dw(1, 10, INO), b.stx_dw(10, 1, BUF), b.ldx_w(1, 10, DEV), b.stx_dw(10, 1, BUF + 8),
                b.ldx_w(1, 10, TGID), b.stx_w(10, 1, SEEN_AT), b.ldx_w(1, 10, PPID), b.stx_w(10, 1, SEEN_AT + 4),
                b.ldx_dw(1, 10, NOW), b.stx_dw(10, 1, SEEN_AT + 8),
                *_update(fds["made"], BUF, SEEN_AT), ("ja", "allow"),
                "before"]
    # lo que creó él mismo, o hace poco su padre, un hijo suyo o un hermano, no es de antes
    out += [b.ldx_dw(1, 10, INO), b.stx_dw(10, 1, BUF), b.ldx_w(1, 10, DEV), b.stx_dw(10, 1, BUF + 8),
            *_lookup(fds["made"], BUF), ("jeq_imm", 0, 0, "others"),
            b.ldx_w(1, 0, 0), b.ldx_w(2, 10, TGID), ("jeq_reg", 1, 2, "allow"),
            b.ldx_dw(3, 0, 8), *_plus(3, SIBLING_S * 10**9), b.ldx_dw(4, 10, NOW), ("jgt_reg", 4, 3, "others"),
            b.ldx_w(3, 0, 4), b.ldx_w(4, 10, PPID), ("jgt_imm", 4, 1, "kinship"), ("ja", "others"),
            "kinship", ("jeq_reg", 3, 4, "allow"),
            b.and_imm(3, KIDS - 1), ("jeq_reg", 3, 2, "allow"),
            b.and_imm(4, KIDS - 1), ("jeq_reg", 1, 4, "allow"),
            "others"]
    if what in (OPEN, CUT):                        # el mismo otra vez (abrir, añadir y cerrar)
        out += [b.ldx_dw(1, 10, SELF), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(2, 10, INO), b.ldx_dw(3, 1, 32),
                ("jeq_reg", 2, 3, "allow"), b.stx_dw(1, 2, 32)]
    if what == UNLINK:                             # un documento, o de quien también crea
        out += [b.ldx_dw(1, 10, SELF), ("jeq_imm", 1, 0, "allow"), b.ldx_w(2, 1, 24), ("jne_imm", 2, 0, "count"),
                b.ldx_dw(1, 10, KIN), ("jeq_imm", 1, 0, "ext"), b.ldx_w(2, 1, 24), ("jne_imm", 2, 0, "count"),
                "ext",
                b.ldx_dw(7, 10, DENTRY), b.ldx_w(1, 7, off["d_name"] + off["q_len"]),
                b.ldx_dw(3, 7, off["d_name"] + off["q_name"]),
                ("jgt_imm", 1, 3, "long"), ("ja", "allow"),                # ni para «.pdf» da
                "long",
                b.add_reg(3, 1), b.add_imm(3, -8), b.st_dw(10, SCRATCH, 0),
                b.mov_reg(1, 10), b.add_imm(1, SCRATCH), b.mov_imm(2, 8), b.call(b.HELPER_PROBE_READ_KERNEL),
                b.ldx_dw(8, 10, SCRATCH), b.ld_imm64(1, 0x2020202020202020), b.or_reg(8, 1)]
        for n in EXT_LENS:
            out += [b.mov_reg(1, 8), *([b.rsh_imm(1, 64 - 8 * n)] if n < 8 else []), b.stx_dw(10, 1, SCRATCH),
                    *_lookup(fds["docs"], SCRATCH), ("jne_imm", 0, 0, "count")]
        out += [("ja", "allow"), "count"]
    out += [b.ldx_dw(1, 10, DENTRY), b.ldx_dw(1, 1, off["d_parent"]), b.stx_dw(10, 1, FOLDER)]
    for p, slot in (("ds", SELF), ("dk", KIN)):
        out += _due(p, slot, what)
    out += [b.ldx_dw(1, 10, DUE), ("jeq_imm", 1, 0, "write")]
    for p, slot in (("bs", SELF), ("bk", KIN)):    # ¿ya esperó bastante?
        out += [b.ldx_dw(1, 10, slot), ("jeq_imm", 1, 0, f"{p}no"), b.ldx_dw(2, 1, spent),
                ("jgt_imm", 2, SPENT_MS * 10**6, "over"), f"{p}no"]
    out += [("ja", "write"), "over", b.st_dw(10, DUE, 2)]
    for p, slot in (("os", SELF), ("ok", KIN)):
        out += [b.ldx_dw(1, 10, slot), ("jeq_imm", 1, 0, f"{p}no"), b.ldx_w(2, 1, 16), b.add_imm(2, EVERY),
                b.stx_w(1, 2, 20), f"{p}no"]
    out += ["write",
            # el registro: sin sitio, no se pregunta (y se cuenta)
            b.ld_map_fd(1, fds["ring"]), b.mov_imm(2, RECORD), b.mov_imm(3, 0), b.call(HELPER_RESERVE),
            ("jne_imm", 0, 0, "room"),
            b.st_w(10, WHAT, 0), *_lookup(fds["lost"], WHAT), ("jeq_imm", 0, 0, "allow"),
            b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "allow"),
            "room",
            b.mov_reg(8, 0),
            b.st_w(8, 0, KIND_BURST), b.st_w(8, 4, what), b.ldx_dw(1, 10, NOW), b.stx_dw(8, 1, 8),
            b.ldx_w(1, 10, TGID), b.stx_w(8, 1, 16), b.ldx_w(1, 10, PPID), b.stx_w(8, 1, 20),
            b.ldx_dw(1, 10, START), b.stx_dw(8, 1, 24), b.ldx_dw(1, 10, INO), b.stx_dw(8, 1, 32),
            b.ldx_w(1, 10, DEV), b.stx_w(8, 1, 40), b.st_w(8, 44, 0), *[b.st_dw(8, at, 0) for at in range(48, HEAD.size, 8)],
            # qué programa es: quien acaba antes de que se lea el registro ya no lo puede decir
            *([] if any(off.get(k) is None for k in kshield.EXE_FIELDS) else [
                *kshield.exe_key(off, PROG, "noexe"),
                *[i for n in range(0, 24, 8) for i in (b.ldx_dw(1, 10, PROG + n), b.stx_dw(8, 1, 64 + n))], "noexe"]),
            *_climb(off, fds["roots"], "n", "named", "submit", True),
            "named",
            b.stx_w(8, 9, 44), b.ldx_dw(1, 10, ROOT), b.stx_dw(8, 1, 48), b.ldx_dw(1, 10, ROOT + 8), b.stx_dw(8, 1, 56),
            "submit",
            b.ldx_dw(7, 10, DUE), ("jeq_imm", 7, 0, "quiet"), ("jeq_imm", 7, 1, "asks"),
            b.st_w(8, 4, what | KEEPS),
            b.mov_reg(1, 8), b.mov_imm(2, bpfring.RB_FORCE_WAKEUP), b.call(HELPER_SUBMIT), ("ja", "allow"),
            "asks",
            b.st_w(8, 4, what | ASKS),
            b.mov_reg(1, 8), b.mov_imm(2, bpfring.RB_FORCE_WAKEUP), b.call(HELPER_SUBMIT), ("ja", "wait"),
            "quiet",                               # nadie espera: se leerá con el que pregunte, o cuando haya muchos
            b.ld_map_fd(1, fds["ring"]), b.mov_imm(2, bpfring.RB_AVAIL_DATA), b.call(bpfring.HELPER_RINGBUF_QUERY),
            b.mov_imm(2, bpfring.RB_FORCE_WAKEUP), ("jgt_imm", 0, RING // 4, "many"), b.mov_imm(2, bpfring.RB_NO_WAKEUP),
            "many",
            b.mov_reg(1, 8), b.call(HELPER_SUBMIT), ("ja", "allow"),
            "wait",
            b.ldx_dw(8, 10, NOW), b.add_imm(8, (CUT_WAIT_MS if what == CUT else WAIT_MS) * 10**6), b.mov_imm(9, 0),
            *([b.ldx_dw(1, 10, RINGED), ("jne_imm", 1, IS_RING, "term"), b.add_imm(8, (RING_WAIT_MS - WAIT_MS) * 10**6), "term"]
              if repeats and what != CUT else []),
            *([] if repeats else
              [b.st_w(10, WHAT, 0), *_lookup(fds["room"], WHAT), ("jeq_imm", 0, 0, "allow"), b.stx_dw(10, 0, SCRATCH)]),
            b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(6, 0)]
    out += _spin(off, fds, what, key) if repeats else [
            "spin",
            *_lookup(fds["answers"], NOW), ("jeq_imm", 0, 0, "again"),
            b.ldx_dw(7, 0, 0), b.ld_map_fd(1, fds["answers"]), b.mov_reg(2, 10), b.add_imm(2, NOW),
            b.call(b.HELPER_MAP_DELETE), ("ja", "answered"),
            "again",
            b.ldx_dw(1, 6, off["pending"] + off["sig"]), ("jset_imm", 1, SIGKILL_BIT, "dying"),
            *cede,
            *[b.ldx_dw(1, 10, SCRATCH), b.ld_imm64(2, ROOM), b.mov_imm(3, 8), b.call(HELPER_COPY_FROM_USER)] * (3 if what == CUT else 1),
            b.call(b.HELPER_KTIME), ("jgt_reg", 8, 0, "more"), ("ja", "late"),
            "more",
            b.add_imm(9, 1), ("jgt_imm", 9, SPINS, "late"), ("ja", "spin")]
    out += ["late",
            b.st_w(10, WHAT, 0), *_lookup(fds["conf"], WHAT), ("jeq_imm", 0, 0, "allow"),
            b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 16), b.mov_imm(7, 0),
            b.ldx_dw(1, 0, 24), b.add_imm(1, 1), b.stx_dw(0, 1, 24), ("jgt_imm", 1, MISSES - 1, "mute"), ("ja", "settle"),
            "mute",
            b.call(b.HELPER_KTIME), b.mov_reg(9, 0), b.add_imm(9, MUTE_MS * 10**6),
            *_lookup(fds["conf"], WHAT), ("jeq_imm", 0, 0, "allow"), b.stx_dw(0, 9, 8), ("ja", "settle"),
            "answered",                            # a tiempo: los plazos perdidos dejan de ser seguidos
            b.st_w(10, WHAT, 0), *_lookup(fds["conf"], WHAT), ("jeq_imm", 0, 0, "allow"), b.st_dw(0, 24, 0),
            "settle",
            b.call(b.HELPER_KTIME), b.stx_dw(10, 0, TURN)]
    for p, slot in (("rs", SELF), ("rk", KIN)):
        out += _settle(fds, p, slot, what, spent)
    if repeats:
        out += [# la de un anillo, sin respuesta: no se hace, y se dice
                b.ldx_dw(1, 10, RINGED), ("jne_imm", 1, IS_RING, "goes"), ("jne_imm", 7, 0, "goes"),
                *_waits_key(key), b.ld_map_fd(1, fds["waits"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_DELETE),
                b.ld_map_fd(1, fds["ring"]), b.mov_imm(2, RECORD), b.mov_imm(3, 0), b.call(HELPER_RESERVE), ("jeq_imm", 0, 0, "refused"),
                b.mov_reg(1, 0), *[b.st_dw(1, at, 0) for at in range(0, HEAD.size, 8)],
                b.st_w(1, 0, KIND_BURST), b.st_w(1, 4, what | REFUSES), b.ldx_dw(2, 10, NOW), b.stx_dw(1, 2, 8),
                b.ldx_w(2, 10, TGID), b.stx_w(1, 2, 16), b.ldx_dw(2, 10, START), b.stx_dw(1, 2, 24),
                b.ldx_dw(2, 10, INO), b.stx_dw(1, 2, 32), b.ldx_w(2, 10, DEV), b.stx_w(1, 2, 40),
                b.mov_imm(2, bpfring.RB_FORCE_WAKEUP), b.call(HELPER_SUBMIT),
                "refused", b.mov_imm(0, -EAGAIN), b.exit_(),
                "goes",
                # la llamada sigue: la próxima será otra. Un intercambio puede volver a entrar por su otro sentido
                *(_waits(fds, what, key, 1) if what == RENAME else
                  [b.ldx_dw(1, 10, AGAIN), ("jeq_imm", 1, 0, "allow"),
                   *_waits_key(key), b.ld_map_fd(1, fds["waits"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
                   b.call(b.HELPER_MAP_DELETE)])]
    return b.assemble(out + ["allow", b.mov_imm(0, 0), b.exit_(), "dying", b.mov_imm(0, -EINTR), b.exit_()])


def since_boot() -> float:
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def parse(raw: bytes) -> dict | None:
    if len(raw) < RECORD:
        return None
    _kind, what, at, pid, parent, start, ino, dev, ln, root_ino, root_dev, runs = HEAD.unpack_from(raw)
    names = raw[HEAD.size:HEAD.size + min(ln, NAMES + NAME_MAX)].split(b"\0")[:-1]
    return {"what": what & (ASKS - 1), "asks": bool(what & ASKS), "keeps": bool(what & KEEPS), "refuses": bool(what & REFUSES), "at": at, "pid": pid, "parent": parent & (KIDS - 1),
            "kin": bool(parent & KIDS), "start": start, "ino": ino, "dev": dev, "root": (root_ino, root_dev),
            "runs": runs if any(runs) else None,
            "rel": b"/".join(reversed(names)) if ln and all(names) else b""}


class Burst:
    """Los mapas, el anillo y los programas puestos. Cerrarlo los quita."""

    def __init__(self, gate: int | None = None):
        off = offsets(b.kernel_btf())
        if off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the hooks the kernel brake needs"))
        self.off, self.links, self.progs, self.ring = off, [], [], None
        self.fds: dict[str, int] = {}
        try:
            for name, key, value, size, kind in (
                    ("conf", 4, 32, 1, b.BPF_MAP_TYPE_ARRAY), ("roots", 16, 8, ROOTS_MAX, b.BPF_MAP_TYPE_HASH),
                    ("seen", 4, SEEN.size, 4096, LRU_HASH), ("made", 16, 16, 8192, LRU_HASH),
                    ("docs", 8, 8, 128, b.BPF_MAP_TYPE_HASH), ("answers", 8, 8, 1024, LRU_HASH),
                    ("room", 4, ROOM, 1, b.BPF_MAP_TYPE_ARRAY),
                    *(() if hookmode.sleepable() else (("waits", 8, WAITS.size, 1024, LRU_HASH),))):
                self.fds[name] = b.map_create(key, value, size, os.fsencode(f"arx_burst_{name}"[:15]), kind)
            self.ring = bpfring.Ring(RING, b"arx_burst")
            for ext in DOCS:
                if len(ext) <= 8:
                    b.map_update(self.fds["docs"], ext_key(ext), struct.pack("<Q", 1))
            self.gate = os.getpid() if gate is None else gate
            fds = {**self.fds, "ring": self.ring.fd, "lost": self.ring.lost_fd}
            self.cedes = off["cedes"]
            for hook in (*HOOKS, *(() if hookmode.sleepable() else ("swap",))):
                try:
                    fd = self._load(hook, fds)
                except b.BpfError:
                    if not self.cedes or self.progs:
                        raise
                    self.cedes = False
                    fd = self._load(hook, fds)
                self.progs.append(fd)
            for fd in self.progs:
                self.links.append(b.attach(fd))
        except BaseException:
            self.close()
            raise

    def _load(self, hook: str, fds: dict) -> int:
        on = "rename" if hook == "swap" else hook
        sleeps = hookmode.sleepable()
        return b.prog_load(program(on, self.off, fds, self.cedes, swap=hook == "swap"), self.off["hooks"][on],
                           b"arx_burst_" + hook[:5].encode(), flags=BPF_F_SLEEPABLE if sleeps else 0,
                           variant=b"" if self.cedes or not sleeps else b"nocede")[0]

    def own_fds(self) -> list[int]:
        """Los descriptores de sus objetos BPF; cerrado, ninguno."""
        ring = self.ring
        return [*self.fds.values(), *((ring.fd, ring.lost_fd) if ring is not None else ()), *self.progs, *self.links]

    def turn(self, on: bool) -> None:
        b.map_update(self.fds["conf"], struct.pack("<I", 0), struct.pack("<IIQQQ", int(on), self.gate, 0, self.late(), 0))

    def late(self) -> int:
        """Las llamadas que acabaron su plazo sin respuesta."""
        return struct.unpack("<IIQQQ", b._elem(b.BPF_MAP_LOOKUP_ELEM, self.fds["conf"], struct.pack("<I", 0), b"\0" * 32))[3]

    def answer(self, at: int, value: int) -> None:
        b.map_update(self.fds["answers"], struct.pack("<Q", at), struct.pack("<Q", value))

    def set_roots(self, keys: dict[bytes, str]) -> None:
        for k in list(b.map_items(self.fds["roots"], 16, 8, ROOTS_MAX)):
            if k not in keys:
                b.map_delete(self.fds["roots"], k)
        for k in list(keys)[:ROOTS_MAX]:
            b.map_update(self.fds["roots"], k, struct.pack("<Q", 1))

    def close(self) -> None:
        progs, links, ring, maps = self.progs, self.links, self.ring, self.fds
        self.progs, self.links, self.ring, self.fds = [], [], None, {}      # antes: own_fds() no da números ya cerrados
        b.close_fds(progs, links)
        if ring is not None:
            ring.close()
        for fd in maps.values():
            with contextlib.suppress(OSError):
                os.close(fd)


# ── la respuesta del gate ────────────────────────────────────────────────────
LOOK = 16                 # ficheros anteriores que se miran en cada pregunta
CUT_S = 0.12              # lo que se tarda como mucho en apartar lo que van a acortar
KIN_S = 10.0
BROKEN_MIN = 2            # documentos que ya no empiezan como promete su formato (gate.DESTROYED_MIN)
GONE_MIN = 12             # textos que el mismo proceso dejó ilegibles: ya no es casualidad
LOOK_S = 0.015            # y el tiempo para mirarlos: lo que no dé tiempo, no se sabe
SAMPLE = 4096
LATE_NS = 5 * 10**6       # quien no espera ya habrá acabado: lo suyo solo se apunta, y se llega antes a quien sí espera
KEEP = 64                 # ficheros recordados por proceso
COPIED_S = 1.0            # lo que se espera a que acabe de guardarse un texto, para compararlo con lo que quedó
AGAIN_S = 0.05            # y cada cuánto se mira
SAID_S = 1.0              # lo que se deja entre dos avisos de un mismo proceso
REST_S = 5.0              # lo que falta por decir de un trabajo que no para, cada tanto
REFUSAL_S = 60.0          # entre dos avisos de operaciones que no se hicieron
OWNERS_MAX = 512
BAD_S = 120.0
SCAN_MAX = 2000
NEAR = 3                  # los que se miran al lado de uno borrado
BATCH = 512
OPENAT2, RESOLVE_CACHED = 437, 0x20
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
# carpetas que rehace una orden, no una copia: lo que se borra dentro no es una pérdida. True, tenga la extensión que tenga;
# False, solo si es de PLAIN: su nombre lo puede llevar también una carpeta con documentos
REBUILT = {**dict.fromkeys(("node_modules", "__pycache__", ".venv", "venv", ".tox", ".cache"), True),
           **dict.fromkeys(("site-packages", "dist-packages", "bower_components", "vendor", "target", "build", "_build", "dist",
                            "CMakeFiles", ".git", ".nox", ".gradle", ".next", ".nuxt", ".terraform", ".eggs", ".mypy_cache",
                            ".pytest_cache", ".ruff_cache", ".dist-info", ".egg-info"), False)}   # las dos últimas, al final
SQUEEZERS = {"brotli": (".br",), "xz": (".lzma",), "lzma": (".lzma",), "lzop": (".lzo",), "lzip": (".lz",), "plzip": (".lz",)}
DATABASES = {"postgres", "mysqld", "mariadbd", "mongod", "redis-server", "slapd", "influxd", "clickhouse-server"}
_libc = None
_BLOB = re.compile(rb"[0-9A-Fa-f\s]+|[0-9A-Za-z+/=_\-\s]+")


def _syscall(*args) -> int:
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    return _libc.syscall(*args)


def open_cached(path: str) -> int:
    """Abre para leer lo que el núcleo ya tiene a mano, sin esperar a nadie: quien pregunta al borrar o al sustituir tiene
    cogida la carpeta, y buscar en ella un nombre que no esté en memoria sería esperarle a él. BlockingIOError si habría
    que esperar. Antes de Linux 5.12, como siempre."""
    how = struct.pack("<QQQ", READ, 0, RESOLVE_CACHED)
    fd = _syscall(OPENAT2, -100, os.fsencode(path), how, len(how))
    if fd >= 0:
        return fd
    err = ctypes.get_errno()
    if err in (errno.EINVAL, errno.ENOSYS):
        return os.open(path, READ)
    raise OSError(err, os.strerror(err), path)


def packed(part: bytes) -> bool:
    """¿Parece cifrado o comprimido? Lo que aún se deja comprimir, no. (Cuesta décimas de lo que cuesta su entropía.)"""
    from arx.modules import ransomware
    return len(part) >= ransomware.MIN_SAMPLE_BYTES and len(zlib.compress(part, 1)) > 0.93 * len(part)


def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def noise(data: bytes) -> bool:
    """¿Ruido sin la cabecera de ningún formato conocido?"""
    from arx.modules import ransomware
    return packed(data) and ransomware.entropy(data) >= ransomware.ENTROPY_MIN and not ransomware.known_format(data)


def readable(data: bytes) -> bool:
    """¿Texto normal, y bastante para decirlo?"""
    from arx.modules import ransomware
    if len(data) < ransomware.MIN_SAMPLE_BYTES or packed(data):
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as err:
        text = data[:err.start].decode("utf-8") if err.start >= len(data) - 4 else data.decode("latin-1")
    return sum(ch.isprintable() or ch in "\t\r\n" for ch in text) / len(text) > 0.95


def healthy(path: str, data: bytes, places: list[bytes]) -> bool | None:
    """¿Lo que hay ahora en `path` es un fichero normal? True; False si es un documento destruido; None si no se sabe
    (parece cifrado o comprimido, también solo en un trozo de `places`; o es demasiado poco para decirlo)."""
    from arx.modules import ransomware
    bad = ransomware.destroyed_head(path, data[:ransomware.HEAD_BYTES])
    if bad is not None:
        return not bad
    if not data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as err:
        text = "" if err.start < len(data) - 4 else "t"        # cortado a mitad de un carácter
    for part in (data, *places):
        if packed(part):
            return None
    if not text:
        return True if len(data) >= ransomware.MIN_SAMPLE_BYTES else None
    if len(data) >= 256 and _BLOB.fullmatch(data) and len(data.split()) < len(data) / 40:
        return None                                # texto, pero de un cifrado escrito en base64 o en hexadecimal
    return True


def _look(fd: int, path: str) -> bool | None:
    """`healthy` de lo que hay en el disco: el principio, el medio y el final."""
    size = os.fstat(fd).st_size
    places = [os.pread(fd, SAMPLE, at) for at in (size // 2, size - SAMPLE)] if size > SAMPLE else []
    return healthy(path, os.pread(fd, SAMPLE, 0), places)


def rebuilt(rel: str) -> bool:
    """¿Está `rel` (la ruta desde la carpeta de datos, no la de más arriba) en un árbol de REBUILT?"""
    *folders, name = rel.split("/")
    plain = os.path.splitext(name)[1].lower() in PLAIN
    kinds = [REBUILT.get(d, REBUILT.get(os.path.splitext(d)[1])) for d in folders]
    return True in kinds or (plain and False in kinds)


class Beside:
    """Lo que apareció o cambió hace poco en una carpeta, y a qué nombre se parece cada uno."""

    def __init__(self, folder: str, since: int):
        self.recent: list[str] = []
        self.named: dict[str, list[str]] = {}
        self.heads: dict[str, bytes] = {}
        with os.scandir(folder) as it:
            for e in itertools.islice(it, SCAN_MAX):
                if not e.is_file(follow_symlinks=False) or e.stat(follow_symlinks=False).st_mtime_ns < since:
                    continue
                self.recent.append(e.path)
                plain = e.name.removeprefix(".")
                stems = {plain} if plain != e.name else set()       # «.x.docx.tmp» y «x.docx.locked», de «x.docx»
                for i, ch in enumerate(e.name):
                    if ch == "." and i:
                        stems |= {e.name[:i], e.name[:i].removeprefix(".")}
                for stem in stems:
                    self.named.setdefault(stem, []).append(e.path)

    def of(self, name: str) -> tuple[list[str], list[str]]:
        """Los que se llaman casi como él, y unos pocos de los demás."""
        stem, ext = os.path.splitext(name)
        mine = list(dict.fromkeys([*self.named.get(name, ()), *(self.named.get(stem, ()) if ext else ())]))[:NEAR]
        return mine, [p for p in self.recent[:2 * NEAR] if p not in mine]

    def head(self, path: str) -> bytes:
        if path not in self.heads:
            with open(path, "rb", opener=lambda p, how: os.open(p, how | os.O_NOFOLLOW | os.O_NONBLOCK)) as g:
                self.heads[path] = g.read(SAMPLE)
        return self.heads[path]


class Lost(list):
    """Lo que se perdió de una vez, [(ruta, pid)…], con lo que se sabe de cada fichero (`files`), desde cuándo (`since`, en
    segundos) y de qué trabajo es (`job`). `rest`: lo que faltaba por decir de uno ya dicho. `uncopied`: de cuántos no hay copia
    de justo antes. `bare`: cuántos más, que no están aquí, se fueron sin ella."""

    def __init__(self, files: list[dict], job: tuple, rest: bool = False, uncopied: int = 0, bare: int = 0):
        super().__init__((f["path"], f["pid"]) for f in files)
        self.files, self.rest, self.uncopied, self.bare = files, rest, uncopied, bare
        self.job = f"rush:{job[0]}|{job[1]}"
        self.since = min((f["at"] for f in files), default=time.time_ns()) / 10**9


class BurstGate:
    """La parte del gate: su hilo (`arx-gate-burst`) solo lee el anillo, mira y contesta; guardar es de firstcopy."""

    def __init__(self, burst: Burst, first, known=None, clock=time.monotonic, found=None):
        self.found = found                         # (pid, [(ruta, pid)…], ¿solo textos?): quien destruye
        self.gone: dict[tuple, dict[str, dict]] = {}     # de quién → lo que dejó ilegible, sin contar todavía
        self.said: dict[tuple, float] = {}         # el proceso ya dicho → cuándo
        self.due: dict[tuple, tuple] = {}          # hijos que ya acabaron → cuándo se dice, si no pregunta otro antes
        self.later: list[dict] = []                # textos que se están guardando todavía
        self.lock = threading.Lock()               # lo cuentan dos hilos: el que contesta y el que lee las carpetas
        self.burst, self.first, self.clock = burst, first, clock
        self.known = known or Known()
        self.files: collections.OrderedDict = collections.OrderedDict()     # de quién → sus últimos ficheros
        self.bad: dict[tuple, float] = {}          # quien destruyó algo, o parece → hasta cuándo no se le da por bueno
        self.keys: dict[bytes, str] = {}
        self.runs: collections.OrderedDict = collections.OrderedDict()      # clave de un programa → _program de quien lo corría
        self.jobs = rushjob.Jobs(first, lambda: list(self.keys.values()))
        self.last = float("-inf")
        self.bare: collections.OrderedDict = collections.OrderedDict()      # de quién → lo que se fue sin copia (_uncopied)
        self.missed: collections.OrderedDict = collections.OrderedDict()    # sus rutas: cada una se cuenta una vez
        self.usual: collections.OrderedDict = collections.OrderedDict()     # procesos a los que se contestó KNOWN
        self.counts = {"asked": 0, "clear": 0, "watch": 0, "known": 0, "kept": 0, "bare": 0, "refused": 0}
        self.refusal = float("-inf")               # cuándo se dijo la última
        self.slowest = 0.0
        self.scans: queue.Queue = queue.Queue()
        self.wall = time.time_ns() - time.monotonic_ns()
        self.disp = bpfring.Dispatcher(burst.ring)
        self.disp.on(KIND_BURST, self.record)

    def start(self) -> None:
        # todo lo que hace falta hasta parar a alguien, leído ya: la primera pregunta tampoco puede esperar al disco
        from arx.modules import containers, exeid, gate, procsig, ransomware, ransomcanary, response    # noqa: F401
        with contextlib.suppress(OSError):
            gate.who(os.getpid())
        threading.Thread(target=self._scan, name="arx-gate-burst-dir", daemon=True).start()
        self.disp.start("arx-gate-burst")
        self.burst.turn(True)

    def close(self) -> None:
        """Primero se apaga: quien espere acaba su plazo, y nadie más pregunta."""
        with contextlib.suppress(OSError, ValueError):
            self.burst.turn(False)
        self.disp.stop()
        self.scans.put(None)
        self.burst.close()

    def status(self) -> dict:
        try:
            late = self.burst.late()
        except (OSError, KeyError):                # se cerraba
            late = None
        return {**self.counts, "late": late, "lost": self.burst.ring.lost() if self.burst.ring is not None else None,
                "slowest_ms": round(self.slowest * 1e3, 1)}

    def set_roots(self, roots: list[str]) -> None:
        """Las carpetas de datos y los discos montados dentro, si son de este equipo: leer de uno de red o de FUSE puede no
        volver, y quien mira y quien guarda son un hilo cada uno."""
        from arx.modules import ransomcanary
        types = ransomcanary.mount_types()

        def local(path: str) -> bool:
            where = max((m for m in types if path == m or path.startswith(m.rstrip("/") + "/")), key=len, default="")
            return types.get(where) in (*ransomcanary.LOCAL_FS, "overlay", None)
        below = [m for m, t in types.items() if t in ransomcanary.LOCAL_FS
                 and any(m.startswith(r.rstrip("/") + "/") for r in roots)]
        keys = {}
        for path in [*filter(local, roots), *below]:
            try:
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                ino, dev, sub = b.root_key(fd)
            finally:
                os.close(fd)
            if sub is None or (sub and self.burst.off.get("btrfs") is None):
                continue
            keys.setdefault(struct.pack("<QQ", ino, (dev & 0xFFFFFFFF) | (sub & 0xFFFFFFFF) << 32), path)
        self.keys = keys
        self.burst.set_roots(keys)

    # el hilo
    def record(self, raw: bytes) -> None:
        rec = parse(raw)
        if rec is None:
            return
        if rec["refuses"]:
            self._refused(rec)
            return
        began = self.clock()
        value = CLEAR
        try:
            value = self._answer(rec, began)
        finally:
            if rec["asks"]:
                self.burst.answer(rec["at"], value)
                self.slowest = max(self.slowest, self.clock() - began)
                self.counts["asked"] += 1
                self.counts[{CLEAR: "clear", KNOWN: "known"}.get(value, "watch")] += 1

    def _refused(self, rec: dict) -> None:
        """Una operación pedida por io_uring que no se hizo porque no llegó a tiempo la respuesta: se dice, una vez por rato."""
        self.counts["refused"] += 1
        if self.clock() - self.refusal < REFUSAL_S:
            return
        self.refusal = self.clock()
        path = next((f["path"] for f in reversed(self.files.get((rec["pid"], rec["start"]), ())) if f["ino"] == rec["ino"]), None)
        print(tr("⚠ gate: an operation of {exe} (pid {pid}) on {path} was not done: it was asked for through io_uring and Arx could "
                 "not look at the file in time; it can be tried again ({n} so far)", exe=_exe(rec["pid"]) or "?", pid=rec["pid"],
                 path=path or "?", n=self.counts["refused"]), flush=True)

    def hot(self) -> bool:
        """¿Hay ahora mismo alguien yendo deprisa? Entonces importa quién escribe (Jobs.wrote)."""
        return self.clock() - self.last < KIN_S

    def _answer(self, rec: dict, now: float) -> int:
        self.last = now
        root = self.keys.get(struct.pack("<QQ", *rec["root"]))
        path = os.path.join(root, os.fsdecode(rec["rel"])) if root and rec["rel"] else None
        rec["again"] = path is not None and rec["what"] == UNLINK and rebuilt(os.fsdecode(rec["rel"]))
        owners = [(rec["pid"], rec["start"])] + ([("kids", rec["parent"])] if rec["kin"] else [])
        rec["exe"], rec["other"] = self._program(rec) if rec["kin"] and path is not None else (None, False)
        value, late = CLEAR, rec["keeps"] and not rec["asks"] and time.monotonic_ns() - rec["at"] >= LATE_NS
        if rec["asks"] or (rec["keeps"] and not late):
            value = KNOWN if self.known(rec["pid"]) else self._judge(rec, owners, path, now)
            if value == KNOWN:
                self._usual(rec)
        if path is not None and value != KNOWN:
            if late and rec["what"] != OPEN and self.first.on():
                rec["kept"] = False                # se leyó tarde: para entonces ya no estaba
            f = {"path": path, "what": rec["what"], "ino": rec["ino"], "at": rec["at"] + self.wall, "ok": None,
                 "boot": rec["at"] / 10**9 + since_boot() - time.monotonic(),      # cuándo, contado desde el arranque
                 # se quiso guardar, y qué pasó; lo ilegible que quedó en su lugar; si ya se ha dicho
                 "tried": "kept" in rec, "kept": rec.get("kept"), "fail": False, "near": None, "listed": False,
                 "asked": False, "pid": rec["pid"], "start": rec["start"], "parent": rec["parent"], "kin": rec["kin"],
                 "gone": False, "waits": False, "told": False, "odd": False, "loss": False, "again": rec["again"], "exe": rec["exe"],
                 "other": rec["other"], "runs": rec["runs"], "bare": False}
            if rec.get("kept") is False and rec["what"] != OPEN and not rec["again"] and not (late and self._works_so(rec)):
                self._uncopied(f)
            for o in owners:
                q = self.files.setdefault(o, collections.deque(maxlen=KEEP))
                self.files.move_to_end(o)
                q.append(f)
            while len(self.files) > OWNERS_MAX:
                self.files.popitem(last=False)
        return value

    def _usual(self, rec: dict) -> None:
        self.usual[rec["pid"], rec["start"]] = True
        while len(self.usual) > OWNERS_MAX:
            self.usual.popitem(last=False)

    def _works_so(self, rec: dict) -> bool:
        """De lo que se leyó tarde: ¿es de quien lo hace por oficio (Known)? Si ya acabó, por lo que se supo de él."""
        if (rec["pid"], rec["start"]) in self.usual:
            return True
        if self.known(rec["pid"]):
            self._usual(rec)
            return True
        return False

    def _uncopied(self, f: dict) -> None:
        """Se fue sin que hubiera copia: se cuenta, y se dice una vez con lo demás de su trabajo (`_lost`)."""
        f["bare"] = True
        o = (f["parent"], f["exe"]) if f["exe"] else (f["pid"], f["start"])
        with self.lock:
            if f["at"] - self.missed.get(f["path"], -BAD_S * 10**9) < BAD_S * 10**9:      # vaciado y luego borrado: uno
                return
            self.missed[f["path"]] = f["at"]
            self.missed.move_to_end(f["path"])
            while len(self.missed) > 8 * OWNERS_MAX:
                self.missed.popitem(last=False)
            self.counts["bare"] += 1
            c = self.bare.get(o)
            if c is None or f["at"] - c["last"]["at"] > BAD_S * 10**9:      # lo de hace rato ya no es de este trabajo
                c = self.bare[o] = {"n": 0, "listed": 0, "told": 0, "since": None}
            self.bare.move_to_end(o)
            c.update(n=c["n"] + 1, since=c["since"] or f["at"], last=f)
            while len(self.bare) > OWNERS_MAX:
                self.bare.popitem(last=False)

    def _program(self, rec: dict) -> tuple[str | None, bool]:
        """Qué programa es el hijo que dejó ese registro, y si corre otra cosa que lo que hay en esa ruta. Uno que dure poco ya no
        estará: lo dice el núcleo, si se vio antes a otro con el mismo que siguiera vivo."""
        got = None if rec["asks"] else self.runs.get(rec["runs"])
        if got is None:
            exe = _exe(rec["pid"])
            got = exe, os.path.basename(exe or "") in SQUEEZERS and exeid.another(rec["pid"], exe)
            if exe and rec["asks"] and rec["runs"]:         # espera la respuesta: es él, y sigue ahí
                self.runs[rec["runs"]] = got
                self.runs.move_to_end(rec["runs"])
                while len(self.runs) > OWNERS_MAX:
                    self.runs.popitem(last=False)
        return got

    def _judge(self, rec: dict, owners: list, path: str | None, now: float) -> int:
        before = {id(f): f for o in owners for f in list(self.files.get(o, ()))[-LOOK:]}
        good = unknown = aside = again = 0
        bad, changed = None, False                 # changed: hay algo cambiado, no solo borrado, que no se sabe
        for f in sorted(before.values(), key=lambda f: -f["at"])[:LOOK]:
            if f["ok"] is None and self.clock() - now < LOOK_S:
                with contextlib.suppress(OSError):
                    f["ok"] = self._now(f)
            if f["ok"] is False:
                bad = bad or f
                continue
            if f["ok"] is None and f["what"] == UNLINK and not f["odd"]:
                if rec["what"] != UNLINK and f["pid"] != rec["pid"]:
                    aside += 1                     # que otro borre no dice nada de lo que este cambia
                    continue
            elif f["ok"] is None:
                changed = True
            if f["again"] and not f["odd"]:
                again += f["ok"] is True           # no es una pérdida, y tampoco dice nada bueno de quien lo borra
                continue
            good, unknown = good + (f["ok"] is True), unknown + (f["ok"] is None)
        loss = bad is not None or any(f["loss"] for f in before.values())
        if loss:
            self._bad(owners, now)
        elif any(self.bad.get(o, 0.0) > now for o in owners):
            changed = True
        elif unknown <= 1 and (good or (not unknown and (aside or (again and rec["again"])))):
            return CLEAR
        if path is not None:
            self._watch(rec, path, bad)
        if self.gone or any(f["gone"] or f["ok"] is False for f in before.values()):
            self._count(rec, list(before.values()), rec["exe"], rec["at"] + self.wall)
        if loss:
            return WATCH_LOSS
        return WATCH_KIN if changed else WATCH

    def _bad(self, owners: list, now: float) -> None:
        with self.lock:
            for o in owners:
                self.bad[o] = now + BAD_S
            if len(self.bad) > OWNERS_MAX:
                self.bad = {k: t for k, t in self.bad.items() if t > now}

    def _count(self, who: dict, files: list, exe: str | None, at: int, lives: bool = True) -> None:
        """Lo que no promete cabecera no se sabe destruido con solo mirarlo; con lo que se guardó de él antes, sí. Cuenta lo
        del mismo proceso y, de los que lanzó su mismo padre, lo de hace nada y con el mismo programa. Si ya acabó (no `lives`),
        el siguiente que lance su padre dice lo de todos, que a él sí se le puede parar; si no viene ninguno, se dice igual."""
        if self.found is None:
            return
        me = (who["pid"], who["start"])
        o = (who["parent"], exe) if exe else me
        with self.lock:
            now = self.clock()
            mine = {**self.gone.pop(o, {}), **{f["path"]: f for f in files if (f["gone"] or (f["ok"] is False and not f["told"]))
                                               and (f["pid"] == who["pid"] or (exe and f["exe"] == exe))}}
            if exe:
                mine = {p: f for p, f in mine.items() if f["at"] > at - KIN_S * 10**9}
            enough = len(mine) >= GONE_MIN or sum(f["ok"] is False for f in mine.values()) >= BROKEN_MIN or (
                now - self.said.get(o, -BAD_S) < BAD_S and any(f["fail"] for f in mine.values()))     # ya no se guarda todo
            if not mine or (enough and not lives and not exe and o in self.said):
                return
            if not enough or (not lives and exe) or now - self.said.get(me, -SAID_S) < SAID_S:
                self.gone[o] = dict(list(mine.items())[-KEEP:])
                if enough and not lives:
                    self.due[o] = (now + KIN_S, who)
                for d in (self.gone, self.due):
                    while len(d) > OWNERS_MAX:
                        del d[next(iter(d))]
                return
            broken = self._told(o, [*files, *mine.values()], mine, now)
            self.said[me] = now
            lost = self._lost(o, who, mine, at)
        self.found(who["pid"], lost, broken < BROKEN_MIN)

    def _lost(self, o: tuple, who: dict, mine: dict, at: int, rest: bool = False) -> Lost:
        """Lo contado y, delante, lo demás que dejó ilegible el mismo sin que diera tiempo a guardarlo: los primeros."""
        exe = o[1] if isinstance(o[1], str) else None
        near = {f["path"]: f for f in list(self.files.get(("kids", who["parent"]) if exe else o, ()))
                if f["near"] and not f["listed"] and f["path"] not in mine and f["exe"] == exe and f["at"] > at - KIN_S * 10**9}
        files = sorted([*near.values(), *mine.values()], key=lambda f: f["at"]) if near else list(mine.values())
        c = self.bare.get(o)
        if c and c["last"]["at"] < at - BAD_S * 10**9:
            c = None
        for f in files:
            if c and f["bare"] and not f["listed"]:
                c["listed"] += 1
            f["listed"] = True
        if c:
            c.update(told=max(c["n"] - c["listed"], 0), since=None)
        return Lost(files, o, rest, sum(map(self._no_copy, files)), c["told"] if c else 0)

    def _no_copy(self, f: dict) -> bool:
        """¿No hay copia de lo que era justo antes?"""
        kept = False if f["fail"] else self.first.kept(f["path"], f["at"])
        return kept is False or (kept is None and not f["kept"] and self.first.was(f["path"]) is None)

    def _rest(self) -> list[tuple]:
        """Los trabajos ya dichos de los que queda algo por decir."""
        now = self.clock()
        said = [o for o, t in list(self.said.items()) if now - t < BAD_S]
        return [o for o in said if any(not f["listed"] for f in list(self.gone.get(o, {}).values())) or self._more_bare(o)]

    def _more_bare(self, o: tuple) -> dict | None:
        """Lo que se fue sin copia de ese trabajo desde la última vez que se dijo."""
        c = self.bare.get(o)
        return c if c and c["n"] - c["listed"] > c["told"] else None

    def _told(self, o: tuple, files: list, mine: dict, now: float) -> int:
        """Contado: no vuelve a contar contra otro. → cuántos eran documentos destruidos."""
        broken = sum(f["ok"] is False for f in mine.values())
        for f in files:
            f["gone"], f["told"] = None, True
        self.due.pop(o, None)
        self.said[o] = now
        while len(self.said) > OWNERS_MAX:
            del self.said[next(iter(self.said))]
        return broken

    def _overdue(self) -> None:
        """Los hijos que acabaron, y su padre no lanzó a ninguno más."""
        now = self.clock()
        for o, (when, who) in list(self.due.items()):
            if when > now:
                continue
            with self.lock:
                mine = self.gone.pop(o, {}) if self.due.pop(o, None) else {}
                if not mine or now - self.said.get(o, -BAD_S) < 2 * KIN_S:      # el resto de lo que ya se dijo
                    continue
                broken = self._told(o, list(mine.values()), mine, now)
                lost = self._lost(o, who, mine, max(f["at"] for f in mine.values()))
            if len(mine) >= GONE_MIN or broken >= BROKEN_MIN:
                self.found(who["pid"], lost, broken < BROKEN_MIN)
        for o in self._rest():                             # siguen contando para lo que venga; aquí solo se completa la lista
            with self.lock:
                mine = {p: f for p, f in self.gone.get(o, {}).items() if not f["listed"]}
                c = self._more_bare(o)
                left = [*mine.values(), *([c["last"]] if c else [])]
                if not left:
                    continue
                last = max(left, key=lambda f: f["at"])
                since = min([*(f["at"] for f in mine.values()), *([c["since"] or last["at"]] if c else [])])
                # cuando para, o cada poco si no para: así se sabe que sigue (recovery.recover)
                if time.time_ns() < min(last["at"] + 2 * SAID_S * 10**9, since + REST_S * 10**9):
                    continue
                lost = self._lost(o, last, mine, last["at"], rest=True)
            self.found(last["pid"], lost, True)

    def _now(self, f: dict) -> bool | None:
        """¿Cómo quedó un fichero anterior? True, bien; False, destruido; None, aún no se sabe."""
        try:
            ok = self._seen(f, open_cached(f["path"]))
            if f["waits"] and not f["asked"]:      # puede no venir otra pregunta que lo vuelva a mirar
                f["asked"] = True
                self.scans.put(f)
            return ok
        except (FileNotFoundError, BlockingIOError) as e:
            if (f["what"] == UNLINK or isinstance(e, BlockingIOError)) and not f["asked"]:
                f["asked"] = True                  # leer la carpeta, o buscar en ella un nombre, sí espera: en otro hilo
                self.scans.put(f)
            return None

    def _seen(self, f: dict, fd: int) -> bool | None:
        """Lo mismo, con lo que hay ahora en su sitio abierto en `fd` (y lo cierra)."""
        try:
            st = os.fstat(fd)
            if f["what"] in (OPEN, CUT):
                if st.st_mtime_ns < f["at"] - 10**7:   # abierto, sin escribir todavía
                    f["asked"] = False
                    return None
            elif st.st_ino == f["ino"]:                # aún no lo quitó
                f["asked"] = False
                return None
            ok = _look(fd, f["path"])
            if ok is False:
                f["near"] = f["path"]
            if ok is None and f["gone"] is False and self.found is not None:
                if noise(os.pread(fd, SAMPLE, 0)):
                    f["near"] = f["path"]
                    f["gone"] = f["loss"] = self._was_text(f) or self._unkept(f)
                    f["waits"] = not f["gone"] and self.first.was(f["path"]) is None
            return ok
        finally:
            os.close(fd)

    def _was_text(self, f: dict) -> bool:
        """¿Era texto lo que se guardó de él antes de que este proceso lo tocara?"""
        out = self.first.was(f["path"])
        if out is None:
            return False
        with open(out, "rb") as g:
            return readable(g.read(SAMPLE))

    def _unkept(self, f: dict) -> bool:
        """¿Se quiso guardar y no se pudo? Entonces lo que era lo dice su nombre, y cuenta como lo que sí se guardó."""
        if f["tried"] and self.first.was(f["path"]) is None and os.path.splitext(f["path"])[1].lower() in {*DOCS, *PLAIN} \
                and (f["kept"] is False or self.first.kept(f["path"], f["at"]) is False):
            f["fail"] = True
        return f["fail"]

    def _scan(self) -> None:
        self.known.prepare()
        end = False
        while not end:
            with contextlib.suppress(Exception):           # lo que falle no se lleva el hilo
                batch: list = []
                with contextlib.suppress(queue.Empty):
                    batch.append(self.scans.get(timeout=AGAIN_S if self.later else 1.0 if self.due or self._rest() else None))
                    while batch[-1] is not None and len(batch) < BATCH:
                        batch.append(self.scans.get_nowait())
                end = batch[-1:] == [None]
                self._look([f for f in batch if f is not None])
                self._overdue()

    def _look(self, batch: list) -> None:
        """Lo que no estaba a mano, por carpetas: cada una se lee una vez, y solo si falta algo de ella."""
        folders: dict[str, list] = {}
        for f in batch:
            folders.setdefault(os.path.dirname(f["path"]), []).append(f)
        for d, files in folders.items():
            beside = None
            for f in files:
                with contextlib.suppress(Exception):       # sin saberlo, no cuenta ni a favor ni en contra
                    try:
                        with contextlib.suppress(FileNotFoundError):
                            f["ok"] = self._seen(f, os.open(f["path"], READ))
                            if f["waits"]:
                                self.later.append(f)
                            continue
                        if f["what"] != UNLINK:
                            continue
                        beside = beside or Beside(d, min(g["at"] for g in files) - 10**10)
                        f["ok"] = self._gone(f, beside)
                    except FileNotFoundError:              # también se borró la carpeta, o lo que tenía al lado
                        f["ok"] = f["again"] or None
        self._tell([*batch, *self._copied()])

    def _copied(self) -> list:
        """Los que esperaban a que se acabara de guardar lo que eran."""
        waiting, self.later, ready = self.later, [], []
        for f in waiting:
            if self.first.was(f["path"]) is not None:
                with contextlib.suppress(OSError):
                    if f["gone"] is False and self._was_text(f):
                        f["gone"] = f["loss"] = True
                        ready.append(f)
            elif f["gone"] is False and self._unkept(f):
                f["gone"] = f["loss"] = True
                ready.append(f)
            elif time.time_ns() - f["at"] < (KIN_S if f["kept"] else COPIED_S) * 10**9:
                self.later.append(f)
        return ready

    def _tell(self, files: list) -> None:
        """Lo que se acaba de saber se cuenta ya: quien va deprisa lleva para entonces muchos más, o acabó."""
        from arx.modules import gate
        groups: dict[tuple, list] = {}
        for f in files:
            if f["loss"] or f["ok"] is False:
                self._bad([(f["pid"], f["start"])] + ([("kids", f["parent"])] if f["kin"] else []), self.clock())
            if f["gone"] or f["ok"] is False:
                groups.setdefault((f["parent"], f["exe"]) if f["exe"] else (f["pid"], f["start"]), []).append(f)
        for mine in groups.values():
            f = max(mine, key=lambda f: f["at"])
            start, tick = gate._start_of(f["pid"]), 10**9 // os.sysconf("SC_CLK_TCK")
            lives = start is not None and abs(start - f["start"] // tick) <= 1 and not gate._ended(f["pid"])
            self._count(f, mine, f["exe"], f["at"], lives)

    def _gone(self, f: dict, beside: Beside) -> bool | None:
        """Se borró y no volvió: ¿lo sustituye otro al lado (`x.docx.locked`, uno nuevo que parece cifrado)? De un texto no hay
        cabecera que mirar: cuenta (GONE_MIN) si lo guardado de él se leía y lo que quedó con su nombre no. Sin nada raro al
        lado, no se sabe si borrar un documento es perderlo, salvo donde lo rehace una orden (REBUILT)."""
        from arx.modules import ransomware
        name = os.path.basename(f["path"])
        doc = os.path.splitext(name)[1].lower() in DOCS and not f["again"]
        mine, others = beside.of(name)
        for i, path in enumerate([*mine, *others][:NEAR]):
            head = beside.head(path)
            if i < len(mine) and ransomware.destroyed_head(f["path"], head) is True:
                f["near"] = path
                return False
            if healthy(path, head, []) is not True:
                f["odd"] = True
                if noise(head):
                    text = self._was_text(f)
                    f["loss"] = text or doc
                    if i < len(mine) and f["gone"] is False and self.found is not None and not self._squeezed(f, path):
                        f["near"] = path
                        if text or self._unkept(f):
                            f["gone"] = True
                        elif self.first.was(f["path"]) is None:
                            self.later.append(f)
                return None
        return None if doc else True

    def _squeezed(self, f: dict, path: str) -> bool:
        """¿Lo borró un compresor de un paquete, y `path` es lo suyo? Los de SQUEEZERS no dejan cabecera por la que saberlo."""
        exe = f["exe"] or _exe(f["pid"]) or ""
        return os.path.splitext(path)[1] in SQUEEZERS.get(os.path.basename(exe), ()) and self.known.package_of(exe) is not False \
            and not (f["other"] if f["exe"] else exeid.another(f["pid"], exe))

    def _watch(self, rec: dict, path: str, bad: dict | None) -> None:
        """Lo que está a punto de cambiar, y lo que siga, guardado antes."""
        from arx.modules import gate
        if self.first.on():
            rec["kept"] = None if rec["what"] == OPEN else False
        start = gate._start_of(rec["pid"])
        if start is None or abs(start - rec["start"] // (10**9 // os.sysconf("SC_CLK_TCK"))) > 1:
            return
        if bad is not None:
            self.first.destroyer(rec["pid"], start, bad["path"])
        s = self.first.burst(rec["pid"], start, path if rec["what"] == OPEN else None)
        if s is None or rec["what"] == OPEN:
            return
        try:
            fd = open_cached(path)
        except OSError:
            return
        kept = False
        try:
            if os.fstat(fd).st_ino == rec["ino"]:
                if rec["what"] == CUT:
                    kept = self.first.cut(fd, path, rec["pid"], s, self.clock() + CUT_S)
                else:
                    kept = self.first.going(fd, path, rec["pid"], s)
        finally:
            if rec["what"] == CUT or not kept:
                os.close(fd)
        rec["kept"] = kept
        self.counts["kept"] += kept


class Known:
    """Quien reescribe o borra muchos ficheros por oficio: git de un paquete (salvo cuando su orden es borrar) y los servidores
    de bases de datos de un paquete que corren como servicio; siempre que no lleven dentro código de fuera del sistema."""

    def __init__(self, package=None):
        self.package = package
        self.cache: dict[tuple, bool | None] = {}

    def __call__(self, pid: int) -> bool:
        from arx.modules import gate, ransomware
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            name = os.path.basename(exe)
            with open(f"/proc/{pid}/cgroup", encoding="ascii", errors="replace", newline="\n") as f:
                cg = f.read().strip().rsplit("::", 1)[-1]
            if gate._arx_proc(pid, cg) == "arx":
                return True
            if name == "git":
                with open(f"/proc/{pid}/cmdline", encoding="utf-8", errors="replace", newline="\n") as f:
                    command = ransomware.git_command(f.read(4096).split("\0"))
                if not command or command in ransomware.GIT_CLEARS:
                    return False
            elif name not in DATABASES or not cg.startswith("/system.slice/"):
                return False
            return self._packaged(pid, exe) and clean(pid)
        except OSError:
            return False

    def package_of(self, exe: str) -> bool | None:
        """Lo mismo de un programa que quizá ya acabó: por su ruta. None: aún no se sabe."""
        try:
            st = os.stat(exe)
        except OSError:
            return False
        return True if self._packaged(None, exe, st) else self.cache.get(self._key(exe, st), False)

    def _packaged(self, pid: int | None, exe: str, st: os.stat_result | None = None) -> bool:
        """Lo que diga el gestor de paquetes, que tarda: se le pregunta aparte, y mientras no conteste, no."""
        st = st or fusefence.stat_proc_exe(pid)
        if st is None:
            return False
        key = self._key(exe, st)
        if key not in self.cache:
            if len(self.cache) >= 64:
                self.cache.clear()
            self.cache[key] = None

            def ask():
                from arx.modules import exeid, provenance
                try:
                    self.cache[key] = bool(self.package(pid, exe) if self.package else
                                           provenance.package_of(exe) if pid is None else exeid.package(pid, exe))
                except Exception:  # noqa: BLE001 - sin respuesta: se le mira como a cualquiera, y se pregunta otra vez
                    self.cache.pop(key, None)
            threading.Thread(target=ask, name="arx-gate-burst-pkg", daemon=True).start()
        return self.cache.get(key) is True

    @staticmethod
    def _key(exe: str, st: os.stat_result) -> tuple:
        return (exe, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)

    def prepare(self, places=("/usr/bin/git",)) -> None:
        """Lo de git, preguntado al empezar: así ya se sabe en el primer checkout."""
        from arx.modules import provenance
        for path in places:
            with contextlib.suppress(Exception):   # sin git o sin respuesta: se preguntará cuando aparezca
                exe = os.path.realpath(path)
                before = self._key(exe, os.stat(exe))
                ok = bool(self.package(None, exe) if self.package else provenance.package_of(exe))
                if self._key(exe, os.stat(exe)) == before:
                    self.cache[before] = ok


def clean(pid: int) -> bool:
    """¿Todo el código que tiene cargado está en las carpetas del sistema?"""
    with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
        for line in f.read().split("\n"):
            part = line.split(None, 5)
            if len(part) == 6 and "x" in part[1] and not part[5].startswith(("/usr/", "/lib", "/bin/", "/sbin/", "[")):
                return False
    return True


def settings(cfg: dict | None) -> dict:
    """`ransomware.burst`: «auto» (por defecto: si el núcleo lo permite) u «off»."""
    r = (cfg or {}).get("ransomware") if isinstance((cfg or {}).get("ransomware"), dict) else {}
    return {"enabled": str(r.get("burst", "auto")).lower() not in ("off", "false", "0", "no")}


def available() -> tuple[bool, str | None]:
    ok, why = b.available()
    return ok, None if ok else why

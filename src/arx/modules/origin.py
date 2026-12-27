"""0.1.3 · de dónde sale cada cosa: qué se ejecutó y con qué argumentos, quién puso un puerto a la escucha, quién lo tiene
ahora y a qué puertos cerrados llaman.

Cinco programas del guardián, cada uno por su cuenta (el que un núcleo no acepte deja a los demás, y su parte sigue con el
camino de siempre; `status` dice cuál y por qué):

- exec: tracepoint `sched_process_exec`. Un registro por programa ejecutado: el proceso y cuándo nació, su padre y cuándo
  nació, usuario, usuario de la sesión, cgroup, la ruta y los argumentos (hasta ARGS bytes).
- fork: tracepoint `sched_process_fork`. De quién nació cada proceso, en un mapa con los FORKS_MAX últimos: el que escribe
  y termina sin ejecutar nada propio (el `( … )` de un guion) corre el programa de quien lo creó (`program_of`).
  Los dos llevan también el reloj con el que el núcleo fecha los ficheros (`_dates_clock`): con el mismo reloj en los dos
  lados se sabe qué programa corría cuando algo cambió (`programs_at`). Donde no se puede leer, `status` lo dice ("dates").
- listen: tracepoint `inet_sock_set_state`, al empezar o dejar de escuchar: el inodo del socket, puerto, dirección y quién.
  Lo guarda bindtrace, con lo que apunta el gate.
- files: iterador `task_file`. Quién tiene abiertos ahora unos sockets, por su inodo, en una pasada dentro del núcleo.
- closed: los SYN que se contestan con un RST porque nadie escucha, por origen y hasta PORTS puertos distintos. Solo donde
  nftables no los cuenta: lo pide sensors (`closed_ports`).

exec y listen escriben en un anillo sin despertar a nadie: lo vacían execwatch y portwatch en su vuelta (`pump`) y, si va
por la mitad, el hilo de bpfring. Lo que no cupo se cuenta y se dice; un programa del núcleo nunca espera a nadie.
"""
from __future__ import annotations

import collections
import contextlib
import ctypes
import ipaddress
import os
import platform
import re
import select
import socket
import stat
import struct
import sys
import threading
import time
from typing import NamedTuple

from arx.modules import bpfring
from arx.modules import bpflsm as b

RING_SIZE = 1 << 20
EXECS_MAX = 4096                    # los últimos programas ejecutados que se recuerdan
PER_PID = 4                         # …y como mucho estos de un mismo proceso (sh → env → python)
FORKS_MAX, FORK_LEVELS = 8192, 8     # los últimos procesos nacidos, y cuántos padres se siguen
GAPS_MAX = 64                       # tramos con pérdidas que se recuerdan; los más viejos se juntan
GAP_MARGIN_NS = 1_000_000           # entre la hora de un registro y el intento de guardarlo
WANTED_MAX = 256                    # los sockets que se buscan en una pasada
SOURCES_MAX = 4096                  # los orígenes que llaman a puertos cerrados
PORTS, PORTS_WINDOW_NS = 16, 600 * 10**9
PATH, ARGS = 192, 512
DATES_SLOT = 48

PROG_KPROBE, PROG_TRACING = 2, 26
TRACE_FENTRY, TRACE_ITER = 24, 28
BPF_LINK_CREATE, BPF_ITER_CREATE = 28, 33
PERCPU_ARRAY, LRU_HASH = 6, 9
HELPER_CURRENT_TASK, HELPER_PROBE_READ_USER, HELPER_PROBE_READ_KERNEL, HELPER_SEQ_WRITE = 35, 112, 113, 127
REALTIME_COARSE, MONOTONIC_COARSE = 5, 6
TCP_CLOSE, TCP_LISTEN = 7, 10
SYN_ACK, SYN = 0x12, 0x02

# el registro de un exec; los argumentos, al final, con lo que midan
X_KIND, X_ARGLEN, X_KTIME, X_START, X_PID, X_UID, X_CG2, X_PPID, X_AUID, X_PSTART, X_SES, X_FLAGS, X_COMM, \
    X_INODE, X_COARSE, X_PATH = 0, 4, 8, 16, 24, 32, 40, 48, 52, 56, 64, 68, 72, 88, 96, 104
X_ARGS = X_PATH + PATH
X_SIZE = X_ARGS + ARGS
SCRIPT = 1                          # lo que se pidió ejecutar es un guion: la ruta es la de su intérprete
# el de un socket que escucha o deja de hacerlo
L_KIND, L_STATE, L_KTIME, L_PID, L_UID, L_CG2, L_INODE, L_START, L_FAMILY, L_PORT, L_COMM, L_ADDR, L_NETNS = \
    0, 4, 8, 16, 24, 32, 40, 48, 56, 60, 64, 80, 96
L_SIZE = 104
OWNER = struct.Struct("<QQII")      # lo que escribe el iterador: inodo, cuándo nació el proceso, su pid y el descriptor
# de un proceso nuevo: cuándo nació, cuándo su padre, ktime; pid, uid, auid y sesión de este; y el reloj de las fechas
BORN = struct.Struct("<QQQIIIIQ")
CLOSED = struct.Struct("<QQII16H")  # de un origen: desde cuándo, hasta cuándo, cuántos puertos distintos y cuáles

_TICK_NS = 10**9 // (os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100)
_PARTS = ("exec", "fork", "listen", "files", "closed")


def _fresh() -> dict:
    return {"why": dict.fromkeys(_PARTS, "not loaded yet"), "fds": {}, "ring": None, "epoll": None, "disp": None,
            "netns": 0, "closed_via": None, "closed_seen": 0, "started": False,
            "since": 0, "lost_seen": 0, "whole_at": 0, "gaps": [], "forgot": 0,
            "dates": None, "dates_why": "not looked for", "fine_dates": False}


_state: dict = _fresh()
_lock = threading.RLock()
_iter_lock = threading.Lock()
_execs: collections.OrderedDict[int, list[bytes]] = collections.OrderedDict()
_trimmed: dict[int, int] = {}       # pid → de cuándo es lo último suyo que se olvidó por pasar de PER_PID
CHANGES_LOST = {"at": 0.0}          # cuándo se perdió por última vez el aviso de un cambio (lo pone authorwatch)


# ── lo que se necesita de este núcleo ────────────────────────────────────────
def _sum(*parts) -> int | None:
    return None if any(p is None for p in parts) else sum(parts)


def offsets(btf: b.BTF) -> dict:
    """Los desplazamientos que usan los cuatro programas; None en los que este núcleo no tiene."""
    m = btf.member
    kuid = {"auid": m("task_struct", "loginuid"), "ses": m("task_struct", "sessionid")}
    sock_inode = None
    if None not in (m("socket_alloc", "socket"), m("socket_alloc", "vfs_inode"), m("inode", "i_ino")):
        sock_inode = m("socket_alloc", "vfs_inode") + m("inode", "i_ino") - m("socket_alloc", "socket")
    return {
        **kuid,
        "start": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"),
        "group_leader": m("task_struct", "group_leader"), "real_parent": m("task_struct", "real_parent"),
        "tgid": m("task_struct", "tgid"), "pid": m("task_struct", "pid"), "comm": m("task_struct", "comm"), "mm": m("task_struct", "mm"),
        "arg_start": m("mm_struct", "arg_start"), "arg_end": m("mm_struct", "arg_end"),
        "interp": m("linux_binprm", "interp"), "filename": m("linux_binprm", "filename"),
        "bprm_file": m("linux_binprm", "file"), "f_inode": m("file", "f_inode"), "i_ino": m("inode", "i_ino"),
        "i_mode": m("inode", "i_mode"),
        "sk_socket": m("sock", "sk_socket"), "sock_inode": sock_inode,
        "family": m("sock_common", "skc_family"), "port": m("sock_common", "skc_num"),
        "rcv4": m("sock_common", "skc_rcv_saddr"), "rcv6": m("sock_common", "skc_v6_rcv_saddr"),
        "net": m("sock_common", "skc_net"), "inum": _sum(m("net", "ns"), m("ns_common", "inum")),
        "head": m("sk_buff", "head"), "l4": m("sk_buff", "transport_header"), "l3": m("sk_buff", "network_header"),
        "dev": m("sk_buff", "dev"), "dev_net": m("net_device", "nd_net"),
    }


def _need(off: dict, *names: str) -> None:
    missing = [n for n in names if off.get(n) is None]
    if missing:
        raise OSError("BTF: " + ", ".join(missing))


def _tp_args(btf: b.BTF, name: str) -> int:
    """Cuántos argumentos da un tracepoint (su typedef btf_trace_X es un puntero a una función); 0 si no existe."""
    for noff, kind, _v, target, _a, _f in btf.types:
        if kind == 8 and noff and btf.name(noff) == f"btf_trace_{name}":
            for _ in range(4):
                _n, kind, vlen, nxt, _at, _k = btf.types[target]
                if kind == 13:
                    return max(0, vlen - 1)              # el primero es el dato de quien se engancha
                target = nxt
    return 0


# ── los programas ────────────────────────────────────────────────────────────
def _ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def _stx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x6B, dst, src, off)


def _read(dst: int, size: int, base: int, off: int, into: int = 10) -> list:
    """`size` bytes de la memoria del núcleo en `base`+`off`, a `into`+`dst`; ceros si no se puede. Usa r0-r5."""
    return [b.mov_reg(3, base), b.add_imm(3, off), b.mov_reg(1, into), b.add_imm(1, dst), b.mov_imm(2, size),
            b.call(HELPER_PROBE_READ_KERNEL)]


def _follow(reg: int, base: int, off: int, slot: int) -> list:
    """`reg` = el puntero que hay en `base`+`off` (0 si no se puede leer)."""
    return [*_read(slot, 8, base, off), b.ldx_dw(reg, 10, slot)]


def _put(ring_fd: int, lost_fd: int, slot: int) -> list:
    """Al anillo, sin esperar: r7 bytes desde r6. Despierta a quien lee solo si ya va por la mitad. Lo que no cabe, a la
    cuenta de perdidos. Usa r0-r5 y r9."""
    return [
        b.ld_map_fd(1, ring_fd), b.mov_imm(2, bpfring.RB_AVAIL_DATA), b.call(bpfring.HELPER_RINGBUF_QUERY),
        b.mov_imm(9, bpfring.RB_NO_WAKEUP), ("jgt_imm", 0, RING_SIZE // 2, "half"), ("ja", "write"),
        "half", b.mov_imm(9, bpfring.RB_FORCE_WAKEUP),
        "write", b.ld_map_fd(1, ring_fd), b.mov_reg(2, 6), b.mov_reg(3, 7), b.mov_reg(4, 9),
        b.call(bpfring.HELPER_RINGBUF_OUTPUT), ("jeq_imm", 0, 0, "out"),
        b.st_w(10, slot, 0), b.ld_map_fd(1, lost_fd), b.mov_reg(2, 10), b.add_imm(2, slot),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
    ]


def _timekeeper(btf: b.BTF) -> dict | None:
    """Dónde tiene el núcleo el reloj con que fecha los ficheros: a un tracepoint no se lo da ninguna función. None si no
    consta (sin sus símbolos, o con otra forma)."""
    from arx.modules import rootcheck
    m = btf.member
    kind = btf.find(btf.KIND_STRUCT, "timekeeper")
    holder = next((tid for tid, (_n, k, vlen, _s, at, _f) in enumerate(btf.types) if k == btf.KIND_STRUCT and 2 <= vlen <= 8
                   and any(struct.unpack_from("<I", btf.data, at + 12 * i + 4)[0] == kind for i in range(vlen))
                   and btf._member_in(tid, "seq", 0, 0) is not None), None) if kind else None
    syms = rootcheck.kallsyms(("tk_core", "timekeeper_data")) if holder else {}
    base = syms.get("tk_core") or syms.get("timekeeper_data")
    if not base:
        return None
    tk = _sum(base, btf._member_in(holder, "timekeeper", 0, 0))
    out = {"seq": base + btf._member_in(holder, "seq", 0, 0), "sec": _sum(tk, m("timekeeper", "xtime_sec")),
           "to_mono": _sum(tk, m("timekeeper", "wall_to_monotonic"))}
    if m("timekeeper", "coarse_nsec") is not None:         # Linux 6.15
        out["nsec"] = _sum(tk, m("timekeeper", "coarse_nsec"))
    else:
        read = _sum(tk, m("timekeeper", "tkr_mono"))
        out.update(shifted=_sum(read, m("tk_read_base", "xtime_nsec")), shift=_sum(read, m("tk_read_base", "shift")))
    return None if None in out.values() else out


def _dates_clock(base: int, at: int, tk: dict | None, slot: int) -> list:
    """En `base`+`at`, el reloj con que el núcleo fecha los ficheros, en monotónico; 0 si no consta o justo lo estaba
    moviendo (su cuenta cambia, o es impar). Usa r0-r5 y DATES_SLOT bytes de la pila desde `slot`.

    La cuenta se lee antes que lo demás y otra vez después de todo ello, también en un procesador que reordena lecturas
    (arm64): la dirección de cada lectura depende de lo leído antes (`after`, que suma cero), y eso no se reordena."""
    if tk is None:
        return [b.st_dw(base, at, 0)]

    def get(dst: int, size: int, addr: int, after: tuple = (0,)) -> list:
        return [b.ld_imm64(3, addr), *[i for at in after for i in (b.ldx_dw(1, 10, slot + at), b.insn(0xAF, 1, 1), b.add_reg(3, 1))],
                b.mov_reg(1, 10), b.add_imm(1, slot + dst), b.mov_imm(2, size), b.call(HELPER_PROBE_READ_KERNEL)]

    nsec = [*get(16, 4, tk["nsec"])] if "nsec" in tk else [*get(16, 8, tk["shifted"]), *get(8, 4, tk["shift"])]
    return [
        *[b.st_dw(10, slot + i, 0) for i in range(0, DATES_SLOT, 8)], b.st_dw(base, at, 0),
        *get(0, 4, tk["seq"], ()), *get(24, 8, tk["sec"]), *get(32, 16, tk["to_mono"]), *nsec,
        *get(4, 4, tk["seq"], (8, 16, 24, 32, 40)),
        b.ldx_w(1, 10, slot), b.ldx_w(2, 10, slot + 4), ("jne_reg", 1, 2, "undated"), ("jset_imm", 1, 1, "undated"),
        b.ldx_dw(3, 10, slot + 24), b.ldx_dw(1, 10, slot + 32), b.add_reg(3, 1), ("jeq_imm", 3, 0, "undated"),
        b.insn(0x27, 3, 0, 0, 10**9), b.ldx_dw(1, 10, slot + 40), b.add_reg(3, 1),
        b.ldx_dw(1, 10, slot + 16), b.ldx_w(2, 10, slot + 8), b.insn(0x7F, 1, 2), b.add_reg(3, 1), b.stx_dw(base, 3, at),
        "undated"]


def exec_program(off: dict, ring_fd: int, lost_fd: int, room_fd: int, tk: dict | None = None) -> bytes:
    """sched_process_exec(p, pid de antes, bprm), en el proceso que acaba de hacer el exec: su memoria ya es la nueva y aún
    no ha ejecutado nada de ella. r6 = el registro (no cabe en la pila), r7 = p y luego lo que mide, r8 = bprm y luego lo
    que se copia de los argumentos, r9 = lo que se sigue."""
    _need(off, "start", "real_parent", "tgid", "mm", "arg_start", "arg_end", "interp", "filename")
    k, ptr, arg = -4, -16, -24
    audit = [i for name, at in (("auid", X_AUID), ("ses", X_SES)) if off.get(name) is not None
             for i in _read(at, 4, 7, off[name], 6)]
    inode = [] if None in (off.get("bprm_file"), off.get("f_inode"), off.get("i_ino")) else [
        *_follow(9, 8, off["bprm_file"], ptr), *_follow(9, 9, off["f_inode"], ptr), *_read(X_INODE, 8, 9, off["i_ino"], 6)]
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.ldx_dw(8, 1, 16), b.st_w(10, k, 0),
        b.ld_map_fd(1, room_fd), b.mov_reg(2, 10), b.add_imm(2, k), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"),
        b.mov_reg(6, 0), b.st_w(6, X_KIND, bpfring.KIND_EXEC), b.st_w(6, X_ARGLEN, 0), b.st_w(6, X_FLAGS, 0),
        b.st_w(6, X_AUID, -1), b.st_w(6, X_SES, -1), b.st_dw(6, X_INODE, 0),
        *_dates_clock(6, X_COARSE, tk, arg - DATES_SLOT), b.call(b.HELPER_KTIME), b.stx_dw(6, 0, X_KTIME),
        b.call(b.HELPER_PID_TGID), b.stx_dw(6, 0, X_PID),
        b.call(b.HELPER_UID_GID), b.stx_dw(6, 0, X_UID),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(6, 0, X_CG2),      # la unidad, o la sesión
        b.mov_reg(1, 6), b.add_imm(1, X_COMM), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        *_read(X_START, 8, 7, off["start"], 6), *audit,
        *_follow(9, 7, off["real_parent"], ptr), *_read(X_PPID, 4, 9, off["tgid"], 6), *_read(X_PSTART, 8, 9, off["start"], 6),
        *inode,
        *_follow(9, 8, off["interp"], arg), b.mov_reg(1, 6), b.add_imm(1, X_PATH), b.mov_imm(2, PATH), b.mov_reg(3, 9),
        b.call(b.HELPER_PROBE_READ_KERNEL_STR),
        *_read(ptr, 8, 8, off["filename"]), b.ldx_dw(1, 10, ptr), ("jeq_reg", 1, 9, "itself"),
        b.st_w(6, X_FLAGS, SCRIPT),
        "itself", *_follow(9, 7, off["mm"], ptr), *_follow(7, 9, off["arg_start"], ptr), *_follow(8, 9, off["arg_end"], ptr),
        b.sub_reg(8, 7), b.stx_w(6, 8, X_ARGLEN), ("jgt_imm", 8, ARGS, "cut"), ("ja", "copy"),
        "cut", b.mov_imm(8, ARGS),
        "copy", b.and_imm(8, 0x3FF), ("jgt_imm", 8, ARGS, "out"), ("jeq_imm", 8, 0, "none"),
        b.mov_reg(1, 6), b.add_imm(1, X_ARGS), b.mov_reg(2, 8), b.mov_reg(3, 7), b.call(HELPER_PROBE_READ_USER),
        ("jeq_imm", 0, 0, "sized"), b.st_w(6, X_ARGLEN, 0),
        "none", b.mov_imm(8, 0),
        "sized", b.mov_reg(7, 8), b.add_imm(7, X_ARGS),
        *_put(ring_fd, lost_fd, k),
        "out", b.mov_imm(0, 0), b.exit_()])


def fork_program(off: dict, born_fd: int, tk: dict | None = None) -> bytes:
    """sched_process_fork(padre, hijo): solo procesos, no hilos. r7 = el hijo, r8 = el padre y luego quien manda en él."""
    _need(off, "start", "group_leader", "tgid", "pid")
    key, val, ptr = -8, -8 - BORN.size, -16 - BORN.size
    audit = [i for name, at in (("auid", 32), ("ses", 36)) if off.get(name) is not None
             for i in _read(val + at, 4, 8, off[name])]
    return b.assemble([
        b.ldx_dw(8, 1, 0), b.ldx_dw(7, 1, 8), *[b.st_dw(10, i, 0) for i in range(ptr, 0, 8)],
        *_read(ptr, 4, 7, off["pid"]), *_read(key, 4, 7, off["tgid"]),
        b.ldx_w(1, 10, ptr), b.ldx_w(2, 10, key), ("jne_reg", 1, 2, "out"),
        b.st_w(10, val + 32, -1), b.st_w(10, val + 36, -1),
        *_follow(8, 8, off["group_leader"], ptr),
        *_read(val, 8, 7, off["start"]), *_read(val + 8, 8, 8, off["start"]), *_read(val + 24, 4, 8, off["tgid"]), *audit,
        *_dates_clock(10, val + 40, tk, ptr - DATES_SLOT),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, val + 16), b.call(b.HELPER_UID_GID), b.stx_w(10, 0, val + 28),
        b.ld_map_fd(1, born_fd), b.mov_reg(2, 10), b.add_imm(2, key), b.mov_reg(3, 10), b.add_imm(3, val),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "out", b.mov_imm(0, 0), b.exit_()])


def listen_program(off: dict, ring_fd: int, lost_fd: int) -> bytes:
    """inet_sock_set_state(sk, antes, después): solo al empezar a escuchar y al dejar de hacerlo (una conexión aceptada
    también viene de un socket que escucha, pero no pasa a cerrado). r7 = sk, r8 = el estado nuevo, r9 = lo que se sigue."""
    _need(off, "group_leader", "start", "sk_socket", "sock_inode", "family", "port", "rcv4", "rcv6", "net", "inum")
    at, ptr = -L_SIZE, -L_SIZE - 8
    return b.assemble([
        b.ldx_dw(7, 1, 0), b.ldx_dw(8, 1, 16), b.ldx_dw(2, 1, 8), ("jeq32_imm", 8, TCP_LISTEN, "it"),
        ("jne32_imm", 8, TCP_CLOSE, "out"), ("jne32_imm", 2, TCP_LISTEN, "out"),
        "it", *[b.st_dw(10, i, 0) for i in range(ptr, 0, 8)],
        b.st_w(10, at + L_KIND, bpfring.KIND_LISTEN), b.stx_w(10, 8, at + L_STATE),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, at + L_KTIME),
        b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, at + L_PID),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, at + L_UID),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, at + L_CG2),
        b.mov_reg(1, 10), b.add_imm(1, at + L_COMM), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.call(HELPER_CURRENT_TASK), b.mov_reg(9, 0), *_follow(9, 9, off["group_leader"], ptr),
        *_read(at + L_START, 8, 9, off["start"]),
        *_follow(9, 7, off["sk_socket"], ptr), ("jeq_imm", 9, 0, "out"), *_read(at + L_INODE, 8, 9, off["sock_inode"]),
        *_read(at + L_FAMILY, 2, 7, off["family"]), *_read(at + L_PORT, 2, 7, off["port"]),
        *_follow(9, 7, off["net"], ptr), *_read(at + L_NETNS, 4, 9, off["inum"]),
        b.ldx_w(1, 10, at + L_FAMILY), ("jeq_imm", 1, socket.AF_INET, "v4"),
        *_read(at + L_ADDR, 16, 7, off["rcv6"]), ("ja", "done"),
        "v4", *_read(at + L_ADDR, 4, 7, off["rcv4"]),
        "done", b.mov_reg(6, 10), b.add_imm(6, at), b.mov_imm(7, L_SIZE),
        *_put(ring_fd, lost_fd, ptr),
        "out", b.mov_imm(0, 0), b.exit_()])


def files_program(off: dict, wanted_fd: int) -> bytes:
    """Iterador task_file(meta, task, fd, file): escribe quién tiene cada socket de `wanted_fd`. r6 = ctx, r7 = file y luego
    su inodo, r8 = task."""
    _need(off, "f_inode", "i_mode", "i_ino", "tgid", "group_leader", "start")
    rec, ptr = -OWNER.size, -OWNER.size - 8
    return b.assemble([
        b.mov_reg(6, 1), b.ldx_dw(8, 6, 8), ("jeq_imm", 8, 0, "out"), b.ldx_dw(7, 6, 24), ("jeq_imm", 7, 0, "out"),
        *_follow(7, 7, off["f_inode"], ptr), ("jeq_imm", 7, 0, "out"),
        b.st_dw(10, ptr, 0), *_read(ptr, 2, 7, off["i_mode"]), b.ldx_w(1, 10, ptr), b.and_imm(1, 0xF000),
        ("jne_imm", 1, 0xC000, "out"), *_read(rec, 8, 7, off["i_ino"]),
        b.ld_map_fd(1, wanted_fd), b.mov_reg(2, 10), b.add_imm(2, rec), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"),
        *_read(rec + 16, 4, 8, off["tgid"]), b.ldx_w(1, 6, 16), b.stx_w(10, 1, rec + 20),
        *_follow(9, 8, off["group_leader"], ptr), *_read(rec + 8, 8, 9, off["start"]),
        b.ldx_dw(1, 6, 0), b.ldx_dw(1, 1, 0), b.mov_reg(2, 10), b.add_imm(2, rec), b.mov_imm(3, OWNER.size),
        b.call(HELPER_SEQ_WRITE),
        "out", b.mov_imm(0, 0), b.exit_()])


def closed_program(off: dict, sources_fd: int, netns: int, regs: tuple[int, int]) -> bytes:
    """Un RST a quien llama: `regs`, dónde van en el contexto el socket y el paquete. Solo si no hay socket y lo que llegó
    es un SYN sin ACK (nadie escucha en ese puerto), y solo en la red del host. r6 = el paquete, r7 = su cabecera y luego
    ktime, r8 = el puerto, r9 = lo que se sigue."""
    _need(off, "head", "l4", "l3", "dev", "dev_net", "inum")
    key, val, tmp = -16, -16 - CLOSED.size, -24 - CLOSED.size
    ports = val + 24
    return b.assemble([
        b.ldx_dw(2, 1, regs[0]), ("jne_imm", 2, 0, "out"), b.ldx_dw(6, 1, regs[1]), ("jeq_imm", 6, 0, "out"),
        *[b.st_dw(10, i, 0) for i in range(tmp, 0, 8)],
        *_follow(9, 6, off["dev"], tmp), ("jeq_imm", 9, 0, "out"), *_follow(9, 9, off["dev_net"], tmp),
        b.st_dw(10, tmp, 0), *_read(tmp, 4, 9, off["inum"]), b.ldx_w(1, 10, tmp), ("jne32_imm", 1, netns, "out"),
        *_follow(7, 6, off["head"], tmp), ("jeq_imm", 7, 0, "out"),
        b.st_dw(10, tmp, 0), *_read(tmp, 2, 6, off["l4"]), b.ldx_w(9, 10, tmp), b.add_reg(9, 7),
        *_read(tmp, 4, 9, 12), b.ldx_w(1, 10, tmp), b.rsh_imm(1, 8), b.and_imm(1, SYN_ACK), ("jne_imm", 1, SYN, "out"),
        b.st_dw(10, tmp, 0), *_read(tmp, 2, 9, 2), b.ldx_w(8, 10, tmp), ("jeq_imm", 8, 0, "out"),
        b.st_dw(10, tmp, 0), *_read(tmp, 2, 6, off["l3"]), b.ldx_w(9, 10, tmp), b.add_reg(9, 7),
        b.st_dw(10, tmp, 0), *_read(tmp, 1, 9, 0), b.ldx_w(1, 10, tmp), b.and_imm(1, 0xF0), ("jeq_imm", 1, 0x60, "v6"),
        b.st_w(10, key + 8, -65536), *_read(key + 12, 4, 9, 12), ("ja", "keyed"),       # ::ffff:a.b.c.d
        "v6", *_read(key, 16, 9, 8),
        "keyed", b.call(b.HELPER_KTIME), b.mov_reg(7, 0),
        b.ld_map_fd(1, sources_fd), b.mov_reg(2, 10), b.add_imm(2, key), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        b.ldx_dw(2, 0, 0), b.mov_reg(1, 7), b.sub_reg(1, 2), b.ld_imm64(2, PORTS_WINDOW_NS), ("jgt_reg", 1, 2, "new"),
        b.stx_dw(0, 7, 8),
        *[i for n in range(PORTS) for i in (_ldx_h(1, 0, 24 + 2 * n), ("jeq_reg", 1, 8, "out"))],
        b.ldx_w(1, 0, 16), ("jgt_imm", 1, PORTS - 1, "out"), b.mov_reg(2, 1), b.add_imm(2, 1), b.stx_w(0, 2, 16),
        b.and_imm(1, PORTS - 1), b.lsh_imm(1, 1), b.add_reg(0, 1), _stx_h(0, 8, 24), ("ja", "out"),
        "new", b.stx_dw(10, 7, val), b.stx_dw(10, 7, val + 8), b.st_dw(10, val + 16, 1), _stx_h(10, 8, ports),
        b.ld_map_fd(1, sources_fd), b.mov_reg(2, 10), b.add_imm(2, key), b.mov_reg(3, 10), b.add_imm(3, val),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "out", b.mov_imm(0, 0), b.exit_()])


# ── cargarlos ────────────────────────────────────────────────────────────────
def _raw(insns: bytes, name: bytes, tracepoint: str, fds: list) -> None:
    from arx.modules import kshield
    fds.append(kshield._raw_load(insns, name))
    fds.append(kshield._raw_attach(fds[-1], tracepoint))


def _iter_link(prog_fd: int) -> int:
    return b._sys(BPF_LINK_CREATE, b._attr([(0, "I", prog_fd), (4, "I", 0), (8, "I", TRACE_ITER), (12, "I", 0)]))


def _iter_new(link_fd: int) -> int:
    return b._sys(BPF_ITER_CREATE, b._attr([(0, "I", link_fd), (4, "I", 0)]))


_PERF_EVENT_OPEN = {"x86_64": 298, "aarch64": 241}
_PT_REGS = {"x86_64": (112, 104), "aarch64": (0, 8)}        # el primer argumento de una función y el segundo, en pt_regs
IOC_ENABLE, IOC_SET_BPF = 0x2400, 0x40042408


def _kprobe(func: str, prog_fd: int, at_return: bool = False) -> int:
    """Un kprobe en esa función (`at_return`: cuando vuelve) con el programa puesto; se quita al cerrar el descriptor."""
    import fcntl
    nr = _PERF_EVENT_OPEN.get(platform.machine())
    if nr is None:
        raise OSError(f"kprobe: {platform.machine()}")
    with open("/sys/bus/event_source/devices/kprobe/type", encoding="ascii", newline="\n") as f:
        kind = int(f.read())
    name = ctypes.create_string_buffer(func.encode())
    attr = bytearray(136)
    struct.pack_into("<IIQ", attr, 0, kind, len(attr), int(at_return))
    struct.pack_into("<QQ", attr, 56, ctypes.addressof(name), 0)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buf = ctypes.create_string_buffer(bytes(attr), len(attr))
    fd = libc.syscall(ctypes.c_long(nr), buf, ctypes.c_int(-1), ctypes.c_int(0), ctypes.c_int(-1), ctypes.c_ulong(8))
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"kprobe {func}: {os.strerror(e)}")
    try:
        fcntl.ioctl(fd, IOC_SET_BPF, prog_fd)
        fcntl.ioctl(fd, IOC_ENABLE, 0)
    except BaseException:
        os.close(fd)
        raise
    return int(fd)


def _with_dates(load) -> None:
    """`load(dónde está el reloj de las fechas)`, y sin él donde el núcleo no acepta el programa así."""
    if _state["dates"] is not None:
        try:
            return load(_state["dates"])
        except OSError as e:
            _state.update(dates=None, dates_why=(str(e) or type(e).__name__)[:160])
    load(None)


def _load_exec(off: dict, fds: list) -> None:
    ring = _state["ring"]
    room = b.map_create(4, X_SIZE, 1, b"arx_exec_room", PERCPU_ARRAY)
    fds.append(room)
    _with_dates(lambda tk: _raw(exec_program(off, ring.fd, ring.lost_fd, room, tk), b"arx_exec", "sched_process_exec", fds))


def _load_fork(off: dict, fds: list) -> None:
    fds.append(b.map_create(4, BORN.size, FORKS_MAX, b"arx_born", LRU_HASH))
    _with_dates(lambda tk: _raw(fork_program(off, fds[0], tk), b"arx_fork", "sched_process_fork", fds))


def _load_listen(off: dict, fds: list) -> None:
    ring = _state["ring"]
    _raw(listen_program(off, ring.fd, ring.lost_fd), b"arx_listen", "inet_sock_set_state", fds)


def _load_files(btf: b.BTF, off: dict, fds: list) -> None:
    target = btf.find(btf.KIND_FUNC, "bpf_iter_task_file")
    if target is None:
        raise OSError("BTF: bpf_iter_task_file")
    fds.append(b.map_create(8, 4, WANTED_MAX, b"arx_wanted"))
    fds.append(b.prog_load(files_program(off, fds[0]), target, b"arx_files", 0, PROG_TRACING, TRACE_ITER, lic=b"GPL")[0])
    fds.append(_iter_link(fds[-1]))


RESETS = ("tcp_v4_send_reset", "tcp_v6_send_reset")


def _load_closed(btf: b.BTF, off: dict, fds: list) -> None:
    """Desde Linux 6.10 el tracepoint tcp_send_reset avisa también cuando no hay socket (y dice el motivo); antes, las
    funciones que mandan el RST: con fentry y, donde no se puede (en arm64 antes de 6.0), con kprobe."""
    fds.append(b.map_create(16, CLOSED.size, SOURCES_MAX, b"arx_closed", LRU_HASH))
    if _tp_args(btf, "tcp_send_reset") >= 3:
        _raw(closed_program(off, fds[0], _state["netns"], (0, 8)), b"arx_closed", "tcp_send_reset", fds)
        _state["closed_via"] = "tracepoint"
        return
    why = []
    for via in ("fentry", "kprobe"):
        got: list[int] = []
        try:
            if via == "fentry":
                _fentry_resets(btf, off, fds[0], got)
            else:
                _kprobe_resets(off, fds[0], got)
        except (OSError, ValueError) as e:
            _close(got)
            why.append(f"{via}: {str(e)[:80]}")
            continue
        fds.extend(got)
        _state["closed_via"] = via
        return
    raise OSError("; ".join(why))


def _fentry_resets(btf: b.BTF, off: dict, sources: int, fds: list) -> None:
    for func in RESETS:
        target = btf.find(btf.KIND_FUNC, func)
        if target is None:
            raise OSError(f"BTF: {func}")
        fds.append(b.prog_load(closed_program(off, sources, _state["netns"], (0, 8)), target, b"arx_closed", 0,
                               PROG_TRACING, TRACE_FENTRY, lic=b"GPL")[0])
        fds.append(b.attach(fds[-1]))


def _kprobe_resets(off: dict, sources: int, fds: list) -> None:
    regs = _PT_REGS.get(platform.machine())
    if regs is None:
        raise OSError(platform.machine())
    for func in RESETS:
        fds.append(b.prog_load(closed_program(off, sources, _state["netns"], regs), 0, b"arx_closed", 0,
                               PROG_KPROBE, 0, lic=b"GPL")[0])
        fds.append(_kprobe(func, fds[-1]))


def _close(fds) -> None:
    for fd in reversed(list(fds)):
        try:
            os.close(fd)
        except OSError:
            pass


def _btf() -> b.BTF:
    with open(b.BTF_PATH, "rb") as f:
        return b.BTF(f.read())


@contextlib.contextmanager
def _part(name: str):
    """Lo que se cree dentro es de esa parte: queda todo, o nada."""
    fds: list[int] = []
    try:
        yield fds
    except Exception as e:  # noqa: BLE001 - el que este núcleo no acepte deja a los demás; `status` dice por qué
        _close(fds)
        _state["why"][name] = (str(e) or type(e).__name__)[:160]
    else:
        _state["fds"][name], _state["why"][name] = fds, None


def start(parts: tuple = ("exec", "fork", "listen", "files")) -> bool:
    """En el guardián: los programas que falten de `parts`, el anillo y quien lo lee. True si queda alguno en marcha. Se
    intenta una vez: un núcleo que no lo acepta no lo va a aceptar luego."""
    from arx.modules import selfprotect
    with _lock:
        todo = [p for p in parts if p not in _state["fds"] and _state["why"][p] == "not loaded yet"]
        if not todo:
            return bool(_state["fds"])
        _state["started"] = True
        try:
            if not sys.platform.startswith("linux"):
                raise OSError("not Linux")
            _state["netns"] = os.stat("/proc/self/ns/net").st_ino
            btf = _btf()
            off = offsets(btf)
            if _state["dates_why"] and {"exec", "fork"} & set(todo):
                tk = _timekeeper(btf)
                _state.update(dates=tk, dates_why=None if tk else "the kernel does not say where", fine_dates=_fine_dates(btf))
            with selfprotect.creating_bpf():
                if _state["ring"] is None and {"exec", "listen"} & set(todo):
                    _state["ring"] = bpfring.Ring(RING_SIZE, b"arx_origin")
                    _listen_ring()
                for name in todo:
                    with _part(name) as fds:
                        if name == "exec":
                            _load_exec(off, fds)
                            _state["since"] = _state["whole_at"] = time.monotonic_ns()
                        elif name == "fork":
                            _load_fork(off, fds)
                        elif name == "listen":
                            _load_listen(off, fds)
                        elif name == "files":
                            _load_files(btf, off, fds)
                        else:
                            _load_closed(btf, off, fds)
        except Exception as e:  # noqa: BLE001 - sin ellos, cada parte sigue con su camino de siempre
            for name in todo:
                if name not in _state["fds"]:
                    _state["why"][name] = (str(e) or type(e).__name__)[:160]
        return bool(_state["fds"])


def _listen_ring() -> None:
    """El hilo de bpfring espera también este anillo. Por un epoll que solo avisa cuando el núcleo despierta: un anillo con
    algo dentro está siempre «listo», y el hilo no pararía mientras se ejecuten programas."""
    _ring, disp = bpfring.urgent()
    if disp is None:
        return                                             # lo vacían las vueltas de execwatch y portwatch
    ep = select.epoll()
    ep.register(_state["ring"].fileno(), select.EPOLLIN | select.EPOLLET)
    _state.update(epoll=ep, disp=disp)
    disp.watch(ep.fileno(), _half_full)


def _half_full(_fd: int) -> None:
    ep = _state["epoll"]
    if ep is not None:
        ep.poll(0)
    pump()


def stop() -> None:
    with _lock:
        for fds in _state["fds"].values():
            _close(fds)
        if _state["epoll"] is not None:
            _state["disp"].unwatch(_state["epoll"].fileno())
            _state["epoll"].close()
        if _state["ring"] is not None:
            _state["ring"].close()
        _state.clear()
        _state.update(_fresh())
        _execs.clear()
        _trimmed.clear()


# ── leer lo apuntado ─────────────────────────────────────────────────────────
def pump() -> int:
    """Reparte lo que haya en el anillo. Lo llama quien lo necesita al día; cuántos registros eran."""
    from arx.modules import bindtrace
    with _lock:
        ring = _state["ring"]
        if ring is None:
            return 0
        got = ring.drain()
        for raw in got:
            kind = raw[0]
            if kind == bpfring.KIND_EXEC:
                _note_exec(raw)
            elif kind == bpfring.KIND_LISTEN and int.from_bytes(raw[L_NETNS:L_NETNS + 4], "little") == _state["netns"]:
                bindtrace.LISTENS.note(decode_listen(raw))
        at = time.monotonic_ns()
        lost = ring.lost()
        if lost != _state["lost_seen"]:                    # se perdieron después de la última vez que cuadraba la cuenta
            _state["lost_seen"] = lost
            _state["gaps"].append((_state["whole_at"] - GAP_MARGIN_NS, time.monotonic_ns()))
            while len(_state["gaps"]) > GAPS_MAX:
                (a, _b), (_c, d) = _state["gaps"][:2]
                _state["gaps"][:2] = [(a, d)]
        _state["whole_at"] = at
        return len(got)


def _when(raw: bytes) -> int:
    return int.from_bytes(raw[8:16], "little")


def _note_exec(raw: bytes) -> None:
    pid = int.from_bytes(raw[X_PID + 4:X_PID + 8], "little")
    had = _execs.pop(pid, None)
    if had is None:
        while len(_execs) >= EXECS_MAX:
            old, raws = _execs.popitem(last=False)
            _trimmed.pop(old, None)
            _state["forgot"] = max(_state["forgot"], _when(raws[-1]))
        had = []
    had.append(raw)
    if len(had) > PER_PID:
        _trimmed[pid] = _when(had[-PER_PID - 1])
        del had[:-PER_PID]
    _execs[pid] = had


# ── qué consta ───────────────────────────────────────────────────────────────
# La regla, en un solo sitio: un programa se nombra si el registro lo dice, y entero desde entonces. Lo que se perdió en el
# anillo, lo que ya se olvidó y lo que pasó antes de empezar a mirar no se deduce: quien pregunta dice «?».
def whole(since: int, until: int) -> bool:
    """¿Está en el registro todo lo que se ejecutó entre esos dos momentos (en ns de reloj monotónico)?"""
    with _lock:
        return watching("exec") and since >= _state["since"] and not any(a <= until and since <= z for a, z in _state["gaps"])


def _ran_nothing(pid: int, since: int, until: int) -> bool:
    """Que no haya un exec suyo apuntado en ese tramo, ¿quiere decir que no lo hubo?"""
    with _lock:
        return whole(since, until) and since > max(_state["forgot"], _trimmed.get(pid, 0))


def _id(v: int) -> int | None:
    return None if v == 0xFFFFFFFF else v


def _text(raw: bytes) -> str:
    return os.fsdecode(raw.split(b"\0", 1)[0])


def decode_exec(raw: bytes, now_ns: int | None = None) -> dict:
    now_ns = time.monotonic_ns() if now_ns is None else now_ns
    _k, arglen, ktime, start, pid_tgid, ugid, cg2, ppid, auid, pstart, ses, flags = struct.unpack_from("<IIQQQQQIIQII", raw)
    args = raw[X_ARGS:]
    cut = arglen > len(args)
    argv = [os.fsdecode(a) for a in args.split(b"\0")] if args else []
    if argv and (not cut or argv[-1] == ""):
        argv.pop()                                         # detrás del último cero no hay nada
    return {"pid": pid_tgid >> 32, "start": start // _TICK_NS, "ktime": ktime,
            "ago_s": max(0, now_ns - ktime) / 1e9,
            "uid": ugid & 0xFFFFFFFF, "cg2": cg2, "ppid": ppid, "parent_start": pstart // _TICK_NS, "auid": _id(auid),
            "ses": _id(ses), "script": bool(flags & SCRIPT), "comm": _text(raw[X_COMM:X_INODE]),
            "inode": struct.unpack_from("<Q", raw, X_INODE)[0], "coarse": _coarse(ktime, struct.unpack_from("<Q", raw, X_COARSE)[0]),
            "path": _text(raw[X_PATH:X_ARGS]), "argv": argv, "cut": cut}


def decode_listen(raw: bytes) -> dict:
    _k, state, ktime, pid_tgid, ugid, cg2, inode, start, family, port = struct.unpack_from("<IIQQQQQQII", raw)
    v6 = family != socket.AF_INET
    addr = ipaddress.ip_address(raw[L_ADDR:L_ADDR + (16 if v6 else 4)])
    return {"listening": state == TCP_LISTEN, "ktime": ktime, "pid": pid_tgid >> 32, "uid": ugid & 0xFFFFFFFF, "cg2": cg2,
            "inode": inode, "start": start // _TICK_NS, "port": port, "addr": str(addr), "comm": _text(raw[L_COMM:L_ADDR]),
            "family": "ipv6" if v6 else "ipv4"}


def execs_of(pid: int, start: int | None = None) -> list[dict]:
    """Lo que ha ejecutado ese proceso (el que nació en `start`, en ticks de /proc), de lo más viejo a lo último; [] si no
    consta. Hay que vaciar antes el anillo (`pump`)."""
    with _lock:
        raws = list(_execs.get(int(pid), ()))
    now = time.monotonic_ns()
    return [e for e in (decode_exec(r, now) for r in raws) if start is None or e["start"] == int(start)]


def born_of(pid: int, start: int | None = None) -> dict | None:
    """De quién nació ese proceso, y con qué cuentas; None si no consta."""
    with _lock:
        fds = _state["fds"].get("fork")
        if fds is None:
            return None
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, fds[0], struct.pack("<I", pid), bytes(BORN.size))
        except OSError:
            return None
    born, pstart, ktime, ppid, uid, auid, ses, coarse = BORN.unpack(raw[:BORN.size])
    if start is not None and born // _TICK_NS != int(start):
        return None
    return {"pid": pid, "start": born // _TICK_NS, "ktime": ktime, "coarse": _coarse(ktime, coarse), "ppid": ppid, "parent_start": pstart // _TICK_NS, "uid": uid,
            "auid": _id(auid), "ses": _id(ses), "ago_s": max(0, time.monotonic_ns() - ktime) / 1e9}


def program_of(pid: int, start: int, ktime: int, seen: tuple | None = None, levels: int = FORK_LEVELS) -> str | None:
    """El programa que corría ese proceso en ese momento; None si no consta. Es lo último que había ejecutado; si no
    ejecutó nada, el que corría quien lo creó cuando lo creó; o el que tiene ahora, si desde entonces no ha ejecutado otro.
    `seen`: (su /proc/exe, cuándo se leyó), de quien ya lo tiene."""
    if levels <= 0:
        return None
    runs = execs_of(pid, start)
    before = [r for r in runs if r["ktime"] <= ktime]
    if before:
        if whole(before[-1]["ktime"], ktime):
            return program_path(before[-1]) or None
    elif (born := born_of(pid, start)) is not None and _ran_nothing(pid, born["ktime"], ktime):
        path = program_of(born["ppid"], born["parent_start"], born["ktime"], levels=levels - 1)
        if path:
            return path
    exe, at = seen or (_exe_now(pid, start), time.monotonic_ns())
    if not exe or any(r["ktime"] > ktime for r in execs_of(pid, start)):
        return None
    return exe if _ran_nothing(pid, ktime, max(at, ktime)) else None


def _run_at(pid: int, start: int, ktime: int, levels: int = FORK_LEVELS) -> dict | None:
    """El registro de lo que corría ese proceso en ese momento: lo suyo o, si no ejecutó nada, lo de quien lo creó."""
    if levels <= 0:
        return None
    before = [r for r in execs_of(pid, start) if r["ktime"] <= ktime]
    if before:
        return before[-1] if whole(before[-1]["ktime"], ktime) else None
    born = born_of(pid, start)
    if born is None or not _ran_nothing(pid, born["ktime"], ktime):
        return None
    return _run_at(born["ppid"], born["parent_start"], born["ktime"], levels - 1)


def ran_by(pid: int, ktime: int) -> str | None:
    """El programa que corría quien tenía ese número en ese momento, aunque ya haya terminado; None si no consta entero:
    quién lo tenía entonces, qué había ejecutado y que en esa ruta de este servidor siga ese mismo fichero."""
    pump()
    born = born_of(pid)
    if born is None or born["ktime"] > ktime:   # el número ya es de otro, o no se le vio nacer
        return None
    run = _run_at(pid, born["start"], ktime)
    return None if run is None or run["script"] else _same_file(run)


def _exe_now(pid: int, start: int) -> str | None:
    """El programa que tiene ahora, con lo ejecutado hasta aquí ya en el libro."""
    from arx.modules import born
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None
    pump()
    return exe if born._start_ticks(pid) == start else None


# ── cuándo fue un cambio ─────────────────────────────────────────────────────
# La fecha de un fichero es la de un reloj que avanza a saltos y va detrás del de verdad, sin un tope que se sepa. Por eso cada
# exec y cada proceso nuevo llevan también la de ese reloj: con el mismo a los dos lados, el orden no se supone.
class When(NamedTuple):
    """Cuándo pudo ser un cambio, en ns de reloj monotónico."""
    lo: int                         # no fue antes
    hi: int | None                  # hasta dónde llega su fecha; None: no se sabe cuál fue
    read: int                       # cuándo se leyó el aviso: ya había sido


def dates_offset() -> int:
    """Lo que hay que quitar a la fecha de un fichero para tenerla en reloj monotónico. Exacto: los dos relojes que van a
    saltos avanzan a la vez; solo cambia si alguien pone el sistema en hora."""
    if not sys.platform.startswith("linux"):
        return _OFFSET
    while True:
        mono = time.clock_gettime_ns(MONOTONIC_COARSE)
        wall = time.clock_gettime_ns(REALTIME_COARSE)
        if time.clock_gettime_ns(MONOTONIC_COARSE) == mono:
            return wall - mono


_OFFSET = time.time_ns() - time.monotonic_ns()


def dates_now() -> int:
    """El reloj de las fechas, en monotónico: lo que cambie desde ahora no lleva una anterior."""
    return time.clock_gettime_ns(MONOTONIC_COARSE) if sys.platform.startswith("linux") else time.monotonic_ns()


def grain(stamp: int) -> int:
    """De cuántos ns es como mucho cada paso de las fechas en ese sistema de ficheros, visto que esta quedó así: hay algunos
    que solo guardan segundos, o de dos en dos."""
    return next(n for n in (2 * 10**9, *(10**k for k in range(9, -1, -1))) if stamp % n == 0)


def _fine_dates(btf: b.BTF) -> bool:
    """¿Puede fechar este núcleo un cambio con el reloj de verdad (Linux 6.13, o quien lo haya llevado al suyo)?"""
    return tuple(int(n) for n in re.findall(r"\d+", os.uname().release)[:2]) >= (6, 13) or any(
        kind == btf.KIND_FUNC and btf.name(name) == "ktime_get_coarse_real_ts64_mg" for name, kind, *_ in btf.types)


def _coarse(ktime: int, coarse: int) -> int:
    """El reloj de las fechas que vino en un registro, leído justo antes que `ktime`; 0 si no puede ser ese."""
    return coarse if ktime - 5 * 10**8 < coarse <= ktime else 0


def _side(r: dict, when: When) -> int:
    """Lo que apuntó el núcleo (`ktime`, `coarse`), ¿fue antes del cambio (-1) o después (1)? 0: no se sabe."""
    if r["ktime"] <= when.lo:
        return -1                                          # la fecha no se adelanta nunca
    if r["ktime"] > when.read:
        return 1
    if when.hi is None or not r["coarse"]:
        return 0
    if r["coarse"] > when.hi:
        return 1
    return -1 if r["coarse"] < when.lo and not _state["fine_dates"] else 0


def programs_at(pid: int, start: int, when: When, seen: tuple | None = None) -> list[str]:
    """Los programas que pudo estar corriendo ese proceso cuando hizo el cambio, en orden: uno, o más si ejecutó otro justo
    entonces; [] si alguno no consta."""
    born, runs = born_of(pid, start), execs_of(pid, start)
    since = max([when.lo, *([born["ktime"]] if born else []), *(r["ktime"] for r in runs if _side(r, when) < 0)])
    until = max(since, min([when.read, *(r["ktime"] for r in runs if _side(r, when) > 0)]))
    first = program_of(pid, start, since, seen)
    if first is None or not whole(since, until):
        return []
    out = [first, *(program_path(r) for r in runs if r["ktime"] > since and _side(r, when) == 0)]
    return [p for i, p in enumerate(out) if i == 0 or p != out[i - 1]] if all(out) else []


def had_number(pid: int, start: int, when: When) -> bool:
    """¿Consta que el proceso que nació en `start` (ticks desde el arranque, como en /proc) ya tenía ese número cuando fue el
    cambio? Dentro de un mismo salto del reloj un número no da la vuelta."""
    born = born_of(pid, start)
    if born is not None:
        side = _side(born, when)
        return side < 0 or (side == 0 and when.hi is not None and bool(born["coarse"]))
    boot = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)
    return (start + 1) * _TICK_NS <= when.lo + time.clock_gettime_ns(boot) - time.monotonic_ns()


def is_about(w: dict, path: str) -> bool:
    """¿Es ese apunte de quién cambió un fichero el del fichero que hay ahora ahí? Los de auditd, sí. De los de fanotify
    pudo perderse el último: si es otro fichero, o se ha escrito después de lo apuntado, quién fue no consta."""
    if w.get("via") != "fanotify":
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISREG(st.st_mode) and w.get("ino") != str(st.st_ino):
        return False
    noted = int(w.get("ctime", 0))                         # la fecha que tenía al apuntarlo
    return min(st.st_mtime_ns, st.st_ctime_ns) <= noted and (st.st_ctime_ns <= noted or CHANGES_LOST["at"] < float(w.get("at", 0)))


def watching(part: str) -> bool:
    return part in _state["fds"]


def full_path(e: dict, proc: str = "/proc") -> str:
    """La ruta de lo ejecutado. Si se dio relativa, desde donde está el proceso o su padre, y solo si allí está ese mismo
    fichero; si no, tal cual."""
    path = e["path"]
    if not path or path.startswith("/"):
        return path
    from arx.modules import fusefence
    for pid in (e["pid"], e["ppid"]):
        try:
            cand = os.path.normpath(os.path.join(os.readlink(f"{proc}/{pid}/cwd"), path))
        except OSError:
            continue
        st = fusefence.safe_stat(cand)
        if st is not None and st.st_ino == e["inode"]:
            return cand
    return path


def program_path(e: dict) -> str:
    """El fichero de lo ejecutado, sin enlaces, como lo dice /proc/<pid>/exe mientras el proceso vive: así un programa se
    llama igual haya terminado o no. Solo si allí sigue ese mismo fichero; si no, la ruta con que se ejecutó."""
    return _same_file(e) or full_path(e)


def _same_file(e: dict) -> str | None:
    """La ruta, sin enlaces, de lo ejecutado; None si allí ya no está ese mismo fichero."""
    from arx.modules import fusefence
    path = full_path(e)
    if not path.startswith("/") or not e.get("inode"):
        return None
    fd = fusefence.safe_open(path, getattr(os, "O_PATH", 0))
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        if st.st_ino != e["inode"] or not st.st_nlink:
            return None
        return os.readlink(f"/proc/self/fd/{fd}") if hasattr(os, "O_PATH") else os.path.realpath(path)
    except OSError:
        return None
    finally:
        os.close(fd)


# ── quién tiene un socket ────────────────────────────────────────────────────
def owners(inodes) -> dict[int, list[dict]] | None:
    """Quién tiene abiertos ahora esos sockets: inodo → [{pid, start}…], del que nació antes al último. None si no se puede
    preguntar al núcleo (se mira /proc)."""
    want = list(dict.fromkeys(int(i) for i in inodes if int(i) > 0))[:WANTED_MAX]
    with _iter_lock:
        fds = _state["fds"].get("files")
        if fds is None:
            return None
        out: dict[int, list[dict]] = {}
        if not want:
            return out
        wanted, _prog, link = fds
        try:
            for i in want:
                b.map_update(wanted, struct.pack("<Q", i), b"\1\0\0\0")
            it = _iter_new(link)
            try:
                raw = b""
                while chunk := os.read(it, 65536):
                    raw += chunk
            finally:
                os.close(it)
        except OSError:
            return None
        finally:
            for i in want:
                try:
                    b._elem(b.BPF_MAP_DELETE_ELEM, wanted, struct.pack("<Q", i))
                except OSError:
                    pass
        for inode, start, pid, _fd in OWNER.iter_unpack(raw[:len(raw) // OWNER.size * OWNER.size]):
            who = {"pid": pid, "start": start // _TICK_NS}
            if who not in out.setdefault(inode, []):
                out[inode].append(who)
        for have in out.values():
            have.sort(key=lambda w: (w["start"], w["pid"]))
        return out


# ── a qué puertos cerrados llaman ────────────────────────────────────────────
def closed_ports() -> dict[str, set[int]] | None:
    """{origen: puertos cerrados a los que ha llamado} de los que han llamado desde la última vez; None si no se cuentan."""
    with _lock:
        fds = _state["fds"].get("closed")
        if fds is None:
            return None
        since, last = _state["closed_seen"], _state["closed_seen"]
        out: dict[str, set[int]] = {}
        for key, val in b.map_items(fds[0], 16, CLOSED.size, SOURCES_MAX).items():
            _first, at, n, _pad, *ports = CLOSED.unpack(val[:CLOSED.size])
            if at <= since:
                continue
            last = max(last, at)
            ip = ipaddress.IPv6Address(key)
            # en el mapa van como en el paquete (orden de red)
            out.setdefault(str(ip.ipv4_mapped or ip), set()).update(socket.ntohs(p) for p in ports[:n] if p)
        _state["closed_seen"] = last
        return out


def stop_closed() -> None:
    """nftables los cuenta otra vez: fuera el programa (se puede volver a cargar)."""
    with _lock:
        fds = _state["fds"].pop("closed", None)
        if fds is not None:
            _close(fds)
            _state["why"]["closed"], _state["closed_via"] = "not loaded yet", None


# ── cómo está ────────────────────────────────────────────────────────────────
def lost() -> int:
    ring = _state["ring"]
    return ring.lost() if ring is not None else 0


def status() -> dict | None:
    """Para el estado y doctor: qué parte va, por qué no las otras y cuántos registros se perdieron. None si no se ha
    arrancado (otro proceso, o apagado)."""
    if not _state["started"]:
        return None
    out: dict = {p: _state["why"][p] or "on" for p in ("exec", "fork", "listen", "files")}
    if _state["why"]["closed"] != "not loaded yet":
        out["closed"] = _state["why"]["closed"] or _state["closed_via"] or "on"
    if _state["dates_why"] and {"exec", "fork"} & set(_state["fds"]):
        out["dates"] = _state["dates_why"]                 # el orden entre lo ejecutado y un cambio del mismo instante no consta
    if n := lost():
        out["lost"] = n
    return out

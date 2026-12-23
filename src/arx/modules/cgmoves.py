"""0.1.2 · cgprocs (punto 2, a): un proceso de Arx que alguien saca de su cgroup vuelve en el acto.

No hay gancho del núcleo que niegue mover un proceso concreto de cgroup (el permiso es el del cgroup.procs de destino y
del antecesor común). Lo que sí hay es el suceso: el tracepoint cgroup_attach_task (tp_btf, con BTF), que el núcleo
lanza en cada movimiento con la tarea movida y desde el proceso que lo hace. Cada proceso de Arx carga el suyo:

  · el programa mira si la tarea movida es de las que vigila (un mapa {tgid: rol}: el gate usa el de su autoprotección;
    el guardián, uno propio con el gate) y, si lo es, deja en un ringbuf {movido, rol, quién lo movió, hilo, cuándo,
    nombre de quien lo movió};
  · su proceso espera en ese ringbuf (select, sin plazo: en reposo no despierta nunca) y, con un suceso, devuelve el
    proceso a su cgroup (moverlo a su cgroup, que no está congelado, lo descongela en cgroup v2) y lo dice;
  · quien insiste (lo vuelve a sacar) no abre una carrera: se dice en crítico con su nombre y se le aplica lo de quien
    ataca la autoprotección; la vuelta sigue, como mucho una por segundo y proceso.
"""
from __future__ import annotations

import collections
import mmap
import os
import select
import struct
import threading
import time

from arx.modules import bpflsm as b

BPF_MAP_TYPE_RINGBUF = 27
BPF_TRACE_RAW_TP = 23
HELPER_RINGBUF_OUTPUT = 130
TRACEPOINT = "btf_trace_cgroup_attach_task"   # (struct cgroup *dst, const char *path, struct task_struct *, bool)
RING_SIZE = 16 * 4096
RECORD = struct.Struct("<IIIIQ16s")            # movido, rol, quién lo movió, hilo, ktime (ns), su nombre
BUSY_BIT, DISCARD_BIT = 1 << 31, 1 << 30
INSIST_N, INSIST_S = 3, 60.0                   # tantos movimientos de quien sea en este tiempo: insiste
BACK_EVERY_S = 1.0                             # con insistencia, una vuelta por segundo y proceso como mucho


def offsets(btf: b.BTF) -> dict | None:
    """Lo que necesita el programa: el tracepoint y tgid/pid de task_struct. None si este núcleo no lo tiene."""
    out = {"tp": btf.find(b.BTF.KIND_TYPEDEF, TRACEPOINT), "tgid": btf.member("task_struct", "tgid"),
           "pid": btf.member("task_struct", "pid")}
    return out if all(v is not None for v in out.values()) else None


def attach_program(off: dict, watch_fd: int, ring_fd: int, roles=(b.ROLE_GUARD, b.ROLE_GATE, b.ROLE_WATCH)) -> bytes:
    """tp_btf de cgroup_attach_task: la tarea movida (tercer argumento), si su tgid está en `watch_fd` con uno de esos
    roles, va al ringbuf con quién lo hizo. Siempre devuelve 0 (un tracepoint no niega nada)."""
    parts = [
        b.mov_reg(6, 1),
        b.ldx_dw(7, 6, 16),                      # la tarea movida
        ("jeq_imm", 7, 0, "out"),
        b.ldx_w(2, 7, off["tgid"]),
        b.stx_w(10, 2, -48),                     # [r10-48] movido
        b.ldx_w(2, 7, off["pid"]),
        b.stx_w(10, 2, -36),                     # [r10-36] el hilo
        b.ld_map_fd(1, watch_fd),
        b.mov_reg(2, 10), b.add_imm(2, -48),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"),
        b.ldx_w(3, 0, 0),
    ]
    for r in roles:
        parts.append(("jeq_imm", 3, int(r), "hit"))
    parts += [
        ("ja", "out"),
        "hit",
        b.stx_w(10, 3, -44),                     # [r10-44] su rol
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32),
        b.stx_w(10, 0, -40),                     # [r10-40] quién lo movió
        b.call(b.HELPER_KTIME),
        b.stx_dw(10, 0, -32),                    # [r10-32] cuándo
        b.mov_reg(1, 10), b.add_imm(1, -24), b.mov_imm(2, 16),
        b.call(b.HELPER_COMM),                   # [r10-24, -8) su nombre
        b.ld_map_fd(1, ring_fd),
        b.mov_reg(2, 10), b.add_imm(2, -48), b.mov_imm(3, RECORD.size), b.mov_imm(4, 0),
        b.call(HELPER_RINGBUF_OUTPUT),
        "out",
        b.mov_imm(0, 0),
        b.exit_(),
    ]
    return b.assemble(parts)


class Ring:
    """Un ringbuf de BPF leído por mmap: la página del lector (de escritura) y la del productor con los datos dos veces
    seguidas (de lectura), como lo da el núcleo."""

    def __init__(self, size: int = RING_SIZE, name: bytes = b"arx_cgmv_ring"):
        self.fd = b.map_create(0, 0, size, name, BPF_MAP_TYPE_RINGBUF)
        self.page = mmap.PAGESIZE
        self.mask = size - 1
        try:
            self.cons = mmap.mmap(self.fd, self.page, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
            self.prod = mmap.mmap(self.fd, self.page + 2 * size, mmap.MAP_SHARED, mmap.PROT_READ, offset=self.page)
        except BaseException:
            os.close(self.fd)
            raise

    def drain(self) -> list[bytes]:
        out = []
        cons = struct.unpack_from("<Q", self.cons, 0)[0]
        prod = struct.unpack_from("<Q", self.prod, 0)[0]
        while cons < prod:
            at = self.page + (cons & self.mask)
            ln = struct.unpack_from("<I", self.prod, at)[0]
            if ln & BUSY_BIT:
                break
            size = ln & ~(BUSY_BIT | DISCARD_BIT)
            if not ln & DISCARD_BIT:
                out.append(bytes(self.prod[at + 8:at + 8 + size]))
            cons += (size + 8 + 7) & ~7
            struct.pack_into("<Q", self.cons, 0, cons)
        return out

    def close(self) -> None:
        for m in (getattr(self, "cons", None), getattr(self, "prod", None)):
            if m is not None:
                m.close()
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def parse(raw: bytes) -> dict | None:
    if len(raw) < RECORD.size:
        return None
    moved, role, mover, tid, at, comm = RECORD.unpack_from(raw, 0)
    return {"pid": moved, "role": role, "by": mover, "tid": tid, "at_ns": at,
            "comm": comm.split(b"\0", 1)[0].decode("utf-8", "replace")}


class Moves:
    """El programa, su mapa de vigilados (el que se le dé o uno propio) y su ringbuf. `fileno()` para esperar."""

    def __init__(self, watch_fd: int | None = None, btf_path: str = b.BTF_PATH):
        with open(btf_path, "rb") as f:
            self.off = offsets(b.BTF(f.read()))
        if self.off is None:
            raise b.BpfError(0, "this kernel's BTF lacks the cgroup_attach_task tracepoint")
        self.fds: list[int] = []
        self.own_watch = watch_fd is None
        self.ring = None
        try:
            self.watch_fd = b.map_create(4, 4, 16, b"arx_cgmv_watch") if watch_fd is None else watch_fd
            if self.own_watch:
                self.fds.append(self.watch_fd)
            self.ring = Ring()
            prog, _log = b.prog_load(attach_program(self.off, self.watch_fd, self.ring.fd), self.off["tp"],
                                     b"arx_cgmv", 0, b.BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP)
            self.fds.append(prog)
            self.fds.append(b.attach(prog))
        except BaseException:
            self.close()
            raise
        self.watched: dict[int, int] = {}

    def watch(self, procs: dict[int, int]) -> None:
        """Exactamente esos procesos ({tgid: rol}) en su mapa propio."""
        if not self.own_watch:
            return
        for pid in [p for p in self.watched if p not in procs]:
            b.map_delete(self.watch_fd, struct.pack("<I", pid))
            self.watched.pop(pid, None)
        for pid, role in procs.items():
            if self.watched.get(pid) != role:
                b.map_update(self.watch_fd, struct.pack("<I", int(pid)), struct.pack("<I", int(role)))
                self.watched[pid] = role

    def fileno(self) -> int:
        return self.ring.fd

    def events(self) -> list[dict]:
        return [e for e in (parse(r) for r in self.ring.drain()) if e is not None]

    def close(self) -> None:
        if self.ring is not None:
            self.ring.close()
            self.ring = None
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


class Insist:
    """Quién insiste: los movimientos de cada proceso que mueve en los últimos INSIST_S."""

    def __init__(self, n: int = INSIST_N, window: float = INSIST_S):
        self.n, self.window = n, window
        self.seen: dict[int, collections.deque] = {}
        self.back_at: dict[int, float] = {}

    def note(self, mover: int, now: float) -> bool:
        q = self.seen.setdefault(mover, collections.deque())
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        if len(self.seen) > 64:
            for k in [k for k, v in self.seen.items() if not v or now - v[-1] > self.window]:
                self.seen.pop(k, None)
        return len(q) >= self.n

    def may_return(self, pid: int, now: float, insisting: bool) -> bool:
        """Sin insistencia, siempre; con ella, una vez por BACK_EVERY_S (lo que quede fuera lo devuelve el repaso de la
        vuelta siguiente)."""
        if not insisting:
            return True
        if now - self.back_at.get(pid, -1e9) < BACK_EVERY_S:
            return False
        self.back_at[pid] = now
        return True


def watch_loop(moves: Moves, handle, stop: threading.Event, wake_r: int) -> None:
    """Espera sin plazo en el ringbuf y en `wake_r` (para salir); cada suceso, a `handle(evento)`."""
    while not stop.is_set():
        try:
            r, _, _ = select.select([moves.fileno(), wake_r], [], [])
        except (OSError, ValueError):
            return
        if wake_r in r:
            return
        for ev in moves.events():
            try:
                handle(ev)
            except Exception as _err:  # noqa: BLE001 - un suceso que falla no para la espera
                from arx.modules import vitals
                vitals.swallowed("cgmoves.watch_loop", _err)


def now_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)

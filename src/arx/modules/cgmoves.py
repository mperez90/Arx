"""0.1.2 · cgprocs (punto 2, a): un proceso de Arx que alguien saca de su cgroup vuelve en el acto.

No hay gancho del núcleo que niegue mover un proceso concreto de cgroup (el permiso es el del cgroup.procs de destino y
del antecesor común). Lo que sí hay es el suceso: el tracepoint cgroup_attach_task (tp_btf, con BTF), que el núcleo
lanza en cada movimiento con la tarea movida y desde el proceso que lo hace. Cada proceso de Arx carga el suyo:

  · el programa mira si la tarea movida es de las que vigila (un mapa {tgid: rol}: el gate usa el de su autoprotección;
    el guardián, uno propio con el gate y el vigía) y, si lo es, deja en el ringbuf urgente de ese proceso (bpfring,
    KIND_CGROUP_ATTACH) {movido, rol, quién lo movió, hilo, cuándo, nombre de quien lo movió};
  · el hilo de ese ringbuf (sin plazo: en reposo no despierta nunca) lo despacha, y el proceso lo devuelve a su cgroup
    (moverlo a su cgroup, que no está congelado, lo descongela en cgroup v2) y lo dice. Si el ringbuf se llenó, se
    repasan en el acto todos los procesos de Arx;
  · quien insiste (lo vuelve a sacar) no abre una carrera: se dice en crítico con su nombre y se le aplica lo de quien
    ataca la autoprotección; la vuelta sigue, como mucho una por segundo y proceso.
"""
from __future__ import annotations

import collections
import os
import struct
import time

from arx.modules import bpflsm as b
from arx.modules import bpfring

BPF_TRACE_RAW_TP = 23
TRACEPOINT = "btf_trace_cgroup_attach_task"   # (struct cgroup *dst, const char *path, struct task_struct *, bool)
RECORD = struct.Struct("<IIIIIIQ16s")          # tipo, movido, rol, quién lo movió, hilo, -, ktime (ns), su nombre
AT = -64                                       # el registro, en [r10-64, r10-16)
INSIST_N, INSIST_S = 3, 60.0                   # tantos movimientos de quien sea en este tiempo: insiste
BACK_EVERY_S = 1.0                             # con insistencia, una vuelta por segundo y proceso como mucho


def offsets(btf: b.BTF) -> dict | None:
    """Lo que necesita el programa: el tracepoint y tgid/pid de task_struct. None si este núcleo no lo tiene."""
    out = {"tp": btf.find(b.BTF.KIND_TYPEDEF, TRACEPOINT), "tgid": btf.member("task_struct", "tgid"),
           "pid": btf.member("task_struct", "pid")}
    return out if all(v is not None for v in out.values()) else None


def attach_program(off: dict, watch_fd: int, ring_fd: int, lost_fd: int,
                   roles=(b.ROLE_GUARD, b.ROLE_GATE, b.ROLE_WATCH)) -> bytes:
    """tp_btf de cgroup_attach_task: la tarea movida (tercer argumento), si su tgid está en `watch_fd` con uno de esos
    roles, va al ringbuf urgente (bpfring, KIND_CGROUP_ATTACH) con quién lo hizo. Siempre devuelve 0."""
    parts = [
        b.mov_reg(6, 1),
        b.ldx_dw(7, 6, 16),                      # la tarea movida
        ("jeq_imm", 7, 0, "out"),
        b.st_w(10, AT, bpfring.KIND_CGROUP_ATTACH),
        b.ldx_w(2, 7, off["tgid"]),
        b.stx_w(10, 2, AT + 4),                  # movido
        b.ldx_w(2, 7, off["pid"]),
        b.stx_w(10, 2, AT + 16),                 # el hilo
        b.st_w(10, AT + 20, 0),
        b.ld_map_fd(1, watch_fd),
        b.mov_reg(2, 10), b.add_imm(2, AT + 4),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"),
        b.ldx_w(3, 0, 0),
    ]
    for r in roles:
        parts.append(("jeq_imm", 3, int(r), "hit"))
    parts += [
        ("ja", "out"),
        "hit",
        b.stx_w(10, 3, AT + 8),                  # su rol
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32),
        b.stx_w(10, 0, AT + 12),                 # quién lo movió
        b.call(b.HELPER_KTIME),
        b.stx_dw(10, 0, AT + 24),                # cuándo
        b.mov_reg(1, 10), b.add_imm(1, AT + 32), b.mov_imm(2, 16),
        b.call(b.HELPER_COMM),                   # su nombre
        *bpfring.emit(ring_fd, lost_fd, AT, RECORD.size),
        "out",
        b.mov_imm(0, 0),
        b.exit_(),
    ]
    return b.assemble(parts)


def parse(raw: bytes) -> dict | None:
    if len(raw) < RECORD.size:
        return None
    kind, moved, role, mover, tid, _pad, at, comm = RECORD.unpack_from(raw, 0)
    if kind != bpfring.KIND_CGROUP_ATTACH:
        return None
    return {"pid": moved, "role": role, "by": mover, "tid": tid, "at_ns": at,
            "comm": comm.split(b"\0", 1)[0].decode("utf-8", "replace")}


class Moves:
    """El programa y su mapa de vigilados (el que se le dé o uno propio), sobre el ringbuf urgente de este proceso
    (bpfring.urgent): `handle(evento)` con cada uno, `lost()` si se perdió alguno (repasar todo)."""

    def __init__(self, handle, lost=None, watch_fd: int | None = None, btf_path: str = b.BTF_PATH):
        with open(btf_path, "rb") as f:
            self.off = offsets(b.BTF(f.read()))
        if self.off is None:
            raise b.BpfError(0, "this kernel's BTF lacks the cgroup_attach_task tracepoint")
        ring, disp = bpfring.urgent()
        if ring is None:
            raise b.BpfError(0, f"no urgent ring ({bpfring.why()})")
        self.fds: list[int] = []
        self.own_watch = watch_fd is None
        try:
            self.watch_fd = b.map_create(4, 4, 16, b"arx_cgmv_watch") if watch_fd is None else watch_fd
            if self.own_watch:
                self.fds.append(self.watch_fd)
            prog, _log = b.prog_load(attach_program(self.off, self.watch_fd, ring.fd, ring.lost_fd), self.off["tp"],
                                     b"arx_cgmv", 0, b.BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP)
            self.fds.append(prog)
            self.fds.append(b.attach(prog))
        except BaseException:
            self.close()
            raise
        disp.on(bpfring.KIND_CGROUP_ATTACH, lambda raw: self._one(raw, handle))
        if lost is not None:
            disp.on_lost(lambda _n: lost(), key=bpfring.KIND_CGROUP_ATTACH)
        self.watched: dict[int, int] = {}

    @staticmethod
    def _one(raw: bytes, handle) -> None:
        ev = parse(raw)
        if ev is not None:
            handle(ev)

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

    def close(self) -> None:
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

    def later(self, pid: int, fn) -> None:
        """La vuelta que la insistencia aplazó, a BACK_EVERY_S (una por proceso a la vez)."""
        import threading
        timers = self.__dict__.setdefault("timers", {})
        t = timers.get(pid)
        if t is not None and t.is_alive():
            return

        def run():
            timers.pop(pid, None)
            try:
                fn()
            except Exception as _err:  # noqa: BLE001 - la vuelta aplazada nunca tumba a nadie
                from arx.modules import vitals
                vitals.swallowed("cgmoves.Insist.later.run", _err)
        t = threading.Timer(BACK_EVERY_S, run)
        t.daemon = True
        timers[pid] = t
        t.start()

    def may_return(self, pid: int, now: float, insisting: bool) -> bool:
        """Sin insistencia, siempre; con ella, una vez por BACK_EVERY_S (lo que quede fuera lo devuelve el repaso de la
        vuelta siguiente)."""
        if not insisting:
            return True
        if now - self.back_at.get(pid, -1e9) < BACK_EVERY_S:
            return False
        self.back_at[pid] = now
        return True


def now_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)

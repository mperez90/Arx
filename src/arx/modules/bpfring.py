"""0.1.2 · el ringbuf «urgente» de un proceso de Arx: lo que tiene que saber en el acto, sin mirar nada cada poco.

Un mapa BPF_MAP_TYPE_RINGBUF por proceso (urgent()): los programas del núcleo de ese proceso dejan en él registros que
empiezan por su tipo (u32; los tipos, abajo) con `emit`, y un solo hilo los espera sin plazo (poll: en reposo no
despierta nunca) y los despacha por tipo a quien se registró (`on`). Si el ringbuf está lleno, el programa cuenta lo
perdido en un mapa aparte; el hilo, al verlo cambiar, llama a quien se registró con `on_lost` (repasar todo en el acto).

El lector va por mmap, como lo da el núcleo: la página del lector (de escritura) y, tras ella, la del productor y los
datos dos veces seguidas (de lectura). Cada registro lleva 8 bytes de cabecera (tamaño, con los bits de «a medio
escribir» y «descartado»), y los datos alineados a 8.

El mismo hilo atiende otros descriptores (`watch`): el anillo de origin y los avisos de authorwatch.
"""
from __future__ import annotations

import errno
import mmap
import os
import select
import struct
import threading

from arx.modules import bpflsm as b

BPF_MAP_TYPE_RINGBUF = 27
HELPER_RINGBUF_OUTPUT = 130
HELPER_RINGBUF_QUERY = 134
RB_NO_WAKEUP, RB_FORCE_WAKEUP = 1, 2     # escribir sin despertar a quien lee; despertarlo siempre
RB_AVAIL_DATA = 0                        # de ringbuf_query: lo escrito que nadie ha leído todavía
RING_SIZE = 16 * 4096
RETRY_S = 1.0       # tras un fallo de la espera; sin fallos no despierta nunca
BUSY_BIT, DISCARD_BIT = 1 << 31, 1 << 30
# tipos de registro (el primer u32 de cada uno)
KIND_CGROUP_ATTACH = 1          # cgmoves: un proceso de Arx movido de cgroup
KIND_CG2_OPTIONS = 2            # cgvista4: montar o volver a montar el cgroup2 del sistema (sus opciones son de todos)
KIND_EXEC = 3                   # origin: un programa que se acaba de ejecutar, con su padre y sus argumentos
KIND_LISTEN = 4                 # origin: un socket TCP que empieza a escuchar, o que deja de hacerlo
KIND_RESUMED = 5                # resumeguard: un SIGCONT que el núcleo entregó a algo que Arx retiene


def emit(ring_fd: int, lost_fd: int, at: int, size: int) -> list:
    """Instrucciones: el registro de [r10+at, +size) (que empieza por su tipo) al ringbuf; si no cabe, +1 en `lost_fd`
    (un ARRAY de un u64). Usa r0-r5."""
    return [
        b.ld_map_fd(1, ring_fd),
        b.mov_reg(2, 10), b.add_imm(2, at), b.mov_imm(3, size), b.mov_imm(4, 0),
        b.call(HELPER_RINGBUF_OUTPUT),
        ("jeq_imm", 0, 0, f"emitted{at}"),
        b.st_w(10, at, 0),                       # la clave 0 del contador (el registro ya no hace falta)
        b.ld_map_fd(1, lost_fd),
        b.mov_reg(2, 10), b.add_imm(2, at),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, f"emitted{at}"),
        b.mov_imm(1, 1),
        b.atomic_add_dw(0, 1, 0),
        f"emitted{at}",
    ]


class Ring:
    """El ringbuf y su contador de perdidos."""

    def __init__(self, size: int = RING_SIZE, name: bytes = b"arx_urgent", fds: tuple[int, int] | None = None):
        """`fds`: (ringbuf, contador) que ya existen (los clavados de unitchain); se sigue por donde se iba."""
        self.fd = self.lost_fd = -1
        self.cons = self.prod = None
        self.page = mmap.PAGESIZE
        self.mask = size - 1
        self.reading = threading.Lock()          # lo vacían el hilo que espera y quien lo necesita al día
        try:
            if fds is not None:
                self.fd, self.lost_fd = (os.dup(fd) for fd in fds)
            else:
                self.fd = b.map_create(0, 0, size, name, BPF_MAP_TYPE_RINGBUF)
                self.lost_fd = b.map_create(4, 8, 1, name[:10] + b"_lost", b.BPF_MAP_TYPE_ARRAY)
            self.cons = mmap.mmap(self.fd, self.page, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
            self.prod = mmap.mmap(self.fd, self.page + 2 * size, mmap.MAP_SHARED, mmap.PROT_READ, offset=self.page)
        except BaseException:
            self.close()
            raise

    def drain(self) -> list[bytes]:
        """Los registros nuevos, cada uno una vez; para en uno a medio escribir."""
        with self.reading:
            return self._drain() if self.cons is not None else []

    def _drain(self) -> list[bytes]:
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

    def lost(self) -> int:
        """Los que no cupieron desde que se creó."""
        try:
            got = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.lost_fd, struct.pack("<I", 0), b"\0" * 8)
        except OSError:
            return 0
        return struct.unpack_from("<Q", got, 0)[0] if got else 0

    def fileno(self) -> int:
        return self.fd

    def close(self) -> None:
        with self.reading:
            for m in (self.cons, self.prod):
                if m is not None:
                    m.close()
            self.cons = self.prod = None
        for fd in (self.fd, self.lost_fd):
            if fd >= 0:
                os.close(fd)
        self.fd = self.lost_fd = -1


class Dispatcher:
    """El hilo que espera el ringbuf y despacha cada registro por su tipo; `on_lost`, al ver perdidos nuevos."""

    def __init__(self, ring: Ring):
        self.ring = ring
        self.handlers: dict[int, object] = {}
        self.lost_handlers: dict = {}
        self.seen_lost = 0
        self.thread: threading.Thread | None = None
        self.stop_ev = threading.Event()
        self.wake = os.pipe()
        self.others: dict[int, object] = {}      # otros descriptores que espera este hilo → a quién llama

    def on(self, kind: int, handler) -> None:
        self.handlers[int(kind)] = handler

    def on_lost(self, handler, key=None) -> None:
        """Quien repasa todo si se perdieron registros. Con la misma `key` (p. ej. el tipo de quien lo pide), sustituye
        al anterior: quien se vuelve a registrar no queda dos veces."""
        self.lost_handlers[key if key is not None else id(handler)] = handler

    def watch(self, fd: int, handler) -> None:
        """Que este hilo espere también `fd` y llame a `handler(fd)` cuando tenga algo que leer."""
        self.others[int(fd)] = handler
        self._nudge()

    def unwatch(self, fd: int) -> None:
        """Deja de esperarlo (antes de cerrarlo)."""
        if self.others.pop(int(fd), None) is not None:
            self._nudge()

    def _nudge(self) -> None:
        try:
            os.write(self.wake[1], b"x")
        except OSError:
            pass

    def dispatch(self) -> None:
        for raw in self.ring.drain():
            if len(raw) < 4:
                continue
            handler = self.handlers.get(struct.unpack_from("<I", raw, 0)[0])
            if handler is not None:
                self._call(handler, raw)
        lost = self.ring.lost()
        if lost != self.seen_lost:
            self.seen_lost = lost
            for handler in list(self.lost_handlers.values()):
                self._call(handler, lost)

    @staticmethod
    def _call(handler, arg) -> None:
        try:
            handler(arg)
        except Exception as _err:  # noqa: BLE001 - un registro que falla no para la espera
            from arx.modules import vitals
            vitals.swallowed("bpfring.dispatch", _err)

    def loop(self) -> None:
        failed = False
        while not self.stop_ev.is_set():
            try:
                if failed:
                    self._forget_closed()
                    failed = False
                others = dict(self.others)
                r = self._ready([self.ring.fileno(), self.wake[0]], others)
                if self.wake[0] in r:
                    if self.stop_ev.is_set():
                        return
                    os.read(self.wake[0], 512)             # ha cambiado lo que se espera
                    continue
                if self.ring.fileno() in r or not others:
                    self.dispatch()
                for fd in r:
                    if fd in others and self.others.get(fd) is others[fd]:
                        self._call(others[fd], fd)
            except Exception as _err:  # noqa: BLE001 - nada de lo que llegue deja sin quien espere el ringbuf
                if self.stop_ev.is_set():
                    return
                failed = True
                from arx.modules import vitals
                vitals.swallowed("bpfring.loop", _err)
                self.stop_ev.wait(RETRY_S)

    @staticmethod
    def _ready(own: list[int], others) -> set[int]:
        """Espera hasta que alguno tenga algo que leer. Con poll, que admite descriptores de cualquier número."""
        waiting = select.poll()
        for fd in (*own, *others):
            waiting.register(fd, select.POLLIN)
        got = dict(waiting.poll())
        if bad := [fd for fd, ev in got.items() if ev & select.POLLNVAL]:
            raise OSError(errno.EBADF, f"closed descriptor {bad[0]}")
        return set(got)

    def _forget_closed(self) -> None:
        """Uno de los otros, cerrado sin decirlo, no deja al hilo sin esperar los demás."""
        for fd in list(self.others):
            try:
                os.fstat(fd)
            except OSError:
                self.others.pop(fd, None)

    def start(self, name: str = "arx-urgent") -> bool:
        if self.thread is not None:
            return True
        self.thread = threading.Thread(target=self.loop, name=name, daemon=True)
        try:
            self.thread.start()
        except RuntimeError:
            self.thread = None
            return False
        return True

    def stop(self) -> None:
        self.stop_ev.set()
        self._nudge()
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join(1.0)
        for fd in self.wake:
            try:
                os.close(fd)
            except OSError:
                pass
        self.wake = (-1, -1)


_urgent: dict = {"ring": None, "disp": None, "why": None, "lock": threading.Lock()}


def urgent() -> tuple[Ring | None, Dispatcher | None]:
    """El de este proceso, creado la primera vez (y su hilo en marcha). (None, None) si no se puede (por qué: why())."""
    with _urgent["lock"]:
        if _urgent["disp"] is None and _urgent["why"] is None:
            try:
                ring = Ring()
                disp = Dispatcher(ring)
                if not disp.start():
                    ring.close()
                    raise OSError("no thread")
                _urgent.update(ring=ring, disp=disp)
            except (OSError, ValueError) as e:
                _urgent["why"] = f"{type(e).__name__}: {str(e)[:160]}"
        return _urgent["ring"], _urgent["disp"]


def why() -> str | None:
    return _urgent["why"]


def own_fds() -> list[int]:
    """Los descriptores del anillo de este proceso, si lo tiene."""
    ring = _urgent["ring"]
    return [fd for fd in (ring.fd, ring.lost_fd) if fd >= 0] if ring is not None else []


def close() -> None:
    """Al salir: el hilo y el ringbuf (los programas que escriben en él se cierran antes)."""
    with _urgent["lock"]:
        if _urgent["disp"] is not None:
            _urgent["disp"].stop()
        if _urgent["ring"] is not None:
            _urgent["ring"].close()
        _urgent.update(ring=None, disp=None, why=None)

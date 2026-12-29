"""0.1.3 · quien espera la respuesta del gate (rushguard) sigue siendo de quien lo para: una parada que manda otro durante la espera
se cumple, y una que tenía bloqueada o que atiende él le llega igual. Y espera igual lo que se pide por un anillo de io_uring.

La CI lo corre como root en las mismas máquinas virtuales que test_0112_nucleo_carga_root (kernels.yml). Donde la espera va por vueltas
se mandan además TRIALS paradas en momentos al azar y como mucho puede perderse una de cada cien (ARX_STOP_TRIALS=N manda otras tantas).
Medido en 6.8 (Ubuntu 24.04, arm64): 17 perdidas de 20000 con dos CPU, ninguna de 2000 con una.
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import ctypes  # noqa: E402
import functools  # noqa: E402
import platform  # noqa: E402
import pty  # noqa: E402
import queue  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

import _uring  # noqa: E402
from arx.modules import bpflsm as b, bpfring, hookmode, rushguard as r  # noqa: E402

TRIALS = int(os.environ.get("ARX_STOP_TRIALS") or 2000)
MOST_LOST = 0.01
PTRACE_CONT, PTRACE_SEIZE = 7, 0x4206
WAIT_MS = 1500           # lo que espera aquí cada pregunta; donde el programa duerme, menos: lo que duren sus vueltas (unos 50 ms)
SOON = 0.01              # para llegar con la espera empezada, y contestar antes de que acabe


def _ready() -> bool:
    return sys.platform.startswith("linux") and os.geteuid() == 0 and os.path.exists(b.BTF_PATH)


def said(text: str) -> None:
    print(f"núcleo {platform.release()}: {text}", file=sys.stderr, flush=True)


def until(what, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if what():
            return True
        time.sleep(0.0005)
    return False


def state(pid: int) -> str:
    with contextlib.suppress(OSError), open(f"/proc/{pid}/stat") as f:
        return f.read().rpartition(")")[2].split()[0]
    return ""


def pending(pid: int, n: int) -> bool:
    with open(f"/proc/{pid}/status") as f:
        return any(int(ln.split()[1], 16) >> n - 1 & 1 for ln in f if ln.startswith(("SigPnd", "ShdPnd")))


def again(case):
    """Donde la espera va por vueltas, el momento en que llega la señal no lo elige la prueba: cada caso tiene dos intentos."""
    @functools.wraps(case)
    def run(self):
        try:
            return case(self)
        except AssertionError:
            if hookmode.sleepable():
                raise
        self.doCleanups()
        self.setUp()
        return case(self)
    return run


class _Waiting(unittest.TestCase):
    """Los programas de rushguard puestos en una carpeta. `auto`: lo que se contesta solo, o None."""
    auto = None

    @classmethod
    def setUpClass(cls):
        ok, why = r.available()
        if not ok:
            raise unittest.SkipTest(why)
        cls.dir = tempfile.mkdtemp(dir="/var/tmp")
        cls.addClassCleanup(shutil.rmtree, cls.dir, True)
        with mock.patch.multiple(r, WAIT_MS=WAIT_MS, RING_WAIT_MS=WAIT_MS):
            cls.burst = r.Burst(gate=1)
        cls.addClassCleanup(cls.burst.close)
        cls.asked: queue.Queue = queue.Queue()
        disp = bpfring.Dispatcher(cls.burst.ring)

        def record(raw):
            rec = r.parse(raw)
            if rec["asks"] and cls.auto is not None:
                cls.burst.answer(rec["at"], cls.auto)
            cls.asked.put(rec)
        disp.on(r.KIND_BURST, record)
        disp.start("prueba-burst")
        cls.addClassCleanup(disp.stop)
        fd = os.open(cls.dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            ino, dev, sub = b.root_key(fd)
        finally:
            os.close(fd)
        cls.burst.set_roots({struct.pack("<QQ", ino, (dev & 0xFFFFFFFF) | (sub or 0) << 32): cls.dir})
        cls.burst.turn(True)
        cls.addClassCleanup(cls.burst.turn, False)

    def setUp(self):
        self.burst.turn(True)                      # sin los plazos perdidos del caso anterior: tras varios seguidos no se pregunta


@unittest.skipUnless(_ready(), "root en Linux, con el BTF del núcleo")
class TheStopOfSomeoneElse(_Waiting):
    def waiting(self, first=None, terminal=False) -> int:
        """Uno que borra documentos y está esperando la respuesta a su tercero. Lo lanza un proceso nuevo cada vez: cada uno
        tiene su cuenta de lo que lleva esperado."""
        where = tempfile.mkdtemp(dir=self.dir)
        names = [os.path.join(where, f"{i}.pdf") for i in range(r.FIRST)]
        for p in names:
            with open(p, "wb") as f:
                f.write(b"%PDF-1.4 algo")
        self.names, (says, tell), (self.stay, self.go) = names, os.pipe(), os.pipe()
        if terminal:
            launcher, self.master = pty.fork()
            self.addCleanup(lambda: launcher and os.close(self.master))
        else:
            launcher = os.fork()
        if not launcher:
            try:
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                pid = os.fork()
                if not pid:
                    os.setpgid(0, 0)
                    if terminal:
                        os.tcsetpgrp(0, os.getpid())
                    signal.signal(signal.SIGTTOU, signal.SIG_DFL)
                    os.close(self.go)
                    if first:
                        first()
                    os.write(tell, struct.pack("<i", os.getpid()))
                    for p in names:
                        os.unlink(p)
                    os.read(self.stay, 1)
                    os._exit(0)
                os.close(self.go)
                os.waitpid(pid, 0)
            finally:
                os._exit(0)
        os.close(tell)
        pid = struct.unpack("<i", os.read(says, 4))[0]
        os.close(says)

        def end():
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
            os.close(self.go)
            os.close(self.stay)
            os.waitpid(launcher, 0)
        self.addCleanup(end)
        while True:
            self.rec = self.asked.get(timeout=5)
            if self.rec["asks"] and self.rec["pid"] == pid:
                return pid

    def done(self) -> bool:
        return not os.path.exists(self.names[-1])

    def goes_on(self, pid):
        """Contestado, acaba lo que estaba haciendo."""
        self.burst.answer(self.rec["at"], r.CLEAR)
        self.assertTrue(until(self.done), (state(pid), self.rec))

    @again
    def test_it_stops_and_goes_on_when_told(self):
        pid = self.waiting()
        time.sleep(SOON)
        os.kill(pid, signal.SIGSTOP)
        self.assertTrue(until(lambda: state(pid) == "T", 3 * WAIT_MS / 1000), state(pid))
        time.sleep(0.1)
        self.assertEqual(state(pid), "T")
        if not hookmode.sleepable():
            self.assertFalse(self.done())          # paró en la llamada, sin haberla hecho
        self.burst.answer(self.rec["at"], r.CLEAR)
        os.kill(pid, signal.SIGCONT)
        self.assertTrue(until(self.done), state(pid))

    @again
    def test_the_terminal_stops_it(self):
        pid = self.waiting(terminal=True)
        time.sleep(SOON)
        os.write(self.master, b"\x1a")
        self.assertTrue(until(lambda: state(pid) == "T", 3 * WAIT_MS / 1000), state(pid))
        time.sleep(0.1)
        self.assertEqual(state(pid), "T")
        self.burst.answer(self.rec["at"], r.CLEAR)
        os.kill(pid, signal.SIGCONT)
        self.assertTrue(until(self.done), state(pid))

    @again
    def test_the_one_it_has_blocked_is_still_pending(self):
        pid = self.waiting(lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTSTP}))
        os.kill(pid, signal.SIGTSTP)
        time.sleep(SOON)
        self.goes_on(pid)
        self.assertTrue(pending(pid, signal.SIGTSTP))
        self.assertNotEqual(state(pid), "T")

    @again
    def test_the_one_it_handles_reaches_it_once(self):
        pid, told = self.told(signal.SIGTSTP)
        os.kill(pid, signal.SIGTSTP)
        time.sleep(SOON)
        self.goes_on(pid)
        self.assertNotEqual(state(pid), "T")
        self.assertTrue(until(told), "no le llegó")
        self.assertEqual(told(), bytes([signal.SIGTSTP]))

    def told(self, n):
        """Uno que atiende la señal, y con qué se sabe las que le han llegado: un byte por cada una."""
        seen, tell = os.pipe()
        os.set_blocking(seen, False)
        self.addCleanup(os.close, seen)

        def first():
            os.set_blocking(tell, False)
            signal.signal(n, lambda *_a: None)
            signal.set_wakeup_fd(tell)
        pid = self.waiting(first)
        os.close(tell)
        return pid, self.reader(seen)

    @staticmethod
    def reader(fd):
        got = bytearray()

        def read() -> bytes:
            with contextlib.suppress(BlockingIOError):
                got.extend(os.read(fd, 4096))
            return bytes(got)
        return read

    def held(self, pid, since, told=None):
        """Sin respuesta la llamada no se hace, y contestada sí; y lo que le llega por repetirse es una señal cada HOLD_NS, no
        una por vuelta (`told`: las que ha visto, si las puede ver). Donde el programa duerme no se repite: no le llega ninguna."""
        if not hookmode.sleepable():
            time.sleep(0.2)
            self.assertFalse(self.done())
        self.goes_on(pid)
        time.sleep(0.05)
        spent = time.monotonic() - since
        if told:
            self.assertLessEqual(len(told()), 0 if hookmode.sleepable() else spent * 1e9 / r.HOLD_NS + 1)

    def test_one_that_handles_being_resumed(self):
        since = time.monotonic()
        pid, told = self.told(signal.SIGCONT)
        self.held(pid, since, told)

    def test_one_that_has_it_blocked(self):
        since = time.monotonic()
        pid = self.waiting(lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCONT}))
        self.held(pid, since)
        # donde se repite, la suya se queda pendiente como cualquier otra, y no por eso queda parado; donde duerme no hay ninguna
        self.assertEqual((pending(pid, signal.SIGCONT), state(pid) == "T"), (not hookmode.sleepable(), False))

    def test_one_with_a_debugger(self):
        libc = ctypes.CDLL(None, use_errno=True)
        libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        seen, tell = os.pipe()
        os.set_blocking(seen, False)
        self.addCleanup(os.close, seen)

        def first():
            """El depurador es un hijo suyo, que deja seguir cada señal y dice cuáles ha visto."""
            pid, (ready, set_) = os.getpid(), os.pipe()
            if not os.fork():
                os.write(set_, b"1" if libc.ptrace(PTRACE_SEIZE, pid, None, None) == 0 else b"0")
                while True:
                    st = os.waitpid(pid, 0)[1]
                    if not os.WIFSTOPPED(st):
                        os._exit(0)
                    n = 0 if st >> 16 else os.WSTOPSIG(st)
                    if n:
                        os.write(tell, bytes([n]))
                    libc.ptrace(PTRACE_CONT, pid, None, n)
            if os.read(ready, 1) != b"1":
                os._exit(1)
        since = time.monotonic()
        pid = self.waiting(first)
        os.close(tell)
        self.held(pid, since, self.reader(seen))

    def test_nobody_else_stops_it(self):
        pid = self.waiting()
        time.sleep(SOON)
        self.goes_on(pid)
        self.assertTrue(until(lambda: state(pid) == "S"), state(pid))

    @unittest.skipIf(hookmode.sleepable(), "el programa duerme: la llamada no se repite")
    def test_how_many_are_kept(self):
        kept = lost = 0
        while kept + lost < TRIALS:
            pid = self.waiting()
            end = time.monotonic() + WAIT_MS / 1000 - 0.5
            while time.monotonic() < end and kept + lost < TRIALS:
                time.sleep(random.random() / 1000)
                os.kill(pid, signal.SIGSTOP)
                if until(lambda: state(pid) == "T", 0.2):
                    kept += 1
                else:
                    lost += 1
                os.kill(pid, signal.SIGCONT)
            self.goes_on(pid)
            self.doCleanups()
        said(f"modo {hookmode.mode()}: {kept} paradas cumplidas, {lost} no")
        self.assertLessEqual(lost, TRIALS * MOST_LOST)



@unittest.skipUnless(_ready(), "root en Linux, con el BTF del núcleo")
class WhatIsAskedThroughARing(_Waiting):
    """Lo que hace un anillo de io_uring espera la respuesta como lo demás, también con el gate en la misma CPU. Donde el programa no
    puede dormir y la respuesta no llega, no se hace."""

    WAYS = ("unlink", "rename", "open", "open_after", "unlink_sq", "call", "call_open")

    def setUp(self):
        super().setUp()
        cpus = os.sched_getaffinity(0)
        self.addCleanup(self.on, cpus)
        self.on({min(cpus)})                       # quien pregunta y quien contesta, en una sola
        self.addCleanup(setattr, type(self), "auto", None)

    @staticmethod
    def on(cpus):
        for tid in os.listdir("/proc/self/task"):
            os.sched_setaffinity(int(tid), cpus)

    def child(self, work, files) -> list:
        """Lo que devuelve `work(carpeta)` en un proceso nuevo, con esos ficheros ya hechos: los que hace él no cuentan."""
        where = tempfile.mkdtemp(dir=self.dir)
        for name in files:
            with open(os.path.join(where, name), "wb") as f:
                f.write(b"%PDF-1.4 algo")
        says, tell = os.pipe()
        launcher = os.fork()
        if not launcher:
            try:
                if os.fork():
                    os.wait()
                else:
                    os.write(tell, struct.pack("<64i", *(work(where) + [1] * 64)[:64]))
            finally:
                os._exit(0)
        os.close(tell)
        os.waitpid(launcher, 0)
        with os.fdopen(says, "rb") as f:
            raw = f.read()
        self.assertEqual(len(raw), 256, "no acabó")
        return [x for x in struct.unpack("<64i", raw) if x != 1]

    def ring_or_skip(self, got):
        if got <= -1000:
            self.skipTest(f"este núcleo no deja usar io_uring ({os.strerror(-got - 1000)})")

    def one(self, way, answer):
        """Los que hacen falta para que se pregunte, de esa forma. → (el último resultado, los registros)."""
        type(self).auto = answer
        self.burst.turn(True)
        while not self.asked.empty():
            self.asked.get()

        names = [f"{i}.pdf" for i in range(r.FIRST)]

        def work(where):
            try:
                ring = _uring.Ring(8, _uring.SQPOLL if way.endswith("_sq") else 0)
            except OSError as e:
                return [-1000 - e.errno]
            for p in [os.path.join(where, x) for x in names]:
                if way.startswith("unlink"):
                    got = ring.unlink(p)
                elif way == "rename":
                    with open(where + "/otro", "wb") as f:
                        f.write(b"otro")
                    got = ring.rename(where + "/otro", p)
                elif way == "call":
                    os.unlink(p)
                    got = 0
                elif way == "call_open":
                    try:
                        os.close(os.open(p, os.O_WRONLY))
                        got = 0
                    except OSError as e:
                        got = -e.errno
                else:
                    got = min(getattr(ring, way)(p, os.O_WRONLY), 0)
            return [got]
        got = self.child(work, names)[0]
        self.ring_or_skip(got)
        time.sleep(0.05)
        recs = []
        while not self.asked.empty():
            recs.append(self.asked.get())
        return got, recs

    def test_it_is_done_with_its_answer(self):
        for way in self.WAYS:
            late = self.burst.late()
            got, recs = self.one(way, r.CLEAR)
            self.assertEqual((got, sum(x["asks"] for x in recs), any(x["refuses"] for x in recs), self.burst.late() - late),
                             (0, 1, False, 0), way)

    def test_without_one_it_is_not_done_where_it_cannot_sleep(self):
        for way in self.WAYS:
            late = self.burst.late()
            got, recs = self.one(way, None)
            refused = not hookmode.sleepable() and not way.startswith("call")
            self.assertEqual((got, sum(x["asks"] for x in recs), sum(x["refuses"] for x in recs), self.burst.late() - late),
                             (-r.EAGAIN if refused else 0, 1, int(refused), 1), way)
            if refused:
                asks, no = (next(x for x in recs if x[k]) for k in ("asks", "refuses"))
                self.assertEqual([no[k] for k in ("pid", "start", "ino", "what", "at")],
                                 [asks[k] for k in ("pid", "start", "ino", "what", "at")], way)

    def test_a_usual_job_is_done_whole(self):
        """Copiar encima, renombrar encima y borrar unos cientos de documentos, con quien contesta en la misma CPU."""
        type(self).auto = r.CLEAR
        n = 300

        def work(where):
            try:
                ring, bad = _uring.Ring(), []
            except OSError as e:
                return [-1000 - e.errno]
            for i in range(n):
                a, b_, c = (f"{where}/{i}.{x}" for x in ("pdf", "docx", "xlsx"))
                fd = ring.open(a, os.O_WRONLY | os.O_TRUNC)
                if fd >= 0:
                    os.write(fd, b"%PDF-1.4 otro")
                    os.close(fd)
                bad += [x for x in (fd, ring.rename(a, b_), ring.unlink(c)) if x < 0]
            return bad
        late = self.burst.late()
        bad = self.child(work, [f"{i}.{x}" for i in range(n) for x in ("pdf", "docx", "xlsx")])
        self.ring_or_skip(min(bad, default=0))
        time.sleep(0.05)
        recs = [self.asked.get() for _ in range(self.asked.qsize())]
        self.assertEqual((bad, self.burst.late() - late, sum(x["refuses"] for x in recs)), ([], 0, 0))
        self.assertGreater(sum(x["asks"] for x in recs), 10)


if __name__ == "__main__":
    unittest.main()

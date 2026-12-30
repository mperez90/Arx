"""0.1.2 · la salida del gate: sus programas del núcleo se sueltan a la vez.

  · al cerrar, los enlaces de los programas (lo que hace al núcleo rehacer el trampolín de cada gancho) se cierran
    varios a la vez y antes que el resto; cada descriptor, una sola vez; sin hilos, uno tras otro;
  · los programas del núcleo, los de módulos y los del freno cierran así los suyos;
  · el tope de la parada (STOP_TOTAL_S) y el TimeoutStopSec de la unidad casan con lo que tarda;
  · el vigía que sale por el tope deja el conjunto y, en esa misma salida, vence su latido antes de irse."""
import os
import inspect
import re
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gate, kbrake, kguard, modguard, selfprotect  # noqa: E402

BASE = 1 << 20   # números de descriptor que este proceso no tiene abiertos


class _Closes:
    """os.close de mentira para los números de BASE en adelante (los demás, al de verdad)."""

    def __init__(self, block=(), hold: threading.Event | None = None):
        self.real = os.close
        self.seen: list[int] = []
        self.threads: dict[int, str] = {}
        self.block, self.hold = set(block), hold
        self.lock = threading.Lock()

    def __call__(self, fd):
        if fd < BASE:
            return self.real(fd)
        with self.lock:
            self.seen.append(fd)
            self.threads[fd] = threading.current_thread().name
        if fd in self.block and self.hold is not None:
            self.hold.wait(5)
        return None


class TheLinksGoTogether(unittest.TestCase):

    def test_links_first_then_the_rest_from_the_last(self):
        links = [BASE + 1, BASE + 3]
        fds = [BASE + 0, BASE + 1, BASE + 2, BASE + 3, BASE + 4]
        c = _Closes()
        with mock.patch.object(bpflsm.os, "close", c):
            bpflsm.close_fds(fds, links=links)
        self.assertEqual(sorted(c.seen[:2]), links)
        self.assertEqual(c.seen[2:], [BASE + 4, BASE + 2, BASE + 0])

    def test_each_number_once(self):
        c = _Closes()
        with mock.patch.object(bpflsm.os, "close", c):
            bpflsm.close_fds([BASE + 1, BASE + 2, BASE + 2, -1], links=[BASE + 1, BASE + 1, BASE + 5])
        self.assertEqual(sorted(c.seen), [BASE + 1, BASE + 2, BASE + 5])

    def test_the_links_are_closed_at_the_same_time(self):
        links = [BASE + i for i in range(6)]
        hold = threading.Event()
        c = _Closes(block=links, hold=hold)
        t = threading.Thread(target=bpflsm.close_fds, args=(links,), kwargs={"links": links, "width": 3})
        with mock.patch.object(bpflsm.os, "close", c):
            t.start()
            for _ in range(300):
                if len(c.seen) >= 3:
                    break
                time.sleep(0.01)
            self.assertGreaterEqual(len(c.seen), 3)     # tres empezaron sin esperar a que acabe el primero
            hold.set()
            t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(sorted(c.seen), links)
        self.assertTrue(all(n == "arx-close-links" for n in c.threads.values()))

    def test_without_threads_one_after_another(self):
        links = [BASE + i for i in range(4)]
        c = _Closes()

        def no_thread(self_):
            raise RuntimeError("can't start new thread")
        with mock.patch.object(bpflsm.os, "close", c), mock.patch.object(threading.Thread, "start", no_thread):
            bpflsm.close_fds(links + [BASE + 9], links=links)
        self.assertEqual(sorted(c.seen[:4]), links)
        self.assertEqual(c.seen[4:], [BASE + 9])
        self.assertTrue(all(n == threading.current_thread().name for n in c.threads.values()))

    def test_a_link_that_takes_long_does_not_hold_the_rest(self):
        hold = threading.Event()
        c = _Closes(block=[BASE + 1], hold=hold)
        t0 = time.monotonic()
        with mock.patch.object(bpflsm.os, "close", c):
            bpflsm.close_fds([BASE + 1, BASE + 2, BASE + 7], links=[BASE + 1, BASE + 2], wait=0.2)
            took = time.monotonic() - t0
            hold.set()
        self.assertLess(took, 2.0)
        self.assertIn(BASE + 7, c.seen)

    def test_one_link_in_this_thread(self):
        c = _Closes()
        with mock.patch.object(bpflsm.os, "close", c):
            bpflsm.close_fds([BASE + 1], links=[BASE + 1])
        self.assertEqual(c.threads, {BASE + 1: threading.current_thread().name})

    def test_real_descriptors_are_closed(self):
        r, w = os.pipe()
        bpflsm.close_fds([r, w], links=[w])
        for fd in (r, w):
            with self.assertRaises(OSError):
                os.fstat(fd)


class TheProgramsCloseTheirLinksTogether(unittest.TestCase):

    def test_the_kernel_cover(self):
        kc = object.__new__(kguard.KernelCover)
        kc.lineage, kc.armed = None, False
        kc.fds = [BASE + 0, BASE + 1, BASE + 2, BASE + 3]
        kc.links = [("a", BASE + 0, BASE + 1, "t", 1), ("b", BASE + 2, BASE + 3, "t", 2), ("c", 9, BASE + 9, "t", 3)]
        got = []
        with mock.patch.object(bpflsm, "close_fds", lambda fds, links=(): got.append((list(fds), list(links)))):
            kc.close()
            kc.close()
        self.assertEqual(got[0], ([BASE + 0, BASE + 1, BASE + 2, BASE + 3], [BASE + 1, BASE + 3]))
        self.assertEqual(got[1], ([], []))     # cerrado ya: ningún número otra vez
        self.assertEqual(kc.fds, [])

    def test_the_module_guard(self):
        mg = object.__new__(modguard.ModGuard)
        mg.fds, mg.links = [BASE + 0, BASE + 1], [BASE + 1]
        got = []
        with mock.patch.object(bpflsm, "close_fds", lambda fds, links=(): got.append((list(fds), list(links)))):
            mg.close()
        self.assertEqual(got, [([BASE + 0, BASE + 1], [BASE + 1])])
        self.assertEqual((mg.fds, mg.links), ([], []))

    def test_the_brake(self):
        br = object.__new__(kbrake.Brake)
        br.stop = None
        br.fds, br.links = [BASE + 0, BASE + 2], {"file_permission": BASE + 1}
        got = []
        with mock.patch.object(bpflsm, "close_fds", lambda fds, links=(): got.append((list(fds), list(links)))), \
                mock.patch.object(kbrake.config, "write_json", lambda *a, **k: None):
            br.close()
        self.assertEqual(got, [([BASE + 0, BASE + 2], [BASE + 1])])
        self.assertEqual((br.fds, br.links), ([], {}))

    def test_the_threads_fit_in_the_gates_tasks(self):
        # a la vez: los hilos de los tres que sueltan enlaces (núcleo, módulos, freno), los seis del Keeper y los del
        # gate, por debajo de su TasksMax
        self.assertLessEqual(3 * bpflsm.CLOSE_WIDTH + 6 + 16, gate.GATE_TASKS_MAX)
        self.assertLess(bpflsm.CLOSE_WAIT_S, gate.STOP_TOTAL_S)


class TheWatcherLeavingByTheDeadline(unittest.TestCase):

    def gate_with(self, order, sec=True):
        sg = SimpleNamespace(leaving=lambda: order.append("beat"))
        keeper = SimpleNamespace(sg=sg, sec=object() if sec else None)
        keeper.leave_secrets = lambda: (order.append("leave"), setattr(keeper, "sec", None))
        g = SimpleNamespace(stop=threading.Event(), keeper=keeper, release_begun=threading.Event(),
                            released=threading.Event(), releasing=-1, fd=-1, stop_signal=15)
        g.stop.at = time.monotonic()
        return g

    def test_leaving_the_set_its_beat_is_over_in_the_same_exit(self):
        order = []
        gate._leave_secrets_before_exit(self.gate_with(order))
        self.assertEqual(order, ["leave", "beat"])

    def test_without_a_set_its_beat_is_over_too(self):
        order = []
        gate._leave_secrets_before_exit(self.gate_with(order, sec=False))
        self.assertEqual(order, ["beat"])

    def test_stopping_too_long_it_leaves_the_set_and_its_beat_before_it_goes(self):
        order = []
        g = self.gate_with(order)
        with mock.patch.object(gate, "STOP_BUDGET_S", 0.05), mock.patch("builtins.print", lambda *a, **k: None):
            self.assertFalse(gate._watch_stop(g, exit_=lambda code: order.append(("exit", code))))
        self.assertEqual(order, ["leave", "beat", ("exit", 0)])


class AStopWhileItStarts(unittest.TestCase):
    """Antes de que haya vigía, la parada tiene el mismo plazo."""

    def cap(self, late=None, **over):
        order = []
        sg = SimpleNamespace(leaving=lambda: order.append("beat"))
        keeper = SimpleNamespace(sg=sg, sec=object())
        keeper.leave_secrets = lambda: (order.append("leave"), setattr(keeper, "sec", None))
        g = SimpleNamespace(stop=threading.Event(), keeper=keeper, finished=threading.Event(), fd=-1,
                            stop_signal=over.get("signal"))
        g.stop.at = time.monotonic()
        watched = threading.Event()
        if late:
            late(g, watched)
        with mock.patch.multiple(gate, STOP_TOTAL_S=gate.LEAVE_RESERVE_S + 0.1, THREADS_EVERY_S=0.01), \
                mock.patch("builtins.print", lambda *a, **k: None):
            return gate._cap_start(g, watched, exit_=lambda code: order.append(("exit", code))), order

    def test_a_step_that_takes_too_long_does_not_hold_it(self):
        self.assertEqual(self.cap(signal=15), (False, ["leave", "beat", ("exit", 0)]))

    def test_nothing_to_do_when_the_start_ends_or_the_watcher_takes_over(self):
        for late in (lambda g, w: g.finished.set(), lambda g, w: w.set()):
            for sig in (None, 15):
                self.assertEqual(self.cap(late, signal=sig), (True, []))

    def test_the_start_looks_between_one_step_and_the_next(self):
        src = inspect.getsource(gate._run_service)
        steps = src[src.index("for step in (g.bpf_sync, g.brake_sync"):]
        self.assertLess(steps.index("step()"), steps.index("if _take_stop_signal(g):"))
        self.assertLess(src.index("target=_cap_start"), src.index("keeper.sync()\n"))
        self.assertLess(src.index("looker.start()"), src.index("watched.set()"))

    def test_what_could_not_be_loaded_is_tried_again_in_its_round(self):
        src = inspect.getsource(gate._run_service)
        loop = src[src.index("last_mark > REMARK_EVERY_S or behind"):]
        self.assertLess(loop.index("g.still_sync()"), loop.index("sig_now = _cfg_sig()"))


class TheStopFitsTheUnit(unittest.TestCase):

    def test_the_unit_gives_the_stop_its_time(self):
        unit = gate.unit_text("/usr/bin/arx")
        timeout = float(re.search(r"^TimeoutStopSec=(\d+)s$", unit, re.M).group(1))
        self.assertEqual(timeout, 15.0)
        self.assertEqual(gate.STOP_TOTAL_S, 12.0)
        self.assertLess(gate.STOP_TOTAL_S + gate.LEAVE_GRACE_S, timeout)

    def test_a_watchdog_restart_fits_in_the_guards_grace(self):
        """Tras un arranque bueno el gate no espera nada al volver: hasta READY, como mucho READY_LIMIT_S."""
        unit = gate.unit_text("/usr/bin/arx")

        def secs(k):
            v, ms = re.search(rf"^{k}=(\d+)(ms|s)?$", unit, re.M).groups()
            return float(v) / (1000.0 if ms == "ms" else 1.0)
        n = [secs(k) for k in ("WatchdogSec", "TimeoutStopSec", "RestartSec")] + [gate.READY_LIMIT_S]
        self.assertGreaterEqual(selfprotect.GATE_SILENT_GRACE_S - sum(n), 10.0)


if __name__ == "__main__":
    unittest.main()

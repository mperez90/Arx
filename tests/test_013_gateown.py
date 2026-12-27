"""0.1.3 · gateown: lo que abre el propio gate en una carpeta marcada se contesta también con su bucle ocupado; lo de los
demás lo trata el bucle, en su orden.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, gateown, opwrites  # noqa: E402

OTHER = 4242
WAIT_S = 20.0


def parse(data: bytes) -> list[tuple]:
    return [tuple(json.loads(line)) for line in data.splitlines()]


class _Queue(unittest.TestCase):
    """La cola del gate, con una tubería: cada aviso es una línea, y cada uno trae un descriptor abierto."""

    def setUp(self):
        self.out, self.into = os.pipe()
        self.addCleanup(os.close, self.into)
        self.addCleanup(lambda: os.close(self.out) if self.g.fd >= 0 else None)
        self.tracker = types.SimpleNamespace(marked=[], busy=False, candidates={}, drained=mock.Mock(), clear=mock.Mock())
        with mock.patch.object(gate, "_libc", mock.Mock()):
            self.g = gate.Gate({}, mode="observe")
        self.g.fd, self.g.authorship = self.out, self.tracker
        self.g.own = gateown.Own(self.g, parse, gate.PERM_EVENTS)
        self.answers, self.handled = [], []
        self.g._reply = lambda efd, allow: self.answers.append((efd, allow, threading.current_thread().name))
        self.g.handle_file = lambda efd, pid: self.handled.append((efd, pid))
        for name, new in (("parse", parse), ("POLL_MS", 10)):
            p = mock.patch.object(gate, name, new)
            p.start()
            self.addCleanup(p.stop)

    def event(self, pid: int, mask: int = gate.FAN_OPEN_PERM) -> int:
        efd = os.open(os.devnull, os.O_RDONLY)
        os.write(self.into, json.dumps([mask, efd, pid]).encode() + b"\n")
        return efd

    def away(self, seconds: float) -> None:
        self.g.own.away = time.monotonic() - seconds

    def closed(self, efd: int) -> bool:
        try:
            os.fstat(efd)
        except OSError:
            return True
        return False


class WhileTheLoopIsElsewhere(_Queue):
    def test_its_own_opens_are_answered_and_the_rest_waits_for_the_loop_in_order(self):
        one, mine, two = self.event(OTHER), self.event(self.g.pid), self.event(OTHER + 1)
        self.away(gateown.AWAY_S + 1)
        self.assertEqual(self.g.own.look(), 1)
        self.assertEqual([a[:2] for a in self.answers], [(mine, True)])
        self.assertTrue(self.closed(mine))
        self.assertTrue(self.tracker.busy)                     # hay avisos leídos sin atender
        self.assertEqual(self.handled, [])
        three = self.event(OTHER + 2)
        self.g.loop_once()
        self.assertEqual(self.handled, [(one, OTHER), (two, OTHER + 1)])
        self.assertFalse(self.tracker.busy)
        self.g.loop_once()
        self.assertEqual(self.handled[2:], [(three, OTHER + 2)])
        self.assertTrue(all(self.closed(f) for f in (one, two, three)))

    def test_nothing_is_read_while_the_loop_attends_its_queue(self):
        self.event(self.g.pid)
        for away in (None, time.monotonic()):
            self.g.own.away = away
            self.assertEqual(self.g.own.look(), 0)
        self.assertEqual(self.answers, [])
        self.g.loop_once()
        self.assertEqual(len(self.answers), 1)

    def test_only_its_own_leaves_the_tracker_as_it_was(self):
        for busy in (False, True):
            self.tracker.busy = busy
            self.event(self.g.pid)
            self.away(gateown.AWAY_S + 1)
            self.assertEqual(self.g.own.look(), 1)
            self.assertIs(self.tracker.busy, busy)

    def test_what_was_put_aside_during_a_batch_keeps_the_tracker_busy_until_it_is_attended(self):
        self.tracker.candidates = {"algo": 1}
        self.g.handle_file = lambda efd, pid: (self.handled.append(pid), self.event(OTHER + 1), self.away(9), self.g.own.look()) \
            if pid == OTHER else self.handled.append(pid)
        self.event(OTHER)
        self.g.loop_once()
        self.assertTrue(self.tracker.busy)
        self.tracker.drained.assert_not_called()               # la cola está vacía, pero queda uno por atender
        self.g.loop_once()
        self.assertEqual(self.handled, [OTHER, OTHER + 1])
        self.assertFalse(self.tracker.busy)
        self.tracker.drained.assert_called()

    def test_what_the_thread_took_after_the_loop_saw_it_does_not_hold_the_loop(self):
        one = self.event(OTHER)
        real = gate.select.select

        def seen(fds, w, x, t):           # el bucle ve el aviso, y el hilo se lo lleva antes de que lo lea
            got = real(fds, w, x, t)
            if got[0] and not took:
                took.append(1)
                self.away(9)
                self.g.own.look()
                self.g.own.away = None
            return got
        took = []
        with mock.patch.object(gate, "select", types.SimpleNamespace(select=seen)):
            self.g.loop_once()            # la tubería, como el grupo, espera a quien la lee vacía
        self.assertEqual((took, self.handled), ([1], []))
        self.assertTrue(self.tracker.busy)
        self.g.loop_once()
        self.assertEqual(self.handled, [(one, OTHER)])

    def test_on_letting_the_group_go_what_was_put_aside_is_answered(self):
        one, two = self.event(OTHER), self.event(OTHER, gate.FAN_CLOSE_WRITE)
        self.away(9)
        self.g.own.look()
        self.assertEqual(self.g.own.close(), self.out)
        self.assertEqual([a[:2] for a in self.answers], [(one, True)])
        self.assertTrue(self.closed(one) and self.closed(two))
        self.assertEqual((self.g.fd, self.g.own.late), (-1, []))
        self.g.fd = self.out

    def test_a_closed_queue_is_not_read(self):
        self.away(9)
        self.g.fd = -1
        self.assertEqual(self.g.own.look(), 0)
        self.g.fd = self.out


class TheThread(_Queue):
    def test_the_loop_can_open_a_marked_file_and_the_thread_ends_with_the_marks(self):
        self.tracker.marked = ["/usr/local/bin"]
        self.g.own.start(for_s=0)
        thread = self.g.own.thread
        self.assertEqual(thread.name, "arx-gateown")
        answered = threading.Event()
        self.g._reply = lambda efd, allow: answered.set()

        def busy_loop(efd, pid):          # como el bucle que abre un fichero de una carpeta marcada: espera su respuesta
            self.event(self.g.pid)
            self.handled.append(answered.wait(WAIT_S))
        self.g.handle_file = busy_loop
        self.event(OTHER)
        self.g.loop_once()
        self.assertEqual(self.handled, [True])
        self.tracker.marked = []
        thread.join(WAIT_S)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(self.g.own.thread)

    def test_with_a_suspect_it_looks_sooner_and_ends_with_its_marks(self):
        self.g.first = types.SimpleNamespace(dirs={"/srv/docs"})
        self.event(self.g.pid)
        self.away(gateown.STUCK_S + 0.01)
        self.assertEqual(self.g.own.look(), 1)
        self.g.own.start(for_s=0)
        thread = self.g.own.thread
        time.sleep(3 * gateown.STUCK_S)
        self.assertTrue(thread.is_alive())
        self.g.first.dirs = set()
        thread.join(WAIT_S)
        self.assertFalse(thread.is_alive())

    def test_it_is_started_before_the_first_mark_and_not_without_a_window(self):
        order, windows = [], []
        libc = types.SimpleNamespace(fanotify_mark=lambda *a: order.append("marca") or 0)
        t = opwrites.Tracker(-1, libc, own_pid=1)
        t.marking = lambda: order.append("hilo")
        t.keeper = types.SimpleNamespace(windows=windows)
        with mock.patch.object(opwrites, "script_dirs", lambda: [os.path.dirname(os.path.abspath(__file__))]), \
                mock.patch.object(t, "_opened", lambda dirs: [(d, os.open(os.devnull, os.O_RDONLY)) for d in dirs]):
            t.sync()
            self.assertEqual(order, [])
            windows.append({"account": "ana", "loginuid": 1000, "ses": 7, "until": time.time() + 600})
            t.sync()
        self.assertEqual(order[0], "hilo")


if __name__ == "__main__":
    unittest.main()

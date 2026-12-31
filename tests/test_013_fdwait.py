"""arx.fdwait: esperar a descriptores con cualquier número."""
from __future__ import annotations

import ast
import os
import pathlib
import resource
import socket
import sys
import threading
import time
import unittest

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import fdwait  # noqa: E402

HIGH = 1100


class Waiting(unittest.TestCase):
    def setUp(self):
        self.r, self.w = os.pipe()
        self.addCleanup(self._close, "r")
        self.addCleanup(self._close, "w")

    def _close(self, name):
        fd = getattr(self, name)
        if fd >= 0:
            setattr(self, name, -1)
            os.close(fd)

    def test_nothing_ready_is_two_empty_lists_when_the_time_is_up(self):
        t0 = time.monotonic()
        self.assertEqual(fdwait.wait([self.r], (), 0.05), ([], []))
        self.assertGreaterEqual(time.monotonic() - t0, 0.05)
        self.assertFalse(fdwait.readable(self.r))
        self.assertFalse(fdwait.readable(self.r, -1), "un plazo vencido no espera para siempre")

    def test_what_is_ready_comes_in_the_order_it_was_asked(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        b.send(b"x")
        os.write(self.w, b"x")
        self.assertEqual(fdwait.wait([a, self.r], [b, self.w], 1), ([a, self.r], [b, self.w]))
        self.assertEqual(fdwait.wait([a], [a], 1), ([a], [a]))      # el mismo, para las dos cosas
        self.assertEqual(fdwait.wait([b], [b], 1), ([], [b]))

    def test_the_end_of_the_other_side_can_be_read(self):
        self._close("w")
        self.assertTrue(fdwait.readable(self.r))

    def test_who_writes_to_nobody_does_not_wait(self):
        self._close("r")
        self.assertEqual(fdwait.wait((), [self.w], 1)[1], [self.w])

    def test_without_a_time_it_waits_for_what_comes(self):
        t = threading.Timer(0.05, os.write, (self.w, b"x"))
        t.start()
        self.addCleanup(t.join)
        self.assertTrue(fdwait.readable(self.r, None))

    def test_a_closed_one_is_an_error(self):
        fd = os.dup(self.r)
        os.close(fd)
        with self.assertRaises(OSError):
            fdwait.wait([fd], (), 0)
        s = socket.socket()
        s.close()
        with self.assertRaises(ValueError):
            fdwait.readable(s)

    def test_a_number_above_1024(self):
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft <= HIGH:
            if hard != resource.RLIM_INFINITY and hard <= HIGH:
                self.skipTest("este equipo no deja abrir tantos")
            resource.setrlimit(resource.RLIMIT_NOFILE, (HIGH + 100, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        import fcntl
        fd = fcntl.fcntl(self.r, fcntl.F_DUPFD_CLOEXEC, HIGH)
        self.addCleanup(os.close, fd)
        self.assertGreaterEqual(fd, HIGH)
        self.assertFalse(fdwait.readable(fd))
        os.write(self.w, b"x")
        self.assertEqual(fdwait.wait([fd], (), 1), ([fd], []))


class NobodyElseWaits(unittest.TestCase):
    def test_no_module_calls_select(self):
        """select() no admite números de 1024 en adelante, y un servicio de Arx los tiene."""
        found = []
        for p in sorted(SRC.rglob("*.py")):
            tree = ast.parse(p.read_text(encoding="utf-8"))
            names = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names if a.name == "select"}
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom) and n.module == "select" and any(a.name in ("select", "*") for a in n.names):
                    found.append(f"{p.name}:{n.lineno}")
                if isinstance(n, ast.Attribute) and n.attr in ("select", "SelectSelector") and isinstance(n.value, ast.Name) \
                        and n.value.id in names | {"selectors"}:
                    found.append(f"{p.name}:{n.lineno}")
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()

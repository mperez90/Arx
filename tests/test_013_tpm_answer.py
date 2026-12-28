"""0.1.3: una orden al TPM que no contesta tiene su plazo, y quien la da sigue con lo suyo (tpmseal._ask)."""
from __future__ import annotations

import contextlib
import errno
import os
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from arx import tpmseal as T  # noqa: E402

GOOD = struct.pack(">HII", 0x8001, 10, 0)


class Answer(unittest.TestCase):
    """El dispositivo es un par de sockets: el otro lado contesta cuando la prueba quiere."""

    def setUp(self):
        self.far, self.opened = [], []
        self.answers = True
        opened = os.open

        def device(path, flags, *a, **kw):
            if path != "/dev/chip":
                return opened(path, flags, *a, **kw)
            near, far = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.far.append(far)
            self.addCleanup(far.close)
            if self.answers:
                far.send(GOOD)
                far.send(GOOD)                # y a lo que se descarga al salir
            fd = near.detach()
            self.opened.append(fd)
            return fd
        for p in (mock.patch.object(T.os, "open", device), mock.patch.object(T, "ANSWER_LOOP_S", 0.2),
                  mock.patch.dict(T._mute, n=0), mock.patch.dict(T._budget_all, s=2.0)):
            p.start()
            self.addCleanup(p.stop)

    def closed(self, fd):
        try:
            os.fstat(fd)
        except OSError:
            return True
        return False

    def chip(self):
        with T._Tpm("/dev/chip") as t:
            t.loaded.append(0x80000000)
            return t._xfer(b"x")

    def test_a_chip_that_answers_is_closed(self):
        self.assertEqual(T.NVCounter(device="/dev/chip")._raw(b"x"), GOOD)
        self.assertTrue(self.closed(self.opened[0]))

    def test_a_silent_chip_is_left_at_its_deadline_and_not_asked_again_until_it_answers(self):
        for ask in (self.chip, lambda: T.NVCounter(device="/dev/chip")._raw(b"x")):
            with self.subTest(ask=ask):
                self.answers = False
                n, t = len(self.opened), time.monotonic()
                with self.assertRaises(OSError) as e:
                    ask()
                self.assertEqual(e.exception.errno, errno.ETIMEDOUT)
                self.assertGreaterEqual(time.monotonic() - t, 0.15)
                self.assertIsNone(T.waiting_since())
                self.assertFalse(self.closed(self.opened[n]))         # cerrarlo esperaría a la orden que tiene dentro
                t = time.monotonic()
                for again in (self.chip, lambda: T.NVCounter(device="/dev/chip")._raw(b"x")):
                    with self.assertRaises(OSError):
                        again()
                self.assertLess(time.monotonic() - t, 0.15)
                self.assertEqual(len(self.opened), n + 1)             # ni se abrió
                self.answers = True
                self.far[-1].send(GOOD)
                for _ in range(200):
                    if not T._still_mute():
                        break
                    time.sleep(0.01)
                self.assertTrue(self.closed(self.opened[n]))
                self.assertEqual(self.chip(), b"")

    def test_an_error_of_the_device_reaches_who_asked(self):
        self.answers = False
        with mock.patch.object(T.os, "write", side_effect=OSError(errno.EIO, "x")), self.assertRaises(OSError) as e:
            T.NVCounter(device="/dev/chip")._raw(b"x")
        self.assertEqual((e.exception.errno, T._mute["n"]), (errno.EIO, 0))
        self.assertTrue(self.closed(self.opened[0]))

    def test_what_is_sealed_waits_for_a_silent_chip_and_is_not_given_up(self):
        self.answers = False
        body = b'{"bank":11,"pcrs":[7],"pub":"00","priv":"00","ct":"00","auth":0}'
        with mock.patch.object(T, "TEST_DEVICE", "/dev/chip"), mock.patch.dict(T._busy, until=0.0), \
                self.assertRaises(T.SealUnavailable):
            T.unseal("arx-x", T.HEADER2 + b" tpm2\n" + body)

    def test_the_limit_in_the_loop_leaves_room_before_the_watchdog(self):
        from arx.modules import gate
        self.assertIn("WatchdogSec=10s", Path(gate.__file__).read_text(encoding="utf-8"))
        with mock.patch.dict(T._budget_all, s=None):
            self.assertIsNone(T._limit())
        self.assertEqual(T._limit(), 2.0)

    def test_a_long_round_beats_between_its_parts_unless_the_gate_gave_up(self):
        from arx.modules import gate, selfprotect
        said = []
        with mock.patch.object(gate, "_sd_notify", said.append), mock.patch.dict(gate._giving_up, done=False):
            now = time.monotonic()
            self.assertEqual(selfprotect._advancing(now), now)        # una vuelta corta no dice nada: late el bucle
            self.assertEqual(said, [])
            self.assertGreaterEqual(selfprotect._advancing(now - gate.WATCHDOG_PING_S), now)
            selfprotect._advancing()
            self.assertEqual(said, ["WATCHDOG=1"] * 2)
            gate._giving_up["done"] = True
            selfprotect._advancing()
            self.assertEqual(len(said), 2)

    def test_between_programs_only_the_thread_that_asked_is_called(self):
        from arx.modules import bpflsm, ownprogs
        called = []
        self.addCleanup(bpflsm.between_loads, None)

        def load():
            with mock.patch.object(bpflsm, "_prog_load", lambda *a, **k: (7, "")), \
                    mock.patch.dict(bpflsm._sealer, sec=None), \
                    mock.patch.object(ownprogs, "loading", lambda: contextlib.nullcontext(lambda fd: None)):
                bpflsm.prog_load(b"", 0, b"arx_x")
        bpflsm.between_loads(lambda: called.append(threading.get_ident()))
        load()
        load()
        t = threading.Thread(target=load)
        t.start()
        t.join(10)
        self.assertEqual(called, [threading.get_ident()] * 2)
        bpflsm.between_loads(None)
        load()
        self.assertEqual(len(called), 2)


if __name__ == "__main__":
    unittest.main()

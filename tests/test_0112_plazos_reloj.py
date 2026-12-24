"""Arx 0.1.2: a window a person opens lasts what was asked, measured with CLOCK_BOOTTIME (obstime.boot_now): moving the
wall clock back or forward neither lengthens nor shortens it; a machine that was suspended spends it; and the kernel's
window, which counts with its own monotonic clock, is closed when it ends.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import obstime  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

DAY = 86400.0


class _Clocks(unittest.TestCase):
    def setUp(self):
        self.wall, self.boot = 1_800_000_000.0, 1000.0
        for p in (mock.patch.object(selfprotect.time, "time", lambda: self.wall),
                  mock.patch.object(obstime, "boot_now", lambda: self.boot)):
            p.start()
            self.addCleanup(p.stop)
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)


class TheWindowsFollowTheBootClock(_Clocks):
    def test_moving_the_wall_back_does_not_lengthen_them(self):
        for name in ("unlocked_until", "mod_unlocked_until"):
            setattr(self.k, name, self.wall + 600)
            self.boot += 601
            self.wall -= DAY
            self.assertEqual(getattr(self.k, name), 0.0, name)

    def test_moving_the_wall_forward_does_not_shorten_them(self):
        for name, key in (("unlocked_until", "unlock"), ("mod_unlocked_until", "mod_unlock")):
            setattr(self.k, name, self.wall + 600)
            self.boot += 10
            self.wall += DAY
            self.assertGreater(getattr(self.k, name), self.wall, name)
            self.assertAlmostEqual(selfprotect._window_left(self.k, key), 590.0)
            self.boot += 591
            self.assertEqual(getattr(self.k, name), 0.0, name)

    def test_a_suspended_machine_spends_them(self):
        self.k.unlocked_until = self.wall + 300
        self.boot += 3600                     # CLOCK_BOOTTIME cuenta la suspensión; la pared, aquí, ni se movió
        self.assertEqual(self.k.unlocked_until, 0.0)

    def test_closing_is_closing(self):
        self.k.unlocked_until = self.wall + 300
        self.k.unlocked_until = self.wall
        self.assertEqual(self.k.unlocked_until, 0.0)
        self.k.unlocked_until = 0.0
        self.assertEqual(selfprotect._window_left(self.k, "unlock"), 0.0)


class TheKernelWindowIsClosedWhenItEnds(_Clocks):
    def test_after_a_suspension_the_kernel_is_told(self):
        calls = []
        self.k.sg = mock.Mock(unlock_until_ns=123, unlock=lambda ns: calls.append(ns))
        self.k.mg = None
        self.k.unlocked_until = self.wall + 60
        self.k._close_ended_windows()
        self.assertEqual(calls, [])                         # todavía abierta
        self.boot += 61
        self.k._close_ended_windows()
        self.assertEqual(calls, [0])

    def test_the_modules_window_too(self):
        synced = []
        self.k.sg, self.k.mg = None, object()
        self.k._sync_modules = lambda ids=None: synced.append(self.k.mod_unlocked_until)
        self.k.mod_unlocked_until = self.wall + 60
        self.boot += 61
        self.k._close_ended_windows()
        self.assertEqual(synced, [0.0])


class ThePauseFollowsObservedTime(unittest.TestCase):
    """A maintenance pause, which other processes read from pause.json and which outlives a restart, keeps its deadline
    in observed time (obstime): moving the wall clock does not move it either."""

    def setUp(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.wall, self.obs = 1_800_000_000.0, 5000.0
        from arx import accounts
        from arx.modules import pause
        self.pause = pause
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}),
                  mock.patch.object(obstime, "now", lambda *a, **k: ("e1", self.obs)),
                  mock.patch.object(accounts, "attested", lambda what, now=None: True),
                  mock.patch.object(pause, "_record", lambda *a, **k: None),
                  mock.patch.object(pause, "_notify", lambda *a, **k: None)):
            p.start()
            self.addCleanup(p.stop)

    def active(self):
        return self.pause.active(now=self.wall)

    def test_moving_the_wall_back_does_not_lengthen_it(self):
        self.assertTrue(self.pause.start(600, "updates", "ana", now=self.wall)[0])
        self.obs += 601
        self.wall -= DAY
        self.assertIsNone(self.active())

    def test_moving_the_wall_forward_does_not_shorten_it(self):
        self.pause.start(600, "updates", "ana", now=self.wall)
        self.obs += 10
        self.wall += DAY
        self.assertIsNotNone(self.active())

    def test_a_pause_of_another_epoch_is_over(self):
        self.pause.start(600, "updates", "ana", now=self.wall)
        with mock.patch.object(obstime, "now", lambda *a, **k: ("e2", 1.0)):
            self.assertIsNone(self.active())

    def test_one_written_before_this_is_bounded_by_the_wall_it_began_at(self):
        from arx import config
        config.write_json(self.pause._path(), {"at": self.wall, "until": self.wall + 600, "by": "ana"})
        self.assertIsNotNone(self.active())
        config.write_json(self.pause._path(), {"at": self.wall, "until": self.wall + 600, "by": "ana"})
        self.wall -= 60                                      # la pared antes de que empezara: no vale
        self.assertIsNone(self.active())


if __name__ == "__main__":
    unittest.main()

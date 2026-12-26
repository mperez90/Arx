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
        # la pared, CLOCK_BOOTTIME y el arranque, de la prueba (sin /proc, el identificador sale de la pared)
        for p in (mock.patch.object(selfprotect.time, "time", lambda: self.wall),
                  mock.patch.object(obstime, "_readings", lambda: (self.wall, self.boot, "arranque-1"))):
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


class StampedDeadlines(_Clocks):
    """obstime.stamp/alive: what the gate keeps in memory (permits, passes, confirmations) and what goes to disk (an
    upgrade permit) lasts what it was given, whatever the wall clock does."""

    def test_neither_back_nor_forward(self):
        d = {"until": self.wall + 120, "plazo": obstime.stamp(120, persist=False)}
        self.wall -= DAY
        self.boot += 60
        self.assertTrue(obstime.alive(d, ttl_max=120))
        self.wall += 2 * DAY
        self.assertTrue(obstime.alive(d, ttl_max=120))
        self.boot += 61
        self.wall -= 2 * DAY
        self.assertFalse(obstime.alive(d, ttl_max=120))

    def test_without_a_stamp_the_wall_only_within_what_could_be_given(self):
        d = {"at": self.wall, "until": self.wall + 120}
        self.assertTrue(obstime.alive(d, ttl_max=120, now=self.wall))
        self.assertFalse(obstime.alive(d, ttl_max=600, now=self.wall - 1))      # antes de empezar (la pared atrás)
        self.assertFalse(obstime.alive({"until": self.wall + DAY}, ttl_max=120, now=self.wall))

    def test_the_gates_permit_and_pass(self):
        k = self.k
        k.permits = {"remove": {"until": self.wall + 900, "plazo": obstime.stamp(900, persist=False)}}
        self.wall -= DAY
        self.assertTrue(obstime.alive(k.permits["remove"], ttl_max=selfprotect.PERMIT_TTL_S))
        self.boot += 901
        self.assertFalse(obstime.alive(k.permits["remove"], ttl_max=selfprotect.PERMIT_TTL_S))


class RecentIsNeverInTheFuture(_Clocks):
    """C2-3: what "was said a moment ago" is never so because the wall clock went back."""

    def test_the_witness_sees_a_hung_guardian_whatever_the_wall(self):
        from arx.modules import witness
        with mock.patch.dict(witness._guard, {"last_sweep": self.wall, "last_sweep_b": self.boot}):
            self.assertTrue(witness.guard_fresh(stale=30))
            self.boot += 31
            self.wall -= DAY
            self.assertFalse(witness.guard_fresh(stale=30))
            self.boot -= 31
            self.wall += 2 * DAY                                    # adelantar la pared no lo da por colgado
            self.assertTrue(witness.guard_fresh(stale=30))

    def test_a_relay_beat_from_the_future_is_said(self):
        self.assertTrue(selfprotect._relay_beat_stale(self.wall + 50, now=self.wall))          # la pared atrás
        self.assertTrue(selfprotect._relay_beat_stale(self.wall - selfprotect.RELAY_STALE_S - 1, now=self.wall))
        self.assertFalse(selfprotect._relay_beat_stale(self.wall - 5, now=self.wall))

    def test_the_guardians_sweep_is_noted_on_the_boot_clock(self):
        from arx.modules import witness
        with mock.patch.dict(witness._guard, {"last_sweep": None, "last_sweep_b": None, "sweeps": 0}):
            witness.note_sweep(True, 30.0)
            self.assertEqual(witness._guard["last_sweep_b"], self.boot)
            self.boot += 31                                      # pasó el plazo; la pared, ni se movió
            self.assertFalse(witness.guard_fresh(stale=30))

    def test_a_mute_lasts_what_was_asked(self):
        import shutil
        import tempfile
        from arx import notify
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}), \
                mock.patch.object(obstime, "now", lambda *a, **k: ("e1", self.boot)):
            notify.mute(1, now=self.wall)
            self.wall += DAY                                     # la pared adelantada no lo acorta
            self.assertTrue(notify.muted(now=self.wall))
            self.boot += 3601
            self.wall -= 2 * DAY                                 # ni atrasada lo alarga
            self.assertFalse(notify.muted(now=self.wall))

    def test_the_telegram_code_waits_what_it_should(self):
        from arx.modules import telegram
        st = {"await": {"token": "t1", "at": self.wall, "until": self.wall + telegram.AWAIT_CODE_S,
                        "plazo": obstime.stamp(telegram.AWAIT_CODE_S)}}
        with mock.patch.object(telegram, "_load", lambda: st), mock.patch.object(telegram, "_who_id", lambda: None):
            self.wall -= DAY
            self.assertEqual(telegram._awaiting(now=self.wall), "t1")
            self.boot += telegram.AWAIT_CODE_S + 1
            self.assertIsNone(telegram._awaiting(now=self.wall))

    def test_counting_windows_do_not_jump_with_the_wall(self):
        with mock.patch.object(obstime, "reading", lambda: ("e9", self.boot)):
            obstime._steady_off.pop("e9", None)
            a = obstime.steady()
            self.wall += DAY
            self.boot += 10
            self.assertAlmostEqual(obstime.steady() - a, 10.0)


class CountingWindowsDoNotRestart(unittest.TestCase):
    """C2-4: moving the wall clock forward does not empty a count of failures (remote's wrong words)."""

    def test_wrong_words_keep_counting(self):
        from arx.modules import remote
        wall, obs = 1_800_000_000.0, 100.0
        with mock.patch.object(obstime, "now", lambda *a, **k: ("e1", obs)):
            t = {"w": wall, "o": obstime.mark()}
            self.assertTrue(remote._within_wrong_window(t, wall + 10 * DAY))      # la pared adelantada: sigue
        with mock.patch.object(obstime, "now", lambda *a, **k: ("e1", obs + remote.WRONG_WORDS_WINDOW_S + 1)):
            self.assertFalse(remote._within_wrong_window(t, wall))               # lo visto pasar: ya no
        self.assertTrue(remote._within_wrong_window(wall, wall - DAY))           # una de antes, con la pared atrás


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

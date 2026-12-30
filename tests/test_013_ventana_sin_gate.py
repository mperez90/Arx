"""The guardian is asked to stop while the gate, stopped with an account's window open, has nobody to answer for it: what
that gate left in its kernel set says whether the window is still open."""
import contextlib
import io
import os
import pathlib
import shutil
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import accounts  # noqa: E402
from arx.modules import bpflsm, dnsearly, gate, selfprotect  # noqa: E402

ON = {"protect": {"enabled": True}}
SET = "/sys/fs/bpf/arx-sec-1"


class FakeSet:
    def __init__(self):
        self.a = {}

    def anchor_put(self, kind, aux, aid, at, digest, only=False, new=False):
        if only:
            self.a = {k: v for k, v in self.a.items() if k[0] != kind}
        self.a[(kind, aux, aid)] = (at, digest)
        return True

    def anchors(self):
        return dict(self.a)

    def vacate(self, who):
        return True

    def close(self):
        pass


class _Left(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sets, self.registered, self.shape, self.probe, self.answer = [SET], True, True, None, None
        self.sec = FakeSet()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d}),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, *a, **k: self.answer),
                  mock.patch.object(selfprotect, "_guard_registered", lambda path: self.registered),
                  mock.patch.object(selfprotect, "_arx_sets", lambda sets: list(sets) if self.shape else []),
                  mock.patch.object(selfprotect, "probe_outsider", lambda path: self.probe),
                  mock.patch.object(bpflsm, "secret_sets", lambda *a: list(self.sets)),
                  mock.patch.object(bpflsm, "anchor_entries", lambda *a: [
                      {"set": SET, "kind": k, "aux": a, "id": i, "at": at, "digest": d}
                      for (k, a, i), (at, d) in self.sec.a.items()]),
                  mock.patch.dict(accounts._GATE),
                  mock.patch.dict(selfprotect._seen_window, {"at": 0.0, "b_until": 0.0}),
                  mock.patch.dict(selfprotect._window_back, {"until": 0.0}),
                  mock.patch.dict(selfprotect._gate_seen, {"started": None, "accounts": None, "tainted": False})):
            p.start()
            self.addCleanup(p.stop)
        self.policy = selfprotect.StopPolicy(ON, shutdown=lambda: False)

    def leave(self, reason="window", minutes=10, accts=None):
        """A gate opens the window and leaves; the guardian had been following it."""
        k = selfprotect.Keeper({})
        k.sec = self.sec
        k.accts = accts
        with mock.patch.object(k, "_valuable_windows", lambda: None):
            k._unlock_until(time.time() + 60 * minutes, None, "unlock")
        with mock.patch.object(k, "_leave_to_guard", lambda sec: None, create=True):
            k._leave_held(self.sec, reason)
        selfprotect._gate_seen.update(started=k.started, accounts=selfprotect._accounts_print(accts))
        return k


class WhatTheGateLeftSaid(_Left):
    def test_the_guardian_goes_while_that_window_is_open(self):
        self.leave()
        self.assertEqual(self.policy.decide(), "unlocked")

    def test_not_once_it_is_over(self):
        self.leave()
        later = time.time() + 601
        with mock.patch.object(selfprotect.time, "time", lambda: later):
            self.assertIsNone(self.policy.decide())

    def test_moving_the_wall_clock_back_does_not_stretch_it(self):
        self.leave()
        boot = selfprotect._boot_clock() + 601
        with mock.patch.object(selfprotect, "_boot_clock", lambda: boot):
            self.assertIsNone(self.policy.decide())

    def test_a_gate_that_left_for_another_reason_opens_nothing(self):
        for reason in (None, "package", "soft-reboot"):
            with self.subTest(reason=reason):
                self.sec.a.clear()
                self.leave(reason)
                self.assertIsNone(self.policy.decide())

    def test_what_an_older_gate_left_has_no_end_and_opens_nothing(self):
        k = self.leave()
        self.sec.anchor_put(bpflsm.ANCHOR_WINDOW, 0, 0, time.time() + 600, struct.pack("<d24x", k.started), only=True)
        self.assertIsNone(self.policy.decide())

    def test_only_the_gate_the_guardian_follows(self):
        accts = {"accounts": {"ana": {"role": "superadmin"}}}
        k = self.leave(accts=accts)
        selfprotect._gate_seen.update(started=k.started - 5)          # restarted since, with the same accounts
        self.assertEqual(self.policy.decide(), "unlocked")
        selfprotect._gate_seen.update(accounts="0" * 16)              # and with others
        self.assertIsNone(self.policy.decide())
        selfprotect._gate_seen.update(started=k.started, tainted=True)
        self.assertIsNone(self.policy.decide())

    def test_only_a_set_of_arx_that_holds_this_guardian(self):
        self.leave()
        for name, value in (("registered", False), ("shape", False), ("probe", "who")):
            was = getattr(self, name)
            setattr(self, name, value)
            with self.subTest(name=name):
                self.assertIsNone(self.policy.decide())
            setattr(self, name, was)
        self.assertEqual(self.policy.decide(), "unlocked")

    def test_a_gate_that_answers_speaks_for_itself(self):
        k = self.leave()
        self.answer = {"started": k.started, "unlocked_until": 0}
        self.assertIsNone(self.policy.decide())

    def test_the_relay_asks_only_its_own(self):
        self.leave()
        policy = selfprotect.StopPolicy(ON, shutdown=lambda: False, ask=lambda req, **k: None)
        self.assertIsNone(policy.decide())

    def test_anchors_that_cannot_be_read_open_nothing(self):
        self.leave()
        with mock.patch.object(bpflsm, "anchor_entries", lambda *a: None):
            self.assertIsNone(self.policy.decide())


class TheDnsWatchWasRefused(_Left):
    """The DNS watch cannot read what the gate left: it refuses, and the guardian, who can, knows whether that stop
    was asked for with an account's window open."""

    def setUp(self):
        super().setUp()
        self.pid = None
        unit = os.path.join(self.d, "unit")
        open(unit, "w").close()
        boot = mock.patch.object(dnsearly, "boot_id", lambda: "arranque-1")
        boot.start()
        self.addCleanup(boot.stop)
        self.watch = dnsearly.Watch(os.path.join(self.d, "watch.json"))
        for p in (mock.patch.object(dnsearly, "UNIT_PATH", unit),
                  mock.patch.object(dnsearly, "heal_failed", lambda now: None),
                  mock.patch.object(dnsearly, "store", lambda: {
                      "same_boot": True, "at": time.time() - 1, "refused": self.watch.refused,
                      "unheard": self.watch.unheard, "unheard_at": self.watch.unheard_at}),
                  mock.patch.object(selfprotect, "_main_pid", lambda unit: self.pid),
                  mock.patch.dict(dnsearly._told, {"refused": None}),
                  mock.patch.dict(dnsearly._unheard, {"n": 0, "waits": 0})):
            p.start()
            self.addCleanup(p.stop)

    def refuse(self):
        """It asks the gate as it does in its own process, where no kernel set can be read."""
        policy = selfprotect.StopPolicy(ON, shutdown=lambda: False)
        with mock.patch.object(bpflsm, "anchor_entries", lambda *a: None):
            self.assertIsNone(policy.decide())
        with contextlib.redirect_stdout(io.StringIO()):
            self.watch.refused_stop({}, unheard=policy.unheard)

    def said(self):
        return [f["detail"] for f in dnsearly.findings()]

    def back(self, k, last=None, **more):
        """The gate that comes back: its last window reaches up to its own start."""
        now = time.time()
        self.answer = {"started": now, "accounts": selfprotect._accounts_print(k.accts), "unlocked_until": 0,
                       "last_window": now if last is None else last, "window_known": True, **more}

    def test_with_the_window_open_nothing_is_said(self):
        self.leave()
        self.refuse()
        self.assertEqual(self.said(), [])
        self.sec.a.clear()                      # nor later, once that window is gone
        self.assertEqual(self.said(), [])

    def test_the_gate_that_came_back_says_until_when(self):
        k = self.leave()
        self.refuse()
        self.back(k)
        self.assertEqual(self.said(), [])

    @staticmethod
    def another_guard():
        """The guard starts again: nothing in its memory."""
        dnsearly._told.update(refused=None)
        dnsearly._unheard.update(n=0, waits=0)

    def test_the_next_guard_does_not_judge_it_again(self):
        self.leave()
        self.refuse()
        self.assertEqual(self.said(), [])
        self.another_guard()
        self.sec.a.clear()                      # the window is not known any more
        self.assertEqual(self.said(), [])
        self.refuse()                           # another one, with no window: only that one
        out = self.said()
        self.assertEqual(len(out), 1)
        self.assertIn("(1 ", out[0])
        self.another_guard()
        self.assertEqual(self.said(), [])

    def test_what_was_decided_in_another_boot_or_makes_no_sense_does_not_count(self):
        for left in ({"boot": "arranque-0", "refused": 9, "unheard": 9}, {"boot": "arranque-1", "refused": "9"},
                     {"boot": "arranque-1", "refused": True, "unheard": 9}, []):
            with self.subTest(left=left):
                dnsearly.TOLD_FILE.write(left)
                self.another_guard()
                self.leave(reason=None)
                self.refuse()
                self.assertEqual(len(self.said()), 1)

    def test_while_the_gate_is_starting_it_waits_and_then_decides(self):
        k = self.leave()
        self.refuse()
        self.sec.a.clear()
        self.pid = 77
        self.assertEqual(self.said(), [])
        self.back(k, window_known=False)
        self.assertEqual(self.said(), [])
        self.back(k, last=1.0)
        self.assertEqual(len(self.said()), 1)
        self.assertEqual(self.said(), [])

    def test_it_does_not_wait_for_ever(self):
        self.leave()
        self.refuse()
        self.sec.a.clear()
        self.pid = 77
        for _ in range(dnsearly.UNHEARD_WAITS):
            self.assertEqual(self.said(), [])
        self.assertEqual(len(self.said()), 1)

    def test_without_a_window_it_is_said(self):
        self.leave(reason=None)
        self.refuse()
        self.assertEqual(len(self.said()), 1)

    def test_after_the_window_ended_it_is_said(self):
        k = self.leave()
        self.refuse()
        self.back(k, last=self.watch.unheard_at - 1)
        self.assertEqual(len(self.said()), 1)

    def test_a_window_opened_later_does_not_cover_it(self):
        k = self.leave(reason=None)
        self.refuse()
        self.back(k, last=time.time() + 600, unlocked_until=time.time() + 600)
        self.assertEqual(len(self.said()), 1)

    def test_a_refusal_with_a_gate_that_answers_is_always_said(self):
        k = self.leave()
        self.back(k, last=1.0)
        self.refuse()
        self.assertEqual(self.watch.unheard, 0)
        self.answer = None                      # the window that the gate left does not speak for that one
        self.assertEqual(len(self.said()), 1)

    def test_only_the_ones_of_the_window_are_left_out(self):
        k = self.leave()
        self.back(k, last=1.0)
        self.refuse()
        self.answer = None
        self.refuse()
        out = self.said()
        self.assertEqual(len(out), 1)
        self.assertIn("1 ", out[0])
        self.assertNotIn("2 ", out[0])

    def test_the_count_survives_a_restart_of_the_watch(self):
        self.leave()
        self.refuse()
        again = dnsearly.Watch(self.watch.path)
        self.assertEqual(again.unheard, 1)
        self.assertAlmostEqual(again.unheard_at, self.watch.unheard_at, places=2)


class WhileItIsOpen(_Left):
    """What the guardian does in its sweeps while the gate is out with that window."""

    def setUp(self):
        super().setUp()
        self.put, self.woken = [], []
        from arx.modules import guard
        for p in (mock.patch.object(selfprotect, "_dropins_wanted", lambda: {os.path.join(self.d, "no-dropin"): "x"}),
                  mock.patch.object(selfprotect, "_put_back", lambda st: (self.put.append(1), (True, None))[1]),
                  mock.patch.object(selfprotect, "_systemd_show", lambda *a, **k: {"ActiveState": "inactive"}),
                  mock.patch.object(guard, "_wake_in", lambda why, s: self.woken.append((why, s))),
                  mock.patch.dict(selfprotect._dropin_doubt, clear=True)):
            p.start()
            self.addCleanup(p.stop)

    def over(self):
        wall, boot = time.time() + 601, selfprotect._boot_clock() + 601
        for p in (mock.patch.object(selfprotect.time, "time", lambda: wall),
                  mock.patch.object(selfprotect, "_boot_clock", lambda: boot)):
            p.start()
            self.addCleanup(p.stop)

    def test_the_dropins_wait_for_its_end_and_come_back_without_a_notice(self):
        self.leave()
        self.assertEqual(selfprotect._keep_dropin(ON, wait=False), [])
        self.assertEqual(self.put, [])
        self.over()
        self.assertEqual(selfprotect._keep_dropin(ON, wait=False), [])
        self.assertEqual(self.put, [1])

    def test_without_that_window_they_come_back_and_it_is_said(self):
        self.leave(reason=None)
        self.assertEqual([f["sev"] for f in selfprotect._keep_dropin(ON, wait=False)], ["high"])
        self.assertEqual(self.put, [1])

    def test_the_units_are_judged_once_it_is_over(self):
        seen = []

        class Judged(Exception):
            pass

        def foreign(unit, *a, **k):
            seen.append(unit)
            raise Judged

        self.leave()
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "foreign_dropins", foreign):
            self.assertEqual(selfprotect.keep_units(ON, wait=False), [])
            self.assertEqual(seen, [])
            self.over()
            with self.assertRaises(Judged):
                selfprotect.keep_units(ON, wait=False)

    def test_the_silence_of_the_gate_is_told_once_it_is_over(self):
        self.leave()
        selfprotect._gate_seen["silent_since"] = 0.0
        self.assertFalse(selfprotect._gate_silent_too_long(now=500.0))
        (why, s), = self.woken                              # y se vuelve a mirar justo al acabar
        self.assertEqual(why, "gate_silent")
        self.assertTrue(590 < s <= 601, s)
        self.over()
        with self.unit("inactive"):
            self.assertFalse(selfprotect._gate_silent_too_long(now=1101.0))     # systemd receives the order to start it
            self.assertTrue(selfprotect._gate_silent_too_long(now=1100.0 + selfprotect.GATE_AFTER_WINDOW_S + 1))

    def unit(self, state):
        return mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": state})

    def test_a_gate_that_starts_when_it_is_over_has_the_time_of_any_start(self):
        self.leave()
        selfprotect._gate_seen["silent_since"] = 0.0
        self.assertFalse(selfprotect._gate_silent_too_long(now=500.0))
        self.over()
        with self.unit("activating"):
            for t in (1101.0, 1130.0, 1090.0 + selfprotect.GATE_STARTING_GRACE_S):
                self.assertFalse(selfprotect._gate_silent_too_long(now=t), t)
            self.assertTrue(selfprotect._gate_silent_too_long(now=1101.0 + selfprotect.GATE_STARTING_GRACE_S))

    def test_a_window_closed_early_counts_from_then(self):
        self.leave()
        selfprotect._gate_seen["silent_since"] = 0.0
        self.assertFalse(selfprotect._gate_silent_too_long(now=200.0))
        self.over()
        with self.unit("inactive"):
            self.assertFalse(selfprotect._gate_silent_too_long(now=300.0))
            self.assertTrue(selfprotect._gate_silent_too_long(now=301.0 + selfprotect.GATE_AFTER_WINDOW_S))

    def test_a_gate_that_went_without_a_window_is_told_as_always(self):
        self.leave(reason=None)
        selfprotect._gate_seen["silent_since"] = 0.0
        self.assertTrue(selfprotect._gate_silent_too_long(now=500.0))

    def test_the_holding_of_opens_is_told_missing_once_it_is_over(self):
        from arx import config
        from arx.modules import filewatch
        self.leave()
        (pathlib.Path(config.state_dir()) / "self.json").write_text('{"%s": "x"}' % gate.UNIT_PATH, encoding="utf-8")
        with mock.patch.object(filewatch, "gate_word", lambda: None), \
                mock.patch.dict(gate._quiet, {"since": time.monotonic() - 500, "ran": True}):
            self.assertEqual(gate.health_findings(), [])
            self.over()
            self.assertEqual([f["kind"] for f in gate.health_findings()], ["sensor_loss"])


class WithoutASetInTheKernel(_Left):
    def setUp(self):
        super().setUp()
        self.sets = []

    def saw(self, left, **over):
        st = {"started": 5.0, "accounts": "a" * 16, "unlocked_until": time.time() + left if left else 0, **over}
        selfprotect._gate_seen.update(started=5.0, accounts="a" * 16)
        with mock.patch.object(selfprotect, "_save_seen", lambda: None):
            selfprotect.gate_restart_findings(st)

    def test_the_window_the_guardian_saw_open_counts(self):
        self.assertIsNone(self.policy.decide())
        self.saw(300)
        self.assertEqual(self.policy.decide(), "unlocked")
        boot = selfprotect._boot_clock() + 301
        with mock.patch.object(selfprotect, "_boot_clock", lambda: boot):
            self.assertIsNone(self.policy.decide())

    def test_until_it_sees_it_closed(self):
        self.saw(300)
        self.saw(0)
        self.assertIsNone(self.policy.decide())

    def test_not_with_a_set_that_says_nothing(self):
        self.saw(300)
        self.sets = [SET]
        self.assertIsNone(self.policy.decide())

    def test_it_looks_when_the_window_opens_and_closes(self):
        for action in (b'"action": "self_unlock"', b'"action": "self_lock"'):
            self.assertIn(action, gate.ACCOUNT_ACTIONS)


if __name__ == "__main__":
    unittest.main()

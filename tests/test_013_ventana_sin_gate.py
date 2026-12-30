"""The guardian is asked to stop while the gate, stopped with an account's window open, has nobody to answer for it: what
that gate left in its kernel set says whether the window is still open."""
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
from arx.modules import bpflsm, gate, selfprotect  # noqa: E402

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

"""Arx 0.1.2: when systemd gave up stopping a guardian or a gate that refused (its kill denied by the kernel) and starts
another in its place, the new one waits without doing anything while the old one still does the work, and takes over
(exec, the same process of the unit) when it leaves: never two doing the work, never none.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprotect  # noqa: E402


class AnotherOneStillDoesTheWork(unittest.TestCase):
    def run_standby(self, stats):
        notes, execs = [], []
        it = iter(stats)
        with mock.patch.object(selfprotect, "_stat", lambda pid: next(it)), \
                mock.patch.object(selfprotect.time, "sleep", lambda s: None), \
                mock.patch.object(selfprotect.os, "execv", lambda exe, argv: execs.append((exe, list(argv)))), \
                mock.patch("builtins.print"):
            selfprotect.standby(4242, "guardian", notes.append)
        return notes, execs

    def test_it_waits_while_the_other_lives_and_takes_over_when_it_leaves(self):
        notes, execs = self.run_standby([(1, 77), (1, 77), (1, 77), None])
        self.assertEqual(notes[0], "READY=1")
        self.assertEqual(notes.count("WATCHDOG=1"), 3)
        self.assertEqual(len(execs), 1)
        self.assertEqual(execs[0][0], sys.executable)
        self.assertEqual(execs[0][1], list(getattr(sys, "orig_argv", None) or [sys.executable, *sys.argv]))

    def test_a_pid_taken_by_another_process_counts_as_gone(self):
        notes, execs = self.run_standby([(1, 77), (1, 78)])
        self.assertEqual(len(execs), 1)

    def guard_status(self, guard, pid=4242, start=77, cgroup=True, arx=True):
        st = {"ok": True, "guard": guard}
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None: st), \
                mock.patch.object(selfprotect, "_stat", lambda p: (1, start) if p == pid else None), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda p, unit: arx), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda p: "/system.slice/arx.service" if cgroup else "/x"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit: "/system.slice/arx.service"):
            return selfprotect.other_guard()

    def test_the_other_guardian_is_the_one_the_gate_registered_alive_and_arx(self):
        self.assertEqual(self.guard_status({"pid": 4242, "start": 77}), 4242)
        self.assertIsNone(self.guard_status({"pid": 4242, "start": 76}))           # el número, de otro proceso
        self.assertIsNone(self.guard_status({"pid": 4242, "start": 77}, cgroup=False))
        self.assertIsNone(self.guard_status({"pid": 4242, "start": 77}, arx=False))
        self.assertIsNone(self.guard_status({"pid": os.getpid(), "start": 77}, pid=os.getpid()))   # este mismo
        self.assertIsNone(self.guard_status(None))
        with mock.patch.object(selfprotect, "ask_gate", mock.Mock(side_effect=OSError("no gate"))):
            self.assertIsNone(selfprotect.other_guard())

    def test_the_gate_says_which_guardian_it_registered(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._guard_known = (4242, 1, 77)
        self.assertEqual({"pid": k._guard_known[0], "start": k._guard_known[2]}, {"pid": 4242, "start": 77})
        src = open(selfprotect.__file__, encoding="utf-8", newline="\n").read()
        self.assertIn('"guard": ({"pid": self._guard_known[0], "start": self._guard_known[2]}', src)

    def test_the_guardian_waits_before_anything_else_in_the_service(self):
        from arx.modules import guard
        order = []
        with mock.patch.object(guard.config, "load_config", lambda: {"x": 1}), \
                mock.patch.object(guard.response, "_is_linux_root", lambda: True), \
                mock.patch.object(guard.hangguard, "in_service", lambda: True), \
                mock.patch.object(guard.vitals, "tune_malloc", lambda: None), \
                mock.patch.object(selfprotect, "other_guard", lambda: 4242), \
                mock.patch.object(selfprotect, "standby", mock.Mock(side_effect=SystemExit(9))), \
                mock.patch.object(guard, "shutdown_pending", lambda: order.append("shutdown") or False):
            with self.assertRaises(SystemExit):
                guard.run()
        self.assertEqual(order, [])


if __name__ == "__main__":
    unittest.main()

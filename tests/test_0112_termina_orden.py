"""0.1.2 · un proceso principal que está terminando ya no tiene programa ni orden: no se dice que systemd nombre a otro.
Corre con:  python3 scripts/run_tests.py
"""
import os
import sys

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import selfprotect  # noqa: E402
from test_0112_lanzamiento_ancla import UNIT, _Launch  # noqa: E402

PID = 1113


def _raises(err):
    def call(*_a, **_k):
        raise err
    return call


class TheEndOfTheMainProcess(_Launch):
    def ask(self, exe, tasks, ident=("", []), at=(0.0,)):
        """Lo que se anota de un principal que ya no parece Arx, con lo que /proc dice de él."""
        self.procs[PID] = (1, 100, *ident)
        self.main[UNIT] = PID
        with mock.patch.object(selfprotect, "_refused", {}) as refused, \
                mock.patch.object(selfprotect, "_systemd_newborn", lambda pid: False), \
                mock.patch.object(selfprotect, "_candidates", lambda unit, times: []), \
                mock.patch.object(selfprotect.os, "readlink", exe), \
                mock.patch.object(selfprotect.os, "listdir", tasks):
            for s in at:
                self.assertIsNone(selfprotect._main_pid(UNIT, now=5000.0 + s))
            return refused.get(UNIT) or {}

    def test_one_that_let_its_memory_go_is_not_said(self):
        self.assertEqual(self.ask(_raises(FileNotFoundError()), lambda p: [str(PID)]), {})

    def test_nor_one_that_ended_while_looking(self):
        self.assertEqual(self.ask(_raises(FileNotFoundError()), _raises(FileNotFoundError())), {})

    def test_with_other_threads_still_leaving_it_is_not_said(self):
        self.assertEqual(self.ask(_raises(FileNotFoundError()), lambda p: [str(PID), "1114"], at=(0.0, 2.0, 4.0)), {})

    def test_with_other_threads_that_stay_it_is_said(self):
        self.assertIn(PID, self.ask(_raises(FileNotFoundError()), lambda p: [str(PID), "1114"],
                                    at=(0.0, 2.0, selfprotect.LEAVING_S + 0.1)))

    def test_the_time_of_another_process_does_not_count(self):
        selfprotect._leaving_since[UNIT] = ((PID, 99), 0.0)
        self.assertEqual(self.ask(_raises(FileNotFoundError()), lambda p: [str(PID), "1114"]), {})

    def test_one_that_runs_something_else_is_said(self):
        got = self.ask(lambda p: "/usr/bin/sleep", lambda p: [str(PID)], ("/usr/bin/sleep", ["sleep", "9"]))
        self.assertEqual(got[PID], "command: sleep 9")

    def test_what_cannot_be_read_is_said(self):
        self.assertIn(PID, self.ask(_raises(PermissionError()), lambda p: [str(PID)]))

    def test_what_cannot_be_counted_is_said(self):
        self.assertIn(PID, self.ask(_raises(FileNotFoundError()), _raises(PermissionError())))


if __name__ == "__main__":
    unittest.main()

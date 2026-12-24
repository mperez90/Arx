"""0.1.2 · gateexit: cómo acabó el gate anterior, según el diario de systemd, y el aviso si fue por una señal.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import gateexit, selfprotect  # noqa: E402

T = 1_000_000.0             # el gate anterior arrancó en T; el de ahora, en T + 100


def exited(at, code="killed", status="9"):
    return {"__REALTIME_TIMESTAMP": str(int(at * 1e6)), "MESSAGE_ID": gateexit.EXITED, "EXIT_CODE": code, "EXIT_STATUS": status}


def failed(at, result):
    return {"__REALTIME_TIMESTAMP": str(int(at * 1e6)), "MESSAGE_ID": gateexit.FAILED, "UNIT_RESULT": result}


class Journal(unittest.TestCase):
    def setUp(self):
        gateexit._tries.clear()
        self.addCleanup(gateexit._tries.clear)
        self.lines, self.argv = [], None

        def run(argv, **kw):
            self.argv = argv
            if isinstance(self.lines, Exception):
                raise self.lines
            return types.SimpleNamespace(stdout="\n".join(x if isinstance(x, str) else json.dumps(x) for x in self.lines))
        for p in (mock.patch.object(runcmd, "run", run), mock.patch.object(runcmd, "tool", lambda n: "/usr/bin/" + n)):
            p.start()
            self.addCleanup(p.stop)

    def last(self):
        return gateexit.last_exit(T, T + 100)

    def test_only_what_systemd_wrote_about_the_gate(self):
        self.last()
        for word in ("_PID=1", "UNIT=arx-gate.service", f"--since=@{int(T)}"):
            self.assertIn(word, self.argv)

    def test_the_last_one_between_the_two_gates(self):
        self.lines = [exited(T - 50, status="6"), "basura", "[]", exited(T + 10, "exited", "0"), exited(T + 90),
                      failed(T + 90, "signal"), exited(T + 300, status="15")]
        self.assertEqual(self.last(), {"code": "killed", "status": 9, "result": "signal"})
        self.lines = [failed(T + 1, "signal"), exited(T + 5, status="x"), {"MESSAGE_ID": gateexit.EXITED}]
        self.assertIsNone(self.last())
        self.lines = [exited(T - 1.5), exited(T + 101.5, status="11")]        # los relojes no se leen a la vez
        self.assertEqual(self.last()["status"], 11)

    def test_without_a_journal(self):
        self.lines = OSError("no")
        self.assertIsNone(self.last())
        self.lines = [exited(T + 1)]
        with mock.patch.object(runcmd, "tool", lambda n: None):
            self.assertIsNone(self.last())

    def test_what_is_told(self):
        for code, status, result, name in (("killed", 9, "signal", "SIGKILL"), ("dumped", 11, "core-dump", "SIGSEGV"),
                                           ("killed", 29, None, "SIGIO"), ("killed", 99, "signal", "99")):
            self.lines = [exited(T + 90, code, str(status))] + ([failed(T + 90, result)] if result else [])
            f = gateexit.finding(T + 100, T)
            self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "crit"))
            self.assertIn(f"la señal {name}" if status != 29 else "la señal SIG", f["detail"])
        for code, status, result in (("exited", 1, "exit-code"), ("killed", 6, "watchdog"), ("dumped", 6, "watchdog"),
                                     ("killed", 9, "oom-kill"), ("killed", 9, "timeout")):
            self.lines = [exited(T + 90, code, str(status)), failed(T + 90, result)]
            self.assertIsNone(gateexit.finding(T + 100, T), result)

    def test_who_tried_before(self):
        self.lines = [exited(T + 90)]
        with mock.patch.object(gateexit.time, "time", lambda: T + 200):
            self.assertNotIn("impidió", gateexit.finding(T + 100, T)["detail"])
            for at, pid in ((T + 95, 7), (T + 95, 7), (T + 90, 8), (T - 701, 9)):
                gateexit.note({"at": at, "sender": pid, "comm": "sh", "exe": "/bin/sh"})
            gateexit.note({"at": T + 95, "sender": 0})
            detail = gateexit.finding(T + 100, T)["detail"]
        self.assertIn("sh (pid 7, /bin/sh); sh (pid 8, /bin/sh)", detail)
        self.assertNotIn("pid 9", detail)
        self.assertNotIn("pid 0", detail)

    def test_the_guardians_alert(self):
        with mock.patch.dict(selfprotect._gate_seen, {"started": T, "accounts": "a", "tainted": False, "down": False},
                             clear=True), mock.patch.object(selfprotect, "_save_seen", lambda: None), \
                mock.patch.object(selfprotect, "_tell_distrust", lambda st: None):
            self.lines = [exited(T + 90)]
            got = selfprotect.gate_restart_findings({"started": T + 100, "accounts": "a"})
            self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("crit", f"self_tamper|gate_signal|{T + 100}")])
            self.lines = []
            got = selfprotect.gate_restart_findings({"started": T + 200, "accounts": "a"})
            self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("high", f"self_tamper|gate_restart|{T + 200}")])

    def test_what_the_kernel_stopped_is_kept(self):
        base = {"action": "self_denied", "at": T, "comm": "sh", "exe": None, "uid": 0, "n": 1}
        selfprotect.findings([{**base, "sender": 7, "sig": 9, "target": 5}, {**base, "sender": 8, "sig": 242, "target": 1 << 32},
                              {**base, "sender": 9, "sig": 237, "target": 3, "noted": True}])
        self.assertEqual([t[2] for t in gateexit._tries], [7, 8])


if __name__ == "__main__":
    unittest.main()

"""P0-2 (plan definitivo de 0.1.0): la historia de un ataque empieza sin esperar al barrido. Un acceso aceptado por sshd,
un sudo/su fallido y lo que una sesión ejecuta desde un sitio escribible (el dropper del señuelo en /var/tmp) despiertan
al guardián en el acto; la fuerza bruta contra sshd no (en un servidor expuesto no para)."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, sensors  # noqa: E402


class LoginWake(unittest.TestCase):
    def test_what_wakes_and_what_does_not(self):
        wakes = [
            '{"_COMM":"sshd","MESSAGE":"Accepted password for test from 77.239.124.217 port 5 ssh2"}',
            '{"_COMM":"sudo","MESSAGE":"bob : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/sh"}',
            '{ "_COMM" : "su", "MESSAGE" : "pam_unix(su:auth): authentication failure; logname=bob" }',
        ]
        quiet = [
            '{"_COMM":"sshd","MESSAGE":"Failed password for root from 1.2.3.4 port 5 ssh2"}',
            '{"_COMM":"sshd","MESSAGE":"pam_unix(sshd:auth): authentication failure; logname= uid=0"}',
            '{"_COMM":"sshd","MESSAGE":"Invalid user admin from 1.2.3.4 port 5"}',
        ]
        for line in wakes:
            self.assertTrue(sensors._wakes(line), line)
        for line in quiet:
            self.assertFalse(sensors._wakes(line), line)

    def test_the_follower_wakes_the_guard(self):
        got = []
        sensors.set_follow_wake(got.append)
        self.addCleanup(sensors.set_follow_wake, None)

        class P:
            stdout = iter(['{"_COMM":"sshd","MESSAGE":"Accepted password for test from 1.2.3.4 port 5 ssh2"}\n'])
        lock = mock.MagicMock()
        with mock.patch.dict(sensors._follow, {"lock": lock, "lines": [], "lost": 0}):
            sensors._follow_reader(P())
        self.assertEqual(got, ["login"])


class SessionExec(unittest.TestCase):
    def gate(self):
        g = gate.Gate.__new__(gate.Gate)
        g.queue, g.counts, g.session_seen = [], __import__("collections").Counter(), {}
        g.written = mock.MagicMock()
        return g

    def test_a_session_running_from_var_tmp_is_noted_once_per_window(self):
        g = self.gate()
        w = {"kind": "session", "cgroup": "user.slice/user-1001.slice/session-3.scope"}
        g._session_exec("/var/tmp/.update-logs/Update", 44232, w, 100.0)
        g._session_exec("/var/tmp/.update-logs/Update", 44233, w, 110.0)       # dentro de la ventana: no
        g._session_exec("/var/tmp/.update-logs/Update", 44234, w, 140.0)       # pasada: sí
        self.assertEqual([e["pid"] for e in g.queue], [44232, 44234])
        self.assertEqual(g.queue[0]["action"], "session_exec")
        self.assertEqual(gate.findings(list(g.queue)), [])                    # no es un hallazgo: solo despierta

    def test_the_guard_wakes_on_what_the_gate_writes(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        if not sys.platform.startswith("linux"):
            self.skipTest("inotify")
        got = []
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}):
            self.assertTrue(gate.wake_watch_start(got.append))
            self.addCleanup(gate._wake_state.update, {"mode": "off"})
            gate._append_events([{"at": 1, "action": "would_deny", "path": "/tmp/x"}])
            time.sleep(1.5)
            self.assertEqual(got, [])                                          # lo de observar no despierta
            gate._append_events([{"at": 2, "action": "session_exec", "path": "/var/tmp/.x/a"}])
            for _ in range(30):
                if got:
                    break
                time.sleep(0.1)
        self.assertEqual(got, ["gate"])
        self.assertIn('"action": "session_exec"', json.dumps({"action": "session_exec"}))

    def test_the_guard_notes_the_accounts_when_it_starts_looking_and_when_they_change(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        if not sys.platform.startswith("linux"):
            self.skipTest("inotify")
        from arx.modules import selfprotect
        woken, noted = [], []

        def until(n):
            for _ in range(100):
                if len(noted) >= n:
                    break
                time.sleep(0.1)
            return len(noted)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}), \
                mock.patch.object(selfprotect, "follow_accounts", lambda: noted.append(1)):
            self.assertTrue(gate.wake_watch_start(woken.append))
            self.addCleanup(gate._wake_state.update, {"mode": "off"})
            self.assertGreaterEqual(until(1), 1)
            noted[1:] = []
            gate._append_events([{"at": 1, "action": "self_account_activated", "account": "luis"}])
            self.assertGreaterEqual(until(2), 2)     # el aviso de inotify puede llegar partido en dos
        self.assertEqual(woken, [], "un cambio de cuentas no adelanta el barrido")


if __name__ == "__main__":
    unittest.main()

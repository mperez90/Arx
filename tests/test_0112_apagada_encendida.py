"""0.1.2 · `arx protect on` con el guardián parado: se arranca antes de reiniciar el gate. Y el motivo de un drop-in que
no se pudo escribir.
Corre con:  python3 scripts/run_tests.py
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprotect  # noqa: E402

GUARD, GATE = 501, 502


class TheGateIsOnlyRestartedWithTheGuardianRunning(unittest.TestCase):
    def turn_on(self, guard=None, gate=GATE, starts=True, stays=True):
        """`arx protect on` con el guardián parado o en marcha: (lo que hizo, en orden, el código de salida, lo dicho)."""
        done, out, up = [], [], {"arx.service": guard, "arx-gate.service": gate}

        def run(argv, **k):
            done.append(" ".join(argv[1:]))
            if argv[1:] == ["start", "arx.service"] and starts:
                up["arx.service"] = GUARD
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        quiet = {n: (lambda *a, **k: True) for n in ("_put_dropins", "write_dropin", "_wait_gate_set")}
        with mock.patch.multiple(selfprotect, **quiet), \
                mock.patch.object(selfprotect, "_wait_guard_registered", lambda *a, **k: done.append("wait") or stays), \
                mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: None), \
                mock.patch.object(selfprotect, "_systemd_main", up.get), \
                mock.patch.object(selfprotect.runcmd, "run", run), \
                mock.patch.object(selfprotect, "stop_refused", lambda units=None: (True, [])), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: None), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: {}, create=True), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(selfprotect.config, "save_config", lambda *a, **k: None), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            rc = selfprotect.run(mock.Mock(protect_cmd="on", minutes=5))
        return done, rc, out[-1]

    def test_a_stopped_guardian_is_started_first(self):
        done, rc, last = self.turn_on()
        self.assertEqual(done, ["try-restart arx.service", "reset-failed arx.service", "start arx.service", "wait",
                                "try-restart arx-gate.service"])
        self.assertEqual((rc, last[0]), (0, "✓"))

    def test_if_it_does_not_start_the_gate_is_left_running(self):
        done, rc, last = self.turn_on(starts=False)
        self.assertNotIn("try-restart arx-gate.service", done)
        self.assertEqual((rc, last[0]), (1, "⚠"))
        self.assertIn("arx protect off", last)

    def test_if_it_starts_and_the_gate_never_registers_it_neither(self):
        done, rc, last = self.turn_on(stays=False)
        self.assertEqual((done[-1], rc, last[0]), ("wait", 1, "⚠"))
        self.assertNotIn("try-restart arx-gate.service", done)

    def test_systemd_not_answering_is_not_a_guardian_running(self):
        def run(argv, **k):
            raise selfprotect.subprocess.TimeoutExpired(argv, 120)
        with mock.patch.object(selfprotect, "_systemd_main", {"arx-gate.service": GATE}.get), \
                mock.patch.object(selfprotect.runcmd, "run", run):
            self.assertFalse(selfprotect._guard_runs())

    def test_with_it_running_or_without_a_gate_nothing_is_started(self):
        for kw in ({"guard": GUARD}, {"gate": None}):
            done, rc, _last = self.turn_on(**kw)
            self.assertEqual((done, rc), (["try-restart arx.service", "wait", "try-restart arx-gate.service"], 0), kw)


class WhatCouldNotBeWrittenIsSaidWithItsReason(unittest.TestCase):
    def test_the_file_and_systemd(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        path = os.path.join(d, "arx.service.d", "50.conf")
        ran = []

        def run(rc, err=b""):
            return lambda argv, **k: ran.append(argv) or SimpleNamespace(returncode=rc, stdout=b"", stderr=err)
        with mock.patch.object(selfprotect, "_dropins_wanted", lambda: {path: "[Unit]\n"}):
            with mock.patch("arx.modules.safepath.put", side_effect=OSError(28, "sin sitio")):
                self.assertFalse(selfprotect.write_dropin())
            self.assertIn(path, selfprotect.dropin_why())
            self.assertIn("sin sitio", selfprotect.dropin_why())
            self.assertEqual(ran, [])
            with mock.patch.object(selfprotect.runcmd, "run", run(1, b"Failed to reload\n")):
                self.assertFalse(selfprotect.write_dropin())
            self.assertIn("rc 1 Failed to reload", selfprotect.dropin_why())
            with mock.patch.object(selfprotect.runcmd, "run", run(0)):
                self.assertTrue(selfprotect.write_dropin())
        self.assertEqual(selfprotect.dropin_why(), "?")
        self.assertEqual(open(path, encoding="utf-8").read(), "[Unit]\n")

    def test_one_that_cannot_be_written_does_not_leave_out_the_others(self):
        """Los demás se escriben y systemd relee: el del gate vale aunque el del guardián no se pudiera escribir."""
        from arx.modules import safepath
        put, reloads = [], []

        def write(path, data, mode):
            if path == "/u/a":
                raise PermissionError(1, "Operation not permitted")
            put.append(path)
        with mock.patch.object(selfprotect, "_dropins_wanted", lambda: {"/u/a": "1", "/u/b": "2"}), \
                mock.patch.object(safepath, "unit_folder", lambda d: None), mock.patch.object(safepath, "put", write), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: reloads.append(1) or True):
            self.assertFalse(selfprotect.write_dropin())
            self.assertIn("/u/a", selfprotect.dropin_why())
        self.assertEqual((put, reloads), (["/u/b"], [1]))


if __name__ == "__main__":
    unittest.main()

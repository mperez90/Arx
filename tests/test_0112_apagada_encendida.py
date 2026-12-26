"""0.1.2 · `arx protect on` después de `arx protect off`, sin reiniciar entre medias: el guardián y el gate que ya
arrancaron con la autoprotección siguen en marcha y la vuelven a cumplir; solo se reinicia el que arrancó sin ella.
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
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_totp_gate import _Held  # noqa: E402

GUARD, GATE = 501, 502
ON = {"protect": {"enabled": True}}


def said(guard=None, gate=None, **more):
    return {"started": 1.0, "accounts": "a", "off_vouched": True,
            "stays": {"arx.service": guard, "arx-gate.service": gate}, **more}


class OnlyWhatStartedWithoutItIsRestarted(unittest.TestCase):
    def turn_on(self, status, cfg=None, trusted=True):
        units, asked = [], []

        def ask(req, timeout=None, **k):
            asked.append(req["op"])
            return status
        quiet = {n: (lambda *a, **k: True) for n in ("_put_dropins", "write_dropin", "_wait_gate_set",
                                                     "_wait_guard_registered")}
        with mock.patch.multiple(selfprotect, **quiet), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect, "gate_trusted", lambda st: trusted), \
                mock.patch.object(selfprotect, "_systemd_main",
                                  lambda u: {"arx.service": GUARD, "arx-gate.service": GATE}[u]), \
                mock.patch.object(selfprotect, "_restart_for_on", units.append), \
                mock.patch.object(selfprotect, "stop_refused", lambda units=None: (True, [])), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: None), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: dict(cfg or {}), create=True), \
                mock.patch.object(selfprotect.config, "load_config", lambda: dict(cfg or {})), \
                mock.patch.object(selfprotect.config, "save_config", lambda *a, **k: asked.append("save")), \
                mock.patch("builtins.print"):
            self.assertEqual(selfprotect.run(mock.Mock(protect_cmd="on", minutes=5)), 0)
        self.asked = asked
        return units

    def test_both_started_with_it_none_is_restarted(self):
        self.assertEqual(self.turn_on(said([GUARD, True], [GATE, True])), [])
        self.assertEqual(self.asked[:2], ["status", "save"], "se pregunta antes de ponerla")

    def test_the_one_that_started_without_it_is(self):
        self.assertEqual(self.turn_on(said([GUARD, False], [GATE, True])), ["arx.service"])
        self.assertEqual(self.turn_on(said([GUARD, True], [GATE, False])), ["arx-gate.service"])

    def test_what_is_not_known_is_restarted(self):
        both = ["arx.service", "arx-gate.service"]
        for st in (None, {}, said(), {"stays": "x"}, said([GUARD + 9, True], [GATE + 9, True]),
                   said([GUARD, 1], [GATE, "yes"]), said([True], [])):
            self.assertEqual(self.turn_on(st), both, st)
        self.assertEqual(self.turn_on(said([GUARD, True], [GATE, True]), trusted=False), both)

    def test_already_on_nothing_is_asked_nor_restarted(self):
        self.assertEqual(self.turn_on(said(), cfg=ON), [])
        self.assertEqual(self.asked, ["save"])


class TheGateIsOnlyRestartedWithTheGuardianRunning(unittest.TestCase):
    def turn_on(self, guard=None, gate=GATE, starts=True):
        """`arx protect on` con el guardián parado o en marcha: (lo que hizo, en orden, el código de salida, lo dicho)."""
        done, out, up = [], [], {"arx.service": guard, "arx-gate.service": gate}

        def run(argv, **k):
            done.append(" ".join(argv[1:]))
            if argv[1:] == ["start", "arx.service"] and starts:
                up["arx.service"] = GUARD
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        quiet = {n: (lambda *a, **k: True) for n in ("_put_dropins", "write_dropin", "_wait_gate_set")}
        with mock.patch.multiple(selfprotect, **quiet), \
                mock.patch.object(selfprotect, "_wait_guard_registered", lambda *a, **k: done.append("wait")), \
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

    def test_with_it_running_or_without_a_gate_nothing_is_started(self):
        for kw in ({"guard": GUARD}, {"gate": None}):
            done, rc, _last = self.turn_on(**kw)
            self.assertEqual((done, rc), (["try-restart arx.service", "wait", "try-restart arx-gate.service"], 0), kw)


class EachOneSaysHowItStarted(_Held):
    def test_the_policy_of_the_process_says_it(self):
        for cfg, want in ((ON, True), ({}, False)):
            with mock.patch.object(selfprotect, "_POLICIES", [selfprotect.StopPolicy(cfg)]):
                self.assertIs(selfprotect.stays_put(), want)
        with mock.patch.object(selfprotect, "_POLICIES", []):
            self.assertIs(selfprotect.stays_put(), False)

    def test_the_guardian_tells_the_gate(self):
        sent = []
        with mock.patch.object(selfprotect, "_POLICIES", [selfprotect.StopPolicy(ON)]), \
                mock.patch.dict(selfprotect._relay_seen, {"marks": None, "since": 0.0, "asked": 0.0}), \
                mock.patch.object(selfprotect, "_refresh_seen", lambda st: None), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: sent.append(req) or {"started": 1.0}):
            selfprotect._secrets_relay_once()
        self.assertEqual(sent, [{"op": "secrets_state", "stays": True}])

    def test_the_gate_only_takes_it_from_the_guardian(self):
        self.start()
        for who, want in ((False, None), (True, [4242, True])):
            with mock.patch.object(selfprotect, "is_service", lambda pid, w=who: w):
                self.ask({"op": "secrets_state", "stays": True})
            self.assertEqual(self.ask({"op": "status"})["stays"]["arx.service"], want)
        self.assertEqual(self.ask({"op": "status"})["stays"]["arx-gate.service"], [os.getpid(), False])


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


if __name__ == "__main__":
    unittest.main()

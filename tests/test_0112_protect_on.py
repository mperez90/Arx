"""0.1.2 · `arx protect on` dice lo que es verdad: con la protección ya puesta en el núcleo, ✓; si lo que falta es que
el gate tome los secretos de los códigos (para abrir una ventana con una cuenta), eso va en una línea aparte, con el
tiempo que lleva, y no es un fallo. El gate que arranca esperando esos secretos lo dice al momento: el guardián
despierta con ello y se los pasa sin esperar a su barrido.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts  # noqa: E402
from arx.modules import bpflsm, gate, selfprotect  # noqa: E402

# la secuencia grabada en cf4-d13 (g-a-p): el gate se va, vuelve con la protección en el núcleo y espera los secretos
RESTARTING = {}
IN_KERNEL_WAITING = {"loaded": True, "why": None, "why_code": None, "totp_wait": True, "totp_wait_why": "kernel",
                     "accounts": "965073c8ce60e181"}
READY = {**IN_KERNEL_WAITING, "totp_wait": False, "totp_wait_why": None}


class _Replay(unittest.TestCase):
    def run_in_force(self, states, timeout=0.3, guard=True):
        seq = list(states)

        def ask(req, timeout=None, **k):
            return seq.pop(0) if len(seq) > 1 else seq[0]
        with mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect, "guard_running", lambda: guard), \
                mock.patch.object(bpflsm, "available", lambda: (True, "")), \
                mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "gate_fix", lambda: "sudo systemctl start arx-gate"), \
                mock.patch("builtins.print"):
            return selfprotect._protect_in_force(timeout=timeout, sleep=lambda s: None)


class Replay(_Replay):
    def test_in_the_kernel_and_still_taking_the_secrets_is_not_a_failure(self):
        got = self.run_in_force([RESTARTING, IN_KERNEL_WAITING])
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("kernel", got)
        self.assertNotIn("⚠", got)

    def test_once_the_secrets_are_there_nothing_is_said(self):
        self.assertIsNone(self.run_in_force([RESTARTING, IN_KERNEL_WAITING, READY]))

    def test_not_in_the_kernel_is_still_a_failure(self):
        got = self.run_in_force([RESTARTING, {**IN_KERNEL_WAITING, "loaded": False, "why": "x", "why_code": "error"}])
        self.assertNotIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("⚠", got)

    def test_the_command_says_done_and_the_window_apart(self):
        out = []
        with mock.patch.object(selfprotect, "_protect_in_force",
                               lambda *a, **k: selfprotect.InForceButNoWindowYet("  ventana: aún no (kernel, 61 s)")), \
                mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: {}, create=True), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(selfprotect.config, "write_json", lambda *a, **k: None), \
                mock.patch.object(selfprotect.config, "save_config", lambda *a, **k: None), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            rc = selfprotect.run(mock.Mock(protect_cmd="on", minutes=5))
        self.assertEqual(rc, 0)
        self.assertTrue(any(line.startswith("✓") for line in out), out)
        self.assertEqual(out[-1], "  ventana: aún no (kernel, 61 s)")


class WhatIsMissingIsSaidForWhatItIs(_Replay):
    def test_the_gate_without_the_accounts_is_not_said_as_the_secrets(self):
        got = self.run_in_force([RESTARTING, {**READY, "accounts": None}])
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("no tiene las cuentas", got)
        self.assertNotIn("secretos", got)

    def test_the_secrets_are_said_as_the_secrets(self):
        got = self.run_in_force([RESTARTING, IN_KERNEL_WAITING])
        self.assertIn("secretos", got)


class WithoutTheGuardian(_Replay):
    def test_it_says_that_the_guard_is_not_running(self):
        got = self.run_in_force([RESTARTING, IN_KERNEL_WAITING], guard=False)
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("arx service install", got)

    def test_status_and_doctor_say_it_too(self):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "guard_running", return_value=False), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, **k: {**IN_KERNEL_WAITING,
                                                                                         "secrets": "waiting"}):
            got = doctor.check_gate_secrets({})
        self.assertEqual(got["status"] if "status" in got else got.get("level"), doctor.FAIL)
        self.assertIn("arx service install", str(got))


class TheGuardianIsWokenAtOnce(unittest.TestCase):
    def test_waiting_for_the_secrets_wakes_the_guardian(self):
        self.assertIn(b'"action": "secrets_wait"', gate.WAKE_ACTIONS)


if __name__ == "__main__":
    unittest.main()

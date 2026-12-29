"""0.1.3 · una orden de la terminal espera a un gate que está arrancando, y si se reinicia mientras se teclea el segundo
factor, se lo vuelve a dar. A uno parado, roto o que no contesta no se le espera.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from _cuentas_fake import KEY, _Gate, code_at  # noqa: E402

START_S = 9.0


class _Unit(_Gate):
    """El gate de la prueba, con su unidad de systemd y un reloj que solo avanza cuando la orden espera."""

    def setUp(self):
        super().setUp()
        self.start()
        self.assertTrue(accounts.gate_rules())
        self.clock, self.back_at, self.active, self.main = 1000.0, None, "active", 100
        self.slept, self.asked = [], []
        self.err = io.StringIO()
        real = accounts._ask_gate

        def ask(req, timeout=20.0):
            self.asked.append(req.get("op"))
            return real(req, timeout)

        def show(unit, props):
            return {"LoadState": "loaded", "ActiveState": self.active, "MainPID": str(self.main)}

        def sleep(s):
            self.slept.append(s)
            self.clock += s
            if self.back_at is not None and self.clock >= self.back_at:
                self.comes_back()
        for p in (mock.patch.object(accounts, "ANNOUNCE_WAIT_S", 60.0), mock.patch.object(accounts, "_sleep", sleep),
                  mock.patch.object(accounts, "GATE_SILENT_RETRY_S", ()), mock.patch.object(accounts, "_ask_gate", ask),
                  mock.patch.object(accounts.time, "monotonic", lambda: self.clock),
                  mock.patch("arx.modules.selfprotect._systemd_show", show), contextlib.redirect_stderr(self.err)):
            p.__enter__()
            self.addCleanup(p.__exit__, None, None, None)

    def goes_down(self, active="activating", back=START_S):
        self.k, self.active, self.main = None, active, 0
        self.back_at = None if back is None else self.clock + back

    def comes_back(self):
        self.back_at, self.active, self.main = None, "active", 200
        self.start()

    def order(self, on_code=None, code=None):
        """La orden de la terminal; cuenta cuántas veces se le pide el código."""
        self.prompts = 0

        def ask(prompt):
            if "código" not in prompt.lower():
                return "mperez"
            self.prompts += 1
            if on_code is not None:
                on_code(self.prompts)
            self.now += 30
            return code or code_at(self.secrets["mperez"], self.now)
        with contextlib.redirect_stdout(self.out):
            return accounts.authorize("decide", "unblock 203.0.113.9", ask=ask, ask_secret=lambda _p: KEY)


class AnOrderWaitsForAGateThatStarts(_Unit):
    def test_it_waits_before_asking_anything(self):
        self.goes_down()
        self.assertEqual(self.order(on_code=lambda _n: self.assertIsNotNone(self.k)), "mperez")
        self.assertEqual(self.prompts, 1)
        self.assertEqual(self.err.getvalue().count("está arrancando"), 1)

    def test_the_instant_between_stop_and_start_does_not_end_the_wait(self):
        self.goes_down("deactivating")
        states = iter(["deactivating", "inactive", "inactive"])
        real = accounts._gate_unit_state
        with mock.patch.object(accounts, "_gate_unit_state",
                               lambda: ("loaded", s) if (s := next(states, None)) else real()):
            self.active = "activating"
            self.assertEqual(self.order(), "mperez")

    def test_a_gate_that_does_not_come_is_answered_at_once(self):
        for active in ("inactive", "failed", "active", ""):
            with self.subTest(active=active):
                self.goes_down(active, back=None)
                self.assertIsNone(self.order())
                self.assertEqual((self.prompts, self.slept), (0, []))
        self.assertEqual(self.err.getvalue(), "")

    def test_one_that_never_ends_starting_has_a_limit(self):
        self.goes_down(back=None)
        self.assertIsNone(self.order())
        self.assertEqual(self.prompts, 0)
        self.assertLessEqual(sum(self.slept), 61)

    def test_the_service_does_not_wait(self):
        self.goes_down()
        with mock.patch.object(config, "in_service", lambda: True):
            self.assertIsNone(self.order())
        self.assertEqual(self.slept, [])


class TheGateRestartsWhileTheCodeIsTyped(_Unit):
    def test_the_same_code_is_given_to_the_new_one(self):
        self.assertEqual(self.order(on_code=lambda _n: self.goes_down()), "mperez")
        self.assertEqual(self.prompts, 1)

    def test_a_code_already_old_is_asked_again(self):
        self.assertEqual(self.order(on_code=lambda n: n == 1 and self.goes_down(back=40.0)), "mperez")
        self.assertEqual(self.prompts, 2)
        self.assertIn("una vez más", self.err.getvalue())

    def test_only_one_more_time(self):
        self.assertIsNone(self.order(on_code=lambda _n: self.goes_down(back=40.0)))
        self.assertEqual(self.prompts, 2)

    def test_the_one_that_did_not_restart_does_not_get_the_code_twice(self):
        real, sent = accounts._ask_gate, []

        def ask(req, timeout=20.0):
            if req.get("op") != "authorize":
                return real(req, timeout)
            sent.append(req)
            return None                                       # vivo, y no contestó a tiempo
        with mock.patch.object(accounts, "_ask_gate", ask):
            self.assertIsNone(self.order())
        self.assertEqual((len(sent), self.prompts), (1, 1))

    def test_a_wrong_code_is_refused_as_always(self):
        self.assertIsNone(self.order(on_code=lambda _n: self.goes_down(), code="000000"))
        self.assertEqual(self.prompts, 1)


class TheNewGateDoesNotHaveTheSecretsYet(_Unit):
    def _without(self):
        self.k.accts = {**self.k.accts, "secrets": {n: v for n, v in self.k.accts["secrets"].items() if n != "mperez"}}

    def test_the_order_repeats_it_until_it_has_them(self):
        whole = self.k.accts
        real = accounts._sleep

        def sleep(s):
            real(s)
            if len(self.slept) == 3:
                self.k.accts = whole
        self._without()
        with mock.patch.object(accounts, "_sleep", sleep):
            self.assertEqual(self.order(), "mperez")
        self.assertEqual((self.prompts, len(self.slept)), (1, 3))

    def test_with_a_limit(self):
        self._without()
        self.assertIsNone(self.order())
        self.assertLessEqual(sum(self.slept), accounts.GATE_PENDING_S + 1)
        self.assertIn("aún no tiene", self.out.getvalue())


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · lo que aún no tiene el que comprueba: una cuenta cuyo secreto del código no tiene todavía el gate (lo está
tomando, o espera su conjunto) no se dice como «clave o código incorrecto», ni cuenta como un fallo de la cuenta, ni dice
si la clave era buena.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate, code_at  # noqa: E402


class WhatTheCheckerDoesNotHaveYet(_Gate):
    def _without_its_secret(self):
        self.start()
        self.k.accts = {**self.k.accts, "secrets": {n: v for n, v in self.k.accts["secrets"].items() if n != "mperez"}}

    def _fails(self):
        return ((self.k.auth.get("fails") or {}).get("mperez") or {})

    def test_the_gate_says_it_is_pending_and_counts_nothing(self):
        self._without_its_secret()
        r = self.k._authorize({"account": "mperez", "perm": "decide", "key": KEY,
                               "code": code_at(self.secrets["mperez"], self.now)}, 4242)
        self.assertEqual(r, {"ok": False, "why": "pending", "wait": 0})
        self.assertFalse(any(self._fails().values()))                       # ningún fallo apuntado
        self.assertNotIn("self_auth_refused", [e["action"] for e in self.k.events])

    def test_it_does_not_say_whether_the_key_was_good(self):
        self._without_its_secret()
        bad = self.k._authorize({"account": "mperez", "perm": "decide", "key": "otra",
                                 "code": code_at(self.secrets["mperez"], self.now)}, 4242)
        self.assertEqual(bad["why"], "pending")

    def test_an_account_that_does_not_exist_answers_as_always(self):
        self.start()
        r = self.k._authorize({"account": "nadie", "perm": "decide", "key": KEY, "code": "123456"}, 4242)
        self.assertEqual(r["why"], "account")

    def test_only_for_a_while_and_then_it_is_said_in_critical(self):
        """«Aún no lo tengo», como mucho PENDING_MAX_S (reloj de arranque): pasado, algo impide tomarlo, se dice en
        crítico una vez y la respuesta es «secret_missing»; tampoco se cuenta como fallo (ningún código puede valer)."""
        self._without_its_secret()
        clock = [1000.0]
        with mock.patch.object(selfprotect, "_boot_clock", lambda: clock[0]):
            ask = lambda: self.k._authorize({"account": "mperez", "perm": "decide", "key": KEY,  # noqa: E731
                                             "code": code_at(self.secrets["mperez"], self.now)}, 4242)
            self.assertEqual(ask()["why"], "pending")
            clock[0] += selfprotect.PENDING_MAX_S - 1
            self.assertEqual(ask()["why"], "pending")
            clock[0] += 2
            self.assertEqual(ask(), {"ok": False, "why": "secret_missing", "wait": 0})
            self.assertEqual(ask(), {"ok": False, "why": "secret_missing", "wait": 0})
        self.assertNotIn("self_auth_refused", [e["action"] for e in self.k.events])   # ni contado ni dicho como fallo
        said = [e for e in self.k.events if e["action"] == "self_secret_untaken"]
        self.assertEqual(len(said), 1)
        self.assertEqual(selfprotect.findings(said)[0]["sev"], "crit")
        self.assertFalse(any(self._fails().values()))
        text = accounts._gate_why("mperez", accounts.LOCAL, {"ok": False, "why": "secret_missing"})
        self.assertIn("algo le impide tomarlo", text)

    def test_the_command_says_what_is_missing(self):
        text = accounts._gate_why("mperez", accounts.LOCAL, {"ok": False, "why": "pending"})
        self.assertIn("aún no tiene el código de mperez", text)
        self.assertNotIn("incorrect", text)
        self.assertIn("arx protect status", text)

    def test_with_its_secret_a_wrong_code_still_counts(self):
        self.start()
        r = self.k._authorize({"account": "mperez", "perm": "decide", "key": KEY, "code": "000000"}, 4242)
        self.assertEqual(r["why"], "denied")
        self.assertTrue(any(self._fails().values()))

    def test_checked_here_without_its_secret_it_is_pending_too(self):
        """Sin gate que conteste como verificador y sin el secreto en secrets.json (ya lo tiene el gate): lo mismo."""
        s = config.load_secrets() or {}
        s["accounts_totp"] = {n: v for n, v in (s.get("accounts_totp") or {}).items() if n != "mperez"}
        config.save_secrets(s)
        with mock.patch.object(accounts, "gate_state", lambda: "none"), \
                mock.patch.object(accounts, "gate_fix", lambda: "sudo systemctl start arx-gate"):
            why = accounts.check_code("mperez", code_at(self.secrets["mperez"], self.now))
        self.assertIn("no está aquí", why)
        self.assertIn("sudo systemctl start arx-gate", why)
        self.assertIn("sudo arx account recover mperez", why)
        d = accounts.load()
        self.assertFalse(((d["accounts"]["mperez"].get("throttle") or {}).get(accounts.LOCAL) or {}).get("fails"))


if __name__ == "__main__":
    unittest.main()

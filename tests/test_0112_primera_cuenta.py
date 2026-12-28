"""0.1.2 · instalación nueva: lo que contesta quien instala vale igual en cualquier orden, y cada clave de la
configuración se juzga sola. Con el gate en marcha, `arx setup` escribe primero todas sus respuestas y después entrega
la primera cuenta al gate (que avala ya la configuración entera); endurecer una clave (protect on) se toma aunque otra
siga sin avalar.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import inspect  # noqa: E402
import itertools  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect, setup  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

ANSWERS = {"tier": "core", "min_sev": "high", "ip_response": "block", "baseline_days": 1}


class _Fresh(_Gate):
    def setUp(self):
        super().setUp()
        # de cero: sin cuentas ni rastro de haberlas tenido, y el gate en marcha sin nada que proteger
        for p in (accounts._path(), config.secrets_path()):
            if os.path.exists(p):
                os.unlink(p)
        config.save_config({})
        accounts._forget_gate()
        self.start()

    def write(self, change):
        cfg = config.load_config_disk()
        change(cfg)
        config.save_config(cfg)
        self.watch(5)

    def gate_on(self):
        self.write(lambda c: c.update(gate={"mode": "observe", "since": "2026-12-23T00:00:00+00:00"}))

    def setup(self):
        """Como `arx setup --answers`: la cuenta, todas sus respuestas escritas, y al final la entrega al gate."""
        self.create()
        self.write(lambda c: (c.update(ANSWERS), c.update(accounts={**(c.get("accounts") or {}), "require_key": False})))
        self.assertIsNone(selfprotect.adopt_accounts(None))
        self.watch(5)

    def create(self):
        ok, why, self.secrets["labadmin"], _seed = accounts.init_superadmin("labadmin", "L", KEY)
        self.assertTrue(ok, why)

    def protect_on(self):
        self.write(lambda c: c.update(protect={"enabled": True}))

    def in_force(self):
        return self.k.config_in_force(config.load_config())


class InAnyOrder(_Fresh):
    def test_the_six_orders_end_the_same(self):
        steps = {"g": "gate_on", "a": "setup", "p": "protect_on"}
        for order in itertools.permutations("gap"):
            with self.subTest(order="-".join(order)):
                self.tearDown_and_fresh()
                for s in order:
                    getattr(self, steps[s])()
                got = self.in_force()
                self.assertTrue(self.k.accts.get("accounts"))
                self.assertIs((got.get("protect") or {}).get("enabled"), True)
                self.assertEqual((got.get("gate") or {}).get("mode"), "observe")
                self.assertIs((got.get("accounts") or {}).get("require_key"), False)
                self.assertEqual(got.get("ip_response"), "block")

    def tearDown_and_fresh(self):
        # de cero también lo del gate de la vuelta anterior: con su marca de que gobierna, o su foto de las cuentas, el
        # servidor ya tuvo cuentas y no se crea otra primera
        for p in (accounts._path(), config.secrets_path(), config.state_dir() / accounts.GATE_STATE,
                  selfprotect._totp_path(), selfprotect._totp_key_path()):
            if os.path.exists(p):
                os.unlink(p)
        config.save_config({})
        accounts._forget_gate()
        self.start()


class EachKeyAlone(_Fresh):
    def test_hardening_one_key_does_not_wait_for_another(self):
        self.setup()
        self.write(lambda c: c.update(ip_response="off"))            # afloja a mano, sin pase
        self.protect_on()                                            # endurece, sin pase
        got = self.in_force()
        self.assertIs((got.get("protect") or {}).get("enabled"), True)
        self.assertEqual(got.get("ip_response"), "block")             # lo aflojado, como estaba
        self.watch(60)
        self.assertTrue(any("ip_response" in e.get("what", []) for e in self.tampered()))


    def test_a_pass_takes_what_it_covers_and_keeps_the_rest(self):
        """Con el pase de «config set min_sev», lo escrito trae además ip_response aflojado: min_sev nuevo, ip_response
        como estaba avalado, y se sigue avisando por él."""
        self.setup()
        self.assertTrue(self.login("labadmin", KEY, perm="configure", action="config set min_sev"))
        self.write(lambda c: c.update(min_sev="crit", ip_response="off"))
        got = self.in_force()
        self.assertEqual(got.get("min_sev"), "crit")
        self.assertEqual(got.get("ip_response"), "block")
        self.watch(60)
        self.assertTrue(any("ip_response" in e.get("what", []) for e in self.tampered()))


class WhileSetupIsStillAsking(_Fresh):
    def test_the_gate_neither_takes_nor_tells_until_it_is_handed_over(self):
        self.gate_on()
        self.create()
        for after in (5, 60, 600):                                   # la persona sigue contestando, minutos
            self.watch(after)
        self.assertFalse(self.k.accts.get("accounts"))
        self.assertFalse(self.tampered())
        self.write(lambda c: (c.update(ANSWERS), c.update(accounts={**(c.get("accounts") or {}), "require_key": False})))
        self.assertIsNone(selfprotect.adopt_accounts(None))
        self.watch(5)
        self.assertIs((self.in_force().get("accounts") or {}).get("require_key"), False)
        self.assertFalse(self.tampered())


class SetupCutAfterTheAccount(_Fresh):
    def test_run_again_it_asks_for_the_code_and_ends_with_everything(self):
        self.gate_on()
        self.create()                                                # Ctrl-C aquí: nada entregado
        self.start()                                                 # el gate vuelve: la toma con lo que hay
        self.assertTrue(self.k.accts.get("accounts"))
        self.assertTrue(self.login("labadmin", KEY, perm="configure", action="setup", creds=True))   # pide su código
        self.write(lambda c: (c.update(ANSWERS), c.update(accounts={**(c.get("accounts") or {}), "require_key": False})))
        self.protect_on()
        got = self.in_force()
        self.assertIs((got.get("accounts") or {}).get("require_key"), False)
        self.assertEqual(got.get("ip_response"), "block")
        self.assertIs((got.get("protect") or {}).get("enabled"), True)


class WhatStatusSays(_Fresh):
    def test_the_vouched_value_and_that_the_disk_says_otherwise(self):
        self.setup()
        self.write(lambda c: c.update(ip_response="off"))
        st = self.ask({"op": "status"})
        self.assertEqual(st.get("config_unvouched"), ["ip_response"])
        self.assertIn("ip_response", selfprotect.unvouched_text(st))
        # con la foto provisional aún no se sabe qué está avalado: ni nombra claves ni manda avalarlas
        self.k._strict_files = {"config": True}
        self.addCleanup(setattr, self.k, "_strict_files", {})
        line = selfprotect.unvouched_text(self.ask({"op": "status"}))
        self.assertNotIn("ip_response", line)
        self.assertNotIn("adopt", line)
        self.k._strict_files = {}
        self.watch(60)
        self.watch(120)
        told = [e for e in self.tampered() if "ip_response" in e.get("what", [])]
        self.assertEqual(len(told), 1)                               # una vez por cambio, no por vuelta


class SetupHandsOverAtTheEnd(unittest.TestCase):
    def test_the_account_step_does_not_hand_over(self):
        src = inspect.getsource(setup._superadmin_step)
        self.assertNotIn("adopt_accounts", src)

    def test_it_hands_over_after_writing_everything(self):
        tree = ast.parse(inspect.getsource(setup._run))
        calls = [(n.lineno, ast.unparse(n.func)) for n in ast.walk(tree) if isinstance(n, ast.Call)]
        saved = max(line for line, f in calls if f in ("config.save_config", "config.save_secrets"))
        handed = [line for line, f in calls if f == "_hand_over"]
        self.assertEqual(len(handed), 1)
        self.assertGreater(handed[0], saved)

    def test_with_a_new_account_it_hands_over_once_with_the_migration_word(self):
        self.addCleanup(setattr, setup, "_MIGRATION_WORD", setup._MIGRATION_WORD)
        with mock.patch.object(selfprotect, "adopt_accounts", return_value=None) as adopt:
            setup._MIGRATION_WORD, setup._HAND_OVER = "palabra", True
            setup._hand_over()
            setup._hand_over()
        adopt.assert_called_once_with("palabra")
        self.assertFalse(setup._HAND_OVER)

    def test_nothing_is_handed_over_without_a_new_account(self):
        with mock.patch.object(selfprotect, "adopt_accounts", side_effect=AssertionError("no")):
            setup._HAND_OVER = False
            setup._hand_over()


if __name__ == "__main__":
    unittest.main()

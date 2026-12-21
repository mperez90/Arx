"""v0.1.0 · W0 · M02: `arx setup --answers FICHERO [--word-stdin]` instala sin terminal (flotas, automatización).

Hallazgo M02 de un servidor de pruebas: el asistente lee claves y palabra con getpass y solo se pudo conducir con un
pseudo-terminal. Ahora cada pregunta tiene un id estable y las respuestas pueden venir de un JSON. Reglas:
un fichero con secretos literales debe ser 0600; «env:NOMBRE» toma el valor de una variable de entorno; la palabra
puede llegar por la entrada estándar; Telegram no espera 90 s a un mensaje (el chat_id va en las respuestas).
Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config  # noqa: E402
from arx.modules import setup, telegram  # noqa: E402

KEY = "una-clave-larga-y-segura-2026"
ADMIN = {"admin_name": "mperez", "admin_key": KEY}


class Answers(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        # los códigos ya usados que recuerda el proceso (accounts._MEM) son de otras pruebas: aquí no cuentan
        for box in accounts._MEM.values():
            box.clear()
        for target, name, value in ((telegram, "bot_name", self._no_network), (telegram, "detect_chat_id", self._no_network)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def _no_network(*a, **k):
        raise AssertionError("sin terminal no se consulta Telegram")

    def answers(self, data, mode=0o600):
        path = os.path.join(self.d, "respuestas.json")
        with open(path, "w") as f:
            json.dump(data, f)
        os.chmod(path, mode)
        return path

    def run_setup(self, path, stdin=None):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(sys, "stdin", io.StringIO(stdin or "")):
            rc = setup.run(answers=path, word_stdin=stdin is not None)
        return rc, out.getvalue()

    def test_a_full_unattended_setup_saves_what_was_asked(self):
        os.environ["ARX_TEST_OPENAI"] = "sk-test-0123456789"
        self.addCleanup(os.environ.pop, "ARX_TEST_OPENAI", None)
        path = self.answers({"lang": "es", **ADMIN, "openai_key": "env:ARX_TEST_OPENAI",
                             "baseline_days": 4, "webhook_url": "https://hooks.example/arx", "min_sev": "med",
                             "ip_response": "tarpit", "llm_actions": False, "telemetry": False})
        rc, out = self.run_setup(path)
        self.assertEqual(rc, 0)
        cfg, store = config.load_config(), config.load_secrets()
        self.assertEqual(cfg["providers"], {"openai": "gpt-5.4-mini"})
        self.assertEqual(store["openai"], "sk-test-0123456789")
        self.assertEqual(accounts.owner(), "mperez")
        enroll = os.path.join(os.environ["ARX_CONFIG_DIR"], "enroll-mperez.txt")
        self.assertEqual(os.stat(enroll).st_mode & 0o777, 0o600)
        seed = open(enroll).read().split(":")[-1].split()
        self.assertEqual(len(seed), 12)
        self.assertNotIn(" ".join(seed), out, "la semilla va al fichero, nunca a la pantalla")
        self.assertNotIn("auth_word", cfg, "con cuentas ya no hay palabra")
        self.assertEqual(cfg["baseline_days"], 4)
        self.assertEqual(cfg["notify"]["webhook_url"], "https://hooks.example/arx")
        self.assertEqual(cfg["notify"]["min_sev"], "med")
        self.assertEqual(cfg["ip_response"], "tarpit")
        self.assertFalse(cfg["llm_identity_actions"])
        self.assertNotIn(KEY, out)
        self.assertNotIn("sk-test-0123456789", out)
        # lab de la CI (rc14): guardar los secretos al final borraba el TOTP que el superadmin escribió entre medias
        import base64
        import time

        from arx import totp
        secret = (store.get("accounts_totp") or {}).get("mperez")
        self.assertTrue(secret, "el TOTP del superadmin sobrevive al final del asistente")
        self.assertIn(secret.replace(" ", ""), open(enroll).read().replace(" ", ""), "es el mismo del fichero de alta")
        code = totp._code(base64.b32decode(secret), int(time.time() // totp.STEP_S))
        self.assertIsNone(accounts.authenticate("mperez", KEY, code), "y con él se entra")

    def test_missing_answers_take_the_wizard_defaults(self):
        rc, _ = self.run_setup(self.answers(dict(ADMIN)))
        self.assertEqual(rc, 0)
        cfg = config.load_config()
        self.assertEqual(cfg["baseline_days"], 3)
        self.assertEqual(cfg["ip_response"], "block")
        self.assertEqual(cfg["providers"], {})

    def test_a_file_with_secrets_that_others_can_read_is_refused(self):
        path = self.answers(dict(ADMIN), mode=0o644)
        with self.assertRaises(SystemExit) as cm:
            setup.run(answers=path)
        self.assertIn("chmod 600", str(cm.exception))
        self.assertFalse(config.load_config())

    def test_env_references_need_no_private_file(self):
        os.environ["ARX_TEST_WORD"] = KEY
        self.addCleanup(os.environ.pop, "ARX_TEST_WORD", None)
        rc, _ = self.run_setup(self.answers({"admin_name": "mperez", "admin_key": "env:ARX_TEST_WORD"}, mode=0o644))
        self.assertEqual(rc, 0)
        # Solo la clave (la cuenta queda «pendiente» hasta su primer código): el código es siempre obligatorio en authenticate.
        self.assertTrue(accounts.verify_pw(KEY, accounts.load()["accounts"]["mperez"]["pw"]))

    def test_the_superadmin_key_can_come_from_standard_input(self):
        rc, _ = self.run_setup(self.answers({"lang": "es", "admin_name": "mperez"}, mode=0o644), stdin=KEY + "\n")
        self.assertEqual(rc, 0)
        # Solo la clave (la cuenta queda «pendiente» hasta su primer código): el código es siempre obligatorio en authenticate.
        self.assertTrue(accounts.verify_pw(KEY, accounts.load()["accounts"]["mperez"]["pw"]))

    def test_without_the_superadmin_nothing_is_saved(self):
        with self.assertRaises(SystemExit) as cm:
            setup.run(answers=self.answers({"lang": "es"}))
        self.assertIn("superadmin", str(cm.exception))
        self.assertFalse(config.load_config())

    def test_telegram_needs_no_wait_when_the_chat_is_given(self):
        rc, _ = self.run_setup(self.answers({**ADMIN, "telegram_token": "123:abc", "telegram_chat_id": "424242",
                                             "telegram_interactive": False}))
        self.assertEqual(rc, 0)
        self.assertEqual(config.load_secrets()["telegram_bot_token"], "123:abc")
        self.assertEqual(config.load_config()["notify"]["telegram_chat_id"], "424242")

    def test_after_an_unattended_run_the_wizard_asks_again(self):
        self.run_setup(self.answers(dict(ADMIN)))
        self.assertIsNone(setup._ANSWERS)


if __name__ == "__main__":
    unittest.main()

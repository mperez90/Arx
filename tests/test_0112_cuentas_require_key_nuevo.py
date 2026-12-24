"""0.1.2 · pista «cuentas» · decisión 17 (2026-12-15): accounts.require_key encendido de fábrica en una instalación
NUEVA (un servidor que Arx nunca gobernó: ni palabra de autorización ni cuentas). Las de antes no cambian al
actualizar. La primera llave de cada cuenta entra con su código de 6 dígitos, y lo crítico de una cuenta sin llave no
entra hasta que la dé de alta (lo dice el mensaje y `arx status`).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import functools  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, accounts_cli, config  # noqa: E402
from arx.modules import config_cli, setup, telegram  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class _Fresh(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            p = mock.patch.dict(os.environ, {k: os.path.join(self.d, sub)})
            p.start()
            self.addCleanup(p.stop)
            os.makedirs(os.environ[k], exist_ok=True)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        accounts._forget_gate()
        self.addCleanup(accounts._forget_gate)
        for p in (mock.patch.object(accounts, "_record", lambda *a, **k: None),
                  mock.patch.object(accounts, "_notify", lambda text: None)):
            p.start()
            self.addCleanup(p.stop)

    def init(self, **kw):
        ok, why, _secret, _seed = accounts.init_superadmin("mperez", "M", KEY, **kw)
        self.assertTrue(ok, why)


class OnlyANewInstallTurnsItOn(_Fresh):
    def test_a_new_server(self):
        self.init(require_key_if_new=True)
        self.assertTrue(accounts.require_key())
        self.assertIn("accounts_since", config.load_config())

    def test_the_library_alone_does_not(self):
        self.init()
        self.assertFalse(accounts.require_key())

    def test_moving_on_from_the_authorization_word_is_not_a_new_install(self):
        config.save_config({"auth_word": {"salt": "00", "hash": "00"}})
        self.init(require_key_if_new=True)
        self.assertFalse(accounts.require_key())

    def test_recreating_lost_accounts_is_not_a_new_install(self):
        config.save_config({"accounts_since": "2026-11-01T00:00:00Z"})
        self.assertTrue(accounts.lost())
        with mock.patch.object(accounts, "start_installed_gate", lambda wait_s=15.0: False):
            self.init(require_key_if_new=True, start_over=True)   # alta12: empezar de nuevo, a la vista
        self.assertFalse(accounts.require_key())

    def test_a_choice_made_before_the_first_account_is_kept(self):
        config.save_config({"accounts": {"require_key": False}})
        self.init(require_key_if_new=True)
        self.assertFalse(accounts.require_key())

    def test_an_existing_install_reads_off_after_the_upgrade(self):
        """Una instalación de antes (cuentas y su marca, sin la clave): actualizar no escribe nada y sigue apagado."""
        self.init()
        cfg = config.load_config()
        self.assertFalse(accounts.new_install(cfg))
        self.assertNotIn("require_key", cfg.get("accounts") or {})
        self.assertFalse(accounts.require_key())
        self.assertFalse(config_cli._schema()["accounts.require_key"]["default"])


class TheInstallWizard(_Fresh):
    def setUp(self):
        super().setUp()
        for name in ("bot_name", "detect_chat_id"):
            p = mock.patch.object(telegram, name, side_effect=AssertionError("sin red"))
            p.start()
            self.addCleanup(p.stop)

    def run_setup(self, extra):
        path = os.path.join(self.d, "respuestas.json")
        with open(path, "w") as f:
            json.dump({"lang": "es", "admin_name": "mperez", "admin_key": KEY, "telemetry": False, **extra}, f)
        os.chmod(path, 0o600)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stdin", io.StringIO("")):
            rc = setup.run(answers=path)
        self.assertEqual(rc, 0, out.getvalue())
        return out.getvalue()

    def test_unattended_setup_leaves_it_on_and_says_how_to_enroll_the_first_key(self):
        out = self.run_setup({})
        self.assertIs((config.load_config().get("accounts") or {}).get("require_key"), True,
                      "el guardado final del asistente no lo pierde")
        self.assertIn("sudo arx account key add", out)
        self.assertIn("código de 6 dígitos", out)

    def test_the_answers_can_leave_it_off(self):
        self.run_setup({"require_key": False})
        self.assertFalse(accounts.require_key())


class TheCliInit(_Fresh):
    def test_account_init_on_a_new_server(self):
        args = argparse.Namespace(account_cmd="init", name="mperez", display=None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(accounts_cli, "_new_key", lambda name: KEY), \
                mock.patch.object(accounts_cli, "_finish_enrollment", lambda *a: 0), \
                mock.patch("arx.modules.selfprotect.adopt_accounts", lambda word: None), \
                mock.patch.object(accounts, "gate_rules", lambda: None), \
                mock.patch("arx.modules.response._is_linux_root", lambda: True):
            rc = accounts_cli.run(args)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertTrue(accounts.require_key())
        self.assertIn("sudo arx account key add", out.getvalue())


@_fakeproc.isolated
class TheFirstKeyGoesInWithTheCode(_Gate):
    """Con el gate: el superadmin recién creado no hace nada crítico con el código solo, salvo dar de alta su primera
    llave; y el aviso de `arx status` lo nombra hasta que la tenga."""

    def setUp(self):
        real = accounts.init_superadmin
        p = mock.patch.object(accounts, "init_superadmin", functools.partial(real, require_key_if_new=True))
        p.start()
        self.addCleanup(p.stop)
        super().setUp()
        self.start()

    def test_it_is_on(self):
        self.assertTrue(accounts.require_key())
        self.assertTrue(self.k._require_key(), "el gate lo tiene en la configuración que da por buena")

    def test_the_first_key_with_the_code(self):
        self.assertEqual(self.login("mperez", KEY, "accounts", "account key add"), "mperez")

    def test_nothing_else_critical_without_a_key(self):
        self.assertIsNone(self.login("mperez", KEY, "maintain", "protect unlock"))
        self.assertIn("account key add", self.out.getvalue())

    def test_status_names_the_accounts_without_a_key(self):
        warn = accounts.key_warning()
        self.assertIn("mperez", warn)
        self.assertIn("account key add", warn)


if __name__ == "__main__":
    unittest.main()

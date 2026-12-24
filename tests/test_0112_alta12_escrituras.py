"""0.1.2 · alta12 (3): lo que una orden escribe en config.json va por el camino oficial (config_cli.official_save).

Lo que pide cuenta, con ella; donde manda el gate, lo tiene que tomar. Si no lo toma, se deja como estaba y se dice por
qué: ni `arx ai key set` ni `arx ai key remove` dicen ✓ de lo que el gate no tiene.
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
from test_0112_cuentas_gate import KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402


def _run(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = fn(*args)
    return rc, out.getvalue()


@_fakeproc.isolated
class AiKeysGoThroughTheGate(_Gate):
    def setUp(self):
        super().setUp()
        self.start()

    def authorized_by_mperez(self):
        real = accounts.authorize

        def via(perm, action, **k):   # la cuenta, de verdad, contra el gate de la prueba
            with mock.patch.object(accounts, "authorize", real):
                return self.login("mperez", KEY, perm, action)
        return mock.patch.object(accounts, "authorize", via)

    def test_set_asks_for_an_account_and_the_gate_takes_it(self):
        from arx.ai import cli
        with self.authorized_by_mperez(), mock.patch.object(cli, "_read_key", lambda s: "sk-" + "x" * 40):
            rc, out = _run(cli.key_set, config.load_config_disk(), "openai", None, False, False)
        self.assertEqual(rc, 0, out)
        self.assertIn("✓", out)
        self.assertIn("openai", config.load_config_disk().get("providers") or {})
        self.assertIn("openai", (self.k.files.get("config") or {}).get("providers") or {})   # el gate lo tiene
        self.assertTrue(config.load_secrets().get("openai"))

    def test_without_the_account_nothing_is_written(self):
        from arx.ai import cli
        before, sec = config.load_config_disk(), config.load_secrets()
        with mock.patch.object(accounts, "authorize", lambda *a, **k: None), \
                mock.patch.object(cli, "_read_key", lambda s: "sk-" + "x" * 40):
            rc, out = _run(cli.key_set, config.load_config_disk(), "openai", None, False, False)
        self.assertEqual(rc, 1)
        self.assertNotIn("✓", out)
        self.assertEqual(config.load_config_disk(), before)
        self.assertEqual(config.load_secrets().get("openai"), sec.get("openai"))

    def test_what_the_gate_does_not_take_is_put_back_and_said(self):
        from arx.ai import cli
        before = config.load_config_disk()
        with self.authorized_by_mperez(), mock.patch.object(cli, "_read_key", lambda s: "sk-" + "x" * 40), \
                mock.patch.object(accounts, "last_announced", lambda key, forget=False: {"ok": False, "why": "grant"}):
            rc, out = _run(cli.key_set, config.load_config_disk(), "openai", None, False, False)
        self.assertEqual(rc, 1)
        self.assertNotIn("✓", out)
        self.assertIn("grant", out)
        self.assertEqual(config.load_config_disk(), before)          # lo de antes, otra vez
        self.assertFalse(config.load_secrets().get("openai"))   # y la llave no se guardó

    def test_remove_asks_and_the_gate_takes_it(self):
        from arx.ai import cli
        with self.authorized_by_mperez(), mock.patch.object(cli, "_read_key", lambda s: "sk-" + "x" * 40):
            _run(cli.key_set, config.load_config_disk(), "openai", None, False, False)
            rc, out = _run(cli.key_remove, config.load_config_disk(), "openai")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("openai", config.load_config_disk().get("providers") or {})
        self.assertNotIn("openai", (self.k.files.get("config") or {}).get("providers") or {})
        self.assertFalse(config.load_secrets().get("openai"))


class AnEmptySectionIsNoSection(unittest.TestCase):
    def test_it_is_not_a_change_by_itself(self):
        from arx.modules import selfprotect as sp
        self.assertEqual(sp.config_suspicious({}, {"ai": {"models": {}}, "providers": {}}), [])
        self.assertEqual(sp.config_suspicious({"providers": {}}, {}), [])

    def test_what_it_had_or_gets_still_counts(self):
        from arx.modules import selfprotect as sp
        self.assertEqual(sp.config_suspicious({"providers": {"kimi": "m"}}, {"providers": {}}), ["providers.kimi"])
        self.assertEqual(sp.config_suspicious({"providers": {}}, {"providers": {"kimi": "m"}}), ["providers.kimi"])
        self.assertEqual(sp.config_suspicious({"providers": "x"}, {"providers": {}}), ["providers"])


class WithoutAccountsTheAccountComesFirst(unittest.TestCase):
    def setUp(self):
        from _core_fixture import _isolate
        _isolate(self)

    def test_ai_key_set_says_to_create_it(self):
        from arx.ai import cli
        with mock.patch.object(cli, "_read_key", lambda s: "sk-" + "x" * 40):
            rc, out = _run(cli.key_set, config.load_config_disk(), "openai", None, False, False)
        self.assertEqual(rc, 1)
        self.assertIn("sudo arx setup", out)
        self.assertNotIn("providers", config.load_config_disk())

    def test_what_only_hardens_needs_no_account(self):
        from arx.modules import config_cli
        cfg = config.load_config_disk()
        cfg.setdefault("protect", {})["enabled"] = True
        with mock.patch.object(accounts, "authorize", lambda *a, **k: self.fail("no hacía falta")):
            ok, why = config_cli.official_save(cfg, "protect on")
        self.assertTrue(ok, why)
        self.assertTrue(config.load_config_disk()["protect"]["enabled"])


if __name__ == "__main__":
    unittest.main()

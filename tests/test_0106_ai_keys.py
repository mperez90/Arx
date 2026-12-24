"""rc10 · `arx ai key`: tu clave de OpenAI, Anthropic o Moonshot sin pasar por el asistente, probada al guardarla y
nunca en pantalla.  Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, engine  # noqa: E402
from arx.ai import cli as ai_cli  # noqa: E402

KEY = "sk-test-" + "x" * 30 + "WXYZ"


def _run(*argv, stdin="", word="palabra"):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd")
    ai_cli.register(sub)
    args = p.parse_args(["ai", *argv])
    out = io.StringIO()
    with contextlib.redirect_stdout(out), mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
            mock.patch.object(config, "read_word", lambda prompt="": word):
        rc = ai_cli.run(args)
    return rc, out.getvalue()


class Keys(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        for k in ("ARX_KIMI_API_KEY", "ARX_OPENAI_API_KEY", "ARX_ANTHROPIC_API_KEY"):
            old = os.environ.pop(k, None)
            if old is not None:
                self.addCleanup(os.environ.__setitem__, k, old)
        config.save_config({"providers": {"openai": "gpt-5.4-mini"}, "fallback_order": ["openai"],
                            "auth_word": config.hash_word("palabra")})
        self.asked = []

        def post(url, headers, payload, timeout=180):
            self.asked.append((url, payload.get("model")))
            if "moonshot" in url:
                return {"choices": [{"message": {"content": "ready"}}], "usage": {}}
            raise engine.ProviderError("HTTP 401 invalid key " + KEY)
        patch = mock.patch.object(engine, "_http_post", side_effect=post)
        patch.start()
        self.addCleanup(patch.stop)

    def test_set_saves_tests_and_never_shows_the_key(self):
        rc, out = _run("key", "set", "kimi", "--stdin", stdin=KEY + "\n")
        self.assertEqual(rc, 0, out)
        self.assertEqual(config.load_secrets()["kimi"], KEY)
        cfg = config.load_config()
        self.assertEqual(cfg["providers"]["kimi"], "kimi-k3.1-pro")
        self.assertEqual(cfg["fallback_order"], ["openai", "kimi"])          # lo que ya tenías va primero
        self.assertEqual(cfg["ai"]["models"]["triage"]["kimi"], "kimi-k3.1-pro-highspeed")
        self.assertEqual(self.asked[-1][1], "kimi-k3.1-pro-highspeed")         # el modelo rápido del triaje
        self.assertTrue(all("moonshot" in u for u, _ in self.asked))        # solo ese proveedor, no la cadena
        self.assertNotIn(KEY, out)
        self.assertNotIn("WXYZ", out)
        self.assertIn("respondió", out)

    def test_a_failing_provider_error_does_not_leak_the_key(self):
        rc, out = _run("key", "set", "openai", "--stdin", stdin=KEY + "\n")
        self.assertEqual(rc, 2)
        self.assertNotIn(KEY, out)
        self.assertIn("no respondió", out)
        self.assertEqual(config.load_secrets()["openai"], KEY)               # queda guardada, se dice cómo quitarla

    def test_rejects_what_is_not_a_key(self):
        for bad in ("", "short", "has space inside the key value ok"):
            rc, _ = _run("key", "set", "kimi", "--stdin", stdin=bad + "\n")
            self.assertEqual(rc, 1, bad)
        self.assertNotIn("kimi", config.load_secrets() or {})

    def test_remove_forgets_key_provider_order_and_role_models(self):
        _run("key", "set", "kimi", "--stdin", "--no-test", stdin=KEY + "\n")
        rc, out = _run("key", "remove", "kimi")
        self.assertEqual(rc, 0)
        cfg = config.load_config()
        self.assertNotIn("kimi", config.load_secrets())
        self.assertNotIn("kimi", cfg["providers"])
        self.assertEqual(cfg["fallback_order"], ["openai"])
        self.assertFalse(any("kimi" in v for v in cfg["ai"]["models"].values()))

    def test_without_the_account_nothing_changes(self):
        """A qué modelo van los incidentes lo decide una cuenta: ni la configuración ni la llave cambian sin ella."""
        rc, out = _run("key", "set", "kimi", "--stdin", stdin=KEY + "\n", word="otra")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("kimi", config.load_secrets() or {})
        self.assertNotIn("kimi", config.load_config()["providers"])
        self.assertEqual(self.asked, [])
        _run("key", "set", "kimi", "--stdin", "--no-test", stdin=KEY + "\n")
        rc, out = _run("key", "remove", "kimi", word="otra")
        self.assertEqual(rc, 1, out)
        self.assertEqual(config.load_secrets()["kimi"], KEY)
        self.assertIn("kimi", config.load_config()["providers"])

    def test_custom_model(self):
        _run("key", "set", "anthropic", "--stdin", "--no-test", "--model", "claude-opus-5-5", stdin=KEY + "\n")
        self.assertEqual(config.load_config()["providers"]["anthropic"], "claude-opus-5-5")

    def test_test_reports_each(self):
        _run("key", "set", "kimi", "--stdin", "--no-test", stdin=KEY + "\n")
        rc, out = _run("key", "test")
        self.assertEqual(rc, 2)                                              # openai sin clave
        self.assertIn("openai: sin clave", out)
        self.assertIn("kimi respondió", out)


if __name__ == "__main__":
    unittest.main()

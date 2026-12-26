"""With accounts: a setting is only given as changed when the gate took it (or will take it when it is back), and Arx can be
removed with an account also after its service was removed by hand."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.TemporaryDirectory()
os.environ["ARX_CONFIG_DIR"] = _TMP.name
os.environ["ARX_STATE_DIR"] = _TMP.name
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import accounts, config  # noqa: E402
from arx.modules import config_cli, gate, selfprotect, service  # noqa: E402
from _cuentas_fake import KEY, _Accounts, _Gate  # noqa: E402


def tearDownModule():
    _TMP.cleanup()


class ASettingAndItsGate(_Gate):
    def change(self, key, value):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok, msg = config_cli.change(key, value, word_ok=lambda: True)
        return ok, msg, err.getvalue()

    @contextlib.contextmanager
    def silent(self):
        """The gate answered until the change was written, and then it stopped."""
        with mock.patch.object(accounts, "_ask_gate", lambda *a, **k: None), \
                mock.patch.object(accounts, "announce", lambda *a, **k: None), \
                mock.patch.object(accounts, "last_announced", lambda *a, **k: None), \
                mock.patch.object(accounts, "gate_fix", lambda: "sudo systemctl restart arx-gate"):
            yield

    def test_without_an_answer_what_loosens_is_not_left_written(self):
        self.start()
        accounts._see_gate()
        before = config.load_config_disk()
        with self.silent():
            ok, msg, _err = self.change("flood.enabled", "false")
        self.assertFalse(ok)
        self.assertIn("dejó de contestar", msg)
        self.assertIn("systemctl restart arx-gate", msg)
        self.assertEqual(config.load_config_disk(), before)

    def test_without_an_answer_what_hardens_stays_and_the_gate_takes_it_when_it_is_back(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set flood.enabled"), "mperez")
        self.assertTrue(self.change("flood.enabled", "false")[0])
        cur = config.load_config_disk()
        with self.silent():
            ok, _msg, err = self.change("flood.enabled", "true")
        self.assertTrue(ok)
        self.assertIn("no contesta", err)
        self.assertEqual(selfprotect.config_suspicious(cur, config.load_config_disk()), [])

    def test_a_refusal_is_said_and_undone(self):
        self.start()
        accounts._see_gate()
        before = config.load_config_disk()
        with mock.patch.object(accounts, "announce", lambda *a, **k: {"ok": False, "why": "no-signer"}), \
                mock.patch.object(accounts, "last_announced", lambda *a, **k: {"ok": False, "why": "no-signer"}):
            ok, msg, _err = self.change("flood.enabled", "false")
        self.assertEqual((ok, "no-signer" in msg), (False, True))
        self.assertEqual(config.load_config_disk(), before)

    def test_what_another_wrote_right_after_is_not_overwritten(self):
        self.start()
        accounts._see_gate()
        cur = config.load_config_disk()
        new = {**cur, "flood": {"enabled": False}}
        config.save_config({**cur, "lang": "es"})                      # lo de otro
        there = config.load_config_disk()
        with mock.patch.object(accounts, "last_announced", lambda *a, **k: {"ok": False, "why": "stale"}):
            self.assertFalse(config_cli._taken(cur, new)[0])
        self.assertEqual(config.load_config_disk(), there)


class WithoutAccounts(_Accounts):
    def test_a_setting_changes_as_always(self):
        self.assertEqual(config_cli.change("flood.enabled", "false", word_ok=lambda: True)[0], True)
        self.assertIs(config.load_config_disk()["flood"]["enabled"], False)


if __name__ == "__main__":
    unittest.main()

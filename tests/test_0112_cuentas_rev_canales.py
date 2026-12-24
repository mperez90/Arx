"""0.1.2 · pista «cuentas» · revisión, bloque 6: canales y confirmación (S8, S9, O8, O15).
Corre con:  python -m unittest discover -s tests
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

from arx import accounts, config, totp  # noqa: E402
from arx.modules import actions, confirm, response, telegram  # noqa: E402
from test_0112_cuentas_gate import KEY, _Gate, code_at  # noqa: E402


class _Channel(_Gate):
    """El chat de Telegram ligado a luis (subadmin read,decide,operate,maintain) y el gate en marcha."""

    def setUp(self):
        super().setUp()
        with mock.patch.dict(accounts._GATE, {"seen": False}), config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["luis"]["perms"] = ["read", "operate", "decide", "maintain"]
            accounts._save(d)
        self.assertTrue(accounts.bind_channel("telegram", "luis")[0])
        self.cfg = {**(config.load_config_disk() or {}), "notify": {"telegram_interactive": True, "telegram_chat_id": "1"}}
        config.save_config(self.cfg)
        self.start()
        self.unlocked, self.authorized = [], []
        for p in (mock.patch.object(confirm, "_notify", lambda *a, **k: None),
                  mock.patch.object(response, "record", lambda e: None),
                  mock.patch.object(response, "unlock_account", lambda u: self.unlocked.append(u) or "ok"),
                  mock.patch.object(response, "revert_failed", lambda m: False),
                  mock.patch.object(response, "authorize_pending",
                                    lambda i: self.authorized.append(i) or {"detail": i, "executed": "hecho"})):
            p.start()
            self.addCleanup(p.stop)

    def say(self, text):
        """Lo que hace el guardián, que es quien lleva el bot."""
        with self.as_guardian():
            return telegram.handle_text(text, self.cfg, self.now)

    def luis_code(self):
        self.now += totp.STEP_S
        return code_at(self.secrets["luis"], self.now)


class S8_AuthorizeFromTheChatIsARequestUnlessItHardens(_Channel):
    def pending(self, kind, reversible):
        return mock.patch.object(response, "list_pending", lambda: [{"id": "p1", "kind": kind,
                                                                     "reversible": reversible}])

    def test_restoring_from_the_vault_waits_for_a_confirmation(self):
        with self.pending("integrity", False):
            out = self.say(f"/authorize p1 {self.luis_code()}")
        self.assertEqual(self.authorized, [], out)
        self.assertEqual(confirm.pending()[0]["op"], ["authorize", "p1"])

    def test_blocking_an_origin_goes_straight(self):
        with self.pending("auth_bruteforce", True):
            self.say(f"/authorize p1 {self.luis_code()}")
        self.assertEqual(self.authorized, ["p1"])

    def test_and_the_button_too(self):
        token = actions.issue({"action": "authorize", "ref": "p1", "kind": "integrity", "reversible": False}, self.now)
        with self.as_guardian():
            telegram._set_awaiting(token, self.now)
        self.say(self.luis_code())
        self.assertEqual(self.authorized, [])
        self.assertEqual(confirm.pending()[0]["op"][:2], ["button", token])


class S9_RequestsLiveInTheGate(_Channel):
    def test_a_request_planted_in_the_file_is_not_there(self):
        config.write_json(config.state_dir() / "confirm.json",
                          [{"id": "abcdef", "until": self.now + 600, "via": "telegram", "perm": "decide",
                            "op": ["mode", "observe"], "what": "unlock bob", "state": "waiting"}])
        self.assertEqual(confirm.pending(), [])
        self.assertFalse(confirm.run("abcdef", via="local", by="mperez")[0])

    def test_only_the_guardian_notes_requests(self):
        r = self.ask({"op": "confirm_put", "via": "telegram", "perm": "decide", "cmd": ["mode", "observe"]})
        self.assertFalse(r["ok"], "root, desde su propio proceso, no planta peticiones")

    def test_the_terminal_confirms_with_a_pass_for_that_request(self):
        self.say(f"/unlock ana {self.luis_code()}")
        cid = confirm.pending()[0]["id"]
        out = io.StringIO()
        ask = lambda p: "mperez" if "cuenta" in p.lower() else code_at(self.secrets["mperez"], self.now)  # noqa: E731
        with contextlib.redirect_stdout(out), mock.patch.object(accounts, "_input", ask), \
                mock.patch.object(config, "read_word", lambda p: KEY):
            self.now += totp.STEP_S
            self.assertEqual(confirm.run_cli(cid), 0, out.getvalue())
        self.assertEqual(self.unlocked, ["ana"])
        self.assertIn("ana", out.getvalue(), "se enseña la orden: desbloquear a ana")

    def test_a_pass_for_something_else_does_not_take_it(self):
        self.say(f"/unlock ana {self.luis_code()}")
        cid = confirm.pending()[0]["id"]
        self.assertEqual(self.login("mperez", KEY, "decide", "unblock 1.2.3.4"), "mperez")
        self.assertFalse(confirm.run(cid, via="local", by="mperez")[0])
        self.assertEqual(self.unlocked, [])

    def test_the_text_shown_comes_from_the_order(self):
        with self.as_guardian():
            e = confirm.request("telegram", "luis", "decide", ["mode", "observe"], "unlock bob")
        self.assertNotIn("bob", e["what"])
        self.assertIn("observar", e["what"])

    def test_a_button_whose_entry_changed_is_not_run(self):
        token = actions.issue({"action": "unlock", "ref": "ana"}, self.now)
        with self.as_guardian():
            telegram._set_awaiting(token, self.now)
        self.say(self.luis_code())
        cid = confirm.pending()[0]["id"]
        with config.locked("actions"):
            data = config.read_json(config.state_dir() / "actions.json", {})
            data[token]["action"] = "undo"
            config.write_json(config.state_dir() / "actions.json", data)
        self.assertEqual(self.login("mperez", KEY, "decide", f"confirm {cid}"), "mperez")
        ok, _msg = confirm.run(cid, via="local", by="mperez")
        self.assertFalse(ok)


class S9_LoosenCodeOnlyWhenTheGateSaysSo(_Channel):
    def test_written_by_hand_it_still_asks(self):
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.save_config({**config.load_config_disk(), "channels": {"loosen": "code"}})
        self.say(f"/unlock ana {self.luis_code()}")
        self.assertEqual(self.unlocked, [])
        self.assertEqual(len(confirm.pending()), 1)

    def test_set_with_an_account_it_is_code_alone(self):
        self.assertEqual(self.login("mperez", KEY, "configure", "config set channels.loosen"), "mperez")
        config.save_config({**config.load_config_disk(), "channels": {"loosen": "code"}})
        self.say(f"/unlock ana {self.luis_code()}")
        self.assertEqual(self.unlocked, ["ana"])


class O8_TheChannelHint(unittest.TestCase):
    def test_it_says_enroll_and_maintain(self):
        hint = accounts.channel_hint("telegram")
        self.assertIn("arx account enroll telegram-ops", hint)
        self.assertIn("maintain", hint)


class O15_AnUnlinkedChannelHardensWithOrWithoutACode(_Gate):
    def test_mode_protect_with_a_code_from_an_unlinked_chat(self):
        self.assertIsNone(accounts.channel_check("telegram", "operate", "123456")[0])


class TheGateSilentMeansNoRequest(_Channel):
    def test_no_request_is_noted_and_nothing_is_done(self):
        accounts._GATE["seen"] = True
        self.k = None
        with mock.patch.object(accounts.time, "sleep", lambda s: None):
            out = self.say(f"/unlock ana {code_at(self.secrets['luis'], self.now + 30)}")
        self.assertEqual(self.unlocked, [])
        self.assertIn("arx-gate", out)


if __name__ == "__main__":
    unittest.main()

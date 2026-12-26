"""0.1.3 · F5: an account with signals that do not fit is said once per set, with «contain the account» and «it is
legitimate»; the latter is a request (confirmed from somewhere else) and the log keeps who said it."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import actions, users  # noqa: E402

BOB = {"name": "bob", "uid": 1001, "level": 3, "signals": [{"code": "uid_shared", "text": "su uid 1001 lo usa x"},
                                                          {"code": "empty_password", "text": "contraseña vacía"}]}


class SaidOncePerSet(unittest.TestCase):
    def test_a_new_account_is_said_by_its_own_alert(self):
        e = {}
        self.assertIsNone(users._signals_to_say({**BOB, "signals": [{"code": "new_account", "text": "nueva"}]}, e))

    def test_once_and_again_when_the_set_changes(self):
        e = {}
        self.assertEqual(users._signals_to_say(BOB, e), ["empty_password", "uid_shared"])
        self.assertIsNone(users._signals_to_say(BOB, e))
        self.assertEqual(users._signals_to_say({**BOB, "signals": BOB["signals"][:1]}, e), ["uid_shared"])
        self.assertIsNone(users._signals_to_say({**BOB, "signals": []}, e))
        self.assertEqual(users._signals_to_say(BOB, e), ["empty_password", "uid_shared"])   # back: said again

    def test_never_what_a_person_took_as_legitimate(self):
        e = {"signals_ok": ["uid_shared"]}
        self.assertEqual(users._signals_to_say(BOB, e), ["empty_password"])
        e = {"signals_ok": ["uid_shared", "empty_password"]}
        self.assertIsNone(users._signals_to_say(BOB, e))

    def test_the_alert_carries_contain_and_legitimate(self):
        f = users._suspicious_finding(BOB, ["empty_password", "uid_shared"])
        self.assertEqual((f["kind"], f["sev"]), ("account_suspicious", "high"))
        offers = [o["action"] for o in actions.offers(f, {"fp": "f1"})]
        self.assertEqual(offers[:2], ["contain", "legit"])
        self.assertIn("legit", actions.LOOSEN)                        # a request, confirmed from somewhere else
        self.assertTrue(actions.needs_code({"action": "legit"}))
        self.assertEqual(actions.perm_for({"action": "legit"}), "decide")


class HowItIsSetUpIsNoAlarm(unittest.TestCase):
    def say(self, *codes):
        a = {**BOB, "signals": [{"code": c, "text": c} for c in codes]}
        return users._suspicious_finding(a, sorted(codes))

    def test_a_password_login_alone_is_medium_and_says_what_to_do(self):
        for codes in (("password_no_2fa",), ("sudo_unknown",), ("password_no_2fa", "sudo_unknown")):
            f = self.say(*codes)
            self.assertEqual(f["sev"], "med", codes)
        self.assertNotEqual(f["why"], self.say("empty_password")["why"])

    def test_with_anything_that_happened_it_is_high(self):
        for code in ("empty_password", "new_origin", "key_after_seal", "uid0_other", "group_new"):
            self.assertEqual(self.say("password_no_2fa", code)["sev"], "high", code)
            self.assertEqual(self.say("keys_before", code)["sev"], "high", code)
        self.assertEqual(self.say("keys_recent")["sev"], "high")

    def test_a_key_that_was_there_when_arx_arrived_is_to_check(self):
        both, keys, password = (self.say(*c) for c in (("keys_before", "password_no_2fa"), ("keys_before",),
                                                       ("password_no_2fa",)))
        self.assertEqual({f["sev"] for f in (both, keys, password)}, {"med"})
        self.assertEqual(both["why"], f"{password['why']}. {keys['why']}")


class FromTheSweep(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}),
                  mock.patch.object(users, "_is_root", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def test_the_accounts_of_the_last_recalculation_once(self):
        from arx import config
        config.write_json(users._known_path(), {"accounts": {"bob": {"uid": 1001}, "ana": {"uid": 7}}})
        users._acct["last_accounts"] = [dict(BOB), {"name": "ana", "uid": 1002, "level": 1,
                                                    "signals": [{"code": "x", "text": "t"}]}]
        got = users.suspicious_findings()
        self.assertEqual([f["target"]["user"] for f in got], ["bob"])           # ana is another account now
        config.write_json(users._known_path(), {"accounts": {"bob": {"uid": 1001}}})
        self.assertEqual(users.suspicious_findings(), [])                        # nothing recalculated since
        users._acct["last_accounts"] = [dict(BOB)]
        self.assertEqual(len(users.suspicious_findings()), 1)                    # recalculated, and not said yet
        users._acct["last_accounts"] = [dict(BOB)]
        self.assertEqual(users.suspicious_findings(), [])                        # the same set: said already
        self.assertEqual(users.load_known()["accounts"]["bob"]["signals_said"], ["empty_password", "uid_shared"])


class Accepting(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)

    def test_it_is_kept_and_the_log_says_who(self):
        from arx import config
        config.write_json(users._known_path(), {"accounts": {"bob": {"uid": 1001}}})
        with mock.patch("arx.modules.response.record") as rec:
            ok, msg = users.accept_signals("bob", ["uid_shared", "../x"], "telegram:sec")
        self.assertTrue(ok)
        self.assertEqual(users.load_known()["accounts"]["bob"]["signals_ok"], ["uid_shared"])
        e = rec.call_args[0][0]
        self.assertEqual((e["kind"], e["by"], e["signals"]), ("account_signals_accepted", "telegram:sec", ["uid_shared"]))
        self.assertFalse(users.accept_signals("nadie", ["uid_shared"], "x")[0])

    def test_the_button_does_it_once_confirmed(self):
        entry = {"action": "legit", "ref": "bob:uid_shared,empty_password"}
        with mock.patch.object(actions, "peek", return_value=dict(entry)), \
                mock.patch.object(actions, "_take", return_value=dict(entry)), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(users, "accept_signals", return_value=(True, "HECHO")) as acc:
            self.assertFalse(actions.execute("tok", "telegram:sec")[0])          # it needs the code
            self.assertEqual(actions.execute("tok", "telegram:sec", code_ok=True), (True, "HECHO"))
        self.assertEqual(acc.call_args[0], ("bob", ["uid_shared", "empty_password"], "telegram:sec"))


class Retention(unittest.TestCase):
    def test_the_reminder_carries_its_buttons(self):
        from arx.modules import actionlog
        sent = []
        stt = {"days": 90, "expired": [{"t0": 1.0, "t1": 2.0, "name": "d"}], "oldest": 1.0, "next_due": None}
        with mock.patch.object(actionlog, "load_chain", return_value={"id": "c"}), \
                mock.patch.object(actionlog, "_rotation_due", return_value=False), \
                mock.patch.object(actionlog, "status", return_value=stt), \
                mock.patch.object(actionlog, "_cap", return_value=False), \
                mock.patch.object(actionlog, "_rec"), \
                mock.patch("arx.notify.send", side_effect=lambda text, cfg=None, actions=None: sent.append(actions)):
            actionlog.retention_tick({}, now=1e9, cst={"retention": {}})
        self.assertEqual([(o["action"], o["ref"]) for o in sent[0]],
                         [("keep_longer", "120"), ("expired_how", "export"), ("expired_how", "mail")])
        sent.clear()
        stt.update(expired=[], next_due=2.0)
        with mock.patch.object(actionlog, "load_chain", return_value={"id": "c"}), \
                mock.patch.object(actionlog, "_rotation_due", return_value=False), \
                mock.patch.object(actionlog, "status", return_value=stt), \
                mock.patch.object(actionlog, "_cap", return_value=False), \
                mock.patch.object(actionlog, "_rec"), \
                mock.patch("arx.notify.send", side_effect=lambda text, cfg=None, actions=None: sent.append(actions)):
            actionlog.retention_tick({}, now=1e9, cst={"retention": {}})
        self.assertEqual([o["action"] for o in sent[0]], ["keep_longer"])          # nothing reached it yet

    def test_keeping_it_longer_is_a_setting_with_the_code(self):
        from arx.modules import config_cli
        e = {"action": "keep_longer", "ref": "120"}
        self.assertTrue(actions.needs_code(e))
        self.assertEqual(actions.perm_for(e), "configure")
        self.assertEqual(actions.perm_for({"action": "expired_how"}), "read")
        with mock.patch.object(actions, "peek", return_value=dict(e)), \
                mock.patch.object(actions, "_take", return_value=dict(e)), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(config_cli, "change", return_value=(True, "ok")) as ch:
            self.assertFalse(actions.execute("tok", "telegram:sec")[0])
            self.assertEqual(actions.execute("tok", "telegram:sec", code_ok=True), (True, "ok"))
        self.assertEqual(ch.call_args[0], ("actions.retention_days", "120"))
        for bad in ("99999", "3", "x"):
            with mock.patch.object(actions, "peek", return_value={"action": "keep_longer", "ref": bad}), \
                    mock.patch.object(actions, "_take", return_value={"action": "keep_longer", "ref": bad}), \
                    mock.patch("arx.modules.response.record"), \
                    mock.patch.object(config_cli, "change", return_value=(True, "ok")) as ch:
                self.assertFalse(actions.execute("tok", "telegram:sec", code_ok=True)[0])
            ch.assert_not_called()


if __name__ == "__main__":
    unittest.main()

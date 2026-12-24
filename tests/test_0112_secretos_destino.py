"""0.1.2 · los secretos que deciden adónde van los datos (las llaves de los proveedores de IA, el token del bot, las
credenciales de los destinos de exportación, la llave de AbuseIPDB) los avala el gate: guarda, sellada, una huella de
cada uno (HMAC con una llave suya, nunca el secreto ni un hash sin llave); la orden oficial con cuenta la renueva para
SU entrada; quien va a usar uno cuya huella no cuadra no lo usa, sigue con lo demás y lo dice. La primera vez, lo que
hay se toma y se dice.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, notify  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

OPENAI = "sk-de-la-cuenta-" + "a" * 32
OTHER = "sk-de-otro-" + "b" * 32


class TheEntries(unittest.TestCase):
    def test_what_decides_a_destination(self):
        sec = {"openai": OPENAI, "kimi": "", "telegram_bot_token": "123:abc", "abuseipdb_key": "x" * 40,
               "export_mi_hook_url": "https://h.example/1", "export_mail_password": "p", "telegram_totp": "JBSW",
               "accounts_totp": {"mperez": "S"}, "license_key": "L"}
        self.assertEqual(selfprotect.dest_entries(sec),
                         {"ai.openai": OPENAI, "notify.telegram_bot_token": "123:abc", "intel.abuseipdb": "x" * 40,
                          "export.mi_hook.url": "https://h.example/1", "export.mail.password": "p"})

    def test_the_print_has_a_key(self):
        a = selfprotect.dest_print(b"k" * 32, "ai.openai", OPENAI)
        self.assertNotEqual(a, selfprotect.dest_print(b"j" * 32, "ai.openai", OPENAI))
        self.assertNotEqual(a, hashlib.sha256(OPENAI.encode()).hexdigest())
        self.assertNotIn(OPENAI, a)

    def test_each_order_its_own_entry(self):
        self.assertTrue(selfprotect.dest_covered("ai-key-set-openai", "ai.openai"))
        self.assertFalse(selfprotect.dest_covered("ai-key-set-kimi", "ai.openai"))
        from arx import accounts
        self.assertTrue(selfprotect.dest_covered(accounts._slug("export add mi_hook"), "export.mi_hook.url"))
        self.assertFalse(selfprotect.dest_covered("export-add-otro", "export.mi_hook.url"))
        self.assertTrue(selfprotect.dest_covered("intel-abuseipdb-key", "intel.abuseipdb"))
        self.assertTrue(selfprotect.dest_covered("setup", "notify.telegram_bot_token"))
        self.assertFalse(selfprotect.dest_covered("witness-add", "notify.telegram_bot_token"))
        self.assertFalse(selfprotect.dest_covered("ai-key-set-", "ai.openai"))


class _Dest(_Gate):
    def setUp(self):
        super().setUp()
        unit = tempfile.NamedTemporaryFile(delete=False)
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        p = mock.patch.object(gate, "UNIT_PATH", unit.name)
        p.start()
        self.addCleanup(p.stop)
        selfprotect._dest_memo.forget()
        self.addCleanup(selfprotect._dest_memo.forget)
        selfprotect._dest_told.clear()
        self.addCleanup(selfprotect._dest_told.clear)
        self.put(openai=OPENAI, telegram_bot_token="123:abc")

    def put(self, **values):
        sec = config.load_secrets()
        sec.update(values)
        config.save_secrets(sec)

    def check(self, entry, value):
        return self.ask({"op": "dest_check", "entry": entry, "value": value})


class TheFirstTimeWhatIsThereIsTaken(_Dest):
    def test_taken_said_and_never_the_secret(self):
        self.start()
        self.assertIn("self_dest_taken", self.events())
        prints = self.k.auth["dest_prints"]
        self.assertEqual(sorted(prints), ["ai.openai", "notify.telegram_bot_token"])
        self.assertNotIn(OPENAI, json.dumps(self.k._auth_body()))
        self.assertTrue(self.check("ai.openai", OPENAI)["match"])
        self.assertFalse(self.check("ai.openai", OTHER)["match"])

    def test_kept_across_a_restart(self):
        self.start()
        self.k._persist_auth()
        self.put(openai=OTHER)                                 # a mano, con el gate parado
        self.start()
        self.assertFalse(self.check("ai.openai", OTHER)["match"])
        self.assertTrue(self.check("ai.openai", OPENAI)["match"])

    def test_without_a_state_to_believe_nothing_is_vouched(self):
        self.start()
        self.k.auth.pop("dest_prints", None)
        self.k._dest_baseline(strict=True)
        self.assertEqual(self.k.auth["dest_prints"], {})
        self.assertFalse(self.check("ai.openai", OPENAI)["match"])


class ByHandItIsNotUsed(_Dest):
    def test_a_changed_key_is_not_used_and_is_said(self):
        self.start()
        self.put(openai=OTHER)                                 # root sin cuenta
        self.k._dest_watch()
        self.k._dest_watch()
        self.assertEqual(self.events().count("self_dest_unvouched"), 1)
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.assertIsNone(config.get_api_key("openai"))
            self.assertIsNone(config.get_api_key("openai"))
        self.assertEqual(err.getvalue().count("ai.openai"), 1)  # una vez
        self.assertIn("arx protect adopt", err.getvalue())

    def test_the_others_go_on(self):
        self.start()
        self.put(telegram_bot_token="999:otro")
        with mock.patch("sys.stderr"):
            self.assertIsNone(notify.bot_token())
            self.assertNotIn("telegram", notify.channels({"notify": {"telegram_chat_id": 5}}))
            self.assertEqual(config.get_api_key("openai"), OPENAI)   # lo avalado sigue valiendo

    def test_the_finding_says_how_to_accept_it(self):
        got = selfprotect.findings([{"at": 0, "action": "self_dest_unvouched", "entries": ["ai.openai"]}])
        self.assertEqual(got[0]["sev"], "high")
        self.assertIn("ai.openai", got[0]["detail"])
        self.assertIn("arx protect adopt", got[0]["why"])


class TheOfficialOrderRenewsItsOwn(_Dest):
    def test_ai_key_set_renews_its_provider(self):
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set openai"))
        self.put(openai=OTHER)
        self.assertTrue(self.check("ai.openai", OTHER)["match"])

    def test_but_not_another_one(self):
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="ai key set kimi"))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.put(kimi="sk-kimi-" + "c" * 32, openai=OTHER)
        self.assertTrue(self.check("ai.kimi", "sk-kimi-" + "c" * 32)["match"])
        self.assertFalse(self.check("ai.openai", OTHER)["match"])
        self.assertIn("ai.openai", err.getvalue())

    def test_removing_is_always_taken(self):
        self.start()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="witness add"))
        sec = config.load_secrets()
        sec.pop("telegram_bot_token")
        config.save_secrets(sec)
        self.assertNotIn("notify.telegram_bot_token", self.k.auth["dest_prints"])

    def test_adopt_takes_them_all(self):
        self.start()
        self.put(openai=OTHER)
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="protect adopt", creds=True))
        from arx import accounts
        d = self.ask({"op": "diff", "grant": accounts._GATE["grant"]})
        self.assertEqual(d["dest"], ["ai.openai"])
        self.assertTrue(self.ask({"op": "dest_wrote", "grant": accounts._GATE["grant"]})["ok"])
        self.assertTrue(self.check("ai.openai", OTHER)["match"])


if __name__ == "__main__":
    unittest.main()

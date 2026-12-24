"""0.1.3 · F5: the AI's account dossier: a person's own origins go to the model as net-N (with the country, if Arx
already knows it), never in clear; at most 10 explanations a day per account, and the last one stays a day."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.ai import dossier as ds  # noqa: E402
from arx.ai import privacy  # noqa: E402
from arx.modules import users  # noqa: E402


class PersonalOrigins(unittest.TestCase):
    def test_net_n_with_its_country_and_back(self):
        a = privacy.Anonymizer(True)
        a.personal(["203.0.113.9", "198.51.100.7", "10.0.0.5", "127.0.0.1", "no-es-ip"],
                   info=lambda ip: {"country": "ES"} if ip == "203.0.113.9" else None)
        t = a.text("entró desde 203.0.113.9, desde 198.51.100.7 y desde 10.0.0.5")
        self.assertIn("net-1 (ES)", t)
        self.assertIn("net-2", t)
        self.assertNotIn("203.0.113.9", t)
        self.assertNotIn("198.51.100.7", t)
        self.assertNotIn("10.0.0.5", t)
        self.assertIn("ip-int-1", t)                                       # internal: as always
        self.assertEqual(a.restore("vino de net-1"), "vino de 203.0.113.9")

    def test_without_anonymizing_nothing_changes(self):
        a = privacy.Anonymizer(False)
        a.personal(["203.0.113.9"])
        self.assertEqual(a.text("desde 203.0.113.9"), "desde 203.0.113.9")


class TheDossierSent(unittest.TestCase):
    def test_the_model_never_sees_the_persons_origins(self):
        seen = []

        class Eng:
            last = {"model": "m"}

            def providers_in_order(self):
                return ["p"]

            def ask_json(self, messages, system, schema, name, max_tokens):
                seen.append(messages[0]["content"])
                return {"summary": "vino de net-1", "recommendation": "nada"}, "p", "ok"

        a = {"name": "bob", "logins": {"origins": ["203.0.113.9"], "last_origin": "203.0.113.9"}}
        fake = mock.Mock(by_id={}, facts=[])
        with mock.patch.object(users, "dossier", return_value=fake), \
                mock.patch.object(ds, "render", return_value="accesos desde 203.0.113.9"), \
                mock.patch("arx.modules.intel.cached", return_value={"country": "PT"}):
            ex = users._explain_ai(a, {}, {"ai": {"anonymize": True}}, Eng())
        self.assertNotIn("203.0.113.9", seen[0])
        self.assertIn("net-1 (PT)", seen[0])
        self.assertEqual(ex["summary"], "vino de 203.0.113.9")             # on the server, the address itself


class QuotaAndCache(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}),
                  mock.patch.object(users, "_is_root", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def test_ten_a_day_and_the_last_one_stays_a_day(self):
        a = {"name": "bob"}
        with mock.patch.object(users, "_explain_ai", return_value={"by": "ai", "summary": "s"}) as ai:
            got = [users.explain_ai(a, {}) for _ in range(users.EXPLAIN_DAILY + 1)]
        self.assertEqual(ai.call_count, users.EXPLAIN_DAILY)
        self.assertIsNone(got[-1])
        self.assertEqual(users.explain_left("bob"), 0)
        self.assertEqual(users.explain_cached("bob")["summary"], "s")
        import time
        self.assertIsNone(users.explain_cached("bob", now=time.time() + users.EXPLAIN_KEEP_S + 5))
        self.assertEqual(users.explain_left("bob", now=time.time() + 86400), users.EXPLAIN_DAILY)
        later = time.time() + 86400
        with mock.patch.object(users, "_explain_ai", return_value={"by": "ai", "summary": "otra"}), \
                mock.patch.object(users.time, "time", return_value=later):
            self.assertIsNotNone(users.explain_ai(a, {}))                  # a new day, a new quota

    def test_the_chat_shows_the_ais_if_there_is_one(self):
        ex = {"by": "ai", "summary": "la IA dice que bob entró desde 203.0.113.9", "does_not_fit": [],
              "recommendation": "nada"}
        with mock.patch.object(users, "_find", return_value={"name": "bob"}), \
                mock.patch.object(users, "explain_cached", return_value=ex):
            t = users.chat_explain("bob", {"accounts": []})
        self.assertIn("la IA dice", t)
        self.assertNotIn("203.0.113.9", t)
        self.assertNotIn("sudo arx users explain", t)


if __name__ == "__main__":
    unittest.main()

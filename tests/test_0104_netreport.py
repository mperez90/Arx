"""rc10 · banear y avisar a la red: el tercer estado de un bloqueo sin plazo. El informe no lleva nada del servidor.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import netreport, response  # noqa: E402


class Share(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        response._save_blocks([
            {"fp": "c2aaaaaaaa", "kind": "c2_contact", "decision": "pending", "group": "intrusion:test",
             "detail": "C2 de la intrusión en test: 195.24.237.240:80", "applied_at": "2026-12-10T00:29:27+00:00",
             "revert": {"tool": "nft_c2", "ip": "195.24.237.240", "port": 80}, "expires_at": None},
            {"fp": "orbbbbbbbb", "kind": "auth_bruteforce", "decision": "pending", "group": "intrusion:test",
             "origin_of": "test", "detail": "origen", "applied_at": "2026-12-10T00:29:27+00:00",
             "revert": {"tool": "nft_ip", "ip": "10.20.0.15"}, "expires_at": None}])

    def test_share_makes_permanent_and_queues_a_report_without_anything_of_the_server(self):
        ok, msg = response.decide_blocks("intrusion:test", "shared", "telegram")
        self.assertTrue(ok, msg)
        self.assertTrue(all(b["decision"] == "permanent" and b.get("shared") for b in response._load_blocks()))
        q = netreport.pending()
        self.assertEqual([(r["kind"], r["ip"], r.get("port")) for r in q], [("c2", "195.24.237.240", 80)])   # la IP
        text = json.dumps(q)                                                                     # privada, no
        for leak in ("test", "intrusión", "HTV", "/var", "10.20.0.15"):
            self.assertNotIn(leak, text)
        self.assertEqual(q[0]["reason"], "confirmed_intrusion_c2")

    def test_sending_empties_the_queue_and_a_failure_waits(self):
        response.decide_blocks("intrusion:test", "shared", "terminal")
        sent = []
        res = netreport.send_due({}, now=1000.0, post=lambda url, body: sent.append(body) or False)
        self.assertEqual(res["sent"], 0)
        self.assertEqual(netreport.send_due({}, now=2000.0, post=lambda url, body: True)["sent"], 0)   # espera
        self.assertEqual(netreport.send_due({}, now=1000.0 + netreport.RETRY_S + 1,
                                            post=lambda url, body: True)["sent"], 1)
        self.assertEqual(netreport.pending(), [])

    def test_preview_sends_nothing(self):
        hits = response._decidable_matches("intrusion:test", response._load_blocks())
        text = netreport.preview_text([r for r in (netreport.build(b) for b in hits) if r])
        self.assertIn("195.24.237.240", text)
        self.assertEqual(netreport.pending(), [])
        self.assertEqual(config.read_json(netreport._queue_path(), []), [])



class OnlyThatIntrusion(unittest.TestCase):
    def test_only_hashes_quarantined_by_that_intrusion(self):
        from unittest import mock
        items = [{"sha256": "a" * 64, "bfp": "intrusion:backup"}, {"sha256": "b" * 64, "bfp": None},
                 {"sha256": "c" * 64, "bfp": "intrusion:test"}, {"sha256": "d" * 64}]
        with mock.patch.object(response, "list_quarantine", return_value=items):
            self.assertEqual(netreport._quarantine_hashes("intrusion:backup"), ["a" * 64])
            self.assertEqual(netreport._quarantine_hashes("c2:x"), [])

if __name__ == "__main__":
    unittest.main()

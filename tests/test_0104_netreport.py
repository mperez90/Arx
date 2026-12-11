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

    def test_share_makes_permanent_and_hands_it_to_the_network_without_anything_of_the_server(self):
        from unittest import mock
        from arx.modules import peers
        cfg = {"network": {"participate": True}}
        with mock.patch.object(config, "load_config", lambda: cfg):
            ok, msg = response.decide_blocks("intrusion:test", "shared", "telegram")
        self.assertTrue(ok, msg)
        self.assertTrue(all(b["decision"] == "permanent" and b.get("shared") for b in response._load_blocks()))
        box = peers._load()["outbox"]
        self.assertEqual(set(box), {"195.24.237.240"})          # la IP privada no se informa
        rep = netreport.build(response._load_blocks()[0])
        text = json.dumps(rep)
        for leak in ("test", "intrusión", "HTV", "/var", "10.20.0.15"):
            self.assertNotIn(leak, text)
        self.assertEqual(rep["reason"], "confirmed_intrusion_c2")

    def test_share_without_participating_only_makes_it_permanent(self):
        from unittest import mock
        with mock.patch.object(config, "load_config", lambda: {}):
            ok, msg = response.decide_blocks("intrusion:test", "shared", "terminal")
        self.assertTrue(ok)
        self.assertIn("arx network", msg)

    def test_preview_sends_nothing(self):
        from arx.modules import peers
        hits = response._decidable_matches("intrusion:test", response._load_blocks())
        text = peers.preview_text({}, hits)
        self.assertIn("195.24.237.240", text)
        self.assertEqual(peers._load().get("outbox") or {}, {})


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

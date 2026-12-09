"""D2: el lado que produce las vacunas (tools/vaccines/feed.py) contra el que las recibe (`arx vaccines`). Lo que un
señuelo confirma llega firmado a otro Arx y se aplica; lo que no valida no se firma; una llave ajena, un paquete
repetido o una vacuna hostil no pasan."""
import os

os.environ["ARX_LANG"] = "es"

import importlib.util  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import vaccines  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "arx_feed", os.path.join(os.path.dirname(__file__), "..", "tools", "vaccines", "feed.py"))
feed = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(feed)

NOW = datetime(2026, 12, 9, 18, 0, tzinfo=timezone.utc)
INDICATORS = {"arx_indicators": 1, "attack_kinds": ["intrusion", "auth_bruteforce"],
              "ips": ["185.220.101.4", "8.8.4.4", "10.0.0.5", "8.8.4.4", "203.0.113.7"], "sha256": ["ab" * 32]}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        self.addCleanup(lambda: os.environ.__setitem__("ARX_STATE_DIR", old) if old is not None
                        else os.environ.pop("ARX_STATE_DIR", None))
        for name, value in (("_host_samples", lambda: []), ("_host_bucket", lambda vid: 0)):
            p = mock.patch.object(vaccines, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.pub = feed.keygen(self.d)
        with open(os.path.join(self.d, "asl-vaccines.key")) as f:
            self.secret = bytes.fromhex(f.read().strip())

    def receive(self, sealed, pubkey=None):
        raw = json.dumps(sealed).encode()
        return vaccines.update(fetch=lambda url: raw, pubkey=pubkey or self.pub, cfg={}, now=NOW)


class Producer(Base):
    def test_the_key_is_private_and_never_overwritten(self):
        path = os.path.join(self.d, "asl-vaccines.key")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            feed.keygen(self.d)

    def test_candidates_keep_only_public_single_addresses_and_hashes(self):
        cands = feed.candidates([INDICATORS], "htv-fs01", now=NOW)
        self.assertEqual(len(cands), 1)
        v = cands[0]
        self.assertEqual(v["id"], "decoy.htv-fs01.20261209")
        self.assertNotIn("10.0.0.5", v["iocs"]["ips"])
        self.assertNotIn("203.0.113.7", v["iocs"]["ips"])   # rango de documentación: no es de nadie en internet
        self.assertEqual(len(v["iocs"]["ips"]), len(set(v["iocs"]["ips"])))
        for ip in v["iocs"]["ips"]:
            self.assertTrue(ipaddress.ip_address(ip).is_global)
        self.assertEqual(v["expires"], "2026-12-16T18:00:00+00:00")
        self.assertEqual(vaccines.validate(v, samples=[])[0], "valid")

    def test_a_rebuild_the_same_day_reaches_the_hosts(self):
        """Revisión de código: rehecha a las 18:00 con más IPs, la vacuna del día seguía en la versión 1 y los hosts que
        ya tenían la de las 09:00 la saltaban."""
        morning = feed.candidates([INDICATORS], "htv-fs01", now=NOW.replace(hour=9))
        more = dict(INDICATORS, ips=INDICATORS["ips"] + ["1.1.1.1"])
        evening = feed.candidates([more], "htv-fs01", now=NOW)
        self.assertEqual(morning[0]["id"], evening[0]["id"])
        self.assertGreater(evening[0]["version"], morning[0]["version"])
        first = feed.build(morning, self.secret, now=NOW)
        self.assertEqual(self.receive(first)["applied"], [morning[0]["id"]])
        second = feed.build(evening, self.secret, previous=first, now=NOW)
        self.assertEqual(self.receive(second)["applied"], [evening[0]["id"]])
        self.assertIn("1.1.1.1", vaccines._active()["ips"])

    def test_bad_input_is_refused(self):
        with self.assertRaises(ValueError):
            feed.candidates([{"ips": ["1.2.3.4"]}], "htv-fs01", now=NOW)
        with self.assertRaises(ValueError):
            feed.candidates([INDICATORS], "../x", now=NOW)
        self.assertEqual(feed.candidates([{"arx_indicators": 1, "ips": ["10.1.1.1"]}], "htv-fs01", now=NOW), [])

    def test_what_does_not_validate_is_never_signed(self):
        bad = {"id": "x", "version": 1, "description": "d", "iocs": {"ips": ["10.0.0.0/8"]}}
        with self.assertRaises(ValueError):
            feed.build([bad], self.secret, now=NOW)
        broad = {"id": "y", "version": 1, "description": "d", "iocs": {"ips": ["8.0.0.0/8"]}}
        with self.assertRaises(ValueError):
            feed.build([broad], self.secret, now=NOW)


class EndToEnd(Base):
    def test_what_a_decoy_confirms_protects_another_host(self):
        sealed = feed.build(feed.candidates([INDICATORS], "htv-fs01", now=NOW), self.secret, now=NOW)
        out = self.receive(sealed)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["applied"], ["decoy.htv-fs01.20261209"])
        active = vaccines._active()
        self.assertIn("185.220.101.4", active["ips"])
        self.assertIn("ab" * 32, active["sha"])

    def test_serial_grows_and_an_old_package_is_a_replay(self):
        first = feed.build(feed.candidates([INDICATORS], "htv-fs01", now=NOW), self.secret, now=NOW)
        second = feed.build([], self.secret, previous=first, revoked=["decoy.htv-fs01.20261209"], now=NOW)
        self.assertEqual(feed.verify(second, self.pub)["serial"], 2)
        self.assertTrue(self.receive(first)["ok"])
        out = self.receive(second)
        self.assertEqual(out["revoked"], ["decoy.htv-fs01.20261209"])
        self.assertFalse(self.receive(first)["ok"])   # repetir el antiguo no deshace la retirada

    def test_a_package_from_another_key_is_discarded_unopened(self):
        other = os.urandom(32)
        sealed = feed.build(feed.candidates([INDICATORS], "htv-fs01", now=NOW), other, now=NOW)
        self.assertIsNone(feed.verify(sealed, self.pub))
        out = self.receive(sealed)
        self.assertFalse(out["ok"])
        self.assertEqual(vaccines._active()["ips"], {})

    def test_the_previous_package_must_be_ours(self):
        foreign = feed.build([], os.urandom(32), now=NOW)
        with self.assertRaises(ValueError):
            feed.build([], self.secret, previous=foreign, pubkey=self.pub, now=NOW)

    def test_cli_reads_the_key_from_standard_input_only(self):
        cands = os.path.join(self.d, "c.json")
        with open(cands, "w") as f:
            json.dump(feed.candidates([INDICATORS], "htv-fs01", now=NOW), f)
        out = os.path.join(self.d, "feed.signed.json")
        with mock.patch.object(sys, "stdin", __import__("io").StringIO(self.secret.hex() + "\n")):
            self.assertEqual(feed.main(["build", "--vaccines", cands, "--out", out]), 0)
        with open(out) as f:
            self.assertEqual(feed.verify(json.load(f), self.pub)["serial"], 1)
        with mock.patch.object(sys, "stdin", __import__("io").StringIO("no-es-una-llave\n")):
            with self.assertRaises(SystemExit):
                feed.main(["build", "--vaccines", cands, "--out", out])


if __name__ == "__main__":
    unittest.main()

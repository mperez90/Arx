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
from datetime import datetime, timedelta, timezone  # noqa: E402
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

    def test_a_decoy_package_keeps_the_most_valuable_fifty(self):
        """El señuelo ve cientos de fuerza bruta al día; el paquete lleva como mucho 50 IP (lo que acepta un host),
        primero el C2 y lo de una intrusión confirmada."""
        brute = [f"45.{i // 250}.{i % 250}.7" for i in range(300)]
        ind = {"arx_indicators": 1, "ips": brute + ["91.92.93.94", "77.239.124.217"],
               "ips_by_kind": {"auth_bruteforce": brute, "c2_contact": ["91.92.93.94"], "intrusion": ["77.239.124.217"]}}
        v = feed.candidates([ind], "htv-fs01", now=NOW, ttl_hours=48, max_ips=50)[0]
        self.assertEqual(len(v["iocs"]["ips"]), 50)
        self.assertIn("91.92.93.94", v["iocs"]["ips"])
        self.assertIn("77.239.124.217", v["iocs"]["ips"])
        self.assertEqual(vaccines.validate(v, samples=[])[0], "valid")
        self.assertIsNone(vaccines._decoy_problem(v))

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


class DecoyChannel(Base):
    """D2 «B» (decisión de Mauricio, 2026-12-09): lo que confirma un señuelo llega a todos en minutos. La maestra
    delega en la llave del NAS; cada host comprueba las dos firmas y pone sus límites."""

    def setUp(self):
        super().setUp()
        self.nas = os.urandom(32)
        self.nas_pub = feed.ed25519.public_key(self.nas).hex()
        self.deleg = feed.delegate(self.secret, self.nas_pub, 30, 1, now=NOW)
        self.legit = (set(), [])
        p = mock.patch.object(vaccines, "_legit_sources", lambda: self.legit)
        p.start()
        self.addCleanup(p.stop)

    def pkg(self, serial=1, now=NOW, inds=None, deleg=None, secret=None):
        return feed.decoy_feed([inds or INDICATORS], "htv-fs01", secret or self.nas, deleg or self.deleg, serial, now=now)

    def receive_decoy(self, outer, now=NOW):
        raw = json.dumps(outer).encode()
        return vaccines.update_decoy(fetch=lambda url: raw, pubkey=self.pub, cfg={}, now=now)

    def test_a_decoy_finding_reaches_a_host(self):
        out = self.receive_decoy(self.pkg())
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["applied"], ["decoy.htv-fs01.20261209"])
        a = vaccines._active()
        self.assertIn("185.220.101.4", a["ips"])
        self.assertIn("ab" * 32, a["sha"])
        st = vaccines._load()["applied"]["decoy.htv-fs01.20261209"]
        self.assertEqual(st["channel"], "decoy")
        self.assertLessEqual(vaccines._parse(st["expires"]), NOW + timedelta(hours=72))

    def test_an_address_legitimate_here_is_never_blocked_by_a_decoy(self):
        self.legit = ({"8.8.4.4"}, [ipaddress.ip_network("185.220.101.0/24")])
        out = self.receive_decoy(self.pkg())
        self.assertEqual(sorted(out["skipped_ips"]), ["185.220.101.4", "8.8.4.4"])
        self.assertEqual(vaccines._active()["ips"], {})
        self.assertIn("ab" * 32, vaccines._active()["sha"])                  # el hash sí

    def test_networks_rules_and_foreign_ids_are_refused(self):
        for bad in ({"iocs": {"ips": ["185.220.101.0/24"]}}, {"rules": [{"id": "r"}]}, {"id": "x.otra"}):
            v = {"id": "decoy.htv-fs01.1", "version": 1, "description": "d", "iocs": {"ips": ["8.8.4.4"]}, **bad}
            self.assertIsNotNone(vaccines._decoy_problem(v), bad)

    def test_delegation_rules(self):
        late = NOW + timedelta(days=31)
        self.assertFalse(self.receive_decoy(self.pkg(now=late), now=late)["ok"])     # caducada
        other = feed.delegate(os.urandom(32), self.nas_pub, 30, 1, now=NOW)          # de otra maestra
        self.assertFalse(self.receive_decoy(self.pkg(deleg=other))["ok"])
        auto = feed.consensus.seal({"kind": "auto-delegation", "auto_key": self.nas_pub, "serial": 1,
                                    "not_before": NOW.isoformat(), "not_after": (NOW + timedelta(days=5)).isoformat(),
                                    "roster": {}}, self.secret)
        self.assertFalse(self.receive_decoy(self.pkg(deleg=auto))["ok"])            # otro tipo de delegación
        self.assertFalse(self.receive_decoy(self.pkg(secret=os.urandom(32)))["ok"])  # firmado por otra llave
        with self.assertRaises(ValueError):
            feed.delegate(self.secret, self.nas_pub, 31, 1, now=NOW)

    def test_replay_and_stale_packages(self):
        self.assertTrue(self.receive_decoy(self.pkg(serial=5))["ok"])
        self.assertFalse(self.receive_decoy(self.pkg(serial=4))["ok"])               # anterior: repetición
        self.assertEqual(self.receive_decoy(self.pkg(serial=5))["applied"], [])      # el mismo: nada nuevo
        old = self.pkg(serial=6, now=NOW - timedelta(hours=80))
        self.assertEqual(self.receive_decoy(old)["applied"], [])                      # nadie lo renovó: viejo

    def test_the_master_can_revoke_the_nas_key(self):
        self.receive_decoy(self.pkg())
        self.assertTrue(vaccines._active()["ips"])
        manual = feed.build([], self.secret, now=NOW, decoy_revoked=[self.nas_pub])
        out = self.receive(manual)
        self.assertIn("decoy.htv-fs01.20261209", out["revoked"])
        self.assertEqual(vaccines._active()["ips"], {})
        self.assertFalse(self.receive_decoy(self.pkg(serial=2))["ok"])               # y ya no vale

    def test_closed_channel_means_no_polling(self):
        with mock.patch.object(vaccines, "ASL_PUBKEY", ""):
            self.assertFalse(vaccines.decoy_due())
        with mock.patch.object(vaccines, "ASL_PUBKEY", self.pub):
            self.assertTrue(vaccines.decoy_due())
            self.receive_decoy(self.pkg(), now=datetime.now(timezone.utc))
            self.assertFalse(vaccines.decoy_due())


if __name__ == "__main__":
    unittest.main()

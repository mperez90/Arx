"""v0.1.0 · fase 5 · W11: reputación de IP con AbuseIPDB (tu clave) y reportar SOLO si lo activas tú (aviso + palabra).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import explain, intel, response  # noqa: E402

KEY = "a1" * 40
IP = "185.220.101.5"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.calls = []

    def http(self, method, path, params):
        self.calls.append((method, path, dict(params)))
        if path == "check":
            return {"data": {"abuseConfidenceScore": 87, "totalReports": 120, "countryCode": "NL", "isTor": True}}
        return {"data": {"ipAddress": params["ip"], "abuseConfidenceScore": 100}}

    def with_key(self, report=False):
        config.save_secrets({intel.SECRET: KEY})
        if report:
            config.save_config({"intel": {"abuseipdb": {"report": True}}})


class Check(Base):
    def test_nothing_without_a_key(self):
        self.assertFalse(intel.settings()["enabled"])
        self.assertIsNone(intel.check(IP, http=self.http))
        self.assertEqual(self.calls, [])

    def test_public_only_cached_and_budgeted(self):
        self.with_key()
        self.assertIsNone(intel.check("10.0.0.5", http=self.http))
        self.assertIsNone(intel.check("127.0.0.1", http=self.http))
        rep = intel.check(IP, now=1000.0, http=self.http)
        self.assertEqual((rep["score"], rep["reports"], rep["country"], rep["tor"]), (87, 120, "NL", True))
        intel.check(IP, now=1000.0 + 3600, http=self.http)                     # de la caché
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][2], {"ipAddress": IP, "maxAgeInDays": 90})
        config.save_config({"intel": {"abuseipdb": {"daily_checks": 1}}})
        self.assertIsNone(intel.check("185.220.101.6", now=1000.0, http=self.http))   # presupuesto del día
        self.assertEqual(len(self.calls), 1)

    def test_line(self):
        self.assertEqual(intel.line({"score": 87, "reports": 120, "country": "NL", "tor": True}),
                         "AbuseIPDB: 87 % de confianza de abuso, 120 reportes, Tor, NL")
        self.assertIsNone(intel.line(None))

    def test_prefetch_then_annotate(self):
        self.with_key()
        f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": IP}}
        with mock.patch.object(intel, "_http", self.http):
            intel.prefetch([f, {"kind": "integrity", "target": {"path": "/etc/x"}}])
            intel.annotate([f], wait_s=3)
        self.assertEqual(f["target"]["reputation"]["score"], 87)
        text = explain.alert_text(explain._incident_from_pair(f, {"fp": "abc"}))
        self.assertIn("AbuseIPDB: 87 %", text)

    def test_annotate_never_waits_without_a_key(self):
        f = {"kind": "auth_bruteforce", "target": {"ip": IP}}
        t = time.monotonic()
        intel.annotate([f], wait_s=5)
        self.assertLess(time.monotonic() - t, 0.5)
        self.assertNotIn("reputation", f["target"])


class Report(Base):
    def finding(self, svc="ssh"):
        return {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": IP, "service": svc, "user": "admin"},
                "detail": f"brute force on {socket.gethostname()}"}

    def test_off_by_default(self):
        self.with_key()
        self.assertFalse(intel.settings()["report"])
        self.assertFalse(intel.queue_report(self.finding()))

    def test_what_leaves_the_server(self):
        self.with_key(report=True)
        recs = []
        with mock.patch.object(response, "record", recs.append):
            self.assertTrue(intel.report(self.finding("ftp"), now=1000.0, http=self.http))
            self.assertFalse(intel.report(self.finding(), now=1000.0 + 3600, http=self.http))   # una vez al día
            self.assertTrue(intel.report(self.finding(), now=1000.0 + 86401, http=self.http))
        method, path, params = self.calls[0]
        self.assertEqual((method, path), ("POST", "report"))
        self.assertEqual(params["categories"], "5,18")
        self.assertEqual(set(params), {"ip", "categories", "comment"})
        self.assertNotIn(socket.gethostname(), params["comment"])
        self.assertNotIn("admin", params["comment"])
        self.assertIn("FTP", params["comment"])
        self.assertEqual(recs[0]["kind"], "intel_reported")

    def test_only_what_has_a_category_and_a_public_ip(self):
        self.with_key(report=True)
        self.assertFalse(intel.report({"kind": "integrity", "target": {"ip": IP}}, http=self.http))
        self.assertFalse(intel.report({"kind": "auth_bruteforce", "target": {"ip": "192.168.1.9"}}, http=self.http))
        self.assertEqual(self.calls, [])
        self.assertEqual(intel.categories_of({"kind": "port_scan", "target": {}}), (14,))
        self.assertEqual(intel.categories_of({"kind": "credential_guessed", "target": {"service": "smb"}}), (18, 15))


class Cli(Base):
    def run_cli(self, *argv, stdin="", word=None):
        from arx import cli
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stdin", io.StringIO(stdin)), \
                mock.patch("getpass.getpass", lambda prompt="": word or ""):
            try:
                rc = cli.main(list(argv))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue()

    def test_key_then_report_needs_the_warning_and_the_word(self):
        config.save_config({"auth_word": config.hash_word("palabra")})
        rc, out = self.run_cli("intel", "abuseipdb", "--key-stdin", stdin=KEY + "\n")
        self.assertEqual(rc, 0, out)
        self.assertEqual(config.load_secrets()[intel.SECRET], KEY)
        self.assertNotIn(KEY, config.config_path().read_text())
        self.assertIn("Reportar sigue apagado", out)
        rc, out = self.run_cli("intel", "abuseipdb", "--report", "on", word="mal")
        self.assertEqual(rc, 1)
        self.assertIn("se vuelve público", out)                       # el aviso sale antes de pedir nada
        self.assertFalse(intel.settings()["report"])
        rc, out = self.run_cli("intel", "abuseipdb", "--report", "on", word="palabra")
        self.assertEqual(rc, 0, out)
        self.assertTrue(intel.settings()["report"])
        rc, _ = self.run_cli("intel", "abuseipdb", "--report", "off")
        self.assertFalse(intel.settings()["report"])

    def test_bad_key_and_off(self):
        rc, out = self.run_cli("intel", "abuseipdb", "--key-stdin", stdin="short\n")
        self.assertEqual(rc, 1)
        self.with_key()
        rc, _ = self.run_cli("intel", "abuseipdb", "--off")
        self.assertEqual(rc, 0)
        self.assertNotIn(intel.SECRET, config.load_secrets())
        rc, out = self.run_cli("intel")
        self.assertIn("apagado", out)


if __name__ == "__main__":
    unittest.main()

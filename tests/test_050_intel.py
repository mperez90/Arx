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
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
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


def _http_error(code, retry_after=None):
    import email.message
    import urllib.error
    h = email.message.Message()
    if retry_after is not None:
        h["Retry-After"] = str(retry_after)

    def fail(method, path, params):
        raise urllib.error.HTTPError(f"https://api.abuseipdb.com/api/v2/{path}", code, "x", h, None)
    return fail


class Failures(Base):
    """Hallazgo 4 de la revisión: sin caché de fallos ni pausa, una clave mala o el 429 gastaban la cuota del día en
    minutos (cada barrido volvía a pedir las mismas IP) y cada aviso esperaba en balde."""

    def test_bad_key_pauses_everything_and_warns_once(self):
        self.with_key()
        self.assertIsNone(intel.check(IP, now=1000.0, http=_http_error(401)))
        self.assertEqual(intel.pause(1000.0)["why"], "key")
        calls = []
        self.assertIsNone(intel.check("185.220.101.9", now=1060.0,
                                      http=lambda *a: calls.append(a) or {"data": {}}))
        self.assertEqual(calls, [])                                   # en pausa: ni se pide ni gasta cuota
        self.assertEqual(intel._load()["day"].get(time.strftime("%Y-%m-%d", time.gmtime(1000.0))), 1)
        intel.check(IP, now=1000.0 + intel.KEY_PAUSE_S + 1, http=_http_error(403))
        kinds = [k for k in (response._incidents_path().read_text().splitlines()) if "intel_key_rejected" in k]
        self.assertEqual(len(kinds), 1)                               # un aviso al día, no uno por consulta
        intel.clear_pause()                                           # clave nueva
        self.assertIsNone(intel.pause())
        self.assertEqual(intel.check(IP, now=1000.0 + intel.KEY_PAUSE_S + 2, http=self.http)["score"], 87)

    def test_rate_limit_honours_retry_after(self):
        self.with_key()
        intel.check(IP, now=1000.0, http=_http_error(429, retry_after=7200))
        p = intel.pause(1000.0)
        self.assertEqual((p["why"], p["until"]), ("rate", 8200.0))
        self.assertIsNone(intel.pause(8201.0))

    def test_network_failure_is_cached_per_ip_then_backs_off(self):
        self.with_key()

        def down(*a):
            raise OSError("unreachable")
        intel.check(IP, now=1000.0, http=down)
        self.assertIsNone(intel.pause(1000.0))                        # un fallo suelto no pausa todo
        self.assertIsNone(intel.check(IP, now=1010.0, http=self.http))  # pero esa IP no se repite enseguida
        self.assertEqual(self.calls, [])
        self.assertEqual(intel.check(IP, now=1000.0 + intel.MISS_TTL_S + 1, http=self.http)["score"], 87)
        for i in range(3):
            intel.check(f"185.220.102.{i}", now=2000.0 + i, http=down)
        self.assertEqual(intel.pause(2003.0)["why"], "net")
        intel.check("185.220.103.1", now=2000.0 + 3600, http=self.http)
        self.assertIsNone(intel.pause(2000.0 + 3600))                 # una respuesta buena levanta la pausa

    def test_annotate_does_not_wait_for_a_failed_ip(self):
        self.with_key()
        intel._failed(IP, time.time(), None)
        f = {"kind": "auth_bruteforce", "target": {"ip": IP}}
        t = time.monotonic()
        intel.annotate([f], wait_s=5)
        self.assertLess(time.monotonic() - t, 0.5)
        with mock.patch.object(intel, "_enqueue") as enq:
            intel.prefetch([f])
        enq.assert_not_called()

    def test_report_not_lost_when_rate_limited(self):
        self.with_key(report=True)
        f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": IP, "service": "ssh"}}
        self.assertFalse(intel.report(f, now=1000.0, http=_http_error(429, retry_after=120)))
        self.assertNotIn(IP, intel._load()["reported"])
        self.assertFalse(intel.report(f, now=1060.0, http=self.http))   # aún en pausa
        self.assertTrue(intel.report(f, now=1200.0, http=self.http))
        self.assertFalse(intel.report(f, now=1300.0, http=_http_error(422)))  # ya reportada hoy: ni se pide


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
                mock.patch("arx.config.read_word", lambda prompt="": word or ""):
            try:
                rc = cli.main(list(argv))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue()

    def test_key_then_report_needs_the_warning_and_the_word(self):
        config.save_config({"auth_word": config.hash_word("palabra")})
        rc, out = self.run_cli("intel", "abuseipdb", "--key-stdin", stdin=KEY + "\n", word="mal")
        self.assertEqual(rc, 1)
        self.assertNotIn(intel.SECRET, config.load_secrets())          # rechazado: la clave tampoco se guarda
        rc, out = self.run_cli("intel", "abuseipdb", "--key-stdin", stdin=KEY + "\n", word="palabra")
        self.assertEqual(rc, 0, out)
        self.assertEqual(config.load_secrets()[intel.SECRET], KEY)
        other = "b" * len(KEY)                                       # cambiarla, sin que cambie la configuración: igual
        self.assertEqual(self.run_cli("intel", "abuseipdb", "--key-stdin", stdin=other + "\n", word="mal")[0], 1)
        self.assertEqual(config.load_secrets()[intel.SECRET], KEY)
        self.assertEqual(self.run_cli("intel", "abuseipdb", "--off", word="mal")[0], 1)     # y olvidarla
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
        rc, _ = self.run_cli("intel", "abuseipdb", "--report", "off", word="palabra")
        self.assertFalse(intel.settings()["report"])

    def test_the_crowdsec_key_needs_the_word_every_time(self):
        from arx.modules import crowdsec
        config.save_config({"auth_word": config.hash_word("palabra")})
        with mock.patch.object(crowdsec, "fetch", lambda first: {"new": []}), mock.patch.object(crowdsec, "flush", lambda: None):
            for word, key, kept in (("mal", "k" * 40, None), ("palabra", "k" * 40, "k" * 40), ("mal", "z" * 40, "k" * 40)):
                rc, _ = self.run_cli("intel", "crowdsec", "--key-stdin", stdin=key + "\n", word=word)
                self.assertEqual((rc, config.load_secrets().get(crowdsec.SECRET)), (0 if word == "palabra" else 1, kept))
            for word, kept in (("mal", "k" * 40), ("palabra", None)):
                rc, _ = self.run_cli("intel", "crowdsec", "--off", word=word)
                self.assertEqual((rc, config.load_secrets().get(crowdsec.SECRET)), (0 if kept is None else 1, kept))

    def test_bad_key_and_off(self):
        rc, out = self.run_cli("intel", "abuseipdb", "--key-stdin", stdin="short\n")
        self.assertEqual(rc, 1)
        self.with_key()
        config.save_config({"auth_word": config.hash_word("palabra"), "intel": {"abuseipdb": {"report": True}}})
        rc, _ = self.run_cli("intel", "abuseipdb", "--off", word="mal")
        self.assertEqual(rc, 1)
        self.assertIn(intel.SECRET, config.load_secrets())             # rechazado: nada se olvida
        rc, _ = self.run_cli("intel", "abuseipdb", "--off", word="palabra")
        self.assertEqual(rc, 0)
        self.assertNotIn(intel.SECRET, config.load_secrets())
        rc, out = self.run_cli("intel")
        self.assertIn("apagado", out)


if __name__ == "__main__":
    unittest.main()

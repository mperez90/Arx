"""Repros de la RV de D sobre peers.py en 312397c (rc11b), en rojo antes del arreglo.

  HZ#2  legit_since salía de la fecha de sellado de la base (y de una clave que la base real no tiene en ese sitio), no
        del primer acceso aceptado desde esa IP: una IP aceptada ayer podía vetar como «origen de siempre».
  HZ#11 _http_get/_http_post daban por buena cualquier URL que empezara por «http://127.0.0.1» (127.0.0.1.evil…,
        127.0.0.1@evil…): HTTP en claro a otro sitio. Y _http_get seguía redirecciones.
  HZ#12 un 2xx del relevo con otro case_id dejaba la entrada «held» para siempre.
  HZ#13 una clave muerta en locale_es.
  HZ#14 preview_text ejecutaba el sandbox con las muestras para enseñar una vista previa.
  HZ#18 (nit) y, sin ese veredicto, la cabecera ya no podía decir «exactamente lo que se enviaría».
"""
import base64
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx import config, consensus, jury  # noqa: E402
from arx.modules import baseline, peers, response, sensors  # noqa: E402

NOW = 1_765_400_000.0
IP = "185.220.101.50"
DAY = 86400


class _Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            os.makedirs(os.environ[k], exist_ok=True)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.cfg = {"network": {"participate": True, "worker_url": "https://w.example/network/v1"},
                    "providers": {"kimi": "kimi-k3"}}


def _real_base(sealed_days_ago: float, logins) -> dict:
    """Una base como la guarda baseline (la fecha de sellado va en meta)."""
    sealed = datetime.fromtimestamp(NOW - sealed_days_ago * DAY, timezone.utc).isoformat()
    return {"meta": {"created": sealed, "sealed": True, "sealed_at": sealed}, "sets": {"login_users": list(logins)}}


# ── HZ#2 ─────────────────────────────────────────────────────────────────────
class LegitSinceIsTheFirstAcceptedLogin(_Isolated):

    def _know(self, base, first):
        with mock.patch.object(baseline, "load", lambda: base), \
                mock.patch.object(sensors, "first_accepted_login", lambda ip, **kw: first if ip == IP else None,
                                  create=True):
            return peers.local_knowledge(IP, NOW)

    def test_the_real_baseline_gives_the_first_login_not_the_seal(self):
        know = self._know(_real_base(40, [f"ana@{IP}"]), NOW - 2 * DAY)
        self.assertEqual(know["legit_since"], NOW - 2 * DAY)

    def test_without_a_first_accepted_login_on_record_there_is_no_legit_since(self):
        sealed = datetime.fromtimestamp(NOW - 40 * DAY, timezone.utc).isoformat()
        for base in (_real_base(40, [f"ana@{IP}"]), {"sealed_at": sealed, "sets": {"login_users": [f"ana@{IP}"]}}):
            with self.subTest(base=sorted(base)):
                self.assertIsNone(self._know(base, None)["legit_since"])

    def test_a_first_login_on_record_but_not_learned_is_not_legit(self):
        self.assertIsNone(self._know(_real_base(40, ["ana@198.51.100.7"]), NOW - 30 * DAY)["legit_since"])

    def test_an_ip_accepted_two_days_ago_on_a_long_sealed_host_cannot_veto(self):
        rep_sec = (7001).to_bytes(4, "big") * 8
        from arx import ed25519
        rep_pk = ed25519.public_key(rep_sec).hex()
        me = peers.identity()
        report = {"ctx": "arx-report-v1", "net": "prod", "node": rep_pk, "at": int(NOW) - 3600,
                  "target": {"type": "ip", "value": IP}, "kind": "origin", "tactics": ["TA0001", "T1110"],
                  "timeline": [{"code": "bruteforce", "n": 300, "dt": 0}, {"code": "access", "n": 1, "dt": 600}],
                  "samples": [], "ai": {"verdict": "confirm", "confidence": 90}}
        sealed = {"node": rep_pk, **consensus.seal(report, rep_sec)}
        payload = base64.b64decode(sealed["payload"])
        cid = jury.case_id(payload)
        import hashlib
        panel = {"case_id": cid, "report_hash": hashlib.sha256(payload).hexdigest(), "target": report["target"],
                 "kind": "origin", "round": jury.drand_round(report["at"]), "randomness": "b" * 64,
                 "pool_root": "c" * 64, "pool_size": 50, "n": 7, "need": 5, "deadline": int(NOW) + DAY,
                 "panel": [{"node": me["node"], "x25519": me["x25519"]}]}
        sent = []

        def post(url, body):
            if url.endswith("/case"):
                return 200, {"ok": True, "report": sealed, "samples": []}
            sent.append(body)
            return 200, {"ok": True}

        with mock.patch.object(baseline, "load", lambda: _real_base(40, [f"ana@{IP}"])), \
                mock.patch.object(sensors, "first_accepted_login", lambda ip, **kw: NOW - 2 * DAY, create=True):
            vote = peers.review(self.cfg, panel, me, post=post, now=NOW, judge=lambda f: {"verdict": "insufficient"},
                                analyze=lambda d: {"verdict": "clean"})
        self.assertNotEqual(vote["verdict"], "veto")


class FirstAcceptedLoginFromTheJournal(unittest.TestCase):
    """sensors.first_accepted_login: lo más viejo que guarda el journal de un «Accepted … from <esa IP>» escrito por un
    binario de sshd (el mismo filtro _EXE que el resto)."""

    @staticmethod
    def entry(ts, msg, exe="/usr/sbin/sshd"):
        e = {"__REALTIME_TIMESTAMP": str(int(ts * 1_000_000)), "MESSAGE": msg, "_COMM": "sshd"}
        if exe:
            e["_EXE"] = exe
        return json.dumps(e)

    def _first(self, lines, ip=IP):
        calls = []

        def run(args, timeout=0):
            calls.append(args)
            return "\n".join(lines)

        with mock.patch.object(runcmd, "tool", lambda name: "/usr/bin/journalctl"), \
                mock.patch.object(sensors.os.path, "exists", lambda p: True), \
                mock.patch.object(sensors, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"]), \
                mock.patch.object(sensors.recon, "_run", run):
            return sensors.first_accepted_login(ip), calls

    def test_the_oldest_real_sshd_acceptance_from_that_exact_ip(self):
        t = NOW - 20 * DAY
        first, calls = self._first([
            self.entry(t - 5 * DAY, f"Accepted password for ana from {IP} port 4022 ssh2", exe="/usr/bin/logger"),
            self.entry(t - 4 * DAY, f"Accepted password for ana from {IP} port 4022 ssh2", exe=None),
            self.entry(t - 3 * DAY, "Accepted publickey for ana from 185.220.101.5 port 4022 ssh2"),
            self.entry(t - 2 * DAY, f"Failed password for ana from {IP} port 4022 ssh2"),
            self.entry(t, f"Accepted publickey for ana from {IP} port 4022 ssh2: ED25519 SHA256:x"),
            self.entry(t + DAY, f"Accepted password for root from {IP} port 1 ssh2"),
        ])
        self.assertEqual(first, t)
        self.assertTrue(any("--grep" in a or any(str(x).startswith("--grep") for x in a) for a in calls), calls)

    def test_ipv6_is_compared_as_an_address(self):
        first, _ = self._first([self.entry(NOW - DAY, "Accepted publickey for ana from 2001:DB8:0:0::1 port 2 ssh2")],
                               ip="2001:db8::1")
        self.assertEqual(first, NOW - DAY)

    def test_nothing_on_record_or_no_journal_is_none(self):
        self.assertEqual(self._first([])[0], None)
        with mock.patch.object(runcmd, "tool", lambda name: None):
            self.assertIsNone(sensors.first_accepted_login(IP))
        self.assertIsNone(sensors.first_accepted_login("not an ip"))


# ── HZ#11 ────────────────────────────────────────────────────────────────────
class OnlyHttpsOrTheRealLoopback(unittest.TestCase):

    def setUp(self):
        self.opened = []

        class _Resp:
            status = 200

            def read(self, n=-1):
                return b'{"ok": true}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(req, timeout=0):
            self.opened.append(req.full_url)
            return _Resp()

        for target in (mock.patch.object(peers._NO_REDIRECT, "open", side_effect=opener),
                       mock.patch.object(peers.urllib.request, "urlopen", side_effect=opener)):
            target.start()
            self.addCleanup(target.stop)

    def test_lookalikes_of_the_loopback_are_refused_before_any_connection(self):
        for url in ("http://127.0.0.1.evil.example/network/v1/beat", "http://127.0.0.1@evil.example/x",
                    "http://127.0.0.1:8787@evil.example/x", "http://127.0.0.1%2eevil.example/x",
                    "http://127.0.0.10/x", "http://127.0.0.1evil/x", "http://localhost/x", "http://[::1]/x",
                    "ftp://127.0.0.1/x", "file:///etc/passwd", "http:/127.0.0.1/x"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    peers._http_post(url, {})
                with self.assertRaises(ValueError):
                    peers._http_get(url)
        self.assertEqual(self.opened, [])

    def test_https_and_the_real_loopback_go_through(self):
        for url in ("https://telemetry.adsyslabs.com/network/v1/beat", "http://127.0.0.1:8787/network/v1/beat",
                    "http://127.0.0.1/vaccines/network-panels.json"):
            with self.subTest(url=url):
                peers._http_post(url, {})
                peers._http_get(url)
        self.assertEqual(len(self.opened), 6)


class GetDoesNotFollowRedirects(unittest.TestCase):

    def test_a_redirect_is_not_followed(self):
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                hits.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    body = b'{"followed": true}'
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            peers._http_get(f"http://127.0.0.1:{srv.server_port}/start", timeout=5)
        cm.exception.close()
        self.assertEqual(hits, ["/start"])


# ── HZ#12 ────────────────────────────────────────────────────────────────────
class RelayAnswersAnotherCaseId(_Isolated):

    def setUp(self):
        super().setUp()
        self.me = peers.identity()
        self.obj = {"ctx": "arx-report-v1", "net": "prod", "node": self.me["node"], "at": int(NOW),
                    "target": {"type": "ip", "value": IP}, "kind": "origin", "tactics": ["TA0001", "T1110"],
                    "timeline": [{"code": "bruteforce", "n": 300, "dt": 0}], "samples": [],
                    "ai": {"verdict": "confirm", "confidence": 80}}
        self.local = jury.case_id(consensus.canonical(self.obj))
        self.stored = {}       # lo que el relevo guarda de verdad, por su id
        self.has_it = True     # ¿lo tiene bajo el id que calcula este host?
        self.prepared = 0
        st = peers._load()
        st["outbox"] = {IP: {"state": "candidate", "block": {"kind": "auth_bruteforce"}, "tried": 0}}
        peers._save(st)
        p = mock.patch.object(peers, "prepare", side_effect=self._prepare)
        p.start()
        self.addCleanup(p.stop)

    def _prepare(self, cfg, entry, ident, now, judge, analyze):
        self.prepared += 1
        return dict(self.obj, at=int(now)), [], ""

    def post(self, url, body):
        path = url.rsplit("/", 1)[-1]
        if path == "report":
            payload = base64.b64decode(body["payload"])
            if self.has_it:
                self.stored[jury.case_id(payload)] = body
            return 200, {"ok": True, "case_id": "0" * 64}
        if path == "case":
            req = consensus.unseal(body, body["node"])
            rep = self.stored.get(req["case_id"])
            return (200, {"ok": True, "report": rep, "samples": []}) if rep else (404, {"error": "case"})
        return 200, {"ok": True}

    def _cycle(self, now):
        return peers.participate(self.cfg, post=self.post, fetch=lambda url: b"{}", now=now,
                                 judge=lambda f: {"verdict": "confirm"}, master="")

    def test_if_the_relay_holds_the_report_under_this_hosts_id_it_is_sent(self):
        self._cycle(NOW)
        entry = peers._load()["outbox"][IP]
        local = jury.case_id(consensus.canonical(dict(self.obj, at=int(NOW))))
        self.assertEqual((entry["state"], entry.get("case_id")), ("sent", local))
        self.assertEqual(entry.get("relay_case_id"), "0" * 64)

    def test_if_it_does_not_the_entry_is_retried_and_never_lost(self):
        self.has_it = False
        self._cycle(NOW)
        entry = peers._load()["outbox"][IP]
        self.assertEqual(entry["state"], "candidate", entry)
        self.assertEqual(entry.get("relay_case_id"), "0" * 64)
        self._cycle(NOW + peers.SEND_RETRY_S)
        self.assertEqual(self.prepared, 2)
        self.assertIn(IP, peers._load()["outbox"])

    def test_after_a_few_mismatches_it_stops_spending_ai_and_says_why_still_in_the_outbox(self):
        self.has_it = False
        for i in range(peers.MAX_MISMATCHES + 3):
            self._cycle(NOW + i * peers.SEND_RETRY_S)
        entry = peers._load()["outbox"][IP]
        self.assertEqual(self.prepared, peers.MAX_MISMATCHES)
        self.assertEqual(entry["state"], "held")
        self.assertIn("another case id", entry["why"])


# ── HZ#13 ────────────────────────────────────────────────────────────────────
class NoDeadLocaleKey(unittest.TestCase):

    def test_the_old_preview_header_is_gone(self):
        # su única usuaria era netreport.preview_text, que nadie llama (la vista previa es la de peers)
        from arx import locale_es
        from arx.modules import netreport
        self.assertNotIn("This is exactly what would be sent to the Arx network (nothing else from your server):",
                         locale_es.ES)
        self.assertFalse(hasattr(netreport, "preview_text"))

    def test_every_network_preview_key_is_used(self):
        from arx import locale_es
        src = open(peers.__file__, encoding="utf-8").read()
        for key in locale_es.ES:
            if "Arx network" in key and "would be sent" in key:
                self.assertIn(key.split("{")[0][:40], src, key)


# ── HZ#14 ────────────────────────────────────────────────────────────────────
class PreviewDoesNotRunTheSandbox(_Isolated):

    def _preview(self):
        """(texto de la vista previa, lo que se pasó al sandbox, la muestra ELF de la cuarentena)."""
        response._save_blocks([
            {"fp": "orbbbbbbbb", "kind": "auth_bruteforce", "decision": "pending", "group": "intrusion:test",
             "origin_of": "test", "detail": "origen", "applied_at": "2026-12-10T00:29:27+00:00",
             "revert": {"tool": "nft_ip", "ip": IP}, "expires_at": None}])
        vault = config.state_dir() / "vault"
        vault.mkdir(parents=True, exist_ok=True)
        elf = b"\x7fELF" + b"\x00" * 60
        (vault / "q1").write_bytes(elf)
        from arx.modules import sandbox
        ran = []
        with mock.patch.object(response, "list_quarantine", lambda: [{"id": "q1", "bfp": "intrusion:test"}]), \
                mock.patch.object(sandbox, "analyze_isolated", lambda data: ran.append(data) or {"verdict": "malicious"}):
            text = peers.preview_text(self.cfg, response._load_blocks())
        return text, ran, elf

    def test_preview_lists_the_candidate_samples_without_analysing_them(self):
        text, ran, elf = self._preview()
        self.assertEqual(ran, [], "la vista previa no ejecuta el sandbox")
        import hashlib
        self.assertIn(hashlib.sha256(elf).hexdigest(), text, text)

    def test_hz18_the_preview_does_not_claim_to_be_exact_and_says_the_sandbox_decides(self):
        # sin el veredicto del sandbox, las muestras que saldrían no se saben: no es «exactamente» lo que se enviaría
        from arx import i18n
        for lang, exact in (("es", "exactamente"), ("en", "exactly")):
            with self.subTest(lang=lang):
                i18n.set_lang(lang)
                self.addCleanup(i18n.set_lang, None)
                text, _ran, _elf = self._preview()
                head = text.splitlines()[0].lower()
                self.assertNotIn(exact, head, head)
                self.assertIn("sandbox", head, head)


if __name__ == "__main__":
    unittest.main()

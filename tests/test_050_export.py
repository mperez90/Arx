"""v0.1.0 · fase 5 · W11: el bus de exportación (esquema, formatos, transportes, cursor, Prometheus y CLI).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import http.server  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import socketserver  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from _nohost import no_installed_arx  # noqa: E402
from arx import config  # noqa: E402
from arx.export import formats, runner, schema, sinks, transports  # noqa: E402
from arx.export import prom  # noqa: E402
from arx.modules import attack, logchain, logcursor, response  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        for x in ("s", "c"):
            (self.d / x).mkdir()
        no_installed_arx(self)

    def incident(self, **kw):
        base = {"kind": "incident", "fp": "f97f79c89f", "sev": "high", "detail": "new in listen_ports: tcp 8099",
                "tier": 2, "remediation": "block the port", "reversible": True, "finding_kind": "listen_ports",
                "target": {"proto": "tcp", "port": 8099}, "why": "not in the baseline", "new": True,
                "status": "PENDING (id f97f79)", "pending_id": "f97f79"}
        base.update(kw)
        response.record(base)

    def lines(self):
        return response._incidents_path().read_text().splitlines()


# ── esquema ──────────────────────────────────────────────────────────────────
class SchemaTests(Base):
    def test_incident_to_event(self):
        self.incident()
        obj = json.loads(self.lines()[-1])
        ev = schema.event_of(obj)
        self.assertEqual(ev["schema"], "arx.event/1")
        self.assertEqual(ev["kind"], "listen_ports")
        self.assertEqual(ev["event"], "incident")
        self.assertEqual(ev["sev"], "high")
        self.assertEqual(ev["severity"], 8)
        self.assertEqual(ev["action"]["tier"], 2)
        self.assertEqual(ev["target"], {"proto": "tcp", "port": 8099})
        self.assertRegex(ev["id"], r"^[0-9a-f]+:\d+$")
        self.assertEqual(ev["seq"], obj["logchain"]["seq"])

    def test_every_line_carries_its_chain_id(self):
        self.incident(fp="1")
        self.incident(fp="2")                               # solo la primera línea de la cadena lleva su id escrito
        first, second = (json.loads(l) for l in self.lines()[-2:])
        cid = logchain.head()["id"]
        self.assertNotIn("id", second["logchain"])
        self.assertEqual(schema.event_of(second)["id"], f"{cid}:{second['logchain']['seq']}")
        evs, _bad = runner._events_of(self.lines(), {"name": "t", "type": "json"}, None)
        self.assertTrue(all(e["id"].startswith(cid + ":") for e in evs))

    def test_secrets_and_controls_never_leave(self):
        config.save_secrets({"telegram_bot_token": "123456:SECRETSECRETSECRET"})
        obj = {"kind": "incident", "sev": "crit", "finding_kind": "integrity",
               "detail": "token 123456:SECRETSECRETSECRET\x1b[31m\nfake line",
               "target": {"file": "sudoers", "path": "/etc/sudoers"}}
        ev = schema.event_of(obj)
        self.assertNotIn("SECRETSECRET", json.dumps(ev))
        self.assertNotIn("\x1b", ev["detail"])
        self.assertNotIn("\n", ev["detail"])

    def test_diff_never_exported_evidence_only_on_request(self):
        obj = {"kind": "incident", "sev": "high", "finding_kind": "integrity",
               "evidence": {"path": "/etc/app/.env", "diff": "+DB_PASSWORD=hunter2", "count": 2},
               "target": {"file": "cron"}}
        self.assertNotIn("evidence", schema.event_of(obj))
        ev = schema.event_of(obj, evidence=True)
        self.assertEqual(ev["evidence"], {"path": "/etc/app/.env", "count": 2})
        self.assertNotIn("hunter2", json.dumps(ev))

    def test_mitre(self):
        ev = schema.event_of({"kind": "incident", "sev": "high", "finding_kind": "integrity",
                              "target": {"file": "authorized_keys_root"}})
        self.assertEqual([t["id"] for t in ev["mitre"]], ["T1098.004"])
        self.assertEqual(attack.technique_ids("auth_bruteforce"), ["T1110"])
        self.assertEqual(attack.technique_ids("listen_ports"), [])   # no lo demuestra: sin etiqueta

    def test_every_mapped_technique_has_a_name(self):
        for ids in (*attack.BY_KIND.values(), *attack.BY_GROUP.values(), *(t for _rx, t in attack.BY_PATH)):
            for t in ids:
                self.assertTrue(attack.NAMES.get(t), t)

    def test_current_attack_ids_only(self):
        """ATT&CK v19 revocó Impair Defenses (T1562.x) y Clear Linux or Mac System Logs (T1070.002): un SIEM al día no
        los reconoce. Arx emite los vigentes (v20) y traduce los que traiga una regla Sigma antigua."""
        self.assertEqual(attack.ATTACK_VERSION, "20")
        for ids in (*attack.BY_KIND.values(), *attack.BY_GROUP.values(), *(t for _rx, t in attack.BY_PATH)):
            for t in ids:
                self.assertNotIn(t, attack.REVOKED, t)
        self.assertEqual(attack.technique_ids("firewall_reset"), ["T1686"])
        self.assertEqual(attack.technique_ids("audit_blind"), ["T1685.004"])
        self.assertEqual(attack.technique_ids("log_tamper"), ["T1685.006"])
        self.assertEqual(attack.technique_ids("self_stopped"), ["T1685"])
        self.assertEqual(attack.technique_ids("sigma", {"techniques": ["T1562.001", "T1685", "T1059.004", "x"]}),
                         ["T1685", "T1059.004"])
        for new in attack.REVOKED.values():
            self.assertTrue(attack.NAMES.get(new), new)

    def test_auditd_by_path(self):
        """Medido con Atomic Red Team (lab/attack, Rocky 9): lo que auditd ve en tiempo real salía sin técnica."""
        t = attack.technique_ids
        self.assertEqual(t("auditd", {"paths": ["/root/.ssh/authorized_keys"]}), ["T1098.004"])
        self.assertEqual(t("auditd", {"paths": ["/etc/shadow+", "/etc/shadow"]}), ["T1136.001", "T1098"])
        self.assertEqual(t("auditd", {"paths": ["/etc/sudoers.d/90-x"]}), ["T1548.003"])
        self.assertEqual(t("auditd", {"paths": ["/etc/pam.d/su"]}), ["T1556.003"])
        self.assertEqual(t("auditd", {"paths": ["/etc/cron.d/x"]}), ["T1053.003"])
        self.assertEqual(t("auditd", {"paths": ["/home/a/notes.txt"]}), [])
        self.assertEqual(t("auditd", {}), [])

    def test_records_that_are_not_incidents(self):
        ev = schema.event_of({"kind": "block_lifted", "detail": "1.2.3.4", "by": "operator"})
        self.assertEqual(ev["kind"], "block_lifted")
        self.assertEqual(ev["sev"], "info")
        self.assertEqual(ev["action"], {"by": "operator"})
        self.assertIsNone(schema.event_of({"no": "kind"}))
        self.assertIsNone(schema.event_of(["x"]))

    def test_target_drops_nested_and_unknown(self):
        ev = schema.event_of({"kind": "incident", "sev": "low", "target": {"user": "bob", "secret_blob": "x",
                                                                          "nested": {"a": 1}}})
        self.assertEqual(ev["target"], {"user": "bob"})


# ── formatos ─────────────────────────────────────────────────────────────────
def _ev(**kw):
    ev = {"schema": "arx.event/1", "id": "abc:7", "seq": 7, "at": "2026-12-08T14:08:59+00:00", "host": "h",
          "kind": "auth_bruteforce", "event": "incident", "sev": "high", "severity": 8,
          "detail": "brute force from 203.0.113.9", "fp": "aa11", "target": {"ip": "203.0.113.9", "user": "root"},
          "action": {"tier": 1, "status": "blocked 1 h"}, "mitre": attack.techniques("auth_bruteforce")}
    ev.update(kw)
    return ev


class FormatTests(unittest.TestCase):
    def test_cef_escaping(self):
        out = formats.cef(_ev(kind="a|b", detail="x=y|z\\w\nnew")).decode()
        self.assertTrue(out.startswith("CEF:0|Arx|Arx Core|"))
        self.assertIn("|a\\|b|", out)                      # cabecera: | escapado
        self.assertIn("msg=x\\=y|z\\\\w\\nnew", out)        # extensión: = \ y salto escapados; | no hace falta
        self.assertNotIn("\n", out)
        self.assertIn("src=203.0.113.9", out)
        self.assertIn("suser=root", out)
        self.assertIn("cs1Label=fingerprint cs1=aa11", out)
        self.assertIn("T1110", out)
        self.assertEqual(formats.cef(_ev()).decode().split("|")[6], "8")

    def test_syslog_5424(self):
        msg = formats.syslog_5424(_ev(kind="weird kind\nx"), b'{"a":1}', "auth").decode()
        self.assertRegex(msg, r'^<35>1 2026-12-08T14:08:59\.000\+00:00 \S+ arx \d+ weird_kind_x - \{"a":1\}$')

    def test_syslog_sd_with_pen(self):
        msg = formats.syslog_5424(_ev(fp='a"b]c\\'), b"{}", "local4", pen=32473).decode()
        self.assertTrue(msg.startswith("<163>1 "))
        self.assertIn('[arx@32473 sev="high" kind="auth_bruteforce" fp="a\\"b\\]c\\\\" id="abc:7" mitre="T1110"]', msg)

    def test_syslog_3164(self):
        msg = formats.syslog_3164(_ev(sev="crit"), b"x", "auth").decode()
        self.assertRegex(msg, r"^<34>Dec  8 \d\d:\d\d:\d\d \S+ arx\[\d+\]: x$")

    def test_shrink_keeps_valid_json(self):
        ev = _ev(detail="d" * 5000, why="w" * 3000)
        for limit in (4000, 1000, 300, 120):
            body = formats._shrink(ev, limit)
            json.loads(body)
            self.assertLessEqual(len(body), max(limit, 200))

    def test_slack_no_injected_mentions_or_links(self):
        p = formats.slack([_ev(detail="<!channel> <https://evil.example|click> & co")])
        text = json.dumps(p)
        self.assertNotIn("<!channel>", text)
        self.assertNotIn("<https://evil", text)
        self.assertIn("&lt;!channel&gt;", text)
        self.assertFalse(p["unfurl_links"])

    def test_discord_no_mentions_no_masked_links(self):
        p = formats.discord([_ev(detail="@everyone [click](https://evil.example)")])
        self.assertEqual(p["allowed_mentions"], {"parse": []})
        desc = p["embeds"][0]["description"]
        self.assertIn("\\[click\\]\\(https", desc)

    def test_chat_batches_cap_at_ten(self):
        evs = [_ev(seq=i, id=f"a:{i}") for i in range(25)]
        self.assertEqual(len(formats.discord(evs)["embeds"]), 10)
        self.assertIn("+15", formats.discord(evs)["content"])
        card = formats.teams(evs, extra=3)["attachments"][0]["content"]
        self.assertIn("+18", json.dumps(card))
        self.assertIn("+15", json.dumps(formats.slack(evs)))

    def test_mail_subject_has_no_line_breaks(self):
        s = formats.mail_subject([_ev(detail="a\r\nBcc: victim@example.com")])
        self.assertNotIn("\n", s)
        self.assertNotIn("\r", s)
        self.assertIn("[Arx] HIGH", formats.mail_subject([_ev()]))
        self.assertIn("2 events", formats.mail_subject([_ev(), _ev(sev="crit")]))


# ── transportes ──────────────────────────────────────────────────────────────
class JsonFileTests(Base):
    def test_writes_rotates_and_reopens(self):
        path = self.d / "log" / "events.json"
        f = transports.JsonFile(str(path), max_bytes=1, keep=2)   # tope mínimo real: 1 MiB
        f.max_bytes = 100
        f.write([b'{"a":1}\n'])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        f.write([b"x" * 120 + b"\n"])
        f.write([b'{"b":2}\n'])                                  # ya pasa de 100: rota antes de escribir
        self.assertTrue((self.d / "log" / "events.json.1").exists())
        self.assertEqual(path.read_bytes(), b'{"b":2}\n')
        os.replace(path, self.d / "log" / "moved")              # logrotate externo
        f.write([b'{"c":3}\n'])
        self.assertEqual(path.read_bytes(), b'{"c":3}\n')
        f.close()

    def test_refuses_a_symlink(self):
        (self.d / "log").mkdir()
        target = self.d / "victim"
        target.write_text("keep")
        (self.d / "log" / "events.json").symlink_to(target)
        f = transports.JsonFile(str(self.d / "log" / "events.json"))
        with self.assertRaises(transports.Permanent):
            f.write([b"x\n"])
        self.assertEqual(target.read_text(), "keep")


class _Handler(http.server.BaseHTTPRequestHandler):
    replies: list = []
    got: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _Handler.got.append((self.path, dict(self.headers), body))
        status, headers = _Handler.replies.pop(0) if _Handler.replies else (200, {})
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/hook"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        _Handler.replies, _Handler.got = [], []

    def test_ok_and_classes_of_failure(self):
        self.assertEqual(transports.post(self.url, b"{}"), 200)
        _Handler.replies = [(503, {})]
        with self.assertRaises(transports.Transient):
            transports.post(self.url, b"{}")
        _Handler.replies = [(429, {"Retry-After": "7"})]
        with self.assertRaises(transports.Transient) as cm:
            transports.post(self.url, b"{}")
        self.assertEqual(cm.exception.retry_after, 7.0)
        _Handler.replies = [(400, {})]
        with self.assertRaises(transports.Permanent):
            transports.post(self.url, b"{}")

    def test_redirects_are_not_followed(self):
        _Handler.replies = [(302, {"Location": "http://127.0.0.1:1/elsewhere"})]
        with self.assertRaises(transports.Permanent) as cm:
            transports.post(self.url, b"{}")
        self.assertIn("redirect", str(cm.exception))
        self.assertEqual(len(_Handler.got), 1)

    def test_http_only_to_this_host(self):
        for bad in ("http://example.com/x", "ftp://127.0.0.1/x", "file:///etc/passwd", "https:///nohost", ""):
            with self.assertRaises(transports.Permanent):
                transports.check_url(bad)
        transports.check_url("https://hooks.slack.com/services/x")
        transports.check_url("http://[::1]:8080/x")

    def test_signature_roundtrip(self):
        body = b'{"a":1}'
        sig = transports.signature(b"k", body, ts=1000)
        self.assertTrue(transports.verify_signature(b"k", body, sig, now=1010))
        self.assertFalse(transports.verify_signature(b"k", body + b" ", sig, now=1010))
        self.assertFalse(transports.verify_signature(b"other", body, sig, now=1010))
        self.assertFalse(transports.verify_signature(b"k", body, sig, now=2000))   # viejo: reenvío
        self.assertFalse(transports.verify_signature(b"k", body, "garbage", now=1010))


class _Connect(socketserver.StreamRequestHandler):
    """Un proxy de CONNECT: apunta la cabecera que llega, pide usuario y clave si `need` y abre el túnel."""
    seen: list = []
    need: str | None = None

    def handle(self):
        head = []
        while True:
            line = self.rfile.readline(65536)
            if line in (b"\r\n", b"\n", b""):
                break
            head.append(line.decode("latin-1").rstrip("\r\n"))
        _Connect.seen.append(head)
        auth = [h.split(":", 1)[1].strip() for h in head[1:] if h.lower().startswith("proxy-authorization:")]
        if _Connect.need is not None and auth != [_Connect.need]:
            self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return
        host, port = head[0].split()[1].rsplit(":", 1)
        up = socket.create_connection((host, int(port)), timeout=5)
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.wfile.flush()

        def back():
            try:
                while (b := up.recv(65536)):
                    self.connection.sendall(b)
            except OSError:
                pass
        t = threading.Thread(target=back, daemon=True)
        t.start()
        try:
            while (b := self.connection.recv(65536)):
                up.sendall(b)
        except OSError:
            pass
        finally:
            up.close()
            t.join(5)


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/hook"
        cls.prx = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Connect)
        cls.prx.daemon_threads = True
        threading.Thread(target=cls.prx.serve_forever, daemon=True).start()
        cls.port = cls.prx.server_address[1]

    @classmethod
    def tearDownClass(cls):
        for s in (cls.srv, cls.prx):
            s.shutdown()
            s.server_close()

    def setUp(self):
        _Handler.replies, _Handler.got = [], []
        _Connect.seen, _Connect.need = [], None

    def test_a_proxy_with_user_and_password_gets_them_in_the_connect(self):
        _Connect.need = "Basic " + base64.b64encode("ops:p@ss w:rd".encode()).decode()
        proxy = f"http://ops:p%40ss%20w%3Ard@127.0.0.1:{self.port}"
        self.assertEqual(transports.post(self.url, b'{"a":1}', proxy=proxy), 200)
        self.assertEqual(_Connect.seen[0][0].split()[:2], ["CONNECT", f"127.0.0.1:{self.srv.server_address[1]}"])
        self.assertEqual(len(_Handler.got), 1)
        self.assertEqual(_Handler.got[0][2], b'{"a":1}')
        self.assertNotIn("proxy-authorization", {k.lower() for k in _Handler.got[0][1]})   # solo al proxy

    def test_without_user_the_connect_carries_no_credentials(self):
        self.assertEqual(transports.post(self.url, b"{}", proxy=f"http://127.0.0.1:{self.port}"), 200)
        self.assertFalse([h for h in _Connect.seen[0] if h.lower().startswith("proxy-authorization:")])
        _Connect.need = "Basic " + base64.b64encode(b"ops:x").decode()
        with self.assertRaises(transports.Transient):
            transports.post(self.url, b"{}", proxy=f"http://127.0.0.1:{self.port}")
        self.assertEqual(len(_Handler.got), 1)

    def test_proxy_shapes(self):
        for good in ("http://proxy.example:3128", "http://10.0.0.1:8080/", "http://[2001:db8::1]:3128",
                     "http://proxy.example"):
            self.assertIsNone(transports.proxy_problem(good), good)
        for bad in ("", "https://proxy.example:3128", "socks5://proxy.example:1080", "http://proxy.example:3128/x",
                    "http://proxy.example:3128?a=b", "http://proxy.example:0", "http://proxy.example:99999",
                    "http://proxy example:3128", "http://proxy.example:3128\n", "http://:3128", None,
                    "http://proxy.example:3128#x", 'http://proxy.example:3128"'):
            self.assertIsNotNone(transports.proxy_problem(bad), bad)
        for creds in ("http://u:p@proxy.example:3128", "http://u@proxy.example:3128", "http://@proxy.example:3128"):
            self.assertIn("--proxy-stdin", transports.proxy_problem(creds), creds)
            self.assertIsNone(transports.proxy_problem(creds, with_user=True), creds)
        self.assertIsNotNone(transports.proxy_problem("https://u:p@proxy.example:3128", with_user=True))


class SyslogTests(unittest.TestCase):
    def test_udp(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(2)
        self.addCleanup(rx.close)
        s = transports.Syslog("127.0.0.1", rx.getsockname()[1], "udp")
        s.send([b"<34>1 one", b"<34>1 two"])
        self.assertEqual(rx.recv(100), b"<34>1 one")
        self.assertEqual(rx.recv(100), b"<34>1 two")
        s.close()

    def test_tcp_octet_counting_and_lf(self):
        got = []
        srv = socketserver.TCPServer(("127.0.0.1", 0), type("H", (socketserver.StreamRequestHandler,), {
            "handle": lambda self: got.append(self.rfile.read())}))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        for n, (framing, want) in enumerate((("octet", b"5 hello3 abc"), ("lf", b"hello\nabc\n")), 1):
            s = transports.Syslog("127.0.0.1", port, "tcp", framing)
            s.send([b"hello", b"abc"])
            s.close()
            for _ in range(100):
                if len(got) >= n:
                    break
                time.sleep(0.02)
            self.assertEqual(got[n - 1], want)

    def test_a_connection_the_receiver_closed_is_not_written_into(self):
        conns, got = [], []
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(4)
        self.addCleanup(lsock.close)

        def serve():
            c, _a = lsock.accept()
            got.append(c.recv(100))
            c.close()                                 # el receptor cierra (reinicio de rsyslog, inactividad)
            c2, _a = lsock.accept()
            conns.append(c2)
            got.append(c2.recv(100))
        threading.Thread(target=serve, daemon=True).start()
        s = transports.Syslog("127.0.0.1", lsock.getsockname()[1], "tcp")
        s.send([b"one"])
        for _ in range(100):
            if got:
                break
            time.sleep(0.01)
        time.sleep(0.1)                               # su FIN ya llegó
        s.send([b"two"])                              # sin la comprobación, se escribiría en la muerta y se perdería
        for _ in range(100):
            if len(got) >= 2:
                break
            time.sleep(0.01)
        s.close()
        for c in conns:
            c.close()
        self.assertEqual(got, [b"3 one", b"3 two"])

    def test_unreachable_is_transient(self):
        s = transports.Syslog("127.0.0.1", 1, "tcp")
        with self.assertRaises(transports.Transient):
            s.send([b"x"])

    @unittest.skipUnless(shutil.which("openssl"), "sin openssl")
    def test_tls_verifies_and_pins(self):
        import hashlib
        import ssl
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        crt, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(4)
        self.addCleanup(lsock.close)
        got = []

        def serve():
            for _ in range(4):
                try:
                    c, _a = lsock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(c, server_side=True) as t:
                        got.append(t.recv(100))
                except (OSError, ssl.SSLError):
                    got.append(None)
                finally:
                    c.close()
        threading.Thread(target=serve, daemon=True).start()
        port = lsock.getsockname()[1]
        with self.assertRaises(transports.Permanent):            # CA del sistema: no la conoce
            transports.Syslog("127.0.0.1", port, "tls", server_name="localhost").send([b"x"])
        der = ssl.PEM_cert_to_DER_cert(Path(crt).read_text())
        with self.assertRaises(transports.Permanent):            # CA correcta pero otro pin
            transports.Syslog("127.0.0.1", port, "tls", ca=crt, pin="00" * 32, server_name="localhost").send([b"x"])
        s = transports.Syslog("127.0.0.1", port, "tls", ca=crt, pin=hashlib.sha256(der).hexdigest(),
                              server_name="localhost")
        s.send([b"hi"])
        s.close()
        s = transports.Syslog("127.0.0.1", port, "tls", pin=hashlib.sha256(der).hexdigest())   # solo el pin
        s.send([b"yo"])
        s.close()
        for _ in range(100):
            if b"2 yo" in [g for g in got if g]:
                break
            time.sleep(0.02)
        self.assertIn(b"2 hi", got)
        self.assertIn(b"2 yo", got)


class _Smtp(socketserver.StreamRequestHandler):
    log: list = []

    def handle(self):
        w = self.wfile.write
        w(b"220 test ESMTP\r\n")
        data_mode, buf = False, []
        for raw in self.rfile:
            line = raw.decode().rstrip("\r\n")
            if data_mode:
                if line == ".":
                    _Smtp.log.append("\n".join(buf))
                    data_mode = False
                    w(b"250 queued\r\n")
                else:
                    buf.append(line)
                continue
            cmd = line.split(" ")[0].upper()
            if cmd in ("EHLO", "HELO"):
                w(b"250 test\r\n")
            elif cmd == "DATA":
                data_mode = True
                w(b"354 go\r\n")
            elif cmd == "QUIT":
                w(b"221 bye\r\n")
                return
            else:
                w(b"250 ok\r\n")


class SmtpTests(unittest.TestCase):
    def test_plain_relay_on_loopback_only(self):
        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Smtp)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        _Smtp.log = []
        transports.send_mail("127.0.0.1", srv.server_address[1], "none", "arx@h.example", ["ops@h.example"],
                             "[Arx] HIGH", "body text")
        self.assertIn("Subject: [Arx] HIGH", _Smtp.log[0])
        self.assertIn("Auto-Submitted: auto-generated", _Smtp.log[0])
        with self.assertRaises(transports.Permanent):
            transports.send_mail("smtp.example.com", 25, "none", "a@b", ["c@d"], "s", "b")

    def test_header_injection_is_refused(self):
        with self.assertRaises(transports.Permanent):
            transports.send_mail("127.0.0.1", 1, "none", "a@b", ["c@d"], "x\r\nBcc: evil@example.com", "b")


# ── el motor ─────────────────────────────────────────────────────────────────
class FakeSink(sinks.Sink):
    batch_whole = False

    def __init__(self, spec):
        super().__init__(spec)
        self.got = []
        self.fail: list = []

    def deliver(self, events):
        if self.fail:
            raise self.fail.pop(0)
        self.got += events


class RunnerTests(Base):
    def make(self, **spec):
        spec = {"name": "t", "type": "webhook", "min_sev": "info", **spec}
        w = runner.Worker(spec, (str(config.config_dir()), str(config.state_dir())))
        w.sink = FakeSink(spec)
        return w

    def test_new_destination_starts_at_the_end_then_delivers(self):
        self.incident(detail="old one")
        w = self.make()
        w.step(now=100.0)
        self.assertEqual(w.sink.got, [])                          # el historial no
        self.incident(detail="new one")
        w.step(now=101.0)
        self.assertEqual([e["detail"] for e in w.sink.got], ["new one"])
        st = runner.sink_state("t")
        self.assertEqual(st["sent"], 1)
        self.assertEqual(runner.lag("t"), 0)

    def test_backfill_sends_history(self):
        self.incident(detail="old one")
        w = self.make(backfill=True)
        w.step(now=100.0)
        self.assertEqual([e["detail"] for e in w.sink.got], ["old one"])

    def test_transient_keeps_cursor_and_backs_off(self):
        w = self.make()
        w.step(now=100.0)
        self.incident(detail="a")
        w.sink.fail = [transports.Transient("down")]
        w.step(now=101.0)
        self.assertEqual(w.sink.got, [])
        self.assertGreater(w.next_try, 101.0)
        self.assertEqual(runner.sink_state("t")["last_error"], "down")
        w.step(now=101.5)                                         # aún en espera: nada
        self.assertEqual(w.sink.got, [])
        w.step(now=w.next_try + 0.1)
        self.assertEqual([e["detail"] for e in w.sink.got], ["a"])
        self.assertIsNone(runner.sink_state("t")["last_error"])

    def test_retry_after_is_honoured(self):
        w = self.make()
        w.step(now=100.0)
        self.incident()
        w.sink.fail = [transports.Transient("429", retry_after=42)]
        w.step(now=200.0)
        self.assertAlmostEqual(w.next_try, 242.0)

    def test_permanent_drops_only_that_event(self):
        w = self.make()
        w.step(now=100.0)
        self.incident(detail="a", fp="1")
        self.incident(detail="b", fp="2")
        w.sink.fail = [transports.Permanent("400"), transports.Permanent("400")]
        w.step(now=101.0)
        self.assertEqual([e["detail"] for e in w.sink.got], ["b"])
        self.assertEqual(runner.sink_state("t")["dropped"], 1)

    def test_restart_resumes_without_duplicates(self):
        w = self.make()
        w.step(now=100.0)
        self.incident(detail="a")
        w.step(now=101.0)
        w2 = self.make()                                          # Arx reiniciado
        self.incident(detail="b")
        w2.step(now=102.0)
        self.assertEqual([e["detail"] for e in w2.sink.got], ["b"])

    def test_min_sev_and_kinds(self):
        w = self.make(min_sev="high", exclude_kinds=["port_scan"])
        w.step(now=100.0)
        self.incident(sev="med", detail="low one")
        self.incident(sev="crit", detail="scan", finding_kind="port_scan")
        self.incident(sev="crit", detail="keep")
        w.step(now=101.0)
        self.assertEqual([e["detail"] for e in w.sink.got], ["keep"])
        self.assertEqual(runner.sink_state("t")["skipped"], 2)

    def test_log_cut_and_regrown_is_found_again(self):
        w = self.make()
        w.step(now=100.0)
        for i in range(3):
            self.incident(detail=f"x{i}", fp=str(i))
        w.step(now=101.0)
        self.assertEqual(len(w.sink.got), 3)
        path = response._incidents_path()
        data = path.read_bytes().splitlines(keepends=True)
        path.write_bytes(b"".join(data[:-2]))                     # alguien recorta el final
        self.incident(detail="after", fp="9")                     # la cadena anota el recorte y sigue
        w.step(now=102.0)
        details = [e["detail"] for e in w.sink.got[3:]]
        self.assertIn("after", details)
        self.assertTrue(any(e["kind"] == "log_tamper" for e in w.sink.got[3:]))

    def test_chat_minimum_interval(self):
        w = self.make(type="slack")
        w.step(now=100.0)
        self.incident(detail="a", fp="1")
        w.step(now=101.0)
        self.incident(detail="b", fp="2")
        w.step(now=101.5)                                          # < 2 s desde el anterior
        self.assertEqual(len(w.sink.got), 1)
        w.step(now=w.next_try + 0.01)
        self.assertEqual(len(w.sink.got), 2)

    def test_smtp_digest_waits_but_crit_does_not(self):
        spec = {"name": "m", "type": "smtp", "host": "127.0.0.1", "from": "a@b", "to": ["c@d"], "min_sev": "high"}
        w = runner.Worker(spec, (str(config.config_dir()), str(config.state_dir())))
        sent = []
        w.sink = sinks.SmtpSink(spec)
        w.sink.deliver = lambda evs: sent.append(list(evs))
        w.step(now=100.0)
        self.incident(detail="h1", fp="1")
        w.step(now=101.0)
        self.assertEqual(sent, [])                                  # espera a juntar
        self.incident(detail="h2", fp="2")
        w.step(now=150.0)
        self.assertEqual(sent, [])
        w.step(now=101.0 + sinks.DIGEST_S + 1)
        self.assertEqual([[e["detail"] for e in b] for b in sent], [["h1", "h2"]])
        self.incident(sev="crit", detail="c1", fp="3")
        w.step(now=1000.0)
        self.assertEqual([e["detail"] for e in sent[-1]], ["c1"])

    def test_broken_sink_is_reported(self):
        spec = {"name": "nourl", "type": "slack"}
        w = runner.Worker(spec, (str(config.config_dir()), str(config.state_dir())))
        w.step(now=100.0)
        st = runner.sink_state("nourl")
        self.assertTrue(st["broken"])
        self.assertIn("no URL", st["last_error"])

    def test_pulse_wakes_several_readers(self):
        seen = []
        g0 = logchain.appended.gen
        ts = [threading.Thread(target=lambda: seen.append(logchain.appended.wait(g0, 2))) for _ in range(3)]
        for t in ts:
            t.start()
        time.sleep(0.05)
        self.incident()
        for t in ts:
            t.join(3)
        self.assertEqual(len(seen), 3)
        self.assertTrue(all(g > g0 for g in seen))

    def test_manager_threads_follow_config(self):
        url_spec = {"name": "j", "type": "json", "path": str(self.d / "out" / "e.json"), "min_sev": "info"}
        config.save_config({"export": {"sinks": [url_spec, {"name": "BAD NAME", "type": "json"}]}})
        runner.init_cursor("j")                                   # como hace arx export add
        m = runner.Manager()
        self.addCleanup(m.stop_all)
        m.sync()
        self.assertEqual(sorted(m.workers), ["j"])
        self.incident(detail="to file")
        for _ in range(100):
            p = self.d / "out" / "e.json"
            if p.exists() and b"to file" in p.read_bytes():
                break
            time.sleep(0.05)
        self.assertIn(b"to file", (self.d / "out" / "e.json").read_bytes())
        config.save_config({"export": {"sinks": []}})
        m.sync()
        self.assertEqual(m.workers, {})


# ── Prometheus ───────────────────────────────────────────────────────────────
class PromTests(Base):
    def test_counters_file_and_persistence(self):
        path = self.d / "tf" / "arx.prom"
        path.parent.mkdir()
        spec = {"name": "p", "type": "prometheus", "path": str(path)}
        s = prom.PromSink(spec)
        s.deliver([_ev(), _ev(kind='we"ird\nkind'), _ev(event="block_lifted", action={})])
        text = path.read_text()
        self.assertIn("arx_up 1", text)
        self.assertIn('arx_events_total{sev="high",kind="auth_bruteforce"} 2', text)
        self.assertIn('kind="we\\"ird\\nkind"', text)
        self.assertIn('arx_incident_actions_total{tier="1"} 2', text)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        s2 = prom.PromSink(spec)                                 # reinicio: los contadores siguen
        s2.deliver([_ev()])
        self.assertIn('arx_events_total{sev="high",kind="auth_bruteforce"} 3', path.read_text())

    def test_failed_write_counts_nothing_so_the_retry_counts_once(self):
        """Hallazgo 2 de la revisión: si el fichero no se escribe, el runner reintenta la tanda; contarla antes
        la contaría dos veces."""
        path = self.d / "tf" / "arx.prom"
        path.parent.mkdir()
        spec = {"name": "p", "type": "prometheus", "path": str(path)}
        s = prom.PromSink(spec)
        with mock.patch.object(prom.safepath, "replace_file", return_value="error"):
            with self.assertRaises(transports.Transient):
                s.deliver([_ev()])
        self.assertEqual(s.counters["events"], {})
        self.assertNotIn("p", config.read_json(prom._state_path(), {}) or {})
        s.deliver([_ev()])                                     # el reintento
        self.assertIn('arx_events_total{sev="high",kind="auth_bruteforce"} 1', path.read_text())
        self.assertIn('arx_incident_actions_total{tier="1"} 1', path.read_text())

    def test_close_and_service_stop_say_down(self):
        """Hallazgo 9: node_exporter sirve el último fichero; parado, arx_up no puede seguir en 1."""
        path = self.d / "tf" / "arx.prom"
        path.parent.mkdir()
        spec = {"name": "p", "type": "prometheus", "path": str(path)}
        s = prom.PromSink(spec)
        s.deliver([_ev()])
        self.assertIn("arx_up 1", path.read_text())
        s.close()
        self.assertIn("arx_up 0", path.read_text())
        self.assertIn('arx_events_total{sev="high",kind="auth_bruteforce"} 1', path.read_text())
        s.deliver([_ev()])
        self.assertIn("arx_up 1", path.read_text())
        prom.mark_down({"export": {"sinks": [spec]}})          # lo que hace ExecStopPost (otro proceso)
        self.assertIn("arx_up 0", path.read_text())
        self.assertIn('arx_events_total{sev="high",kind="auth_bruteforce"} 2', path.read_text())

    def test_first_tick_writes_even_right_after_boot(self):
        path = self.d / "tf" / "arx.prom"
        path.parent.mkdir()
        s = prom.PromSink({"name": "p", "type": "prometheus", "path": str(path)})
        s.tick(12.0)                                       # reloj monótono de un host recién arrancado
        self.assertIn("arx_up 1", path.read_text())

    def test_unsafe_path_refused(self):
        (self.d / "real").mkdir()
        os.symlink(self.d / "real", self.d / "link")
        s = prom.PromSink({"name": "p", "type": "prometheus", "path": str(self.d / "link" / "arx.prom")})
        if os.geteuid() == 0:
            self.skipTest("como root el enlace de root es de fiar")
        with self.assertRaises(transports.Permanent):
            s.deliver([_ev()])


# ── CLI y validación ─────────────────────────────────────────────────────────
class CliTests(Base):
    def setUp(self):
        super().setUp()
        config.save_config({"auth_word": config.hash_word("palabra")})
        p = mock.patch("arx.config.read_word", return_value="palabra")
        self.word = p.start()
        self.addCleanup(p.stop)

    def run_cli(self, *argv, stdin=""):
        from arx import cli
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stdin", io.StringIO(stdin)):
            try:
                rc = cli.main(list(argv))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue()

    def test_add_webhook_keeps_url_and_key_out_of_config(self):
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--hmac", "--no-test",
                               stdin="https://hooks.example.com/T0/SECRETPATH\n")
        self.assertEqual(rc, 0, out)
        cfg = config.load_config()
        self.assertNotIn("SECRETPATH", json.dumps(cfg))
        sec = config.load_secrets()
        self.assertEqual(sec["export_ops_url"], "https://hooks.example.com/T0/SECRETPATH")
        self.assertIn(sec["export_ops_hmac"], out)               # se enseña una vez
        from arx import redact
        self.assertNotIn("SECRETPATH", redact.scrub("posting to https://hooks.example.com/T0/SECRETPATH"))

    def test_a_proxy_with_user_and_password_is_refused_on_the_command_line(self):
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--no-test",
                               "--proxy", "http://ops:S3CRETPW@proxy.example:3128",
                               stdin="https://hooks.example.com/T0/X\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("--proxy-stdin", out)
        self.assertNotIn("S3CRETPW", out)
        self.assertFalse((config.load_config().get("export") or {}).get("sinks"))
        self.assertNotIn("S3CRETPW", json.dumps(config.load_secrets()))

    def test_a_proxy_by_standard_input_is_kept_with_the_secrets(self):
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--proxy-stdin", "--no-test",
                               stdin="https://hooks.example.com/T0/X\nhttp://ops:S3CRETPW@proxy.example:3128\n")
        self.assertEqual(rc, 0, out)
        cfg = config.load_config()
        self.assertNotIn("S3CRETPW", json.dumps(cfg))
        self.assertNotIn("proxy", cfg["export"]["sinks"][0])
        self.assertEqual(config.load_secrets()["export_ops_proxy"], "http://ops:S3CRETPW@proxy.example:3128")
        self.assertEqual((cfg["export"]["sinks"][0]["url_host"], cfg["export"]["sinks"][0]["proxy_host"]),
                         ("hooks.example.com", "proxy.example"))     # sus servidores, sin secreto, en la avalada
        self.assertEqual(sinks.build(cfg["export"]["sinks"][0]).proxy, "http://ops:S3CRETPW@proxy.example:3128")
        rc, out = self.run_cli("export", "add", "slack", "team", "--url-stdin", "--proxy-stdin", "--no-test",
                               stdin="https://hooks.slack.com/services/T0/X\nhttps://ops:S3CRETPW@proxy.example:3128\n")
        self.assertEqual(rc, 1, out)
        self.assertEqual(len(config.load_config()["export"]["sinks"]), 1)

    def test_a_proxy_without_user_goes_in_the_config(self):
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--no-test",
                               "--proxy", "http://proxy.example:3128", stdin="https://hooks.example.com/T0/X\n")
        self.assertEqual(rc, 0, out)
        spec = config.load_config()["export"]["sinks"][0]
        self.assertEqual(spec["proxy"], "http://proxy.example:3128")
        self.assertEqual(sinks.build(spec).proxy, "http://proxy.example:3128")
        self.assertNotIn("export_ops_proxy", config.load_secrets())

    def test_a_proxy_only_where_it_is_used_and_only_one_way(self):
        rc, out = self.run_cli("export", "add", "json", "file", "--path", str(self.d / "e.json"), "--no-test",
                               "--proxy", "http://proxy.example:3128")
        self.assertEqual(rc, 1, out)
        self.assertIn("webhook", out)
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--no-test",
                               "--proxy", "http://proxy.example:3128", "--proxy-stdin",
                               stdin="https://hooks.example.com/T0/X\nhttp://proxy.example:3128\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("--proxy-stdin", out)
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--no-test",
                               "--proxy", "https://proxy.example:3128", stdin="https://hooks.example.com/T0/X\n")
        self.assertEqual(rc, 1, out)
        self.assertFalse((config.load_config().get("export") or {}).get("sinks"))

    def test_a_refused_add_leaves_neither_the_destination_nor_its_secrets(self):
        self.word.return_value = "mal"
        rc, out = self.run_cli("export", "add", "webhook", "ops", "--url-stdin", "--hmac", "--no-test",
                               stdin="https://hooks.example.com/T0/SECRETPATH\n")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("export", config.load_config())
        self.assertEqual([k for k in config.load_secrets() if k.startswith("export_ops")], [])

    def test_add_rejects_bad_specs(self):
        rc, out = self.run_cli("export", "add", "syslog", "s1", "--no-test")
        self.assertEqual(rc, 1)
        self.assertIn("host", out)
        rc, out = self.run_cli("export", "add", "slack", "s2", "--url-stdin", "--no-test",
                               stdin="http://hooks.slack.com/x\n")
        self.assertEqual(rc, 1)
        rc, _ = self.run_cli("export", "add", "json", "Bad Name", "--no-test")
        self.assertEqual(rc, 1)

    def test_what_happens_before_the_guard_picks_it_up_is_not_lost(self):
        path = self.d / "o" / "e.json"
        rc, out = self.run_cli("export", "add", "json", "file", "--path", str(path), "--no-test")
        self.assertEqual(rc, 0, out)
        self.incident(detail="right after adding")                # antes de que el guardián lo recoja
        w = runner.Worker(config.load_config()["export"]["sinks"][0], (str(config.config_dir()),
                                                                       str(config.state_dir())))
        w.step(now=100.0)
        self.assertIn("right after adding", path.read_text())

    def test_add_test_and_list(self):
        path = self.d / "o" / "e.json"
        rc, out = self.run_cli("export", "add", "json", "file", "--path", str(path))
        self.assertEqual(rc, 0, out)
        self.assertIn("export_test", path.read_text())
        rc, out = self.run_cli("export", "list")
        self.assertIn("file", out)
        self.assertTrue(any(json.loads(l).get("kind") == "export_added" for l in self.lines()))

    def test_rm_needs_the_word(self):
        config.save_config({"auth_word": config.hash_word("palabra"),
                            "export": {"sinks": [{"name": "x", "type": "json", "path": "/tmp/x.json"}]}})
        config.save_secrets({"export_x_url": "https://h.example/abcdef", "export_x_hmac": "k",
                             "export_x_proxy": "http://u:p@proxy.example:3128", "export_y_url": "https://h.example/y"})
        with mock.patch("arx.config.read_word", return_value="mal"):
            rc, _ = self.run_cli("export", "rm", "x")
        self.assertEqual(rc, 1)
        self.assertEqual(len(config.load_config()["export"]["sinks"]), 1)
        with mock.patch("arx.config.read_word", return_value="palabra"):
            rc, _ = self.run_cli("export", "rm", "x")
        self.assertEqual(rc, 0)
        self.assertEqual(config.load_config()["export"]["sinks"], [])
        self.assertEqual(sorted(config.load_secrets()), ["export_y_url"])     # todo lo de x, nada de otro
        self.assertTrue(any(json.loads(l).get("kind") == "export_removed" for l in self.lines()))


class DoctorTests(Base):
    def check(self):
        from datetime import datetime, timezone
        from arx.modules import doctor
        return doctor.check_export({"now": datetime.now(timezone.utc), "cfg": config.load_config()})

    def test_states(self):
        self.assertEqual(self.check()["status"], "ok")
        config.save_config({"export": {"sinks": [{"name": "j", "type": "json", "path": str(self.d / "e.json")},
                                                 {"name": "bad", "type": "syslog"}]}})
        r = self.check()
        self.assertEqual(r["status"], "fail")
        self.assertIn("bad", r["detail"])
        config.save_config({"export": {"sinks": [{"name": "j", "type": "json", "path": str(self.d / "e.json")}]}})
        self.incident()
        runner.update_state("j", **logcursor.end_position(response._incidents_path()), sent=3,
                            last_ok=time.time())
        r = self.check()
        self.assertEqual(r["status"], "ok")
        self.assertIn("3", r["detail"])
        self.incident(fp="other")
        runner.update_state("j", last_error="Transient: down", last_ok=time.time() - 3600)
        r = self.check()
        self.assertEqual(r["status"], "warn")
        self.assertIn("arx export test j", r["fix"])


class WazuhTests(unittest.TestCase):
    def test_rules_are_valid_unique_and_carry_attack(self):
        import xml.etree.ElementTree as ET
        from arx.export import wazuh
        xml = wazuh.rules_xml()
        root = ET.fromstring("<root>" + xml.split("-->", 1)[1] + "</root>")
        rules = root.findall(".//rule")
        ids = [int(r.get("id")) for r in rules]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(100000 <= i < 120000 for i in ids))        # el rango de reglas propias de Wazuh
        by_id = {int(r.get("id")): r for r in rules}
        k = wazuh.kinds().index("ransomware")
        crit = by_id[wazuh.KIND_BASE + k * len(wazuh.SEV) + 4]
        self.assertEqual(crit.get("level"), "12")
        self.assertEqual([e.text.strip() for e in crit.findall("./mitre/id")], ["T1486"])
        self.assertEqual(by_id[wazuh.BASE_ID].find("field").text, "^arx.event/1$")

    def test_cli_prints_rules_and_agent_block(self):
        import io
        from arx import cli
        for argv, want in ((["export", "wazuh-rules"], "<group name=\"arx,\">"),
                           (["export", "wazuh-rules", "--agent"], "<log_format>json</log_format>")):
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                self.assertEqual(cli.main(argv), 0)
            self.assertIn(want, out.getvalue())


class LogcursorTests(Base):
    def test_end_position_and_revalidate(self):
        self.incident(fp="1")
        self.incident(fp="2")
        end = logcursor.end_position(response._incidents_path())
        self.assertEqual(end["offset"], response._incidents_path().stat().st_size)
        self.assertEqual(end["seq"], json.loads(self.lines()[-1])["logchain"]["seq"])
        again = logcursor.revalidate(end, response._incidents_path())
        self.assertEqual(again["offset"], end["offset"])


if __name__ == "__main__":
    unittest.main()


class WazuhLegacyIds(unittest.TestCase):
    def test_rules_carry_the_current_id_and_the_one_it_replaced(self):
        """CI con un Wazuh de verdad: su base de ATT&CK es anterior a v19 y descartaba T1686: el aviso de un
        cortafuegos vaciado se quedaba sin técnica. Las reglas llevan las dos."""
        from arx.export import wazuh
        x = wazuh.rules_xml()
        block = x[x.index("^firewall_reset$"):]
        block = block[:block.index("</rule>")]
        self.assertIn("<id>T1686</id>", block)
        self.assertIn("<id>T1562.004</id>", block)
        for new in attack.LEGACY:
            self.assertIn(new, attack.NAMES)

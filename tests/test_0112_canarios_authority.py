"""0.1.2 · canarios (idea A): la autoridad exporta los ecos sellados del relevo, firma el índice con la zona y publica por
cubos del tid; un host de verdad (canaryecho) los recoge de lo publicado y abre su hallazgo. Y el eco DNS opcional por
la analítica de Cloudflare, sin guardar nombres."""
import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "network"))

import authority  # noqa: E402

from arx import consensus, ed25519, jury, sealbox  # noqa: E402
from arx.modules import canaries, canaryecho as ce  # noqa: E402

ZONE = "example-echo.net"
MASTER = hashlib.sha256(b"canary-master").digest()
MASTER_PUB = ed25519.public_key(MASTER).hex()
NAS = hashlib.sha256(b"canary-nas").digest()
NAS_PUB = ed25519.public_key(NAS).hex()


class Relay:
    """El relevo de mentira: lo que exportaría (ecos sellados) y lo que le suben."""

    def __init__(self):
        self.echoes, self.published, self.dns = [], {}, []

    def post(self, url, body):
        req = json.loads(body)
        payload = consensus.unseal(req, NAS_PUB)
        assert payload is not None, "todo lo que manda la autoridad va firmado"
        path = url.split("relay.test", 1)[1]
        if path == "/network/v1/export":
            return json.dumps({"ok": True, "more": False, "nodes": [], "reports": [], "votes": [], "samples": [],
                               "cursor": payload["cursor"]}).encode()
        if path == "/canary/v1/export":
            rows = [r for r in self.echoes if r["seq"] > payload["cursor"]][:payload["limit"]]
            return json.dumps({"ok": True, "echoes": rows, "cursor": rows[-1]["seq"] if rows else payload["cursor"],
                               "more": False}).encode()
        if path == "/network/v1/publish":
            self.published[payload["name"]] = payload["body"].encode()
            return json.dumps({"ok": True}).encode()
        if path == "/canary/v1/dns":
            self.dns.append(payload)
            return json.dumps({"ok": True, "stored": True}).encode()
        raise AssertionError(path)


class World(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            os.makedirs(os.environ[k], exist_ok=True)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        for p in (mock.patch.object(ce, "_machine", return_value="m1"),
                  mock.patch("arx.modules.sensors.ensure_audit_rules", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.t = time.time()
        self.relay = Relay()
        self.out = os.path.join(self.tmp, "public")
        self.delegation = os.path.join(self.tmp, "delegation.json")
        nb = datetime.fromtimestamp(self.t, timezone.utc) - timedelta(days=1)
        with open(self.delegation, "w") as f:
            json.dump(consensus.seal({"ctx": "arx-delegation-v1", "kind": "network-delegation", "net": "lab",
                                      "network_key": NAS_PUB, "serial": 1, "not_before": nb.isoformat(),
                                      "not_after": (nb + timedelta(days=20)).isoformat()}, MASTER), f)
        self.logs = []
        self.auth = self.make()
        self.home = os.path.join(self.tmp, "home", "alice")
        os.makedirs(self.home)
        self.cfg = {"network": {"net": "lab"}, "canaries": {"echo_url": "https://w.example"}}
        self.registered = {}

    def make(self, **over):
        args = dict(worker="https://relay.test", secret=NAS, delegation=self.delegation, out=self.out,
                    master=MASTER_PUB, clock=lambda: self.t, post=self.relay.post, get=lambda url: b"{}",
                    resolve=lambda *a, **k: [], log=self.logs.append, canary_zone=ZONE)
        args.update(over)
        a = authority.Authority(os.path.join(self.tmp, "auth"), "lab", **args)
        self.addCleanup(a.close)
        return a

    # ── el host ──────────────────────────────────────────────────────────────
    def host_post(self, url, body):
        return 200, {"ok": True, "you": "198.51.100.7", "items": [
            {"tid": i["tid"], "status": "ok" if self.registered.setdefault(i["tid"], i["box"]) == i["box"]
             else "conflict"} for i in body["items"]]}

    def host_fetch(self, url):
        return self.relay.published[url.rsplit("/", 1)[-1]]

    def host_sync(self):
        return ce.sync(self.cfg, post=self.host_post, fetch=self.host_fetch, now=self.t, master=MASTER_PUB)

    def worker_echo(self, c, seq, **fields):
        """Lo que haría el Worker con un disparo: el eco sellado para la caja del canario."""
        k = ce.key()
        tid, hid = c["echo"]["tid"], os.urandom(16).hex()
        plain = {"ctx": "arx-canary-echo-v1", "v": 1, "net": "lab", "tid": tid, "hid": hid, "at": int(self.t) - 30,
                 "via": "http", "client": "kubectl", **fields}
        blob = sealbox.seal_to(bytes.fromhex(c["echo"]["box"]), consensus.canonical(plain),
                               ce.echo_aad("lab", tid, hid))
        self.relay.echoes.append({"tid": tid, "hid": hid, "sealed": base64.b64encode(blob).decode(),
                                  "rx_at": int(self.t) - 29, "seq": seq})
        del k

    def test_end_to_end_the_zone_and_the_echo_reach_the_owner(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.auth.cycle()                                     # publica canary.json con la zona y sin ecos
        self.assertIn("canary.json", self.relay.published)
        r = self.host_sync()
        self.assertTrue(r["ok"])
        self.assertEqual(r["planted"], 1)                     # la zona llegó por el índice firmado
        c = [x for x in canaries._load()["canaries"] if x.get("echo")][0]
        self.assertIn(ZONE, open(c["path"]).read())
        self.worker_echo(c, 1, asn=16509, asorg="Amazon.com, Inc.", country="US", ip="203.0.113.77",
                         ua="kubectl/v1.31.0")
        self.t += 600
        self.auth.cycle()
        r = self.host_sync()
        self.assertEqual(r["echoes"], 1)
        f = [x for x in ce.findings(now=self.t) if x["kind"] == "canary_echo"]
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("AS16509", f[0]["detail"])
        # la autoridad guardó el sobre, nunca lo abrió: no tiene con qué
        db = open(os.path.join(self.tmp, "auth", "authority.db"), "rb").read()
        self.assertNotIn(b"203.0.113.77", db)

    def test_bad_rows_are_ignored_and_old_echoes_purged(self):
        self.relay.echoes = [{"tid": "x", "hid": "y", "sealed": "z", "rx_at": 1, "seq": 1},
                             {"tid": "a" * 64, "hid": "b" * 32, "sealed": "!" * 10, "rx_at": int(self.t), "seq": 2},
                             {"tid": "a" * 64, "hid": "b" * 32, "sealed": "QUJD", "rx_at": int(self.t), "seq": 3}]
        self.assertEqual(self.auth.pull_canary(), 1)
        self.assertEqual(self.auth.pull_canary(), 0)          # por cursor: nada dos veces
        self.t += authority.CANARY_KEEP_S + 1
        self.auth.purge()
        self.assertEqual(self.auth.store.all("SELECT * FROM canary_echoes"), [])

    def test_pages_by_bucket_and_overflow(self):
        entries = [{"tid": hashlib.sha256(f"t{i}".encode()).hexdigest(), "hid": f"{i:032x}", "at": 1_766_000_000 + i,
                    "sealed": "A" * 200} for i in range(60)]
        buckets, pages, held = authority.canary_pages(entries, "lab", 7, limit=4000)
        self.assertGreater(buckets, 1)
        self.assertEqual(held, 0)
        for b, raw in enumerate(pages):
            page = json.loads(raw)
            self.assertLess(len(raw), 4000)
            self.assertTrue(all(jury.bucket(e["tid"], buckets) == b for e in page["echoes"]))
            self.assertEqual(raw, jury.canonical(page))       # canónico: el sha256 del índice es el de estos bytes
        _, pages, held = authority.canary_pages(entries * 40, "lab", 7, limit=2000)
        self.assertGreater(held, 0)                            # ni con 256: fuera los más viejos, y se publica igual
        self.assertTrue(all(len(p) < 2000 for p in pages))

    def test_serial_only_moves_when_content_does(self):
        self.auth.cycle()
        first = json.loads(self.relay.published["canary.json"])
        self.t += 600
        self.auth.cycle()
        self.assertEqual(json.loads(self.relay.published["canary.json"]), first)
        self.relay.echoes.append({"tid": "a" * 64, "hid": "b" * 32, "sealed": "QUJD", "rx_at": int(self.t), "seq": 9})
        self.t += 600
        self.auth.cycle()
        second = json.loads(self.relay.published["canary.json"])
        s1 = consensus.unseal(first["canary"], NAS_PUB)["serial"]
        s2 = consensus.unseal(second["canary"], NAS_PUB)["serial"]
        self.assertGreater(s2, s1)
        self.assertEqual(consensus.unseal(second["canary"], NAS_PUB)["zone"], ZONE)

    def test_no_zone_no_canary_channel(self):
        a = self.make(canary_zone="")
        a.cycle()
        self.assertNotIn("canary.json", self.relay.published)
        with self.assertRaises(ValueError):
            self.make(canary_zone="*.bad")

    def test_dns_echoes_from_analytics_without_keeping_names(self):
        token = ce.token_for(os.urandom(32), 0, 0)
        when = datetime.fromtimestamp(self.t - 120, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = [{"datetime": when, "queryName": f"db-{token}.{ZONE}", "queryType": "A", "coloName": "FRA"},
                {"datetime": when, "queryName": f"db-{token}.{ZONE}", "queryType": "AAAA", "coloName": "FRA"},
                {"datetime": when, "queryName": f"www.{ZONE}", "queryType": "A", "coloName": "FRA"},
                {"datetime": when, "queryName": f"db-{token}.{ZONE}", "queryType": "A; DROP", "coloName": "x"}]
        asked = []

        def cf_post(url, data, tok):
            asked.append((url, json.loads(data), tok))
            return json.dumps({"data": {"viewer": {"zones": [{"dnsAnalyticsAdaptive": rows}]}}}).encode()

        a = self.make(cf_dns={"token": "t" * 40, "zone_tag": "z" * 32}, cf_post=cf_post)
        self.assertEqual(a.poll_dns(), 1)                     # A y AAAA del mismo minuto: un eco
        self.assertEqual(self.relay.dns[0]["tid"], ce.tid_for(token))
        self.assertEqual(self.relay.dns[0]["qtype"], "A")
        self.assertEqual(asked[0][1]["variables"]["suffix"], f"%.{ZONE}")
        self.assertEqual(a.poll_dns(), 0)                     # cada 5 min como mucho
        self.t += authority.CANARY_DNS_EVERY_S
        a.poll_dns()                                          # la siguiente pide desde lo último visto, en RFC 3339
        self.assertEqual(asked[-1][1]["variables"]["since"], when)
        db = open(os.path.join(self.tmp, "auth", "authority.db"), "rb").read()
        self.assertNotIn(token.encode(), db)

    def test_secret_text_must_be_private(self):
        path = os.path.join(self.tmp, "cf.token")
        with open(path, "w") as f:
            f.write("A" * 40 + "\n")
        os.chmod(path, 0o644)
        with self.assertRaises(ValueError):
            authority.load_secret_text(path)
        os.chmod(path, 0o600)
        self.assertEqual(authority.load_secret_text(path), "A" * 40)


if __name__ == "__main__":
    unittest.main()

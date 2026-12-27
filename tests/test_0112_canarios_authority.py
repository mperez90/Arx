"""0.1.2 · canarios (idea A), protocolo v2: la autoridad exporta los ecos sellados y los descartes del relevo, firma el
índice (zonas, dificultad, descartes; refirmado cada hora) y publica páginas sin serial por cubos del pubid; un host de
verdad (canaryecho) los recoge de lo publicado y abre su hallazgo. Y el eco DNS opcional por la analítica de
Cloudflare, en lotes firmados y sin guardar nombres."""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "network"))

import authority  # noqa: E402

from arx import consensus, ed25519, jury, sealbox  # noqa: E402
from arx.modules import canaries, canaryecho as ce, canaryops  # noqa: E402

ZONE = "example-echo.net"
MASTER = hashlib.sha256(b"canary-master").digest()
MASTER_PUB = ed25519.public_key(MASTER).hex()
NAS = hashlib.sha256(b"canary-nas").digest()
NAS_PUB = ed25519.public_key(NAS).hex()
TICKET_KEY = {k: int(x, 16) for k, x in json.loads(open(os.path.join(HERE, "vectors", "blindsig.json")).read())["key"]
              .items()}


class Relay:
    """El relevo de mentira: lo que exportaría (ecos sellados) y lo que le suben."""

    def __init__(self):
        self.echoes, self.published, self.dns, self.drops = [], {}, [], []
        self.dns_done = 2   # cuántos ítems trata por llamada (el Worker sella pocos por llamada)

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
                               "more": False, "drops": self.drops}).encode()
        if path in ("/network/v1/publish", "/canary/v1/publish"):
            assert payload["path"] == path
            # X3: el índice de los ecos, por la red; sus páginas, por el relevo del eco (W2)
            assert bool(re.fullmatch(r"canary-[0-9]+\.json", payload["name"])) == (path == "/canary/v1/publish")
            self.published[payload["name"]] = payload["body"].encode()
            return json.dumps({"ok": True}).encode()
        if path == "/canary/v1/tickets":
            getattr(self, "ticket_posts", []).extend(payload["items"])
            if not hasattr(self, "ticket_posts"):
                self.ticket_posts = list(payload["items"])
            return json.dumps({"ok": True, "stored": len(payload["items"])}).encode()
        if path == "/canary/v1/dns":
            assert payload["ctx"] == "arx-canary-dns-v2"
            done = min(self.dns_done, len(payload["items"]))
            self.dns.extend(payload["items"][:done])
            return json.dumps({"ok": True, "done": done, "stored": done}).encode()
        if path == "/network/v1/copy":     # este no saca copias (test_013_relay_copy.py)
            raise urllib.error.HTTPError(url, 404, "no", {}, io.BytesIO(b'{"error":"not found"}'))
        raise AssertionError(path)


class World(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        cli = mock.patch.dict(canaryops._cli, {"on": False})   # aquí se es el guardián, no una orden de otra prueba
        cli.start()
        self.addCleanup(cli.stop)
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
        self.cfg = {"network": {"net": "lab"}, "canaries": {"echo_url": "https://w.example", "echo_pow_bits": 2}}
        self.registered = {}

    def make(self, **over):
        args = dict(worker="https://relay.test", secret=NAS, delegation=self.delegation, out=self.out,
                    master=MASTER_PUB, clock=lambda: self.t, post=self.relay.post, get=lambda url: b"{}",
                    resolve=lambda *a, **k: [], log=self.logs.append, canary_zone=[ZONE, "two-echo.org"],
                    canary_pow_bits=2, ticket_key=TICKET_KEY)
        args.update(over)
        a = authority.Authority(os.path.join(self.tmp, "auth"), "lab", **args)
        self.addCleanup(a.close)
        return a

    # ── el host ──────────────────────────────────────────────────────────────
    def host_post(self, url, body):
        return 200, {"ok": True, "you": "198.51.100.7", "items": [
            {"pubid": ce.pubid_of(bytes.fromhex(i["r"])),
             "status": "ok" if self.registered.setdefault(i["r"], i["box"]) == i["box"] else "conflict"}
            for i in body["items"]]}

    def host_fetch(self, url):
        return self.relay.published[url.rsplit("/", 1)[-1]]

    def host_sync(self):
        return ce.sync(self.cfg, post=self.host_post, fetch=self.host_fetch, now=self.t, master=MASTER_PUB)

    def worker_echo(self, c, seq, **fields):
        """Lo que haría el Worker con un disparo: el eco sellado para la caja del canario."""
        pubid, hid = c["echo"]["pubid"], os.urandom(16).hex()
        plain = {"ctx": "arx-canary-echo-v2", "v": 2, "net": "lab", "pubid": pubid, "hid": hid, "at": int(self.t) - 30,
                 "via": "http", "client": "kubectl", **fields}
        blob = sealbox.seal_to(bytes.fromhex(c["echo"]["box"]), consensus.canonical(plain),
                               ce.echo_aad("lab", pubid, hid))
        self.relay.echoes.append({"pubid": pubid, "hid": hid, "sealed": base64.b64encode(blob).decode(),
                                  "rx_at": int(self.t) - 29, "seq": seq})

    def test_end_to_end_the_zone_and_the_echo_reach_the_owner(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.auth.cycle()                                     # publica canary.json con la zona y sin ecos
        self.assertIn("canary.json", self.relay.published)
        r = self.host_sync()
        self.assertTrue(r["ok"])
        self.assertEqual(r["planted"], 1)                     # la zona llegó por el índice firmado
        c = [x for x in canaries._load()["canaries"] if x.get("echo")][0]
        self.assertIn(c["echo"]["zone"], (ZONE, "two-echo.org"))   # una de las zonas del índice firmado
        self.assertIn(c["echo"]["zone"], open(c["path"]).read())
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
        self.relay.echoes = [{"pubid": "x", "hid": "y", "sealed": "z", "rx_at": 1, "seq": 1},
                             {"pubid": "a" * 64, "hid": "b" * 32, "sealed": "!" * 10, "rx_at": int(self.t), "seq": 2},
                             {"pubid": "a" * 64, "hid": "b" * 32, "sealed": "QUJD", "rx_at": int(self.t), "seq": 3}]
        self.assertEqual(self.auth.pull_canary(), 1)
        self.assertEqual(self.auth.pull_canary(), 0)          # por cursor: nada dos veces
        self.t += authority.CANARY_KEEP_S + 1
        self.auth.purge()
        self.assertEqual(self.auth.store.all("SELECT * FROM canary_echoes2"), [])

    def test_pages_by_bucket_and_overflow(self):
        entries = [{"pubid": hashlib.sha256(f"t{i}".encode()).hexdigest(), "hid": f"{i:032x}",
                    "at": 1_766_000_000 + i, "sealed": "A" * 200} for i in range(60)]
        buckets, pages, held = authority.canary_pages(entries, "lab", limit=4000)
        self.assertGreater(buckets, 1)
        self.assertEqual(held, 0)
        for b, raw in enumerate(pages):
            page = json.loads(raw)
            self.assertLess(len(raw), 4000)
            self.assertTrue(all(jury.bucket(e["pubid"], buckets) == b for e in page["echoes"]))
            self.assertNotIn("serial", page)                   # H9: sin serial, una página igual no se vuelve a bajar
            self.assertEqual(raw, jury.canonical(page))       # canónico: el sha256 del índice es el de estos bytes
        _, pages, held = authority.canary_pages(entries * 40, "lab", limit=2000)
        self.assertGreater(held, 0)                            # ni con 256: fuera los más viejos, y se publica igual
        self.assertTrue(all(len(p) < 2000 for p in pages))

    def test_h8_resigned_every_hour_and_pages_keep_their_sha(self):
        self.auth.cycle()
        first = json.loads(self.relay.published["canary.json"])
        page1 = self.relay.published["canary-1.json"]
        self.t += 600
        self.auth.cycle()
        self.assertEqual(json.loads(self.relay.published["canary.json"]), first)   # en la misma hora, el mismo
        self.t += authority.CANARY_RESIGN_S
        self.auth.cycle()
        second = json.loads(self.relay.published["canary.json"])
        s1, s2 = (consensus.unseal(x["canary"], NAS_PUB) for x in (first, second))
        self.assertGreater(s2["serial"], s1["serial"])                            # refirmado: fresco
        self.assertEqual(s2["pages"], s1["pages"])                                # y las páginas, las mismas
        self.assertEqual(self.relay.published["canary-1.json"], page1)
        self.assertEqual((s2["zones"], s2["pow_bits"]), ([ZONE, "two-echo.org"], 2))

    def test_h2_drops_are_published(self):
        self.relay.drops = [{"pubid": "c" * 64, "day": int(self.t // 86400), "n": 5},
                            {"pubid": "d" * 64, "day": int(self.t // 86400), "n": 4},
                            {"pubid": "*", "day": int(self.t // 86400), "n": 99}]   # el «*» de antes ya no vale
        self.auth.cycle()
        idx = consensus.unseal(json.loads(self.relay.published["canary.json"])["canary"], NAS_PUB)
        self.assertEqual(idx["dropped_24h"], 9)   # la suma de los de cada canario
        page = json.loads(self.relay.published["canary-1.json"])
        self.assertEqual(page["drops"], [{"pubid": "c" * 64, "day": int(self.t // 86400), "n": 5},
                                         {"pubid": "d" * 64, "day": int(self.t // 86400), "n": 4}])

    def test_x3_the_relay_goes_in_the_signed_index(self):
        """X3: el índice firmado dice dónde está el relevo del eco (quizá otro Worker, en otra cuenta: W2); el índice va
        por el relevo de la red y las páginas por el del eco. Un relevo dentro de una zona del eco no se acepta."""
        self.auth.cycle()
        idx = consensus.unseal(json.loads(self.relay.published["canary.json"])["canary"], NAS_PUB)
        self.assertEqual(idx["relay"], "https://relay.test")
        with self.assertRaises(ValueError):
            self.make(canary_worker="https://relay." + ZONE)

    def test_no_zone_no_canary_channel(self):
        a = self.make(canary_zone=[])
        a.cycle()
        self.assertNotIn("canary.json", self.relay.published)
        with self.assertRaises(ValueError):
            self.make(canary_zone="*.bad")

    def test_dns_echoes_from_analytics_in_signed_batches_without_keeping_names(self):
        token = ce.token_of(ce.reg_secret(os.urandom(32), 0, 0))
        when = datetime.fromtimestamp(self.t - 120, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = [{"datetime": when, "queryName": f"db-{token}.{ZONE}", "queryType": "A", "coloName": "FRA"},
                {"datetime": when, "queryName": f"db-{token}.{ZONE}", "queryType": "AAAA", "coloName": "FRA"},
                {"datetime": when, "queryName": f"www.{ZONE}", "queryType": "A", "coloName": "FRA"},
                {"datetime": when, "queryName": f"db-{token}.{ZONE}", "queryType": "A; DROP", "coloName": "x"}]
        others = [{"datetime": when, "queryName": f"{ce.token_of(ce.reg_secret(os.urandom(32), 0, i))}.{ZONE}",
                   "queryType": "A", "coloName": "AMS"} for i in range(5)]
        asked = []

        def cf_post(url, data, tok):
            q = json.loads(data)
            asked.append((url, q, tok))
            return json.dumps({"data": {"viewer": {"zones": [{"dnsAnalyticsAdaptive":
                               rows + others if q["variables"]["suffix"] == f"%.{ZONE}" else []}]}}}).encode()

        a = self.make(cf_dns={"token": "t" * 40, "zone_tag": "z" * 32}, cf_post=cf_post)
        self.assertEqual(a.poll_dns(), 6)                     # A y AAAA del mismo minuto: un eco; y los otros 5
        self.assertEqual(self.relay.dns[0]["tid"], ce.tid_for(token))
        self.assertEqual(len(self.relay.dns), 6)              # en varios lotes (el relevo trata 2 por llamada)
        self.assertEqual({q["variables"]["suffix"] for _, q, _ in asked}, {f"%.{ZONE}", "%.two-echo.org"})
        self.assertEqual(a.poll_dns(), 0)                     # cada 5 min como mucho
        self.t += authority.CANARY_DNS_EVERY_S
        self.relay.dns.clear()
        self.assertEqual(a.poll_dns(), 0)                     # lo del mismo segundo ya visto no se repite
        self.assertEqual(asked[-1][1]["variables"]["since"], when)
        db = open(os.path.join(self.tmp, "auth", "authority.db"), "rb").read()
        self.assertNotIn(token.encode(), db)

    def test_r1_blind_tickets_for_nodes_with_a_heartbeat(self):
        from pathlib import Path
        from arx import blindsig as bs
        v = json.loads((Path(HERE) / "vectors" / "blindsig.json").read_text())
        key = {k: int(x, 16) for k, x in v["key"].items()}
        a = self.make(ticket_key=key)
        node = "ab" * 32
        with a.store.tx():   # un nodo recién nacido no pide tickets
            a.store.db.execute("INSERT INTO nodes(node, first_seen, last_seen, beat_at, x25519, ai, participate) "
                               "VALUES(?,?,?,?,?,1,1)", (node, int(self.t), int(self.t), int(self.t), "cd" * 32))
            a._sign_tickets(node, [base64.b64encode(bs.blind(bs.public(key), bs.prepare(b"x"))[0]).decode()],
                            int(self.t))
        self.assertEqual(a.store.one("SELECT COUNT(*) AS n FROM canary_tickets")["n"], 0)
        self.t += a.policy.reporter_age + 1
        msgs = [bs.prepare(os.urandom(32)) for _ in range(40)]
        blinded = [bs.blind(bs.public(key), m) for m in msgs]
        with a.store.tx():
            a._sign_tickets(node, [base64.b64encode(b).decode() for b, _ in blinded[:4]], int(self.t))
        self.relay.ticket_posts = []
        a.post_tickets()
        got = {t["h"]: t["sig"] for t in self.relay.ticket_posts}
        b0, inv0 = blinded[0]
        sig = bs.finalize(bs.public(key), msgs[0], base64.b64decode(got[hashlib.sha256(b0).hexdigest()]), inv0)
        self.assertTrue(bs.verify(bs.public(key), msgs[0], sig))
        with a.store.tx():   # tope semanal por nodo
            for i in range(4, 40, 4):
                a._sign_tickets(node, [base64.b64encode(b).decode() for b, _ in blinded[i:i + 4]], int(self.t))
        self.assertEqual(a.store.one("SELECT COUNT(*) AS n FROM canary_tickets")["n"], authority.CANARY_TICKETS_WEEK)
        a.cycle()
        idx = consensus.unseal(json.loads(self.relay.published["canary.json"])["canary"], NAS_PUB)
        self.assertEqual(idx["ticket_jwk"]["n"], v["jwk"]["n"])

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

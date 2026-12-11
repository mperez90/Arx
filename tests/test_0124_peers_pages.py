"""rc11b · los paneles paginados desde un host: índice firmado + páginas comprobadas por sha256.

El host baja el índice (cadena maestra → llave «red» → índice), calcula las páginas que necesita (la de su llave y la
del case_id de cada informe propio enviado), baja cada una una sola vez y comprueba su sha256 frente al índice y sus
campos (ctx, net, serial, bucket, buckets). Si algo no cuadra, ese ciclo no aplica nada y lo reintenta pronto.
Spec: DevelopDocs/coord/briefs/rc11-paginado.md."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import consensus, ed25519, jury  # noqa: E402
from arx.modules import peers  # noqa: E402

NOW = 1_765_400_000.0
INDEX = "https://w.example/vaccines/network-panels.json"


def _key(i: int) -> tuple[bytes, str]:
    s = (i + 5000).to_bytes(4, "big") * 8
    return s, ed25519.public_key(s).hex()


def spec_bucket(h: str, buckets: int) -> int:
    return int(h[:8], 16) % buckets


def hex_in(bucket: int, buckets: int, salt: str, avoid=()) -> str:
    """Un hex64 que cae en `bucket` (para colocar casos donde la prueba quiere)."""
    i = 0
    while True:
        h = hashlib.sha256(f"{salt}{i}".encode()).hexdigest()
        if spec_bucket(h, buckets) == bucket and h not in avoid:
            return h
        i += 1


class Pages(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            os.makedirs(os.environ[k], exist_ok=True)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.cfg = {"network": {"participate": True, "worker_url": "https://w.example/network/v1",
                                "panels_url": INDEX}, "providers": {"kimi": "kimi-k3"}}
        self.master_sec, self.master_pk = _key(1)
        self.net_sec, self.net_pk = _key(2)
        self.now = datetime.fromtimestamp(NOW, timezone.utc)
        self.me = peers.identity()["node"]
        self.fetched = []
        self.files = {}
        self.reviewed, self.uploaded = [], []
        rv = mock.patch.object(peers, "review", side_effect=self._review)
        up = mock.patch.object(peers, "_upload_samples", side_effect=self._upload)
        rv.start()
        up.start()
        self.addCleanup(rv.stop)
        self.addCleanup(up.stop)
        self.vote = None   # lo que devuelve review: None = no llegó a votar

    # ── el host, con review y la subida de muestras observadas ───────────────
    def _review(self, cfg, p, ident, post, now, judge, analyze):
        self.reviewed.append(p["case_id"])
        return self.vote

    def _upload(self, s, ident, entry, p, post):
        self.uploaded.append(p["case_id"])
        return 1

    def _fetch(self, url):
        self.fetched.append(url)
        if url not in self.files:
            raise OSError("404")
        return self.files[url]

    def _cycle(self, now=NOW, force=False):
        return peers.participate(self.cfg, post=lambda url, body: (200, {"ok": True}), fetch=self._fetch, now=now,
                                 judge=lambda f: {"verdict": "confirm"}, master=self.master_pk, force=force)

    def _sent(self, *case_ids):
        st = peers._load()
        st["outbox"] = {f"203.0.113.{i}": {"state": "sent", "case_id": c, "sent_at": NOW - 60, "samples": ["s"],
                                            "samples_sent": []} for i, c in enumerate(case_ids, 1)}
        peers._save(st)

    # ── lo que publica la autoridad (según la spec) ──────────────────────────
    @staticmethod
    def case(cid: str, jurors) -> dict:
        return {"case_id": cid, "report_hash": "e" * 64, "target": {"type": "ip", "value": "185.220.101.50"},
                "kind": "origin", "round": 1, "randomness": "b" * 64, "pool_root": "c" * 64, "pool_size": 300,
                "n": 7, "need": 5, "deadline": int(NOW) + 86400, "panel": [{"node": j, "x25519": "a" * 64}
                                                                           for j in jurors]}

    def publish(self, cases, buckets, serial=10, net="prod", page_over=None, index_over=None, raw_over=None):
        pages = [[] for _ in range(buckets)]
        for c in cases:
            for b in sorted({spec_bucket(c["case_id"], buckets)} | {spec_bucket(j["node"], buckets)
                                                                   for j in c["panel"]}):
                pages[b].append(c)
        raws = []
        for b in range(buckets):
            page = {"ctx": "arx-panels-page-v1", "net": net, "serial": serial, "bucket": b, "buckets": buckets,
                    "panels": pages[b], **((page_over or {}).get(b) or {})}
            raws.append(jury.canonical(page))
        for b, raw in (raw_over or {}).items():
            raws[b] = raw
        index = {"ctx": "arx-panels-v1", "kind": "network-panels", "net": net, "serial": serial,
                 "issued": self.now.isoformat(), "buckets": buckets,
                 "pages": [hashlib.sha256(r).hexdigest() for r in raws], **(index_over or {})}
        deleg = consensus.seal({"kind": "network-delegation", "net": net, "network_key": self.net_pk, "serial": 1,
                                "not_before": (self.now - timedelta(days=1)).isoformat(),
                                "not_after": (self.now + timedelta(days=20)).isoformat()}, self.master_sec)
        self.files = {INDEX: json.dumps({"delegation": deleg, "panels": consensus.seal(index, self.net_sec)}).encode()}
        for b, raw in enumerate(raws):
            self.files[INDEX[:-len(".json")] + f"-{b + 1}.json"] = raw
        return raws

    def page(self, b: int) -> str:
        return INDEX[:-len(".json")] + f"-{b + 1}.json"


class Fetching(Pages):
    def test_a_juror_fetches_the_index_and_only_the_page_of_its_key(self):
        B = 16
        mine = spec_bucket(self.me, B)
        x = hex_in((mine + 1) % B, B, "x")
        other = hex_in((mine + 2) % B, B, "j")
        self.publish([self.case(x, [self.me, other]), self.case(hex_in((mine + 3) % B, B, "y"), [other])], B)
        out = self._cycle()
        self.assertEqual(self.fetched, [INDEX, self.page(mine)], out)
        self.assertEqual(self.reviewed, [x])
        self.assertEqual(peers._load()["panels_serial"], 10)

    def test_a_reporter_fetches_the_page_of_each_sent_case_id_once_and_uploads_its_samples(self):
        B = 8
        mine = spec_bucket(self.me, B)
        far = (mine + 4) % B
        juror = hex_in(far, B, "j")
        a = hex_in(far, B, "a")
        b = hex_in(far, B, "b", avoid={a})
        c = hex_in((mine + 1) % B, B, "c")
        self._sent(a, b, c)
        self.publish([self.case(a, [juror]), self.case(b, [juror]), self.case(c, [juror])], B)
        self._cycle()
        self.assertEqual(self.fetched[0], INDEX)
        self.assertEqual(sorted(self.fetched[1:]), sorted({self.page(mine), self.page(far), self.page((mine + 1) % B)}))
        self.assertEqual(len(self.fetched), len(set(self.fetched)), "cada página una sola vez")
        self.assertEqual(sorted(self.uploaded), sorted([a, b, c]))
        self.assertEqual(self.reviewed, [])

    def test_only_sent_reports_count_a_held_or_candidate_one_does_not_pull_its_page(self):
        B = 8
        mine = spec_bucket(self.me, B)
        cid = hex_in((mine + 4) % B, B, "h")
        st = peers._load()
        st["outbox"] = {"203.0.113.9": {"state": "held", "case_id": cid, "why": "x"}}
        peers._save(st)
        self.publish([self.case(cid, [hex_in(0, B, "j")])], B)
        self._cycle()
        self.assertEqual(self.fetched, [INDEX, self.page(mine)])

    def test_with_a_single_bucket_there_is_one_page_and_it_is_fetched_once(self):
        cid = hex_in(0, 1, "k")
        self._sent(cid)
        self.publish([self.case(cid, [hex_in(0, 1, "j")])], 1)
        self._cycle()
        self.assertEqual(self.fetched, [INDEX, self.page(0)])
        self.assertEqual(self.uploaded, [cid])

    def test_a_case_present_in_two_fetched_pages_is_handled_once(self):
        # X tiene a este host de jurado (página de su llave) y su case_id cae en la página de un informe propio
        B = 4
        mine = spec_bucket(self.me, B)
        other = (mine + 1) % B
        mine_report = hex_in(other, B, "r")
        x = hex_in(other, B, "x", avoid={mine_report})
        self._sent(mine_report)
        self.publish([self.case(x, [self.me]), self.case(mine_report, [hex_in(other, B, "j")])], B)
        self._cycle()
        self.assertEqual(sorted(self.fetched[1:]), sorted([self.page(mine), self.page(other)]))
        self.assertEqual(self.reviewed, [x], "una revisión, aunque venga en dos páginas y no llegue a votar")

    def test_page_urls_follow_the_configured_index_url_lab_included(self):
        self.assertEqual(peers.page_url("https://telemetry.adsyslabs.com/vaccines/network-panels.json", 0),
                         "https://telemetry.adsyslabs.com/vaccines/network-panels-1.json")
        self.assertEqual(peers.page_url("http://127.0.0.1:8787/vaccines/network-panels.json", 255),
                         "http://127.0.0.1:8787/vaccines/network-panels-256.json")

    def test_the_host_and_the_authority_use_the_same_buckets_shared_vectors(self):
        # los mismos vectores que la autoridad y quien lo implemente fuera de Python (tests/vectors/jury.json)
        with open(os.path.join(os.path.dirname(__file__), "vectors", "jury.json")) as f:
            vectors = json.load(f)["bucket"]
        self.assertTrue(vectors)
        for v in vectors:
            self.assertEqual(jury.bucket(v["hex"], v["buckets"]), v["bucket"], v)
            self.assertEqual(spec_bucket(v["hex"], v["buckets"]), v["bucket"], v)
        for i in range(200):
            h = hashlib.sha256(str(i).encode()).hexdigest()
            for B in jury.BUCKETS:
                self.assertEqual(jury.bucket(h, B), spec_bucket(h, B))


class NothingHalfApplied(Pages):
    def _setup_two_pages(self, **kw):
        B = 4
        mine = spec_bucket(self.me, B)
        other = (mine + 2) % B
        x = hex_in(mine, B, "x")
        rep = hex_in(other, B, "r")
        self._sent(rep)
        cases = [self.case(x, [self.me]), self.case(rep, [hex_in(other, B, "j")])]
        self.publish(cases, B, **kw)
        return B, mine, other, x, rep, cases

    def assertNothingApplied(self, out):
        self.assertTrue(any(u != INDEX for u in self.fetched), f"tenía que fallar en las páginas: {out}")
        self.assertEqual((self.reviewed, self.uploaded), ([], []))
        self.assertNotIn("panels_serial", peers._load())
        self.assertTrue(any(w.startswith("panels:") for w in out["why"]), out)

    def test_a_page_whose_bytes_do_not_match_the_index_applies_nothing(self):
        B, mine, other, *_ = self._setup_two_pages()
        good = self.files[self.page(other)]
        self.files[self.page(other)] = good.replace(b'"origin"', b'"intrusion"')
        self.assertNothingApplied(self._cycle())

    def test_a_missing_page_applies_nothing_not_even_the_page_that_did_arrive(self):
        B, mine, other, *_ = self._setup_two_pages()
        del self.files[self.page(other)]
        self.assertNothingApplied(self._cycle())

    def test_a_page_signed_by_the_index_but_with_wrong_fields_applies_nothing(self):
        for field, bad in (("ctx", "arx-panels-v1"), ("net", "lab"), ("serial", 9), ("serial", True),
                           ("bucket", 99), ("bucket", None), ("buckets", 8), ("panels", {"a": 1}),
                           ("panels", None)):
            with self.subTest(field=field, bad=bad):
                self.setUp()
                B = 4
                mine = spec_bucket(self.me, B)
                self.publish([self.case(hex_in(mine, B, "x"), [self.me])], B, page_over={mine: {field: bad}})
                self.assertNothingApplied(self._cycle())

    def test_a_page_that_is_not_json_or_not_an_object_applies_nothing(self):
        for raw in (b"not json", b"[]", b'"x"', b""):
            with self.subTest(raw=raw):
                self.setUp()
                B = 2
                mine = spec_bucket(self.me, B)
                self.publish([self.case(hex_in(mine, B, "x"), [self.me])], B, raw_over={mine: raw})
                self.assertNothingApplied(self._cycle())

    def test_a_mismatch_is_retried_soon_and_then_applies(self):
        B, mine, other, x, rep, cases = self._setup_two_pages()
        good = dict(self.files)
        self.files[self.page(other)] = b"{}"
        self.assertNothingApplied(self._cycle())
        self.assertTrue(peers.due(self.cfg, NOW + peers.PAGES_RETRY_S))
        self.assertFalse(peers.due(self.cfg, NOW + 1))
        self.files = good
        self.fetched = []
        self._cycle(now=NOW + peers.PAGES_RETRY_S)
        self.assertEqual(self.reviewed, [x])
        self.assertEqual(self.uploaded, [rep])
        self.assertEqual(peers._load()["panels_serial"], 10)


class Index(Pages):
    def _rejected(self, out):
        self.assertEqual(self.fetched, [INDEX], "con un índice que no vale no se baja ninguna página")
        self.assertEqual(self.reviewed, [])
        self.assertTrue(any(w.startswith("panels:") for w in out["why"]), out)

    def test_buckets_must_be_a_power_of_two_between_1_and_256_and_pages_must_match(self):
        for over in ({"buckets": 3}, {"buckets": 0}, {"buckets": 512}, {"buckets": -4}, {"buckets": True},
                     {"buckets": 4.0}, {"buckets": "4"}, {"pages": []}, {"pages": ["a" * 64] * 3},
                     {"pages": ["A" * 64] * 4}, {"pages": ["a" * 63] * 4}, {"pages": [None] * 4},
                     {"pages": "a" * 256}, {"ctx": "arx-panels-v0"}, {"ctx": None}):
            with self.subTest(over=over):
                self.setUp()
                self.publish([self.case(hex_in(0, 4, "x"), [self.me])], 4, index_over=over)
                self._rejected(self._cycle())

    def test_the_old_single_file_format_is_not_read_as_an_index(self):
        self.publish([], 1, index_over={"panels": [self.case("a" * 64, [self.me])]})
        index = json.loads(self.files[INDEX])
        body = consensus.unseal(index["panels"], self.net_pk)
        body.pop("buckets")
        body.pop("pages")
        index["panels"] = consensus.seal(body, self.net_sec)
        self.files[INDEX] = json.dumps(index).encode()
        self._rejected(self._cycle())

    def test_an_older_index_is_refused_before_any_page(self):
        B = 2
        mine = spec_bucket(self.me, B)
        self.publish([self.case(hex_in(mine, B, "x"), [self.me])], B, serial=20)
        self._cycle()
        self.fetched, self.reviewed = [], []
        self.publish([self.case(hex_in(mine, B, "y"), [self.me])], B, serial=19)
        self._rejected(self._cycle(now=NOW + peers.PANELS_EVERY_S))

    def test_an_index_of_another_net_is_refused(self):
        self.publish([self.case(hex_in(0, 1, "x"), [self.me])], 1, net="lab")
        self._rejected(self._cycle())


if __name__ == "__main__":
    unittest.main()

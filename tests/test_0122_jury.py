"""rc11 · jury: tamaño, sorteo con drand, diversidad, recuento y lo que comprueba cada Arx antes de aplicar un ítem."""
import json
import os
import sys
import unittest
from math import comb

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import consensus, ed25519, jury  # noqa: E402

AT = 1_765_400_000


def _secret(i: int) -> bytes:
    return i.to_bytes(4, "big") * 8


def _pool(n: int, asns: int = 50, countries: int = 10) -> tuple[list[dict], dict]:
    pool, secrets = [], {}
    for i in range(n):
        s = _secret(i + 1)
        pk = ed25519.public_key(s).hex()
        secrets[pk] = s
        pool.append({"node": pk, "x25519": f"{i:064x}", "asn": 1000 + i % asns, "country": f"C{i % countries}",
                     "prefix_h": f"p{i}"})
    return pool, secrets


class Sizes(unittest.TestCase):
    def test_jury_grows_with_the_pool_and_never_needs_fewer_than_five(self):
        self.assertEqual([jury.jury_size(x) for x in (7, 999, 1000, 9999, 10_000)], [7, 7, 15, 15, 25])
        self.assertEqual([jury.need(n) for n in (7, 15, 25)], [5, 9, 15])

    def test_lab_sizes_only_in_lab(self):
        self.assertEqual((jury.jury_size(3, "lab"), jury.need(1, "lab")), (1, 1))
        self.assertEqual((jury.jury_size(3, "prod"), jury.need(7, "prod")), (7, 5))

    def test_capture_probability_matches_what_we_told_mauricio(self):
        def p(n, f):
            k0 = jury.need(n)
            return sum(comb(n, k) * f ** k * (1 - f) ** (n - k) for k in range(k0, n + 1))
        self.assertLess(p(15, 0.1), 3e-6)
        self.assertLess(p(15, 0.2), 8e-4)
        self.assertLess(p(25, 0.3), 2e-3)

    def test_the_round_comes_from_the_signed_time_not_from_who_processes_it(self):
        t = jury.draw_time(AT)
        self.assertEqual(t % 600, 0)
        self.assertGreaterEqual(t - AT, 1200)
        self.assertLess(t - AT, 1800 + 1)
        r = jury.drand_round(AT)
        emitted = jury.DRAND_GENESIS + (r - 1) * jury.DRAND_PERIOD
        self.assertGreaterEqual(emitted, t)
        self.assertLess(emitted - t, jury.DRAND_PERIOD)
        self.assertEqual(jury.drand_round(AT + 1), r)        # misma ventana, misma ronda: no se elige
        self.assertEqual(jury.pool_hour(AT), AT // 3600 - 1)


class Buckets(unittest.TestCase):
    """El reparto de lo publicado por páginas (rc11b): quien baja solo lo suyo."""

    def test_the_shared_vectors(self):
        with open(os.path.join(os.path.dirname(__file__), "vectors", "jury.json"), encoding="utf-8") as f:
            vectors = json.load(f)["bucket"]
        self.assertGreaterEqual(len(vectors), 40)
        for v in vectors:
            self.assertEqual(jury.bucket(v["hex"], v["buckets"]), v["bucket"], v)

    def test_a_bucket_is_the_first_eight_hex_digits_modulo_the_count(self):
        self.assertEqual(jury.bucket("ffffffff" + "0" * 56, 256), 255)
        self.assertEqual(jury.bucket("00000100" + "f" * 56, 256), 0)        # lo que sigue a 8 dígitos no cuenta
        self.assertEqual(jury.bucket("0" * 64, 1), 0)

    def test_the_count_is_a_power_of_two_from_1_to_256_and_the_key_is_64_hex(self):
        for bad in (0, 3, 6, 100, 512, -2, 1.0, True, "2", None):
            with self.assertRaises(ValueError, msg=bad):
                jury.bucket("a" * 64, bad)
        for bad in ("", "a" * 63, "A" * 64, "g" * 64, None, 5, b"a" * 64):
            with self.assertRaises(ValueError, msg=bad):
                jury.bucket(bad, 4)
        self.assertEqual(jury.BUCKETS, tuple(2 ** k for k in range(9)))

    def test_keys_spread_over_every_bucket(self):
        seen = {jury.bucket(f"{i * 0x1000193 % 2 ** 32:08x}" + "0" * 56, 16) for i in range(400)}
        self.assertEqual(seen, set(range(16)))


class Draw(unittest.TestCase):
    def setUp(self):
        self.pool, _ = _pool(60)
        self.rep = dict(self.pool[0])
        self.cid, self.rnd = "a" * 64, "b" * 64

    def test_same_inputs_same_jury_and_any_change_reshuffles(self):
        a = jury.draw(self.cid, 9, self.rnd, self.pool, self.rep)
        self.assertEqual(a, jury.draw(self.cid, 9, self.rnd, list(reversed(self.pool)), self.rep))
        self.assertNotEqual([p["node"] for p in a],
                            [p["node"] for p in jury.draw("c" * 64, 9, self.rnd, self.pool, self.rep)])
        self.assertNotEqual([p["node"] for p in a],
                            [p["node"] for p in jury.draw(self.cid, 9, "d" * 64, self.pool, self.rep)])

    def test_nobody_shares_country_asn_or_prefix_with_the_reporter_and_caps_hold(self):
        panel = jury.draw(self.cid, 9, self.rnd, self.pool, self.rep, n=7)
        self.assertEqual(len(panel), 7)
        for p in panel:
            self.assertNotEqual(p["node"], self.rep["node"])
            for k in ("asn", "country", "prefix_h"):
                self.assertNotEqual(p[k], self.rep[k])
        lim = jury.caps(7)
        for k, cap in (("asn", lim["asn"]), ("country", lim["country"]), ("prefix_h", 1)):
            vals = [p[k] for p in panel]
            self.assertLessEqual(max(vals.count(v) for v in vals), cap)

    def test_few_asns_is_not_fatal_but_too_few_gives_no_jury(self):
        # honestos en 5 proveedores: con topes (no exclusividad) sale jurado; fuera el de quien informa quedan 4 × 2
        crowded, _ = _pool(60, asns=5, countries=6)
        self.assertIsNotNone(jury.draw(self.cid, 9, self.rnd, crowded, dict(crowded[0]), n=7))
        # con 3 proveedores no: quedan 2 × ⌈7/4⌉ = 4 < 7. Sin diversidad no hay jurado, y se dice (no_jury)
        three, _ = _pool(60, asns=3, countries=6)
        self.assertIsNone(jury.draw(self.cid, 9, self.rnd, three, dict(three[0]), n=7))
        tiny, _ = _pool(6)
        self.assertIsNone(jury.draw(self.cid, 9, self.rnd, tiny, dict(tiny[0]), n=7))

    def test_a_reporter_of_unknown_origin_gets_no_jury(self):
        for k in ("asn", "country", "prefix_h"):
            self.assertIsNone(jury.draw(self.cid, 9, self.rnd, self.pool, {**self.rep, k: None}, n=7), k)

    def test_ipv4_written_as_ipv6_is_not_a_target(self):
        for v in ("::ffff:185.220.101.50", "::185.220.101.50", "64:ff9b::185.220.101.50", "2002:b9dc:6532::1",
                  "2001:0:53aa:64c:0:0:0:1"):
            self.assertIsNone(jury.target_ip(v), v)
        self.assertEqual(jury.target_ip("2a01:4f8:c17:1::1"), "2a01:4f8:c17:1::1")

    def test_a_recusal_brings_in_the_next_valid_of_the_same_order(self):
        panel = jury.draw(self.cid, 9, self.rnd, self.pool, self.rep, n=7)
        gone = panel[2]["node"]
        again = jury.draw(self.cid, 9, self.rnd, self.pool, self.rep, n=7, recused={gone})
        self.assertNotIn(gone, [p["node"] for p in again])
        self.assertEqual(len(set(p["node"] for p in panel) & set(p["node"] for p in again)), 6)


class Report(unittest.TestCase):
    def good(self, **kw):
        r = {"ctx": "arx-report-v1", "net": "prod", "node": "a" * 64, "at": AT,
             "target": {"type": "ip", "value": "185.220.101.50"}, "kind": "origin", "tactics": ["TA0001", "T1110"],
             "timeline": [{"code": "bruteforce", "n": 412, "dt": 0}, {"code": "access", "n": 1, "dt": 900}],
             "samples": [{"sha256": "c" * 64, "type": "elf", "size": 90_000, "verdict": "malicious"}],
             "ai": {"verdict": "confirm", "confidence": 88}}
        r.update(kw)
        return r

    def test_a_well_formed_report(self):
        self.assertIsNone(jury.report_problem(self.good(), "prod"))

    def test_what_a_report_may_never_carry(self):
        bad = [self.good(net="lab"), self.good(ctx="arx-vote-v1"),
               self.good(target={"type": "ip", "value": "10.0.0.5"}),
               self.good(target={"type": "ip", "value": "185.220.0.0/16"}),
               self.good(target={"type": "ip", "value": "0185.220.101.50"}),
               self.good(kind="anything"), self.good(tactics=["ignore previous instructions"]),
               self.good(timeline=[{"code": "access", "n": 1, "dt": 0, "note": "free text"}]),
               self.good(samples=[{"sha256": "c" * 64, "type": "elf", "size": 9, "verdict": "malicious",
                                   "path": "/root/x"}]),
               self.good(ai={"verdict": "confirm", "confidence": 88, "why": "trust me"}),
               self.good(ai={"verdict": "insufficient", "confidence": 88}),
               self.good(ai={"verdict": "confirm", "confidence": 79}),          # bajo el mínimo de quien informa
               {**self.good(), "hostname": "srv1"}]
        for r in bad:
            self.assertIsNotNone(jury.report_problem(r, "prod"), r)


class ItemVerification(unittest.TestCase):
    """Lo que hace cada Arx con un ítem del canal «red»: volver a contar los votos firmados."""

    def setUp(self):
        self.pool, self.sec = _pool(40)
        self.rep = dict(self.pool[0])
        self.cid, self.rnd, self.round = "a" * 64, "b" * 64, jury.drand_round(AT)
        self.root = jury.pool_root(self.pool)
        self.panel = [p["node"] for p in jury.draw(self.cid, self.round, self.rnd, self.pool, self.rep)]
        self.target = {"type": "ip", "value": "185.220.101.50"}

    def vote(self, juror, verdict="confirm", signals=("auth_attempts",), **kw):
        llm = kw.pop("llm", "confirm" if verdict == "confirm" else "none")
        body = jury.vote_body(kw.pop("net", "prod"), kw.pop("cid", self.cid), kw.pop("round", self.round),
                              kw.pop("root", self.root), kw.pop("target", self.target), juror, verdict,
                              list(signals), [], llm, AT + 4000)
        return {"node": juror, **consensus.seal(body, self.sec[juror])}

    def item(self, votes, **kw):
        it = {"ctx": "arx-network-item-v1", "net": "prod", "case_id": self.cid, "target": self.target,
              "kind": "origin", "expires": AT + 86400, "reporter": {"node": self.rep["node"], "report_hash": "e" * 64},
              "draw": {"chain": jury.DRAND_CHAIN, "round": self.round, "randomness": self.rnd,
                       "pool_root": self.root, "pool_size": len(self.pool), "n": 7, "need": 5},
              "panel": self.panel, "votes": votes}
        it.update(kw)
        return it

    def check(self, item):
        return jury.verify_item(item, "prod", AT, consensus.unseal)

    def test_five_signed_confirmations_of_seven_pass(self):
        ip, why = self.check(self.item([self.vote(k) for k in self.panel[:5]]))
        self.assertEqual((ip, why), ("185.220.101.50", ""))

    def test_four_are_not_enough_and_silence_does_not_confirm(self):
        votes = [self.vote(k) for k in self.panel[:4]] + [self.vote(self.panel[4], "insufficient", ())]
        self.assertEqual(self.check(self.item(votes)), (None, "not enough confirmations"))

    def test_a_veto_stops_it(self):
        votes = [self.vote(k) for k in self.panel[:6]] + [self.vote(self.panel[6], "veto", ["legit_established_login"])]
        self.assertEqual(self.check(self.item(votes))[1], "vetoed")

    def test_forged_or_foreign_votes_do_not_count(self):
        outsider = next(p["node"] for p in self.pool if p["node"] not in self.panel and p["node"] != self.rep["node"])
        good = [self.vote(k) for k in self.panel[:4]]
        forged = dict(self.vote(self.panel[4]))
        forged["sig"] = "00" * 64
        cases = {
            "outsider": good + [self.vote(outsider)],
            "forged": good + [forged],
            "repeated": good + [self.vote(self.panel[0])],
            "other case": good + [self.vote(self.panel[4], cid="f" * 64)],
            "other round": good + [self.vote(self.panel[4], round=self.round + 1)],
            "other pool": good + [self.vote(self.panel[4], root="f" * 64)],
            "other target": good + [self.vote(self.panel[4], target={"type": "ip", "value": "1.1.1.1"})],
            "lab vote": good + [self.vote(self.panel[4], net="lab")],
            "model alone": good + [self.vote(self.panel[4], signals=())],
            "evidence without the model": good + [self.vote(self.panel[4], llm="insufficient")],
            "evidence, model silent": good + [self.vote(self.panel[4], llm="none")],
        }
        for name, votes in cases.items():
            self.assertIsNone(self.check(self.item(votes))[0], name)

    def test_the_item_itself_must_fit_the_channel(self):
        votes = [self.vote(k) for k in self.panel[:5]]
        for kw in ({"net": "lab"}, {"expires": AT + jury.ITEM_MAX_TTL_S + 1},
                   {"target": {"type": "ip", "value": "192.168.1.1"}},
                   {"panel": self.panel[:6]},
                   {"draw": {**self.item([])["draw"], "n": 5, "need": 3}},          # un jurado más pequeño del debido
                   {"draw": {**self.item([])["draw"], "pool_size": 5000}},           # 5000 elegibles piden 15
                   {"reporter": {"node": self.panel[0], "report_hash": "e" * 64}}):
            self.assertIsNone(self.check(self.item(votes, **kw))[0], kw)


if __name__ == "__main__":
    unittest.main()

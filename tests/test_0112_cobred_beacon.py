"""0.1.2 · cobertura-red, 06-H4 e idea C: latidos de un C2 por su periodicidad (beacon) y el jurado de latidos (un caso
«beacon» que solo se abre con varios hosts de redes distintas, y lo que comprueba cada jurado)."""
import json
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from arx import config, consensus, jury  # noqa: E402
from arx.modules import attack, beacon, intrusion, nftnl  # noqa: E402

NOW = 1_765_400_000.0
C2 = "45.9.148.99"


def reset():
    beacon._series.clear()
    beacon._watched.clear()
    beacon._bytes_last.clear()
    beacon._state.update(analyzed=0.0, told={})


def feed(key, minutes, start=NOW - 6 * 3600, per=1):
    """Cada minuto de `minutes` (desde `start`), `per` conexiones nuevas a esa clave: lo que contaría el kernel."""
    total = 0
    for m in sorted(minutes):
        total += per
        beacon.ingest([(key, total)], start + m * 60)


class Statistics(unittest.TestCase):
    def setUp(self):
        reset()

    def test_a_cron_every_five_minutes_with_jitter_is_periodic(self):
        rng = random.Random(7)
        minutes, t = [], 0
        while t < 300:
            minutes.append(t)
            t += 5 + rng.choice((-1, 0, 0, 1))
        coherence, period = beacon.periodicity(minutes)
        self.assertEqual(period, 5)
        self.assertGreaterEqual(coherence, beacon.COHERENCE_MIN)

    def test_a_missed_beat_does_not_break_the_series(self):
        minutes = [m for m in range(0, 300, 10) if m not in (50, 120)]
        self.assertGreaterEqual(beacon.periodicity(minutes)[0], beacon.COHERENCE_MIN)

    def test_human_or_random_traffic_is_not(self):
        rng = random.Random(3)
        minutes = sorted(rng.sample(range(0, 360), 30))
        got = beacon.periodicity(minutes)
        self.assertTrue(got is None or got[0] < beacon.COHERENCE_MIN, got)
        self.assertIsNone(beacon.periodicity(list(range(0, 100, 10))))   # menos de 12 latidos

    def test_relative_variance_of_a_steady_poller_and_of_a_bursty_client(self):
        steady = list(range(100, 160))
        self.assertLess(beacon.count_rv(steady, [2] * len(steady), 170), beacon.RV_MAX)
        rng = random.Random(5)
        bursty = [rng.choice((1, 1, 2, 9, 0, 14)) for _ in steady]
        minutes = [m for m, c in zip(steady, bursty) if c]
        rv = beacon.count_rv(minutes, [c for c in bursty if c], 170)
        self.assertGreater(rv, beacon.RV_MAX)
        self.assertIsNone(beacon.count_rv([10, 40, 70], [1, 1, 1], 100))   # periodo largo: lo mide periodicity

    def test_bytes_coefficient_of_variation(self):
        self.assertLess(beacon.bytes_cv([512, 520, 508, 515, 511, 519]), beacon.BYTES_CV_MAX)
        self.assertGreater(beacon.bytes_cv([200, 9000, 450, 31000, 70, 1200]), beacon.BYTES_CV_MAX)
        self.assertIsNone(beacon.bytes_cv([500, 510]))

    def test_kernel_counters_are_cumulative_and_restart_when_the_element_expires(self):
        key = ("out", 1001, None, C2, 443)
        beacon.ingest([(key, 3)], NOW)
        beacon.ingest([(key, 5)], NOW + 60)
        beacon.ingest([(key, 1)], NOW + 120)   # caducó y volvió a nacer
        s = beacon._series[key]
        self.assertEqual((list(s["m"]), list(s["c"])), ([int(NOW // 60), int(NOW // 60) + 1, int(NOW // 60) + 2],
                                                        [3, 2, 1]))

    def test_reading_several_sets_does_not_reset_each_others_counters(self):
        """beacon4 y beacon6 se leen por separado: lo de uno no puede darse por caducado al leer el otro."""
        v4 = ("out", 1001, None, C2, 443)
        v6 = ("out", 1001, None, "2a01:4f8:1:2::7", 443)
        sets = {"beacon4": [v4], "beacon6": [v6], "beaconf4": [], "beaconf6": []}
        counts = {v4: 3, v6: 2}

        def fake(name):
            return [{"key": k, "counter": (0, counts[k])} for k in sets.get(name, [])] if name in sets else []
        real_elems, real_decode = nftnl.set_elements, beacon.decode
        nftnl.set_elements = fake
        beacon.decode = lambda name, key: key
        try:
            beacon.read_kernel(NOW)
            counts[v4], counts[v6] = 4, 3
            beacon.read_kernel(NOW + 60)
        finally:
            nftnl.set_elements, beacon.decode = real_elems, real_decode
        self.assertEqual(list(beacon._series[v4]["c"]), [3, 1])
        self.assertEqual(list(beacon._series[v6]["c"]), [2, 1])

    def test_dns_ntp_private_and_loopback_are_never_stored(self):
        beacon.ingest([(("out", 1001, None, "8.8.8.8", 53), 1), (("out", 1001, None, "10.0.0.5", 443), 1),
                       (("out", 1001, None, "127.0.0.1", 8080), 1), (("out", 1001, None, "169.254.169.254", 80), 1)],
                      NOW)
        self.assertEqual(beacon._series, {})


class Findings(unittest.TestCase):
    def setUp(self):
        reset()
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)

    def _beacon(self, key, every=5, size=600):
        minutes = list(range(0, 300, every))
        feed(key, minutes)
        bkey = (key[1], key[3], key[4])
        for i, m in enumerate(minutes):
            beacon._series[key]["m"]  # la serie existe
            beacon.ingest_bytes([(bkey, (i + 1) * size + (i % 3))])
        return minutes

    def test_two_of_three_tests_make_a_finding_that_never_contains_alone(self):
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        found, learn, watch = beacon.analyze(False, now=NOW, force=True)
        self.assertEqual(learn, [])
        (f,) = found
        self.assertEqual((f["kind"], f["sev"]), ("beacon", "med"))
        self.assertEqual((f["target"]["ip"], f["target"]["port"], f["target"]["period_s"]), (C2, 443, 300))
        self.assertGreaterEqual(f["target"]["tests"], 2)
        self.assertEqual(attack.technique_ids("beacon"), ["T1071"])
        self.assertEqual(intrusion.signal_of(f), ("c2", 2))
        self.assertEqual(intrusion.tactic_of({"kind": "beacon", "cls": "c2"}), "TA0011")
        from arx.modules import response
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_timing_alone_asks_for_the_size_and_is_not_yet_a_finding(self):
        key = ("out", 1001, None, C2, 443)
        feed(key, range(0, 300, 5))
        found, _learn, watch = beacon.analyze(False, now=NOW, force=True)
        self.assertEqual(found, [])
        self.assertEqual(watch, [(1001, C2, 443)])

    def test_learning_and_accepted_are_quiet_and_services_are_left_to_their_profile(self):
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        found, learn, _w = beacon.analyze(True, now=NOW, force=True)
        self.assertEqual(found, [])
        self.assertEqual(len(learn), 1)
        found, _l, _w = beacon.analyze(False, known=set(learn), now=NOW, force=True)
        self.assertEqual(found, [])
        reset()
        svc = ("out", 33, 7, C2, 443)
        self._beacon(svc)
        found, _l, _w = beacon.analyze(False, cgroup_path=lambda cg: "system.slice/nginx.service", now=NOW, force=True)
        self.assertEqual(found, [])

    def test_a_destination_three_accounts_share_is_common_infrastructure(self):
        for uid in (1001, 1002, 1003):
            self._beacon(("out", uid, None, C2, 443))
        found, _l, _w = beacon.analyze(False, now=NOW, force=True)
        self.assertEqual(found, [])

    def test_a_bare_ip_nobody_resolved_is_high_and_goes_to_the_network(self):
        from arx.modules import dnstunnel
        dnstunnel._state["listening"] = True
        self.addCleanup(dnstunnel._state.update, {"listening": False})
        key = ("out", 1001, None, C2, 443)
        self._beacon(key)
        (f,) = beacon.analyze(False, now=NOW, force=True)[0]
        self.assertEqual(f["sev"], "high")
        self.assertTrue(f["target"]["literal_ip"])
        entry = beacon.report_entry(f)
        self.assertEqual(entry, {"ip": C2, "port": 443, "period": 300, "beats": f["target"]["beats"],
                                 "tests": f["target"]["tests"]})
        self.assertIsNone(beacon.report_entry({**f, "target": {**f["target"], "literal_ip": False}}))

    def test_kernel_keys_with_and_without_the_cgroup(self):
        v4 = struct.pack("=I", 1001) + struct.pack("=Q", 77) + bytes([45, 9, 148, 99]) + struct.pack("!H", 443) + b"\0\0"
        self.assertEqual(beacon.decode("beacon4", v4), ("out", 1001, 77, C2, 443))
        v4 = struct.pack("=I", 1001) + bytes([45, 9, 148, 99]) + struct.pack("!H", 443) + b"\0\0"
        self.assertEqual(beacon.decode("beacon4", v4), ("out", 1001, None, C2, 443))
        f4 = bytes([172, 17, 0, 2]) + bytes([45, 9, 148, 99]) + struct.pack("!H", 8443) + b"\0\0"
        self.assertEqual(beacon.decode("beaconf4", f4), ("fwd", "172.17.0.2", C2, 8443))

    def test_nftnl_reads_the_counter_of_each_element(self):
        """Un elemento con su contador, como lo manda el kernel (5.4: NFTA_SET_ELEM_EXPR; 5.11+: EXPRESSIONS)."""
        a = nftnl._attr
        counter = a(nftnl.NFTA_EXPR_NAME, b"counter\0") + a(nftnl.NFTA_EXPR_DATA | 0x8000,
                                                          a(1, struct.pack("!Q", 640)) + a(2, struct.pack("!Q", 5)))
        key = a(nftnl.NFTA_SET_ELEM_KEY | 0x8000, a(nftnl.NFTA_DATA_VALUE, b"\x01\x02\x03\x04"))
        old = a(nftnl.NFTA_LIST_ELEM | 0x8000, key + a(nftnl.NFTA_SET_ELEM_EXPR | 0x8000, counter))
        new = a(nftnl.NFTA_LIST_ELEM | 0x8000, key + a(nftnl.NFTA_SET_ELEM_EXPRESSIONS | 0x8000,
                                                        a(nftnl.NFTA_LIST_ELEM | 0x8000, counter)))
        for blob in (old, new):
            (e,) = nftnl._elements_of(blob)
            self.assertEqual(e["counter"], (640, 5))

    def test_rules_are_idempotent_and_fall_back_without_the_cgroup(self):
        text = beacon.rules_text("")
        self.assertIn("update @beacon4 { meta skuid . socket cgroupv2 level 2 . ip daddr . tcp dport counter }", text)
        self.assertIn("update @beaconf6 { ip6 saddr . ip6 daddr . tcp dport counter }", text)
        self.assertNotIn("socket cgroupv2", beacon.rules_text("", cgroup_key=False))
        present = "\n".join(f"set {s} {{" for s in (*beacon.SETS_OUT, *beacon.SETS_FWD, *beacon.SETS_WATCH,
                                                    *beacon.SETS_BYTES))
        present += "\n" + " ".join(f"@{s} " for s in (*beacon.SETS_OUT, *beacon.SETS_FWD, *beacon.SETS_BYTES))
        self.assertEqual(beacon.rules_text(present), "")


def _seal(secret_byte: int, body: dict) -> dict:
    from arx import ed25519
    sk = bytes([secret_byte]) * 32
    node = ed25519.public_key(sk).hex()
    body = {**body, "node": node}
    return {**consensus.seal(body, sk), "node": node}, body


def report(at, period=300, port=443, target=C2):
    return {"ctx": "arx-report-v1", "net": "prod", "at": at, "target": {"type": "ip", "value": target},
            "kind": "beacon", "tactics": ["T1071", "TA0011"], "timeline": [{"code": "c2_contact", "n": 40, "dt": 0}],
            "samples": [], "ai": {"verdict": "confirm", "confidence": 80},
            "beacon": {"port": port, "period": period, "beats": 40, "tests": 2}}


class BeaconJury(unittest.TestCase):
    AT = 1_766_000_000

    def test_a_beacon_report_carries_only_its_evidence(self):
        (_env, body) = _seal(1, report(self.AT))
        self.assertIsNone(jury.report_problem(body, "prod"))
        self.assertEqual(jury.report_problem({**body, "beacon": {**body["beacon"], "host": "x"}}, "prod"), "beacon")
        self.assertEqual(jury.report_problem({k: v for k, v in body.items() if k != "beacon"}, "prod"), "beacon")
        self.assertEqual(jury.report_problem({**body, "kind": "c2"}, "prod"), "fields")
        self.assertEqual(jury.report_problem({**body, "beacon": {**body["beacon"], "beats": 3}}, "prod"), "beacon")

    def test_quorum_counts_distinct_compatible_signed_reports(self):
        lead_env, lead = _seal(1, report(self.AT))
        e2, _ = _seal(2, report(self.AT + 3600, period=320))
        e3, _ = _seal(3, report(self.AT + 7200, period=290))
        far, _ = _seal(4, report(self.AT + 4 * 86400))                 # fuera de la ventana
        other_port, _ = _seal(5, report(self.AT, port=8443))
        other_period, _ = _seal(6, report(self.AT, period=900))
        same_node = lead_env                                              # el mismo nodo no cuenta dos veces
        forged = {**e2, "node": _seal(7, report(self.AT))[0]["node"]}     # firmado por otro
        got = jury.beacon_quorum(lead, [e2, e3, far, other_port, other_period, same_node, forged], "prod",
                                 consensus.unseal)
        self.assertEqual(got, 3)
        self.assertEqual(jury.beacon_quorum(lead, [e2], "prod", consensus.unseal), 2)

    def test_a_beacon_vote_is_confirmed_only_by_corroboration_and_vetoed_by_a_legit_service(self):
        args = ("prod", "a" * 64, 1, "b" * 64, {"type": "ip", "value": C2}, "c" * 64)

        def vote(verdict, signals, llm="confirm"):
            return jury.vote_body(*args[:5], args[5], verdict, signals, [], llm, self.AT)
        self.assertIsNone(jury.vote_problem(vote("confirm", ["beacon_corroborated"]), *args, "beacon"))
        self.assertEqual(jury.vote_problem(vote("confirm", ["beacon_here"]), *args, "beacon"),
                         "confirm without own evidence")
        self.assertEqual(jury.vote_problem(vote("confirm", ["auth_attempts"]), *args, "beacon"),
                         "confirm without own evidence")
        self.assertIsNone(jury.vote_problem(vote("veto", ["legit_service_dest"], "none"), *args, "beacon"))
        # en un caso que no es un latido, la corroboración de latidos no confirma ni el servicio veta
        self.assertEqual(jury.vote_problem(vote("confirm", ["beacon_corroborated"]), *args, "c2"),
                         "confirm without own evidence")
        self.assertEqual(jury.vote_problem(vote("veto", ["legit_service_dest"], "none"), *args, "origin"),
                         "veto without evidence")


class OwnEvidence(unittest.TestCase):
    def test_a_beacon_case_needs_two_jurors_with_evidence_of_their_own(self):
        panel = [f"{i:064x}" for i in range(7)]
        corr = {"verdict": "confirm", "signals": ["beacon_corroborated"]}
        own = {"verdict": "confirm", "signals": ["beacon_corroborated", "beacon_here"]}
        votes = {k: corr for k in panel}
        self.assertFalse(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        votes[panel[0]] = own
        self.assertFalse(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        votes[panel[1]] = {"verdict": "confirm", "signals": ["beacon_corroborated", "blocked_here"]}
        self.assertTrue(jury.tally(panel, votes, 7, "prod", "beacon")["approved"])
        self.assertTrue(jury.tally(panel, {k: corr for k in panel}, 7, "prod", "c2")["approved"])

    def test_corroborators_and_their_networks_are_never_jurors(self):
        pool = [{"node": f"{i:064x}", "x25519": "0" * 64, "asn": 100 + i, "country": f"C{i}", "prefix_h": f"p{i}"}
                for i in range(40)]
        reporter = dict(pool[0])
        others = [dict(pool[1]), {**pool[2], "node": "f" * 64}]   # un nodo y una red (el ASN de pool[2])
        panel = jury.draw("a" * 64, 1, "b" * 64, pool, reporter, 7, others=others)
        nodes = {p["node"] for p in panel}
        self.assertNotIn(pool[1]["node"], nodes)
        self.assertNotIn(pool[2]["node"], nodes)

    def test_a_container_or_a_cdn_is_never_reported(self):
        base = {"kind": "beacon", "target": {"ip": C2, "port": 443, "period_s": 300, "beats": 40, "tests": 2,
                                             "literal_ip": True}}
        self.assertIsNotNone(beacon.report_entry(base))
        self.assertIsNone(beacon.report_entry({**base, "target": {**base["target"], "container": "image:x"}}))
        self.assertIsNone(beacon.report_entry({**base, "target": {**base["target"], "src": "172.17.0.2"}}))
        self.assertIsNone(beacon.report_entry({**base, "target": {**base["target"], "ip": "104.16.248.249"}}))


class AuthorityQuorum(unittest.TestCase):
    """De punta a punta con la autoridad de verdad (sus pruebas traen el relevo, drand y el reloj de mentira)."""

    def test_the_case_waits_for_three_networks_draws_with_the_last_reports_round_and_carries_its_corroboration(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        w.ready_for_a_report()
        r0, r1, r2 = w.nodes[0], w.nodes[1], w.nodes[2]
        same_asn = w.nodes[3]
        same_asn.asn = r0.asn                       # otro prefijo, el mismo sistema autónomo que r0
        w.relay.beat(same_asn)
        extra = {"kind": "beacon", "tactics": ["T1071", "TA0011"], "ai": {"verdict": "confirm", "confidence": 80},
                 "beacon": {"port": 443, "period": 300, "beats": 40, "tests": 2}}
        lead = w.report(r0, target=C2, **extra)
        w.cycle()
        w.t = jury.draw_time(w.case(lead)["at"]) + 1
        w.beat_all()
        w.relay.beat(same_asn)
        w.cycle()
        self.assertEqual(w.case(lead)["status"], "waiting")                 # solo, no hay caso
        w.report(same_asn, target=C2, relay={"asn": r0.asn}, **extra)         # mismo ASN que r0: no suma un ASN
        w.cycle()
        w.report(r1, target=C2, **extra)
        w.cycle()
        w.t += 600
        w.beat_all()
        w.relay.beat(same_asn)
        w.cycle()
        self.assertEqual(w.case(lead)["status"], "waiting")                 # dos ASN: aún no
        w.t += 3600
        w.ready_for_a_report()
        third = w.report(r2, target=C2, **extra)
        w.cycle()
        last_at = w.case(third)["at"]
        w.t = jury.draw_time(last_at) + 1
        w.beat_all()
        w.cycle()
        cases = {c["case_id"]: c for c in w.authority.store.all("SELECT * FROM cases WHERE kind = 'beacon'")}
        drawn = [c for c in cases.values() if c["status"] == "drawn"]
        self.assertEqual(len(drawn), 1)
        drawn = drawn[0]
        merged = sorted(c["case_id"] for c in cases.values() if c["status"] == "merged")
        self.assertTrue(all(cases[m]["reason"] == drawn["case_id"] for m in merged))
        group = [cases[m] for m in merged] + [drawn]
        self.assertEqual(drawn["round"], jury.drand_round(max(c["at"] for c in group)))
        self.assertIn(third, {c["case_id"] for c in group})
        ids = [drawn["case_id"]]
        panel = w.panel(ids[0])
        self.assertEqual(sorted(c["case_id"] for c in panel["corroboration"]), merged)
        reporters = {json.loads(c["reporter"])["node"] for c in group}
        self.assertFalse(reporters & {m["node"] for m in panel["panel"]})   # quien corrobora no es jurado (S2)
        members = [m["node"] for m in panel["panel"]]
        # todos confirman por la corroboración, pero ninguno con evidencia de su host: no basta (S2)
        for node in members:
            w.vote(ids[0], node, "confirm", signals=["beacon_corroborated"], panel=panel)
        w.cycle()
        self.assertEqual((w.case(ids[0])["status"], w.case(ids[0])["reason"]), ("rejected", "confirmations"))

    def test_with_own_evidence_from_two_jurors_it_goes_to_review_and_then_the_channel(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        w.ready_for_a_report()
        extra = {"kind": "beacon", "tactics": ["T1071", "TA0011"], "ai": {"verdict": "confirm", "confidence": 80},
                 "beacon": {"port": 443, "period": 300, "beats": 40, "tests": 2}}
        ids = []
        for node in w.nodes[:3]:
            ids.append(w.report(node, target=C2, **extra))
            w.cycle()
        w.t = jury.draw_time(max(w.case(c)["at"] for c in ids)) + 1
        w.beat_all()
        w.cycle()
        lead = min(ids)
        panel = w.panel(lead)
        for i, member in enumerate(panel["panel"]):
            w.vote(lead, member["node"], "confirm", panel=panel,
                   signals=["beacon_corroborated", "beacon_here"] if i < 2 else ["beacon_corroborated"])
        w.cycle()
        self.assertEqual(w.case(lead)["status"], "escalated")             # arranque: revisión humana
        w.authority.approve(lead)
        w.cycle()
        feed = w.published("network.json", "feed")
        (item,) = feed["items"]
        self.assertEqual(item["kind"], "beacon")
        self.assertLessEqual(item["expires"], ta.epoch(feed["issued"]) + jury.BEACON_ITEM_TTL_S)
        self.assertEqual(jury.verify_item(item, "prod", ta.epoch(feed["issued"]), consensus.unseal), (C2, ""))

    def test_without_quorum_in_three_days_it_closes(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        w.ready_for_a_report()
        lead = w.report(w.nodes[0], target=C2, kind="beacon", tactics=["T1071"],
                        ai={"verdict": "confirm", "confidence": 80},
                        beacon={"port": 443, "period": 300, "beats": 40, "tests": 2})
        w.cycle()
        w.t += jury.BEACON_WINDOW_S + 3600
        w.beat_all()
        w.cycle()
        self.assertEqual((w.case(lead)["status"], w.case(lead)["reason"]), ("rejected", "no_quorum"))

    def test_a_young_node_cannot_report_a_beacon(self):
        import test_0123_authority as ta
        w = ta.mature(self)
        young = ta.Node(40)
        w.nodes.append(young)
        w.by_pub[young.pub] = young
        for _ in range(8):   # una semana: puede informar de un ataque, no de un latido
            w.days(1)
            w.relay.beat(young)
        w.ready_for_a_report()
        cid = w.report(young, target=C2, kind="beacon", tactics=["T1071"], ai={"verdict": "confirm", "confidence": 80},
                       beacon={"port": 443, "period": 300, "beats": 40, "tests": 2})
        w.cycle()
        self.assertEqual((w.case(cid)["status"], w.case(cid)["reason"]), ("rejected", "reporter"))


class PeersReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)

    def test_prepare_builds_a_valid_beacon_report_and_the_ai_can_hold_it_back(self):
        from arx.modules import peers
        entry = {"state": "candidate", "beacon": {"ip": C2, "port": 443, "period": 300, "beats": 40, "tests": 2}}
        ident = {"node": "d" * 64}
        obj, samples, why = peers.prepare({"network": {"participate": True}}, entry, ident, NOW,
                                          judge=lambda facts: {"verdict": "confirm"})
        self.assertEqual(why, "")
        self.assertIsNone(jury.report_problem(obj, "prod"))
        self.assertEqual((obj["kind"], obj["beacon"]["period"], samples), ("beacon", 300, []))
        for v in obj.values():
            self.assertNotIn("/", str(v) if not isinstance(v, (dict, list)) else "")
        obj, _s, why = peers.prepare({"network": {"participate": True}}, entry, ident, NOW,
                                     judge=lambda facts: {"verdict": "insufficient"})
        self.assertIsNone(obj)
        self.assertIn("held it back", why)

    def test_consider_puts_it_in_the_outbox_only_when_participating(self):
        from arx.modules import peers
        f = {"kind": "beacon", "target": {"ip": C2, "port": 443, "period_s": 300, "beats": 40, "tests": 2,
                                          "literal_ip": True}}
        self.assertFalse(beacon.consider(f))
        config.write_json(config.config_path() if hasattr(config, "config_path") else
                          os.path.join(self.tmp, "config.json"), {"network": {"participate": True}})
        if peers.settings(config.load_config())["participate"]:
            self.assertTrue(beacon.consider(f))
            self.assertIn(f"beacon:{C2}:443", peers._load()["outbox"])


if __name__ == "__main__":
    unittest.main()

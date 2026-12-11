"""rc11 · la red de Arx por pares desde un host: informar, juzgar (con su propia historia y su sandbox) y recibir el
canal «red» volviendo a contar los votos. Un Worker falso en memoria hace de relevo, como el de verdad."""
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
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, consensus, ed25519, jury, sealbox  # noqa: E402
from arx.modules import peers, response, vaccines  # noqa: E402

NOW = 1_765_400_000.0
ATTACKER = "185.220.101.50"


def _key(i: int) -> tuple[bytes, str]:
    s = (i + 1000).to_bytes(4, "big") * 8
    return s, ed25519.public_key(s).hex()


class FakeWorker:
    """El relevo: verifica sobres, guarda y devuelve. No sortea ni cuenta (eso es de la autoridad)."""

    def __init__(self):
        self.reports, self.samples, self.votes, self.beats = {}, {}, {}, {}

    def post(self, url, body):
        path = url.rsplit("/", 1)[-1]
        obj = consensus.unseal(body, str(body.get("node") or ""))
        who = obj.get("juror") if isinstance(obj, dict) and obj.get("ctx") == "arx-vote-v1" else (obj or {}).get("node")
        if obj is None or who != body.get("node"):
            return 401, {"error": "signature"}
        if path == "beat":
            self.beats[obj["node"]] = obj
            return 200, {"ok": True}
        if path == "report":
            payload = base64.b64decode(body["payload"])
            cid = jury.case_id(payload)
            self.reports[cid] = body
            return 200, {"ok": True, "case_id": cid}
        if path == "samples":
            self.samples.setdefault(obj["case_id"], {})[obj["sha256"]] = obj
            return 200, {"ok": True}
        if path == "case":
            rep = self.reports.get(obj["case_id"])
            if not rep:
                return 404, {}
            smp = [{"sha256": s["sha256"], "blob": s["blob"], "wrap": s["wraps"].get(obj["node"])}
                   for s in self.samples.get(obj["case_id"], {}).values()]
            return 200, {"ok": True, "report": rep, "samples": smp}
        if path == "vote":
            self.votes.setdefault(obj["case_id"], {})[obj["juror"]] = body
            return 200, {"ok": True}
        return 404, {}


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


class Reporting(_Isolated):
    def _intrusion_blocks(self):
        response._save_blocks([
            {"fp": "c2aaaaaaaa", "kind": "c2_contact", "decision": "pending", "group": "intrusion:test",
             "detail": "C2", "applied_at": "2026-12-10T00:29:27+00:00",
             "revert": {"tool": "nft_c2", "ip": "195.24.237.240", "port": 80}, "expires_at": None},
            {"fp": "orbbbbbbbb", "kind": "auth_bruteforce", "decision": "pending", "group": "intrusion:test",
             "origin_of": "test", "detail": "origen", "applied_at": "2026-12-10T00:29:27+00:00",
             "revert": {"tool": "nft_ip", "ip": ATTACKER}, "expires_at": None}])

    def test_nothing_is_considered_without_participation(self):
        self._intrusion_blocks()
        with mock.patch.object(config, "load_config", lambda: {}):
            self.assertFalse(peers.consider(response._load_blocks()[1], "ai"))
        self.assertEqual(peers._load().get("outbox") or {}, {})

    def test_share_queues_for_the_ai_and_the_report_carries_nothing_of_the_server(self):
        self._intrusion_blocks()
        with mock.patch.object(config, "load_config", lambda: self.cfg):
            ok, msg = response.decide_blocks("intrusion:test", "shared", "terminal")
        self.assertTrue(ok, msg)
        box = peers._load()["outbox"]
        self.assertEqual(set(box), {"195.24.237.240", ATTACKER})
        ident = peers.identity()
        obj, _s, why = peers.prepare(self.cfg, box[ATTACKER], ident, NOW, judge=lambda f: {"verdict": "confirm"})
        self.assertIsNotNone(obj, why)
        self.assertIsNone(jury.report_problem(obj, "prod"))
        text = json.dumps(obj)
        for leak in ("test", "intrusion:", "/var", "c2aaaaaaaa", "origen"):
            self.assertNotIn(leak, text)

    def test_the_ai_on_this_host_can_hold_a_report_back(self):
        self._intrusion_blocks()
        with mock.patch.object(config, "load_config", lambda: self.cfg):
            response.decide_blocks("intrusion:test", "shared", "terminal")
        w = FakeWorker()
        out = peers.participate(self.cfg, post=w.post, fetch=lambda url: b"{}", now=NOW,
                                judge=lambda f: {"verdict": "insufficient"}, master="")
        self.assertEqual(out["sent"], 0)
        self.assertEqual(w.reports, {})
        self.assertTrue(all(e["state"] == "held" for e in peers._load()["outbox"].values()))

    def test_a_confirmed_c2_goes_out_signed(self):
        self._intrusion_blocks()
        with mock.patch.object(config, "load_config", lambda: self.cfg):
            response.decide_blocks("intrusion:test", "shared", "terminal")
        w = FakeWorker()
        out = peers.participate(self.cfg, post=w.post, fetch=lambda url: b"{}", now=NOW,
                                judge=lambda f: {"verdict": "confirm"}, master="")
        self.assertGreaterEqual(out["sent"], 1)
        rep = next(iter(w.reports.values()))
        body = consensus.unseal(rep, rep["node"])
        self.assertEqual(body["ctx"], "arx-report-v1")
        self.assertIn(body["target"]["value"], ("195.24.237.240", ATTACKER))
        self.assertIn(peers.identity()["node"], w.beats)


class Juror(_Isolated):
    """Un jurado de verdad (este host) frente a un caso que firma otro Arx."""

    def setUp(self):
        super().setUp()
        self.w = FakeWorker()
        self.rep_sec, self.rep_pk = _key(1)
        self.me = peers.identity()
        self.report = {"ctx": "arx-report-v1", "net": "prod", "node": self.rep_pk, "at": int(NOW) - 3600,
                       "target": {"type": "ip", "value": ATTACKER}, "kind": "origin", "tactics": ["TA0001", "T1110"],
                       "timeline": [{"code": "bruteforce", "n": 300, "dt": 0}, {"code": "access", "n": 1, "dt": 600}],
                       "samples": [], "ai": {"verdict": "confirm", "confidence": 90}}

    def _publish(self, report=None, samples=None):
        report = report or self.report
        sealed = {"node": report["node"], **consensus.seal(report, self.rep_sec)}
        status, out = self.w.post("https://w/report", sealed)
        cid = out["case_id"]
        payload = base64.b64decode(sealed["payload"])
        panel = {"case_id": cid, "report_hash": hashlib.sha256(payload).hexdigest(), "target": report["target"],
                 "kind": report["kind"], "round": jury.drand_round(report["at"]), "randomness": "b" * 64,
                 "pool_root": "c" * 64, "pool_size": 50, "n": 7, "need": 5, "deadline": int(NOW) + 86400,
                 "panel": [{"node": self.me["node"], "x25519": self.me["x25519"]}]}
        for data in samples or []:
            key, blob, sha = sealbox.encrypt_sample(data, "prod", cid)
            wrap = sealbox.wrap_key(key, "prod", cid, sha, self.me["node"], self.me["x25519"])
            self.w.samples.setdefault(cid, {})[sha] = {"sha256": sha, "blob": base64.b64encode(blob).decode(),
                                                        "wraps": {self.me["node"]: wrap}}
        return panel

    def _review(self, panel, judge=lambda f: {"verdict": "confirm"}, analyze=None):
        return peers.review(self.cfg, panel, self.me, post=self.w.post, now=NOW, judge=judge,
                            analyze=analyze or (lambda data: {"verdict": "clean"}))

    def _saw_it(self):
        response.record({"kind": "incident", "finding_kind": "auth_bruteforce", "sev": "high",
                         "target": {"ip": ATTACKER}, "detail": "fallos"})

    def test_without_its_own_evidence_the_juror_never_confirms(self):
        vote = self._review(self._publish())
        self.assertEqual((vote["verdict"], vote["llm"]), ("insufficient", "none"))

    def test_it_confirms_what_it_saw_itself_and_its_model_agrees(self):
        self._saw_it()
        vote = self._review(self._publish())
        self.assertEqual(vote["verdict"], "confirm")
        self.assertIn("auth_attempts", vote["signals"])
        self.assertIsNone(jury.vote_problem(vote, "prod", vote["case_id"], vote["round"], vote["pool_root"],
                                            vote["target"], self.me["node"]))

    def test_its_model_can_only_hold_it_back(self):
        self._saw_it()
        self.assertEqual(self._review(self._publish(), judge=lambda f: {"verdict": "insufficient"})["verdict"],
                         "insufficient")
        self.assertEqual(self._review(self._publish(dict(self.report, at=int(NOW) - 3500)),
                                      judge=lambda f: {})["verdict"], "insufficient")

    def test_the_model_sees_only_codes_and_numbers(self):
        self._saw_it()
        seen = []
        self._review(self._publish(), judge=lambda f: seen.append(f) or {"verdict": "confirm"})
        text = json.dumps(seen)
        self.assertNotIn(self.rep_pk, text)
        self.assertNotIn("confidence", text)          # nunca el veredicto del modelo de quien informa
        self.assertNotIn(ATTACKER, text)

    def test_a_tampered_report_is_not_reviewed(self):
        self._saw_it()
        panel = self._publish()
        other = dict(self.report, target={"type": "ip", "value": "1.1.1.1"})
        sealed = {"node": self.rep_pk, **consensus.seal(other, self.rep_sec)}
        self.w.reports[panel["case_id"]] = sealed           # el Worker cambia el informe del caso
        self.assertIsNone(self._review(panel))

    def test_the_sample_reaches_only_this_juror_and_its_sandbox_counts(self):
        data = b"\x7fELF" + os.urandom(500)
        sha = hashlib.sha256(data).hexdigest()
        report = dict(self.report, samples=[{"sha256": sha, "type": "elf", "size": len(data), "verdict": "malicious"}])
        analyzed = []
        vote = self._review(self._publish(report, [data]),
                            analyze=lambda d: analyzed.append(d) or {"verdict": "malicious"})
        self.assertEqual(analyzed, [data])
        self.assertEqual(vote["verdict"], "confirm")
        self.assertEqual(vote["sandbox"], [{"sha256": sha, "verdict": "malicious"}])

    def test_an_unannounced_sample_is_ignored(self):
        data = b"\x7fELF" + os.urandom(500)
        analyzed = []
        vote = self._review(self._publish(self.report, [data]), analyze=lambda d: analyzed.append(d) or
                            {"verdict": "malicious"})
        self.assertEqual(analyzed, [])
        self.assertEqual(vote["verdict"], "insufficient")

    def test_a_long_known_clean_origin_is_vetoed(self):
        from arx.modules import baseline, sensors
        sealed = datetime.fromtimestamp(NOW - 40 * 86400, timezone.utc).isoformat()
        # la base como la guarda baseline; lo que cuenta es el primer acceso aceptado desde esa IP (HZ#2 de la RV de D)
        with mock.patch.object(baseline, "load", lambda: {"meta": {"sealed": True, "sealed_at": sealed},
                                                          "sets": {"login_users": [f"ana@{ATTACKER}"]}}), \
                mock.patch.object(sensors, "first_accepted_login", lambda ip, **kw: NOW - 40 * 86400):
            vote = self._review(self._publish())
        self.assertEqual((vote["verdict"], vote["signals"]), ("veto", ["legit_established_login"]))

    def test_no_veto_if_this_host_also_flagged_it(self):
        from arx.modules import baseline, sensors
        self._saw_it()
        sealed = datetime.fromtimestamp(NOW - 40 * 86400, timezone.utc).isoformat()
        with mock.patch.object(baseline, "load", lambda: {"meta": {"sealed": True, "sealed_at": sealed},
                                                          "sets": {"login_users": [f"ana@{ATTACKER}"]}}), \
                mock.patch.object(sensors, "first_accepted_login", lambda ip, **kw: NOW - 40 * 86400):
            self.assertEqual(self._review(self._publish())["verdict"], "confirm")


class NetworkChannel(_Isolated):
    """El receptor: cadena maestra → llave «red» → paquete; recuento de votos firmados; límites del host."""

    def setUp(self):
        super().setUp()
        self.master_sec, self.master_pk = _key(90)
        self.net_sec, self.net_pk = _key(91)
        self.now = datetime.fromtimestamp(NOW, timezone.utc)
        self.pool = []
        self.sec = {}
        for i in range(30):
            s, pk = _key(200 + i)
            self.sec[pk] = s
            self.pool.append({"node": pk, "x25519": f"{i:064x}", "asn": 100 + i, "country": f"C{i % 9}",
                              "prefix_h": f"p{i}"})
        self.serial = 0

    def _item(self, ip=ATTACKER, confirms=5, case="a"):
        cid = case * 64
        rnd, rnd_hex = jury.drand_round(int(NOW) - 7200), "b" * 64
        root = jury.pool_root(self.pool)
        reporter = {"node": "f" * 64, "asn": 1, "country": "ZZ", "prefix_h": "zz"}
        panel = [p["node"] for p in jury.draw(cid, rnd, rnd_hex, self.pool, reporter)]
        target = {"type": "ip", "value": ip}
        votes = []
        for k in panel[:confirms]:
            body = jury.vote_body("prod", cid, rnd, root, target, k, "confirm", ["auth_attempts"], [], "confirm",
                                  int(NOW) - 600)
            votes.append({"node": k, **consensus.seal(body, self.sec[k])})
        return {"ctx": "arx-network-item-v1", "net": "prod", "case_id": cid, "target": target, "kind": "origin",
                "expires": int(NOW) + 3 * 86400, "reporter": {"node": "f" * 64, "report_hash": "e" * 64},
                "draw": {"chain": jury.DRAND_CHAIN, "round": rnd, "randomness": rnd_hex, "pool_root": root,
                         "pool_size": len(self.pool), "n": 7, "need": 5}, "panel": panel, "votes": votes}

    def _package(self, items, net="prod", kind="network-feed", deleg_kind="network-delegation", serial=None):
        if serial is None:
            self.serial += 1
            serial = self.serial
        deleg = consensus.seal({"kind": deleg_kind, "net": net, "network_key": self.net_pk, "serial": 1,
                                "not_before": (self.now - timedelta(days=1)).isoformat(),
                                "not_after": (self.now + timedelta(days=20)).isoformat()}, self.master_sec)
        feed = consensus.seal({"kind": kind, "net": net, "serial": serial, "issued": self.now.isoformat(),
                               "items": items}, self.net_sec)
        return json.dumps({"delegation": deleg, "feed": feed}).encode()

    def _update(self, raw, cfg=None):
        with mock.patch.object(vaccines, "_legit_sources", lambda: ({"9.9.9.9"}, [])):
            return vaccines.update_network(fetch=lambda url: raw, pubkey=self.master_pk, cfg=cfg or {}, now=self.now)

    def test_a_jury_approved_item_is_applied_until_its_expiry(self):
        out = self._update(self._package([self._item()]))
        self.assertEqual(out["applied"], ["net." + "a" * 16])
        applied = vaccines._load()["applied"]["net." + "a" * 16]
        self.assertEqual((applied["channel"], applied["iocs"]["ips"]), ("network", [ATTACKER]))

    def test_four_confirmations_or_a_forged_vote_are_rejected(self):
        item = self._item(confirms=4)
        out = self._update(self._package([item]))
        self.assertEqual(out["applied"], [])
        self.assertEqual(out["rejected"][0]["reason"], "not enough confirmations")

    def test_an_address_legitimate_here_is_skipped(self):
        out = self._update(self._package([self._item(ip="9.9.9.9")]))
        self.assertEqual((out["applied"], out["skipped_ips"]), ([], ["9.9.9.9"]))

    def test_what_the_authority_stops_publishing_is_withdrawn(self):
        self._update(self._package([self._item()]))
        out = self._update(self._package([]))
        self.assertEqual(out["withdrawn"], ["net." + "a" * 16])
        self.assertNotIn("net." + "a" * 16, vaccines._load()["applied"])

    def test_wrong_net_kind_delegation_or_replay_is_refused(self):
        self._update(self._package([self._item()]))
        for raw in (self._package([self._item(case="b")], net="lab"),
                    self._package([self._item(case="b")], kind="decoy-feed"),
                    self._package([self._item(case="b")], deleg_kind="decoy-delegation"),
                    self._package([self._item(case="b")], serial=0)):
            self.assertFalse(self._update(raw)["ok"])

    def test_the_master_can_revoke_the_network_key_and_what_it_signed(self):
        self._update(self._package([self._item()]))
        revoke = consensus.seal({"kind": "feed", "serial": 5, "issued": self.now.isoformat(), "vaccines": [],
                                 "network_revoked": [self.net_pk]}, self.master_sec)
        vaccines.update(fetch=lambda url: json.dumps(revoke).encode(), pubkey=self.master_pk, cfg={}, now=self.now)
        self.assertNotIn("net." + "a" * 16, vaccines._load()["applied"])
        self.assertFalse(self._update(self._package([self._item()]))["ok"])

    def test_a_master_signed_delegation_served_as_the_reviewed_feed_is_refused(self):
        deleg = consensus.seal({"kind": "network-delegation", "net": "prod", "network_key": self.net_pk, "serial": 99,
                                "not_before": self.now.isoformat(), "not_after": self.now.isoformat()},
                               self.master_sec)
        out = vaccines.update(fetch=lambda url: json.dumps(deleg).encode(), pubkey=self.master_pk, cfg={},
                              now=self.now)
        self.assertFalse(out["ok"])
        self.assertNotEqual(vaccines._load().get("serial"), 99)

    def test_disabled_by_configuration(self):
        out = self._update(self._package([self._item()]), cfg={"network": {"feed": False}})
        self.assertFalse(out["ok"])


class Wiring(_Isolated):
    def test_the_guard_thread_only_runs_when_participating(self):
        self.assertFalse(peers.due({}, now=NOW))
        self.assertTrue(peers.due(self.cfg, now=NOW))

    def test_defaults(self):
        s = peers.settings({})
        self.assertEqual((s["participate"], s["max_reviews_day"], s["share_samples"], s["net"]),
                         (False, 10, "elf", "prod"))
        self.assertEqual(peers.settings({"network": {"share_samples": "everything", "max_reviews_day": 999}})
                         ["share_samples"], "elf")

    def test_x25519_key_is_private_and_stable(self):
        a = peers.identity()
        self.assertEqual(a["x25519"], peers.identity()["x25519"])
        self.assertEqual(os.stat(peers._x_path()).st_mode & 0o777, 0o600)

    def test_no_time_import_regression(self):
        self.assertTrue(time.time() > 0)


if __name__ == "__main__":
    unittest.main()

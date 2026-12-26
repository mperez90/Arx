"""B79 · Por tipo de hallazgo: cuántos se vieron, cuántos se aceptaron y cuántos se deshicieron. Solo cifras y tipos del
catálogo, en el informe opcional y en el recolector, que no da ninguna tasa con menos de 30 instalaciones."""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-kinds-")
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": self.d + "/c", "ARX_STATE_DIR": self.d + "/s"})
        env.start()
        self.addCleanup(env.stop)
        from arx import config
        from arx.modules import metrics, response
        config.state_dir().mkdir(parents=True, exist_ok=True)
        self.config, self.m, self.r = config, metrics, response

    def lines(self):
        p = self.config.state_dir() / "incidents.jsonl"
        return [json.loads(x) for x in p.read_text().split("\n") if x] if p.exists() else []


class Counting(Base):
    def test_what_was_seen_accepted_and_undone_by_type(self):
        for e in ({"kind": "incident", "new": True, "finding_kind": "listen_ports", "detail": "0.0.0.0:81"},
                  {"kind": "incident", "new": True, "finding_kind": "listen_ports", "detail": "0.0.0.0:82"},
                  {"kind": "incident", "new": False, "finding_kind": "listen_ports"},
                  {"kind": "accepted", "finding_kind": "listen_ports", "by": "human"},
                  {"kind": "accepted", "finding_kind": "listen_ports", "by": "ai"},
                  {"kind": "accepted", "detail": "de una versión anterior"},
                  {"kind": "block_lifted", "finding_kinds": ["webshell_file", "/etc/passwd", 7]},
                  {"kind": "incident", "new": True, "finding_kind": "web01.example"}):
            self.r.record(e)
        self.assertEqual(self.m.by_kind(7), {"listen_ports": {"seen": 2, "accepted": 1, "reverted": 0},
                                             "webshell_file": {"seen": 0, "accepted": 0, "reverted": 1}})

    def test_accepting_the_same_one_twice_at_once_counts_one(self):
        from arx.modules import baseline
        from arx.modules.response import findings_store, tier2
        now = datetime.now(timezone.utc).isoformat()
        fp = "abcdef012345"
        findings_store._save_findings({fp: {"fp": fp, "kind": "listen_ports", "set": "listen_ports", "item": "0.0.0.0:81",
                                            "detail": "0.0.0.0:81", "sev": "med", "first": now, "last": now, "at": now}})
        both = threading.Barrier(2)
        with mock.patch.object(baseline, "accept", side_effect=lambda *_a, **_k: both.wait(20) >= 0):
            accepting = [threading.Thread(target=tier2.accept, args=(fp,)) for _ in range(2)]
            for t in accepting:
                t.start()
            for t in accepting:
                t.join(30)
        self.assertEqual([e["kind"] for e in self.lines()].count("accepted"), 2)
        self.assertEqual(self.m.by_kind(7), {"listen_ports": {"seen": 0, "accepted": 1, "reverted": 0}})

    def test_only_what_falls_in_the_window(self):
        self.r.record({"kind": "incident", "new": True, "finding_kind": "listen_ports"})
        later = datetime.now(timezone.utc) + timedelta(days=9)
        self.assertEqual(self.m.by_kind(7, later), {})

    def test_lifting_a_block_says_the_type_and_the_operator_undoing_itself_does_not(self):
        from arx.modules.response import blocking
        block = {"fp": "f1", "kind": "auth_bruteforce", "also": [{"fp": "f2", "kind": "webshell_file"}]}
        self.assertEqual(blocking.reverted_kinds([block, dict(block)]),
                         {"finding_kinds": ["auth_bruteforce", "webshell_file"]})
        self.assertEqual(blocking.reverted_kinds([block], by="ai"), {})
        self.assertEqual(blocking.reverted_kinds([{"fp": "viejo"}]), {})

    def test_unblocking_leaves_the_type_in_the_journal(self):
        from arx.modules.response import blocking
        until = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        blocking._save_blocks([{"fp": "abc123", "kind": "auth_bruteforce", "detail": "x", "ip": "203.0.113.9",
                                "expires": until, "revert": {"tool": "nft", "ip": "203.0.113.9"}}])
        with mock.patch.object(blocking._base, "_is_linux_root", return_value=False):
            ok, msg = blocking.unblock("abc123")
        self.assertTrue(ok, msg)
        self.assertEqual(self.m.by_kind(7), {"auth_bruteforce": {"seen": 0, "accepted": 0, "reverted": 1}})

    def test_giving_back_a_quarantined_file_says_the_type(self):
        f = Path(self.d) / "x.php"
        f.write_text("<?php ?>")
        q = self.r.quarantine_file(str(f), restorable=True, kind="webshell_file")
        self.assertFalse(f.exists())
        self.r.restore_quarantined(os.path.basename(str(q)))
        self.assertTrue(f.exists())
        self.assertEqual(self.m.by_kind(7), {"webshell_file": {"seen": 0, "accepted": 0, "reverted": 1}})


class WithoutItsTypeInTheVault(Base):
    """Una entrada de la cuarentena anterior a que se guardara el tipo: lo dice el registro sellado, o se cuenta aparte."""

    def kept(self, name="x.php", **more):
        self.f = Path(self.d) / name
        self.f.write_text("<?php ?>")
        return os.path.basename(str(self.r.quarantine_file(str(self.f), restorable=True, **more)))

    def back(self, qid, **by):
        self.r.restore_quarantined(qid, **by)
        self.assertTrue(self.f.exists())
        return {k: n["reverted"] for k, n in self.m.by_kind(7).items() if n["reverted"]}, \
            self.m.compute(7)["reverted_untyped"]

    def test_the_incident_that_names_it_says_the_type(self):
        q = self.kept()
        self.r.record({"kind": "incident", "finding_kind": "listen_ports", "detail": f"/srv/{q}", "status": "visto"})
        self.r.record({"kind": "incident", "finding_kind": "webshell_file", "status": f"movido: {q} (arx restore)"})
        self.assertEqual(self.back(q, by_hand=True), ({"webshell_file": 1}, 0))

    def test_what_a_person_authorized_takes_the_type_of_its_incident(self):
        self.r.record({"kind": "incident", "finding_kind": "webshell_file", "detail": "guion en /srv/x.php", "status": "espera"})
        q = self.kept()
        self.r.record({"kind": "tier2_executed", "detail": "guion en /srv/x.php", "result": f"movido: {q}"})
        self.assertEqual(self.back(q, by_hand=True), ({"webshell_file": 1}, 0))

    def test_what_the_operator_did_takes_the_type_of_its_incident(self):
        self.r.record({"kind": "incident", "finding_kind": "webshell_file", "fp": "abc123", "detail": "uno"})
        self.r.record({"kind": "incident", "finding_kind": "listen_ports", "fp": "def456", "detail": "otro"})
        q = self.kept()
        self.r.record({"kind": "ai_action", "fp": "abc123", "detail": "uno", "result": f"movido: {q}"})
        self.assertEqual(self.back(q, by_hand=True), ({"webshell_file": 1}, 0))

    def test_the_same_mark_or_the_same_path_say_it_when_no_line_names_it(self):
        self.r.record({"kind": "incident", "finding_kind": "intrusion", "fp": "intrusion:ana"})
        self.assertEqual(self.back(self.kept(bfp="intrusion:ana"), by_hand=True), ({"intrusion": 1}, 0))
        self.r.record({"kind": "incident", "finding_kind": "integrity", "target": {"path": str(self.f)}})
        self.f.unlink()
        self.assertEqual(self.back(self.kept(), by_hand=True), ({"integrity": 1, "intrusion": 1}, 0))

    def test_two_types_for_its_path_say_none(self):
        for kind in ("integrity", "webshell_file"):
            self.r.record({"kind": "incident", "finding_kind": kind, "target": {"path": str(Path(self.d) / "x.php")}})
        self.assertEqual(self.back(self.kept(), by_hand=True), ({}, 1))

    def test_a_line_with_no_seal_says_nothing(self):
        q = self.kept()
        self.r.record({"kind": "incident", "finding_kind": "listen_ports", "status": "visto"})
        with (self.config.state_dir() / "incidents.jsonl").open("a") as f:
            f.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "kind": "incident",
                                "finding_kind": "webshell_file", "status": q}) + "\n")
        self.assertEqual(self.back(q, by_hand=True), ({}, 1))

    def test_with_nothing_on_record_it_is_counted_apart_and_said(self):
        from arx import telemetry
        self.assertEqual(self.back(self.kept(), by_hand=True), ({}, 1))
        with mock.patch("builtins.print") as out:
            self.m.run(7)
        printed = "\n".join(str(a) for c in out.call_args_list for a in c.args)
        self.assertIn("devueltos por ti, sin tipo de hallazgo en el registro  1", printed)
        self.assertEqual(telemetry._noise(7)["reverted_untyped"], 1)

    def test_what_arx_puts_back_by_itself_is_not_counted(self):
        self.assertEqual(self.back(self.kept()), ({}, 0))

    def test_undo_by_its_id_counts_too(self):
        q = self.kept()
        self.r.record({"kind": "incident", "finding_kind": "webshell_file", "status": f"movido: {q}"})
        ok, msg = self.r.undo(q)
        self.assertTrue(ok, msg)
        self.assertEqual(self.m.by_kind(7)["webshell_file"]["reverted"], 1)


class Report(Base):
    def test_the_report_has_the_counters_and_what_show_prints_is_what_is_sent(self):
        from arx import telemetry
        self.r.record({"kind": "incident", "new": True, "finding_kind": "listen_ports", "detail": "10.0.0.9:81"})
        with mock.patch.dict(os.environ):
            os.environ.pop("ARX_TELEMETRY", None)
            os.environ.pop("DO_NOT_TRACK", None)
            with mock.patch("builtins.print"):
                telemetry.set_consent(True)
            sent = []
            self.assertEqual(telemetry.send(post=lambda url, body: sent.append(body) or {}), "ok")
            with mock.patch("builtins.print") as out:
                telemetry.run("show")
        self.assertEqual(sent[0]["kinds"], {"listen_ports": {"seen": 1, "accepted": 0, "reverted": 0}})
        printed = "\n".join(str(a) for c in out.call_args_list for a in c.args)
        shown = json.loads(printed[printed.index("{"):printed.rindex("}") + 1])
        self.assertEqual(shown["kinds"], sent[0]["kinds"])
        self.assertEqual(set(shown), set(sent[0]))

    def test_it_never_outgrows_what_the_collector_takes(self):
        from arx import kinds, telemetry
        every = {k: {"seen": 99999, "accepted": 99999, "reverted": 99999} for k in kinds.FINDING_KINDS}
        with mock.patch.object(self.m, "by_kind", return_value=every):
            report = telemetry.build()
        self.assertEqual(len(report["kinds"]), min(len(every), telemetry.KINDS_MAX))
        self.assertLess(len(json.dumps(report).encode()), 14 * 1024)


class Collector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("collector_kinds", REPO / "tools/telemetry-collector/collector.py")
        cls.c = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.c)

    def report(self, i, **kinds):
        return {"schema": 1, "install_id": f"{i:032x}", "arx": "0.1.3", "kinds": kinds}

    def test_only_three_whole_numbers_per_type_get_in(self):
        good = {"seen": 3, "accepted": 1, "reverted": 0}
        raw = self.report(1, listen_ports={**good, "path": "x"}, a_text={"seen": "many"}, less={"seen": -1},
                          yes={"seen": True}, number=4)
        self.assertEqual(self.c.validate(json.dumps(raw).encode())["kinds"], {"listen_ports": good})
        raw["kinds"] = "x"
        self.assertEqual(self.c.validate(json.dumps(raw).encode())["kinds"], {})
        del raw["kinds"]
        self.assertNotIn("kinds", self.c.validate(json.dumps(raw).encode()))

    def test_no_rate_below_thirty_installations(self):
        n = {"seen": 10, "accepted": 1, "reverted": 1}
        few = [self.report(i, port=n) for i in range(29)]
        self.assertEqual(self.c.rates(few * 3), {"installations": 29, "minimum": 30, "publishable": False, "kinds": {}})
        enough = [*few, self.report(29, port=n, rare=n), self.report(29, port=n)]
        got = self.c.rates(enough)
        self.assertTrue(got["publishable"])
        self.assertEqual(got["kinds"], {"port": {"installations": 30, "seen": 310, "accepted": 31, "reverted": 31,
                                                 "refuted_rate": 0.2}})

    def test_the_digest_names_the_types_most_often_refuted(self):
        text = self.c.summarize([self.report(1, port={"seen": 5, "accepted": 2, "reverted": 1})], "t")
        self.assertRegex(text, r"port +seen 5 · accepted 2 · reverted 1")
        self.assertNotIn("type not on record", text)

    def test_the_digest_says_what_was_undone_with_no_type(self):
        reports = [dict(self.report(i), noise={"reverted_untyped": n}) for i, n in ((1, 2), (2, 1), (3, "x"))]
        self.assertIn("undone, type not on record: 3", self.c.summarize(reports, "t"))


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · B69 · los casos con vetos que aprueba una persona: el caso sale del NAS, se firma en otra máquina y vuelve; y
los índices, comprobados por trozos antes de publicarlos.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib
import io
import json
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for part in ("src", os.path.join("tools", "vaccines"), os.path.join("tools", "network")):
    sys.path.insert(0, os.path.join(HERE, "..", part))

import authority  # noqa: E402
import feed  # noqa: E402
import overrule  # noqa: E402
import test_0123_authority as base  # noqa: E402
from test_0123_authority import MASTER_PUB, NOWHERE, REVIEWER, mature, secret  # noqa: E402

from arx import consensus, ed25519  # noqa: E402



class Case(unittest.TestCase):
    def setUp(self):
        self.addCleanup(base.tearDownModule)          # cierra las autoridades que abre World
        self.w = mature(self)
        self.w.ready_for_a_report()

    def judged(self, target="45.9.148.99", veto=True):
        cid = self.w.report(self.w.nodes[0], target=target)
        self.w.draw(cid)
        members = [p["node"] for p in self.w.panel(cid)["panel"]]
        self.w.vote_all(cid, {members[0]: "veto"} if veto else None)
        self.w.cycle()
        return cid, members

    def feed(self):
        return self.w.published("network.json", "feed")


class TwoSteps(Case):
    def test_the_signature_travels_with_the_item(self):
        cid, members = self.judged()
        signed = self.w.reviewed(cid)
        self.w.authority.approve(cid, signed)
        self.w.cycle()
        out = self.feed()["overruled"]
        self.assertEqual(out["cases"], {cid: signed})
        key = overrule.delegated(out["delegation"], MASTER_PUB, "prod", int(self.w.t))
        body = consensus.unseal(out["cases"][cid], key)
        vote = next(json.loads(v["sealed"]) for v in self.w.relay.votes if v["juror"] == members[0])
        self.assertEqual(body["vetoes"], [overrule.digest(vote)])
        self.w.authority.reject(cid, "x")                      # y se va con él
        self.w.cycle()
        self.assertNotIn("overruled", self.feed())
        self.assertIsNone(self.w.authority.store.one("SELECT 1 FROM overruled"))

    def test_a_published_case_can_be_signed_again(self):
        cid, members = self.judged()
        self.w.authority.approve(cid, self.w.reviewed(cid))
        self.w.cycle()
        row = "SELECT approved_at, status FROM cases WHERE case_id = ?"
        strikes = "SELECT COUNT(*) AS n FROM penalties"
        was = (dict(self.w.authority.store.one(row, cid)), self.w.authority.store.one(strikes)["n"])
        self.w.t += 3600
        again = self.w.reviewed(cid)
        self.w.authority.approve(cid, again)
        self.w.cycle()
        self.assertEqual(self.feed()["overruled"]["cases"], {cid: again})
        self.assertEqual((dict(self.w.authority.store.one(row, cid)), self.w.authority.store.one(strikes)["n"]), was)
        with self.assertRaisesRegex(ValueError, "review " + cid):
            self.w.authority.approve(cid)
        clean, _ = self.judged(target="45.9.148.100", veto=False)
        self.w.authority.approve(clean)
        with self.assertRaisesRegex(ValueError, "no vetoes to sign"):
            self.w.authority.approve(clean)

    def test_only_that_key_and_those_vetoes(self):
        cid, _ = self.judged()
        good = self.w.reviewed(cid)
        case = self.w.authority.review(cid)
        other = consensus.seal({**consensus.unseal(good, ed25519.public_key(REVIEWER).hex()), "vetoes": ["0" * 64]}, REVIEWER)
        for signed, why in ((self.w.reviewed(cid, key=secret("x")), "delegated reviewer key"), (other, "not the ones"),
                            (overrule.sign({**case, "net": "prod"}, secret("y"), 1), "delegated reviewer key")):
            with self.assertRaisesRegex(ValueError, why):
                self.w.authority.approve(cid, signed)
        self.w.reviewed(cid, over={"net": "test"})             # una delegación de otra red
        with self.assertRaisesRegex(ValueError, "no reviewer delegation"):
            self.w.authority.approve(cid, good)
        self.assertEqual(self.w.case(cid)["status"], "escalated")

    def test_a_case_that_is_not_what_it_says_is_not_signed(self):
        cid, members = self.judged()
        case = self.w.authority.review(cid)
        vote = case["vetoes"][0]
        for wrong in ({**case, "vetoes": []}, {**case, "case_id": "0" * 64}, {**case, "vetoes": [vote, vote]},
                      {**case, "panel": members[1:]}, {**case, "vetoes": [{**vote, "node": members[1]}]}, [], None):
            with self.assertRaises(ValueError):
                overrule.sign(wrong, REVIEWER, 1)

    def test_the_reviewer_reads_the_case_and_signs_it(self):
        cid, members = self.judged()
        case = self.w.authority.review(cid)
        case["evidence"]["timeline"] = "a\x1b[2Jb\nc"
        with tempfile.TemporaryDirectory() as d:
            src, out = os.path.join(d, "case.json"), os.path.join(d, "signed.json")
            feed._write_json(src, case)
            for answer, rc in (("no", 1), ("yes", 0)):
                text = io.StringIO()
                with contextlib.redirect_stdout(text), \
                        mock.patch.object(feed.sys, "stdin", io.StringIO(f"{REVIEWER.hex()}\n{answer}\n")):
                    self.assertEqual(feed.main(["review", src, "-o", out]), rc)
                self.assertEqual(os.path.exists(out), rc == 0)
            shown = text.getvalue()
            self.assertIn(members[0][:16], shown)
            self.assertIn("a?[2Jb?c", shown)
            self.assertNotIn(REVIEWER.hex(), shown)
            with open(out, encoding="utf-8") as f:
                signed = json.load(f)
        self.w.reviewed(cid)                                   # deja la delegación en su sitio
        self.w.authority.approve(cid, signed)

    def test_a_case_without_vetoes_needs_no_signature(self):
        cid, _ = self.judged(veto=False)
        with self.assertRaisesRegex(ValueError, "no vetoes"):
            self.w.authority.review(cid)
        self.w.authority.approve(cid)
        self.w.cycle()
        self.assertNotIn("overruled", self.feed())

    def test_from_the_command_line(self):
        cid, _ = self.judged()
        self.w.reviewed(cid)                                    # deja la delegación
        self.w.cycle()                                          # y la autoridad apunta dónde está
        case, signed = (os.path.join(self.w.root, x) for x in ("case.json", "signed.json"))

        def cli(*argv):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return authority.main([*argv, "--state", self.w.state], resolve=NOWHERE, clock=lambda: self.w.t,
                                      log=self.w.logs.append), out.getvalue()
        self.assertEqual(cli("review", cid, "--file", case)[0], 0)
        with open(case, encoding="utf-8") as f, open(signed, "w", encoding="utf-8") as g:
            json.dump(overrule.sign(json.load(f), REVIEWER, int(self.w.t)), g)
        self.assertEqual(cli("approve", cid, "--review", signed)[0], 0)
        self.assertEqual(self.w.case(cid)["status"], "approved")


class Parts(Case):
    def setUp(self):
        super().setUp()
        self.kept, self.sent = True, []
        self.w.authority.store.set_meta("relay:raw", 1)
        post = self.w.authority.post

        def answering(url, raw):
            out = post(url, raw)
            if not url.endswith(authority.PREPARE_PATH):
                return out
            name, doc = self.w.relay.prepared[-1]
            part = consensus.unseal(doc[authority.publiclog.PARTS[name]], self.w.authority.pub)
            cases = [c["case_id"] for c in part.get("items", part.get("entries", []))]
            self.sent.append((name, cases))
            return json.dumps({"ok": True, "relay": {"ok": True, "pending": 0, "out": 0,
                                                     "kept": cases if self.kept else []}}).encode()
        self.w.authority.post = answering

    def test_each_part_is_prepared_before_publishing_and_once(self):
        cid, _ = self.judged()
        self.w.authority.approve(cid, self.w.reviewed(cid))
        self.w.authority._two_signatures = lambda: False
        self.sent.clear()
        self.w.cycle()
        self.assertEqual([x for x in self.sent if x[0] == "network.json"], [("network.json", [cid])])
        name, doc = [x for x in self.w.relay.prepared if x[0] == "network.json"][-1]
        self.assertIn(cid, consensus.unseal(doc["feed"], self.w.authority.pub)["overruled"]["cases"])
        with self.w.authority.store.tx():
            self.w.authority.store.db.execute("DELETE FROM meta WHERE k = 'relay:network.json'")
        self.w.cycle()                                          # lo que el relevo ya recuerda no se le manda otra vez
        self.assertEqual(len([x for x in self.sent if x[0] == "network.json"]), 1)

    def test_the_parts_have_a_few_cases_each(self):
        cases = [{"case_id": f"{i:064x}"} for i in range(authority.PREPARE_CASES * 2 + 1)]
        parts = self.w.authority._parts({}, "network.json", {"ctx": "x"}, "items", cases)
        self.assertEqual([len(d) for _, d in parts], [authority.PREPARE_CASES] * 2 + [1])
        self.kept = False                                       # si no avanza, para y sigue en el ciclo siguiente
        self.w.authority._prepare("network.json", parts)
        self.assertEqual(len(self.sent), 3)


class Room(Case):
    def test_the_feed_carries_the_most_recent_results_that_fit(self):
        first, _ = self.judged(veto=False)
        self.w.authority.approve(first)
        self.w.t += 60
        second, _ = self.judged(target="45.9.148.100", veto=False)
        self.w.authority.approve(second)
        self.assertEqual({i["case_id"] for i in self.w.authority.items()}, {first, second})
        size = max(len(json.dumps(i)) for i in self.w.authority.items())
        old, authority.MAX_FEED_BYTES = authority.MAX_FEED_BYTES, (size + authority.OVERRULE_ROOM) * 4 // 3 + 64
        self.addCleanup(setattr, authority, "MAX_FEED_BYTES", old)
        self.assertEqual([i["case_id"] for i in self.w.authority.items()], [second])
        self.assertTrue(any("feed full: 1 of 2" in x for x in self.w.logs))


if __name__ == "__main__":
    unittest.main()

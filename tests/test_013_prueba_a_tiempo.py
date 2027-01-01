"""The proof of where a program comes from has its own time in the sweep, and a port closed before that proof opens again.

Run with:  python3 scripts/run_tests.py
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import guard, provenance, response, sandbox  # noqa: E402
from arx.modules.response import _base, actuators, blocking, findings_store, policy, tier1, tier2  # noqa: E402

PROVEN = {"verified": True, "package": "strongswan", "origin": "Debian", "pids": [4300001]}


def port(n=4500, proto="udp", **kw):
    return {"kind": "listen_ports", "sev": "high", "detail": f"{proto} {n}", "why": "new",
            "target": {"port": n, "proto": proto}, **kw}


def program(path, kind="executables"):
    return {"kind": kind, "sev": "high", "detail": path, "why": "new", "target": {"exe": path, "path": path}}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": os.path.join(self.tmp, "cfg"),
                                           "ARX_STATE_DIR": os.path.join(self.tmp, "state")})
        env.start()
        self.addCleanup(env.stop)


class TwoLimits(Base):
    def setUp(self):
        super().setUp()
        self.clock, self.seen, self.static = Clock(), [], []
        self.cost, self.harm = {}, []
        for p in (mock.patch.object(guard, "time", mock.Mock(monotonic=self.clock.monotonic, time=lambda: 1.0)),
                  mock.patch.object(sandbox, "enrich_finding", self._static),
                  mock.patch.object(provenance, "enrich", self._enrich)):
            p.start()
            self.addCleanup(p.stop)
        guard._prepared.clear()
        self.addCleanup(guard._prepared.clear)

    def _static(self, f):
        self.static.append(f["detail"])
        return f

    def _enrich(self, f):
        self.seen.append(f["detail"])
        self.clock.now += self.cost.get(f["detail"], 0)
        if f["kind"] == "listen_ports":
            return {**f, "provenance": dict(PROVEN), "sev": "low"}
        return {**f, "provenance": {"verified": False}, "harm": list(self.harm)}

    def test_ports_first_and_the_list_keeps_its_order(self):
        fs = [program("/tmp/a"), program("/usr/bin/b", "processes"), port()]
        out = guard._prepare_all(fs)
        self.assertEqual(self.seen, ["udp 4500", "/usr/bin/b", "/tmp/a"])
        self.assertEqual([f["detail"] for f in out], ["/tmp/a", "/usr/bin/b", "udp 4500"])

    def test_past_the_first_limit_the_origin_is_still_proven(self):
        self.cost = {"udp 1": guard.ENRICH_SWEEP_BUDGET_S + 1}
        out = guard._prepare_all([port(1), port(2)])
        self.assertTrue(out[1]["provenance"]["verified"])
        self.assertNotIn("postponed", out[1])

    def test_past_the_first_limit_the_content_is_not_analysed(self):
        self.cost = {"udp 1": guard.ENRICH_SWEEP_BUDGET_S + 1}
        out = guard._prepare_all([port(1), program("/tmp/x")])
        self.assertNotIn("/tmp/x", self.static)
        self.assertNotIn("provenance", out[1])
        self.assertEqual(out[1]["sev"], "high")

    def test_signs_of_harm_are_kept_without_the_analysis(self):
        self.cost, self.harm = {"udp 1": guard.ENRICH_SWEEP_BUDGET_S + 1}, ["hidden"]
        self.assertEqual(guard._prepare_all([port(1), program("/tmp/x")])[1]["harm"], ["hidden"])

    def test_past_the_second_limit_only_what_a_package_could_own_waits(self):
        self.cost = {"udp 1": guard.PROVE_SWEEP_BUDGET_S + 1}
        out = guard._prepare_all([port(1), port(2), program("/usr/bin/b"), program("/tmp/x"), program("/usr/local/bin/c"),
                                  port(3, target={"port": 3, "proto": "udp", "gone": True})])
        self.assertEqual([bool(f.get("postponed")) for f in out], [False, True, True, False, False, False])
        self.assertEqual(self.seen, ["udp 1"])

    def test_nothing_is_remembered_without_the_analysis(self):
        with mock.patch.object(guard, "_prepare_signature", lambda f: ("k", 1)), \
                mock.patch.object(guard, "_prepare_remember") as keep:
            guard._prepare(port(), static=False)
            keep.assert_not_called()
            guard._prepare(port())
            keep.assert_called_once()

    def test_a_failed_proof_is_looked_at_again(self):
        with mock.patch.object(provenance, "enrich", side_effect=RuntimeError("x")), \
                mock.patch.object(guard.vitals, "swallowed") as said:
            self.assertTrue(guard._prepare(port())["postponed"])
            self.assertNotIn("postponed", guard._prepare(program("/tmp/x")))
        self.assertEqual([c.args[0] for c in said.call_args_list], ["guard._prepare"] * 2)


class OpenAgain(Base):
    def setUp(self):
        super().setUp()
        self.undone, self.there, self.works = [], [4300001], True
        for p in (mock.patch.object(_base, "_is_linux_root", lambda: True),
                  mock.patch.object(actuators, "_apply_revert", self._revert),
                  mock.patch.object(tier1, "_execute_tier1", lambda f, cfg=None, *a: ("blocked", self._rv(f))),
                  mock.patch.object(provenance, "_listener_pids", lambda *a, **k: list(self.there)),
                  mock.patch.object(provenance, "verify_process", lambda p: {"verified": p == 4300002})):
            p.start()
            self.addCleanup(p.stop)
        self.tool = "nft"

    def _rv(self, f):
        return {"tool": self.tool, "port": f["target"]["port"], "proto": f["target"]["proto"]}

    def _revert(self, rv):
        self.undone.append(rv)
        return "done" if self.works else None

    def _block(self, f=None, **extra):
        f = f or port()
        blocking.register_block(f, self._rv(f))
        blocks = blocking._load_blocks()
        self.assertEqual(len(blocks), 1)
        blocks[0].update(extra)
        blocking._save_blocks(blocks)
        return policy.fingerprint(f)

    def _proven(self):
        return port(sev="low", provenance=dict(PROVEN))

    def test_lifted_once_proven(self):
        for tool in ("nft", "ufw"):
            with self.subTest(tool=tool):
                self.tool, self.undone = tool, []
                self._block()
                self.assertIn("strongswan", blocking.lift_proven_port(self._proven()))
                self.assertEqual((len(self.undone), blocking._load_blocks()), (1, []))

    def test_the_decision_lifts_it(self):
        self._block()
        out = response.handle(self._proven(), enforce=True)
        self.assertEqual((out["tier"], blocking._load_blocks()), (0, []))

    def test_another_listener_proven_on_its_own(self):
        self._block()
        self.there = [4300001, 4300002]
        self.assertTrue(blocking.lift_proven_port(self._proven()))

    def test_it_stays(self):
        cases = {"unproven": ({}, {"there": [4300001, 4300003]}), "nobody": ({}, {"there": []}),
                 "kernel": ({}, {"works": False}), "person": ({"by_person": True}, {}),
                 "decision": ({"decision": "keep"}, {}), "held": ({"held_at": "2026-01-01T00:00:00+00:00"}, {}),
                 "other port": ({"revert": {"tool": "nft", "port": 1, "proto": "udp"}}, {}),
                 "address": ({"revert": {"tool": "nft", "ip": "192.0.2.1", "port": 4500, "proto": "udp"}}, {})}
        for name, (extra, state) in cases.items():
            with self.subTest(name):
                blocking._save_blocks([])
                self.there, self.works = [4300001], True
                self.__dict__.update(state)
                self._block(**extra)
                self.assertEqual(blocking.lift_proven_port(self._proven()), "")
                self.assertEqual(len(blocking._load_blocks()), 1)

    def test_not_without_the_proof_nor_for_a_program(self):
        self._block()
        self.assertEqual(blocking.lift_proven_port(port(provenance={"verified": False})), "")
        self.assertEqual(blocking.lift_proven_port({**program("/usr/bin/b"), "provenance": dict(PROVEN)}), "")
        self.assertEqual(self.undone, [])

    def test_what_was_asked_when_it_came_back_is_answered(self):
        f = port()
        fp = policy.fingerprint(f)
        response.handle(self._proven(), enforce=True)
        with config.locked():
            st = findings_store.load_findings()
            st[fp]["blocked_before"] = True
            findings_store._save_findings(st)
        tier2._add_pending(f, {"action": "came back"})
        self.assertEqual(len(tier2._load_pending()), 1)
        response.handle(self._proven(), enforce=True)
        self.assertEqual(tier2._load_pending(), [])
        self.assertNotIn("blocked_before", findings_store.load_findings()[fp])

    def test_what_a_person_authorised_is_marked(self):
        seen = []
        with mock.patch.object(tier1, "_execute_tier1", lambda f, cfg=None, *a: seen.append(f) or ("ok", None)):
            tier2._execute_tier2(port(), {})
        self.assertTrue(seen and seen[0]["by_person"])
        blocking.register_block({**port(), "by_person": True}, self._rv(port()))
        self.assertTrue(blocking._load_blocks()[0]["by_person"])


if __name__ == "__main__":
    unittest.main()

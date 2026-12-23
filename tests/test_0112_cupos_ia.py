"""0.1.2 · cupos: lo que provoca un solo actor no se queda con el modelo, los avisos ni el gate de todos.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, engine, notify  # noqa: E402
from arx.ai import autonomy, operator, pendings, usage  # noqa: E402
from arx.ai import verdict as ver  # noqa: E402
from arx.modules import explain, gate, guard, response  # noqa: E402

CFG = {"ai": {"daily_calls": 40, "daily_tokens": 10 ** 9, "daily_usd": 10 ** 6, "steps_per_hour": 40}}


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = d + "/s", d + "/c"
        os.environ["ARX_RUN_DIR"] = d + "/r"
        operator._steps.clear()
        self.addCleanup(operator._steps.clear)


class TheModel(Base):
    def ask(self, who, role="decision"):
        """Una consulta de `who` por el camino de verdad: reserva, respuesta y cuenta."""
        reply = {"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 10, "output_tokens": 5}}
        eng = engine.Engine(CFG, post=lambda *a: reply, role=role, actor=who)
        with mock.patch.object(response, "record", self.records.append):
            eng._post_counted("anthropic", "m", "https://x", {}, {"messages": []})

    def setUp(self):
        super().setUp()
        self.records = []

    def test_one_actor_spends_its_share_and_the_others_go_on(self):
        share = int(40 * usage.ACTOR_SHARE)
        for _ in range(share):
            self.ask("user:bob", "critical")
        for role in ("decision", "critical"):   # tampoco de la reserva de lo crítico
            with self.assertRaises(engine.BudgetExhausted) as c:
                self.ask("user:bob", role)
            self.assertIn("la cuenta bob", str(c.exception))
        self.ask("user:alice")
        self.ask(None)
        self.assertEqual(usage.day()["by_actor"]["user:bob"], {"calls": share, "tokens": share * 15, "usd": mock.ANY})
        said = [r for r in self.records if r["kind"] == "ai_budget_exhausted"]
        self.assertEqual([r["sev"] for r in said], ["med"])        # una vez al día, y no es el tope de todos

    def test_what_is_in_flight_counts_for_its_actor(self):
        with mock.patch.object(usage, "ACTOR_SHARE", 1 / 40):
            self.assertTrue(usage.reserve(CFG, "decision", who="user:bob")["allowed"])
            held, usage._local.res = usage._local.res, None   # otro hilo
            self.assertFalse(usage.reserve(CFG, "decision", who="user:bob")["allowed"])
            self.assertTrue(usage.reserve(CFG, "decision", who="user:alice")["allowed"])
            usage.release()
            usage._local.res = held
            usage.release()
            self.assertTrue(usage.reserve(CFG, "decision", who="user:bob")["allowed"])
            usage.release()

    def test_the_steps_of_the_hour_are_shared_too(self):
        for _ in range(10):
            operator._take_step(who="user:bob")
        self.assertEqual(operator.steps_left(CFG, "crit", who="user:bob"), 0)
        self.assertEqual(operator.steps_left(CFG, "crit", who="user:alice"), 10)
        self.assertEqual(operator.steps_left(CFG, "crit"), 30)

    def test_a_network_origin_is_charged_to_its_address(self):
        f = {"kind": "auth_bruteforce", "target": {"ip": "2001:db8:1:2::9", "user": "bob"}}
        self.assertEqual(response.actor_spender(f), "ip:2001:db8:1:2::/64")
        self.assertEqual(operator.who_of({"lead": (f, {})}), "ip:2001:db8:1:2::/64")
        self.assertEqual(operator.who_of({"lead": (f, {"actor": "user:x"})}), "user:x")
        self.assertIsNone(operator.who_of({"lead": ({"kind": "x"}, {})}))

    def test_automatic_actions_of_the_model_are_shared(self):
        v = {"verdict": "threat", "action": "contain", "confidence": 95}
        cert = {"value": 99, "trusted_cited": 3}
        cfg = {"ai": {"shadow": False, "level": {"crit": 3}, "max_actions_per_hour": 10}}
        for _ in range(autonomy.actor_cap(10)):
            autonomy.note_action(who="user:bob")
        self.assertIn("contain", ver.allowed_actions("reverse_shell"))
        mine = autonomy.decide(v, cert, "reverse_shell", "crit", {"who": "user:bob"}, cfg)
        other = autonomy.decide(v, cert, "reverse_shell", "crit", {"who": "user:alice"}, cfg)
        self.assertEqual((mine["action"], other["action"]), ("escalate", "contain"))
        self.assertIn("la cuenta bob", mine["why_not"])

    def test_the_old_list_of_actions_still_counts(self):
        config.write_json(autonomy._actions_path(), [datetime.now(timezone.utc).isoformat()] * 3)
        self.assertEqual(len(autonomy.recent_actions()), 3)
        self.assertEqual(autonomy.recent_actions(who="user:bob"), [])

    def test_the_text_analysis_of_the_day_is_shared(self):
        cfg = {"llm_daily_budget": 40}
        for _ in range(10):
            guard._spend_budget({"user:bob"})
        self.assertEqual(guard._budget_left(cfg), 30)
        self.assertFalse(guard._actors_budget_left(cfg, {"user:bob"}))
        self.assertTrue(guard._actors_budget_left(cfg, {"user:bob", "user:alice"}))   # hay algo de otro
        self.assertTrue(guard._actors_budget_left(cfg, {"?"}))

    def test_the_decisions_of_the_day_are_shared(self):
        now = datetime.now(timezone.utc)
        rec = {"decision": "x", "at": now.isoformat(), "who": "user:bob"}
        with mock.patch.object(pendings, "_load", lambda: {"records": {i: rec for i in range(7)}}):
            self.assertEqual(pendings._decided_today(now), 7)
            self.assertEqual(pendings._decided_today(now, "user:bob"), 7)
            self.assertEqual(pendings._decided_today(now, "user:alice"), 0)
            opts = [{"id": "cerrar", "cls": "harden", "label": "x", "effect": "y"}]
            v = {"verdict": "threat", "option": "cerrar", "confidence": 99, "evidence_used": ["F1"]}
            for user, option in (("bob", "leave"), ("alice", "cerrar")):
                c = {"source": "alert", "kind": "listen_ports", "sev": "high", "target": {"user": user}}
                out = pendings.decide(c, v, {"value": 99}, opts, {"ai": {}}, {"ok": True}, now)
                self.assertEqual(out["option"], option, out)


class Turns(Base):
    def test_by_severity_and_then_one_of_each(self):
        items = [("high", "bob", i) for i in range(4)] + [("high", "alice", 9), ("crit", "bob", 8)]
        got = explain.fair_order(items, lambda x: x[0], lambda x: x[1])
        self.assertEqual(got[:3], [("crit", "bob", 8), ("high", "bob", 0), ("high", "alice", 9)])
        self.assertEqual(sorted(got), sorted(items))

    def pairs(self, n):
        out = [({"kind": "fileless_exec", "sev": "crit", "detail": f"ruido {i} " + "x" * 200, "target": {}},
                {"fp": f"{i:010x}", "actor": "user:bob"}) for i in range(n)]
        return out + [({"kind": "cryptominer", "sev": "crit", "detail": "lo de alice", "target": {}},
                       {"fp": "f" * 10, "actor": "user:alice"})]

    def test_a_long_message_keeps_what_the_others_did(self):
        groups = explain.group_findings(self.pairs(60))
        self.assertIn("lo de alice", explain.batch_alert(groups))

    def test_the_model_is_asked_about_each_one_first(self):
        layer = guard.SlowLayer({}, {}, enforce=False)
        asked = []

        def judge(inc, base, cfg, model_ok=True, **k):
            if model_ok:
                asked.append(inc["lead"][0]["detail"])
                operator._take_step()
        with mock.patch.object(operator, "judge", judge), mock.patch.object(guard.intel, "annotate", lambda *a, **k: None):
            layer._ask_model(self.pairs(20))
        self.assertEqual(len(asked), layer.SERIOUS_PER_BATCH)
        self.assertIn("lo de alice", asked)

    def test_what_waits_for_the_morning_keeps_the_others(self):
        notify.defer_findings(self.pairs(0)[-1:])
        notify.defer_findings(self.pairs(400)[:-1])
        kept = notify.take_deferred()
        self.assertEqual(len(kept), 200)
        self.assertEqual(sum(1 for e in kept if e["who"] == "user:alice"), 1)


class TheGate(unittest.TestCase):
    def gate(self):
        g = gate.Gate.__new__(gate.Gate)
        g.mode, g.denies, g.avalanched = "prevent", __import__("collections").deque(), 0.0
        g.queue, g.written = [], mock.Mock()
        return g

    def spend(self, g, whos):
        return [g._avalanche(time.monotonic(), w, f"/tmp/tool{i}") for i, w in enumerate(whos)]

    def test_one_account_is_one_whatever_it_calls_its_units(self):
        g = self.gate()
        cg = "user.slice/user-1001.slice/user@1001.service/app.slice/"
        whos = [{"kind": "container", "container": f"c{i % 9}", "cgroup": cg + f"c{i % 9}.scope"} for i in range(60)] + \
               [{"kind": "service", "unit": f"u{i % 9}.service", "cgroup": cg + f"u{i % 9}.service"} for i in range(60)]
        self.assertFalse(any(self.spend(g, whos)))
        self.assertEqual(g.mode, "prevent")

    def test_the_noise_of_one_does_not_complete_the_count(self):
        g = self.gate()
        whos = [{"kind": "session", "uid": 1001, "cgroup": "user.slice/user-1001.slice/session-1.scope"}] * 60
        whos += [{"kind": "service", "unit": f"s{i}.service"} for i in range(3)]
        self.assertFalse(any(self.spend(g, whos)))

    def test_a_general_breakage_still_goes_back_to_observing(self):
        g = self.gate()
        self.assertTrue(self.spend(g, [{"kind": "service", "unit": f"s{i}.service"} for i in range(gate.AVALANCHE + 1)])[-1])
        self.assertEqual(g.mode, "observe")


if __name__ == "__main__":
    unittest.main()

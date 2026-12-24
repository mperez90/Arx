"""0.1.2 · cupos: lo que provoca un solo actor no se queda con el modelo, los avisos ni el gate de todos.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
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
from arx.modules import actorkey, bpflsm, explain, gate, gatebreak, guard, response  # noqa: E402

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

    def test_a_long_name_is_written_and_looked_up_the_same(self):
        long = "unit:web.slice/" + "a" * 90 + ".service"
        with mock.patch.object(usage, "ACTOR_SHARE", 1 / 40):
            self.assertTrue(usage.reserve(CFG, "decision", who=long)["allowed"])
            held, usage._local.res = usage._local.res, None
            self.assertFalse(usage.reserve(CFG, "decision", who=long)["allowed"])
            usage.release()
            usage._local.res = held
            usage.release()
            self.ask(long)
            self.assertFalse(usage.hard_state(CFG, "decision", who=long)["allowed"])
            self.assertEqual(len(usage.day()["by_actor"]), 1)

    def test_the_steps_of_the_hour_are_shared_too(self):
        for _ in range(10):
            operator._take_step(who="user:bob")
        self.assertEqual(operator.steps_left(CFG, "crit", who="user:bob"), 0)
        self.assertEqual(operator.steps_left(CFG, "crit", who="user:alice"), 10)
        self.assertEqual(operator.steps_left(CFG, "crit"), 30)

    def test_many_networks_together_leave_the_model_for_what_happens_inside(self):
        nets = [f"ip:198.51.{i}.0/24" for i in range(8)]
        for i in range(20):                                       # la mitad de 40, entre muchas
            self.ask(nets[i % 8])
        with self.assertRaises(engine.BudgetExhausted) as c:
            self.ask("ip:192.0.2.0/24")
        self.assertIn("todo lo que viene de la red", str(c.exception))
        self.assertIn("50 %", str(c.exception))
        for i in range(8):                                        # lo crítico de fuera, además, la reserva
            self.ask(f"ip:203.0.{i}.0/24", "critical")
        with self.assertRaises(engine.BudgetExhausted):
            self.ask("ip:192.0.2.0/24", "critical")
        self.ask("user:alice")
        self.ask("user:alice", "critical")
        self.assertEqual(usage.day()["net"]["calls"], 28)
        self.assertEqual([(e["tier"], e["sev"]) for e in self.records], [("net", "med")])
        self.assertFalse(usage.hard_state(CFG, "decision", who="ip:192.0.2.0/24")["allowed"])
        self.assertTrue(usage.hard_state(CFG, "decision", who="user:bob")["allowed"])

    def test_what_is_in_flight_from_the_network_counts_too(self):
        live = [{"who": "ip:198.51.1.0/24", "tokens": 5, "usd": 1.0}, {"who": "user:bob", "tokens": 7}]
        self.assertEqual(usage.of_net({}, live, "ip:1.2.3.0/24"), {"calls": 1, "tokens": 5, "usd": 1.0})
        self.assertIsNone(usage.of_net({}, live, "user:bob"))

    def test_the_steps_the_actions_and_the_text_leave_room_too(self):
        for i in range(20):
            operator._take_step(who=f"ip:198.51.{i}.0/24")
        self.assertEqual(operator.steps_left(CFG, "high", who="ip:192.0.2.0/24"), 0)
        self.assertEqual(operator.steps_left(CFG, "crit", who="ip:192.0.2.0/24"), 8)
        self.assertGreater(operator.steps_left(CFG, "high", who="user:bob"), 0)
        cfg = {"llm_daily_budget": 40}
        for i in range(20):
            guard._spend_budget({f"ip:198.51.{i}.0/24"})
        self.assertFalse(guard._actors_budget_left(cfg, {"ip:192.0.2.0/24"}))
        self.assertTrue(guard._actors_budget_left(cfg, {"ip:192.0.2.0/24", "user:bob"}))
        self.assertTrue(guard._actors_budget_left(cfg, {"user:bob"}))
        cfg = {"ai": {"shadow": False, "level": {"crit": 3}, "max_actions_per_hour": 10}}
        for i in range(5):
            autonomy.note_action(who=f"ip:198.51.{i}.0/24")
        v, cert = {"verdict": "threat", "action": "contain", "confidence": 95}, {"value": 99, "trusted_cited": 3}
        got = {w: autonomy.decide(v, cert, "reverse_shell", "crit", {"who": w}, cfg)["action"]
               for w in ("ip:192.0.2.0/24", "user:bob")}
        self.assertEqual(got, {"ip:192.0.2.0/24": "escalate", "user:bob": "contain"})

    def test_a_network_origin_is_charged_to_its_address(self):
        f = {"kind": "auth_bruteforce", "target": {"ip": "2001:db8:1:2::9", "user": "bob"}}
        self.assertEqual(response.actor_spender(f), "ip:2001:db8:1::/48")
        self.assertEqual(operator.who_of({"lead": (f, {})}), "ip:2001:db8:1::/48")
        for ip in ("203.0.113.9", "203.0.113.200", "::ffff:203.0.113.7"):       # las de un mismo sitio, un solo origen
            self.assertEqual(response.actor_spender({"kind": "port_scan", "target": {"ip": ip}}), "ip:203.0.113.0/24")
        self.assertEqual(usage.who_text("ip:203.0.113.0/24"), "la red 203.0.113.0/24")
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
    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def gate(self):
        g = gate.Gate.__new__(gate.Gate)
        g.mode, g.denies, g.breaks = "prevent", __import__("collections").deque(), gatebreak.Breaks()
        g.queue, g.written, g.storm = [], mock.Mock(), None
        return g

    def spend(self, g, whos):
        out = []
        for i, w in enumerate(whos):
            g._tally(time.monotonic(), w, f"/tmp/tool{i}", owner=0)
            out.append(g.storm)
        return out

    def test_one_account_is_one_whatever_it_calls_its_units(self):
        g = self.gate()
        cg = "user.slice/user-1001.slice/user@1001.service/app.slice/"
        whos = [{"kind": "container", "container": f"c{i % 9}", "cgroup": cg + f"c{i % 9}.scope"} for i in range(30)] + \
               [{"kind": "service", "unit": f"u{i % 9}.service", "cgroup": cg + f"u{i % 9}.service"} for i in range(30)]
        self.assertEqual(set(self.spend(g, whos)[gate.AVALANCHE:]), {"accounts"})
        self.assertEqual((g.mode, g.breaks.seen), ("prevent", {}))

    def test_the_tasks_of_an_account_are_of_that_account(self):
        """Su sesión, su cron y su `at`: el proceso dice de quién son; corren en unidades del sistema distintas."""
        where = {10: "user.slice/user-1001.slice/session-1.scope", 11: "system.slice/cron.service", 12: "system.slice/atd.service",
                 13: "system.slice/x@7.service"}
        self.patch(gate, "_uid", lambda pid: 1001)
        self.patch(actorkey, "loginuid", lambda pid: 1001)
        g = self.gate()
        for i, (pid, cg) in enumerate(list(where.items()) * 20):
            g._tally(100.0, {"kind": "service", "unit": cg.rsplit("/", 1)[1], "cgroup": cg, "uid": 1001}, f"/tmp/t{i}", pid, 1001)
        self.assertEqual(g.breaks.seen, {})
        self.assertEqual({k[0] for _, k in g.denies}, {("user", 1001)})
        self.assertEqual((g.mode, g.storm), ("prevent", "accounts"))
        self.assertLessEqual(len(g.denies), gate.AVALANCHE_KEEP)

    def test_who_each_one_is(self):
        cases = (((0, None), {"kind": "service", "unit": "a@1.service", "cgroup": "system.slice/a@1.service"}, ("unit", "a@.service")),
                 ((0, None), {"kind": "service", "unit": "run-u8.service", "cgroup": "system.slice/run-u8.service"}, ("unit", "run-*")),
                 ((33, None), {"kind": "service", "unit": "b.service", "cgroup": "system.slice/b.service"}, ("user", 33)),
                 ((61200, None), {"kind": "service", "unit": "b.service", "cgroup": "system.slice/b.service"}, ("unit", "b.service")),
                 ((0, 1001), {"kind": "service", "unit": "cron.service", "cgroup": "system.slice/cron.service"}, ("user", 1001)),
                 ((0, None), {"kind": "other", "cgroup": "init.scope"}, ("user", 0)),
                 ((None, None), {"kind": "service", "unit": "b.service", "cgroup": "system.slice/b.service"}, ("?", None)))
        for (uid, lu), w, want in cases:
            with self.subTest(w, uid=uid), mock.patch.object(gate, "_uid", lambda pid: uid), \
                    mock.patch.object(actorkey, "loginuid", lambda pid: lu):
                self.assertEqual(gate.avalanche_actor(w, 7), want)
        self.assertEqual(gate.avalanche_actor({"kind": "service", "unit": "b.service", "rule": "bpf-lsm"}), ("?", None))
        self.assertEqual(gate.avalanche_actor({"kind": "session", "uid": 1001, "rule": "bpf-lsm"}), ("user", 1001))

    def test_a_container_counts_by_itself_when_it_has_been_there_for_a_while(self):
        w, d = {"kind": "container", "container": "c1", "cgroup": "system.slice/docker-1.scope"}, tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.patch(bpflsm, "CGROUP_ROOT", d)
        self.patch(gate, "_uid", lambda pid: 0)
        self.patch(actorkey, "loginuid", lambda pid: None)
        self.assertEqual(gate.avalanche_actor(w, 7), ("box", "new"))       # no se puede leer
        os.makedirs(f"{d}/{w['cgroup']}")
        with open(f"{d}/{w['cgroup']}/cgroup.procs", "w") as f:
            f.write("50\n51\n")
        real, tick = open, os.sysconf("SC_CLK_TCK")
        for age, want in ((gate.AVALANCHE_BOX_S - 5, ("box", "new")), (gate.AVALANCHE_BOX_S + 5, ("container", "c1"))):
            births = {50: None, 51: int((100000 - age) * tick), 52: 99999 * tick}
            with mock.patch.object(gate, "_start_of", births.get), \
                    mock.patch.object(gate, "open", lambda p, *a, **k: io.StringIO("100000.5 1") if p == "/proc/uptime"
                                      else real(p, *a, **k), create=True):
                self.assertEqual(gate.avalanche_actor(w, 7), want)

    def test_many_accounts_or_what_is_not_known_do_not_add_up(self):
        g = self.gate()
        whos = [{"kind": "session", "uid": 1001 + i % 9} for i in range(90)]
        whos += [{"kind": "service", "unit": f"s{i % 9}.service", "rule": "bpf-lsm"} for i in range(60)]
        whos += [{"kind": "container", "container": f"c{i % 9}", "cgroup": "x"} for i in range(60)]
        self.spend(g, whos)
        self.assertEqual((g.mode, g.breaks.seen), ("prevent", {}))

    def test_what_one_alone_goes_on_doing_is_told_together(self):
        g, w = self.gate(), {"kind": "session", "uid": 1001, "cgroup": "user.slice/user-1001.slice/session-1.scope"}
        said = []
        for i in range(gate.AVALANCHE + 5):
            g._tally(100.0 + i, w, f"/tmp/t{i}")
            said.append(g.storm)
        self.assertEqual(said, [None] * gate.AVALANCHE + ["accounts"] * 5)
        g._tally(100.0 + gate.STORM_S, {"kind": "service", "unit": "s.service"}, "/tmp/z")
        self.assertIsNone(g.storm)
        g._tally(100.0 + gate.STORM_S, w, "/tmp/t0")                 # sigue: el mismo aviso
        self.assertEqual(g.storm, "accounts")
        g._tally(200.0 + 3 * gate.STORM_S, w, "/tmp/t0")
        self.assertIsNone(g.storm)
        g._tally(200.0 + 3 * gate.STORM_S, {**w, "rule": "hash"}, "/tmp/t0")
        self.assertIsNone(g.storm)

    def test_the_finding_says_how_many_accounts_and_which(self):
        names = {1001: "bob", 1002: "alice", 33: "www-data"}
        self.patch(gate, "_account_name", lambda uid: names[int(uid)])

        def rows(group, *whos, n=30):
            return [{"action": "denied", "path": f"/tmp/t{i}", "who": whos[i % len(whos)], "storm": group, "pid": i}
                    for i in range(n)]
        bob, alice = {"kind": "session", "uid": 1001}, {"kind": "session", "uid": 1002}
        (f,) = gate.findings(rows("accounts", bob, alice))
        self.assertEqual((f["kind"], f["sev"], f["target"]["count"], f["target"]["users"]), ("gate_denied", "high", 30, ["bob", "alice"]))
        self.assertIn("30 programas distintos de 2 cuentas (bob, alice)", f["detail"])
        self.assertNotIn("user", f["target"])
        (f,) = gate.findings(rows("accounts", bob))
        self.assertEqual((f["fp_key"], f["target"]["user"], f["target"]["uid"]), ("gate|storm|user:bob", "bob", 1001))
        self.assertIn("de cuenta bob", f["detail"].replace("la cuenta", "cuenta"))
        (f,) = gate.findings(rows("user:33", {"kind": "service", "unit": "b.service", "uid": 33}))
        self.assertEqual((f["fp_key"], f["target"]["user"]), ("gate|storm|user:33", "www-data"))
        (f,) = gate.findings(rows("unit:b.service", {"kind": "service", "unit": "b.service", "uid": 0}))
        self.assertEqual((f["fp_key"], f["target"]["unit"]), ("gate|storm|unit:b.service", "b.service"))
        (f,) = gate.findings(rows("?", {"kind": "service", "unit": "b.service"}, {"kind": "service", "unit": "a.service"}))
        self.assertIn("a.service, b.service", f["detail"])
        (f,) = gate.findings(rows("box:new", {"kind": "container", "container": "c1"}))
        self.assertIn("contenedores creados hace menos de una hora", f["detail"])
        got = gate.findings([*rows("accounts", bob), {"action": "denied", "path": "/tmp/otro", "who": alice}])
        self.assertEqual(len(got), 2)                                    # lo de los demás, como siempre


if __name__ == "__main__":
    unittest.main()

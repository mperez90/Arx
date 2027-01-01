"""0.1.2 · el presupuesto que aprende cada árbol valioso (vbudget) y lo que hace el freno con él y con una ventana."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import pathlib  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx import tpmseal  # noqa: E402
from arx.modules import bpflsm, kshield, vbudget  # noqa: E402

DAY = 86400
W = 60 * 1_000_000_000
T = "/srv/datos"


def learner(boot="b1"):
    return vbudget.Learner({"started": True}, boot=boot)   # (no la primera vez: lo de antes no aprende)


def windows(actors=(), totals=()):
    return {"actor": list(actors), "total": list(totals), "now": {}}


def run_days(lr, days, per_window=None, trees=(T,), floor=200):
    """Días de vigilancia en lecturas de 120 s; `per_window`: [(cuenta, ficheros)] en una ventana por lectura."""
    evs, start = [], 1
    for _ in range(int(days * DAY / vbudget.TICK_MAX_S)):
        actors = [(T, uid, n, start) for uid, n in (per_window or [])]
        evs += lr.observe(windows(actors), vbudget.TICK_MAX_S, list(trees), {}, floor, W)
        start += 2 * W
    return evs


class Learning(unittest.TestCase):
    def test_a_new_tree_learns_with_the_ceiling(self):
        lr = learner()
        budgets, actors = lr.plan([T], {}, 200)
        self.assertEqual((budgets, actors), ({T: vbudget.CEILING}, {}))
        self.assertTrue(lr.decisive)

    def test_after_seven_days_each_account_gets_twice_its_peak(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 6.99, [(1000, 300), (0, 40)])
        self.assertEqual(lr.state["trees"][T]["phase"], "learning")
        evs = run_days(lr, 0.02, [(1000, 300), (0, 40)])
        self.assertEqual([e["action"] for e in evs], ["valuable_budget_fixed"])
        budgets, actors = lr.plan([T], {}, 200)
        self.assertEqual(budgets, {})                              # lo que no aprendió: el general
        self.assertEqual(actors, {(T, 1000): 600, (T, 0): 200})   # 2 × pico, entre el general y el techo

    def test_the_learned_budget_stays_between_the_general_and_below_near_the_ceiling(self):
        lr = learner()
        lr.plan([T], {}, 1000)
        evs = run_days(lr, 7.01, [(1000, 3000), (0, 40)], floor=1000)
        cap = int(vbudget.SUSPECT * vbudget.CEILING) - 1                # cerca del techo, solo con la orden
        self.assertEqual(lr.plan([T], {}, 1000)[1], {(T, 1000): cap, (T, 0): 1000})
        (fixed,) = [e for e in evs if e["action"] == "valuable_budget_fixed"]
        self.assertEqual((fixed["capped"], fixed["cap"]), ({"1000": 6000}, cap))
        f = kshield.valuable_fixed_finding(fixed)
        self.assertIn("sudo arx config tree-budget /srv/datos 6000", f["why"])
        self.assertNotIn("tree-budget", kshield.valuable_fixed_finding({**fixed, "capped": {}})["why"])

    def test_learning_fixes_at_most_twice_what_was_seen(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 7.01, [(1000, 700)])
        self.assertEqual(lr.plan([T], {}, 200)[1], {(T, 1000): 1400})

    def test_after_fixing_it_never_rises_by_itself(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 7.01, [(1000, 100)])
        run_days(lr, 3, [(1000, 900)])
        self.assertEqual(lr.plan([T], {}, 200)[1], {(T, 1000): 200})

    def test_an_explicit_budget_rules(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 7.01, [(1000, 100)])
        self.assertEqual(lr.plan([T], {T: 5000}, 200), ({T: 5000}, {}))

    def test_learning_counts_watched_time_not_the_clock(self):
        lr = learner()
        lr.plan([T], {}, 200)
        lr.observe(windows(), 10 * DAY, [T], {}, 200, W)            # un salto de reloj (o un gate parado): 120 s
        self.assertEqual(lr.state["trees"][T]["watched_s"], vbudget.TICK_MAX_S)


class NotLearned(unittest.TestCase):
    def test_a_window_near_the_ceiling_is_not_learned_and_is_said(self):
        lr = learner()
        lr.plan([T], {}, 1000)
        evs = lr.observe(windows([(T, 1000, 4000, 5)]), 1, [T], {}, 1000, W)
        self.assertEqual([(e["action"], e["why"]) for e in evs], [("valuable_learning_peak", "near")])
        self.assertEqual(lr.state["trees"][T]["tops"], {})

    def test_above_five_times_the_general_is_high_with_the_command_to_accept_it(self):
        lr = learner()
        lr.plan([T], {}, 200)
        evs = lr.observe(windows([(T, 1000, 1000, 5), (T, 1001, 1001, 5)]), 1, [T], {}, 200, W)
        self.assertEqual([(e["uid"], e["why"]) for e in evs], [(1001, "high")])   # 5 veces, aún se aprende
        self.assertEqual(list(lr.state["trees"][T]["tops"]), ["1000"])
        f = kshield.valuable_learning_finding({**evs[0], "user": "kafka"})
        self.assertEqual(f["sev"], "high")
        self.assertIn("sudo arx config tree-budget /srv/datos 2002", f["why"])
        self.assertIn("5 veces el presupuesto general (200)", f["detail"])
        self.assertEqual(kshield.valuable_learning_finding({**evs[0], "why": "near"})["sev"], "med")

    def test_an_encryptor_flagged_with_all_accounts_is_still_high(self):
        lr = learner()
        lr.plan([T], {}, 200)
        evs = lr.observe(windows([(T, 1000, 4500, W + 5), (T, 1001, 300, W + 6)], [(T, 4800, W)]), 1, [T], {}, 200, W)
        self.assertEqual([(e["uid"], e["why"]) for e in evs], [(None, "near"), (1000, "high")])
        self.assertEqual(lr.state["trees"][T]["tops"], {})                # nada de esa ventana se aprende

    def test_all_accounts_at_once_near_the_ceiling_is_not_learned_either(self):
        lr = learner()
        lr.plan([T], {}, 1000)
        evs = lr.observe(windows([(T, 1000, 2000, W + 5), (T, 1001, 2000, W + 9)], [(T, 4000, W)]), 1, [T], {}, 1000,
                         W)
        self.assertEqual([e["uid"] for e in evs], [None])
        self.assertEqual(lr.state["trees"][T]["tops"], {})
        lr.observe(windows([(T, 1002, 2000, W + 30)]), 1, [T], {}, 1000, W)   # y lo que llegue después de esa ventana
        self.assertEqual(lr.state["trees"][T]["tops"], {})
        lr.observe(windows([(T, 1002, 100, 10 * W)]), 1, [T], {}, 1000, W)    # otra ventana, sí
        self.assertEqual(vbudget.peak(lr.state["trees"][T]["tops"]["1002"]), 100)

    def test_a_sudden_jump_of_an_account_is_not_learned(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 1.1, [(1000, 100)])
        evs = lr.observe(windows([(T, 1000, 500, 999 * W)]), 1, [T], {}, 200, W)
        self.assertEqual([(e["why"], e["peak"]) for e in evs], [("jump", 100)])
        self.assertEqual(vbudget.peak(lr.state["trees"][T]["tops"]["1000"]), 100)
        lr.observe(windows([(T, 1000, 350, 1001 * W)]), 1, [T], {}, 200, W)  # crecer sin saltar, sí
        self.assertEqual(vbudget.peak(lr.state["trees"][T]["tops"]["1000"]), 350)


class Upgrade(unittest.TestCase):
    """Lo que ya estaba la primera vez que corre el aprendiz (al actualizar) sigue con el general: no aprende."""

    def test_the_trees_already_there_keep_the_general_budget(self):
        lr = vbudget.Learner(boot="b1")
        self.assertEqual(lr.plan([T], {"/b": 900}, 200, {T: ["aa"]}), ({}, {}))
        self.assertTrue(lr.decisive and lr.state["started"])
        self.assertEqual(lr.status([T], {}, 200), [{"tree": T, "mode": "general", "budget": 200}])
        self.assertEqual(run_days(lr, 8, [(1000, 900)]), [])              # ni aprende ni avisa
        self.assertEqual(lr.plan([T, "/nuevo"], {}, 200)[0], {"/nuevo": vbudget.CEILING})   # lo nuevo, sí
        self.assertEqual(lr.plan([T + "/sub"], {}, 200)[0], {T + "/sub": 200})   # dentro de uno de antes: su general
        clean = vbudget._clean(json.loads(json.dumps(lr.state)))
        self.assertTrue(clean["started"] and clean["trees"][T]["legacy"])
        self.assertEqual(vbudget.Learner(clean).plan([T], {}, 200), ({}, {}))

    def test_starting_with_no_trees_still_marks_it(self):
        lr = vbudget.Learner(boot="b1")
        lr.plan([], {}, 200)
        self.assertTrue(lr.state["started"] and lr.decisive)
        self.assertEqual(lr.plan([T], {}, 200)[0], {T: vbudget.CEILING})

    def test_doctor_says_it(self):
        from arx.modules import doctor
        with mock.patch.object(vbudget, "status_from_disk", return_value=[{"tree": T, "mode": "general",
                                                                            "budget": 200}]):
            self.assertIn("presupuesto general, 200", doctor.check_valuable({"cfg": {}})["detail"])


class LiveReserve(unittest.TestCase):
    """ktrees-map: la reserva común de las cuentas sin presupuesto aprendido, por árbol."""

    def test_by_phase(self):
        lr = learner()
        lr.plan([T, "/b", "/c"], {"/b": 300}, 200)
        self.assertEqual(lr.pool_caps([T, "/b"], {"/b": 300}, 200), {T: vbudget.CEILING, "/b": 600})
        run_days(lr, 7.01, [(1000, 100)])
        self.assertEqual(lr.pool_caps([T], {}, 200), {T: 400})
        legacy = vbudget.Learner(boot="b1")
        legacy.plan([T], {}, 200)
        self.assertEqual(legacy.pool_caps([T], {}, 200), {T: 400})

    def samples(self, lr, counts, hours, start=0.0, explicit=None, floor=200):
        """Pasadas de lo vivo cada 300 s durante esas horas: lo que contaron, y los avisos."""
        evs = []
        for i in range(int(hours * 12) + 1):
            evs += lr.observe_live(start + 300.0 * i, counts, [T], explicit or {}, floor)
        return evs

    def test_what_is_mapped_at_once_is_learned_too(self):
        kc, calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        k._vlearn.plan([T], {}, 200)
        k._vlearn.live_plan([T], {})
        k._vt_cfg = ([T], {}, 200, 60)
        with mock.patch.object(vbudget, "save", return_value={"state": {}, "root": "r"}):
            for at in (300.0, 600.0, 600.0):                                   # (la última, la misma pasada)
                kc.valuable_live_sample = lambda at=at: (at, {(T, 1000): 600})
                k._vlearn_read = 0.0
                k._valuable_learn(kc)
        live = k._vlearn.state["live"][T]
        self.assertEqual((live["peaks"], live["watched_s"]), ({"1000": 600}, 300.0))
        self.assertEqual(k._vlearn.state["trees"][T]["tops"], {})              # y no se mezcla con lo de las ventanas

    def test_a_tree_already_fixed_learns_what_stays_mapped_on_its_own(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 7.01, [(1000, 100)])
        before = json.dumps(lr.state["trees"], sort_keys=True)
        self.assertEqual(lr.live_plan([T], {}), ({}, {T}, True))
        self.assertEqual(lr.status([T], {}, 200)[0]["live_day"], 1)
        evs = self.samples(lr, {(T, 1000): 450, (T, 7): 30}, 7 * 24)
        self.assertEqual([(e["action"], e["live"]) for e in evs], [("valuable_budget_fixed", True)])
        self.assertEqual(lr.live_plan([T], {}), ({(T, 1000): 900, (T, 7): 200}, set(), False))
        self.assertEqual(json.dumps(lr.state["trees"], sort_keys=True), before)   # lo de antes, igual
        self.assertNotIn("live_day", lr.status([T], {}, 200)[0])
        self.assertFalse(lr.live_learning([T]))

    def test_a_tree_with_its_own_budget_learns_what_stays_mapped(self):
        lr = learner()
        lr.plan([T], {T: 300}, 200)
        self.assertEqual(lr.live_plan([T], {T: 300}), ({}, {T}, True))
        self.samples(lr, {(T, 1000): 700}, 7 * 24, explicit={T: 300})
        self.assertEqual(lr.live_plan([T], {T: 300})[0], {(T, 1000): 1400})

    def test_both_periods_end_together_in_a_new_tree(self):
        lr = learner()
        lr.plan([T], {}, 200)
        self.assertEqual(lr.live_plan([T], {}), ({}, set(), True))             # aprende con su techo
        self.samples(lr, {(T, 1000): 150}, 6.5 * 24)
        self.assertEqual(lr.state["live"][T]["phase"], "learning")
        evs = run_days(lr, 7.01, [(1000, 100)])
        self.assertEqual([e.get("live", False) for e in evs if e["action"] == "valuable_budget_fixed"], [False, True])
        self.assertEqual(lr.live_plan([T], {})[1:], (set(), False))

    def test_a_steady_load_is_told_once_and_learned(self):
        """Más de HIGH_X veces el general, siempre igual: un aviso mientras dure, y al cabo de una hora se aprende."""
        lr = learner()
        lr.plan([T], {}, 200)
        lr.live_plan([T], {})
        evs = self.samples(lr, {(T, 1000): 1200}, 24)
        self.assertEqual([(e["action"], e["n"], e["live"]) for e in evs], [("valuable_learning_peak", 1200, True)])
        self.assertEqual(lr.state["live"][T]["peaks"], {"1000": 1200})
        evs = lr.observe_live(90000.0, {(T, 1000): 10}, [T], {}, 200)
        evs += lr.observe_live(90300.0, {(T, 1000): 1200}, [T], {}, 200)
        self.assertEqual([e["n"] for e in evs], [1200])                        # volvió: otro aviso

    def test_a_burst_is_not_learned(self):
        lr = learner()
        lr.plan([T], {}, 200)
        lr.live_plan([T], {})
        self.samples(lr, {(T, 1000): 40}, 2)
        lr.observe_live(7500.0, {(T, 1000): 4000}, [T], {}, 200)               # en una sola pasada
        lr.observe_live(7800.0, {(T, 1000): 40}, [T], {}, 200)
        self.assertEqual(lr.state["live"][T]["peaks"], {"1000": 40})
        lr.observe_live(8100.0, {(T, 1000): 4000}, [T], {}, 200)               # en dos: hasta cinco veces el general
        lr.observe_live(8400.0, {(T, 1000): 4000}, [T], {}, 200)
        self.assertEqual(lr.state["live"][T]["peaks"], {"1000": 1000})
        watched = lr.state["live"][T]["watched_s"]
        lr.observe_live(8400.0 + 2 * vbudget.LIVE_GAP_S, {(T, 1000): 4000}, [T], {}, 200)   # un hueco sin pasadas
        self.assertEqual(lr.state["live"][T]["watched_s"], watched)

    def test_what_stays_mapped_is_kept_in_the_state(self):
        lr = learner()
        lr.plan([T], {}, 200)
        self.assertEqual(lr.live_plan([], {}), ({}, set(), False))
        self.assertNotIn("live", vbudget._clean(lr.state))
        self.assertEqual(vbudget.root(lr.state), vbudget.root(vbudget._clean(lr.state)))   # sin nada vivo, la de antes
        lr.live_plan([T], {})
        a, z = json.loads(json.dumps(lr.state)), json.loads(json.dumps(lr.state))
        a["live"][T].update(watched_s=50.0, peaks={"1000": 9, "7": 3})
        z["live"][T].update(watched_s=90.0, peaks={"1000": 5})
        got = vbudget.merge(a, z)["live"][T]
        self.assertEqual((got["watched_s"], got["peaks"]), (90.0, {"1000": 5}))
        z["live"][T] = {"phase": "fixed", "watched_s": 1.0, "peaks": {}, "budgets": {"1000": 200}}
        self.assertEqual(vbudget.merge(a, z)["live"][T]["budgets"], {"1000": 200})
        a["live"]["relativa"] = a["live"][T]
        a["live"]["/x"] = {"phase": "otra"}
        self.assertEqual(list(vbudget._clean(a)["live"]), [T])
        legacy = {k: v for k, v in a.items() if k != "live"}                   # un estado de antes
        self.assertEqual(vbudget.Learner(legacy, boot="b1").live_plan([T], {}), ({}, set(), True))

    def test_the_pass_has_its_own_thread_and_the_tick_does_not_wait_for_it(self):
        """Revisión de ab40f6a (3): la pasada de /proc no va en el hilo que lee el núcleo y da los turnos del gate
        (arx-kcover): _valuable_tick arranca su hilo (una vez) y solo recoge lo que dejó."""
        from arx.modules import selfprotect
        kc, calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        k.kc = kc
        seeded, started = [], []
        kc.valuable_seed_live = lambda **kw: seeded.append(kw) or {"done": True}
        kc.valuable_attempts = lambda: []
        k._valuable_learn = lambda kc_: None

        class T:
            def __init__(self, target, name, daemon, args=()):
                started.append((target, args, name, daemon))

            def start(self):
                pass
        with mock.patch.object(selfprotect.threading, "Thread", T):
            selfprotect.Keeper._valuable_tick(k, kc)
            selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual([(n, d) for _t, _a, n, d in started], [("arx-vlive", True)])
        self.assertEqual(started[0][:2], (selfprotect.vitals.keep, (k._vlive_loop,)))   # si falla, vuelve a empezar
        self.assertEqual(seeded, [])

    def test_a_round_says_how_long_to_wait(self):
        from arx.modules import kshield, selfprotect
        kc, calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        k.kc = kc
        got = []
        kc.valuable_seed_live = lambda **kw: got.append(kw) or {"done": False}
        self.assertEqual(k._vlive_round(), selfprotect.LIVE_ROUND_PAUSE_S)        # a medias: sigue enseguida
        self.assertEqual(got, [{"budget_s": kshield.LIVE_ROUND_S, "max_pids": kshield.LIVE_ROUND_PIDS}])
        self.assertEqual(k.__dict__.get("_vlive_reports") or [], [])
        kc.valuable_seed_live = lambda **kw: {"done": True, "over": [1]}
        for _ in range(selfprotect.LIVE_REPORTS_KEPT + 2):
            self.assertEqual(k._vlive_round(), selfprotect.LIVE_SEED_S)           # entera: la siguiente, a su hora
        self.assertEqual(len(k._vlive_reports), selfprotect.LIVE_REPORTS_KEPT)    # (nadie los recogió: los últimos)
        k._vlive_reports, k._vlive_last = [], (0.0, 2)                            # nada pedía la pasada: la última vale
        kc.valuable_seed_live = lambda **kw: {"done": True, "idle": True}
        self.assertEqual(k._vlive_round(), selfprotect.LIVE_SEED_S)
        self.assertEqual((k._vlive_reports, k._vlive_last[1]), ([], 2))
        self.assertGreater(k._vlive_last[0], 0)
        kc.valuable_seed_live = lambda **kw: {}
        self.assertEqual(k._vlive_round(), selfprotect.LIVE_SEED_S)               # sin freno: nada que hacer

        def boom(**kw):
            raise OSError(9, "x")
        kc.valuable_seed_live = boom
        with mock.patch.object(selfprotect.vitals, "swallowed") as sw:
            self.assertEqual(k._vlive_round(), selfprotect.LIVE_SEED_S)
        self.assertEqual(sw.call_args[0][0], "selfprotect.Keeper._vlive_round")
        k.kc = None
        self.assertEqual(k._vlive_round(), selfprotect.LIVE_SEED_S)

    def test_the_kernel_cover_passes_the_round_on(self):
        from arx.modules import kguard
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        got = []
        kc.valuable = types.SimpleNamespace(seed_live=lambda **kw: got.append(kw) or {"done": True})
        self.assertEqual(kc.valuable_seed_live(budget_s=0.25, max_pids=9), {"done": True})
        self.assertEqual(got, [{"budget_s": 0.25, "max_pids": 9}])
        kc.valuable = None
        self.assertEqual(kc.valuable_seed_live(budget_s=1), {})

    def test_the_pass_has_its_turn(self):
        """Revisión de ab40f6a (137225e2, 2): arx-vlive da su vuelta en turns («vlive», no esencial): la que acaba la
        marca, la que falla lo cuenta; parado, el estado del gate lo dice y nada saca al gate."""
        from arx.modules import gate, selfprotect, turns
        self.assertEqual(turns.RULES["vlive"][1:], (True, False))
        self.assertNotIn("vlive", gate.VIGIL_NOW + gate.VIGIL_LATER)
        turns._turns.pop("vlive", None)
        self.addCleanup(turns._turns.pop, "vlive", None)
        kc, calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        k.kc = kc

        class T:
            def __init__(self, target, name, daemon, args=()):
                pass

            def start(self):
                pass

            def is_alive(self):
                return True
        with mock.patch.object(selfprotect.threading, "Thread", T):
            k._vlive_start()
        self.assertIs(turns.essentials()["vlive"], k.vlive_thread)
        kc.valuable_seed_live = lambda **kw: {"done": False}
        k._vlive_round()
        self.assertIsNotNone(turns._turns["vlive"].last)
        turns._turns["vlive"].last = None

        def boom(**kw):
            raise OSError(5, "x")
        kc.valuable_seed_live = boom
        with mock.patch.object(selfprotect.vitals, "swallowed"):
            k._vlive_round()
        self.assertEqual((turns._turns["vlive"].fails, turns._turns["vlive"].last), (1, None))
        k.kc = None
        k._vlive_round()
        self.assertEqual(turns._turns["vlive"].fails, 0)
        self.assertIn("vlive", turns.status())

    def test_the_loop_waits_what_the_round_says(self):
        from arx.modules import selfprotect
        k = Keeper.keeper(Keeper(), Keeper.kc(Keeper())[0])
        waits = iter([0.25, 30.0])
        slept = []
        k._vlive_round = lambda: next(waits)

        def sleep(s):
            slept.append(s)
            if len(slept) == 2:
                raise StopIteration
        with mock.patch.object(selfprotect.time, "sleep", sleep), self.assertRaises(StopIteration):
            selfprotect.Keeper._vlive_loop(k)
        self.assertEqual(slept, [0.25, 30.0])

    def test_the_pass_says_what_is_over_full_or_strange(self):
        from arx.modules import gate, selfprotect
        kc, calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        k.kc = kc
        k.vlive_thread = object()                                                # (ya corre)
        kc.valuable_seed_live = lambda **kw: {"done": True,
                                              "over": [{"tree": T, "account": 1000, "uid": 1000, "n": 5, "budget": 2}],
                                              "full": [{"tree": T, "reserve": 4, "accounts": [
                                                  {"account": 2001, "uid": 2001, "above": 3, "n": 3}]}],
                                              "strangers": [{"tree": T, "uid": 4242, "n": 200}]}
        kc.valuable_attempts = lambda: []
        k._valuable_learn = lambda kc_: None
        selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual(k.events, [])                                           # aún no hubo pasada
        k._vlive_round()
        selfprotect.Keeper._valuable_tick(k, kc)
        acts = sorted(e["action"] for e in k.events)
        self.assertEqual(acts, ["valuable_live_over", "valuable_live_stranger", "valuable_reserve_full"])
        kinds = {f["kind"]: f["sev"] for f in gate.findings(k.events)}
        self.assertEqual(kinds, {"valuable_live_over": "high", "valuable_reserve_full": "high",
                                 "valuable_live_stranger": "med"})
        selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual(len(k.events), 3)                                       # cada informe, una vez
        self.assertEqual(k._vlive_status()["unanswered"], 0)
        kc.valuable_seed_live = lambda **kw: {"done": True, "unanswered": {"n": 2, "pids": [11, 12]}}
        k._vlive_round()
        selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual(k.events[-1]["action"], "valuable_live_unanswered")
        self.assertEqual({f["kind"]: f["sev"] for f in gate.findings(k.events[-1:])},
                         {"valuable_live_unanswered": "med"})
        st = k._vlive_status()
        self.assertEqual(st["unanswered"], 2)
        self.assertLess(st["age_s"], 60)
        k.vlive_thread = None
        self.assertIsNone(k._vlive_status())


class NewTrees(unittest.TestCase):
    def fixed(self):
        lr = learner()
        lr.plan([T], {}, 200, {T: ["aa"]})
        run_days(lr, 7.01, [(1000, 300)])
        return lr

    def test_a_tree_inside_or_above_a_fixed_one_learns_with_its_budget_as_ceiling(self):
        lr = self.fixed()
        for other in (T + "/sub", "/srv"):
            budgets, _ = lr.plan([T, other], {}, 200)
            self.assertEqual(budgets[other], 600, other)

    def test_the_same_folder_by_another_path_keeps_what_was_learned(self):
        lr = self.fixed()
        _, actors = lr.plan(["/mnt/otra"], {}, 200, {"/mnt/otra": ["aa"]})
        self.assertEqual(actors, {("/mnt/otra", 1000): 600})

    def test_a_tree_taken_out_and_put_back_does_not_start_again(self):
        lr = self.fixed()
        lr.plan([], {}, 200)
        self.assertEqual(lr.plan([T], {}, 200)[1], {(T, 1000): 600})

    def test_next_to_an_explicit_one_learns_with_that_as_ceiling(self):
        lr = learner()
        self.assertEqual(lr.plan([T, T + "/a"], {T: 300}, 200)[0], {T: 300, T + "/a": 300})


class Sealed(unittest.TestCase):
    """El fichero cambiado o borrado no sube un presupuesto ni vuelve a empezar: vale lo más prudente con el registro."""

    def setUp(self):
        for memory in (tpmseal._keys, tpmseal._fresh):
            p = mock.patch.dict(memory, clear=True)
            p.start()
            self.addCleanup(p.stop)

    def state(self, phase="learning", watched=3 * DAY, tops=None, budgets=None):
        return {"v": 1, "trees": {T: {"phase": phase, "watched_s": watched, "ceiling": 5000, "keys": [],
                                      "tops": tops or {}, "total": [], "budgets": budgets or {}}}}

    def test_most_prudent_of_both(self):
        logged = self.state(tops={"1000": [[100, 1, "b"]]})
        edited = self.state(watched=0, tops={"1000": [[3000, 1, "b"]], "1001": [[4000, 1, "b"]]})
        m = vbudget.merge(edited, logged)["trees"][T]
        self.assertEqual(m["watched_s"], 3 * DAY)                 # no se alarga el aprendizaje
        self.assertEqual(m["tops"], {"1000": [[100, 1, "b"]]})   # ni sube lo aprendido
        fixed = self.state("fixed", budgets={"1000": 600})
        self.assertEqual(vbudget.merge(self.state(), fixed)["trees"][T]["phase"], "fixed")
        m = vbudget.merge(self.state("fixed", budgets={"1000": 4000, "1001": 5000}), fixed)["trees"][T]
        self.assertEqual(m["budgets"], {"1000": 600})
        low = self.state()
        low["trees"][T]["ceiling"] = 600
        self.assertEqual(vbudget.merge(self.state(), low)["trees"][T]["ceiling"], 600)   # el techo más bajo
        self.assertEqual(vbudget.merge(low, self.state())["trees"][T]["ceiling"], 600)
        legacy = self.state("fixed")
        legacy["trees"][T]["legacy"] = True
        self.assertTrue(vbudget.merge(self.state("fixed"), {**legacy, "started": True})["trees"][T]["legacy"])
        self.assertTrue(vbudget.merge({}, {**legacy, "started": True})["started"])

    def test_folder_keys_keep_the_one_with_its_subvolume(self):
        k16, k24 = "ab" * 16, "ab" * 16 + "29" + "00" * 7
        self.assertEqual(vbudget._keys([k16, k24, "cd" * 16, "zz" * 16, 7]), sorted([k24, "cd" * 16]))
        m = vbudget.merge({"roots": {T: [k16]}}, {"roots": {T: [k24]}})
        self.assertEqual(m["roots"], {T: [k24]})

    def test_load_uses_the_log_when_the_file_is_gone_or_forged(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("arx.config.state_dir", return_value=__import__(
                "pathlib").Path(d)):
            fixed = vbudget._clean(self.state("fixed", budgets={"1000": 600}))
            logged = {"state": fixed, "root": vbudget.root(fixed)}
            lr, verdict = vbudget.load(logged)
            self.assertEqual((verdict, lr.plan([T], {}, 200)[1]), ("missing", {(T, 1000): 600}))
            with open(os.path.join(d, vbudget.STATE), "w") as f:
                json.dump({"v": 1, "trees": {}, "tpm": {"kind": "plain", "nv": None, "mac": "00"}}, f)
            loose = vbudget._clean(self.state("fixed", budgets={"1000": 5000, "1001": 5000}))
            loose["trees"]["/otro"] = dict(loose["trees"][T])                 # y un árbol que el registro no tiene
            for bad_verdict in ("forged", "rolled_back", "key_lost"):     # lo que trae ese fichero no cuenta
                with mock.patch("arx.tpmseal.state_open", return_value=(bad_verdict, dict(loose))):
                    lr, verdict = vbudget.load(logged)
                self.assertEqual((verdict, lr.plan([T, "/otro"], {}, 200)[1]), (bad_verdict, {(T, 1000): 600}))
            with mock.patch("arx.tpmseal.state_open", return_value=("plain", dict(loose))):
                lr, _v = vbudget.load(logged)                                 # sin TPM: lo más prudente de los dos
            self.assertEqual(lr.plan([T], {}, 200)[1], {(T, 1000): 600})
            bad = {"state": fixed, "root": "0" * 64}                      # una línea del registro que no cuadra
            lr, _ = vbudget.load(bad)
            self.assertEqual(lr.state["trees"], {})

    def test_save_writes_the_sealed_file_and_says_what_goes_to_the_log(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("arx.config.state_dir", return_value=__import__(
                "pathlib").Path(d)):
            lr = learner()
            lr.plan([T], {}, 200)
            rec = vbudget.save(lr)
            self.assertEqual(rec["root"], vbudget.root(rec["state"]))
            self.assertFalse(lr.dirty or lr.decisive)
            with open(os.path.join(d, vbudget.STATE)) as f:
                self.assertIn(T, json.load(f)["trees"])

    def test_the_key_of_the_file_gets_its_name_with_the_write(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("arx.config.state_dir", return_value=pathlib.Path(d)):
            lr = learner()
            lr.plan([T], {}, 200)
            vbudget.save(lr)
            self.assertEqual((tpmseal._key_path(vbudget.SEAL).exists(), tpmseal._new_key_path(vbudget.SEAL).exists()),
                             (True, False))
            tpmseal._keys.clear()                                         # el gate siguiente
            lr, verdict = vbudget.load(None)
            self.assertIn(verdict, ("ok", "plain"))
            self.assertFalse(lr.dirty)

    def test_a_key_that_cannot_get_its_name_yet_still_opens_the_file(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("arx.config.state_dir", return_value=pathlib.Path(d)):
            lr = learner()
            lr.plan([T], {}, 200)
            with mock.patch.object(tpmseal, "state_key_commit", lambda name: None):
                vbudget.save(lr)
            key, new = tpmseal._key_path(vbudget.SEAL), tpmseal._new_key_path(vbudget.SEAL)
            self.assertEqual((key.exists(), new.exists()), (False, True))
            tpmseal._keys.clear(), tpmseal._fresh.clear()                 # el gate siguiente, aún sin poder cambiarlo
            with mock.patch.object(tpmseal.os, "replace", side_effect=PermissionError(1, "not yet")):
                lr, verdict = vbudget.load(None)
                raw = json.loads((pathlib.Path(d) / vbudget.STATE).read_text())
                raw["trees"][T]["ceiling"] = 1
                self.assertEqual(tpmseal.state_open(vbudget.SEAL, raw)[0], "forged")      # se comprueba con ella
            self.assertIn(verdict, ("ok", "plain"))
            self.assertIn(T, lr.state["trees"])
            self.assertTrue(lr.dirty)                                     # y la vuelta siguiente la deja en su sitio
            vbudget.save(lr)
            self.assertEqual((key.exists(), new.exists(), tpmseal.key_pending(vbudget.SEAL)), (True, False, False))

    def test_the_name_of_the_key_waits_for_the_gate_to_be_registered(self):
        from arx import config
        with tempfile.TemporaryDirectory() as d, mock.patch("arx.config.state_dir", return_value=pathlib.Path(d)), \
                mock.patch("arx.config.standing_state_dir", return_value=pathlib.Path(d)):
            lr = learner()
            lr.plan([T], {}, 200)
            key, new = tpmseal._key_path(vbudget.SEAL), tpmseal._new_key_path(vbudget.SEAL)
            closed = [True]
            config.hold_writes(lambda: closed[0])
            self.addCleanup(config.hold_writes, None)
            with self.assertRaises(config.NotYet):
                vbudget.save(lr)
            self.assertEqual((key.exists(), new.exists(), lr.dirty), (False, True, True))   # se repite en la siguiente
            closed[0] = False
            vbudget.save(lr)
            self.assertEqual((key.exists(), new.exists()), (True, False))


class Status(unittest.TestCase):
    def test_doctor_says_where_each_tree_is(self):
        lr = learner()
        lr.plan([T, "/b"], {"/b": 900}, 200)
        run_days(lr, 2.5, [(1000, 10)], trees=(T,))
        rows = {r["tree"]: r for r in lr.status([T, "/b", "/c"], {"/b": 900}, 200)}
        self.assertEqual((rows[T]["mode"], rows[T]["day"], rows[T]["of"]), ("learning", 3, 7))
        self.assertEqual((rows["/b"]["mode"], rows["/b"]["budget"]), ("explicit", 900))
        self.assertEqual(rows["/c"]["mode"], "new")
        run_days(lr, 5, [(1000, 10)], trees=(T,))
        self.assertEqual(lr.status([T], {}, 200)[0]["mode"], "fixed")

    def test_doctor_check(self):
        from arx.modules import doctor
        with mock.patch.object(vbudget, "status_from_disk", return_value=[
                {"tree": T, "mode": "learning", "day": 2, "of": 7, "ceiling": 5000}]):
            c = doctor.check_valuable({"cfg": {}})
        self.assertIn("día 2 de 7", c["detail"])
        with mock.patch.object(vbudget, "status_from_disk", return_value=[
                {"tree": T, "mode": "fixed", "budget": 400, "actors": 1, "floor": 200, "live_day": 3}]):
            c = doctor.check_valuable({"cfg": {}})
        self.assertIn("mantiene proyectado, día 3 de 7", c["detail"])


class Keeper(unittest.TestCase):
    """El gate: lo que aprende va al freno; lo fijado, ya; y lo que tocó cada ventana, al cerrarse."""

    def keeper(self, kc):
        from arx.modules import selfprotect
        k = types.SimpleNamespace(lock=threading.Lock(), events=[], windows=[], kc=kc)
        for name in ("_vlearner", "_vlearn_seal", "_valuable_learn", "_valuable_sync", "_valuable_window_closed",
                     "_valuable_windows", "_event", "_vt_resume_load", "_window_session_ended", "_vlive_start",
                     "_vlive_loop", "_vlive_round", "_vlive_status", "_sessions_over", "_removal_keeps",
                     "_core_window"):
            setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
        k._vlearn = learner()
        k._vt_resume = {}
        k._vlearn_sealed = 0.0
        k.unlocked_until = k.mod_unlocked_until = 0.0
        k.sg = None
        return k

    def kc(self, done=None, used=None):
        calls = []
        kc = types.SimpleNamespace(
            set_valuable=lambda *a, **kw: calls.append(kw) or {},
            valuable_tree_keys=lambda: {}, valuable=None,
            valuable_windows_done=lambda: done or windows(),
            valuable_window_used=lambda lu, ses: dict(used or {}),
            set_valuable_windows=lambda w: calls.append({"windows": w}))
        return kc, calls

    def test_the_brake_gets_the_ceiling_then_what_was_learned(self):
        from arx import config
        kc, calls = self.kc()
        k = self.keeper(kc)
        with mock.patch.object(config, "load_config", return_value={"kernel": {"valuable": {"trees": [T]}}}), \
                mock.patch.object(vbudget, "save", return_value={"state": {}, "root": "r"}):
            k._valuable_sync(kc)
            self.assertEqual(calls[-1]["budgets"], {T: vbudget.CEILING})
            self.assertEqual(calls[-1]["pool_caps"], {T: vbudget.CEILING})   # ktrees-map: la reserva del árbol
            self.assertEqual([e["action"] for e in k.events], ["valuable_budget_sealed"])
            k._vlearn.state["trees"][T]["watched_s"] = vbudget.LEARN_S - 1
            k._vlearn.state["trees"][T]["tops"] = {"1000": [[150, 1, "b1"]]}
            k._vlearn_read = 0.0
            k._valuable_learn(kc)
        self.assertEqual(calls[-1]["actor_budgets"], {(T, 1000): 300})
        self.assertIn("valuable_budget_fixed", [e["action"] for e in k.events])

    def test_only_what_was_stopped_is_resumed(self):
        kc, calls = self.kc()
        k = self.keeper(kc)
        added = []
        k._vt_resume_add = lambda pid, birth, until: added.append(pid)
        k._vt_resume_due = lambda: None
        kc.valuable_attempts = lambda: []
        kc.valuable_dir_attempts = lambda: []
        kc.valuable_stops = lambda: [{"uid": 0, "tree": T, "pid": p, "sig": sig, "birth": 5, "until": 9}
                                     for p, sig in ((1, 19), (2, 9), (3, 0))]
        from arx.modules import selfprotect
        k._valuable_learn = lambda kc_: None
        selfprotect.Keeper._valuable_tick(k, kc)
        self.assertEqual(added, [1])                                  # lo terminado o negado, no

    def test_closing_a_window_says_what_its_session_changed(self):
        kc, calls = self.kc(used={T: 42})
        k = self.keeper(kc)
        import time
        k.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": 1.0, "until": time.time() + 300}]
        k._valuable_windows(kc)
        self.assertEqual(calls[-1], {"windows": [(1000, 7, k.windows[0]["until"])]})
        k.windows[0]["until"] = time.time() - 1
        k._valuable_windows(kc)
        self.assertEqual([(e["action"], e["tree"], e["n"], e["account"]) for e in k.events],
                         [("valuable_window_used", T, 42, "ana")])

    def test_a_window_ends_with_the_session_that_opened_it(self):
        from arx.modules import selfprotect
        kc, calls = self.kc()
        k = self.keeper(kc)
        import time
        k.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "until": time.time() + 300,
                      "anchor": [os.getpid(), selfprotect._start_time(os.getpid())]}]
        k._valuable_windows(kc)
        self.assertEqual(len(calls[-1]["windows"]), 1)
        k.windows[0]["anchor"] = [os.getpid(), -5]                 # el proceso que la empezó ya no es ese
        k._valuable_windows(kc)
        self.assertEqual(calls[-1]["windows"], [])
        self.assertLessEqual(k.windows[0]["until"], time.time())

    def test_logind_closing_ends_it_too(self):
        from arx.modules import selfprotect
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "5"), "w") as f:
                f.write("UID=1000\nAUDIT=7\nSTATE=active\n")
            with mock.patch.object(selfprotect, "LOGIND_SESSIONS", d):
                w = selfprotect._session_anchor(os.getpid(), 7)
                self.assertEqual(w, {"logind": "5"})
                self.assertTrue(selfprotect._session_alive(w))
                with open(os.path.join(d, "5"), "w") as f:
                    f.write("UID=1000\nAUDIT=7\nSTATE=closing\n")
                self.assertFalse(selfprotect._session_alive(w))
                os.unlink(os.path.join(d, "5"))
                self.assertFalse(selfprotect._session_alive(w))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "sin tuberías con nombre")
    def test_only_the_files_of_a_session_are_read(self):
        """logind deja, junto a cada ficha, una tubería que él tiene abierta: leerla no acabaría."""
        import threading
        from arx.modules import selfprotect
        with tempfile.TemporaryDirectory() as d:
            for name, ses in (("1", 3), ("2", 7)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(f"UID=1000\nAUDIT={ses}\nSTATE=active\n")
            for name in ("1.ref", "17", "enlace"):                  # la suya, una con nombre de ficha y un enlace a ella
                if name == "enlace":
                    os.symlink("2", os.path.join(d, name))
                    continue
                os.mkfifo(os.path.join(d, name))
                fd = os.open(os.path.join(d, name), os.O_RDWR | os.O_NONBLOCK)
                self.addCleanup(os.close, fd)
            got = []
            with mock.patch.object(selfprotect, "LOGIND_SESSIONS", d):
                t = threading.Thread(target=lambda: got.extend((
                    selfprotect._session_anchor(os.getpid(), 7), selfprotect._session_anchor(os.getpid(), 8),
                    selfprotect._session_alive({"logind": "17"}), selfprotect._session_alive({"logind": "enlace"}))), daemon=True)
                t.start()
                t.join(5)
            self.assertEqual(got, [{"logind": "2"}, {}, False, False])


class SessionWindows(unittest.TestCase):
    """Al acabar la sesión que abrió una ventana de cuenta acaba la ventana: para el freno, para opwrites y, si es la
    abierta ahora, para todo el gate; también la de módulos. En tmux, la sesión es la de su panel."""

    def test_the_session_ending_closes_every_clock_of_its_window(self):
        import time
        from arx.modules import opwrites, selfprotect
        kc, calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        hooks, unlocked = [], []
        k.on_window = lambda: hooks.append(1)
        k.sg = types.SimpleNamespace(unlock=lambda v: unlocked.append(v))
        until = time.time() + 300
        k.unlocked_until = until
        k.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "until": until,
                      "b_until": opwrites.boot_now() + 300, "anchor": [os.getpid(), -5]}]
        k._valuable_windows(kc)
        now = time.time()
        self.assertLessEqual((k.windows[0]["until"], k.unlocked_until), (now, now))
        self.assertLessEqual(k.windows[0]["b_until"], opwrites.boot_now())
        self.assertEqual((hooks, unlocked), ([1], [0]))
        self.assertEqual([(e["action"], e.get("why")) for e in k.events], [("self_lock", "session")])
        self.assertEqual(selfprotect._session_alive(k.windows[0]), False)

    def test_an_older_window_does_not_close_the_current_one(self):
        import time
        kc, _calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        k.unlocked_until = time.time() + 600                             # la de ahora, de otra apertura
        k.windows = [{"account": "ana", "loginuid": 1000, "ses": 7, "until": time.time() + 300,
                      "anchor": [os.getpid(), -5]}]
        k._valuable_windows(kc)
        self.assertGreater(k.unlocked_until, time.time() + 500)

    def test_the_modules_window_ends_with_its_session(self):
        import time
        kc, _calls = Keeper.kc(Keeper())
        k = Keeper.keeper(Keeper(), kc)
        synced = []
        k._sync_modules = lambda procs=None: synced.append(1)
        k.mod_unlocked_until = time.time() + 300
        k.mod_window = {"account": "ana", "loginuid": 1000, "ses": 7, "anchor": [os.getpid(), -5]}
        k._mod_unlocked_by = "ana"
        k._valuable_windows(kc)
        self.assertLessEqual(k.mod_unlocked_until, time.time())
        self.assertEqual((synced, k.mod_window, k._mod_unlocked_by), ([1], None, None))
        k.mod_unlocked_until = time.time() + 300                         # con la palabra: sin sesión que la cierre
        k._valuable_windows(kc)
        self.assertGreater(k.mod_unlocked_until, time.time())

    def test_the_modules_window_remembers_its_session(self):
        import threading
        from arx import config
        from arx.modules import selfprotect
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.mod_unlocked_until, k.word = threading.Lock(), [], 0.0, {}
        k._grant = lambda g, pid, use=None: {"full": True, "perm": "maintain", "account": "ana"}
        k._sync_modules = lambda procs=None: None
        with mock.patch.object(selfprotect, "_session_of", return_value=(1000, 7)), \
                mock.patch.object(selfprotect, "_session_anchor", return_value={"anchor": [5, 6]}):
            r = selfprotect.Keeper._unlock_account(k, {"grant": "g", "scope": "modules", "minutes": 5}, 99)
        self.assertTrue(r["ok"])
        self.assertEqual(k.mod_window, {"account": "ana", "loginuid": 1000, "ses": 7, "anchor": [5, 6]})
        self.assertEqual(k._mod_unlocked_by, "ana")
        with mock.patch.object(config, "verify_word", return_value=True):
            selfprotect.Keeper._unlock_modules(k, "w", 5, 99)
        self.assertIsNone(k.mod_window)                                  # con la palabra, sin sesión

    def test_in_tmux_it_lives_while_its_shell_lives_even_if_logind_closes(self):
        from arx.modules import selfprotect
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "5"), "w") as f:
                f.write("UID=1000\nAUDIT=7\nSTATE=closing\n")
            with mock.patch.object(selfprotect, "LOGIND_SESSIONS", d), \
                    mock.patch.object(selfprotect, "_start_time", side_effect=lambda p: 77 if p == 200 else None):
                self.assertTrue(selfprotect._session_alive({"anchor": [200, 77], "logind": "5"}))
                self.assertFalse(selfprotect._session_alive({"anchor": [201, 77], "logind": "5"}))
                self.assertFalse(selfprotect._session_alive({"logind": "5"}))

    def test_the_anchor_is_the_terminals_shell_not_sudo(self):
        from arx.modules import selfprotect
        sid = {500: 400, 300: 200}                  # arx (en la sesión de sudo) · sudo (en la del shell)
        comm = {400: "sudo", 200: "bash"}
        ppid = {400: 300}
        ses = {400: 7, 200: 7}
        with mock.patch.object(selfprotect, "_sid", side_effect=sid.get), \
                mock.patch.object(selfprotect, "_comm", side_effect=comm.get), \
                mock.patch.object(selfprotect, "_ppid", side_effect=ppid.get), \
                mock.patch.object(selfprotect, "_audit_ses", side_effect=ses.get), \
                mock.patch.object(selfprotect, "_start_time", side_effect=lambda p: 1000 + p), \
                mock.patch.object(selfprotect, "LOGIND_SESSIONS", "/nonexistent"):
            self.assertEqual(selfprotect._session_anchor(500, 7), {"anchor": [200, 1200]})
            ses[200] = 9                                         # el shell es de otra sesión de auditoría: no
            self.assertEqual(selfprotect._session_anchor(500, 7), {})
            ses[200], comm[200] = 7, "su"
            self.assertEqual(selfprotect._session_anchor(500, 7), {})

    def test_sid_and_parent_from_stat(self):
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "_stat_fields", return_value=["S", "10", "11", "12"] + ["0"] * 20):
            self.assertEqual((selfprotect._ppid(1), selfprotect._sid(1)), (10, 12))
        with mock.patch.object(selfprotect, "_stat_fields", return_value=None):
            self.assertIsNone(selfprotect._sid(1))


class Findings(unittest.TestCase):
    def test_the_brake_alert_says_what_it_reached_and_the_command(self):
        f = kshield.valuable_finding({"uid": 999, "user": "kafka", "tree": T, "n": 40, "budget": 600, "reached": 640,
                                      "window_s": 60})
        self.assertIn("640", f["detail"])
        self.assertIn("sudo arx config tree-budget /srv/datos 1280", f["why"])
        self.assertIn("sudo arx protect unlock", f["why"])

    def test_the_new_alerts(self):
        from arx.modules import gate
        out = {x["kind"]: x for x in gate.findings([
            {"at": 1.0, "action": "valuable_learning_peak", "tree": T, "uid": 1000, "user": "ana", "n": 4000,
             "ceiling": 5000, "why": "near"},
            {"at": 1.0, "action": "valuable_budget_fixed", "tree": T, "budgets": {"1000": 600}, "floor": 200},
            {"at": 1.0, "action": "valuable_window_used", "tree": T, "n": 12, "account": "ana", "since": 1.0}])}
        self.assertEqual({k: v["sev"] for k, v in out.items()},
                         {"valuable_learning_peak": "med", "valuable_budget_fixed": "low", "valuable_window_used": "low"})
        self.assertIn("cifrador", out["valuable_learning_peak"]["why"])

    def test_the_seal_goes_to_the_log_and_is_no_alert(self):
        from arx.modules import gate, response
        st = vbudget._clean({"v": 1, "trees": {T: {"phase": "fixed", "budgets": {"1000": 600}}}})
        got = []
        with mock.patch.object(response, "record", side_effect=got.append):
            f = gate.findings([{"at": 1.0, "action": "valuable_budget_sealed", "state": st, "root": vbudget.root(st)},
                               {"at": 1.0, "action": "valuable_budget_sealed", "state": st, "root": "x"}])
        self.assertEqual(f, [])
        self.assertEqual([(r["kind"], r["root"]) for r in got], [("valuable_budget_sealed", vbudget.root(st))])


class TreeBudgetCommand(unittest.TestCase):
    def setUp(self):
        from arx import config
        d = tempfile.TemporaryDirectory()   # el estado del gate de quien pasa las pruebas no cuenta
        self.addCleanup(d.cleanup)
        p = mock.patch.object(config, "state_dir", lambda: Path(d.name))
        p.start()
        self.addCleanup(p.stop)

    def run_it(self, trees, path, value, ok=True):
        from arx import config
        from arx.modules import config_cli, response
        cfg = {"kernel": {"valuable": {"trees": trees}}}
        saved = []
        with mock.patch.object(config, "load_config_disk", side_effect=lambda: json.loads(json.dumps(cfg))), \
                mock.patch.object(config, "save_config", side_effect=saved.append), \
                mock.patch.object(response, "record"):
            res = config_cli.tree_budget(path, value, word_ok=lambda: ok)
        return res, saved

    def test_sets_and_unsets_a_trees_budget(self):
        (ok, _), saved = self.run_it(["/srv/a", "/srv/b"], "/srv/b", "1500")
        self.assertTrue(ok)
        self.assertEqual(saved[0]["kernel"]["valuable"]["trees"], ["/srv/a", {"path": "/srv/b", "budget": 1500}])
        (ok, _), saved = self.run_it([{"path": "/srv/b", "budget": 1500}], "/srv/b", "auto")
        self.assertEqual(saved[0]["kernel"]["valuable"]["trees"], ["/srv/b"])

    def test_raising_needs_the_account_and_unknown_trees_are_refused(self):
        (ok, _), saved = self.run_it(["/srv/b"], "/srv/b", "1500", ok=False)
        self.assertEqual((ok, saved), (False, []))
        (ok, _), saved = self.run_it([{"path": "/srv/b", "budget": 1500}], "/srv/b", "100", ok=False)
        self.assertTrue(ok)                                       # bajarlo no pide nada
        (ok, msg), _ = self.run_it(["/srv/b"], "/srv/x", "100")
        self.assertFalse(ok)


class KernelLearning(unittest.TestCase):
    """El freno (en el intérprete de test_0112_vtrees): la ventana que acabó queda para aprender, lo aprendido de cada
    cuenta manda y con la ventana de una cuenta no se frena (se cuenta)."""

    def fs(self, budget=2):
        import test_0112_vtrees as vt
        return vt, vt.Fs(budget=budget)

    def test_the_window_that_ended_is_kept_for_learning(self):
        vt, fs = self.fs(budget=100)
        for _ in range(3):
            fs.unlink(fs.dentry(fs.tree))
        fs.vm.now += 61 * vt.SEC
        fs.unlink(fs.dentry(fs.tree))
        start, count, last_start, last_count = struct.unpack("<QQQQ", fs.vm.value(5, struct.pack(
            "<Q", (vt.UID << 32) | 1)))
        self.assertEqual((count, last_count, last_start), (1, 3, 1000 * vt.SEC))
        tot = struct.unpack("<QQQQ", fs.vm.value(20, struct.pack("<I", 1)))
        self.assertEqual((tot[1], tot[3]), (1, 3))

    def test_what_an_account_learned_rules_over_the_trees(self):
        vt, fs = self.fs(budget=100)
        fs.vm.update(18, struct.pack("<I", 1), struct.pack("<Q", 5000))              # el techo, mientras aprende
        fs.vm.update(19, struct.pack("<Q", (vt.UID << 32) | 1), struct.pack("<Q", 2))  # lo aprendido de esa cuenta
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(3)], [0, 0, -bpflsm.EPERM])
        fs.as_user(1001)
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(3)], [0, 0, 0])   # otra: el del árbol

    def test_with_an_account_window_the_session_is_not_braked_and_is_counted(self):
        vt, fs = self.fs(budget=2)
        fs.window(300)
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(5)], [0] * 5)
        self.assertEqual(fs.spent(), 5)
        used = fs.vm.value(21, struct.pack("<IIII", vt.LOGINUID, vt.SES, 1, 0))
        self.assertEqual(struct.unpack("<Q", used)[0], 5)
        fs.vm.now += 400 * vt.SEC                                                    # cerrada: frena
        fs.vm.now += 61 * vt.SEC
        self.assertEqual([fs.unlink(fs.dentry(fs.tree)) for _ in range(3)], [0, 0, -bpflsm.EPERM])

    def test_the_brake_reads_windows_and_window_use(self):
        vb = kshield.ValuableBrake.__new__(kshield.ValuableBrake)
        vb.vcount, vb.vtotal, vb.vwinused, vb.trees = 5, 20, 21, {T: 1}
        maps = {5: {struct.pack("<Q", (1000 << 32) | 1): struct.pack("<QQQQ", 9, 2, 7, 30)},
                20: {struct.pack("<I", 1): struct.pack("<QQQQ", 9, 4, 7, 50)},
                21: {struct.pack("<IIII", 1000, 7, 1, 0): struct.pack("<Q", 12),
                     struct.pack("<IIII", 1000, 8, 1, 0): struct.pack("<Q", 3)}}
        orig = (bpflsm.map_items, bpflsm.map_delete)
        bpflsm.map_items = lambda fd, ks, vs, limit=0: dict(maps[fd])
        bpflsm.map_delete = lambda fd, k: maps[fd].pop(k, None) is not None
        self.addCleanup(lambda: setattr(bpflsm, "map_items", orig[0]) or setattr(bpflsm, "map_delete", orig[1]))
        vb.window_s = 60
        got = vb.windows_done(now_ns=10)
        self.assertEqual((got["actor"], got["total"]), ([(T, 1000, 30, 7)], [(T, 50, 7)]))
        self.assertEqual(vb.windows_done(now_ns=10)["actor"], [])                    # cada ventana, una vez
        got = vb.windows_done(now_ns=9 + 60 * 10 ** 9)                              # la en curso ya pasó: también
        self.assertEqual((got["actor"], got["total"]), ([(T, 1000, 2, 9)], [(T, 4, 9)]))
        self.assertEqual(vb.windows_done(now_ns=10 ** 12)["actor"], [])
        self.assertEqual(vb.window_used(1000, 7), {T: 12})
        self.assertEqual(len(maps[21]), 1)


if __name__ == "__main__":
    unittest.main()

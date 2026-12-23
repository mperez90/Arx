"""0.1.2 · el presupuesto que aprende cada árbol valioso (vbudget) y lo que hace el freno con él y con una ventana."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import bpflsm, kshield, vbudget  # noqa: E402

DAY = 86400
W = 60 * 1_000_000_000
T = "/srv/datos"


def learner(boot="b1"):
    return vbudget.Learner(boot=boot)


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

    def test_the_learned_budget_stays_between_the_general_and_the_ceiling(self):
        lr = learner()
        lr.plan([T], {}, 200)
        run_days(lr, 7.01, [(1000, 3000)])
        self.assertEqual(lr.plan([T], {}, 200)[1], {(T, 1000): vbudget.CEILING})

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
        lr.plan([T], {}, 200)
        evs = lr.observe(windows([(T, 1000, 4000, 5)]), 1, [T], {}, 200, W)
        self.assertEqual([(e["action"], e["why"]) for e in evs], [("valuable_learning_peak", "near")])
        self.assertEqual(lr.state["trees"][T]["tops"], {})

    def test_all_accounts_at_once_near_the_ceiling_is_not_learned_either(self):
        lr = learner()
        lr.plan([T], {}, 200)
        evs = lr.observe(windows([(T, 1000, 2000, W + 5), (T, 1001, 2000, W + 9)], [(T, 4000, W)]), 1, [T], {}, 200,
                         W)
        self.assertEqual([e["uid"] for e in evs], [None])
        self.assertEqual(lr.state["trees"][T]["tops"], {})
        lr.observe(windows([(T, 1002, 2000, W + 30)]), 1, [T], {}, 200, W)   # y lo que llegue después de esa ventana
        self.assertEqual(lr.state["trees"][T]["tops"], {})
        lr.observe(windows([(T, 1002, 100, 10 * W)]), 1, [T], {}, 200, W)    # otra ventana, sí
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


class Keeper(unittest.TestCase):
    """El gate: lo que aprende va al freno; lo fijado, ya; y lo que tocó cada ventana, al cerrarse."""

    def keeper(self, kc):
        from arx.modules import selfprotect
        k = types.SimpleNamespace(lock=threading.Lock(), events=[], windows=[], kc=kc)
        for name in ("_vlearner", "_vlearn_seal", "_valuable_learn", "_valuable_sync", "_valuable_window_closed",
                     "_valuable_windows", "_event", "_vt_resume_load"):
            setattr(k, name, types.MethodType(getattr(selfprotect.Keeper, name), k))
        k._vlearn = learner()
        k._vt_resume = {}
        k._vlearn_sealed = 0.0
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
    def run_it(self, trees, path, value, ok=True):
        from arx import config
        from arx.modules import config_cli, response
        cfg = {"kernel": {"valuable": {"trees": trees}}}
        saved = []
        with mock.patch.object(config, "load_config", side_effect=lambda: json.loads(json.dumps(cfg))), \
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

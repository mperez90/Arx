"""Arx · 0.1.2 · lo que un vigilante para en el acto queda apuntado con lo que lo suelta, o sigue.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo

import signal  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, setUpModule, tearDownModule  # noqa: E402,F401
import _fakeproc  # noqa: E402
from arx.modules import execwatch, explain, kbrake, privwatch, response  # noqa: E402
from arx.modules.response import _base, actuators, blocking, confinement, freezer, intents  # noqa: E402

PID, BIRTH, CHILD = 41410, 777001, 41411
SCOPE = {"scope": f"arxconfine-{PID}.scope", "path": f"arxconfine.slice/arxconfine-{PID}.scope", "set": "confined2", "pid": PID}


@_fakeproc.isolated
class StoppedOnTheSpot(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.sent, self.thawed = [], []
        alive = self.alive = {(PID, BIRTH): "/usr/bin/sudo", (CHILD, BIRTH + 1): "/usr/bin/python3"}

        def sig(pid, s, **kw):
            self.sent.append((pid, s))
            return True
        for p in (mock.patch.object(execwatch, "exe_now_if_same_birth", lambda pid, start: alive.get((pid, start))),
                  mock.patch.object(execwatch, "same_process", lambda pid, exe, start: alive.get((pid, start)) == exe),
                  mock.patch.object(_base, "_signal", sig),
                  mock.patch.object(_base, "_is_linux_root", lambda: True),
                  mock.patch.object(freezer, "_freeze_cgroup", lambda path, on: self.thawed.append((path, on)) or True),
                  mock.patch.object(confinement, "_nft_cgroup", lambda *a, **k: True),
                  mock.patch.object(confinement, "_cgroup_of", lambda pid: SCOPE["path"]),
                  mock.patch.object(kbrake, "request_thaw", lambda pids: True)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(privwatch._marked.clear)
        self.addCleanup(privwatch._inherited.clear)

    def finding(self, **target):
        return {"kind": "uid_elevation", "sev": "crit", "detail": "una prueba", "harm": ["root"],
                "fp_key": f"uid_elevation|none|/usr/bin/sudo|ana|{PID}",
                "target": {"pid": PID, "start": BIRTH, "exe": "/usr/bin/sudo", "user": "ana", "uid": 1001, "stopped": True,
                           "family": [{"pid": CHILD, "start": BIRTH + 1, "exe": "/usr/bin/python3"}],
                           "scope": dict(SCOPE), "scope_frozen": True, **target}}

    def resumed(self):
        return sorted(p for p, s in self.sent if s == signal.SIGCONT)

    def test_what_you_reverted_goes_on_with_its_family(self):
        privwatch._marked.update({PID: {"pid": PID, "birth": BIRTH, "root": (PID, BIRTH)},
                                  CHILD: {"pid": CHILD, "birth": BIRTH + 1, "root": (PID, BIRTH)},
                                  999: {"pid": 999, "birth": 5, "root": (999, 5)}})
        with mock.patch.object(blocking, "_reverted_by_you", lambda f: {"at": "2026-12-26T01:29:15"}):
            out = response.handle(self.finding(), enforce=True, cfg={})
        self.assertEqual(out["tier"], 0)
        self.assertIn("se había parado en el acto: suelto, sigue", out["status"])
        self.assertEqual(self.resumed(), [PID, CHILD])
        self.assertEqual(self.thawed, [(SCOPE["path"], False)])
        self.assertEqual(sorted(privwatch._marked), [999])       # lo que lance desde ahora no se para por venir de él

    def test_what_is_contained_stays_and_can_be_undone(self):
        out = response.handle(self.finding(), enforce=True, cfg={})
        self.assertEqual(out["tier"], 1)
        self.assertEqual(self.resumed(), [])
        self.assertEqual(out["revert"]["stopped"], [PID, CHILD])
        again = response.handle(self.finding(), enforce=True, cfg={})   # el barrido siguiente: ya está en vigor
        self.assertEqual((again["tier"], self.resumed()), (1, []))

    def test_the_alert_and_explain_say_how_to_release_it_while_it_holds(self):
        f = self.finding()
        out = response.handle(f, enforce=True, cfg={})
        self.assertIn(f"  arx undo {out['fp']}", explain.alert_for([(f, out)]))
        inc = {"kind": "incident", "fp": out["fp"], "finding_kind": f["kind"], "sev": "crit", "detail": f["detail"]}
        self.assertIn(f"arx undo {out['fp']}", explain.render(inc, [inc]))
        self.assertEqual(explain.render_json(inc, [inc])["actions"], [f"arx undo {out['fp']}"])
        ok, _msg = blocking.undo(out["fp"])
        self.assertTrue(ok)
        self.assertNotIn("arx undo", explain.render(inc, [inc]))    # ya está suelto: no se ofrece

    def test_what_nobody_stopped_is_not_touched(self):
        with mock.patch.object(blocking, "_reverted_by_you", lambda f: {"at": "2026-12-26T01:29:15"}):
            out = response.handle(self.finding(stopped=False, scope_frozen=False), enforce=True, cfg={})
        self.assertEqual((out["tier"], self.sent, self.thawed), (0, [], []))
        self.assertNotIn("suelto", out["status"])

    def test_what_another_containment_holds_is_not_let_go(self):
        response.handle(self.finding(), enforce=True, cfg={})
        self.sent.clear()
        with mock.patch.object(blocking, "_reverted_by_you", lambda f: {"at": "2026-12-26T01:29:15"}):
            response.handle({**self.finding(), "fp_key": "otra"}, enforce=True, cfg={})
        self.assertEqual(self.resumed(), [])

    def held_by_another(self, **revert):
        blocking._save_blocks([{"fp": "otra", "expires_at": None, "revert": {
            "tool": "confine", "exe": "/usr/bin/python3", "pid_only": True, "units": [], "scopes": [], "stopped": [],
            "stopped_exes": {}, "frozen_cgroups": [], **revert}}])

    def let_go(self, **target):
        with mock.patch.object(blocking, "_reverted_by_you", lambda f: {"at": "2026-12-26T01:29:15"}):
            return response.handle(self.finding(**target), enforce=True, cfg={})

    def test_a_child_that_another_containment_holds_stays_and_the_rest_goes_on(self):
        self.held_by_another(stopped=[CHILD], stopped_exes={str(CHILD): "/usr/bin/python3"})
        self.let_go()
        self.assertEqual(self.resumed(), [PID])
        self.assertEqual([b["fp"] for b in blocking._load_blocks()], ["otra"])

    def test_the_scope_that_another_containment_holds_stays_frozen(self):
        self.held_by_another(scopes=[SCOPE], frozen_cgroups=[SCOPE["path"]])
        self.let_go()
        self.assertEqual((self.resumed(), self.thawed), ([], []))

    def test_what_another_thread_is_containing_now_is_held_too(self):
        plan = {"tool": "confine", "exe": None, "pid_only": True, "pids": [PID, CHILD], "scopes": [SCOPE], "stopped": []}
        with intents._write_ahead({"kind": "x", "fp_key": "otra", "detail": "x"}, plan):
            self.let_go()
            self.assertEqual((self.resumed(), self.thawed), ([], []))
        intents.hot_stop_intent(PID, BIRTH, "/usr/bin/sudo", "x")        # la de su propia parada en el acto no lo retiene
        self.let_go()
        self.assertEqual((self.resumed(), intents._load_intents()), ([PID, CHILD], []))

    def test_its_mark_stays_while_another_containment_holds_it(self):
        privwatch._marked[PID] = {"pid": PID, "birth": BIRTH, "root": (PID, BIRTH)}
        self.held_by_another(stopped=[PID], stopped_exes={str(PID): "/usr/bin/sudo"})
        self.let_go()
        self.assertEqual((self.resumed(), sorted(privwatch._marked)), ([CHILD], [PID]))

    def test_a_containment_of_a_process_that_had_that_number_does_not_hold_this_one(self):
        self.held_by_another(stopped=[PID], exe="/usr/bin/otro")
        self.let_go()
        self.assertEqual(self.resumed(), [PID, CHILD])

    def test_what_it_launched_goes_on_although_it_already_exited(self):
        self.alive.pop((PID, BIRTH))
        self.let_go()
        self.assertEqual((self.resumed(), self.thawed), ([CHILD], [(SCOPE["path"], False)]))

    def test_what_it_launched_is_contained_although_it_already_exited(self):
        self.alive.pop((PID, BIRTH))
        out = response.handle(self.finding(), enforce=True, cfg={})
        self.assertEqual((out["tier"], out["revert"]["stopped"], self.resumed()), (1, [CHILD], []))

    def test_what_could_not_be_written_down_stays_stopped_and_is_written_down_later(self):
        self.addCleanup(actuators._owed.clear)
        with mock.patch.object(intents, "_write_intent", lambda *a: None):
            out = response.handle(self.finding(), enforce=True, cfg={})
            self.assertIn("sigue parado", out["status"])
            self.assertEqual(response.contain_owed(), [])
        self.assertEqual((self.resumed(), blocking._load_blocks()), ([], []))
        self.assertEqual(len(response.contain_owed()), 1)
        self.assertEqual([b["fp"] for b in blocking._load_blocks()], [out["fp"]])
        self.assertEqual((response.contain_owed(), actuators._owed), ([], {}))
        self.assertTrue(blocking.undo(out["fp"])[0])
        self.assertEqual(self.resumed(), [PID, CHILD])

    def test_the_mark_of_another_process_with_that_number_stays(self):
        privwatch._marked[PID] = {"pid": PID, "birth": BIRTH + 9, "root": (PID, BIRTH + 9)}
        privwatch.forgive(PID, BIRTH)
        self.assertIn(PID, privwatch._marked)


if __name__ == "__main__":
    unittest.main()

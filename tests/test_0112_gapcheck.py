"""0.1.2 · gapcheck: lo que se repasa cuando los programas de Arx en el núcleo vuelven a contestar, en el gate y en el
guardián.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (baseline, bpflsm, ftguard, gapcheck, guard, kguard, kshield, modguard,  # noqa: E402
                         procsys, selfprotect, vitals)

PROG, MAP, LINK = modguard.OBJ_PROG, modguard.OBJ_MAP, modguard.OBJ_LINK


class Proc:
    """Un /proc de mentira: pid → {tid: (uids, padre)}, su ejecutable y sus descriptores."""

    def __init__(self, case):
        self.root = tempfile.mkdtemp(prefix="arx-gap-")
        case.addCleanup(shutil.rmtree, self.root, True)

    def put(self, pid, uids=(0, 0, 0, 0), exe="/usr/bin/x", fds=None, tids=(), ppid=1):
        base = os.path.join(self.root, str(pid))
        shutil.rmtree(base, True)
        for tid in (pid, *tids):
            os.makedirs(os.path.join(base, "task", str(tid)))
            for d in {base, os.path.join(base, "task", str(tid))}:
                with open(os.path.join(d, "status"), "w", encoding="ascii") as f:
                    f.write(f"Name:\tx\nPPid:\t{ppid}\nUid:\t" + "\t".join(map(str, uids)) + "\n")
        if exe:
            os.symlink(exe, os.path.join(base, "exe"))
        os.makedirs(os.path.join(base, "fdinfo"))
        for n, text in (fds or {}).items():
            with open(os.path.join(base, "fdinfo", str(n)), "w", encoding="ascii") as f:
                f.write(text)
        return base


class Holders(unittest.TestCase):
    def test_who_else_has_one_open(self):
        p = Proc(self)
        p.put(10, fds={3: "pos:\t0\nprog_id:\t7\n"})                                   # Arx
        p.put(20, exe="/usr/bin/bpftool (deleted)", fds={3: "map_id:\t8\n", 4: "link_id:\t9\nprog_id:\t7\n"})
        p.put(30, fds={3: "map_id:\t7\n", 4: "prog_id:\t70\n", 5: "xprog_id:\t7\n"})    # esos números, de otra clase u otros
        p.put(40, exe=None, fds={3: "prog_id: 7\n"})
        os.mkdir(os.path.join(p.root, "50"))                                            # sin descriptores que leer
        os.mkdir(os.path.join(p.root, "self"))
        ids = {"prog": {7}, "map": {8}, "link": {9}}
        self.assertEqual(gapcheck.holders(ids, {10}, p.root),
                         [{"pid": 20, "exe": "/usr/bin/bpftool", "holds": ["link", "map", "prog"]},
                          {"pid": 40, "exe": None, "holds": ["prog"]}])
        self.assertEqual(gapcheck.holders({}, set(), p.root), [])


class Identities(unittest.TestCase):
    """Lineage.pause y Lineage.reconcile, con los mapas en diccionarios."""

    def setUp(self):
        self.p = Proc(self)
        self.lin = kshield.Lineage.__new__(kshield.Lineage)
        self.lin.credexp_fd, self.lin.state_fd = 5, 6
        self.maps = {5: {}, 6: {bytes(4): struct.pack("<Q", 0)}}

        def elem(cmd, fd, key, value=None):
            if key not in self.maps[fd]:
                raise OSError(2, "x")
            return self.maps[fd][key]
        self.naps = []
        for obj, name, fn in ((bpflsm, "map_update", lambda fd, k, v: self.maps[fd].__setitem__(k, v)),
                              (bpflsm, "map_delete", lambda fd, k: self.maps[fd].pop(k, None)),
                              (bpflsm, "map_items", lambda fd, *a, **k: dict(self.maps[fd])), (bpflsm, "_elem", elem),
                              (kshield, "seed_containers", lambda lin, proc: self.maps.__setitem__("seeded", proc)),
                              (kshield.time, "sleep", lambda s: self.naps.append(s) or self.meanwhile())):
            q = mock.patch.object(obj, name, fn)
            q.start()
            self.addCleanup(q.stop)
        self.meanwhile = lambda: None

    def was(self, tid, root, euid):
        self.maps[5][struct.pack("<I", tid)] = struct.pack("<II", root, euid)

    def now(self):
        return {struct.unpack("<I", k)[0]: struct.unpack("<II", v) for k, v in self.maps[5].items()}

    def test_it_stops_judging_and_forgets_nothing(self):
        self.was(9, 0, 1000)
        self.assertFalse(self.lin.pause())
        self.maps[6][bytes(4)] = struct.pack("<Q", 77)
        self.assertTrue(self.lin.pause())
        self.assertEqual((self.maps[6][bytes(4)], self.now()), (bytes(8), {9: (0, 1000)}))

    def test_each_thread_is_what_it_is_now(self):
        self.p.put(10, uids=(1000,) * 4, tids=(11,))
        self.p.put(20, uids=(1000, 0, 0, 0), exe="/tmp/x (deleted)", tids=(21,))
        self.p.put(30, uids=(0,) * 4)                       # ya era root
        self.p.put(40, uids=(0,) * 4)                       # no se sabía nada de él
        self.p.put(50, uids=(1000, 33, 0, 0))               # el guardado lo dice: puede volver a serlo
        for tid, root, euid in ((10, 0, 1000), (11, 0, 1000), (20, 0, 1000), (21, 0, 1000), (30, 1, 0), (50, 1, 33), (99, 0, 5)):
            self.was(tid, root, euid)
        self.p.put(60, uids=(33,) * 4)                      # cambió, y no a root
        self.p.put(70, uids=(1000, 0, 0, 0))                # ya podía ser root
        self.was(60, 0, 1000)
        self.was(70, 1, 33)
        want = {10: (0, 1000), 11: (0, 1000), 20: (1, 0), 21: (1, 0), 30: (1, 0), 40: (1, 0), 50: (1, 33), 60: (0, 33), 70: (1, 0)}
        self.meanwhile = lambda: self.assertEqual({k: v for k, v in self.now().items() if k != 99}, want)
        self.assertEqual(self.lin.reconcile(self.p.root), [{"pid": 20, "exe": "/tmp/x", "uids": [1000, 0, 0, 0]}])
        self.assertEqual(self.now(), want)
        self.assertEqual(self.maps["seeded"], self.p.root)
        self.assertEqual(self.naps, [kshield.SETTLE_S])

    def test_nothing_to_write_nothing_to_wait_for(self):
        self.p.put(10, uids=(1000,) * 4)
        self.was(10, 0, 1000)
        self.assertEqual((self.lin.reconcile(self.p.root), self.naps), ([], []))

    def test_a_set_uid_program_is_no_surprise(self):
        self.p.put(20, uids=(1000, 0, 0, 0))
        self.was(20, 0, 1000)
        with mock.patch.object(kshield, "_setuid_root_file", lambda path: path == f"{self.p.root}/20/exe"):
            self.assertEqual(self.lin.reconcile(self.p.root), [])
        self.assertEqual(self.now(), {20: (1, 0)})

    def test_one_that_changed_while_it_was_read(self):
        self.p.put(20, uids=(1000,) * 4)
        self.meanwhile = lambda: self.p.put(20, uids=(33,) * 4)
        self.lin.reconcile(self.p.root)
        self.assertEqual(self.now(), {20: (0, 33)})

    def test_one_that_went_while_it_was_read(self):
        self.p.put(20, uids=(1000,) * 4)
        self.meanwhile = lambda: shutil.rmtree(os.path.join(self.p.root, "20"))
        self.assertEqual(self.lin.reconcile(self.p.root), [])


class Lin:
    def __init__(self, armed=True, raised=()):
        self.armed, self.raised, self.did = armed, list(raised), []

    def pause(self):
        self.did.append("pause")
        was, self.armed = self.armed, False
        return was

    def reconcile(self):
        self.did.append("reconcile")
        return self.raised

    def arm(self):
        self.did.append("arm")
        self.armed = True


class InTheGate(unittest.TestCase):
    def setUp(self):
        self.events, self.log, self.turn = [], [], True
        self.lin = Lin(raised=[{"pid": 20, "exe": "/tmp/x", "uids": [0]}])
        self.k = types.SimpleNamespace(
            lin=self.lin, kc=types.SimpleNamespace(armed=True, lineage=self.lin), kc_sync_lock=contextlib.nullcontext(),
            unlocked_until=0.0, mod_unlocked_until=0.0, mod_window={"account": "ana"}, _mod_unlocked_by="ana",
            _unlock_until=lambda *a: self.log.append(a), _sync_modules=lambda: self.log.append("modules"), mg=None,
            runs=types.SimpleNamespace(ok=True), _event=lambda action, **kw: self.events.append((action, kw)),
            _restart_turn=lambda name, every: self.log.append((name, every)) or self.turn)
        self.gap = gapcheck.GapCheck(self.k)
        self.gap.born -= gapcheck.UP_S
        for obj, name, value in ((kshield, "unexplained_root", lambda journal: [
                {"pid": 20, "exe": "/otro", "uids": [0], "ppid": 1}, {"pid": 30, "exe": "/tmp/y", "uids": [0], "ppid": 3}]),
                                 (selfprotect, "arx_procs", lambda: {500})):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.clock = 1000.0
        p = mock.patch.object(gapcheck.time, "monotonic", lambda: self.clock)

        def start():
            self.gap.born = self.clock - gapcheck.UP_S
            p.start()
            self.addCleanup(p.stop)
        self.freeze = start

    def look(self):
        self.gap.after()
        self.gap._thread.join(10)
        (action, e), = self.events
        self.assertEqual((action, e["what"]), ("kernel_switch", "checked"))
        self.events.clear()
        return e

    def test_credforge_waits_until_it_is_checked(self):
        self.gap.before()
        self.gap.before()
        self.assertEqual((self.lin.did, self.gap.paused), (["pause"], True))
        self.assertEqual(self.look()["raised"],
                         [{"pid": 20, "exe": "/tmp/x", "uids": [0]}, {"pid": 30, "exe": "/tmp/y", "uids": [0]}])
        self.assertEqual((self.lin.did, self.gap.paused), (["pause", "reconcile", "arm"], False))

    def test_without_credforge_there_is_nobody_to_wait_for(self):
        self.lin.armed = False
        self.gap.before()
        self.assertEqual((self.look()["raised"], self.lin.did), ([], ["pause"]))
        self.k.lin = None
        self.gap.before()
        self.assertEqual(self.look()["raised"], [])

    def test_a_cover_that_changed_meanwhile_starts_its_own(self):
        for kc in (None, types.SimpleNamespace(armed=False, lineage=self.lin), types.SimpleNamespace(armed=True, lineage=Lin())):
            self.lin.armed, self.lin.did, self.k.kc = True, [], kc
            self.gap.before()
            self.assertEqual((self.look()["raised"], self.lin.did, self.gap.paused), ([], ["pause"], False))

    def test_a_pause_that_fails_is_counted(self):
        self.lin.pause = mock.Mock(side_effect=OSError("no"))
        with mock.patch.object(vitals, "swallowed") as told:
            self.gap.before()
        told.assert_called_once()
        self.assertFalse(self.gap.paused)

    def test_the_windows_are_closed(self):
        self.assertEqual((self.look()["windows"], self.log), ([], [(gapcheck.STAMP, gapcheck.RESTART_EVERY_S)]))
        self.log.clear()
        self.k.unlocked_until = self.k.mod_unlocked_until = gapcheck.time.time() + 60
        self.assertEqual(self.look()["windows"], ["protect", "modules"])
        self.assertEqual(self.log[:2], [(0.0, None, "lock"), "modules"])
        self.assertEqual((self.k.mod_unlocked_until, self.k.mod_window, self.k._mod_unlocked_by), (0.0, None, None))

    def test_who_has_an_object_of_arx(self):
        self.k.mg = types.SimpleNamespace(ids={(PROG, 7), (PROG, 8), (MAP, 9), (LINK, 10)})
        with mock.patch.object(gapcheck, "holders", lambda ids, arx: [ids, arx]):
            self.assertEqual(self.look()["holders"],
                             [{"prog": {7, 8}, "map": {9}, "link": {10}}, {500, os.getpid()}])

    def test_a_step_that_fails_does_not_take_the_others(self):
        self.gap.before()
        self.lin.reconcile = mock.Mock(side_effect=ValueError("no"))
        self.k.unlocked_until = gapcheck.time.time() + 60
        with mock.patch.object(vitals, "swallowed") as told:
            e = self.look()
        told.assert_called_once()
        self.assertEqual((e["raised"], e["windows"], e["holders"], e["restart"]), (None, ["protect"], [], True))

    def test_another_gap_during_the_check_is_checked_too(self):
        rounds = []

        def holders():
            rounds.append(1)
            if len(rounds) == 1:
                self.gap.after()                       # vuelve a pasar mientras se mira
            return []
        self.gap._holders = holders
        self.look()
        self.assertEqual(len(rounds), 2)
        self.look()
        self.assertEqual(len(rounds), 3)

    def test_a_gap_while_the_last_one_is_told_is_checked_too(self):
        def event(action, **kw):
            self.events.append(action)
            if len(self.events) == 1:
                self.gap.before()
                self.gap.after()
        self.k._event = event
        self.gap.before()
        self.gap.after()
        self.gap._thread.join(10)
        self.assertEqual((self.lin.did, len(self.events)), (["pause", "reconcile", "arm"] * 2, 2))
        self.assertEqual((self.lin.armed, self.gap.paused), (True, False))

    def test_a_gap_whose_telling_fails_is_checked_all_the_same(self):
        told = []

        def event(action, **kw):
            told.append(action)
            if len(told) == 1:
                self.gap.before()
                self.gap.after()
                raise OSError("no")
        self.k._event = event
        self.gap.before()
        self.gap.after()
        self.gap._thread.join(10)
        self.assertEqual((self.lin.did, len(told)), (["pause", "reconcile", "arm"] * 2, 2))
        self.assertEqual((self.lin.armed, self.gap.paused), (True, False))

    def test_credforge_is_armed_again_even_if_it_could_not_be_checked(self):
        self.lin.reconcile = mock.Mock(side_effect=OSError("no"))
        self.gap.before()
        self.assertIsNone(self.look()["raised"])
        self.assertEqual((self.lin.did, self.gap.paused), (["pause", "arm"], False))
        self.lin.arm = mock.Mock(side_effect=OSError("no"))
        self.gap.before()
        self.look()
        self.assertTrue(self.gap.paused, "sin armar, la vuelta siguiente lo intenta")

    def test_when_it_starts_again(self):
        self.freeze()
        self.assertFalse(self.gap.restart())
        self.assertTrue(self.look()["restart"])
        self.assertFalse(self.gap.restart(), "los eventos aún no se han entregado")
        self.clock += gapcheck.TELL_S
        self.k.runs.ok = False
        self.assertFalse(self.gap.restart(), "no contestan")
        self.k.runs.ok = True
        self.assertTrue(self.gap.restart())

    def test_when_it_does_not(self):
        self.freeze()
        self.turn = False                              # ya lo hizo hace menos de una hora
        self.assertFalse(self.look()["restart"])
        self.clock += gapcheck.TELL_S
        self.assertFalse(self.gap.restart())
        self.turn, self.gap.born, self.log = True, self.clock - gapcheck.UP_S + 1, []
        self.assertFalse(self.look()["restart"], "acaba de arrancar")
        self.assertEqual(self.log, [], "y no gasta su turno")


class InTheKeeper(unittest.TestCase):
    def test_a_turn_every_so_often(self):
        d = tempfile.mkdtemp(prefix="arx-gap-")
        self.addCleanup(shutil.rmtree, d, True)
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        with mock.patch.object(selfprotect.config, "run_dir", lambda: d):
            self.assertTrue(k._restart_turn("uno", 3600))
            self.assertFalse(k._restart_turn("uno", 3600))
            self.assertTrue(k._restart_turn("otro", 3600))
            os.utime(os.path.join(d, "uno"), (1, 1))
            self.assertTrue(k._restart_turn("uno", 3600))

    def test_the_check_goes_with_the_answers(self):
        k = selfprotect.Keeper({})
        self.assertIs(k.gap.keeper, k)
        self.assertEqual((k.runs.before, k.runs.after), (k.gap.before, k.gap.after))

    def test_the_loop_starts_again_when_it_is_time(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sg = types.SimpleNamespace(check=lambda: True)
        k.runs, k.to_say, k.restart_needed, k.why_code = ftguard.Runs(), [], False, None
        for again in (False, True):
            k.gap = types.SimpleNamespace(restart=lambda again=again: again)
            with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(k, "_nobody_to_ask", lambda: False):
                k.check_runs(now=True)
            self.assertEqual((k.restart_needed, "arranca de nuevo" in out.getvalue()), (again, again))

    def test_what_was_followed_while_a_switch_was_off_is_not_continuous(self):
        for reused, off, want in ((True, True, False), (True, False, True), (False, True, True)):
            lin = types.SimpleNamespace(reused=reused, continuous=True, why={}, loaded={"trk_exec"}, seeded=0)
            k = mock.MagicMock()
            k.retry = {"lineage": mock.MagicMock()}
            k.lin, k.fg, k.kept = None, types.SimpleNamespace(found_off=off), None
            with mock.patch.object(kshield, "Lineage", lambda store=None: lin), \
                    mock.patch.object(kshield, "PinStore", lambda *a, **k: None), \
                    mock.patch.object(selfprotect.os.path, "exists", lambda p: True), \
                    mock.patch.object(selfprotect.os, "geteuid", lambda: 0), contextlib.redirect_stdout(io.StringIO()):
                selfprotect.Keeper._sync_lineage_locked(k)
            self.assertIs(k.lin, lin)
            self.assertIs(lin.continuous, want, (reused, off))


class Off(unittest.TestCase):
    def test_a_switch_found_off_at_the_start(self):
        for probes, want in ((("1", None), False), (("0", None), True), ((None, "missing"), False), ((None, "denied"), True)):
            g = ftguard.Guard()
            with mock.patch.object(bpflsm, "available", lambda: (True, None)), \
                    mock.patch.object(procsys, "probe", lambda key: probes), mock.patch.object(g, "_look", lambda *a: None):
                g.start()
            self.assertIs(g.found_off, want, probes)
        g = ftguard.Guard()
        with mock.patch.object(bpflsm, "available", lambda: (True, None)), mock.patch.object(g, "_look", lambda *a: None), \
                mock.patch.object(procsys, "probe", lambda key: ("0" if key == ftguard.FTRACE_KEY else "1", None)):
            g.start()
        self.assertTrue(g.found_off, "uno de los dos")

    def test_before_setting_them_again_and_after_it_answers(self):
        did, answers = [], [False, False, True, True]
        r = ftguard.Runs(lambda: did.append("before"), lambda: did.append("after"))
        with mock.patch.object(ftguard, "switch_on", lambda *a: did.append("on")), \
                mock.patch.object(ftguard.time, "sleep", lambda s: None):
            for _ in range(2):
                r.look(lambda: answers.pop(0) if answers else True, now=True)
        self.assertEqual((did[0], did[-1], did.count("after")), ("before", "after", 1))
        self.assertLess(did.index("before"), did.index("on"))

    def test_credforge_starts_again_on_what_a_paused_one_left(self):
        for reused in (False, True):
            did = []
            lin = types.SimpleNamespace(armed_ns=lambda: 0, reused=reused, continuous=False, arm=lambda: did.append("arm"),
                                        disarm=lambda: did.append("disarm"))
            kc = mock.MagicMock()
            kc.lineage, kc.armed, kc.loaded, kc.why = lin, False, {"credexec", "trk_exec", "setuid"}, {}
            kguard.KernelCover._arm_credforge(kc)
            self.assertEqual([x for x in did if x in ("arm", "disarm")], ["disarm", "arm"] if reused else ["arm"])


class InTheGuardian(unittest.TestCase):
    def setUp(self):
        for obj, name, value in ((gapcheck, "_noted", [None]), (gapcheck, "_whole", set())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_next_sweep_is_whole_once(self):
        self.assertFalse(gapcheck.noted([{"kind": "kernel_switch", "item": "kernel.sysrq"}, {"kind": "x", "item": "runs"}]))
        self.assertFalse(gapcheck.take("files"))
        self.assertTrue(gapcheck.noted([{"kind": "kernel_switch", "item": "runs"}]))
        self.assertEqual([gapcheck.take(w) for w in ("files", "files", "suid", "suid", "otra")],
                         [True, False, True, False, False])
        self.assertTrue(gapcheck.noted([]))
        gapcheck._noted[0] -= gapcheck.HOLD_S
        self.assertFalse(gapcheck.noted([]))

    def test_nothing_new_is_learned_meanwhile(self):
        f = {"kind": "new_thing", "item": "a", "sev": "info", "ok": True}
        with mock.patch.object(guard.baseline, "in_maturation", side_effect=AssertionError("no se mira")):
            gapcheck._noted[0] = gapcheck.time.monotonic()
            self.assertEqual(guard._maturation_step([f], {"meta": {"sealed": True}}), [f])

    def test_the_sweep_that_follows(self):
        now = gapcheck.time.monotonic()
        with mock.patch.object(guard, "_needs_full", lambda woken, last: False):
            self.assertEqual(guard._scope([], now, now), (False, False))
            gapcheck.noted([{"kind": "kernel_switch", "item": "runs"}])
            self.assertEqual([guard._scope([], now, now) for _ in range(2)], [(True, True), (False, False)])
        with mock.patch.object(guard, "_needs_full", lambda woken, last: True):
            self.assertEqual(guard._scope([], now, now), (True, False))
            self.assertEqual(guard._scope([], now, now - guard.SUID_EVERY_S), (True, True))

    def finding(self, **e):
        with mock.patch.object(baseline, "load", lambda: {"sets": {"root_unexplained": {"/usr/bin/aceptado": {}}}}), \
                mock.patch.object(kshield, "_journal_elevation", lambda pid: pid == 3):
            f, = ftguard.findings([{"what": "checked", "at": 7200.0, "windows": [], "holders": [], "raised": [], **e}])
        self.assertEqual((f["kind"], f["item"]), ("kernel_switch", "runs"))
        return f

    def test_what_is_told(self):
        f = self.finding()
        self.assertEqual(f["sev"], "info")
        self.assertIn("nada más cambió", f["detail"])
        f = self.finding(windows=["protect"], restart=True)
        self.assertEqual((f["sev"], f["target"]["restart"]), ("info", True))
        self.assertIn("se cerró la ventana", f["detail"])
        f = self.finding(holders=[{"pid": 9, "exe": "/tmp/h"}])
        self.assertEqual(f["sev"], "crit")
        self.assertIn("/tmp/h (pid 9)", f["detail"])
        self.assertIn("recover", f["why"])
        f = self.finding(holders=None)
        self.assertEqual(f["sev"], "info")
        self.assertIn("no pudo terminar", f["detail"])
        self.assertNotEqual(self.finding()["fp_key"], self.finding(holders=[{"pid": 9}])["fp_key"])
        self.assertEqual(self.finding()["fp_key"], self.finding(at=7300.0)["fp_key"])

    def test_who_became_root(self):
        raised = [{"pid": 2, "exe": "/usr/bin/aceptado"}, {"pid": 3, "exe": "/usr/bin/pkexec"}]
        self.assertEqual(self.finding(raised=raised)["sev"], "info")
        f = self.finding(raised=[*raised, {"pid": 4, "exe": "/tmp/x"}])
        self.assertEqual((f["sev"], f["target"]["raised"]), ("crit", [{"pid": 4, "exe": "/tmp/x"}]))
        many = [{"pid": 100 + i, "exe": f"/tmp/{i}"} for i in range(gapcheck.LISTED + 3)]
        f = self.finding(raised=many)
        self.assertEqual(len(f["target"]["raised"]), gapcheck.LISTED)
        self.assertIn(" +3", f["detail"])


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · contención: una decisión a la vista de las demás, terminar y congelar hasta que no queda nadie, y las
intenciones cuando no hay sitio en ningún fichero.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import born, procsig  # noqa: E402
from arx.modules.response import (accounts_lock, actuators, confinement, decide, ending, freezer, identity,  # noqa: E402
                                  intents, policy, tier1)
import _fakecgroup  # noqa: E402

LINUX = sys.platform == "linux"


class Own(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        dirs = {k: os.path.join(self.d, v) for k, v in
                (("ARX_STATE_DIR", "state"), ("ARX_CONFIG_DIR", "cfg"), ("ARX_RUN_DIR", "run"))}
        for d in dirs.values():
            os.makedirs(d, mode=0o700)
        self.patch(mock.patch.dict(os.environ, dirs))

    def patch(self, p):
        got = p.start()
        self.addCleanup(p.stop)
        return got


class OneDecisionAtATime(Own):
    """Lo que se está haciendo lleva su marca mientras el cerrojo está suelto."""

    def setUp(self):
        super().setUp()
        self.f = {"kind": "unexpected_exec", "sev": "crit", "detail": "algo", "harm": ["miner"],
                  "target": {"pid": 4242, "start": 900, "exe": "/usr/bin/nuevo"}}
        self.fp = policy.fingerprint(self.f)
        self.patch(mock.patch.object(policy, "classify", lambda f, **k: {
            "tier": 1, "action": "contener", "reversible": True}))
        self.patch(mock.patch.object(policy, "protected_reason", lambda f, cfg: None))
        self.patch(mock.patch.object(actuators, "stopped_unheld", lambda f: False))

    def test_a_second_decision_sees_the_first_and_does_not_repeat_it(self):
        inside, go, calls, got = threading.Event(), threading.Event(), [], []

        def act(finding, cfg):
            calls.append(threading.get_ident())
            inside.set()
            go.wait(20)
            return "hecho", None
        self.patch(mock.patch.object(tier1, "_execute_tier1", act))
        self.patch(mock.patch.object(decide, "ACT_WAIT_S", 0.05))
        first = threading.Thread(target=lambda: got.append(decide.handle(dict(self.f), enforce=True)))
        first.start()
        self.assertTrue(inside.wait(20))
        second = decide.handle(dict(self.f), enforce=True)   # la espera de la franja vence: la marca lo dice
        go.set()
        first.join(20)
        self.assertEqual(len(calls), 1)
        self.assertEqual(second["under_way"], os.getpid())
        self.assertFalse(second["new"])
        self.assertTrue(got[0]["new"])
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))

    def test_the_mark_is_there_while_acting_and_gone_when_the_result_is_written(self):
        seen = []
        self.patch(mock.patch.object(tier1, "_execute_tier1", lambda f, c: (
            seen.append((os.readlink(decide._doing_path(self.fp)), config.holds("state"))), ("hecho", None))[1]))
        out = decide.handle(dict(self.f), enforce=True)
        self.assertEqual(seen, [(decide._doing_mine(), False)])
        self.assertLess(len(seen[0][0]), 60)   # cabe en su inodo: no pide sitio
        self.assertNotIn("under_way", out)
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))

    def test_the_mark_goes_away_when_the_action_raises(self):
        self.patch(mock.patch.object(tier1, "_execute_tier1", mock.Mock(side_effect=RuntimeError)))
        with self.assertRaises(RuntimeError):
            decide.handle(dict(self.f), enforce=True)
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))
        self.assertEqual(decide._doing, {})

    def mark(self, pid, birth="", boot=""):
        path = decide._doing_path(self.fp)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(f"{pid}:{birth}:{boot}", path)

    def test_a_mark_whose_owner_no_longer_exists_does_not_count(self):
        p = subprocess.Popen([sys.executable, "-c", ""])
        p.wait()
        self.mark(p.pid)
        self.assertIsNone(decide._doing_by(self.fp))
        self.mark_replaced()

    def mark_replaced(self):
        self.assertTrue(decide._doing_set(self.fp))
        self.assertEqual(os.readlink(decide._doing_path(self.fp)), decide._doing_mine())
        decide._doing_clear(self.fp)
        self.assertFalse(os.path.lexists(decide._doing_path(self.fp)))

    def test_a_mark_from_another_boot_does_not_count(self):
        self.mark(os.getppid(), boot="otro-arranque")
        self.assertIsNone(decide._doing_by(self.fp))

    def other(self, state, applied):
        self.mark(777777, birth=5)
        self.patch(mock.patch.object(intents.procsig, "birth_of", lambda pid: 5 if pid == 777777 else None))
        self.patch(mock.patch.object(config, "_proc_state", lambda pid: {"state": state, "comm": "arx", "start": "5"}))
        self.patch(mock.patch.object(intents, "_load_intents", lambda: [{"fp": self.fp, "intent_pid": 777777}]))
        self.patch(mock.patch.object(intents, "_intent_applied", lambda b, view=None: (applied, {})))
        return decide._doing_by(self.fp)

    def test_another_process_at_work_counts(self):
        self.assertEqual(self.other("S", None), 777777)

    def test_a_stopped_one_does_not_count_unless_what_it_did_is_in_place(self):
        self.assertIsNone(self.other("T", False))

    def test_a_stopped_one_counts_when_what_it_did_is_in_place(self):
        self.assertEqual(self.other("T", True), 777777)

    def test_clearing_leaves_the_mark_of_another(self):
        decide._doing_set(self.fp)
        os.unlink(decide._doing_path(self.fp))
        self.mark(777777)
        decide._doing_clear(self.fp)
        self.assertTrue(os.path.lexists(decide._doing_path(self.fp)))


class Tree(Own):
    """Un árbol de cgroups y una tabla de procesos de mentira."""

    def setUp(self):
        super().setUp()
        self.cg = os.path.join(self.d, "cg")
        os.makedirs(self.cg)
        self.where: dict = {}    # pid → cgroup
        self.parents: dict = {}  # pid → padre
        self.signals: list = []
        self.sets: list = []
        self.kill_known = True
        from arx.modules import response
        self.patch(mock.patch.object(response, "CGROUP_FS", self.cg))
        for mod in (freezer, ending):
            self.patch(mock.patch.object(mod, "kernel_set", self.kernel_set))
        self.patch(mock.patch.object(confinement, "_cgroup_of", lambda p: self.where.get(p, "")))
        self.patch(mock.patch.object(actuators, "_spared", lambda p: p in (1, os.getpid())))
        self.patch(mock.patch.object(actuators, "_is_own_process", lambda p: p == os.getpid()))
        self.patch(mock.patch.object(policy, "protected_daemon", lambda f, p: p == 777))
        self.patch(mock.patch.object(identity, "_tree", self.tree))
        self.patch(mock.patch.object(procsig, "acquire", self.acquire))
        self.patch(mock.patch.object(ending, "PAUSE_S", 0))

    def put(self, path, *pids):
        os.makedirs(os.path.join(self.cg, path), exist_ok=True)
        for p in pids:
            self.where[p] = path
        self.sync()

    def sync(self):
        for d, _dirs, _files in os.walk(self.cg):
            rel = os.path.relpath(d, self.cg)
            with open(os.path.join(d, "cgroup.procs"), "w") as f:
                f.write("".join(f"{p}\n" for p, c in self.where.items() if c == rel))

    def kernel_set(self, path, value):
        name = os.path.basename(path)
        if name == "cgroup.kill" and not self.kill_known:
            raise FileNotFoundError(2, "No such file or directory", path)
        rel = os.path.relpath(os.path.dirname(path), self.cg)
        self.sets.append((name, rel, value))
        if name == "cgroup.kill":
            self.gone([p for p, c in self.where.items() if c == rel or c.startswith(rel + "/")])
        elif name != "cgroup.procs":
            _fakecgroup.kernel_set(path, value)

    def gone(self, pids):
        for p in list(pids):
            self.where.pop(p, None)
            self.parents.pop(p, None)
        self.sync()

    def tree(self, roots, births=None):
        if births is not None:
            births.update({p: 100 + p for p in self.parents})
        seen = set(roots)
        while more := {p for p, up in self.parents.items() if up in seen and p not in seen}:
            seen |= more
        return seen

    def acquire(self, pid, exe=None, birth=None):
        if pid not in self.parents:
            return None
        t = self

        class P:
            fd = 5
            mode = "pidfd"
            reason = ""

            def send(self, sig):
                if pid not in t.parents:
                    return False
                t.signals.append((pid, int(sig)))
                t.on_signal(pid, sig)
                if sig == signal.SIGKILL:
                    t.gone([pid])
                return True

            def close(self):
                pass
        return P()

    def on_signal(self, pid, sig):
        pass


class UntilNobodyIsLeft(Tree):
    """Terminar es terminar también lo que nace mientras se termina."""

    def test_what_is_born_between_passes_is_ended_too(self):
        self.parents = {10: 1}
        self.put("a.service", 10, 99)
        late = iter((11, 12, 13))

        def born_late(pid, sig):
            if sig == signal.SIGSTOP and (n := next(late, None)):
                self.parents[n] = pid
        self.on_signal = born_late
        self.assertEqual(ending.end({10: {"birth": 110}}), [10, 11, 12, 13])
        stops = [p for p, s in self.signals if s == signal.SIGSTOP]
        self.assertEqual(stops, [10, 11, 12, 13])
        self.assertEqual([s for _p, s in self.signals], [signal.SIGSTOP] * 4 + [signal.SIGKILL] * 4)
        self.assertEqual(self.sets, [])                  # el cgroup es compartido: no se termina entero

    def test_a_cgroup_that_is_wholly_theirs_is_ended_by_the_kernel(self):
        self.parents = {10: 1, 11: 10}
        self.put("a.service", 10)
        self.put("a.service/sub", 11)
        self.assertEqual(ending.end({10: {"birth": 110}}), [10, 11])
        self.assertIn(("cgroup.kill", "a.service", 1), self.sets)
        self.assertNotIn(signal.SIGKILL, [s for _p, s in self.signals])

    def test_without_cgroup_kill_each_one_gets_its_signal(self):
        self.kill_known = False
        self.parents = {10: 1, 11: 10}
        self.put("a.service", 10, 11)
        self.assertEqual(ending.end({10: {"birth": 110}}), [10, 11])
        self.assertEqual(self.parents, {})

    def test_a_protected_daemon_and_arx_are_left_out(self):
        self.parents = {10: 1, 777: 10, os.getpid(): 10}
        self.put("a.service", 10, 777, os.getpid())
        self.assertEqual(ending.end({10: {"birth": 110}}), [10])
        self.assertEqual(set(self.parents), {777, os.getpid()})

    def test_the_parent_at_birth_counts_when_the_real_one_is_gone(self):
        self.parents = {10: 1, 12: 1}
        self.put("a.service", 10)
        self.patch(mock.patch.object(born, "_alive", {12: {"parent": 10}}))
        self.assertEqual(ending.end({10: {"birth": 110}}), [10, 12])

    def test_paths_that_are_not_a_cgroup_are_never_written(self):
        for path in ("", "/", "..", "a/../b", None, "a\nb"):
            self.assertFalse(ending.kill_cgroup(path), path)
        self.assertEqual(self.sets, [])

    def test_the_processes_of_an_account_are_looked_for_until_two_empty_passes(self):
        passes = iter(([{"pid": 10, "cmd": "sh", "birth": 1}], [{"pid": 11, "cmd": "sh", "birth": 2}], [],
                       [{"pid": 12, "cmd": "sh", "birth": 3}], [], []))
        hit = []
        self.patch(mock.patch.object(accounts_lock, "_account_processes", lambda uid: next(passes)))
        self.patch(mock.patch.object(accounts_lock, "_stop_and_kill", lambda who: hit.extend(who)))
        self.patch(mock.patch.object(accounts_lock.time, "sleep", lambda s: None))
        closed, alive = accounts_lock._close_sessions(4321)
        self.assertEqual(([p["pid"] for p in closed], alive, hit), ([10, 11, 12], [], [10, 11, 12]))

    def test_the_slice_of_an_account_is_ended_whole_only_if_it_is_all_its_own(self):
        slice_ = "user.slice/user-4321.slice"
        for stranger, killed in ((False, True), (True, False)):
            self.sets.clear()
            self.where.clear()
            self.put(slice_ + "/session-3.scope", 10, *([20] if stranger else []))
            passes = iter(([{"pid": 10, "cmd": "sh", "birth": 1}], [], []))
            with mock.patch.object(accounts_lock, "_account_processes", lambda uid: next(passes)), \
                    mock.patch.object(accounts_lock, "_of_account", lambda pid, uid: pid == 10), \
                    mock.patch.object(accounts_lock, "_stop_and_kill", lambda who: None), \
                    mock.patch.object(accounts_lock.time, "sleep", lambda s: None):
                accounts_lock._close_sessions(4321)
            self.assertEqual(("cgroup.kill", slice_, 1) in self.sets, killed)


class HeldWhole(Tree):
    """Retener: el cgroup que es entero de lo retenido queda quieto mientras se vacía, y se repasa."""
    AREA = "arxconfine.slice/arxhold.service"

    def setUp(self):
        super().setUp()
        self.xattrs: dict = {}
        self.moves: list = []
        os.makedirs(os.path.join(self.cg, self.AREA))
        from arx.modules import execwatch
        self.patch(mock.patch.object(freezer.os, "setxattr", lambda p, k, v: self.xattrs.__setitem__(p, v), create=True))
        self.patch(mock.patch.object(freezer.os, "removexattr", lambda p, k: self.xattrs.pop(p), create=True))
        self.patch(mock.patch.object(freezer.os, "getxattr", self.getxattr, create=True))
        self.patch(mock.patch.object(freezer.os, "stat", self.rooted(os.stat)))
        for name, value in (("_can_freeze", lambda: True), ("_hold_area", lambda: self.AREA),
                            ("_ours_frozen_path", lambda p: p.startswith(self.AREA + "/")),
                            ("_move_into", self.move_into)):
            self.patch(mock.patch.object(freezer, name, value))
        self.patch(mock.patch.object(confinement, "_in_container", lambda p: False))
        self.patch(mock.patch.object(execwatch, "freeze_family", lambda p: []))
        self.patch(mock.patch.object(procsig, "birth_of", lambda p: 100 + p if p in self.parents else None))
        self.patch(mock.patch.object(procsig, "send", lambda p, s, birth=None: self.signals.append((p, int(s))) or True))

    @staticmethod
    def rooted(real):
        def stat_(path, *a, **k):
            if str(path).endswith("cgroup.freeze"):
                return mock.Mock(st_uid=0)
            return real(path, *a, **k)
        return stat_

    def getxattr(self, p, k):
        if p not in self.xattrs:
            raise OSError(61, "No data available")
        return self.xattrs[p]

    def move_into(self, cell, pid, birth):
        if birth != 100 + pid:
            return None
        was, self.where[pid] = self.where.get(pid), cell
        self.sync()
        self.moves.append(pid)
        self.on_move(pid)
        return was

    def on_move(self, pid):
        pass

    def frozen(self, path):
        with open(os.path.join(self.cg, path, "cgroup.freeze")) as f:
            return f.read()

    def test_a_cgroup_all_theirs_is_still_while_it_is_emptied_and_runs_afterwards(self):
        self.parents = {10: 1, 11: 10}
        self.put("a.service", 10, 11)
        seen = []
        self.on_move = lambda pid: seen.append((self.frozen("a.service"), dict(self.xattrs)))
        revert = {"tool": "sigstop", "pids": [10], "births": {"10": 110}}
        self.assertTrue(freezer._freeze_held(revert))
        self.assertEqual((self.moves, revert["pids"], revert["births"]), ([10, 11], [10, 11], {"10": 110, "11": 111}))
        self.assertEqual(seen, [("1", {os.path.join(self.cg, "a.service"): b"2"})] * 2)
        self.assertEqual((self.frozen("a.service"), self.xattrs), ("0", {}))

    def test_a_shared_cgroup_is_not_touched_and_newcomers_are_still_found(self):
        self.parents = {10: 1}
        self.put("a.service", 10, 50)
        late = iter((11, 12))

        def more(pid):
            if (n := next(late, None)):
                self.parents[n] = pid
                self.where[n] = "a.service"
        self.on_move = more
        self.assertTrue(freezer._freeze_held({"tool": "sigstop", "pids": [10], "births": {"10": 110}}))
        self.assertEqual(self.moves, [10, 11, 12])
        self.assertNotIn("cgroup.freeze", os.listdir(os.path.join(self.cg, "a.service")))
        self.assertEqual(self.where[50], "a.service")

    def test_what_was_left_still_by_a_hold_that_never_finished_runs_again(self):
        self.put("a.service", 10)
        self.put("user.slice/user-1000.slice/session-3.scope", 20)
        ours, theirs = os.path.join(self.cg, "a.service"), os.path.join(self.cg, "user.slice/user-1000.slice/session-3.scope")
        self.xattrs = {ours: freezer._MOVING, theirs: b"1"}   # la segunda, de una cuenta contenida: no es suya
        self.assertEqual(freezer.sweep_moving(), [{"what": "cgroup", "unit": "a.service"}])
        self.assertEqual((self.frozen("a.service"), self.xattrs), ("0", {theirs: b"1"}))


@unittest.skipUnless(LINUX and hasattr(os, "geteuid") and os.geteuid() == 0, "necesita root en Linux")
class ForReal(unittest.TestCase):
    """En una máquina, como root: un programa que se relanza sin parar, en un cgroup suyo y en uno compartido."""
    CODE = ("import os, time\nwhile True:\n    p = os.fork()\n    if p:\n        time.sleep(0.02)\n        os._exit(0)\n"
            "    time.sleep(0.01)\n")

    def one(self, shared):
        base = f"/sys/fs/cgroup/arxprueba-{os.getpid()}-{int(shared)}"
        os.mkdir(base)
        self.addCleanup(os.rmdir, base)

        def enter():
            with open(f"{base}/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
        other = subprocess.Popen(["sleep", "60"], preexec_fn=enter) if shared else None
        p = subprocess.Popen([sys.executable, "-c", self.CODE], preexec_fn=enter, start_new_session=True)

        def inside():
            with open(f"{base}/cgroup.procs") as f:
                return [int(x) for x in f.read().split() if other is None or int(x) != other.pid]
        time.sleep(1)
        for _ in range(200):   # el de ahora, que cambia cada 20 ms: se parte del que esté vivo hasta que no hay ninguno
            pids = inside()
            if not pids:
                break
            if (now := {x: {"birth": b} for x in pids if (b := procsig.birth_of(x))}):
                ending.end(now)
            time.sleep(0.005)
        p.wait(10)
        time.sleep(0.5)
        left = inside()
        if other:
            self.assertIsNone(other.poll())
            other.kill()
            other.wait()
        for x in left:
            os.kill(x, signal.SIGKILL)
        time.sleep(0.2)
        return left

    def test_in_a_cgroup_of_its_own_nobody_is_left(self):
        self.assertEqual(self.one(False), [])

    def test_in_a_shared_cgroup_nobody_is_left_and_the_other_goes_on(self):
        self.assertEqual(self.one(True), [])

    def test_the_processes_of_an_account_that_start_again_all_the_time_end(self):
        uid = 61234
        subprocess.Popen([sys.executable, "-c", self.CODE], user=uid, group=uid, extra_groups=[], start_new_session=True)
        time.sleep(0.5)
        closed, alive = accounts_lock._close_sessions(uid)
        self.assertTrue(closed)
        self.assertEqual(alive, [])
        time.sleep(0.5)
        self.assertEqual(accounts_lock._account_processes(uid), [])


if __name__ == "__main__":
    unittest.main()

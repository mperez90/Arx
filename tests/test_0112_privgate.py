"""0.1.2 · Lo que da poderes, comparado antes de que corra: el hilo aparte del gate, su plazo y el cupo de cada cuenta; y en
el guardián, el mismo cupo y lo que se saca de la caché."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import inspect  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import kinds  # noqa: E402
from arx.modules import doctor, gate, privcontent as pc, privgate, privwatch, statsig  # noqa: E402
import test_0112_privcontent as base  # noqa: E402

MB = 1 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Case(base.Base):
    def setUp(self):
        super().setUp()
        self.said, self.rows, self.now = [], [], 1000.0
        self.budget = pc.Budget(rate=1000, burst=10000)
        self.c = privgate.Checker(lambda efd, ok: self.said.append((efd, ok)), self.rows.append, self.budget)
        for obj, name, new in ((self.c, "_alive", lambda: True), (privgate.time, "monotonic", lambda: self.now)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.addCleanup(self.c.close)

    def ask(self, path, account=1000, good=None, uid=None):
        """Un exec de `path`; `good`: el resumen comprobado (None: el que tiene)."""
        fd = os.open(path, os.O_RDONLY)
        st = os.fstat(fd)
        with open(path, "rb") as f:
            want = good or sha(f.read())
        self.c.submit(fd, 4242, account if uid is None else uid, account, (path, statsig.stamp(st), want), st)
        return fd

    def answers(self):
        got, self.said[:] = list(self.said), []
        return got


class Compare(Case):
    def test_everyone_waiting_shares_the_next_reading(self):
        path = self.program()
        fds = [self.ask(path, a) for a in (1000, 1001, 0)]
        self.assertEqual(self.answers(), [])
        with mock.patch.object(pc, "digest", wraps=pc.digest) as reads:
            self.assertTrue(self.c._turn(0))
        self.assertEqual((self.answers(), reads.call_count), ([(fd, True) for fd in fds], 1))
        for fd in fds:                       # se sueltan al contestar, no antes
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertFalse(self.c._turn(0))
        self.assertEqual(self.rows, [])

    def test_what_arrives_while_reading_waits_for_the_next_one(self):
        path, late = self.program(), []

        def digest(fd, **k):
            if not late:
                late.append(self.ask(path))
            return {"sha256": sha(b"A" * 5000)}
        first = self.ask(path)
        with mock.patch.object(pc, "digest", digest):
            self.c._turn(0)
            self.assertEqual(self.answers(), [(first, True)])
            self.c._turn(0)
        self.assertEqual(self.answers(), [(late[0], True)])

    def test_another_content_runs_for_nobody(self):
        path = self.program()
        fds = [self.ask(path, a, good="0" * 64) for a in (1000, 0)]
        self.c._turn(0)
        self.assertEqual(self.answers(), [(fd, False) for fd in fds])
        row, = self.rows
        self.assertEqual({k: row[k] for k in ("action", "path", "pid", "uid", "sha256", "expected", "clean", "denied")},
                         {"action": "content_changed", "path": path, "pid": 4242, "uid": 1000, "sha256": sha(b"A" * 5000),
                          "expected": "0" * 64, "clean": False, "denied": 2})
        self.assertEqual(self.c.status()["denied"], 2)

    def test_once_out_of_the_cache_it_runs(self):
        path, now = self.program(), [b"other"]
        self.evict = lambda fd, size: now.__setitem__(0, b"good")
        with mock.patch.object(pc, "digest", lambda fd, **k: {"sha256": sha(now[0])}):
            fd = self.ask(path, good=sha(b"good"))
            self.c._turn(0)
        self.assertEqual(self.answers(), [(fd, True)])
        self.assertEqual([(r["action"], r["clean"], r["denied"], r["sha256"]) for r in self.rows],
                         [("content_changed", True, 0, sha(b"other"))])

    def test_another_version_is_for_the_guardian(self):
        path = self.program()
        fd = self.ask(path, good="0" * 64)
        os.utime(path, ns=(1, 1))
        with mock.patch.object(pc, "digest") as reads:
            self.c._turn(0)
        reads.assert_not_called()
        self.assertEqual((self.answers(), self.rows), ([(fd, True)], []))

    def test_a_failure_answers_and_goes_on(self):
        path = self.program()
        fd = self.ask(path)
        with mock.patch.object(pc, "compare", side_effect=ValueError), self.assertRaises(ValueError):
            self.c._turn(0)
        self.assertEqual(self.answers(), [(fd, True)])
        self.assertIsNone(self.c.current)
        self.ask(path)
        self.assertTrue(self.c._turn(0))


class Deadline(Case):
    def test_the_server_did_not_get_there(self):
        path = self.program()
        fd = self.ask(path)
        self.now += privgate.DEADLINE_S * 0.9
        self.assertEqual((self.c.overdue(), self.answers()), (0, []))
        self.now += privgate.DEADLINE_S * 0.2
        self.assertEqual((self.c.overdue(), self.answers()), (1, [(fd, True)]))
        self.assertEqual(self.c.jobs, {})
        self.assertEqual(self.c.status()["load"], 1)

    def test_during_a_long_reading(self):
        """Lo mira entre trozo y trozo: quien esperaba corre, y el resultado se dice igual."""
        path = self.program(data=b"A" * (3 * MB))
        fd = self.ask(path, good="0" * 64)
        real, seen = pc.digest, []

        def slow(f, tick=None, **k):
            def step():
                self.now += 0.4
                tick()
                seen.append(list(self.said))
            return real(f, tick=step, **k)
        with mock.patch.object(pc, "digest", slow):
            self.c._turn(0)
        self.assertEqual(seen[:3], [[], [], [(fd, True)]])
        self.assertEqual(self.answers(), [(fd, True)])
        self.assertEqual([(r["action"], r["denied"]) for r in self.rows], [("content_changed", 0)])

    def test_while_the_disk_is_read_what_is_another_content_does_not_run(self):
        """Ya se sabe que es otro y el disco va lento: al acabar el plazo, que no; y consta cuántas y de quién."""
        path = self.program()

        def slow(fd, size):
            self.now += privgate.DEADLINE_S
            self.c.overdue()
        self.evict = slow
        for good, clean, denied in (("0" * 64, False, 2), (sha(b"good"), True, 0)):
            now = [b"other", b"good" if clean else b"other"]
            with self.subTest(clean=clean), mock.patch.object(pc, "digest", lambda fd, **k: {"sha256": sha(now.pop(0))}):
                fds = [self.ask(path, a, good=good) for a in (1000, 0)]
                self.c._turn(0)
                self.assertEqual(self.answers(), [(fd, False) for fd in fds])
                row = self.rows.pop()
                self.assertEqual((row["clean"], row["denied"], row["pid"], row["uid"]), (clean, denied, 4242, 1000))
        self.assertEqual((self.c.status()["denied"], self.c.bad), (4, {}))
        self.assertNotIn("load", self.c.status())

    def test_nobody_runs_late_what_did_not_match_last_time(self):
        path = self.program()
        self.ask(path, good="0" * 64)
        self.c._turn(0)
        self.answers()
        for account in (0, 1000):
            fd = self.ask(path, account, good="0" * 64)
            self.now += privgate.DEADLINE_S
            self.c.overdue()
            self.assertEqual(self.answers(), [(fd, False)])
        self.assertNotIn("load", self.c.status())
        self.ask(path, 0)                             # ya casa
        self.c._turn(0)
        self.answers()
        fd = self.ask(path, 0)
        self.now += privgate.DEADLINE_S
        self.c.overdue()
        self.assertEqual(self.answers(), [(fd, True)])

    def test_without_a_thread_it_is_answered(self):
        path = self.program()
        with mock.patch.object(self.c, "_alive", return_value=False):
            fd = self.ask(path)
        self.assertEqual(self.answers(), [(fd, True)])
        self.assertFalse(self.c._turn(0))
        self.assertEqual(self.c.jobs, {})

    def test_too_many_waiting(self):
        path = self.program()
        with mock.patch.multiple(privgate, WAITING_MAX=5, WAITING_EACH=3):
            for _ in range(3):
                self.ask(path, 1000)
            fd = self.ask(path, 1000)
            self.assertEqual(self.answers(), [(fd, True)])
            self.ask(path, 1001)
            self.ask(path, 0)
            self.assertEqual(self.answers(), [])
            fd = self.ask(path, 0)
            self.assertEqual(self.answers(), [(fd, True)])

    def test_the_share_of_an_account_counts_what_is_being_read_and_root_has_none(self):
        path, late = self.program(), []
        with mock.patch.object(privgate, "WAITING_EACH", 3):
            fds = [self.ask(path, 1000) for _ in range(3)]

            def digest(fd, **k):
                if not late:
                    late.append(self.ask(path, 1000))
                    self.assertEqual(self.answers(), [(late[0], True)])
                return {"sha256": sha(b"A" * 5000)}
            with mock.patch.object(pc, "digest", digest):
                self.c._turn(0)
            self.assertEqual(self.answers(), [(fd, True) for fd in fds])
            for _ in range(5):
                self.ask(path, 0)
            self.assertEqual(self.answers(), [])

    def test_the_thread_sleeps_until_the_first_deadline_or_until_it_fits(self):
        path, waits = self.program(), []                  # 5000 bytes; el cupo, 10000 y 1000 por segundo
        with mock.patch.object(self.c.cond, "wait", waits.append):
            self.c._turn()                                 # sin nada que hacer, hasta que lo llamen
            self.budget.spend(1000, 5300, self.now)
            self.ask(path)
            self.c._turn()                                 # le cabe a los 0,3 s
            self.budget.spend(1000, 10000, self.now)
            self.now += 0.25
            self.budget.spend(1000, 10000, self.now)
            self.c._turn()                                 # no le cabe antes de su plazo
        self.assertEqual([w if w is None else round(w, 3) for w in waits], [None, 0.3, 0.75])


class Quota(Case):
    def test_it_waits_until_it_fits(self):
        path = self.program()                          # 5000 bytes; el cupo, 10000 y 1000 por segundo
        for _ in range(2):
            self.ask(path)
            self.assertTrue(self.c._turn(0))
        self.answers()
        self.ask(path)
        self.assertFalse(self.c._turn(0))
        self.assertEqual(self.answers(), [])
        self.assertAlmostEqual(self.c._wait(next(iter(self.c.jobs.values())), self.now), 5.0)
        other = self.program("other", data=b"o" * 100)
        self.ask(other, 1001)                          # a otra cuenta no la retrasa
        self.assertTrue(self.c._turn(0))
        self.assertEqual(len(self.answers()), 1)

    def test_at_the_deadline_only_that_account_is_denied(self):
        path = self.program()
        self.budget.spend(1000, 10000, self.now)
        spent = self.ask(path, 1000)
        self.now += privgate.DEADLINE_S * 0.5
        ok = self.ask(path, 1001)
        self.now += privgate.DEADLINE_S * 0.5
        self.assertEqual(self.c.overdue(), 1)
        self.assertEqual(self.answers(), [(spent, False)])
        self.assertTrue(self.c._turn(0))
        self.assertEqual(self.answers(), [(ok, True)])
        self.assertEqual((self.c.status()["quota"], self.c.status().get("load")), (1, None))

    def test_one_that_shares_its_file_goes_with_it(self):
        path = self.program()
        self.budget.spend(1000, 10000, self.now)
        fds = [self.ask(path, a) for a in (1000, 1001)]
        self.c._turn(0)
        self.assertEqual(self.answers(), [(fd, True) for fd in fds])
        self.assertAlmostEqual(self.budget.wait(1001, 10000, self.now), 5.0)      # lo pagó quien tenía

    def test_root_has_none(self):
        path = self.program(data=b"A" * 50000)
        for _ in range(5):
            fd = self.ask(path, 0)
            self.assertTrue(self.c._turn(0))
            self.assertEqual(self.answers(), [(fd, True)])
        self.assertEqual(self.budget.left, {})
        self.ask(path, 1000)                           # lo que comparte con root no lo paga nadie
        self.ask(path, 0)
        self.c._turn(0)
        self.assertEqual(self.budget.left, {})


class Told(Case):
    def test_how_many_and_whose_together(self):
        path = self.program()
        for accounts in ((1000, 1000, 1001), (1002,)):
            for a in accounts:
                self.ask(path, a)
            self.now += privgate.DEADLINE_S
            self.c.overdue()
            self.c.flush()
        self.assertEqual([(r["action"], r["why"], r["accounts"]) for r in self.rows],
                         [("content_unchecked", "load", [[1000, 2], [1001, 1]])])
        self.now += privgate.TELL_S
        self.assertTrue(self.c.flush())
        self.assertFalse(self.c.flush())
        self.assertEqual(self.rows[1]["accounts"], [[1002, 1]])
        st = self.c.status()
        self.assertEqual((st["load_episodes"], st["load_recent"], st["load"], st["load_accounts"][0]), (2, 4, 4, (1000, 2)))
        with mock.patch.object(privgate.time, "time", return_value=time.time() + privgate.EPISODES_S + 1):
            st = self.c.status()
            self.assertEqual((st["load_episodes"], st["load_accounts"]), (0, []))

    def test_what_the_guardian_says(self):
        with mock.patch.object(gate, "_account_name", lambda uid: {1000: "ana", 1001: "ci"}.get(uid, "?")):
            load, quota, clean, denied = gate.findings([
                {"at": 1, "action": "content_unchecked", "why": "load", "accounts": [[1000, 2], [1001, 1]]},
                {"at": 1, "action": "content_unchecked", "why": "quota", "accounts": [[1001, 7]]},
                {"at": 1, "action": "content_changed", "path": "/usr/bin/su", "uid": 1000, "clean": True, "denied": 0},
                {"at": 1, "action": "content_changed", "path": "/usr/bin/sudo", "uid": 1000, "clean": False, "denied": 1}])
        self.assertEqual([(f["kind"], f["sev"]) for f in (load, quota, clean, denied)],
                         [("privileged_unchecked", "med")] * 2 + [("system_binary_modified", "crit")] * 2)
        self.assertIn("3 ejecuciones", load["detail"])
        self.assertIn("ana (2), ci (1)", load["detail"])
        self.assertIn("ci (7)", quota["detail"])
        self.assertIn("sacó de la memoria", clean["detail"])
        self.assertNotIn("denied", clean["target"])
        self.assertIn("root incluida", denied["detail"])
        self.assertTrue(denied["target"]["denied"])
        self.assertTrue(kinds.known("privileged_unchecked"))

    def test_the_doctor_says_it_when_it_repeats(self):
        for content, status, words in (
                (None, doctor.OK, ()), ({"load_episodes": 1, "load_recent": 3}, doctor.OK, ()),
                ({"load_episodes": 3, "load_recent": 12, "load_accounts": [[1000, 9], [0, 3]]}, doctor.WARN,
                 ("12", "3", "ana (9)", "root (3)")),
                ({"stuck": ["/usr/bin/su"]}, doctor.WARN, ("/usr/bin/su",))):
            with mock.patch.object(doctor.config, "read_json", return_value={"mode": "prevent", "content": content}), \
                    mock.patch.object(gate, "_account_name", lambda uid: {1000: "ana", 0: "root"}[uid]):
                got = doctor.check_privileged({})
            self.assertEqual(got["status"], status, content)
            for w in words:
                self.assertIn(w, got["detail"])
        for mode, content, early in (("prevent", {"checked": 1}, True), ("observe", {"checked": 1}, False), ("prevent", None, False)):
            with mock.patch.object(doctor.config, "read_json", return_value={"mode": mode, "content": content}):
                self.assertIs("antes" in doctor.check_privileged({})["detail"], early, (mode, content))
        self.assertIn("privileged", dict(doctor.CHECKS))

    def test_the_gate_looks_at_the_deadlines_and_counts(self):
        """El vigía del gate, por si el hilo está parado en una lectura; y el repaso de cada 2 s, lo que hay que decir."""
        g = types.SimpleNamespace(stop=mock.Mock(**{"wait.side_effect": [False, False, True]}), pending_since=0.0, rounds=None,
                                  privcheck=mock.Mock(**{"overdue.side_effect": [OSError(5, "x"), None]}))
        writer = mock.Mock()
        with mock.patch.object(gate, "_watch_stop"), mock.patch.object(gate, "_take_stop_signal"), \
                mock.patch.object(gate, "throttle_mark", lambda **k: None), mock.patch.object(gate, "_look_threads") as threads:
            gate._watchdog(g, writer)
        self.assertEqual((g.privcheck.overdue.call_count, writer.check.call_count, threads.call_count), (2, 2, 2))
        src = inspect.getsource(gate._run_service)
        self.assertLess(src.index('g.rounds.ask("privileged")'), src.index("g.privcheck.flush()"))


class Leaving(Case):
    def test_what_waits_runs_and_nothing_else_enters(self):
        path = self.program()
        self.budget.spend(1000, 10000, self.now)
        fds = [self.ask(path, 1000), self.ask(self.program("b", data=b"b"), 1001)]
        self.c.close()
        self.assertEqual(self.answers(), [(fd, True) for fd in fds])
        fd = self.ask(path, 1000)
        self.assertEqual(self.answers(), [(fd, True)])


class Thread(base.Base):
    def test_for_real(self):
        """Con su hilo: contesta, sigue con el siguiente y termina al soltar el gate."""
        done, said = threading.Event(), []
        c = privgate.Checker(lambda efd, ok: (said.append(ok), done.set()), lambda row: None)
        for data, good in ((b"A" * 5000, None), (b"B" * 5000, "0" * 64)):
            path = self.program(data=data)
            fd = os.open(path, os.O_RDONLY)
            st = os.fstat(fd)
            done.clear()
            c.submit(fd, 1, 1000, 1000, (path, statsig.stamp(st), good or sha(data)), st)
            self.assertTrue(done.wait(10))
        self.assertEqual(said, [True, False])
        c.close()
        c.thread.join(10)
        self.assertFalse(c.thread.is_alive())

    def test_a_failure_does_not_end_the_thread(self):
        done, said, real = threading.Event(), [], pc.compare
        c = privgate.Checker(lambda efd, ok: (said.append(ok), done.set()), lambda row: None)
        self.addCleanup(c.close)
        threads = []
        with mock.patch.object(pc, "compare", side_effect=ValueError) as compare, \
                mock.patch.object(threading, "excepthook", lambda args: None):
            for i, good in enumerate((None, "0" * 64)):
                if i:
                    compare.side_effect = real
                path = self.program(data=b"A" * 5000)
                fd = os.open(path, os.O_RDONLY)
                st = os.fstat(fd)
                done.clear()
                c.submit(fd, 1, 1000, 1000, (path, statsig.stamp(st), good or sha(b"A" * 5000)), st)
                self.assertTrue(done.wait(10))
                threads.append(c.thread)
        self.assertEqual(said, [True, False])
        self.assertIs(threads[0], threads[1])
        self.assertTrue(threads[0].is_alive())
        c.close()
        c.thread.join(10)
        self.assertFalse(c.thread.is_alive())


class Accounts(unittest.TestCase):
    def test_the_one_that_opened_the_session(self):
        for uid, login, want in ((1000, 1000, 1000), (100999, 1000, 1000), (998, None, 998), (1000, 0, 1000), (0, 1000, 0),
                                 (None, 1000, 1000), (None, None, None)):
            with mock.patch.object(privwatch, "_loginuid", return_value=login):
                self.assertEqual(pc.account_of(7, uid), want, (uid, login))

    def test_the_budget(self):
        b = pc.Budget(rate=100, burst=1000)
        self.assertEqual(b.wait(5, 1000, 0.0), 0.0)
        self.assertEqual(b.wait(5, 50000, 0.0), 0.0)          # más grande que el cupo: con el cupo entero
        b.spend(5, 900, 0.0)
        self.assertEqual((b.wait(5, 100, 0.0), b.wait(5, 300, 0.0), b.wait(5, 300, 2.0), b.wait(6, 1000, 0.0)),
                         (0.0, 2.0, 0.0, 0.0))
        b.spend(5, 5000, 0.0)                                  # no se debe: se queda a cero
        self.assertEqual((b.wait(5, 100, 0.0), b.wait(5, 1000, 1e9)), (1.0, 0.0))
        b.share([7, 8], 1000, 0.0)
        self.assertEqual((b.wait(7, 1000, 0.0), b.wait(8, 1000, 0.0)), (5.0, 5.0))
        for a in range(1, pc.BUDGET_MAX + 50):
            b.spend(a, 1, 1.0)
        self.assertEqual(len(b.left), pc.BUDGET_MAX)


class GuardianBudget(base.Base):
    def setUp(self):
        super().setUp()
        self.at, self.checked = 50.0, []
        for obj, name, new in ((pc, "_budget", pc.Budget(rate=1000, burst=10000)),
                               (pc, "_check", lambda job: self.checked.append((job["st"].st_ino, len(job["runs"])))),
                               (privwatch, "_name", lambda uid: {1000: "ana"}.get(uid))):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        t = mock.patch.object(pc, "time", mock.Mock(wraps=time, monotonic=lambda: self.at))
        t.start()
        self.addCleanup(t.stop)

    def run_it(self, ino, account=1000, owner=0, size=5000, n=1):
        st = mock.Mock(st_dev=1, st_ino=ino, st_uid=owner, st_size=size, st_mode=0o104755)
        for i in range(n):
            pc._submit(os.open(os.devnull, os.O_RDONLY), st, {"pid": i, "uid": account, "account": account})

    def drained(self):
        pc._drain()
        got, self.checked = self.checked, []
        return got

    def test_what_gives_root_waits_and_is_never_skipped(self):
        for _ in range(2):
            self.run_it(1)
            self.assertEqual(self.drained(), [(1, 1)])
        self.run_it(1)
        self.assertEqual(self.drained(), [])
        self.assertEqual((pc.status()["waiting"], pc.status()["delayed"]), (1, 1))
        self.at += 2
        self.run_it(1, n=2)                                   # las que llegan esperan con ella
        self.assertEqual(self.drained(), [])
        self.at += 3.1
        self.assertEqual(self.drained(), [(1, 3)])
        self.assertEqual((pc.status()["waiting"], privwatch.take()), (0, []))

    def test_another_account_or_root_brings_it_forward(self):
        for account in (1001, 0):
            pc._budget.spend(1000, 10000, self.at)
            self.run_it(1)
            self.assertEqual(self.drained(), [])
            self.run_it(1, account=account)
            self.assertEqual(self.drained(), [(1, 2)], account)

    def test_the_sweep_and_a_full_list_do_not_wait(self):
        pc._budget.spend(1000, 10000, self.at)
        pc._submit(os.open(os.devnull, os.O_RDONLY), mock.Mock(st_dev=1, st_ino=3, st_uid=0, st_size=5000), None)
        self.assertEqual(self.drained(), [(3, 0)])
        with mock.patch.object(pc, "RUNS_MAX", 4):
            self.run_it(4, n=3)
            self.assertEqual(self.drained(), [])
            self.run_it(4, n=1)
            self.assertEqual(self.drained(), [(4, 4)])

    def test_the_lists_have_an_end(self):
        """Las ejecuciones que esperan un mismo resumen y los ficheros que esperan su cupo: pasado el tope, no se guarda
        más, y el fichero se resume ya."""
        with mock.patch.object(pc, "RUNS_MAX", 4):
            self.run_it(1, n=6)
            self.assertEqual((self.drained(), pc.status()["dropped"]), ([(1, 4)], 2))
        pc._budget.spend(1000, 10000, self.at)
        with mock.patch.object(pc, "KNOWN_MAX", 2):
            for ino in (5, 6):
                self.run_it(ino)
                self.assertEqual(self.drained(), [])
            self.run_it(7)
            self.assertEqual((self.drained(), pc.status()["waiting"]), ([(7, 1)], 2))

    def test_what_gives_no_root_is_left_with_one_alert(self):
        pc._budget.spend(1000, 10000, self.at)
        for _ in range(3):
            self.run_it(9, owner=1000, n=2)
            self.assertEqual(self.drained(), [])
        self.assertEqual((pc.status()["skipped"], pc.status()["waiting"]), (6, 0))
        f, = privwatch.take()
        self.assertEqual((f["kind"], f["sev"], f["target"]["account"]), ("privileged_unchecked", "low", "ana"))
        self.at += pc.SKIPPED_TOLD_S
        self.run_it(9, owner=1000)
        self.assertEqual(self.drained(), [(9, 1)])             # ya le cabe

    def test_the_thread_wakes_up_for_it(self):
        pc._budget.spend(1000, 10000, self.at)
        self.run_it(1)
        self.drained()
        waits = []

        def wait(seconds=None):
            waits.append(seconds)
            self.at += seconds
        with mock.patch.object(pc._cond, "wait", wait), mock.patch.object(pc, "_drain", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            pc._loop()
        self.assertEqual([round(w, 3) for w in waits], [5.0])


class Lists(base.Base):
    def test_other_accounts_have_their_own(self):
        su = self.program("su")
        st = os.stat(su)

        def remember(uid, ino, applies=True):
            pc._remember(mock.Mock(st_dev=st.st_dev, st_ino=ino, st_uid=uid), "firma", "a" * 64, su, "seen", applies)
        remember(0, 1)
        for i in range(pc.KNOWN_MAX + 5):
            remember(1000, 100 + i)
            remember(0, 5000 + i, applies=False)
        self.assertEqual((list(pc._known), len(pc._theirs)), ([(st.st_dev, 1)], pc.OTHERS_KNOWN_MAX))
        self.assertIsNotNone(pc._checked(mock.Mock(st_dev=st.st_dev, st_ino=1)))
        self.assertIsNone(pc._known_path(mock.Mock(st_dev=st.st_dev, st_ino=5000 + pc.KNOWN_MAX)))


class OutOfTheCache(base.Base):
    """Lo cambiado en memoria se saca de ella, y el núcleo vuelve a leer el disco."""
    def setUp(self):
        super().setUp()
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        self.path = self.program(data=b"good" * 100)
        self.held = [7, 9]
        m = mock.patch.object(pc, "holders_of", lambda path: self.held)
        m.start()
        self.addCleanup(m.stop)

    def check(self, content, leaves=True, runs=()):
        """Una comprobación con `content` en la caché, que sale de ella (o no)."""
        now = [content]
        self.evict = lambda fd, size: bool(leaves and (now.__setitem__(0, b"good" * 100) or True))
        real = {a: getattr(hashlib, a) for a in ("sha256", "md5")}
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(pc, "digest", lambda f, algos=("sha256",), *a, **k: {
                x: real[x](now[0]).hexdigest() for x in algos}):
            return pc._check({"fd": fd, "st": os.fstat(fd), "runs": list(runs)})

    def test_the_known_one(self):
        self.pkg[self.path] = {base.md5(b"good" * 100)}
        self.assertEqual(self.check(b"good" * 100)["verdict"], "ok")
        got = self.check(b"bad")
        self.assertEqual((got["verdict"], got["clean"], got["sha256"], got["want"]),
                         ("memory", True, sha(b"bad"), sha(b"good" * 100)))
        f, = privwatch.take()
        self.assertIn("sacó de la memoria", f["detail"])
        self.assertTrue(f["target"]["cleaned"])
        self.assertEqual((pc.status()["cleaned"], pc.status()["stuck"]), (1, []))

    def test_one_that_does_not_leave_is_tried_again(self):
        self.pkg[self.path] = {base.md5(b"good" * 100)}
        self.check(b"good" * 100)
        self.assertEqual(pc.prime([self.path]), 0)
        self.assertFalse(self.check(b"bad", leaves=False)["clean"])
        f, = privwatch.take()
        self.assertIn("7, 9", f["detail"])
        self.assertEqual(pc.status()["stuck"], [self.path])
        self.assertEqual(pc.prime([self.path]), 1)             # en cada barrido, hasta que salga
        self.assertEqual(self.check(b"good" * 100)["verdict"], "ok")
        self.assertEqual((pc.status()["stuck"], pc.prime([self.path])), ([], 0))

    def test_one_never_seen_where_the_disk_cannot_be_read(self):
        """Sin O_DIRECT (btrfs, ZFS): lo que se lee tras sacarlo de la caché."""
        self.pkg[self.path] = {base.md5(b"another")}
        got = self.check(b"bad")
        self.assertEqual((got["verdict"], got["clean"], got["want"]), ("memory", True, sha(b"good" * 100)))
        privwatch.take()
        got = self.check(b"good" * 100)                        # cambiado a mano: el disco tiene lo mismo
        self.assertEqual(got["verdict"], "disk")
        self.assertEqual(privwatch.take(), [])
        pc.reset()
        self.assertEqual(self.check(b"good" * 100, leaves=False)["verdict"], "package")   # no salió: no se sabe

    def test_the_first_time_against_the_disk(self):
        self.disk = lambda fd, size: sha(b"good" * 100)
        got = self.check(b"bad")
        self.assertEqual((got["verdict"], got["clean"]), ("memory", True))
        self.assertFalse(self.check(b"bad", leaves=False)["clean"])

    def test_a_network_file_is_opened_again_to_know_its_version(self):
        st = os.stat(self.path)
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertTrue(pc._unchanged(fd, st))
        real, opened = os.open, []

        def reopen(path, flags, *a):
            if str(path).startswith("/proc/self/fd/"):
                opened.append(path)
                os.utime(self.path, ns=(5, 5))                 # al abrir llegan los atributos del servidor
                return real(self.path, flags)
            return real(path, flags, *a)
        with mock.patch.object(os, "open", reopen):
            self.assertFalse(pc._unchanged(fd, st))
        self.assertEqual(opened, [f"/proc/self/fd/{fd}"])


class RealUser(unittest.TestCase):
    def test_it_is_compared_again_when_it_becomes_root_for_good(self):
        """El programa que ya lo era con el efectivo pasa a serlo con el real: su contenido se mira otra vez."""
        privwatch.reset()
        self.addCleanup(privwatch.reset)
        privwatch._creds[300] = (1000, 0, 0, 0)
        with mock.patch.object(privwatch, "_status", lambda pid, proc=None: {"uid": (0, 0, 0, 0)}), \
                mock.patch.object(privwatch, "_stat", lambda pid, proc=None: (1, 500)), \
                mock.patch.object(privwatch, "_auth_root") as auth, \
                mock.patch.object(privwatch, "_check_content") as check:
            self.assertIsNone(privwatch.on_uid(300, 0, 0, 9))
            auth.assert_called_once_with(300)
            check.assert_called_once_with(300, 500, 1000, 9, "/proc")
            privwatch.on_uid(300, 0, 0, 10)                     # ya lo era
            check.assert_called_once()


class NotStopped(unittest.TestCase):
    """Con un contenido que no casa se para a la cuenta que lo ejecutó, salvo a quien administra y a los contenedores."""
    def test_who(self):
        for admin, session, box, stopped in ((False, False, False, True), (True, False, False, False),
                                             (False, True, False, False), (False, False, True, False)):
            with mock.patch.object(privwatch, "_own", return_value=False), \
                    mock.patch.object(privwatch, "_is_admin", return_value=admin), \
                    mock.patch.object(privwatch, "admin_session", return_value=session), \
                    mock.patch.object(privwatch, "_in_container", return_value=box), \
                    mock.patch.object(privwatch, "_born_from", return_value=[]), \
                    mock.patch.object(privwatch, "_stat", return_value=(1, 5)), \
                    mock.patch.object(privwatch, "_elevation", return_value={"kind": "uid_elevation"}) as elevation:
                got = privwatch.content_elevation(300, 5, "/usr/bin/su", 1000, 1)
            self.assertEqual((elevation.call_count, got is not None), (int(stopped), stopped), (admin, session, box))
        for uid, birth in ((0, 5), (None, 5), (1000, None)):
            self.assertIsNone(privwatch.content_elevation(300, birth, "/usr/bin/su", uid, 1))


class LeavingTheCache(unittest.TestCase):
    def test_it_left_only_if_nothing_is_seen_there(self):
        asked = []
        with mock.patch.object(os, "posix_fadvise", lambda *a: asked.append(a), create=True), \
                mock.patch.object(os, "POSIX_FADV_DONTNEED", 4, create=True):
            for left, gone in ((0, True), (3, False), (None, False)):
                with mock.patch.object(pc, "_resident", return_value=left):
                    self.assertIs(pc.evict(9, 5000), gone, left)
            self.assertEqual(asked, [(9, 0, 0, 4)] * 3)
            self.assertFalse(pc.evict(9, 0))


@unittest.skipUnless(sys.platform.startswith("linux"), "la caché de páginas de Linux")
class Cache(unittest.TestCase):
    def test_a_file_leaves_and_comes_back(self):
        import tempfile
        with tempfile.NamedTemporaryFile(dir="/var/tmp") as f:
            f.write(os.urandom(300000))
            f.flush()
            os.fsync(f.fileno())
            before = pc.digest(f.fileno())
            self.assertEqual(pc._resident(f.fileno(), 300000), 74)
            if pc.evict(f.fileno(), 300000):                    # en tmpfs no sale nada
                self.assertEqual(pc._resident(f.fileno(), 300000), 0)
            self.assertEqual(pc.digest(f.fileno()), before)


if __name__ == "__main__":
    unittest.main()

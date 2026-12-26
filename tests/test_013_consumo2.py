"""0.1.3 · lo que no hace falta repetir en cada barrido: las rutas vigiladas con inotify y las fases con firma
(sweepwatch), las rutas de Arx que siguen en su sitio, las tandas de paquetes y el estado del registro de actos.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import mmap  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cgroupfs, config  # noqa: E402
from arx.modules import actionlog, events, pkgstory, pkgtx, statsig, sweepwatch, users, vitals  # noqa: E402
from arx.modules.response import blocking  # noqa: E402

LINUX = sys.platform.startswith("linux") and events._libc() is not None and bool(config.mount_table())


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def patch(self, *a, **k):
        p = mock.patch.object(*a, **k)
        self.addCleanup(p.stop)
        return p.start()

    def put(self, name, text="x", mode=0o644):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(p, mode)
        return p


class FakeWatch:
    """Una vigilancia que dice lo que le digan."""
    made = 0

    def __init__(self, keys, always=(), said=False):
        type(self).made += 1
        self.always, self.said, self.closed = list(always), said, False

    def changed(self):
        return self.said

    def close(self):
        self.closed = True


class TheSignatureOfManyPaths(Tmp):
    def setUp(self):
        super().setUp()
        self.paths = [self.put(f"f{i:02}") for i in range(30)]
        self.keys = ["L" + p for p in self.paths]
        FakeWatch.made = 0

    def make(self, **k):
        w = sweepwatch.Watched(self.keys, users._watch_sig, lambda keys: FakeWatch(keys, **k))
        self.addCleanup(w.close)
        return w

    def test_without_a_warning_it_looks_at_a_tenth_and_at_all_of_them_in_ten_times(self):
        w = self.make()
        looked = []
        sign = w.sign
        w.sign = lambda keys: looked.append(list(keys)) or sign(keys)
        for _ in range(sweepwatch.SLICES):
            self.assertTrue(w.same())
        self.assertEqual([len(x) for x in looked], [3] * sweepwatch.SLICES)
        self.assertEqual({k for x in looked for k in x}, set(self.keys))

    def test_a_change_without_a_warning_is_seen_within_ten_looks(self):
        w = self.make()
        os.chmod(self.paths[17], 0o666)
        self.assertIn(False, [w.same() for _ in range(sweepwatch.SLICES)])

    def test_with_a_warning_it_looks_at_all_of_them_that_time(self):
        for p in (self.paths[0], self.paths[13], self.paths[29]):
            w = self.make(said=True)
            os.chmod(p, 0o600)
            self.assertFalse(w.same(), p)

    def test_what_the_kernel_does_not_cover_is_looked_at_every_time(self):
        w = self.make(always=[17])
        for _ in range(sweepwatch.SLICES):
            self.assertTrue(w.same())
        os.chmod(self.paths[17], 0o666)
        self.assertFalse(w.same())

    def test_a_warning_that_changed_nothing_puts_a_new_watch_and_goes_on(self):
        w = self.make(said=True)
        first = w.watch
        self.assertTrue(w.same())
        self.assertTrue(first.closed)
        self.assertEqual((FakeWatch.made, w.last), (2, len(self.keys)))

    def test_it_does_not_put_a_new_watch_in_each_sweep_for_what_never_stops_changing(self):
        w = self.make(said=True)
        for _ in range(100):
            self.assertTrue(w.same())
            self.assertEqual(w.last, len(self.keys))        # y mientras tanto, se miran todas
        self.assertLess(FakeWatch.made, 20)


@unittest.skipUnless(LINUX, "Linux")
class TheWatchOfTheKernel(Tmp):
    def setUp(self):
        super().setUp()
        fs = config.mount_at(self.d)[0]["fstype"]
        self.patch(sweepwatch, "LOCAL_FS", sweepwatch.LOCAL_FS | {fs})
        self.patch(sweepwatch, "STORES", ())
        self.patch(sweepwatch, "_layers", lambda table: ("/nada/",))
        self.f = self.put("a/b/c/prog", "#!/bin/sh\n", 0o755)

    def watch(self, *keys):
        w = sweepwatch.Paths(keys)
        self.addCleanup(w.close)
        self.assertFalse(w.blind)
        self.assertFalse(w.changed())
        return w

    def test_quiet(self):
        w = self.watch("L" + self.f, "L" + self.d + "/a/b")
        with open(self.f, encoding="utf-8") as f:
            f.read()
        self.put("otro/fichero")
        self.assertFalse(w.changed())
        self.assertEqual(w.always, [] if os.geteuid() == 0 else [0])

    def test_every_change_of_a_file(self):
        def write():
            with open(self.f, "a", encoding="utf-8") as f:
                f.write("y")

        def swap():
            os.replace(self.put("nuevo"), self.f)
        for n, do in enumerate((write, lambda: os.chmod(self.f, 0o777), lambda: os.utime(self.f), swap,
                                lambda: os.link(self.f, self.d + "/otro"), lambda: os.truncate(self.f, 1),
                                lambda: os.unlink(self.f))):
            w = self.watch("L" + self.f)
            do()
            self.assertTrue(w.changed(), n)
            self.assertTrue(w.changed(), n)      # y lo sigue diciendo

    def test_a_folder_of_the_way_becomes_another(self):
        for part in ("a", "a/b", "a/b/c"):
            with self.subTest(part):
                w = self.watch("L" + self.f)
                os.rename(os.path.join(self.d, part), os.path.join(self.d, "fuera"))
                self.assertTrue(w.changed())
                os.rename(os.path.join(self.d, "fuera"), os.path.join(self.d, part))

    def test_what_appears_in_a_watched_folder(self):
        w = self.watch("L" + self.d + "/a/b")
        self.put("a/b/nuevo")
        self.assertTrue(w.changed())

    def test_what_was_missing_appears(self):
        for path in ("a/b/c/falta", "a/falta/x/y"):
            w = self.watch("L" + os.path.join(self.d, path))
            self.put(path)
            self.assertTrue(w.changed(), path)

    def test_what_a_link_leads_to(self):
        os.symlink("a/b/c", os.path.join(self.d, "atajo"))
        os.symlink(os.path.join(self.d, "atajo", "prog"), os.path.join(self.d, "cmd"))
        for follow, do in (("S", lambda: os.chmod(self.f, 0o700)),
                           ("S", lambda: (os.unlink(self.d + "/atajo"), os.symlink("a/b", self.d + "/atajo"))),
                           ("L", lambda: (os.unlink(self.d + "/cmd"), os.symlink("a", self.d + "/cmd")))):
            w = self.watch(follow + self.d + "/cmd")
            do()
            self.assertTrue(w.changed())

    def test_a_loop_of_links_is_looked_at_every_time(self):
        os.symlink("u2", self.d + "/u1")
        os.symlink("u1", self.d + "/u2")
        self.assertEqual(sweepwatch.Paths(["S" + self.d + "/u1"]).always, [0])

    def test_a_lost_event_is_a_change(self):
        w = self.watch("L" + self.f)
        head = sweepwatch._EVENT.pack(-1, events.IN_Q_OVERFLOW, 0, 0)
        with mock.patch.object(sweepwatch.os, "read", return_value=head):
            self.assertTrue(w.changed())

    def test_a_queue_that_cannot_be_read_is_a_change(self):
        w = self.watch("L" + self.f)
        with mock.patch.object(sweepwatch.os, "read", side_effect=OSError(9, "x")):
            self.assertTrue(w.changed())

    def test_another_mount_is_a_change(self):
        w = self.watch("L" + self.f)
        with mock.patch.object(config, "mount_table", return_value=list(w.table)):
            self.assertTrue(w.changed())

    def test_a_disk_that_does_not_warn_is_looked_at_every_time(self):
        with mock.patch.object(sweepwatch, "LOCAL_FS", frozenset()):
            self.assertEqual(sweepwatch.Paths(["L" + self.f]).always, [0])

    def test_the_layers_of_a_container_are_looked_at_every_time(self):
        with mock.patch.object(sweepwatch, "_layers", lambda table: (self.d + "/a/",)):
            self.assertEqual(sweepwatch.Paths(["L" + self.f]).always, [0])

    def test_what_others_can_write_is_looked_at_every_time(self):
        os.chmod(self.f, 0o666)
        w = self.watch("L" + self.f)
        self.assertEqual(w.always, [0])
        fd = os.open(self.f, os.O_RDWR)
        self.addCleanup(os.close, fd)
        with contextlib.closing(mmap.mmap(fd, 4)) as m:      # proyectado en memoria: se escribe sin aviso
            w = sweepwatch.Watched(["L" + self.f], lambda keys: [os.stat(k[1:]).st_ctime_ns for k in keys])
            self.addCleanup(w.close)
            os.utime(self.f, ns=(0, 0))
            m[0:1] = b"z"
            m.flush()
            self.assertFalse(w.same())

    def test_with_no_room_for_watches_it_is_blind(self):
        with mock.patch.object(sweepwatch, "_watch_limit", return_value=8):
            w = sweepwatch.Paths(["L" + self.f])
        self.assertTrue(w.blind and w.changed())
        self.assertEqual(w.fd, -1)

    def test_without_the_table_of_mounts_it_is_blind(self):
        with mock.patch.object(config, "mount_table", return_value=None):
            self.assertTrue(sweepwatch.Paths(["L" + self.f]).changed())


class APhaseWithASignature(Tmp):
    def setUp(self):
        super().setUp()
        sweepwatch.forget()
        self.addCleanup(sweepwatch.forget)
        self.now = 1000.0
        self.patch(sweepwatch.time, "monotonic", lambda: self.now)
        self.runs, self.sig, self.out = 0, ("a",), [{"x": 1}]

    def look(self):
        self.runs += 1
        return self.out

    def ask(self, sign=None):
        return sweepwatch.run("fase", sign or (lambda: self.sig), self.look)

    def test_the_same_signature_gives_the_same_answer_without_looking(self):
        self.assertEqual([self.ask() for _ in range(3)], [[{"x": 1}]] * 3)
        self.assertEqual(self.runs, 1)

    def test_a_change_is_seen_the_next_time(self):
        self.ask()
        self.sig, self.out = ("b",), []
        self.assertEqual((self.ask(), self.runs), ([], 2))

    def test_what_the_caller_does_to_the_answer_stays_with_the_caller(self):
        self.ask()[0]["x"] = 2
        self.ask()[0]["x"] = 3
        self.assertEqual((self.ask(), self.runs), ([{"x": 1}], 1))

    def test_it_looks_again_after_five_minutes_at_most(self):
        self.ask()
        self.now += sweepwatch.EVERY_S
        self.ask()
        self.assertEqual(self.runs, 2)
        self.now += sweepwatch.EVERY_S - 1
        self.ask()
        self.assertEqual(self.runs, 2)
        self.now += 1
        self.ask()
        self.assertEqual(self.runs, 3)

    def test_the_phases_do_not_expire_all_at_once(self):
        for i in range(50):
            sweepwatch.run(f"fase{i}", lambda: 1, lambda: None)
        ends = {p["every"] for p in sweepwatch._phases.values()}
        self.assertGreater(len(ends), 40)
        self.assertLessEqual(max(ends), sweepwatch.EVERY_S)

    def test_a_signature_that_cannot_be_read_is_a_change(self):
        def broken():
            raise OSError(5, "x")
        for sign in (broken, lambda: None, lambda: (statsig._Racy(),)):
            sweepwatch.forget()
            self.runs = 0
            self.ask(), self.ask(sign), self.ask(sign), self.ask()
            self.assertEqual(self.runs, 4)

    def test_an_error_goes_out_and_is_not_kept(self):
        self.ask()
        self.sig = ("b",)
        with mock.patch.object(self, "look", side_effect=ValueError), self.assertRaises(ValueError):
            sweepwatch.run("fase", lambda: self.sig, self.look)
        self.ask()
        self.assertEqual(self.runs, 2)

    def test_the_signature_is_taken_before_looking(self):
        def look():
            self.sig = ("cambió mientras miraba",)
            return self.look()
        sweepwatch.run("fase", lambda: self.sig, look)
        self.ask()
        self.assertEqual(self.runs, 2)

    def test_the_signature_of_files(self):
        self.patch(statsig, "_clock", lambda: os.stat(self.d).st_ctime_ns + 100 * 10 ** 9)
        a, b = self.put("a"), os.path.join(self.d, "falta")
        one = sweepwatch.files(a, b)
        self.assertEqual(sweepwatch.files(a, b), one)
        self.assertFalse(statsig.racy(one))
        os.chmod(a, 0o600)
        self.assertNotEqual(sweepwatch.files(a, b), one)
        one = sweepwatch.files(a, b)
        self.put("falta")
        self.assertNotEqual(sweepwatch.files(a, b), one)


class TheAccountsLookAtWhatTheyUsed(Tmp):
    """users: el recálculo de las cuentas, por lo que cambió de lo que usó el anterior."""

    def setUp(self):
        super().setUp()
        self.f = self.put("prog")
        self.patch(users, "_acct", {**users._ACCT0, "full_at": 1000.0, "sig": "s",
                                    "watch": sweepwatch.Watched(["L" + self.f, "S" + self.d], users._watch_sig)})
        self.addCleanup(lambda: users._acct["watch"].close())
        from arx.modules import riskbook
        self.patch(riskbook, "mark", lambda now: ())

    def test_a_change_is_the_reason_in_the_next_sweep(self):
        self.assertIsNone(users._recalc_why(1030.0, "s"))
        os.chmod(self.f, 0o777)
        self.assertEqual(users._recalc_why(1060.0, "s"), "paths")

    def test_what_changed_during_the_pause_is_the_reason_when_it_ends(self):
        users._acct["why"] = "paths"
        os.chmod(self.f, 0o777)
        self.assertIsNone(users._recalc_why(1030.0, "s"))
        self.assertEqual(users._recalc_why(1000.0 + users.WATCH_GAP_S, "s"), "paths")


class ThePlacesOfArx(Tmp):
    def setUp(self):
        super().setUp()
        self.table = [{"point": "/"}]
        self.home = os.path.join(self.d, "etc", "arx")
        os.makedirs(self.home)
        self.patch(config, "mount_table", lambda info=None: self.table)
        self.patch(config, "inner_foreign", lambda path, table, **k: [])
        self.asked = []
        self.same = True
        self.patch(config, "_fs_id", lambda p: self.asked.append(p) or {"id": 1})
        self.patch(config, "_same_place", lambda got, want: self.same)
        self.patch(config, "_places", {**config._places, "ref": {self.home: {"id": 1}}})
        self.patch(config, "_in_place", {})

    def test_it_is_judged_again_only_if_something_changed(self):
        self.assertEqual([config._raw_away() for _ in range(3)], [[]] * 3)
        self.assertEqual(len(self.asked), 1)

    def test_another_mount_is_judged(self):
        config._raw_away()
        self.table, self.same = [{"point": "/"}, {"point": self.home}], False
        self.assertEqual(config._raw_away(), [self.home])

    def test_another_folder_in_the_way_is_judged(self):
        config._raw_away()
        os.rename(self.d + "/etc", self.d + "/etc2")
        os.makedirs(self.home)
        self.same = False
        self.assertEqual(config._raw_away(), [self.home])

    def test_away_is_never_kept(self):
        self.same = False
        self.assertEqual([config._raw_away() for _ in range(2)], [[self.home]] * 2)
        self.assertEqual(len(self.asked), 2)
        self.same = True
        self.assertEqual(config._raw_away(), [])

    def test_without_the_table_it_is_judged_every_time(self):
        self.table = None
        config._raw_away(), config._raw_away()
        self.assertEqual(len(self.asked), 2)


class TheRunsOfPackages(Tmp):
    def setUp(self):
        super().setUp()
        pkgstory.clear()
        self.addCleanup(pkgstory.clear)
        self.wins = {"redis": [{"kind": "install", "t0": 100.0, "t1": 110.0}]}
        self.log, self.end = [], 500.0
        self.patch(pkgtx, "windows", lambda: self.wins)
        self.patch(pkgtx, "_end", lambda w: self.end if w["t1"] is None else w["t1"])
        self.patch(pkgstory, "_apt_log", lambda: self.log)
        self.made = 0
        real = pkgstory._all_runs

        def counted(*a):
            self.made += 1
            return real(*a)
        self.patch(pkgstory, "_all_runs", counted)

    def names(self, now=120.0):
        return sorted(p for r in pkgstory._runs(now, False) for p in r["packages"])

    def test_once_while_the_log_is_the_same(self):
        self.assertEqual([self.names() for _ in range(3)], [["redis"]] * 3)
        self.assertEqual(self.made, 1)

    def test_a_new_package_is_seen_the_next_time(self):
        self.names()
        self.wins = {**self.wins, "nginx": [{"kind": "install", "t0": 111.0, "t1": 115.0}]}
        self.assertEqual(self.names(), ["nginx", "redis"])

    def test_the_log_of_apt_counts_too(self):
        self.names()
        self.log = [{"start": 99.0, "end": 111.0, "by": "ana"}]
        self.assertEqual([r["who"] for r in pkgstory._runs(120.0, False)], ["ana"])

    def test_one_under_way_ends_when_its_program_does(self):
        self.wins = {"redis": [{"kind": "install", "t0": 100.0, "t1": None}]}
        self.end = None
        self.names()
        self.names()
        self.assertEqual(self.made, 1)
        self.end = 130.0
        self.names()
        self.assertEqual(self.made, 2)

    def test_an_old_one_goes_by_the_clock_and_not_by_the_log(self):
        self.assertEqual(self.names(), ["redis"])
        self.assertEqual(self.names(now=111.0 + pkgstory.RUN_RECENT_S), [])

    def test_who_by_halves_is_who_one_by_one(self):
        log = [{"start": float(s), "end": None if s == 40 else s + 5.0, "by": f"u{s}"} for s in range(0, 60, 10)]
        starts = [e["start"] for e in log]
        for at in range(-5, 75):
            w = {"t0": at}
            self.assertEqual(pkgstory._who(w, at, log, starts), pkgstory._who(w, at, log), at)


class TheStateOfTheActions(Tmp):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.d, "st.json")
        self.patch(actionlog, "_state_path", lambda: self.path)
        self.patch(actionlog, "_st_cache", {"sig": None, "st": None, "raw": None})
        self.patch(config, "write_json", self.write)
        self.writes = 0

    def write(self, path, st, soft=False):
        self.writes += 1
        self.put(os.path.basename(path), str(self.writes))

    def test_only_what_changed_is_written(self):
        st = {"files": {"/etc/x": {"sha": "1", "t": 5}}, "n": [1, 2.5, None, True]}
        actionlog._save_state(st)
        actionlog._save_state(st)
        self.assertEqual(self.writes, 1)
        st["files"]["/etc/x"]["t"] = 6
        actionlog._save_state(st)
        self.assertEqual(self.writes, 2)

    def test_what_is_not_plain_data_is_compared_too(self):
        st = {"x": actionlog.collections.OrderedDict(a=1)}
        actionlog._save_state(st)
        st["x"]["a"] = 2
        actionlog._save_state(st)
        self.assertEqual(self.writes, 2)

    def test_a_file_that_is_only_noted_changes_the_state_only_when_it_changes(self):
        group = next(iter(actionlog.SKIP_GROUPS))
        s = {"g": group, "sha": "1", "mode": 0o644, "uid": 0, "gid": 0}
        st = {"files": {}, "files_init": True}
        for now, sha, want in ((10.0, "1", 10.0), (20.0, "1", 10.0), (30.0, "2", 30.0)):
            actionlog._from_files(st, now, [], now_files={"/etc/x": {**s, "sha": sha}}, own={})
            self.assertEqual((st["files"]["/etc/x"]["sha"], st["files"]["/etc/x"]["t"]), (sha, want))


class TheDeadlinesFollowTheClock(Tmp):
    """Llevar los plazos guardados a la hora de ahora: se leen otra vez solo si algo de lo que decide cambió."""

    def setUp(self):
        super().setUp()
        env = {"ARX_CONFIG_DIR": self.d + "/c", "ARX_STATE_DIR": self.d + "/s", "ARX_RUN_DIR": self.d + "/r"}
        for path in env.values():
            os.makedirs(path)
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        self.epoch, self.observed, self.wall, self.trust, self.mono = "b", 1000.0, 1.7e9, True, 5000.0
        self.patch(statsig, "_clock", lambda: time.time_ns() + 60 * 10 ** 9)
        self.patch(blocking.obstime, "observe", lambda w=None: {})
        self.patch(blocking.obstime, "now", lambda: (self.epoch, self.observed))
        self.patch(blocking.obstime, "trustworthy_wall", lambda w=None: self.trust)
        self.patch(blocking, "time", mock.Mock(monotonic=lambda: self.mono))
        blocking._reanchored.clear()
        self.addCleanup(blocking._reanchored.clear)
        self.read = []
        for name in ("blocks", "strikes", "findings"):
            self.patch(blocking, "_reanchor_" + name, lambda n, w, t, name=name: self.read.append(name))
        self.patch(blocking, "_reanchor_actions", lambda budget, n, w, t: self.read.append("actions"))

    def turn(self, seconds=30.0, jump=0.0):
        self.observed += seconds
        self.mono += seconds
        self.wall += seconds + jump
        self.read.clear()
        blocking.note_clock(self.wall)
        return sorted(set(self.read))

    ALL = ["actions", "blocks", "findings", "strikes"]

    def test_nothing_is_read_while_nothing_changes(self):
        self.assertEqual(self.turn(), self.ALL)
        with mock.patch.object(blocking.config, "locked", side_effect=AssertionError):
            for _ in range(8):
                self.assertEqual(self.turn(), [])

    def test_a_jump_of_the_clock_reads_them_all(self):
        self.turn()
        self.assertEqual(self.turn(jump=3600), self.ALL)
        self.assertEqual(self.turn(jump=-3600), self.ALL)
        self.assertEqual(self.turn(), [])

    def test_a_clock_that_moves_little_by_little_too(self):
        self.turn()
        said = [bool(self.turn(jump=0.2)) for _ in range(6)]
        self.assertEqual(said, [False, False, True, False, False, True])

    def test_a_clock_that_becomes_right_and_a_new_start_of_the_machine(self):
        self.trust = False
        self.turn()
        self.trust = True
        self.assertEqual(self.turn(), self.ALL)
        self.epoch = "c"
        self.assertEqual(self.turn(), self.ALL)

    def test_a_file_that_changed_is_read_the_next_time(self):
        self.turn()
        with open(blocking._blocks_path(), "w", encoding="utf-8") as f:
            f.write("[]")
        self.assertEqual(self.turn(), ["blocks"])
        self.assertEqual(self.turn(), [])
        with mock.patch.object(blocking.config, "has_overlay", lambda p: p == blocking._blocks_path()):
            self.assertEqual(self.turn(), ["blocks"])

    def test_what_changes_while_reading_is_read_again(self):
        def writes(n, w, t):
            self.read.append("blocks")
            with open(blocking._blocks_path(), "a", encoding="utf-8") as f:
                f.write(" ")
        with mock.patch.object(blocking, "_reanchor_blocks", writes):
            self.turn()
        self.assertEqual(self.turn(), ["blocks"])

    def test_a_file_of_a_moment_ago_or_that_cannot_be_looked_at_is_read(self):
        with open(blocking._blocks_path(), "w", encoding="utf-8") as f:
            f.write("[]")
        with mock.patch.object(statsig, "_clock", lambda: os.stat(blocking._blocks_path()).st_ctime_ns):
            self.turn()
            self.assertEqual(self.turn(), ["blocks"])
        with mock.patch.object(sweepwatch, "files", side_effect=PermissionError):
            self.assertEqual(self.turn(), self.ALL)

    def test_all_of_them_every_five_minutes(self):
        self.turn()
        self.assertEqual([bool(self.turn(60)) for _ in range(6)], [False] * 4 + [True, False])

    def test_an_error_is_not_taken_for_read(self):
        with mock.patch.object(blocking, "_reanchor_strikes", side_effect=OSError), self.assertRaises(OSError):
            self.turn()
        self.assertEqual(self.turn(), ["findings", "strikes"])


class TheKubelet(Tmp):
    def tree(self, got):
        root = mock.Mock()
        root.read.side_effect = got if isinstance(got, Exception) else lambda rel: got
        self.patch(cgroupfs, "Root", lambda *a, **k: root)
        self.patch(vitals.os, "listdir", lambda p: ["1", "77", "self"])
        self.patch(vitals.os.path, "isdir", lambda p: True)
        return root

    def test_only_those_of_its_service(self):
        root = self.tree(b"77\n88\n")
        self.assertEqual(vitals._kubelet_pids("/proc"), ["77", "88"])
        root.close.assert_called_once()

    def test_none_without_the_service(self):
        self.tree(FileNotFoundError(2, "x"))
        self.assertEqual(vitals._kubelet_pids("/proc"), [])

    def test_all_of_them_if_the_tree_cannot_be_read(self):
        for error in (PermissionError(13, "x"), OSError(40, "x"), ValueError("x")):
            with self.subTest(error=error):
                self.tree(error)
                self.assertEqual(vitals._kubelet_pids("/proc"), ["1", "77"])
        with mock.patch("arx.cgroupfs.Root", side_effect=OSError):
            self.assertEqual(vitals._kubelet_pids("/proc"), ["1", "77"])


if __name__ == "__main__":
    unittest.main()

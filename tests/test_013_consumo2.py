"""0.1.3 · lo que no hace falta repetir en cada barrido: las rutas vigiladas con inotify y las fases con firma
(sweepwatch), las rutas de Arx que siguen en su sitio, las tandas de paquetes y el estado del registro de actos.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import mmap  # noqa: E402
import pathlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, cgroupfs, config  # noqa: E402
from arx.modules import actionlog, canaryops, dnsearly, dnstunnel, events, gatecalm, kdumpid, modguard, peerid  # noqa: E402
from arx.modules import pkgdb, pkgstory, pkgtx, provenance, sweepcache  # noqa: E402
from arx.modules import selfprotect, statsig, sweepwatch, tpmusers, users, vitals  # noqa: E402
from arx.modules.response import blocking, policy  # noqa: E402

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


class WhatWasUsedBefore(Tmp):
    """Lo que cambia entre que se usa y se empieza a vigilar."""

    def watched(self, used):
        w = sweepwatch.Watched(["L" + self.a, "L" + self.b], users._watch_sig, paths=FakeWatch, used=used)
        self.addCleanup(w.close)
        return w

    def setUp(self):
        super().setUp()
        self.a, self.b = self.put("a"), self.put("b")
        self.ctx = {"_host": {"index": mock.Mock(_stat={"L" + self.a: os.lstat(self.a), "L" + self.d + "/no": None})}}

    def test_the_same_files(self):
        self.assertTrue(self.watched(users._used_sig(self.ctx)).same())
        self.assertTrue(self.watched(users._used_sig({})).same())

    def test_one_that_changed_meanwhile_is_a_change_in_every_look(self):
        os.chmod(self.a, 0o600)
        w = self.watched(users._used_sig(self.ctx))
        self.assertEqual([w.same(), w.same()], [False, False])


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
            time.sleep(0.03)                                 # la hora de un fichero va a saltos de unos ms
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


class TheSignatureOfSomeFiles(Tmp):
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


class TheWayToThePlaces(Tmp):
    def test_what_they_share_is_looked_at_once(self):
        for name in ("a/x", "a/y"):
            os.makedirs(os.path.join(self.d, name))
        looked, real = [], os.lstat
        with mock.patch.object(config.os, "lstat", lambda p, **k: looked.append(p) or real(p, **k)):
            stood = {}
            got = [config._route(os.path.join(self.d, n), stood) for n in ("a/x", "a/y", "a/x")]
            self.assertEqual(looked.count(os.path.join(self.d, "a")), 1)
            self.assertEqual(got[0], got[2])
            self.assertNotEqual(got[0], got[1])
            self.assertEqual(got[0][1:], got[1][1:])
            self.assertEqual(got, [config._route(os.path.join(self.d, n)) for n in ("a/x", "a/y", "a/x")])
            self.assertGreater(looked.count(os.path.join(self.d, "a")), 1, "sin recuerdo, cada vez")

    def test_a_link_or_a_hole_in_the_way(self):
        os.makedirs(os.path.join(self.d, "a/x"))
        os.symlink("a", os.path.join(self.d, "b"))
        for name in ("b/x", "c/x", "a/z"):
            self.assertIsNone(config._route(os.path.join(self.d, name), {}), name)

    def test_each_look_starts_afresh(self):
        homes = [os.path.join(self.d, n) for n in ("a/x", "a/y")]
        for h in homes:
            os.makedirs(h)
        self.patch(config, "mount_table", lambda info=None: self.__dict__.setdefault("table", [{"point": "/"}]))
        self.patch(config, "inner_foreign", lambda path, table, **k: [])
        self.patch(config, "_fs_id", lambda p: {"id": 1})
        same = [True]
        self.patch(config, "_same_place", lambda got, want: same[0])
        self.patch(config, "_places", {**config._places, "ref": {h: {"id": 1} for h in homes}})
        self.patch(config, "_in_place", {})
        self.assertEqual(config._raw_away(), [])
        os.rename(self.d + "/a", self.d + "/a2")
        for h in homes:
            os.makedirs(h)
        same[0] = False
        self.assertEqual(config._raw_away(), homes)


class TheListsOfWatchedFiles(Tmp):
    """integrity._glob: lo que casa con un patrón se vuelve a listar solo si cambió una carpeta por la que pasa."""

    PATTERNS = ("etc/a.d/*", "etc/*.d/*.conf", "etc/py3*/site/*.pth", "etc/py3*/one.py", "etc/none/*", "etc/py3*/none/x*")

    def setUp(self):
        super().setUp()
        from arx.modules import integrity
        self.i = integrity
        integrity.clear_cache()
        self.addCleanup(integrity.clear_cache)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for f in ("a.d/1", "a.d/.hidden", "a.d/2.conf", "b.d/3.conf", "py3.1/site/x.pth", "py3.2/one.py", "py3.2/site/y"):
            self.put(f)
        self.later = [0]
        real = statsig._clock
        for obj, name, value in ((statsig, "_clock", lambda: real() + self.later[0]),
                                 (integrity.os, "scandir", self.counting(integrity.os.scandir))):
            m = mock.patch.object(obj, name, value)
            m.start()
            self.addCleanup(m.stop)
        self.later[0] = 10 ** 10            # lo escrito lleva tiempo quieto

    def counting(self, real):
        self.listed = 0

        def scandir(*a):
            self.listed += 1
            return real(*a)
        return scandir

    def put(self, name):
        path = os.path.join(self.root, "etc", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("x")
        return path

    def all(self):
        import glob
        got = [self.i._glob(os.path.join(self.root, p)) for p in self.PATTERNS]
        n = self.listed
        self.assertEqual([sorted(g) for g in got], [sorted(glob.glob(os.path.join(self.root, p))) for p in self.PATTERNS])
        self.listed = n
        return got

    def test_a_tree_that_does_not_change_is_not_listed_again(self):
        first = self.all()
        self.listed = 0
        self.assertEqual(self.all(), first)
        self.assertEqual(self.listed, 0)
        first[0].clear()                    # quien recibe la lista puede tocarla
        self.assertTrue(self.all()[0])

    def test_every_change_of_names_is_seen_in_the_next_look(self):
        for change in (lambda: self.put("a.d/9"), lambda: self.put("c.d/9.conf"), lambda: self.put("py3.3/site/z.pth"),
                       lambda: self.put("py3.1/one.py"), lambda: self.put("none/x"), lambda: self.put("py3.1/none/x"),
                       lambda: os.unlink(os.path.join(self.root, "etc/a.d/1")),
                       lambda: os.rename(os.path.join(self.root, "etc/b.d"), os.path.join(self.root, "etc/e.d")),
                       lambda: os.symlink("py3.1", os.path.join(self.root, "etc/py3.7"))):
            self.all()
            time.sleep(0.03)                # las horas del disco van a saltos de unos ms
            change()
            self.all()

    def test_a_directory_that_just_changed_is_listed_every_time(self):
        self.later[0] = 0
        self.put("a.d/5")
        self.all()
        self.listed = 0
        self.all()
        self.assertGreater(self.listed, 0)

    def test_it_is_listed_again_within_five_minutes(self):
        self.assertLessEqual(self.i.GLOB_AGAIN_S, 300)
        self.all()
        self.listed = 0
        with mock.patch.object(self.i.time, "monotonic", lambda t=time.monotonic(): t + self.i.GLOB_AGAIN_S):
            self.all()
        self.assertGreater(self.listed, 0)

    def test_a_directory_served_by_a_process_is_listed_every_time(self):
        from arx.modules import fusefence
        with mock.patch.object(fusefence, "devs", return_value=frozenset({os.stat(self.root).st_dev})):
            self.all()
            self.listed = 0
            self.all()
        self.assertGreater(self.listed, 0)

    def test_the_snapshot_is_the_same_object_while_nothing_changed(self):
        f = self.put("a.d/1")
        with mock.patch.object(self.i, "groups", lambda: {"cron": self.i._glob(os.path.join(self.root, "etc/a.d/*"))}):
            one = self.i.snapshot(cached=True)[0]
            self.assertIs(self.i.snapshot(cached=True)[0], one)
            self.assertIsNot(self.i.snapshot()[0], one)
            time.sleep(0.03)
            with open(f, "w") as out:
                out.write("yy")
            two = self.i.snapshot(cached=True)[0]
            self.assertIsNot(two, one)
            self.assertNotEqual(two[f]["sha"], one[f]["sha"])
            os.unlink(f)
            self.assertNotIn(f, self.i.snapshot(cached=True)[0])


class TheFilesOfTheActions(Tmp):
    """actionlog._from_files: con la misma foto y lo mismo anotado no se compara otra vez."""

    def setUp(self):
        super().setUp()
        m = mock.patch.object(actionlog, "_files_done", [None])
        m.start()
        self.addCleanup(m.stop)
        self.snap = {"/etc/cron.d/a": {"g": "cron", "sha": "1", "mode": 0o644, "uid": 0, "gid": 0, "size": 1}}
        self.st, self.looks = {}, 0

        class Seen(dict):
            def __iter__(d):
                self.looks += 1
                return dict.__iter__(d)
        self.st["files"] = Seen()
        for name, value in (("_content", lambda p: b"x"), ("keep_blob", lambda d: None), ("blob", lambda h: None),
                            ("_file_who", lambda *a: ({"user": "root"}, "sure", "", 1.0))):
            m = mock.patch.object(actionlog, name, value)
            m.start()
            self.addCleanup(m.stop)

    def go(self, snap=None):
        out = []
        self.looks = 0
        actionlog._from_files(self.st, 5.0, out, snap or self.snap, {})
        return len(out), self.looks

    def test_the_same_view_is_compared_once(self):
        self.assertEqual(self.go(), (0, 1))
        self.assertEqual(self.go(), (0, 0))

    def test_another_view_is_compared(self):
        self.go()
        other = {**self.snap, "/etc/cron.d/b": {**self.snap["/etc/cron.d/a"], "sha": "2"}}
        self.assertGreater(self.go(other)[0], 0)
        self.assertGreater(self.go()[0], 0)             # y de vuelta, también

    def test_a_state_that_somebody_else_wrote_is_compared(self):
        self.go()
        self.st = {"files": {}, "files_init": True}
        self.assertGreater(self.go()[0], 0)

    def test_one_that_did_not_end_is_done_again(self):
        self.go()
        other = {**self.snap, "/etc/cron.d/b": {**self.snap["/etc/cron.d/a"], "sha": "2"}}
        with mock.patch.object(actionlog, "_file_who", side_effect=OSError), self.assertRaises(OSError):
            self.go(other)
        self.assertEqual(self.go()[1], 1)               # y la de antes, también: pudo quedar algo a medias
        self.assertGreater(self.go(other)[0], 0)

    def test_it_is_compared_again_within_five_minutes(self):
        self.assertLessEqual(actionlog.FILES_AGAIN_S, 300)
        self.go()
        with mock.patch.object(actionlog.time, "monotonic", lambda t=time.monotonic(): t + actionlog.FILES_AGAIN_S):
            self.assertEqual(self.go(), (0, 1))


class TheThreadsThatWaitForAFile(Tmp):
    """`Bell`: de quien espera a que cambie un fichero."""

    def bell(self, *paths):
        if LINUX:
            fs = config.mount_at(self.d)[0]["fstype"]
            self.patch(sweepwatch, "LOCAL_FS", sweepwatch.LOCAL_FS | {fs})
        self.patch(sweepwatch, "STORES", ("/nada/",))
        b = sweepwatch.Bell(lambda: paths)
        self.addCleanup(b.close)
        return b

    def test_without_a_watch_nobody_waits(self):
        b = sweepwatch.Bell(lambda: [self.d], libc=False)
        b.libc = None
        self.assertFalse(b.arm())
        t = time.monotonic()
        self.assertFalse(b.wait(5))
        self.assertLess(time.monotonic() - t, 1)

    @unittest.skipUnless(LINUX, "Linux")
    def test_a_file_that_is_not_there_or_not_local(self):
        self.assertFalse(self.bell(self.d + "/no").arm())
        f = self.put("f")
        b = self.bell(f)
        self.patch(sweepwatch, "LOCAL_FS", frozenset())
        self.assertFalse(b.arm())
        self.patch(sweepwatch, "LOCAL_FS", frozenset({config.mount_at(self.d)[0]["fstype"]}))
        self.assertFalse(b.arm(), "no se intenta en cada vuelta")
        with mock.patch.object(sweepwatch.time, "monotonic", lambda t=time.monotonic(): t + sweepwatch.BELL_AGAIN_S + 1):
            self.assertTrue(b.arm())

    def test_an_error_leaves_nothing_open(self):
        for paths in (mock.Mock(side_effect=ValueError), lambda: ["/\0"]):
            bell = sweepwatch.Bell(paths, libc=mock.Mock(inotify_init1=lambda flags: os.open(os.devnull, os.O_RDONLY)))
            shut = []
            with mock.patch.object(config, "mount_table", lambda: [{"point": "/", "fstype": "ext4"}]), \
                    mock.patch.object(sweepwatch.os, "close", side_effect=lambda fd, c=os.close: (shut.append(fd), c(fd))), \
                    contextlib.suppress(ValueError):
                bell.arm()
            self.assertEqual((len(shut), bell.fd), (1, -1))

    @unittest.skipUnless(LINUX, "Linux")
    def test_every_change_wakes_and_the_next_one_too(self):
        f = self.put("f")
        sub = os.path.join(self.d, "updates")
        os.mkdir(sub)
        b = self.bell(f, sub)

        def replace():
            os.rename(self.put("g", "y"), f)
        for what in (replace, replace, lambda: self.put("f", "z"), lambda: os.chmod(f, 0o600),
                     lambda: self.put("updates/0001"), lambda: os.unlink(sub + "/0001")):
            self.assertTrue(b.arm())
            b._again = 0.0
            what()          # antes de esperar: ya está avisado
            t = time.monotonic()
            self.assertTrue(b.wait(20))
            self.assertLess(time.monotonic() - t, 5)
            self.assertEqual(b.fd, -1, "el fichero puede ser ya otro")
        self.assertTrue(b.arm())
        self.put("otro")
        t = time.monotonic()
        self.assertTrue(b.wait(0.3), "sin aviso, al pasar el plazo")
        self.assertGreater(time.monotonic() - t, 0.25)
        self.assertGreaterEqual(b.fd, 0)

    @unittest.skipUnless(LINUX, "Linux")
    def test_a_request_to_the_guardian_wakes_it(self):
        self.bell()
        self.patch(canaryops, "_path", lambda: sweepwatch.os.path.join(self.d, "ops.json"))
        self.patch(canaryops, "_prune", lambda ws, now: [])
        self.patch(canaryops, "POLL_S", 0.05)
        self.patch(canaryops, "IDLE_S", 30.0)
        served, looks = threading.Event(), []
        real = canaryops._stamp
        self.patch(canaryops, "_stamp", lambda: looks.append(1) or real())
        self.patch(canaryops, "_claim_all", lambda: served.set() or [])
        config.write_json(canaryops._path(), {"requests": []})
        self.addCleanup(canaryops._reset_for_tests)
        stop = canaryops.serve(lambda op, args: (0, []), _stop_for_tests=True)
        self.addCleanup(stop)
        self.assertTrue(served.wait(5))
        time.sleep(0.5)
        quiet = len(looks)
        time.sleep(1)
        self.assertEqual(len(looks), quiet, "sin peticiones no se mira")
        served.clear()
        config.write_json(canaryops._path(), {"requests": [{"id": "x"}]})
        self.assertTrue(served.wait(5))

    def test_the_watch_of_dpkg_waits_only_when_it_is_quiet(self):
        """Con la base recién escrita (sin generación) o con un fallo se mira al segundo; tranquila, cuando avise."""
        gens = ["g1", None, OSError(), "g2", "g3"]
        did, stop = [], threading.Event()

        class Bell:
            armed = True

            def __init__(self, paths):
                assert paths is pkgdb.generation_paths

            def arm(self):
                did.append("arm")

            def wait(self, s):
                did.append(("wait", s))
                if len(gens) == 1:
                    return False     # donde no se puede vigilar
                return True

        def generation():
            g = gens.pop(0)
            if not gens:
                stop.set()
            if isinstance(g, OSError):
                raise g
            return g
        self.patch(sweepwatch, "Bell", Bell)
        self.patch(pkgdb, "backend", lambda: "dpkg")
        self.patch(pkgdb, "generation", generation)
        self.patch(provenance, "_pkg_mark", lambda p: None)

        def slept(s):
            did.append(("sleep", s))
        with mock.patch.object(selfprotect.time, "sleep", slept):
            selfprotect.guardian_tpm_watch(stop, sleep=slept, tpm=False)
        idle, one = ("wait", selfprotect.TPM_IDLE_S), ("sleep", selfprotect.TPM_WATCH_S)
        self.assertEqual(did, ["arm", idle, "arm", one, "arm", one, "arm", idle, one, "arm", idle])

    def test_with_a_tpm_the_executables_are_looked_at_every_second(self):
        made, stop = [], threading.Event()
        stop.set()
        self.patch(sweepwatch, "Bell", lambda paths: made.append(paths))
        self.patch(pkgdb, "backend", lambda: "dpkg")
        with mock.patch.object(selfprotect.time, "sleep", lambda s: None):
            selfprotect.guardian_tpm_watch(stop, sleep=selfprotect.time.sleep, tpm=True)
            self.assertEqual(made, [])
            selfprotect.guardian_tpm_watch(stop, sleep=selfprotect.time.sleep, tpm=False)
            self.assertEqual(made, [pkgdb.generation_paths])


class ThePortsOfSsh(Tmp):
    """Los puertos de SSH, una vez por barrido, y solo si hay una conexión de un sshd que mirar."""

    def setUp(self):
        super().setUp()
        self.conf, self.asked, self.conns = {"ports": [2222]}, [], []
        self.patch(policy.recon, "collect_ssh", lambda: self.asked.append(1) or self.conf)
        self.patch(policy, "_sshd_listen_ports", set)
        self.patch(policy, "_ssh_socket_ports", set)
        self.patch(policy.recon, "connection_owners", lambda: self.conns)
        self.patch(policy, "_is_ssh_session", lambda pid: True)
        self.patch(policy, "_verified_sshd_memo", lambda pid, exe: True)
        self.patch(policy.accounts_lock, "_proc_uid", lambda pid: 0)
        self.addCleanup(sweepcache.end_sweep)

    def conn(self, **k):
        return {"state": "ESTABLISHED", "pid": 7, "exe": "/usr/sbin/sshd", "local_port": 2222, "remote_ip": "192.0.2.9", **k}

    def test_the_next_sweep_sees_another_port(self):
        sweepcache.begin_sweep()
        policy.ssh_ports().add(1)
        self.assertEqual((policy.ssh_ports(), len(self.asked)), ({2222}, 1))
        self.conf = {"ports": [2200]}
        sweepcache.begin_sweep()
        self.assertEqual(policy.ssh_ports(), {2200})
        sweepcache.end_sweep()
        self.conf = {"ports": [2201]}
        self.assertEqual(policy.ssh_ports(), {2201}, "al actuar se pregunta de nuevo")

    def test_only_with_a_connection_of_sshd(self):
        self.conns = [self.conn(exe="/usr/sbin/nginx"), self.conn(state="LISTEN"), self.conn(pid=None)]
        self.assertEqual((policy.ssh_session_peers(), self.asked), (set(), []))
        self.conns.append(self.conn(local_port=22))
        self.assertEqual(policy.ssh_session_peers(), set())
        self.conns.append(self.conn())
        self.assertEqual(policy.ssh_session_peers(), {"192.0.2.9"})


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
            for _ in range(5):
                self.assertEqual(self.turn(5), [])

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
        self.assertEqual(sorted(set(sum((self.turn(60) for _ in range(5)), []))), self.ALL)

    def test_each_one_in_its_own_moment(self):
        self.turn()
        self.assertGreater(len({at for at, *_ in blocking._reanchored.values()}), 3)
        for _ in range(3):                                   # y con el tiempo siguen separados
            said = [self.turn(10) for _ in range(30)]
            self.assertLess(max(map(len, said)), 4)
            self.assertEqual(sorted(set(sum(said, []))), self.ALL)

    def test_an_error_is_not_taken_for_read(self):
        with mock.patch.object(blocking, "_reanchor_strikes", side_effect=OSError), self.assertRaises(OSError):
            self.turn()
        self.assertEqual(self.turn(), ["findings", "strikes"])


class OneQuestionToTheGate(Tmp):
    """En un barrido, el estado del gate se pregunta una vez para todos los que solo lo leen."""

    def setUp(self):
        super().setUp()
        self.addCleanup(sweepcache.end_sweep)
        self.answers = [{"n": i} for i in range(9)]
        self.ask = self.patch(selfprotect, "ask_gate", lambda req, timeout=3.0: self.answers.pop(0))

    def test_one_question_in_a_sweep_and_another_in_the_next(self):
        sweepcache.begin_sweep()
        self.assertEqual([selfprotect.gate_status()["n"], selfprotect.gate_status(1.0)["n"]], [0, 0])
        sweepcache.begin_sweep()
        self.assertEqual(selfprotect.gate_status()["n"], 1)

    def test_out_of_the_sweep_it_always_asks(self):
        self.assertEqual([selfprotect.gate_status()["n"], selfprotect.gate_status()["n"]], [0, 1])

    def test_no_answer_is_not_kept(self):
        self.answers = [None, {"n": 7}]
        sweepcache.begin_sweep()
        self.assertEqual([selfprotect.gate_status(), selfprotect.gate_status()], [None, {"n": 7}])

    def test_what_decides_about_the_drop_in_asks_again(self):
        sweepcache.begin_sweep()
        selfprotect.gate_status()
        self.patch(selfprotect, "gate_health_findings", lambda st: self.assertEqual(st["n"], 1) or [])
        self.patch(selfprotect, "gate_restart_findings", lambda st: [])
        self.patch(selfprotect, "settings", lambda cfg: {"enabled": False})
        selfprotect.keep_dropin({})
        self.assertEqual(selfprotect.gate_status()["n"], 1)   # y es la que ven los demás


class ABeatIsTheDateOfTheFile(Tmp):
    """«Sigo aquí» no escribe otra vez el fichero: le pone la fecha."""

    def setUp(self):
        super().setUp()
        old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in old.items()])
        os.environ.update(ARX_STATE_DIR=self.d, ARX_CONFIG_DIR=self.d)
        self.p = os.path.join(self.d, "x.json")
        self.writes = []
        real = config.write_json
        self.patch(config, "write_json", lambda path, *a, **k: (self.writes.append(os.path.basename(str(path))),
                                                                real(path, *a, **k))[1])

    def test_only_what_this_process_wrote_last(self):
        self.assertFalse(config.beat(self.p, 1000.5))
        config.write_json(self.p, {"a": 1})
        self.assertTrue(config.beat(self.p, 1000.5))
        self.assertTrue(config.beat(self.p, 1001.25))
        self.assertEqual(config.beaten(self.p), 1001.25)
        self.assertEqual(config.read_json(self.p, {}), {"a": 1})
        with open(self.p, "w", encoding="utf-8", newline="\n") as f:
            f.write('{"a": 2}')
        self.assertFalse(config.beat(self.p, 1002.5))

    def test_never_a_whole_second_nor_the_date_of_a_write(self):
        config.write_json(self.p, {"a": 1})
        self.assertTrue(config.beat(self.p, 1000.0))
        self.assertEqual(config.beaten(self.p), 999.999)
        os.utime(self.p, ns=(1000 * 10**9, 1000 * 10**9))
        self.assertIsNone(config.beaten(self.p))
        os.utime(self.p, ns=(1000 * 10**9 + 1234567, 1000 * 10**9 + 1234567))
        self.assertIsNone(config.beaten(self.p))
        self.assertIsNone(config.beaten(self.p + ".no"))

    def test_a_file_put_in_its_place_meanwhile_is_written_whole(self):
        config.write_json(self.p, {"a": 1})
        real = os.utime

        def swapped(path, **k):
            os.replace(self.put("other", '{"a": 1}'), self.p)
            return real(path, **k)
        self.patch(os, "utime", swapped)
        self.assertFalse(config.beat(self.p, 1000.5))

    def test_a_disk_with_whole_seconds_does_not_count(self):
        config.write_json(self.p, {"a": 1})
        real = os.utime
        self.patch(os, "utime", lambda path, ns, **k: real(path, ns=tuple(n // 10**9 * 10**9 for n in ns), **k))
        self.assertFalse(config.beat(self.p, 1000.5))

    def _dns(self):
        self.patch(dnstunnel, "_resolved", {})
        self.patch(dnstunnel, "_coverage", [[1000.0, 1000.0]])
        self.patch(dnstunnel, "_persist", {"at": 0.0, "loaded": True, "said": None, "whole": 0.0})

    def _seen(self, t):
        dnstunnel._coverage[-1][1] = t
        dnstunnel.persist(t)

    def test_the_dns_of_the_guard_writes_only_what_is_new(self):
        self._dns()
        for t in (1000.0, 1010.0, 1020.0):
            self._seen(t)
        self.assertEqual(self.writes, ["dns_seen.json"])
        dnstunnel._resolved["192.0.2.1"] = ("a.example.net", 1025.0)
        self._seen(1030.0)
        self.assertEqual(len(self.writes), 2)   # una respuesta nueva, entero
        self._seen(1040.0)
        dnstunnel._coverage.append([1045.0, 1050.0])
        dnstunnel.persist(1050.0)
        self.assertEqual(len(self.writes), 3)   # otro tramo, entero
        self._seen(1349.0)
        self.assertEqual(len(self.writes), 3)
        self._seen(1360.0)
        self.assertEqual(len(self.writes), 4)   # y a los 5 min
        self._seen(1100.0)
        self.assertEqual(len(self.writes), 5)   # el reloj volvió atrás

    def test_another_guard_goes_on_from_the_last_beat(self):
        self._dns()
        for t in (1000.0, 1010.0, 1020.5):
            self._seen(t)
        self.assertTrue(dnsearly.guard_watching(1021.0))
        self.assertFalse(dnsearly.guard_watching(1020.5 + 3600))
        self.patch(dnstunnel, "_coverage", [[1030.0, 1030.0]])
        dnstunnel._persist["loaded"] = False
        dnstunnel.load(1030.0)
        self.assertEqual(dnstunnel._coverage[0], [1000.0, 1020.5])

    def _watch(self, clock):
        self.patch(dnsearly, "boot_id", lambda: "b1")
        w = dnsearly.Watch(now=lambda: clock[0])
        self.patch(w, "snapshot", lambda: {
            "v": dnsearly.FORMAT, "boot": "b1", "at": clock[0], "resolved": dict(w.resolved), "coverage":
            [list(s) for s in w.spans], "listening": self.listening, "bound": True, "error": None, "before_at": None,
            "before": []})
        w.spans = [[1000.0, 1000.0]]
        return w

    def test_the_watch_from_the_start_beats_only_while_it_listens(self):
        self.listening, clock = True, [1000.0]
        w = self._watch(clock)
        w.persist()
        for t in (1060.5, 1120.5):
            clock[0] = w.spans[-1][1] = t
            self.assertTrue(w.persist())
        self.assertEqual(self.writes, ["dns_early.json"])
        raw = dnsearly.stretch(config.read_json(w.path, {}), config.beaten(w.path))
        self.assertEqual((raw["at"], raw["coverage"]), (1120.5, [[1000.0, 1120.5]]))
        clock[0] = 1181.0   # el tramo no llega hasta ahora: no se late
        w.persist()
        self.assertEqual(len(self.writes), 2)
        self.listening = False
        clock[0] = w.spans[-1][1] = 1242.0
        w.persist()
        clock[0] = w.spans[-1][1] = 1303.0
        w.persist()
        self.assertEqual(len(self.writes), 4)   # sin escuchar, siempre entero
        self.assertEqual(dnsearly.stretch({"listening": False, "at": 1.0, "coverage": [[0.0, 1.0]]}, 9.5)["at"], 1.0)

    def test_the_watch_writes_whole_when_forced_and_every_five_minutes(self):
        self.listening, clock = True, [1000.0]
        w = self._watch(clock)
        for t, force in ((1000.0, False), (1001.0, True), (1062.0, False), (1290.0, False), (1351.0, False)):
            clock[0] = w.spans[-1][1] = t
            w.persist(force=force)
        self.assertEqual(len(self.writes), 3)   # el primero, el forzado y el de los 5 min

    def test_the_guard_beats_in_its_window_and_the_cli_sees_it(self):
        self.addCleanup(canaryops._reset_for_tests)
        me, now = os.getpid(), time.time()
        canaryops._write({"windows": [{"pid": 7, "from": 1.0, "to": 5.0, "guard": True, "beat": 5.0},
                                      {"pid": me, "from": now - 900, "to": None, "guard": True, "beat": now - 900}]})
        self.assertFalse(canaryops._guardian_alive())
        n = len(self.writes)
        canaryops._beat_window(me, now)
        self.assertEqual(len(self.writes), n)
        self.assertTrue(canaryops._guardian_alive())
        ws = canaryops._read()["windows"]
        self.assertEqual(ws[0]["beat"], 5.0)            # la de otro que ya se cerró no cambia
        self.assertAlmostEqual(ws[1]["beat"], now, 1)
        canaryops._beat_window(me, now - 1000)          # el reloj volvió atrás: manda lo último
        self.assertAlmostEqual(canaryops._read()["windows"][1]["beat"], now - 1000, 1)
        other = config.read_json(canaryops._path(), {})  # la CLI escribe en medio: el latido, dentro
        with open(canaryops._path(), "w", encoding="utf-8", newline="\n") as f:
            f.write(config.json.dumps(dict(other, requests=[{"id": "r"}])))
        canaryops._beat_window(me, now + 0.5)
        self.assertEqual(len(self.writes), n + 1)
        self.assertEqual(canaryops._read()["requests"], [{"id": "r"}])
        canaryops._beat_window(me + 1, now)             # el pid de otro: nunca por la fecha
        self.assertEqual(len(self.writes), n + 2)


class TheCalmOfTheGate(Tmp):
    """La vuelta entera del gate, solo si cambió algo de lo que mira, o pasados CALM_S."""

    def setUp(self):
        super().setUp()
        self.now = 1000.0
        self.patch(gatecalm, "time", mock.Mock(monotonic=lambda: self.now, time=lambda: self.now))
        self.look = {"arx.service": ("/g", 0, [10]), "arx-gate.service": ("/k", 0, [20]), "arx-dnsearly.service": None}
        self.mains = {"arx.service": 10, "arx-gate.service": 20}
        self.births = {10: 5, 20: 6, 11: 7}
        self.procs = {10: 1, 20: 2}
        self.files, self.gen, self.unlike, self.crash = ("a",), 7, [], (False, False)
        self.exes, self.kdump, self.stale, self.resting, self.user = {}, False, False, False, 40
        sp = selfprotect
        self.patch(sp, "unit_view", lambda: mock.Mock(look=self.look.get))
        self.patch(sp, "_systemd_main", lambda u: self.mains.get(u))
        self.known = dict(self.mains)
        self.patch(sp, "_main_pid", lambda u: self.known.get(u))
        self.patch(sp, "_stat", lambda pid: (1, self.births[pid]))
        self.patch(sp, "unit_cache_stale", lambda: self.stale)
        for name in ("_forged", "_ambiguous", "_refused"):
            self.patch(sp, name, {})
        self.patch(sweepwatch, "files", lambda *a: self.files)
        self.patch(sweepwatch, "mounts", self.mounts)
        self.patch(config, "disk_resting", lambda: self.resting)
        self.patch(modguard, "crash_kernel", lambda: self.crash)
        self.patch(modguard, "user_slice_id", lambda: self.user)
        self.patch(kdumpid, "present", lambda: self.kdump)
        self.patch(peerid, "unlike", lambda: self.unlike)
        self.patch(tpmusers, "exe_stats", lambda: self.exes)
        self.fds = [3, 4]
        self.k = mock.Mock(spec=["cfg", "sg", "sec", "mg", "rl", "why", "mg_why", "rl_why", "sec_state", "totp_wait",
                                 "accts_unknown", "watch", "unlocked_until", "mod_unlocked_until", "_arx_fds",
                                 "slice_who", "_units_ready", "_record_behind"])
        k = self.k
        self.ready = self.behind = False
        k._record_behind = lambda sec: self.behind
        k._units_ready = lambda: self.ready
        k.__dict__["known"] = self.units = mock.Mock(tools=frozenset())
        k.slice_who = None
        k.cfg, k.why, k.mg_why, k.rl_why, k.sec_state = {}, None, None, None, "kernel"
        k.sg, k.sec, k.mg, k.rl = mock.Mock(tpm_guarded=True), mock.Mock(created=False, unheld={}), object(), object()
        k.totp_wait = k.accts_unknown = None
        k.watch, k.unlocked_until, k.mod_unlocked_until = {"config": {"since": None}}, 0.0, 0.0
        k._arx_fds = lambda: list(self.fds)
        self.patch(sp, "_window_left", lambda keeper, kind: 0.0)
        self.calm = gatecalm.Calm()

    def mounts(self):
        if isinstance(self.gen, Exception):
            raise self.gen
        return self.gen

    def turn(self, done=True):
        got = self.calm.start(self.k, self.procs)
        if not got and done:
            self.calm.done()
        self.now += 2
        return got

    def settle(self):
        self.turn()
        self.assertTrue(self.turn())

    def test_the_same_until_the_time_comes(self):
        self.assertFalse(self.turn())
        got = [self.turn() for _ in range(int(gatecalm.CALM_S / 2))]
        self.assertEqual(got, [True] * (len(got) - 1) + [False])

    def test_its_own_state_written_again_is_not_a_change(self):
        self.patch(config, "state_dir", lambda: pathlib.Path(self.d))
        path = pathlib.Path(self.d) / accounts.GATE_STATE

        def write(text, own=True):
            path.unlink(missing_ok=True)
            self.put(path.name, text)
            if own:
                self.k._auth_sig = hashlib.sha256(text.encode()).hexdigest()

        def link():
            path.unlink()
            path.symlink_to(self.put("other", "three"))
        for name, change in (("content", lambda: write("three", own=False)), ("mode", lambda: path.chmod(0o604)),
                             ("gone", path.unlink), ("link", link)):
            with self.subTest(name):
                write("one")
                self.calm = gatecalm.Calm()
                self.settle()
                write("two")                            # aunque sea de ahora mismo
                self.assertTrue(self.turn())
                change()
                self.assertFalse(self.turn())
        write("one")
        self.settle()
        write("four", own=False)                        # nadie la repone: dicho una vez, y otra vez en calma
        self.assertFalse(self.turn())
        self.assertTrue(self.turn())

    def test_what_the_guardian_announces_each_sweep_is_not_a_change(self):
        service = mock.Mock(side_effect=lambda pid: pid == 10)
        self.patch(selfprotect, "is_service", service)
        self.settle()
        for op in ("manifest_begin", "manifest_commit"):
            self.calm.note(op, 10)
            self.assertTrue(self.turn(), op)
            for pid in (11, None):                       # de una orden, o sin saber de quién
                self.calm.note(op, pid)
                self.assertFalse(self.turn(), (op, pid))
                self.assertTrue(self.turn())
        self.calm.note("manifest_seed", 10)
        self.assertFalse(self.turn())

    def test_each_signal_is_seen_in_that_turn(self):
        def birth():
            self.births[10] = 99

        def born():
            self.procs[11] = 1
            self.look["arx.service"] = ("/g", 0, [10, 11])

        def cfg():
            self.k.cfg = {}

        def crash():
            self.crash = (True, True)

        def put(name, value):
            return lambda: setattr(self, name, value)
        for name, change in {
                "birth": birth, "born": born, "cfg": cfg, "crash": crash, "kdump": put("kdump", True),
                "mounts": put("gen", 8), "files": put("files", ("b",)), "fds": put("fds", [3, 5]),
                "user": put("user", 41), "unlike": put("unlike", [(9, 9)]), "tpm": put("exes", {"/x": (1, 2, 3)}),
                "cgroup": lambda: self.look.update({"arx.service": ("/otro", 0, [10, 11])}),
                "checked": lambda: self.known.update({"arx.service": 11}),
                "main": lambda: self.mains.update({"arx-gate.service": 10}),
                "watch": lambda: self.look.update({"arx-dnsearly.service": ("/d", 0, [20])}),
                "kubelet": lambda: setattr(self.k, "slice_who", "kubelet"),
                "ready": put("ready", True), "tools": lambda: setattr(self.units, "tools", frozenset({b"k"})),
                "asked": lambda: self.calm.note("unlock")}.items():
            with self.subTest(name=name):
                self.settle()
                change()
                self.assertFalse(self.turn())
                self.assertTrue(self.turn())

    def test_one_that_ended_meanwhile_is_a_change_not_an_error(self):
        self.settle()
        self.patch(selfprotect, "_stat", lambda pid: None if pid == 10 else (1, self.births[pid]))
        with mock.patch.object(gatecalm.vitals, "swallowed") as told:
            self.assertFalse(self.turn())
        told.assert_not_called()

    def test_no_calm_while_something_is_pending(self):
        k = self.k

        def attr(where, name, value):
            old = getattr(where, name, None)
            return lambda: setattr(where, name, value), lambda: setattr(where, name, old)

        def entry(where, name, value):
            return lambda: where.update({name: value}), lambda: where.pop(name)
        cases = [attr(k, name, None) for name in ("sg", "sec", "mg", "rl")]
        cases += [attr(k, name, "x") for name in ("why", "mg_why", "rl_why", "sec_state", "totp_wait", "accts_unknown")]
        cases += [attr(k, name, True) for name in (
            "_auth_recheck", "_adopt_unverified", "_kernel_due", "_exiting", "_auth_later", "_put_later", "_guard_hold",
            "auth_unsaved", "_unsure", "kexec_open", "crash_down")]
        cases += [attr(k, "unlocked_until", 1e9), attr(k, "mod_unlocked_until", 1e9), attr(k.sec, "created", True),
                  attr(k.sec, "unheld", {1: 1}), attr(self, "stale", True), attr(self, "resting", True),
                  attr(self, "behind", True), attr(self, "gen", OSError("x")), attr(self, "files", (statsig._Racy(),))]
        cases += [entry(k.watch, "mode", {"since": 3.0}), entry(selfprotect._forged, "u", 1),
                  entry(selfprotect._ambiguous, "u", [1]), entry(selfprotect._refused, "u", {1: "x"})]
        old = self.look["arx.service"]
        cases += [(lambda got=got: self.look.update({"arx.service": got}), lambda: self.look.update({"arx.service": old}))
                  for got in (("/g", 1, [10]), ("/g", 0, None), ("/g", 0, [10, 66]), None)]
        for n, (on, off) in enumerate(cases):
            with self.subTest(n=n):
                self.settle()
                on()
                self.assertEqual([self.turn() for _ in range(3)], [False] * 3)
                off()
                self.turn()

    def test_at_rest_the_gate_that_made_its_set_is_calm(self):
        """El gate recién instalado hace su propio conjunto y `created` se queda puesto mientras vive: en reposo, nueve de
        cada diez vueltas tienen que ser en calma igual que las del que lo recibió."""
        disk = {}

        def turns(n):
            got = []
            for _ in range(n):
                got.append(self.calm.start(k, self.procs))
                if not got[-1]:
                    k._record_set()          # lo que hace la vuelta entera (_sync_secrets)
                    self.calm.done()
                self.now += 2
            return got
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        for name in ("cfg", "why", "mg_why", "rl_why", "sec_state", "sg", "mg", "rl", "totp_wait", "accts_unknown",
                     "watch", "unlocked_until", "mod_unlocked_until"):
            setattr(k, name, getattr(self.k, name))
        k._arx_fds, k.auth = lambda: [3], {}
        k.sec = mock.Mock(created=True, pinned=True, path="/sys/fs/bpf/arx/set1", unheld={})
        k._persist_auth = lambda now=False: None                    # no se pudo guardar: ninguna calma
        self.patch(selfprotect, "set_ids", lambda path: {"m": 1})
        self.patch(selfprotect, "_boot_id", lambda: "b")
        self.patch(selfprotect, "gate_record", lambda key="set": disk.get(key))
        self.assertEqual(turns(20), [False] * 20)
        self.assertEqual(self.calm.because, {"created": 20})
        k._persist_auth = lambda now=False: disk.update(k.auth)     # ya se puede
        k._record_retry_at = 0.0
        turns(3)
        got = turns(100)
        self.assertGreaterEqual(got.count(True), 88, self.calm.because)
        k.sec.path = "/sys/fs/bpf/arx/set2"                         # otro conjunto: hasta que conste, no
        self.assertFalse(self.calm.start(k, self.procs))
        self.assertEqual(gatecalm.pending(k), ["created"])

    def test_a_window_open_is_no_calm(self):
        for kind in ("unlock", "mod_unlock"):
            self.settle()
            with mock.patch.object(selfprotect, "_window_left", lambda k, what, kind=kind: 5.0 if what == kind else 0.0):
                self.assertFalse(self.turn())
            self.turn()

    def test_a_turn_that_did_not_finish_is_not_the_last(self):
        self.settle()
        self.gen = 8
        self.assertFalse(self.turn(done=False))
        self.gen = 7
        self.assertFalse(self.turn(done=False))
        self.assertFalse(self.turn())
        self.assertTrue(self.turn())

    def test_what_is_asked_during_the_turn_is_looked_at_in_the_next(self):
        self.assertFalse(self.calm.start(self.k, self.procs))
        self.calm.note("unlock")
        self.calm.done()
        self.assertFalse(self.turn())
        self.settle()
        for op in gatecalm.ONLY_ASKS:
            self.calm.note(op)
        self.assertTrue(self.turn())
        for op in ("kcover_state", "accounts_told", "guard_says", "units_told", "accounts_followed", "returned_seen", "unlock"):
            self.calm.note(op)
            self.assertFalse(self.turn(), op)
            self.assertTrue(self.turn(), op)

    def test_what_the_guardian_asks_at_rest_leaves_the_turn_calm(self):
        """La configuración avalada y lo que el núcleo marca como de contenedor: contestarlo no cambia nada del gate."""
        k = mock.Mock(files={"config": {"sha256": "a" * 64, "content": "{}"}}, _strict_files={},
                      lin=mock.Mock(loaded={"exec": 1}, why={}))
        k.lin.contained.return_value = [7]
        before = (dict(k.files), dict(k.lin.loaded))
        with mock.patch.object(selfprotect, "_peer_is_root", lambda pid: True):
            for op in ("config", "config_gen"):
                self.assertTrue(selfprotect.Keeper._config_reply(k, op, 1, True)["ok"])
        self.assertEqual(selfprotect.Keeper._lineage_reply(k), {"ok": True, "contained": [7]})
        self.assertEqual((k.files, k.lin.loaded), before)
        self.assertEqual([c[0] for c in k.mock_calls if c[0] != "lin.contained"], [])
        self.settle()
        for op in ("config", "config_gen", "lineage"):
            self.calm.note(op)
            self.assertTrue(self.turn(), op)

    def test_what_the_gate_does_in_each_turn(self):
        whole = {"_identity_events", "_sweep_foreign", "_sync_modules", "watch_files", "watch_auth_file", "_sync_totp",
                 "_sync_cgfiles", "_sync_arx_files", "_sync_tpm", "_sync_secrets", "_sync_readers"}
        always = {"_arx_procs", "_audit_units", "_guardian_hold", "_dest_watch", "_sync_binds", "_sync_dns",
                  "_sync_lineage", "_recheck_auth", "_close_ended_windows", "_package_tx_check", "_window_resumed"}
        only_calm = {"_crash_kernel_gone", "_sight_check", "_write_waiting", "_tree_sync"}
        for calm in (False, True):
            with self.subTest(calm=calm):
                k = mock.MagicMock()
                k.cfg, k.shutdown_power, k.unlocked_until = {"protect": {"enabled": True}}, None, 0.0
                k._calm.return_value.start.return_value = calm
                k.sg.tpm_guarded = True
                selfprotect.Keeper.sync(k)
                did = {c[0] for c in k.method_calls}
                self.assertEqual(did & (whole | only_calm), only_calm if calm else whole)
                self.assertEqual(did & always, always)
                self.assertEqual(k._calm.return_value.done.called, not calm)
                self.assertEqual(k.sg.protect.called, not calm)
                self.assertTrue(k.sg.allow_systemd.called)

    def test_a_turn_with_a_part_that_failed_is_done_again(self):
        for part in ("_sweep_foreign", "watch_files", "_sync_cgfiles", "_sync_secrets", "_sync_readers"):
            with self.subTest(part=part):
                k = mock.MagicMock()
                k.cfg, k.shutdown_power, k.unlocked_until = {"protect": {"enabled": True}}, None, 0.0
                k._calm.return_value.start.return_value = False
                getattr(k, part).side_effect = OSError(5, "x")
                with mock.patch.object(vitals, "swallowed"):
                    selfprotect.Keeper.sync(k)
                self.assertTrue(getattr(k, part).called)
                self.assertFalse(k._calm.return_value.done.called)

    def test_a_failure_that_passed_is_no_longer_the_reason(self):
        k = mock.MagicMock()
        k.cfg, k.shutdown_power, k.unlocked_until = {"protect": {"enabled": True}}, None, 0.0
        k._calm.return_value.start.return_value = False
        k.sg.protect.side_effect = OSError(5, "x")
        selfprotect.Keeper.sync(k)
        self.assertEqual(k.why_code, "error")
        self.assertIn("OSError", k.why)
        k.sg.protect.side_effect = None
        selfprotect.Keeper.sync(k)
        self.assertEqual((k.why, k.why_code), (None, None))
        k.why, k.why_code = "socket: x", None       # lo de otra parte, como estaba
        selfprotect.Keeper.sync(k)
        self.assertEqual(k.why, "socket: x")

    def test_every_request_is_noted_before_and_after(self):
        k, seen = mock.MagicMock(), []
        k._calm.return_value.note.side_effect = lambda op, pid=None: seen.append(op)
        k._answer.side_effect = lambda *a: seen.append("answer") or 1 / 0
        c = mock.Mock()
        c.recv.return_value = b'{"op": "unlock"}\n'
        with self.assertRaises(ZeroDivisionError):
            selfprotect.Keeper._handle_request(k, c, 1)
        self.assertEqual(seen, ["unlock", "answer", "unlock"])
        for op in ([], {}, None, 3):         # lo que no es una petición no la rompe, y cuenta
            before = self.calm.asked
            self.calm.note(op)
            self.assertEqual(self.calm.asked, before + 1)

    def test_the_clock_back_is_a_whole_turn(self):
        self.settle()
        self.now -= 100
        self.assertFalse(self.turn())


class TheWindowOfTheModulesAtRest(Tmp):

    def test_a_window_opened_after_the_server_woke_stays_open(self):
        """Volver de la suspensión se ve en la primera vuelta, también en calma: no cierra lo que se abra después."""
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.mod_unlocked_until, k.mod_window, k._mod_unlocked_by = 0.0, None, None
        k._event = mock.Mock()
        now = time.time()
        me = mock.MagicMock()
        me.cfg, me.shutdown_power, me.unlocked_until = {"protect": {"enabled": True}}, None, 0.0
        me._calm.return_value.start.return_value = True
        me._window_resumed.side_effect = k._window_resumed
        slept = [10.0]
        with mock.patch.object(selfprotect, "_suspended", lambda: slept[0]):
            selfprotect.Keeper.sync(me)
            slept[0] = 900.0
            selfprotect.Keeper.sync(me)
            self.assertEqual(k.susp_seen, 900.0)
            k.mod_unlocked_until = now + 600
            selfprotect.Keeper.sync(me)
        self.assertGreater(k.mod_unlocked_until, now + 500)
        k._event.assert_not_called()


class TheFilesOfTheCalm(Tmp):
    """Los ficheros de la señal son los mismos que miran las partes que la calma se salta."""

    def setUp(self):
        super().setUp()
        env = {"ARX_CONFIG_DIR": self.d + "/c", "ARX_STATE_DIR": self.d + "/s"}
        for path in env.values():
            os.makedirs(path)
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)

    def test_all_that_is_watched_is_in_the_signal(self):
        have = set(gatecalm._paths(None))
        for key in selfprotect.WATCHED:
            seen = []
            with mock.patch.object(statsig, "settling_at", lambda path, seen=seen: seen.append(str(path))):
                selfprotect._watch_sig(key)
            self.assertTrue(seen and set(seen) <= have, key)

    def test_where_a_link_leads_is_in_it_too(self):
        real = self.put("de-verdad")
        os.symlink(real, config.config_dir() / "accounts.json")
        self.assertIn(real, gatecalm._paths(None))


class TheBrakesOfTheGate(Tmp):
    """throttle_mark con los ficheros abiertos: la misma cuenta que abriéndolos, sin abrir nada en reposo."""

    def test_a_brake_of_any_level_is_seen_at_once_and_nothing_is_opened(self):
        from arx import cgroupfs
        from arx.modules import gate, selfprotect
        top = os.path.join(self.d, "cg", "arx.slice")
        unit = os.path.join(top, "gate.service")
        os.makedirs(unit)

        def events(d, n):
            with open(os.path.join(d, "memory.events"), "w", encoding="ascii", newline="\n") as f:
                f.write(f"low 0\nhigh {n}\nmax 1\noom 0\n")
        proc = os.path.join(self.d, "proc")
        os.mkdir(proc)
        with open(os.path.join(proc, "cgroup"), "w", encoding="ascii", newline="\n") as f:
            f.write("0::/arx.slice/gate.service\n")
        events(top, 0)
        events(unit, 0)
        kept, opens, real = cgroupfs.KeptFiles(), [], selfprotect._cg_at
        self.addCleanup(kept.close)
        with mock.patch.object(selfprotect, "_cg_at", lambda p: opens.append(p) or real(p)):
            def mark():
                return gate.throttle_mark(os.path.join(self.d, "cg"), proc, kept)
            self.assertEqual(mark(), 2)
            first = len(opens)
            self.assertEqual(first, 2)
            self.assertEqual(mark(), 2)
            events(unit, 5)
            self.assertEqual(mark(), 7)
            events(top, 30)
            self.assertEqual(mark(), 37)
            self.assertEqual(len(opens), first)

    def test_moved_to_another_cgroup_its_counts_are_the_new_ones(self):
        from arx import cgroupfs
        from arx.modules import gate
        for name, n in (("a", 3), ("b", 8)):
            os.makedirs(os.path.join(self.d, "cg", name))
            with open(os.path.join(self.d, "cg", name, "memory.events"), "w", encoding="ascii", newline="\n") as f:
                f.write(f"high {n}\nmax 0\n")
        kept = cgroupfs.KeptFiles()
        self.addCleanup(kept.close)
        for name, n in (("a", 3), ("b", 8)):
            with open(os.path.join(self.d, "cgroup"), "w", encoding="ascii", newline="\n") as f:
                f.write(f"0::/{name}\n")
            self.assertEqual(gate.throttle_mark(os.path.join(self.d, "cg"), self.d, kept), n)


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


class TheListsAnswerForDpkg(unittest.TestCase):
    """El dueño de una ruta sale de las listas de dpkg, sin lanzar `dpkg-query -S`; ante cualquier duda, se lanza."""

    def setUp(self):
        from arx.modules import pkgdb
        from dpkgfake import fake_world
        import _settled
        self.db = pkgdb
        self.fake = fake_world(self)
        self.info = os.path.join(self.fake.dir, "info")
        os.mkdir(self.info)
        p = mock.patch.object(pkgdb, "INFO_DIR", self.info)
        p.start()
        self.addCleanup(p.stop)
        self.package("cron", "/usr/sbin/cron", "/usr/share/doc/cron")
        self.package("nginx", "/usr/sbin/nginx")
        _settled.start(self)

    def package(self, name, *owns):
        self.fake.install(name, "1", owns=owns)
        self.write(name, *owns)

    def write(self, name, *owns):
        with open(os.path.join(self.info, name + ".list"), "w") as f:
            f.write("".join(p + "\n" for p in ("/.", *owns)))

    def searches(self):
        return self.fake.count("search")

    def test_owners_without_asking_dpkg(self):
        self.assertEqual(self.db.owners(["/usr/sbin/cron", "/usr/sbin/nginx", "/usr/sbin/cro", "/opt/x"]),
                         {"/usr/sbin/cron": "cron", "/usr/sbin/nginx": "nginx", "/usr/sbin/cro": None, "/opt/x": None})
        self.assertEqual(self.searches(), 0)

    def test_many_paths_get_the_same_answer(self):
        paths = [f"/opt/{i}" for i in range(self.db.FEW_PATHS + 5)]
        got = self.db.owners([*paths, "/usr/sbin/cron"])
        self.assertEqual({p: o for p, o in got.items() if o}, {"/usr/sbin/cron": "cron"})
        self.assertEqual(self.searches(), 0)

    def test_the_first_and_the_last_line_count(self):
        with open(os.path.join(self.info, "cron.list"), "w") as f:
            f.write("/first\n/usr/sbin/cron\n/last")
        self.assertEqual(self.db.owners(["/first", "/last"]), {"/first": "cron", "/last": "cron"})

    def test_a_list_of_no_installed_package_makes_nobody_an_owner(self):
        self.write("ghost", "/opt/ghost")
        self.assertEqual(self.db.owners(["/opt/ghost"]), {"/opt/ghost": None})
        self.assertEqual(self.searches(), 1)

    def test_a_list_that_cannot_be_read_asks_dpkg(self):
        os.mkdir(os.path.join(self.info, "broken.list"))
        self.assertEqual(self.db.owners(["/usr/sbin/cron"]), {"/usr/sbin/cron": "cron"})
        self.assertEqual(self.searches(), 1)

    def test_the_lists_of_another_base_do_not_answer(self):
        self.write("cron", "/opt/other")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(self.db, "INFO_DIR", d):
            self.assertEqual(self.db.owners(["/usr/sbin/cron"]), {"/usr/sbin/cron": "cron"})
        self.assertEqual(self.searches(), 1)

    def test_there_is_no_limit_of_scans_for_who_can_ask_dpkg(self):
        for i in range(self.db.LIST_SCANS_PER_MIN * 2):
            self.db.owners([f"/opt/{i}"])
        self.assertEqual(self.searches(), 0)


class TheListsOfAnArchitecture(Tmp):
    def test_the_folder_of_dpkg_is_listed_when_it_changes(self):
        info = os.path.join(self.d, "info[1]")
        os.mkdir(info)

        def put(name):
            with open(os.path.join(info, name), "w") as f:
                f.write("x\n")
            return os.path.join(info, name)
        one = put("libc6:arm64.md5sums")
        put("bash.md5sums")
        lists, real = [], provenance.glob.glob
        later = [10 * 10 ** 9]
        with mock.patch.object(provenance, "DPKG_INFO", info), mock.patch.dict(provenance._multiarch, clear=True), \
                mock.patch.object(statsig, "_clock", lambda: time.time_ns() + later[0]), \
                mock.patch.object(provenance.glob, "glob", lambda p: (lists.append(p), real(p))[1]):
            for _ in range(3):
                self.assertEqual(provenance._md5sums_files("libc6"), [f"{info}/libc6.md5sums", one])
                self.assertEqual(provenance._md5sums_files("bash"), [f"{info}/bash.md5sums"])
                self.assertEqual(provenance._md5sums_files("libc6:amd64"),
                                 [f"{info}/libc6:amd64.md5sums", f"{info}/libc6.md5sums"])
            self.assertEqual(len(lists), 1)
            time.sleep(0.02)
            two = put("libc6:amd64.md5sums")                     # uno más: se ve en la pregunta siguiente
            self.assertEqual(sorted(provenance._md5sums_files("libc6")[1:]), sorted([one, two]))
            time.sleep(0.02)
            os.unlink(one)
            self.assertEqual(provenance._md5sums_files("libc6")[1:], [two])
            later[0] = 0                                         # recién cambiada: se lista cada vez
            n = len(lists)
            provenance._md5sums_files("libc6")
            provenance._md5sums_files("libc6")
            self.assertEqual(len(lists), n + 2)
            os.rename(info, info + "-")
            self.assertEqual(provenance._md5sums_files("libc6"), [f"{info}/libc6.md5sums"])


class TheSecondOfTheKernelCover(unittest.TestCase):
    """Lo que el hilo de la cobertura del núcleo hacía cada segundo: ahora, en el segundo en que algo cambia."""

    def setUp(self):
        from arx.modules import kcover, kguard, selfprotect
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for n in ("status", "ping", "runc", "passwd"):
            with open(os.path.join(self.d, n), "w") as f:
                f.write("x")
            os.utime(os.path.join(self.d, n), (1, 1))
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.accounts = kguard.Accounts(judge=lambda uid: False, local_only=True)
        k.accounts.SOURCES = (self.at("passwd"),)
        k.fcap_paths, k._kc_at = [self.at("ping")], {"accounts": 0.0, "mounted": 0.0}
        k.kc = mock.Mock()
        k.kc.shield._runtime_paths = [self.at("runc"), self.at("crun")]
        self.watch = mock.Mock(quiet=mock.Mock(return_value=True))
        self.now = 1000.0
        for p in (mock.patch.object(kcover, "PKGDB_FILES", (self.at("status"), self.at("no"))),
                  mock.patch.object(kguard.time, "monotonic", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)

    def at(self, name):
        return os.path.join(self.d, name)

    def turns(self, seconds):
        """Las vueltas de `seconds` segundos, cinco por segundo; a qué hora se hizo lo de cada segundo."""
        did, end = [], self.now + seconds
        while self.now < end - 0.01:
            self.now = round(self.now + 0.2, 3)
            if self.now - self.k._kc_at["accounts"] >= 1.0 and self.k._second_due(self.watch, self.now):
                self.k._kc_at["accounts"] = self.now
                self.k.accounts.known.update(dict.fromkeys(self.k.accounts.seen))
                did.append(self.now)
        return did

    def test_at_rest_it_is_done_once_every_five_seconds(self):
        self.assertGreaterEqual(len(self.turns(5)), 4)          # la primera vez, y mientras las firmas se asientan
        self.turns(5)
        self.assertIn(len(self.turns(60)), (11, 12))

    def test_each_file_that_changes_is_seen_within_the_second(self):
        self.turns(20)
        for name in ("status", "ping", "runc", "passwd", "crun", "no"):
            with self.subTest(name):
                was = self.now
                with open(self.at(name), "a") as f:
                    f.write("y")
                did = self.turns(12)
                self.assertLessEqual(did[0] - was, 1.21)
                self.assertGreaterEqual(len([t for t in did if t - was <= 5]), 4)     # y otra vez hasta que se asienta
        for change in (lambda: os.chmod(self.at("ping"), 0o600), lambda: os.replace(self.at("crun"), self.at("runc")),
                       lambda: os.unlink(self.at("runc"))):
            was = self.now
            change()
            self.assertLessEqual(self.turns(12)[0] - was, 1.21)

    def test_what_is_pending_is_not_left_for_later(self):
        k = self.k
        self.turns(20)
        for ask in (lambda: k.accounts.tell([1000], []), lambda: k.accounts.seen.add(1234),
                    lambda: k._kc_at.update(accounts=-1e9), lambda: k._kc_at.update(accounts=0.0)):
            was = self.now
            ask()
            did = self.turns(3)
            self.assertTrue(did and did[0] - was <= 1.21, did)
            k.accounts._told_next = None
            self.turns(5)
        k.accounts.told, k.accounts._told_seen = {1000: True}, self.now - kguard_ttl() - 1
        self.assertGreaterEqual(len(self.turns(3)), 2)

    def test_without_the_notice_of_the_sessions_it_is_done_every_second(self):
        self.turns(20)
        self.watch.quiet.return_value = False
        self.assertGreaterEqual(len(self.turns(5)), 4)
        self.watch = object()
        self.assertGreaterEqual(len(self.turns(5)), 4)

    def test_the_watch_says_it_is_quiet_only_when_it_is(self):
        from arx.modules import kguard
        w = kguard.SliceWatch.__new__(kguard.SliceWatch)
        w.fd, w.moved, w.paths, w.wds, w.set_at = 3, False, ("/a", "/b"), {1: "/a", 2: "/b"}, self.now
        self.assertTrue(w.quiet())
        for name, bad in (("fd", -1), ("moved", True), ("wds", {2: "/b"}), ("set_at", self.now - 301)):
            with self.subTest(name), mock.patch.object(w, name, bad):
                self.assertFalse(w.quiet())


class TheLinksOfTheKernelCover(unittest.TestCase):
    def test_the_link_is_read_every_time_and_the_program_once(self):
        from arx.modules import kguard
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.links = [("open", 10, 11, "abc", 7), ("exec", 20, 21, "def", 8)]
        info = {10: {"prog_tag": "abc", "prog_id": 7}, 11: {"link_id": 1, "prog_id": 7},
                20: {"prog_tag": "def", "prog_id": 8}, 21: {"link_id": 2, "prog_id": 8}}
        read, now = [], [100.0]
        with mock.patch.object(kguard, "_fdinfo", lambda fd: read.append(fd) or info[fd]), \
                mock.patch.object(kguard.time, "monotonic", lambda: now[0]), \
                mock.patch.object(kguard, "kernel_link_ids", lambda: {1, 2}):
            self.assertEqual(kc.verify()["bad"], [])
            del read[:]
            self.assertEqual((kc.verify()["bad"], read), ([], [11, 21]))
            info[21] = {"link_id": 2, "prog_id": 9}
            self.assertEqual(kc.verify()["bad"], ["exec"])
            info[21] = {"link_id": 2, "prog_id": 8}
            info[20] = {}
            self.assertEqual(kc.verify()["bad"], ["exec"])        # el que no cuadró se lee otra vez entero
            info[20] = {"prog_tag": "def", "prog_id": 8}
            self.assertEqual(kc.verify()["bad"], [])
            now[0] += 301
            del read[:]
            kc.verify()
            self.assertEqual(read, [10, 11, 20, 21])

    def test_the_counter_is_the_one_of_its_map(self):
        import ctypes
        from arx.modules import bpflsm, kguard, kshield, modguard
        there = {5: 41, 6: 42, 7: 1, 9: 12}

        def sys_(cmd, attr):
            fd, key, value, flags = bpflsm._ELEM_ATTR.unpack(attr)
            self.assertEqual((cmd, flags, ctypes.c_uint32.from_address(key).value), (bpflsm.BPF_MAP_LOOKUP_ELEM, 0, 0))
            if there[fd] is None:
                raise bpflsm.BpfError(9, "x")
            ctypes.c_uint64.from_address(value).value = there[fd]
            return 0
        kc, lin = kguard.KernelCover.__new__(kguard.KernelCover), kshield.Lineage.__new__(kshield.Lineage)
        kc.seq_fd, kc.last_seq, lin.esc_seq_fd, lin.escapes_fd, lin.last_esc = 5, 3, 7, 8, 1
        with mock.patch.object(bpflsm, "_sys", sys_), mock.patch.object(bpflsm, "map_items", return_value={}) as items:
            self.assertEqual((kc.seq(), kc.seq()), (41, 41))
            there[5] = 43
            self.assertEqual(kc.seq(), 43)
            kc.seq_fd = 6
            self.assertEqual(kc.seq(), 42)
            there[6] = None
            self.assertEqual(kc.seq(), 3)                        # sin poder leerlo, lo último
            mg = modguard.ModGuard.__new__(modguard.ModGuard)
            mg.seq_fd, mg.last_seq = 9, 2
            self.assertEqual(mg.seq(), 12)
            there[9] = 13
            self.assertEqual(mg.seq(), 13)
            there[9] = None
            self.assertEqual(mg.seq(), 2)
            self.assertEqual((lin.escapes(), items.call_count), ([], 0))
            there[7] = None
            lin.escapes()
            self.assertEqual(items.call_count, 1)                # y aquí se mira lo que haya

    @unittest.skipUnless(os.path.exists("/proc/self/task"), "needs /proc")
    def test_the_children_of_every_thread_are_found(self):
        import subprocess
        import threading
        from arx.modules import selfprotect
        kids, ready, done = [], threading.Event(), threading.Event()

        def another():
            kids.append(subprocess.Popen(["sleep", "30"]))
            ready.set()
            done.wait(20)                                       # el hijo es de este hilo mientras siga
        t = threading.Thread(target=another)
        t.start()
        try:
            self.assertTrue(ready.wait(10))
            kids.append(subprocess.Popen(["sleep", "30"]))
            self.assertLessEqual({k.pid for k in kids}, set(selfprotect._children(os.getpid())))
        finally:
            done.set()
            t.join()
            for k in kids:
                k.kill()
                k.wait()
        self.assertEqual(selfprotect._children(kids[0].pid), [])

    def test_the_configuration_of_the_kernel_is_read_once_for_each_kernel(self):
        from arx.modules import kshield
        told = os.path.join(tempfile.mkdtemp(), "c")
        self.addCleanup(shutil.rmtree, os.path.dirname(told), True)
        with open(told, "w") as f:
            f.write("CONFIG_STRICT_DEVMEM=y\n")
        real, rel, there = open, ["1.test"], [False]

        def fake(p, *a, **k):
            if str(p) == f"/boot/config-{rel[0]}" and there[0]:
                return real(told, *a, **k)
            raise FileNotFoundError(p)
        with mock.patch.dict(kshield._devmem, clear=True), mock.patch("builtins.open", fake), \
                mock.patch.object(kshield.os, "uname", lambda: mock.Mock(release=rel[0])):
            self.assertIsNone(kshield.strict_devmem())           # no se supo: se pregunta otra vez
            there[0] = True
            self.assertIs(kshield.strict_devmem(), True)
            with real(told, "w") as f:
                f.write("# CONFIG_STRICT_DEVMEM is not set\n")
            self.assertIs(kshield.strict_devmem(), True)
            rel[0] = "2.test"
            self.assertIs(kshield.strict_devmem(), False)


def kguard_ttl():
    from arx.modules import kguard
    return kguard.TOLD_TTL_S


if __name__ == "__main__":
    unittest.main()

"""Un disco que se desmonta y vuelve a montarse en el mismo sitio, él u otro, se vigila otra vez: el núcleo quita sus marcas."""
import collections
import contextlib
import ctypes
import errno
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import config, textio  # noqa: E402
from arx.modules import authorwatch, depinstall, execfanwatch, fanfd, gate, privwatch, ransomcanary, ransomware, webrce, weblog  # noqa: E402

ADD, REMOVE, FLUSH = 0x1, 0x2, 0x80


class Kernel:
    """Las marcas de un grupo como las lleva el núcleo: quitar un aviso que no está no cambia nada; sin marca, ENOENT."""

    def __init__(self):
        self.marks, self.added = {}, []

    def fanotify_mark(self, fd, flags, mask, _at, path):
        if flags & FLUSH:
            return 0
        key = (fd, os.fsdecode(path))
        if flags & ADD:
            self.marks[key] = self.marks.get(key, 0) | mask
            self.added.append(key[1])
            return 0
        if key not in self.marks:
            ctypes.set_errno(errno.ENOENT)
            return -1
        self.marks[key] &= ~mask
        return 0

    def unmounted(self, top):
        self.marks = {k: m for k, m in self.marks.items() if k[1] != top and not k[1].startswith(top + "/")}

    def on(self, fd):
        return sorted(p for f, p in self.marks if f == fd)


def table(*rows):
    return config.parse_mountinfo("".join(f"{r}\n" for r in rows))


ROOT = "30 1 8:1 / / rw - ext4 /dev/sda1 rw"
DISK = "41 30 8:16 / /srv rw - ext4 /dev/sdb rw"


class TheQuestion(unittest.TestCase):
    def test_asking_changes_nothing(self):
        k = Kernel()
        self.assertFalse(fanfd.held(k, 5, 0x100, "/srv"))
        k.fanotify_mark(5, ADD | 0x100, 0x8, -100, b"/srv")
        before = dict(k.marks)
        self.assertTrue(fanfd.held(k, 5, 0x100, "/srv"))
        self.assertEqual(k.marks, before)
        k.unmounted("/srv")
        self.assertFalse(fanfd.held(k, 5, 0x100, "/srv"))

    def test_another_answer_is_not_a_lost_mark(self):
        def says(*_a):
            ctypes.set_errno(errno.EACCES)
            return -1
        self.assertTrue(fanfd.held(types.SimpleNamespace(fanotify_mark=says), 5, 0, "/srv"))


class AnotherDiskInItsPlace(unittest.TestCase):
    def setUp(self):
        self.m, self.was = ransomcanary.Mounts(), ransomcanary.mounts_seen[0]
        self.names, self.now, self.asked = {41: "uuid-1", 30: "uuid-0"}, table(ROOT, DISK), []
        for p in (mock.patch.object(config, "mount_table", lambda *a: self.now),
                  mock.patch.object(ransomcanary, "_fs_id", lambda m: self.asked.append(m["id"]) or self.names[m["id"]])):
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual([self.look(), self.look()], [False, False])

    def look(self):
        return self.m.changed(["/srv"])

    def test_with_the_same_number_and_name(self):
        self.now, self.names[41] = table(ROOT, DISK), "uuid-2"
        self.assertEqual([self.look(), self.look(), self.look()], [True, False, False])
        self.assertEqual(ransomcanary.mounts_seen[0], self.was + 1)

    def test_udev_writes_its_name_later(self):
        self.now, self.names[41] = table(ROOT, DISK), ""
        self.assertFalse(self.look())
        self.names[41] = "uuid-2"
        self.assertEqual([self.look(), self.look()], [True, False])

    def test_the_same_one_back_is_no_change(self):
        for name in ("", "uuid-1"):
            self.now, self.names[41] = table(ROOT, DISK), name
            self.assertEqual([self.look(), self.look()], [False, False], name)

    def test_without_mounts_nobody_is_asked(self):
        del self.asked[:]
        self.assertFalse(self.look())
        self.assertEqual(self.asked, [])

    def test_only_disks_have_a_name(self):
        del self.asked[:]
        self.now = table(ROOT, DISK, "42 41 0:50 / /srv/net rw - nfs4 h:/x rw", "43 41 0:51 / /srv/mem rw - tmpfs tmpfs rw")
        self.assertTrue(self.look())
        self.assertEqual(self.asked, [41])


class TheWatcherOfData(unittest.TestCase):
    def setUp(self):
        self.k, self.wanted, self.now, self.baits = Kernel(), ["/", "/srv"], table(ROOT, DISK), []
        was = dict(ransomware._watch), dict(ransomware._state)
        self.addCleanup(lambda: (ransomware._watch.update(was[0]), ransomware._state.update(was[1])))
        fd, baits = tempfile.mkstemp()
        os.close(fd)
        self.addCleanup(os.unlink, baits)
        for p in (mock.patch.object(config, "mount_table", lambda *a: self.now),
                  mock.patch.object(ransomcanary, "_path", lambda: baits),
                  mock.patch.object(ransomware, "watch_mounts", lambda roots: list(self.wanted)),
                  mock.patch.object(ransomware, "system_roots", lambda: []),
                  mock.patch.object(ransomware, "meet_engines", lambda: None)):
            p.start()
            self.addCleanup(p.stop)
        self.clock = 1000.0
        p = mock.patch.object(ransomware.time, "monotonic", lambda: self.clock)
        p.start()
        self.addCleanup(p.stop)
        w = self.w = ransomware.Watch.__new__(ransomware.Watch)
        w.fd, w.del_fd, w.roots, w._temp = 7, 8, ["/srv"], False
        w._table, w._wanted, w._held, w._canary_sig = None, [], [], None
        w.mark_temp = lambda libc: None
        w.mark_canaries = lambda libc: self.baits.append(self.clock)
        ransomware._watch.update(since=None, roots=())
        w._disks_moved(self.k)
        w.mark(self.k)
        w._canaries_moved()
        w._marked_at = w._canary_at = self.clock

    def turn(self, s=ransomware.CANARY_CHECK_S):
        self.clock += s
        self.w._round(self.k, types.SimpleNamespace(poll=lambda ms: []))

    def test_back_in_the_same_place(self):
        since = ransomware._watch["since"]
        self.k.unmounted("/srv")
        self.now = table(ROOT, DISK)
        self.turn()
        self.assertEqual((self.k.on(7), self.k.on(8)), (["/", "/srv"], ["/", "/srv"]))
        self.assertEqual(self.baits, [self.clock])
        self.assertGreater(ransomware._watch["since"], since)

    def test_also_when_the_usual_round_is_due(self):
        self.k.unmounted("/srv")
        self.now = table(ROOT, DISK)
        self.turn(ransomware.MARK_EVERY_S)
        self.assertEqual((self.k.on(7), self.baits), (["/", "/srv"], [self.clock]))

    def test_a_new_one_does_not_wait(self):
        self.now, self.wanted = table(ROOT, DISK, "42 30 8:32 / /data rw - xfs /dev/sdc rw"), ["/", "/data", "/srv"]
        self.turn()
        self.assertEqual((self.k.on(7), self.baits), (["/", "/data", "/srv"], [self.clock]))

    def test_other_mounts_cost_no_marks(self):
        n = len(self.k.added)
        self.now = table(ROOT, DISK, "44 30 0:60 / /var/lib/docker/overlay2/x/merged rw - overlay overlay rw")
        self.turn()
        self.turn()
        self.assertEqual((len(self.k.added), self.baits), (n, []))

    def test_one_that_cannot_be_marked_is_not_tried_at_each_mount(self):
        real = self.k.fanotify_mark
        self.k.fanotify_mark = lambda fd, fl, m, at, p: -1 if p == b"/srv" else real(fd, fl, m, at, p)
        self.k.unmounted("/srv")
        self.w.mark(self.k)
        n = len(self.k.added)
        for _i in range(3):
            self.now = table(ROOT, DISK)
            self.turn()
        self.assertEqual((len(self.k.added), self.baits), (n, []))

    def test_the_temporary_folders_too(self):
        for on, want in ((True, None), (False, False)):
            self.w._temp, self.now = on, table(ROOT, DISK)
            self.w._disks_moved(self.k)
            self.assertIs(self.w._temp, want)


class TheGate(unittest.TestCase):
    def gate(self):
        g = gate.Gate.__new__(gate.Gate)
        g.bait_fd, g.libc, g.cfg, g.first, g.burst, g.data_marks = 9, Kernel(), {}, None, None, []
        g._each, g._step, g._beat = lambda p: contextlib.nullcontext(), lambda p: None, lambda p: None
        return g

    def test_its_data_disks(self):
        g, wanted = self.gate(), ["/", "/srv"]
        with mock.patch.object(ransomware, "data_roots", lambda cfg: ["/srv"]), \
                mock.patch.object(ransomware, "watch_mounts", lambda roots: list(wanted)):
            self.assertEqual(g.mark_data(), 2)
            g.libc.unmounted("/srv")
            self.assertEqual((g.mark_data(), g.libc.on(9)), (2, ["/", "/srv"]))
            wanted.remove("/srv")
            self.assertEqual((g.mark_data(), g.data_marks), (1, ["/"]))

    def test_its_zones(self):
        g, top = self.gate(), tempfile.mkdtemp()
        self.addCleanup(os.rmdir, top)
        g.marked, g.zones, asked = set(), {}, []
        g._mark = lambda *a: asked.append(a[2]) or True
        dev = os.stat(top).st_dev
        z = {"kind": "tmpfs", "name": top, "path": top, "devno": f"{os.major(dev)}:{os.minor(dev)}"}
        with mock.patch.object(gate.zonewalk, "open_top", lambda p: os.open(p, os.O_RDONLY)):
            self.assertEqual([g._mark_fs(z, ("fs", z["devno"])) for _ in range(2)], [True, False])
        self.assertEqual(asked, [top, top])

    def test_the_ones_in_memory_walk_no_folder(self):
        g, did = self.gate(), []
        g.mode, g.policy, g.tops = "prevent", types.SimpleNamespace(immutable=set()), ["/tmp"]
        g._mark_fs, g._walk_dirs = (lambda z, key: did.append(z["path"]) or True), lambda: did.append("walk") or 0
        found = [{"path": "/run/user/1000", "devno": "0:51"}]
        with mock.patch.object(gate, "tmpfs_zones", lambda: found), mock.patch.object(gate, "container_zones", lambda im: []), \
                mock.patch.object(gate, "settings", lambda cfg: {"dirs": []}):
            for tops, want in ((["/tmp"], ["/run/user/1000"]), ([], ["/run/user/1000", "walk"])):   # /tmp pasa a ser un tmpfs
                with mock.patch.object(gate, "root_dirs", lambda tmpfs: tops):
                    g.mark_zones(tree=False)
                self.assertEqual((did, g.tops), (want, tops))
                del did[:]


class ALongTable(unittest.TestCase):
    """El núcleo entrega una página por lectura: lo último de una tabla de montajes larga cuenta como lo primero."""

    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc)
        os.mkdir(os.path.join(self.proc, "self"))
        self.info = os.path.join(self.proc, "self", "mountinfo")
        lines = [ROOT] + [f"{100 + i} 30 0:{100 + i} / /srv/disk{i} rw,relatime shared:{i} - ext4 /dev/vd{i} rw" for i in range(200)]
        with open(self.info, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines + ["900 30 0:900 / /run/user/1000 rw - tmpfs tmpfs rw",
                                       "901 30 0:901 / /opt/shared rw - nfs4 server:/shared rw"]) + "\n")
        read = os.read
        p = mock.patch.object(os, "read", lambda fd, n: read(fd, min(n, 4096)))
        p.start()
        self.addCleanup(p.stop)

    def test_its_zones(self):
        real_open, real_os_open = open, os.open

        def where(path):
            return self.info if path == "/proc/self/mountinfo" else path
        with mock.patch("builtins.open", lambda path, *a, **k: real_open(where(path), *a, **k)), \
                mock.patch.object(os, "open", lambda path, *a, **k: real_os_open(where(path), *a, **k)):
            self.assertEqual([z["path"] for z in gate.tmpfs_zones()], ["/run/user/1000"])

    def test_where_a_program_is(self):
        self.assertFalse(privwatch._local_system_fs(905, "/opt/shared/tool", self.proc))
        self.assertTrue(privwatch._local_system_fs(905, "/opt/other/tool", self.proc))

    def test_without_one(self):
        os.unlink(self.info)
        self.assertEqual(textio.proc_table(self.info), "")


class TheOthers(unittest.TestCase):
    def setUp(self):
        self.k, self.top = Kernel(), os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.top)

    def state(self, mod, **now):
        p = mock.patch.dict(mod._state, now)
        p.start()
        self.addCleanup(p.stop)

    def test_what_is_written_in_a_web_log(self):
        log, other = os.path.join(self.top, "access.log"), os.path.join(self.top, "error.log")
        self.state(weblog, mode="on", fd=4, marked={}, dirs={})
        from arx.modules import webopen
        with mock.patch.object(webopen, "set_dirs", lambda dirs: None):
            self.assertEqual([weblog.watch([log, other], self.k, now=t) for t in (10.0, 20.0)], [1, 0])
            self.assertEqual(weblog._state["marked"], {log: 10.0, other: 10.0})
            self.k.unmounted(self.top)
            self.assertEqual(weblog.watch([log, other], self.k, now=30.0), 1)
        self.assertEqual(weblog._state["marked"], {log: 30.0, other: 30.0})

    def test_what_is_written_in_a_web_site(self):
        st = os.lstat(self.top)
        self.state(webrce, fd=4, dirfd=-1, marked={}, followed={}, each=collections.Counter())
        with mock.patch.object(webrce, "_web_dirs", lambda: {self.top: f"{st.st_dev}:{st.st_ino}"}), \
                mock.patch.object(webrce, "_root_of", lambda d: self.top), mock.patch.object(webrce, "_room", lambda d, r: True):
            self.assertEqual([webrce.mark_new(self.k), webrce.mark_new(self.k)], [1, 0])
            self.k.unmounted(self.top)
            self.assertEqual((webrce.mark_new(self.k), self.k.on(4)), (1, [self.top]))

    def test_who_writes_in_a_start_folder(self):
        self.state(authorwatch, fd=4, dirs={}, handles={}, trees=[])
        with mock.patch.object(authorwatch, "_handle", lambda libc, p: (1, b"x")):
            self.assertTrue(authorwatch._mark(self.k, self.top))
            self.k.unmounted(self.top)
            self.assertTrue(authorwatch._mark(self.k, self.top))
        self.assertEqual(self.k.on(4), [self.top])

    def test_since_when_what_runs_is_seen(self):
        self.state(execfanwatch, running=False, fd=-1)
        with mock.patch.object(execfanwatch, "_mounts", lambda: [(5, "/srv", "ext4")]), \
                mock.patch.dict(execfanwatch._marked_at, {5: 1.0}, clear=True), \
                mock.patch.object(execfanwatch.time, "monotonic", lambda: 50.0):
            self.k.fanotify_mark(4, ADD, 1 << 12, -100, b"/srv")
            self.assertEqual(self.since(), 1.0)
            self.k.unmounted("/srv")
            self.assertEqual(self.since(), 50.0)

    def since(self):
        with mock.patch.dict(execfanwatch._state, {"running": True, "fd": 4}):
            execfanwatch._mark_mounts(self.k, 4)
        return execfanwatch._marked_at[5]

    def test_what_starts_alone_before_5_9(self):
        g = depinstall._Groups.__new__(depinstall._Groups)
        g.libc, g.files, g.dirs, g.by_handle = self.k, 4, -1, {}
        g.mark_dir(self.top)
        self.k.unmounted(self.top)
        g.mark_dir(self.top)
        self.assertEqual((self.k.on(4), len(g.by_handle)), ([self.top], 1))


if __name__ == "__main__":
    unittest.main()

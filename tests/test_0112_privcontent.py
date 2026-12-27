"""0.1.2 · el contenido de los programas que dan poderes (privcontent): de dónde sale el comprobado, cuándo se lee y qué
recibe el gate. Lo del núcleo de verdad (fanotify, O_DIRECT, el conector) se prueba como root en un laboratorio.
Corre con:  python -m unittest discover -s tests
"""
import os
import tempfile

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-privc-")
__import__("atexit").register(__import__("shutil").rmtree, _TMP, True)
from unittest import mock  # noqa: E402
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})

import collections  # noqa: E402
import errno  # noqa: E402
import hashlib  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (coreguard, execfanwatch, fusefence, gate, gaterounds, kcover, privcontent as pc, privwatch, provenance,  # noqa: E402
                         rpmtrust, statsig)


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=_TMP)
        self.paths: dict = {}
        # una cola solo de esta prueba: el hilo que dejó en marcha otra prueba del mismo proceso no la vacía
        for name, new in (("_cond", threading.Condition()), ("_queue", collections.OrderedDict())):
            p = mock.patch.object(pc, name, new)
            p.start()
            self.addCleanup(p.stop)
        pc.reset()
        self.addCleanup(pc.reset)
        self.pkg = {}            # ruta → {(algoritmo, resumen)}
        self.disk = lambda fd, size: None
        self.evict = lambda fd, size: False      # lo que hace sacarlo de la caché; ¿no quedó nada en ella?
        self.busy = False
        for target, name, new in (
                (pc, "_path", lambda fd: self.paths.get(os.fstat(fd).st_ino, "?")),
                (pc, "disk_digest", lambda fd, size: self.disk(fd, size)),
                (pc, "evict", lambda fd, size: self.evict(fd, size)),
                (pc, "_start", lambda: None),
                (provenance, "package_of", lambda p: "demo" if p in self.pkg else None),
                (provenance, "expected_digests", lambda p, pkg: self.pkg.get(p)),
                (__import__("arx.modules.response", fromlist=["x"]), "_package_manager_running", lambda: self.busy)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def program(self, name="su", data=b"A" * 5000, mode=0o4755, age=3600):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        self.paths[os.stat(path).st_ino] = path
        self.age(age)
        return path

    def age(self, seconds):
        """Los ficheros de la prueba, cambiados hace `seconds`: el reloj va por delante de ellos."""
        p = mock.patch.object(statsig, "_clock", lambda: time.time_ns() + int(seconds * 1e9))
        p.start()
        self.addCleanup(p.stop)
        t = mock.patch.object(pc, "time", mock.Mock(wraps=time, time=lambda: time.time() + seconds))
        t.start()
        self.addCleanup(t.stop)

    def judge(self, path):
        fd = os.open(path, os.O_RDONLY)
        try:
            return pc.judge(fd)
        finally:
            os.close(fd)


def md5(data):
    return ("md5", hashlib.md5(data, usedforsecurity=False).hexdigest())


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Privileged(Base):
    def test_which_files_give_privileges(self):
        path = self.program()
        for mode, want in ((0o4755, True), (0o2755, True), (0o2644, False), (0o755, False)):
            with mock.patch.object(os, "getxattr", side_effect=OSError(61, "no"), create=True):
                self.assertIs(pc.privileged(mock.Mock(st_mode=0o100000 | mode), path), want, oct(mode))
        with mock.patch.object(os, "getxattr", return_value=b"\1\0\0\2" + b"\0" * 16, create=True):
            self.assertTrue(pc.privileged(os.stat(self.program("cap", mode=0o755)), path))
        self.assertFalse(pc.privileged(os.stat(self.dir), self.dir))


class Judge(Base):
    def test_the_content_its_package_installed(self):
        path = self.program()
        self.pkg[path] = {md5(b"A" * 5000)}
        got = self.judge(path)
        self.assertEqual((got["verdict"], got["package"], got["sha256"]), ("ok", "demo", sha(b"A" * 5000)))
        self.pkg[path] = {("sha256", sha(b"A" * 5000))}   # rpm
        pc.reset()
        self.assertEqual(self.judge(path)["verdict"], "ok")

    def test_every_run_reads_the_content_again(self):
        path = self.program()
        self.pkg[path] = {md5(b"A" * 5000)}
        with mock.patch.object(pc, "digest", wraps=pc.digest) as reads:
            for _ in range(4):
                self.assertEqual(self.judge(path)["verdict"], "ok")
        self.assertEqual(reads.call_count, 4)

    def test_an_update_waits_for_its_package_and_is_not_reported(self):
        path = self.program(data=b"new" * 900, age=5)
        self.pkg[path] = {md5(b"old" * 900)}               # el fichero nuevo llega antes que su resumen
        self.assertEqual(self.judge(path)["verdict"], "wait")
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(pc._check({"fd": fd, "st": os.stat(path), "runs": []})["verdict"], "wait")
        self.assertEqual(privwatch.take(), [])
        self.pkg[path] = {md5(b"new" * 900)}
        self.assertEqual(self.judge(path)["verdict"], "ok")

    def test_a_long_transaction_waits_while_the_package_manager_runs(self):
        path = self.program(data=b"new" * 900, age=600)
        self.pkg[path] = {md5(b"old" * 900)}
        self.busy = True
        self.assertEqual(self.judge(path)["verdict"], "wait")
        self.busy = False
        self.assertEqual(self.judge(path)["verdict"], "package")

    def test_a_program_built_here_is_the_one_on_disk(self):
        path = self.program(data=b"mine" * 700)
        self.pkg[path] = {md5(b"theirs" * 700)}
        self.disk = lambda fd, size: sha(b"mine" * 700)
        self.assertEqual(self.judge(path)["verdict"], "disk")   # lo juzga el repaso de paquetes, como siempre
        self.assertEqual(self.judge(path)["verdict"], "ok")     # y desde aquí, ese es su contenido
        other = self.program("vendor", data=b"v" * 300)         # de ningún paquete
        self.disk = lambda fd, size: sha(b"v" * 300)
        self.assertEqual(self.judge(other)["verdict"], "ok")
        self.assertEqual(privwatch.take(), [])

    def test_a_file_being_written_is_looked_at_again(self):
        path = self.program(data=b"x" * 3000)
        self.disk = lambda fd, size: (os.pwrite(self.w, b"y", 0), sha(b"other"))[1]
        self.w = os.open(path, os.O_WRONLY)
        self.addCleanup(os.close, self.w)
        self.assertEqual(self.judge(path)["verdict"], "wait")

    def test_a_file_rewritten_while_it_is_read_is_another_version(self):
        path = self.program()
        self.pkg[path] = {md5(b"A" * 5000)}
        self.assertEqual(self.judge(path)["verdict"], "ok")
        real = pc.digest

        def rewritten(fd, *a, **k):
            with open(path, "r+b") as f:
                f.write(b"B" * 5000)
            os.utime(path, ns=(1, 1))
            return real(fd, *a, **k)
        with mock.patch.object(pc, "digest", rewritten):
            self.assertEqual(self.judge(path)["verdict"], "wait")

    def test_two_readings_that_differ_are_no_verdict(self):
        path = self.program(data=b"x" * 3000)
        self.disk = lambda fd, size: sha(b"other")
        with mock.patch.object(pc, "digest", side_effect=[{"sha256": "1" * 64, "md5": "1"}, {"sha256": "2" * 64}]):
            self.assertEqual(self.judge(path)["verdict"], "wait")

    def test_without_the_disk_nor_the_package_only_an_alert(self):
        path = self.program(data=b"q" * 4000)
        self.pkg[path] = {md5(b"p" * 4000)}
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(privwatch, "content_elevation") as stop:
            got = pc._check({"fd": fd, "st": os.fstat(fd), "runs": [{"pid": 9, "birth": 1, "uid": 1000, "ts": 1}]})
        self.assertEqual(got["verdict"], "package")
        stop.assert_not_called()
        f, = privwatch.take()
        self.assertEqual((f["kind"], f["sev"], f["target"]["path"], f["target"]["how"]),
                         ("system_binary_modified", "crit", path, "package"))
        self.assertIn("demo", f["detail"])


class DiskErrors(Base):
    """Un disco que falla no es un contenido distinto, y no se saca de la memoria lo que quizá solo está en ella."""
    OLD, NEW = b"A" * 5000, b"B" * 5000

    def setUp(self):
        super().setUp()
        self.evicted = []
        self.evict = lambda fd, size: self.evicted.append(size) or True

    def test_a_write_in_place_during_the_reading_waits(self):
        path, real, done = self.program(), pc.digest, []
        self.disk = lambda fd, size: sha(os.pread(fd, size, 0))

        def digest(fd, *a, **k):
            if not done:
                done.append(1)
                time.sleep(0.02)
                with open(path, "r+b") as f:
                    f.write(self.NEW if not known else b"C" * 5000)
            return real(fd, *a, **k)
        for known in (False, True):
            done.clear()
            with mock.patch.object(pc, "digest", digest):
                self.assertEqual(self.judge(path)["verdict"], "wait", known)
            self.assertEqual(self.judge(path)["verdict"], "ok")
        self.assertEqual(self.evicted, [])

    def test_a_disk_error_is_unread(self):
        path = self.program()
        with mock.patch.object(pc, "disk_digest", side_effect=pc.DiskError(5, "x")):
            self.assertEqual(self.judge(path)["verdict"], "unread")
        self.assertEqual(self.evicted, [])

    def test_a_failed_write_stays_in_memory_and_says_why(self):
        path = self.program(data=self.NEW)
        self.disk = lambda fd, size: sha(self.OLD)
        with mock.patch.object(pc, "write_failed", lambda fd, st: True):
            got = self.judge(path)
        self.assertEqual((got["verdict"], got["clean"], got["lost"], self.evicted), ("memory", False, True, []))
        found = pc.finding(got)
        self.assertIn("ha dado errores", found["detail"])
        self.assertIn("reinici", found["why"])

    def test_what_can_be_dropped(self):
        fd, st = os.open(path := self.program(), os.O_RDONLY), os.stat(self.program())
        self.addCleanup(os.close, fd)

        def disk(content):
            return lambda fd, size, sink: content and (sink(content) or True)
        for content, failed, want in ((self.OLD, True, True), (self.NEW, True, False), (self.NEW, False, True),
                                      (False, True, False), (False, False, True), (None, False, False)):
            with mock.patch.object(pc, "disk_read", disk(content)), \
                    mock.patch.object(pc, "write_failed", lambda fd, st, failed=failed: failed):
                self.assertIs(pc.droppable(fd, st, sha(self.OLD)), want, (path, content and content[:1], failed))

    def test_the_answers_of_a_direct_reading(self):
        fd = os.open(self.program(), os.O_RDONLY)
        self.addCleanup(os.close, fd)
        opened = os.open(self.program("otro"), os.O_RDONLY)
        einval, eio = OSError(errno.EINVAL, "x"), OSError(errno.EIO, "x")
        for probe, reading, want, failed in ((einval, [5000], True, False), (1, [], False, False), (eio, [], None, True),
                                             (einval, [einval], False, False), (einval, [eio], None, True),
                                             (einval, [4096, eio], None, True), (einval, [4096, 0], None, False)):
            pc._failed.clear()
            with mock.patch.object(os, "O_DIRECT", 0, create=True), mock.patch.object(os, "close"), \
                    mock.patch.object(os, "open", lambda *_a, **_k: opened), \
                    mock.patch.object(os, "preadv", side_effect=[probe, *reading], create=True):
                self.assertIs(pc.disk_read(fd, 5000, lambda data: None), want, (probe, reading))
            self.assertIs(bool(pc._failed), failed, (probe, reading))
        os.close(opened)

    def test_a_write_that_failed_is_remembered_for_that_version(self):
        path = self.program()
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(pc, "_bad_devices", set):
            self.assertFalse(pc.write_failed(fd, os.fstat(fd)))
            with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "x")):
                self.assertTrue(pc.write_failed(fd, os.fstat(fd)))
            self.assertTrue(pc.write_failed(fd, os.fstat(fd)), "el núcleo solo lo dice una vez")
            time.sleep(0.02)
            os.utime(path)
            self.assertFalse(pc.write_failed(fd, os.fstat(fd)), "otra versión, ya escrita")
        with mock.patch.object(pc, "_bad_devices", lambda: {"dm-3"}), mock.patch.object(pc, "_devices", lambda d: {"dm-3"}):
            self.assertTrue(pc.write_failed(fd, os.fstat(fd)))

    def test_the_kernel_log_names_the_disk(self):
        rows = [b"3,10,1,-;Buffer I/O error on dev dm-3, logical block 7, lost async page write\n",
                b"3,11,1,-;I/O error, dev sdb, sector 9 op 0x1:(WRITE)\n",
                b"12,12,1,-;I/O error, dev sdc, sector 9\n",        # lo escribió un programa
                b"6,13,1,-;sdd: detected capacity change\n"]
        with mock.patch.dict(pc._kmsg, fd=99, bad=set()), \
                mock.patch.object(pc.os, "read", side_effect=[*rows, BlockingIOError(errno.EAGAIN, "x")]):
            bad = pc._bad_devices()
        self.assertEqual(bad & {"dm-3", "sdb", "sdc", "sdd"}, {"dm-3", "sdb"})

    def test_only_a_write_that_failed_counts_against_a_disk(self):
        def named(row):
            with mock.patch.dict(pc._kmsg, fd=99, bad=set()), \
                    mock.patch.object(pc.os, "read", side_effect=[row.encode(), BlockingIOError(errno.EAGAIN, "x")]):
                return "sda" in pc._bad_devices()
        for text in ("critical target error, dev sda, sector 9 op 0x9:(WRITE_ZEROES) flags 0x0 phys_seg 0 prio class 0",
                     "critical target error, dev sda, sector 9 op 0x3:(DISCARD) flags 0x800 phys_seg 1 prio class 0",
                     "I/O error, dev sda, sector 9 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0",
                     "Buffer I/O error on dev sda, logical block 7, async page read",
                     "BTRFS info (device sda): bdev /dev/sda errs: wr 0, rd 4, flush 0, corrupt 1, gen 0"):
            self.assertFalse(named(f"3,1,1,-;{text}\n"), text)
        for text in ("I/O error, dev sda, sector 9 op 0x1:(WRITE) flags 0x0",
                     "critical medium error, dev sda, sector 9 op 0x2:(FLUSH) flags 0x0",
                     "blk_update_request: I/O error, dev sda, sector 9",
                     "BTRFS error (device sda): bdev /dev/sda errs: wr 2, rd 0, flush 0, corrupt 0, gen 0",
                     "BTRFS error (device sda): bdev /dev/sda errs: wr 0, rd 0, flush 1, corrupt 0, gen 0"):
            self.assertTrue(named(f"3,1,1,-;{text}\n"), text)


class Runs(Base):
    def test_runs_waiting_for_the_same_file_share_the_next_digest(self):
        path = self.program()
        with mock.patch.object(privwatch, "_stat", lambda pid, proc=None: (1, pid * 10)), \
                mock.patch.object(privwatch, "_status", lambda pid, proc=None: {"uid": (1000, 0, 0, 0)}):
            fd = os.open(path, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            for pid in (11, 12, 13):
                self.assertTrue(pc.offer(fd, pid))
        (job,), = [list(pc._queue.values())]
        self.assertEqual([(r["pid"], r["birth"], r["uid"]) for r in job["runs"]], [(11, 110, 1000), (12, 120, 1000),
                                                                                  (13, 130, 1000)])
        self.assertEqual(pc.status()["waiting"], 1)

    def test_a_run_that_arrives_during_a_digest_gets_one_that_starts_after_it(self):
        path = self.program()
        self.pkg[path] = {md5(b"A" * 5000)}
        begun, go, n = threading.Event(), threading.Event(), []
        real = pc.digest

        def slow(fd, *a, **k):
            n.append(time.monotonic())
            begun.set()
            go.wait(5)
            return real(fd, *a, **k)
        st = os.stat(path)
        with mock.patch.object(pc, "digest", slow):
            pc._submit(os.open(path, os.O_RDONLY), st, {"pid": 1, "birth": 1, "uid": 5, "ts": 0})
            t = threading.Thread(target=pc._drain)
            t.start()
            self.assertTrue(begun.wait(5))
            asked = time.monotonic()
            pc._submit(os.open(path, os.O_RDONLY), st, {"pid": 2, "birth": 2, "uid": 5, "ts": 0})
            go.set()
            t.join(5)
            self.assertEqual(pc._drain(), 1)
        self.assertEqual((len(n), pc.status()["ok"]), (2, 2))
        self.assertGreater(n[1], asked)

    def test_files_of_other_accounts_do_not_fill_the_queue_nor_go_first(self):
        real = os.stat(self.program())
        order = []

        def st(uid, ino, size):
            return mock.Mock(st_dev=1, st_ino=ino, st_uid=uid, st_size=size, st_mode=real.st_mode)
        for i in range(pc.OTHERS_MAX + 5):
            pc._submit(os.open(os.devnull, os.O_RDONLY), st(1000, i, 1), {"pid": i})
        self.assertEqual(len(pc._queue), pc.OTHERS_MAX)
        self.assertEqual(pc.status()["dropped"], 5)
        pc._submit(os.open(os.devnull, os.O_RDONLY), st(0, 900, 5000), {"pid": 1})
        pc._submit(os.open(os.devnull, os.O_RDONLY), st(0, 901, 10), {"pid": 1})
        def check(job):
            order.append((job["st"].st_uid, job["st"].st_ino))

        with mock.patch.object(pc, "_check", check):
            pc._drain()
        self.assertEqual(order[:2], [(0, 901), (0, 900)])
        self.assertEqual(len(order), pc.OTHERS_MAX + 2)

    def test_the_sweep_asks_for_all_the_packages_at_once_and_after_what_was_run(self):
        from arx.modules import pkgdb
        order = []
        swept = [self.program(n, data=n.encode() * 50) for n in ("a", "b", "c")]
        ran = self.program("z", data=b"z" * 9000)
        self.assertEqual(pc.prime(swept), 3)
        pc._submit(os.open(ran, os.O_RDONLY), os.stat(ran), {"pid": 1, "birth": 1, "uid": 5, "ts": 0})
        with mock.patch.object(pkgdb, "owners", side_effect=lambda ps: order.append(sorted(ps))), \
                mock.patch.object(pc, "_check", lambda job: order.append(self.paths[job["st"].st_ino])):
            self.assertEqual(pc._drain(), 4)
        self.assertEqual(order[:2], [ran, sorted(swept)])
        self.assertEqual(sorted(order[2:]), sorted(swept))

    def test_the_exec_notice_offers_the_open_file(self):
        fd = os.open(self.program(), os.O_RDONLY)
        with mock.patch.object(pc, "offer") as offer, mock.patch.object(execfanwatch, "_snapshot", return_value=None), \
                mock.patch.object(execfanwatch, "_note_shell"):
            execfanwatch._notified(fd, 77, "")
        offer.assert_called_once_with(fd, 77)
        fd = os.open(self.program(), os.O_RDONLY)
        with mock.patch.object(pc, "offer", side_effect=ValueError), \
                mock.patch.object(execfanwatch, "_note_shell") as after, \
                mock.patch.object(execfanwatch, "_snapshot", return_value=None):
            execfanwatch._notified(fd, 77, "")
        after.assert_called_once()   # la identidad del exec se apunta igual

    def test_a_justified_root_has_its_program_checked(self):
        with mock.patch.object(privwatch, "_stat", lambda pid, proc=None: (50, 9)), \
                mock.patch.object(privwatch, "_status", lambda pid, proc=None: {"uid": (1000, 1000, 1000, 1000)}), \
                mock.patch.object(privwatch, "_exe", lambda pid, proc=None: "/usr/bin/su"), \
                mock.patch.object(privwatch, "program_reason", return_value="learned"), \
                mock.patch.object(privwatch, "_own", return_value=False), \
                mock.patch.object(privwatch, "_in_container", return_value=False), \
                mock.patch.object(pc, "note") as note:
            self.assertIsNone(privwatch._judge(60, (1000,) * 4, 7, None, "uid"))
        note.assert_called_once_with(60, 9, 1000, 7, "/proc")


class BriefPrograms(Base):
    """Un programa que da poderes y termina enseguida, o que una actualización sustituye mientras corre."""
    def setUp(self):
        super().setUp()
        self.applies = self.local = True
        self.proc = os.path.join(self.dir, "proc")
        os.makedirs(os.path.join(self.proc, "60"))
        self.root = mock.patch.object(os, "fstat", self._as_root(os.fstat))
        self.root.start()
        self.addCleanup(self.root.stop)
        for target, name, new in ((os, "stat", self._as_root(os.stat)),
                                  (execfanwatch, "caught_up", lambda *a, **k: True),
                                  (privwatch, "_stat", lambda pid, proc=None: (1, 500)),
                                  (privwatch, "_suid_applies", lambda pid, proc: self.applies),
                                  (privwatch, "suid_applies_fd", lambda fd: self.applies),
                                  (privwatch, "_local_system_fs", lambda pid, path, proc: self.local),
                                  (privwatch, "_status", lambda pid, proc=None: {"uid": (1000, 0, 0, 0)})):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def _as_root(real):
        def stat_(*a, **k):
            st = real(*a, **k)
            return mock.Mock(st_dev=st.st_dev, st_ino=st.st_ino, st_uid=0, st_gid=st.st_gid, st_mode=st.st_mode,
                             st_size=st.st_size, st_mtime_ns=st.st_mtime_ns, st_ctime_ns=st.st_ctime_ns)
        return stat_

    def runs(self, path, pid=60):
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        return pc.offer(fd, pid)

    def reason(self, path, birth=500, exe=None):
        link = os.path.join(self.proc, "60", "exe")
        if os.path.lexists(link):
            os.unlink(link)
        if exe:
            os.symlink(exe, link)
        return privwatch._ran_reason(60, birth, path, None, self.proc)

    def test_it_already_ended(self):
        su = self.program()
        self.assertIsNone(self.reason(su))                  # sin su aviso de exec no hay razón
        self.assertTrue(self.runs(su))
        self.assertEqual(self.reason(su), "suid-unverified")
        self.assertIsNone(self.reason(su, birth=501))       # otro proceso con ese número
        self.assertIsNone(self.reason(self.program("sudo", data=b"s" * 10)))   # no es lo que ejecutó

    def test_it_was_replaced_while_it_ran(self):
        su = self.program()
        self.runs(su)
        old = os.path.join(self.dir, "su.old")
        os.link(su, old)
        os.rename(self.program("su.dpkg-new", data=b"B" * 30), su)
        self.assertEqual(self.reason(su, exe=old), "suid-unverified")

    def test_only_while_it_is_what_the_process_runs(self):
        su, tool = self.program(), self.program("tool", data=b"t" * 40, mode=0o755)
        self.runs(su)
        self.assertIsNone(self.reason(su, exe=su))          # vivo y en su ruta: lo dice program_reason
        self.assertIsNone(self.reason(su, exe=tool))
        with mock.patch.object(pc, "ran") as asked:         # esa ruta no da poderes: ni se pregunta ni se espera
            self.assertIsNone(self.reason(tool))
        asked.assert_not_called()
        with mock.patch.object(execfanwatch, "is_loader", return_value=True):
            self.assertFalse(self.runs(tool))               # su cargador va con él
        self.assertEqual(self.reason(su), "suid-unverified")
        self.assertFalse(self.runs(tool))                   # ejecutó otra cosa después
        self.assertIsNone(self.reason(su))

    def test_several_in_a_row(self):
        """`doas su -`: los del mismo proceso, por orden y cada uno hasta que se abre el siguiente."""
        paths = [self.program(n) for n in ("doas", "su", "sudo", "newgrp", "pkexec")]
        for i, path in enumerate(paths, 1):
            self.runs(path)
            runs, read = pc.gave(60, 500)
            self.assertEqual(([r["path"] for r in runs], read), (paths[max(0, i - pc.RAN_CHAIN):i], True))
            self.assertEqual([r["then"] for r in runs], [r["ns"] for r in runs[1:]] + [None])
        self.assertFalse(self.runs(self.program("tool", mode=0o755)))
        self.assertIsNotNone(pc.gave(60, 500)[0][-1]["then"])
        self.assertEqual(pc.gave(60, 501)[0], [])           # otro proceso con ese número
        with mock.patch.object(privwatch, "_stat", lambda pid, proc=None: (1, 501)):
            self.runs(paths[0])
        self.assertEqual([r["path"] for r in pc.gave(60, 501)[0]], paths[:1])
        with mock.patch.object(execfanwatch, "caught_up", lambda *a, **k: False):
            self.assertFalse(pc.gave(60, 501)[1])

    def test_a_file_that_is_not_the_one_of_its_path_is_no_reason(self):
        su, other = self.program(), self.program("copy", data=b"c" * 60)
        self.paths[os.stat(other).st_ino] = su              # se ve con esa ruta en otro espacio de montajes
        self.runs(other)
        self.assertIsNone(self.reason(su))

    def test_its_mount_decides_like_for_a_living_one(self):
        """Lo mismo que se le pide al que se compara con su ruta: que el bit valga en su montaje, uno local y fijo."""
        su = self.program()
        for self.applies, self.local, want in ((False, True, None), (True, False, None), (True, True, "suid-unverified")):
            self.runs(su)
            self.assertEqual(self.reason(su), want, (self.applies, self.local))
        self.runs(su)
        old = os.path.join(self.dir, "su.old")
        os.link(su, old)
        os.rename(self.program("su.new", data=b"B" * 30), su)
        self.assertEqual(self.reason(su, exe=old), "suid-unverified")
        self.applies = False                                # sustituido, y su montaje ya no deja
        self.assertIsNone(self.reason(su, exe=old))
        with mock.patch.object(privwatch, "SYSTEM_DIRS", (self.dir,)):
            self.applies, self.local = False, False
            self.runs(old)
            self.runs(su)
            self.assertEqual(self.reason(su), "suid")       # los del sistema: su paquete lo dice, no el montaje

    def test_what_ran_belongs_to_root(self):
        """Un set-uid de otra cuenta no da root a nadie: ni se apunta, ni justifica si se hubiera apuntado."""
        mine = self.program()
        st = os.stat(mine)
        theirs = mock.Mock(st_dev=st.st_dev, st_ino=st.st_ino, st_uid=1000, st_gid=1000, st_mode=st.st_mode)
        with mock.patch.object(os, "fstat", lambda fd: mock.Mock(
                st_dev=st.st_dev, st_ino=st.st_ino, st_uid=1000, st_gid=1000, st_mode=st.st_mode, st_size=st.st_size,
                st_mtime_ns=st.st_mtime_ns, st_ctime_ns=st.st_ctime_ns)):
            self.assertTrue(self.runs(mine))
        self.assertNotIn(60, pc._ran)
        with mock.patch.object(pc, "ran", return_value=theirs), mock.patch.object(pc, "ran_applies", return_value=True):
            self.assertIsNone(self.reason(mine))
        with mock.patch.object(pc, "ran", return_value=os.stat(mine)), \
                mock.patch.object(pc, "ran_applies", return_value=True):
            self.assertEqual(self.reason(mine), "suid-unverified")
        loose = mock.Mock(st_dev=st.st_dev, st_ino=st.st_ino, st_uid=0, st_gid=0, st_mode=st.st_mode | 0o020)
        with mock.patch.object(pc, "ran", return_value=loose), mock.patch.object(pc, "ran_applies", return_value=True):
            self.assertIsNone(self.reason(mine))            # lo pueden escribir los de su grupo

    def test_the_connector_asks_for_it(self):
        with mock.patch.object(privwatch, "_exe", return_value="/usr/bin/su"), \
                mock.patch.object(privwatch, "program_reason", return_value=None), \
                mock.patch.object(privwatch, "_gone", return_value=None), \
                mock.patch.object(privwatch, "_own", return_value=False), \
                mock.patch.object(privwatch, "_in_container", return_value=False), \
                mock.patch.object(privwatch, "_check_content"), \
                mock.patch.object(privwatch, "_elevation", return_value={"kind": "uid_elevation"}):
            for reason, found in (("suid", None), (None, {"kind": "uid_elevation"})):
                with mock.patch.object(privwatch, "_ran_reason", return_value=reason):
                    self.assertEqual(privwatch._judge(60, (1000,) * 4, 7, None, "uid"), found)


class Sweep(Base):
    def test_each_version_is_checked_once_before_anyone_runs_it(self):
        path = self.program()
        self.pkg[path] = {md5(b"A" * 5000)}
        self.assertEqual(pc.prime([path, path, "/no/such/file"]), 1)
        job, = pc._queue.values()
        pc._check(job)
        os.close(job["fd"])
        pc._queue.clear()
        self.assertEqual(pc.prime([path]), 0)
        plain = self.program("plain", mode=0o755)
        self.assertEqual(pc.prime([plain]), 0)

    def test_outside_the_system_directories_nothing_waits_for_an_account(self):
        """La ruta que puede cambiar una cuenta se abre y se mira por fusefence; la del sistema, directa."""
        path = self.program()
        with mock.patch.object(fusefence, "safe_open", return_value=None) as opened, \
                mock.patch.object(fusefence, "safe_stat", return_value=None) as looked:
            self.assertEqual(pc.prime([path]), 0)
            opened.assert_called_once_with(path, follow=False)
            self.assertIsNone(pc._stat_at(path))
            self.assertFalse(pc._here(path, os.stat(path)))
            self.assertEqual(pc.holders_of(path), [])
            looked.assert_called_with(path)
        with mock.patch.object(privwatch, "SYSTEM_DIRS", (os.path.dirname(path),)), \
                mock.patch.object(fusefence, "safe_open", side_effect=AssertionError), \
                mock.patch.object(fusefence, "safe_stat", side_effect=AssertionError):
            self.assertEqual(pc.prime([path]), 1)
            self.assertTrue(pc._here(path, os.stat(path)))
            self.assertIsNone(pc._stat_at(path + "-no"))

    def test_the_known_privileged_programs(self):
        with mock.patch.object(kcover, "packaged_fcaps", return_value=["/usr/bin/ping"]):
            got = kcover.privileged_paths({"suid_binaries": {"/opt/a": 1}, "sgid_binaries": {"/opt/b": 1},
                                           "file_caps": {"/opt/c|cap_setuid": 1}})
        for path in ("/opt/a", "/opt/b", "/opt/c", "/usr/bin/ping"):
            self.assertIn(path, got)

    def test_what_the_gate_receives(self):
        path = self.program()
        st = os.stat(path)
        for uid, applies, sent in ((1000, True, False), (0, False, False), (0, True, True), (0, False, False),
                                   (0, True, True)):     # lo que da otra cuenta, o en su montaje no da nada, no va
            pc._remember(mock.Mock(st_dev=st.st_dev, st_ino=st.st_ino, st_uid=uid), statsig.stamp(st), "a" * 64, path,
                         "package", applies)
            self.assertEqual(pc.refs(), [[path, statsig.stamp(st), "a" * 64]] if sent else [], (uid, applies))
            self.assertEqual(len(pc._known) + len(pc._theirs), 1)
        pc._known[(st.st_dev, st.st_ino)]["stamp"] = "old"           # otra versión: no va hasta que se compruebe
        self.assertEqual(pc.refs(), [])
        good = ["/usr/bin/su", "1:2:3:4:5", "b" * 64]
        self.assertEqual(pc.parse_refs([good, ["rel", "s", "b" * 64], ["/x", "s", "zz"], ["/y", 3, "b" * 64], "no"]),
                         {"/usr/bin/su": ("1:2:3:4:5", "b" * 64)})

    def test_a_package_transaction_holds_the_ownership_check(self):
        privwatch._verify["/usr/bin/su"] = (1,)
        self.addCleanup(privwatch._verify.clear)
        self.busy = True
        with mock.patch.object(provenance, "package_of", return_value=None) as asked:
            self.assertEqual(privwatch.verify_pending(), [])
        asked.assert_not_called()
        self.assertIn("/usr/bin/su", privwatch._verify)

    def test_the_sweep_checks_and_the_gate_is_told_when_it_changes(self):
        path = self.program()
        rows = [[path, "firma", "c" * 64]]
        sent = []
        from arx.modules import selfprotect, tpmusers
        for k in ("sent", "sent_at"):
            self.addCleanup(kcover._state.pop, k, None)
            kcover._state.pop(k, None)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=1.0: sent.append(req) or {"ok": True}), \
                mock.patch.object(tpmusers, "origins", return_value={}), \
                mock.patch.object(coreguard, "hibernated", return_value=False), \
                mock.patch.object(pc, "refs", lambda: [list(r) for r in rows]):
            kcover._send_state(1000.0)
            kcover._send_state(1001.0)                # lo mismo: no se repite
            rows[0][2] = "d" * 64
            kcover._send_state(1002.0)
        self.assertEqual([q["privileged"][0][2][0] for q in sent], ["c", "d"])
        with mock.patch.object(pc, "prime") as prime, mock.patch.object(kcover, "_admins", return_value=None), \
                mock.patch.object(kcover, "_send_state"), mock.patch.object(kcover, "_due", return_value=False), \
                mock.patch.object(kcover, "packaged_fcaps", return_value=[]):
            kcover.sweep(None, {"suid_binaries": {path: 1}}, connector=False)
        self.assertIn(path, prime.call_args[0][0])

    def test_the_keeper_keeps_what_the_guardian_checked(self):
        from arx.modules import selfprotect
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.privileged = {}
        with mock.patch.object(k, "_session_maps", return_value=None):
            k.set_kernel_state([], [], privileged=[["/usr/bin/su", "firma", "c" * 64], ["mal"]])
            self.assertEqual(k.privileged, {"/usr/bin/su": ("firma", "c" * 64)})
            k.set_kernel_state([], [])                 # un guardián de antes no lo manda: se queda lo que había
        self.assertEqual(k.privileged, {"/usr/bin/su": ("firma", "c" * 64)})


class Expected(unittest.TestCase):
    def test_dpkg_says_the_md5_only_from_a_manifest_it_can_use(self):
        d = tempfile.mkdtemp(dir=_TMP)
        sums = os.path.join(d, "demo.md5sums")
        with open(sums, "w") as f:
            f.write("0" * 32 + "  usr/bin/other\n" + "a" * 32 + "  usr/bin/su\n")
        with mock.patch.object(provenance.pkgdb, "backend", return_value="dpkg"), \
                mock.patch.object(provenance, "_md5sums_files", return_value=[sums]), \
                mock.patch.object(provenance, "_variants", lambda p: [p]):
            for sealed, want in ((True, {("md5", "a" * 32)}), (None, {("md5", "a" * 32)}), (False, None)):
                with mock.patch.object(provenance, "_sealed_manifest", return_value=sealed):
                    self.assertEqual(provenance.expected_digests("/usr/bin/su", "demo"), want, sealed)
            with mock.patch.object(provenance, "_sealed_manifest", return_value=True):
                self.assertIsNone(provenance.expected_digests("/usr/bin/none", "demo"))

    def test_rpm_says_the_digest_of_a_signed_header(self):
        def header(signed, digest="c" * 64, vflags=rpmtrust.rpmdb.VERIFY_DIGEST, state=0):
            f = mock.Mock(path="/usr/bin/su", digest=digest, vflags=vflags, state=state)
            return mock.Mock(digest_algo=lambda: "sha256", files=lambda: [f], signed=signed)
        for hs, want in (([header(True)], {("sha256", "c" * 64)}), ([header(False)], None),
                         ([header(True, vflags=0)], None), ([header(True, state=1)], None), ([], None)):
            with mock.patch.object(rpmtrust, "_headers", return_value=hs), \
                    mock.patch.object(rpmtrust, "header_verified", lambda h: "k" if h.signed else None):
                self.assertEqual(rpmtrust.expected_digests("/usr/bin/su", "util-linux", lambda p: [p]), want)


class GateSide(Base):
    def gate(self, mode="prevent", admins=(1000,)):
        with mock.patch.object(gate, "_libc"):
            g = gate.Gate({"gate": {"mode": mode}}, mode=mode)
        g.policy.admins = set(admins) if admins is not None else None
        g.libc = mock.Mock(fanotify_mark=mock.Mock(return_value=0))
        g._reply = g._respond = mock.Mock()
        g.keeper = mock.Mock(privileged={})
        return g

    def refs(self, *paths):
        out = {}
        for p in paths:
            with open(p, "rb") as f:
                out[p] = (statsig.stamp(os.stat(p)), sha(f.read()))
        return out

    def test_only_checked_versions_wait_and_only_in_prevent_mode(self):
        path, other = self.program(), self.program("ping", data=b"p" * 100)
        g = self.gate()
        g.keeper.privileged = {**self.refs(path), other: ("otra firma", "0" * 64), "/no/such": ("x", "0" * 64)}
        self.assertTrue(g.privileged_due())
        self.assertEqual(g.mark_privileged(), 1)
        self.assertFalse(g.privileged_due())
        self.assertEqual((g.failed, g.counts["path_errors"]), ([], 0))   # lo que ya no está no es un fallo
        st = os.stat(path)
        self.assertEqual(list(g.privileged), [(st.st_dev, st.st_ino)])
        n = g.libc.fanotify_mark.call_count
        self.assertEqual(g.mark_privileged(), 1)
        self.assertEqual(g.libc.fanotify_mark.call_count, n)            # nada cambió: nada se repasa
        g.mode = "observe"
        self.assertEqual(g.mark_privileged(), 0)
        self.assertEqual(g.libc.fanotify_mark.call_args[0][1], gate.FAN_MARK_REMOVE)
        self.assertEqual((g.privileged, g.privileged_due()), ({}, False))
        self.assertEqual(self.gate("observe").mark_privileged(), 0)

    def test_the_loop_always_knows_what_a_mark_is_for(self):
        """Las marcas se ponen y se quitan en otro hilo: cada programa está en la lista mientras tenga la suya."""
        path, other = self.program(), self.program("ping", data=b"p" * 100)
        g, seen = self.gate(), []
        g.libc.fanotify_mark = lambda fd, how, mask, dfd, p: seen.append((
            how, (os.fstat(dfd).st_dev, os.fstat(dfd).st_ino) in g.privileged and p is None, g.privcheck is not None)) or 0
        g.keeper.privileged = self.refs(path, other)
        self.assertEqual(g.mark_privileged(), 2)
        g.keeper.privileged = self.refs(other)
        self.assertEqual(g.mark_privileged(), 1)
        self.assertEqual(seen, [(gate.FAN_MARK_ADD, True, True)] * 3 + [(gate.FAN_MARK_REMOVE, True, True)])
        self.assertEqual([v[0] for v in g.privileged.values()], [other])
        g.libc.fanotify_mark = lambda *a: -1                        # la que no se pudo poner no se queda
        g.keeper.privileged = self.refs(path)
        self.assertEqual((g.mark_privileged(), g.privileged), (0, {}))

    def test_a_round_that_does_not_end_is_done_again(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.rounds = mock.Mock(beat=mock.Mock(side_effect=gaterounds.Superseded))
        with self.assertRaises(gaterounds.Superseded):
            g.mark_privileged()
        self.assertTrue(g.privileged_due())
        g.rounds = None
        with mock.patch.object(fusefence, "risky", return_value=True) as risky, \
                mock.patch.object(gate.os, "stat", side_effect=AssertionError):
            self.assertEqual(g.mark_privileged(), 0)                # antes de tocarlo, dónde está
        risky.assert_called_once_with(path)
        self.assertEqual(g.counts["foreign_mounts"], 1)
        for why, counted in (("risky", "foreign_mounts"), ("error", "path_errors")):
            g.counts.clear()
            g.privileged_from = None
            with mock.patch.object(fusefence, "safe_open", return_value=None), \
                    mock.patch.object(fusefence, "last_why", return_value=why):
                self.assertEqual(g.mark_privileged(), 0)
            self.assertEqual(dict(g.counts), {counted: 1})

    def test_the_file_that_was_compared_is_the_one_marked(self):
        """Aunque en su ruta haya otro un momento después; y no queda abierto ninguno."""
        path, new = self.program(), self.program("su.nuevo", data=b"B" * 10)
        g, was, marked = self.gate(), os.stat(path).st_ino, []
        stamp = mock.patch.object(statsig, "stamp", lambda st: str(st.st_ino))     # (sin la fecha de su inodo, que cambia)
        stamp.start()
        self.addCleanup(stamp.stop)
        g.keeper.privileged = self.refs(path)
        fds = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
        before = len(os.listdir(fds))

        real = fusefence.safe_open

        def safe_open(p):
            fd = real(p)
            os.replace(new, path)
            return fd
        g.libc.fanotify_mark = lambda fd, how, mask, dfd, p: marked.append(os.fstat(dfd).st_ino) or 0
        with mock.patch.object(fusefence, "safe_open", safe_open):
            self.assertEqual(g.mark_privileged(), 1)
        self.assertEqual((marked, [k[1] for k in g.privileged]), ([was], [was]))
        self.assertEqual(len(os.listdir(fds)), before)

    def test_who_answers_from_another_thread_says_nothing_of_the_one_of_the_loop(self):
        g = self.gate()
        del g._reply, g._respond
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        g.fd, g.answered = w, None
        g.keeper.privileged = self.refs(self.program())
        g.mark_privileged()
        g.privcheck.respond(9, False)
        self.assertEqual((os.read(r, 64), g.answered), (gate._RESPONSE.pack(9, gate.FAN_DENY), None))
        g._respond(9, True)
        self.assertEqual((os.read(r, 64), g.answered), (gate._RESPONSE.pack(9, gate.FAN_ALLOW), True))

    def test_an_update_does_not_lose_the_mark_of_the_new_file(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.mark_privileged()
        new = self.program("su.dpkg-new", data=b"B" * 10)
        os.rename(new, path)
        g.keeper.privileged = self.refs(path)
        g.libc.fanotify_mark.reset_mock()
        self.assertEqual(g.mark_privileged(), 1)
        self.assertEqual([c[0][1] for c in g.libc.fanotify_mark.call_args_list], [gate.FAN_MARK_ADD])

    def held(self, g, path, uid=2000):
        """Lo que se contesta al exec de `path`, por el hilo que lo compara."""
        fd = os.open(path, os.O_RDONLY)
        g._respond.reset_mock()
        with mock.patch.object(gate, "_uid", return_value=uid), \
                mock.patch.object(g.privcheck, "_alive", return_value=True):
            self.assertIs(g.handle_privileged(fd, 4242), gate.HELD)
        g._respond.assert_not_called()                                  # el bucle no espera a nada
        self.assertTrue(g.privcheck._turn(0))
        (got, allow), = [c[0] for c in g._respond.call_args_list]
        self.assertEqual(got, fd)
        with self.assertRaises(OSError):                                # contestado, y soltado
            os.fstat(fd)
        return allow

    def test_the_checked_content_runs_and_another_does_not_whoever_runs_it(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.mark_privileged()
        for uid in (2000, 1000, 0, None):       # root y quien administra, igual que los demás
            self.assertTrue(self.held(g, path, uid), uid)
        self.assertEqual(list(g.queue), [])
        ref = g.privileged[(os.stat(path).st_dev, os.stat(path).st_ino)]
        g.privileged = {k: (path, ref[1], "0" * 64) for k in g.privileged}
        for uid in (2000, 1000, 0):
            self.assertFalse(self.held(g, path, uid), uid)
        plain = os.open(self.program("ls", mode=0o755), os.O_RDONLY)
        self.addCleanup(os.close, plain)
        self.assertFalse(g.handle_privileged(plain, 4242))              # lo decide `handle`, como siempre

    def test_what_is_not_compared_is_answered_at_once(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.mark_privileged()
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(gate, "_uid", side_effect=ValueError):
            self.assertIs(g.handle_privileged(fd, 4242), True)
        g.mode = "observe"
        self.assertIs(g.handle_privileged(fd, 4242), True)
        g.mode = "prevent"
        g.privileged = {k: (path, "otra versión", "0" * 64) for k in g.privileged}
        self.assertIs(g.handle_privileged(fd, 4242), True)
        self.assertEqual([c[0] for c in g._respond.call_args_list], [(fd, True)] * 3)
        self.assertEqual(self.gate().privcheck, None)                   # sin nada marcado, ni el hilo ni su módulo

    def test_the_loop_asks_it_before_the_zones(self):
        path, plain = self.program(), self.program("ls", mode=0o755)
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.mark_privileged()
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        g.fd = r
        for p, zones in ((path, 0), (plain, 1)):
            os.write(w, b"x")
            efd = os.open(p, os.O_RDONLY)
            with mock.patch.object(gate, "parse", return_value=[(gate.FAN_OPEN_EXEC_PERM, efd, 4242)]), \
                    mock.patch.object(gate, "_uid", return_value=0), mock.patch.object(g, "handle") as handle, \
                    mock.patch.object(g.privcheck, "_alive", return_value=True):
                g.loop_once()
            self.assertEqual(handle.call_count, zones, p)
            if zones:
                with self.assertRaises(OSError):
                    os.fstat(efd)
            else:
                os.fstat(efd)                                   # lo suelta quien contesta
                g.privcheck._turn(0)

    def test_a_file_rewritten_while_it_is_read_is_allowed(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.mark_privileged()

        def rewritten(efd, **k):
            os.utime(path, ns=(1, 1))
            return {"sha256": "0" * 64}
        with mock.patch.object(pc, "digest", rewritten):
            self.assertTrue(self.held(g, path))

    def test_what_cannot_be_read_is_allowed(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.mark_privileged()
        with mock.patch.object(pc, "digest", return_value=None):
            self.assertTrue(self.held(g, path))

    def test_on_leaving_it_is_answered_before_the_group_goes(self):
        path = self.program()
        g = self.gate()
        g.keeper.privileged = self.refs(path)
        g.fd, order = 77, []
        g._reply = lambda efd, allow: order.append((g.fd, allow))
        g.mark_privileged()
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)                # aquí debajo, close es de mentira (el grupo también)
        with mock.patch.object(gate, "_uid", return_value=5), mock.patch.object(g.privcheck, "_alive", return_value=True):
            g.handle_privileged(fd, 4242)
        with mock.patch.object(gate, "allow_pending", return_value=0), mock.patch.object(gate.os, "close"):
            g.release()
        self.assertEqual(order, [(77, True)])


@unittest.skipUnless(sys.platform.startswith("linux"), "O_DIRECT y /proc de Linux")
class Disk(unittest.TestCase):
    def test_the_disk_and_the_cache_of_an_untouched_file_agree(self):
        for size in (1, 511, 4096, 70001, (1 << 20) + 3):
            with tempfile.NamedTemporaryFile(dir=_TMP) as f:
                data = os.urandom(size)
                f.write(data)
                f.flush()
                got = pc.disk_digest(f.fileno(), size)
                self.assertIn(got, (None, sha(data)), size)             # None donde O_DIRECT no va al disco (tmpfs)
                self.assertEqual(pc._path(f.fileno()), f.name)


if __name__ == "__main__":
    unittest.main()

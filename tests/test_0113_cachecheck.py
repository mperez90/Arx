"""0.1.3 · lo que el núcleo tiene en memoria, frente al disco (cachecheck): qué se compara, cuándo se lee del disco, qué
ficheros entran y cuándo toca cada repaso. Aquí la memoria y el disco son dos copias de mentira; mincore, O_DIRECT y la
caché de verdad se prueban como root en un laboratorio (ext4, XFS y btrfs).
Corre con:  python -m unittest discover -s tests
"""
import os
import tempfile

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-cachec-")
__import__("atexit").register(__import__("shutil").rmtree, _TMP, True)
from unittest import mock  # noqa: E402
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})

import collections  # noqa: E402
import hashlib  # noqa: E402
import signal  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import cachecheck as cc, kcover, privcontent as pc, privwatch, statsig  # noqa: E402


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


class FakeDirect:
    """El «disco»: lo que hay de verdad en el fichero de la prueba (la «memoria» la dice Base.memory)."""
    reads = 0

    def __init__(self, fd):
        self.fd = fd

    def misaligned(self):
        return False

    def read(self, index):
        FakeDirect.reads += 1
        return os.pread(self.fd, cc.CHUNK, index * cc.CHUNK)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=_TMP)
        self.memory: dict = {}       # inodo → {trozo: lo que hay en memoria si no es lo del disco}
        self.away: dict = {}         # inodo → trozos que no están en memoria
        self.busy = False            # algo lo tiene en uso: no se suelta
        FakeDirect.reads = 0
        cc.reset()
        self.addCleanup(cc.reset)

        def resident(fd, size):
            return [i for i in range((size + cc.CHUNK - 1) // cc.CHUNK) if i not in self.away.get(os.fstat(fd).st_ino, ())]

        def cached(fd, index):
            return self.memory.get(os.fstat(fd).st_ino, {}).get(index) or os.pread(fd, cc.CHUNK, index * cc.CHUNK)

        def evict(fd, off, length):
            if not self.busy:
                self.memory.get(os.fstat(fd).st_ino, {}).pop(off // cc.CHUNK, None)
            return not self.busy
        self.direct = True
        for target, name, new in ((cc, "resident", resident), (cc, "_cached", cached), (cc, "evict", evict),
                                  (cc, "Direct", FakeDirect), (cc, "direct_ok", lambda fd, st, d: self.direct),
                                  (cc, "local_only", lambda paths, mountinfo="": list(paths)),
                                  (os, "fdatasync", lambda fd: None),
                                  (os, "posix_fadvise", lambda fd, off, n, how: evict(fd, off, n)),
                                  (os, "POSIX_FADV_DONTNEED", 4),
                                  (statsig, "stamp", lambda st, now_ns=None: ":".join(map(str, cc._raw(st))))):
            p = mock.patch.object(target, name, new, create=True)
            p.start()
            self.addCleanup(p.stop)

    def file(self, name="libc.so.6", data=b"L" * (3 * cc.CHUNK + 100)):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def compare(self, path):
        fd = os.open(path, os.O_RDONLY)
        try:
            return cc.compare(fd, path)
        finally:
            os.close(fd)


class Compare(Base):
    def test_the_disk_is_read_once_per_version(self):
        path = self.file()
        self.assertEqual(self.compare(path)["bad"], [])
        self.assertEqual(FakeDirect.reads, 4)
        for _ in range(3):
            self.assertEqual(self.compare(path)["bad"], [])
        self.assertEqual(FakeDirect.reads, 4)             # desde ahí, solo lo que hay en memoria
        with open(path, "ab") as f:
            f.write(b"otra version")
        self.compare(path)
        self.assertEqual(FakeDirect.reads, 8)

    def test_only_what_is_in_memory_is_read(self):
        path = self.file()
        self.away[os.stat(path).st_ino] = (0, 2)
        self.compare(path)
        self.assertEqual(FakeDirect.reads, 2)
        self.away.clear()
        self.compare(path)
        self.assertEqual(FakeDirect.reads, 4)

    def test_a_file_being_written_is_no_verdict(self):
        path = self.file()
        ino = os.stat(path).st_ino
        self.memory[ino] = {1: b"a" * cc.CHUNK}
        n = []

        def moving(fd, index):
            n.append(index)
            return bytes([65 + len(n)]) * cc.CHUNK
        with mock.patch.object(cc, "_cached", moving):
            got = self.compare(path)
        self.assertEqual((got["bad"], got["unproven"]), ([], 4))
        real = cc._from_disk

        def rewritten(fd, d, i, data):
            os.utime(path, ns=(1, 1))
            return real(fd, d, i, data)
        with mock.patch.object(cc, "_from_disk", rewritten):
            self.assertEqual(self.compare(path)["bad"], [])

    def test_where_direct_reads_do_not_reach_the_disk_it_is_dropped_and_read_again(self):
        self.direct = False
        path = self.file()
        got = self.compare(path)
        self.assertEqual((got["bad"], got["unproven"], FakeDirect.reads), ([], 0, 0))

    def test_in_use_there_it_is_compared_once_with_its_package(self):
        self.direct, self.busy = False, True
        path = self.file()
        with mock.patch.object(cc, "_packaged", return_value=False) as packaged:
            for _ in range(3):
                got = self.compare(path)
                self.assertEqual((got["bad"], got["unproven"]), ([], 4))
        packaged.assert_called_once()
        cc.reset()
        with mock.patch.object(cc, "_packaged", return_value=True) as packaged:
            for _ in range(3):
                got = self.compare(path)
                self.assertEqual((got["bad"], got["unproven"]), ([], 0))
        packaged.assert_called_once()

    def test_what_the_package_says_of_the_whole_file(self):
        path = self.file()
        md5 = hashlib.md5(open(path, "rb").read(), usedforsecurity=False).hexdigest()
        with open(path, "rb") as f:
            for want, says in (({("md5", md5)}, True), ({("md5", "0" * 32)}, False), (None, False),
                               ({("sha256", "0" * 64), ("md5", md5)}, True)):
                with mock.patch.object(pc, "_reference", return_value=("libc6", want)):
                    self.assertIs(cc._packaged(f.fileno(), path, os.fstat(f.fileno())), says)

    def test_empty_big_and_special_files_are_skipped(self):
        self.assertEqual(self.compare(self.file(data=b""))["bad"], [])
        with mock.patch.object(cc, "FILE_MAX", 10):
            self.assertEqual(self.compare(self.file())["bad"], [])
        self.assertEqual(self.compare(self.dir)["bad"], [])
        self.assertEqual(FakeDirect.reads, 0)


class Retire(Base):
    """Retirar páginas de la memoria: cuáles, y cuándo no."""
    def setUp(self):
        super().setUp()
        self.calls, self.retired, self.can, self.lease = [], [], True, True

        def control(fd, what, arg):
            self.calls.append((what, arg))
            if what == "SETLEASE" and arg == "RDLCK" and not self.lease:
                raise BlockingIOError(11, "abierto para escribir")
        real_open = os.open
        for target, name, new in (
                (cc, "_can_retire", lambda: self.can), (cc, "_retire_pages", lambda fd, size, at: self.retired.extend(at)),
                (cc.fcntl, "fcntl", control), (cc.fcntl, "F_SETSIG", "SETSIG"), (cc.fcntl, "F_SETLEASE", "SETLEASE"),
                (cc.fcntl, "F_RDLCK", "RDLCK"), (cc.fcntl, "F_UNLCK", "UNLCK"),
                (os, "open", lambda p, *a, **k: real_open(self.path if str(p).startswith("/proc/self/fd/") else p, *a, **k))):
            p = mock.patch.object(target, name, new, create=True)
            p.start()
            self.addCleanup(p.stop)
        self.good = b"g" * (2 * cc.PAGE + 30)
        self.path = self.file("passwd", self.good)

    def got(self, disk=True):
        """La segunda página y el final del fichero, distintos en memoria."""
        data = self.good[:cc.PAGE] + b"X" * (cc.PAGE + 30)
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.memory[os.fstat(fd).st_ino] = {0: data}
        return {"fd": fd, "stat": os.fstat(fd), "path": self.path, "bad": [(0, data, self.good if disk else None)]}

    def test_only_the_pages_that_differ_the_last_one_too(self):
        self.assertTrue(cc._retire(self.got()))
        self.assertEqual(self.retired, [cc.PAGE, 2 * cc.PAGE])
        self.assertEqual(self.calls, [("SETSIG", signal.SIGURG), ("SETLEASE", "RDLCK"), ("SETLEASE", "UNLCK")])
        self.assertEqual(cc.status()["retired"], 2)
        self.retired.clear()
        got = self.got()
        self.memory.clear()                               # ya es la del disco: nada que retirar
        cc._retire(got)
        self.assertEqual(self.retired, [])

    def test_the_whole_chunk_where_the_disk_was_not_read_apart(self):
        self.assertTrue(cc._retire(self.got(disk=False)))
        self.assertEqual(self.retired, [0, cc.PAGE, 2 * cc.PAGE])

    def test_never_while_someone_can_write_it_nor_another_version(self):
        self.lease = False
        self.assertFalse(cc._retire(self.got()))
        self.lease = True
        got = self.got()
        os.utime(self.path, ns=(1, 1))
        self.assertFalse(cc._retire(got))
        self.assertEqual(self.retired, [])
        self.assertEqual(self.calls[-1], ("SETLEASE", "UNLCK"))     # y la lease, siempre quitada

    def test_never_where_the_kernel_would_halt_and_with_a_limit(self):
        self.can = False
        self.assertFalse(cc._retire(self.got()))
        self.assertEqual(self.calls, [])
        self.can = True
        with mock.patch.object(cc, "RETIRE_MAX", 1):
            self.assertFalse(cc._retire(self.got()))
        self.assertEqual(self.retired, [])


class CanRetire(unittest.TestCase):
    def test_the_kernel_has_to_say_it_goes_on(self):
        for text, says in ((b"1\n", True), (b"0\n", False), (None, False)):
            with tempfile.NamedTemporaryFile(dir=_TMP) as f:
                f.write(text or b"")
                f.flush()
                self.assertIs(cc._can_retire(f.name if text else "/no/such"), says)


class Which(Base):
    def test_the_libraries_of_a_program(self):
        """Un ELF mínimo con su DT_NEEDED y su RUNPATH con $ORIGIN, y la biblioteca de la que depende."""
        def elf(needed, runpath=""):
            strtab = b"\0" + b"".join(n.encode() + b"\0" for n in needed) + runpath.encode() + b"\0"
            tags, at = [], 1
            for n in needed:
                tags.append((1, at))
                at += len(n) + 1
            if runpath:
                tags.append((29, at))
            tags += [(5, 0x1000 + 400), (10, len(strtab)), (0, 0)]
            dyn = b"".join(struct.pack("<qQ", t, v) for t, v in tags)
            head = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
            ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0, 4096, 4096, 4096) + \
                struct.pack("<IIQQQQQQ", 2, 6, 200, 0x1000 + 200, 0, len(dyn), len(dyn), 8)
            body = head + ph
            body += b"\0" * (200 - len(body)) + dyn
            return body + b"\0" * (400 - len(body)) + strtab + b"\0" * 100
        os.mkdir(os.path.join(self.dir, "lib"))
        inner = self.file("lib/libinner.so.1", elf([]))
        outer = self.file("lib/libouter.so.1", elf(["libinner.so.1"], "$ORIGIN"))
        program = self.file("su", elf(["libouter.so.1", "libnone.so"], "$ORIGIN/lib"))
        with mock.patch.object(cc, "_ldconfig", return_value={}):
            self.assertEqual(cc.libraries(program), [os.path.realpath(outer), os.path.realpath(inner)])
        self.assertEqual(cc.libraries(self.file("script", b"#!/bin/sh\n")), [])
        with mock.patch.object(cc, "_ldconfig", return_value={"libouter.so.1": [outer]}):
            self.assertEqual(cc.libraries(self.file("other", elf(["libouter.so.1"]))),
                             [os.path.realpath(outer), os.path.realpath(inner)])

    def test_only_local_file_systems(self):
        table = self.file("mountinfo", b"1 0 8:1 / / rw - ext4 /dev/a rw\n2 1 0:5 / /net rw shared:1 - nfs4 s:/x rw\n"
                          b"3 1 0:6 / /snap/core/1 ro - squashfs /dev/l ro\n4 1 8:1 /x /etc/hosts rw - ext4 /dev/a rw\n"
                          b"5 1 0:9 / /mis\\040datos rw - fuse.x x rw\n")
        got = LOCAL_ONLY(["/etc/passwd", "/net/lib/a.so", "/snap/core/1/usr/bin/su", "/etc/hosts", "/mis datos/x"], table)
        self.assertEqual(got, ["/etc/passwd", "/snap/core/1/usr/bin/su", "/etc/hosts"])

    def test_the_parts_of_the_kernel_that_ask_for_more(self):
        mods = self.file("modules", b"ext4 900000 1 - Live 0x0\nnf_tables 3 0 - Live 0x0\n")
        prot = self.file("protocols", b"protocol  size sockets  memory press maxhdr  slab module\nALG 1 0 -1 NI 0 no af_alg\n"
                         b"TCP 2 14 3 no 320 yes kernel\n")
        self.assertFalse(cc.exposed(mods, prot))
        self.assertTrue(cc.exposed(self.file("m2", b"rxrpc 400000 0 - Live 0x0\n"), prot))
        self.assertTrue(cc.exposed(mods, self.file("p2", b"ALG 1 2 -1 NI 0 no af_alg\n")))
        self.assertFalse(cc.exposed("/no/such", "/no/such"))


LOCAL_ONLY = cc.local_only


class When(Base):
    def setUp(self):
        super().setUp()
        self.auth, self.full = self.file("passwd", b"root:x\n"), [self.file(f"l{i}", b"l") for i in range(3)]
        self.looked = []
        self.exposed = False
        for name, new in (("auth_files", lambda: [self.auth]), ("full_set", lambda priv: list(self.full)),
                          ("exposed", lambda: self.exposed), ("_ids", lambda paths: {(1, 2)}),
                          ("_look", lambda path, runs=(), enforce=None, fd=None: self.looked.append(path))):
            p = mock.patch.object(cc, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_the_accounts_every_sweep_and_everything_every_five_minutes(self):
        self.assertEqual(cc.sweep([], now=1000.0), [])
        self.assertEqual(self.looked, [self.auth, *self.full])
        self.assertEqual(cc.login_ids, {(1, 2)})
        self.looked.clear()
        cc.sweep([], now=1030.0)
        self.assertEqual(self.looked, [self.auth])
        self.looked.clear()
        self.exposed = True
        cc.sweep([], now=1060.0)
        self.assertEqual(self.looked, [self.auth, *self.full])
        self.looked.clear()
        self.exposed = False
        cc.sweep([], now=1060.0 + cc.FULL_EVERY_S)
        self.assertEqual(self.looked, [self.auth, *self.full])

    def test_what_does_not_fit_goes_on_in_the_next_sweep(self):
        with mock.patch.object(cc, "PASS_BUDGET_S", -1):
            cc.sweep([], now=1000.0)
        self.assertEqual((self.looked, cc.status()["waiting"]), ([self.auth], 3))
        cc.sweep([], now=1030.0)
        self.assertEqual(self.looked, [self.auth, self.auth, *self.full])

    def test_a_program_that_opens_sessions_asks_for_a_look_now_and_then(self):
        fd = os.open(self.auth, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        for name, new in (("_cond", threading.Condition()), ("_queue", collections.OrderedDict())):
            p = mock.patch.object(pc, name, new)   # el hilo que dejó otra prueba no vacía esta cola
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(pc.reset)
        st = os.fstat(fd)
        cc.login_ids.add((st.st_dev, st.st_ino))
        with mock.patch.object(pc, "_start"):
            with mock.patch.object(cc.time, "monotonic", return_value=5000.0):
                self.assertTrue(pc.offer(fd, 1))
                self.assertFalse(pc.offer(fd, 1))
            job, = pc._queue.values()
            self.assertTrue(job["login"])
            with mock.patch.object(cc, "after_run", return_value=[]) as after:
                pc._check(job)
            after.assert_called_once()
            with mock.patch.object(cc.time, "monotonic", return_value=5000.0 + cc.AUTH_GAP_S):
                self.assertTrue(pc.offer(fd, 1))

    def test_a_run_looks_at_the_program_and_what_it_reads(self):
        lib, mod = self.file("libpam.so.0"), self.file("pam_unix.so")
        seen = []
        with mock.patch.object(cc, "_look", lambda path, runs=(), enforce=None, fd=None: seen.append((path, fd, len(runs)))), \
                mock.patch.object(cc, "libraries", return_value=[lib]), \
                mock.patch.object(cc, "_glob", lambda patterns: [mod]):
            cc.after_run("/usr/bin/su", [{"pid": 1}], fd=77)
        self.assertEqual(seen, [("/usr/bin/su", 77, 1), (lib, None, 1), (mod, None, 1), (self.auth, None, 1)])

    def test_the_sweep_of_the_kernel_cover_calls_it(self):
        with mock.patch.object(cc, "sweep", return_value=[{"kind": "x"}]) as sweep, \
                mock.patch.object(kcover, "_admins", return_value=None), mock.patch.object(kcover, "_send_state"), \
                mock.patch.object(kcover, "_due", return_value=False), mock.patch.object(pc, "prime"), \
                mock.patch.object(kcover, "packaged_fcaps", return_value=[]), \
                mock.patch.object(privwatch, "take", return_value=[]):
            got = kcover.sweep(None, {"suid_binaries": {"/opt/x": 1}}, connector=False)
        self.assertIn("/opt/x", sweep.call_args[0][0])
        self.assertIn({"kind": "x"}, got)


@unittest.skipUnless(sys.platform.startswith("linux"), "mincore y /proc de Linux")
class Real(unittest.TestCase):
    def test_an_untouched_file_matches_wherever_it_lives(self):
        with tempfile.NamedTemporaryFile(dir=_TMP) as f:
            f.write(os.urandom(3 * cc.CHUNK + 77))
            f.flush()
            self.assertEqual(cc.resident(f.fileno(), 3 * cc.CHUNK + 77), [0, 1, 2, 3])
            self.assertEqual(cc.compare(f.fileno(), f.name)["bad"], [])
        self.assertIn("/etc/passwd", cc.auth_files())


if __name__ == "__main__":
    unittest.main()

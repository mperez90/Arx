"""0.1.3 · keptcontent: lo que se lee de los ficheros de cuentas y de las bibliotecas, frente a lo comprobado y al disco.
«La caché» y «el disco» son dos contenidos que da la prueba en las funciones que los leen; con el núcleo de verdad se
prueba en un laboratorio. Corre con:  python -m unittest discover -s tests
"""
import os
import tempfile

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-kept-")
__import__("atexit").register(__import__("shutil").rmtree, _TMP, True)
from unittest import mock  # noqa: E402
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})

import hashlib  # noqa: E402
import mmap  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _nohost import next_tick  # noqa: E402
from arx.modules import keptcontent as kc, memint, pkgdb, privcontent as pc, privwatch, provenance, statsig  # noqa: E402


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=_TMP)
        kc.reset()
        self.addCleanup(kc.reset)
        self.cache, self.disk, self.pkg = {}, {}, {}     # ruta → contenido, si no es el del fichero
        self.direct, self.held, self.busy, self.pushed, self.reads, self.evicted = True, False, False, [], 0, 0
        self.ahead = 3600.0
        self.fails = self.lost = False      # el disco da un error al leer; falló al escribir
        self.names = {}
        for target, name, new in (
                (kc.os, "preadv", self._preadv), (kc.os, "pread", self._pread), (pc, "disk_read", self._disk),
                (pc, "evict", self._evict), (pc, "resident", lambda fd, size: None), (kc, "wake", lambda: None),
                (pc, "write_failed", lambda fd, st: self.lost),
                (pc, "_here", lambda path, st: True), (kc, "_since", lambda at: []),
                (kc.time, "time", lambda: self.real() + self.ahead),
                (statsig, "_clock", lambda: int((self.real() + self.ahead) * 1e9)),
                (provenance, "package_of", lambda p: "demo" if p in self.pkg else None),
                (provenance, "expected_digests", lambda p, pkg: self.pkg.get(p)),
                (pkgdb, "owners", lambda paths: {}), (pkgdb, "generation", lambda: "g1"),
                (__import__("arx.modules.response", fromlist=["x"]), "_package_manager_running", lambda: self.busy),
                (privwatch, "_push", self.pushed.append)):
            p = mock.patch.object(target, name, new, create=True)
            p.start()
            self.addCleanup(p.stop)

    real = staticmethod(time.time)
    wake = staticmethod(kc.wake)

    def stop_thread(self):
        with kc._cond:
            t = kc._worker["thread"]
            kc._worker["gen"] += 1
            kc._cond.notify_all()
        t.join(10)

    _os_pread = staticmethod(os.pread)

    def _name(self, fd):
        st = os.fstat(fd)
        return self.names.get(st.st_ino)

    def _pread(self, fd, n, off):
        path = self._name(fd)
        if path in self.cache:
            self.reads += 1
            return self.cache[path][off:off + n]
        return self._os_pread(fd, n, off)

    def _preadv(self, fd, bufs, off, flags=0):
        data = self._pread(fd, len(bufs[0]), off)
        bufs[0][:len(data)] = data
        return len(data)

    def _on_disk(self, fd):
        path = self._name(fd)
        return self.disk[path] if path in self.disk else self._os_pread(fd, 1 << 26, 0)

    def _disk(self, fd, size, sink):
        if self.fails:
            return None
        if not self.direct:
            return False
        sink(memoryview(self._on_disk(fd)))
        return True

    def _evict(self, fd, size):
        self.evicted += 1
        if self.held:
            return False
        self.cache.pop(self._name(fd), None)
        return True

    def file(self, name, data):
        path = os.path.join(self.dir, name)
        if os.path.exists(path):
            next_tick(self.dir)
        with open(path, "wb") as f:
            f.write(data)
        self.names[os.stat(path).st_ino] = path
        return path

    def look(self, path, kind=kc.ACCOUNT):
        return kc._check(path, {"path": path, "kind": kind})


PASSWD = b"root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n"


class Accounts(Base):
    def test_what_was_checked_is_read_again_every_time(self):
        path = self.file("passwd", PASSWD)
        self.assertEqual(self.look(path)["verdict"], "ok")
        self.cache[path] = PASSWD
        for _ in range(3):
            before = self.reads
            self.assertEqual(self.look(path)["verdict"], "ok")
            self.assertGreater(self.reads, before)
        self.assertEqual(self.pushed, [])

    def test_a_write_is_another_version_and_says_nothing(self):
        path = self.file("passwd", PASSWD)
        self.look(path)
        for i in range(5):
            self.file("passwd", PASSWD + f"u{i}:x:{2000 + i}:{2000 + i}::/:/bin/sh\n".encode())
            self.assertEqual(self.look(path)["verdict"], "ok")
        os.replace(self.file("passwd.new", PASSWD), path)   # como lo dejan useradd y passwd
        self.names[os.stat(path).st_ino] = path
        self.assertEqual(self.look(path)["verdict"], "ok")
        self.assertEqual(self.pushed, [])

    def test_while_it_is_being_written_it_waits_and_is_looked_at_again(self):
        self.ahead = 0.0
        path = self.file("passwd", PASSWD)
        self.disk[path] = b"antes\n"
        with mock.patch.object(kc, "account_paths", lambda: [path]):
            kc.check_accounts()
        self.assertEqual((kc._state["wait"], self.pushed), (1, []))
        self.assertTrue(kc._when["accounts"])
        self.assertNotIn(path, kc._known)

    def test_a_disk_that_cannot_be_read_is_not_a_difference(self):
        path = self.file("passwd", PASSWD)
        self.direct = False
        self.assertEqual(self.look(path)["verdict"], "ok")
        with mock.patch.object(kc, "from_cache", lambda *_a: None):
            self.assertEqual(self.look(path)["verdict"], "unread")
        self.held = True
        self.assertEqual(self.look(self.file("group", b"root:x:0:\n"))["verdict"], "ok")
        self.assertEqual(self.pushed, [])

    def test_a_missing_file_is_not_remembered(self):
        path = self.file("sudoers", b"root ALL=(ALL) ALL\n")
        with mock.patch.object(kc, "account_paths", lambda: [path]):
            kc.check_accounts()
            self.assertIn(path, kc._known)
            os.unlink(path)
            kc.check_accounts()
        self.assertNotIn(path, kc._known)

    def test_the_first_paths_are_always_there(self):
        for path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ld.so.preload", "/etc/ld.so.cache",
                     "/etc/ssh/sshd_config", "/etc/crontab"):
            self.assertIn(path, kc.account_paths())


class Changes(unittest.TestCase):
    def test_accounts_say_which_field_and_never_a_password(self):
        old = b"root:$6$aaaa$bbbb:19000:0:99999:7:::\nana:$6$cccc$dddd:19000:0:99999:7:::\n"
        new = b"root:$6$xxxx$yyyy:19000:0:99999:7:::\nana::19001:0:99999:7:::\neva:$6$e$e:1::::::\n"
        got = kc.changes("/etc/shadow", old, new)
        self.assertEqual(got, ["root: otra contraseña", "ana: entra sin contraseña", "ana: otras fechas de la contraseña",
                               "eva añadida"])
        self.assertNotIn("$6$", " ".join(got))
        self.assertEqual(kc.changes("/etc/passwd", PASSWD, PASSWD.replace(b"1000:1000", b"1001:1000")),
                         ["ana: uid 1000 → 1001"])

    def test_keys_are_told_by_their_fingerprint(self):
        blob = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43
        got = kc.changes("/root/.ssh/authorized_keys", b"", f"ssh-ed25519 {blob} ana@casa\n".encode())
        self.assertEqual(len(got), 1)
        self.assertRegex(got[0], r"^\+ssh-ed25519 SHA256:\S{43} ana@casa$")

    def test_a_long_change_is_cut(self):
        got = kc.changes("/etc/sudoers", b"", b"".join(b"linea %d\n" % i for i in range(100)))
        self.assertEqual((len(got), got[-1]), (kc.LINES_MAX + 1, "… (80 líneas más)"))


class Libraries(Base):
    DATA = bytes(range(256)) * 1024   # 256 KiB: cuatro trozos

    def test_the_package_vouches_for_it_and_memint_does_not_read_it_again(self):
        path = self.file("libx.so", self.DATA)
        self.pkg[path] = {("sha256", sha(self.DATA))}
        self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "ok")
        st = os.stat(path)
        self.assertTrue(kc.packaged(st))
        with mock.patch.object(provenance, "intact", lambda *_a: self.fail("ya estaba comprobada")):
            it = memint._as_packaged(None, mock.Mock(st=st), ("/x", "demo"))
            with self.assertRaises(StopIteration) as end:
                next(it)
        self.assertIs(end.exception.value, True)
        with mock.patch.object(pkgdb, "generation", lambda: "g2"):
            self.assertFalse(kc.packaged(st), "otra base de paquetes: se pregunta otra vez")

    def test_an_upgrade_is_not_judged_until_it_ends(self):
        path = self.file("libx.so", self.DATA)
        self.pkg[path] = {("sha256", sha(self.DATA))}
        self.look(path, kc.LIBRARY)
        self.ahead = 5.0
        self.file("libx.so", self.DATA[::-1])
        self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "wait")
        self.pkg[path] = {("sha256", sha(self.DATA[::-1]))}
        self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "ok")
        self.assertEqual(self.pushed, [])

    def test_what_was_already_so_the_first_time_is_not_told(self):
        path = self.file("libx.so", self.DATA)
        self.pkg[path] = {("sha256", "0" * 64)}
        self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "disk")
        self.assertEqual(self.pushed, [])
        self.file("libx.so", self.DATA[::-1])
        self.ahead = 7200.0
        self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "package")
        self.assertEqual([f["fp_key"] for f in self.pushed], [f"system_binary_modified|{path}"])

    def test_only_the_blocks_in_the_cache_are_read(self):
        path = self.file("libx.so", self.DATA)
        self.look(path, kc.LIBRARY)
        pages = len(self.DATA) // mmap.PAGESIZE
        for there, blocks in ((b"\0" * pages, 0), (b"\1" + b"\0" * (pages - 1), 1), (b"\1" * pages, 4)):
            before = kc._state["bytes"]
            with mock.patch.object(pc, "resident", lambda fd, size, there=there: there):
                self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "ok")
            self.assertEqual(kc._state["bytes"] - before, blocks * kc.BLOCK)

    def test_the_first_reading_leaves_the_cache_as_it_was(self):
        path, dropped = self.file("libx.so", self.DATA), []
        per = kc.BLOCK // mmap.PAGESIZE
        with mock.patch.object(pc, "resident", lambda fd, size: b"\0" * per + b"\1" * per + b"\0" * 2 * per), \
                mock.patch.object(kc.os, "posix_fadvise", lambda fd, at, n, how: dropped.append((at, n, how)), create=True), \
                mock.patch.object(kc.os, "POSIX_FADV_RANDOM", 1, create=True), \
                mock.patch.object(kc.os, "POSIX_FADV_DONTNEED", 4, create=True):
            self.look(path, kc.LIBRARY)
        self.assertEqual([d for d in dropped if d[2] == 4], [(0, kc.BLOCK, 4), (2 * kc.BLOCK, 2 * kc.BLOCK, 4)])


def cache_file(rows, old=False):
    """Un ld.so.cache con esas (nombre, ruta)."""
    base, strings, entries = 48 + 24 * len(rows), b"", b""
    for name, path in rows:
        k = base + len(strings)
        strings += name.encode() + b"\0"
        v = base + len(strings)
        strings += path.encode() + b"\0"
        entries += struct.pack("=iIIIQ", 3, k, v, 0, 0)
    new = b"glibc-ld.so.cache1.1" + struct.pack("=II", len(rows), len(strings)) + b"\0" * 20 + entries + strings
    return (b"ld.so-1.7.0\0" + struct.pack("=I", 0) if old else b"") + new


def elf(needed=(), runpath=None, interp=None):
    """Un ELF de 64 bits con lo justo: un segmento cargado, su sección dinámica y las cadenas."""
    strings, dyn = b"\0", []
    for tag, text in [(1, n) for n in needed] + ([(29, runpath)] if runpath else []):
        dyn.append((tag, len(strings)))
        strings += text.encode() + b"\0"
    phs, start = 3 if interp else 2, 0
    dyn_at = 64 + 56 * phs
    size = 16 * (len(dyn) + 2)
    str_at = dyn_at + size
    dyn += [(5, 0x1000 + str_at), (0, 0)]
    int_at = str_at + len(strings)
    body = b"".join(struct.pack("<qQ", *d) for d in dyn) + strings + (interp or "").encode() + b"\0"
    end = dyn_at + len(body)
    ph = struct.pack("<IIQQQQQQ", 1, 5, start, 0x1000, 0x1000, end, end, 4096) + \
        struct.pack("<IIQQQQQQ", 2, 4, dyn_at, 0x1000 + dyn_at, 0, size, size, 8)
    if interp:
        ph += struct.pack("<IIQQQQQQ", 3, 4, int_at, 0x1000 + int_at, 0, len(interp) + 1, len(interp) + 1, 1)
    head = b"\x7fELF\2\1\1" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, phs, 0, 0, 0)
    return head + ph + body


class Steady(Base):
    """Lo que no se pudo comprobar no se juzga, no se toca y se repite."""
    DATA = bytes(range(256)) * 1024

    def writes_during_the_read(self, path, data):
        done = []

        def look(fd, small, look=kc._look):
            if not done:
                done.append(1)
                time.sleep(0.02)
                with open(path, "r+b") as f:
                    f.write(data)
            return look(fd, small)
        return mock.patch.object(kc, "_look", look)

    def test_a_write_in_place_during_the_reading_waits(self):
        for kind, name in ((kc.ACCOUNT, "passwd"), (kc.LIBRARY, "libx.so"), (kc.LIBRARY, "big.so")):
            data = PASSWD if name == "passwd" else self.DATA
            for known in (False, True):
                path = self.file(f"{name}{known}", data)
                if known:
                    self.assertEqual(self.look(path, kind)["verdict"], "ok")
                with self.writes_during_the_read(path, b"R" * 40), \
                        mock.patch.object(kc, "_same_blocks", lambda *_a: False):
                    self.assertEqual(self.look(path, kind)["verdict"], "wait", (name, known))
                self.assertEqual(self.look(path, kind)["verdict"], "ok")
        self.assertEqual((self.pushed, self.evicted), ([], 0))

    def test_a_disk_error_is_not_a_difference_and_nothing_is_dropped(self):
        for kind in (kc.ACCOUNT, kc.LIBRARY):
            path = self.file(f"f{kind}", self.DATA)
            self.fails = True
            self.assertEqual(self.look(path, kind)["verdict"], "unread")
            self.assertNotIn(path, kc._known)
            self.fails = False
            self.assertEqual(self.look(path, kind)["verdict"], "ok")
        self.assertEqual((self.pushed, self.evicted), ([], 0))

    def test_what_a_failed_write_left_in_memory_stays_there(self):
        for direct in (True, False):
            self.direct, self.lost = direct, True
            path = self.file(f"passwd{direct}", PASSWD)
            self.disk[path] = PASSWD.replace(b"ana", b"eva")
            got = self.look(path)
            self.assertEqual(got["verdict"], "memory" if direct else "ok")
        self.assertEqual(self.evicted, 0)
        (f,) = self.pushed
        self.assertIn("ha dado errores", f["detail"])
        self.assertNotIn("núcleo lo permite", f["why"])
        self.assertIn("reinici", f["why"])

    def test_what_could_not_be_checked_is_repeated_and_counted(self):
        path = self.file("libx.so", self.DATA)
        kc._files["a"] = {"path": path, "kind": kc.LIBRARY, "via": None, "pids": set(), "at": None, "born": 0.0,
                          "size": 1, "round": kc.ROUND_S}
        self.fails, now, gaps = True, time.monotonic(), []
        for _ in range(7):
            kc._turn(["a"], lambda: False)
            gaps.append(round(kc._files["a"]["again"] - time.monotonic()))
        self.assertEqual(gaps, [30, 60, 120, 240, 480, 960, 960])
        self.assertIsNone(kc._files["a"]["at"])
        self.assertEqual(kc.status()["pending"], 1)
        self.assertEqual(kc._batch(now + 100, 30.0), [])
        self.assertEqual(kc._batch(now + 990, 30.0), ["a"])
        self.fails = False
        kc._turn(["a"], lambda: False)
        self.assertEqual((kc.status()["pending"], "again" in kc._files["a"]), (0, False))

    def test_one_that_cannot_be_opened_is_not_one_that_is_gone(self):
        path = self.file("sudoers", b"root ALL=(ALL) ALL\n")
        with mock.patch.object(kc, "account_paths", lambda: [path]):
            kc.check_accounts()
            with mock.patch.object(kc, "_regular", lambda p: None), \
                    mock.patch("arx.modules.fusefence.safe_open", lambda *_a, **_k: None), \
                    mock.patch("arx.modules.fusefence.last_why", lambda: "fuse"):
                kc.check_accounts()
        self.assertIn(path, kc._known)
        self.assertEqual((kc._state["unread"], kc.status()["pending"]), (1, 1))

    def test_another_date_keeps_the_package_generation(self):
        path = self.file("libx.so", self.DATA)
        self.pkg[path] = {("sha256", sha(self.DATA))}
        self.look(path, kc.LIBRARY)
        with mock.patch.object(pkgdb, "generation", lambda: "g2"):
            os.utime(path, (1, 1))
            self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "ok")
            self.assertEqual(kc._known[path]["gen"], "g1")
            self.assertFalse(kc.packaged(os.stat(path)))

    def test_the_list_of_accounts_survives_a_failure(self):
        path = self.file("passwd", PASSWD)
        with mock.patch.object(kc, "account_paths", lambda: [path]):
            kc.check_accounts()
        with mock.patch.object(kc, "_account_sig", lambda: "otra"), \
                mock.patch.object(kc, "account_paths", side_effect=RuntimeError("x")):
            before = kc._state["checks"]
            kc.check_accounts()
            self.assertEqual(kc._state["checks"], before + 1)
        with mock.patch.object(kc, "_account_sig", lambda: "otra"), \
                mock.patch.object(kc, "account_paths", lambda: []) as _again:
            kc.check_accounts()
            self.assertEqual(kc._when["sig"], "otra", "la vez siguiente se pregunta otra vez")

    def test_the_account_tables_go_by_their_whole_path(self):
        a, b = b"root:x:0:0:r:/root:/bin/sh\n", b"root:x:0:0:r:/root:/bin/zsh\n"
        self.assertIn("root", " ".join(kc.changes("/etc/passwd", a, b)))
        self.assertNotEqual(kc.changes("/etc/passwd", a, b), kc.changes("/etc/pam.d/passwd", a, b))


class OwnThread(Base):
    def setUp(self):
        super().setUp()
        for name, new in (("refresh", lambda now: None), ("STEP_S", 0.2), ("_ask_since", lambda: None)):
            p = mock.patch.object(kc, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_a_reading_that_does_not_come_back_does_not_stop_the_rest(self):
        good, bad = self.file("passwd", PASSWD), self.file("lejos", b"x\n")
        release, inside, seen = threading.Event(), threading.Event(), []
        real = kc.judge

        def judge(fd, key, path, kind):
            if path == bad:
                inside.set()
                release.wait(20)
            else:
                seen.append(path)
            return real(fd, key, path, kind)
        with mock.patch.object(kc, "judge", judge), mock.patch.object(kc, "account_paths", lambda: [bad, good]):
            kc._when["accounts"] = True
            self.wake()
            first = kc._worker["thread"]
            self.addCleanup(self.stop_thread)
            self.addCleanup(release.set)
            self.assertTrue(inside.wait(10))
            until = time.monotonic() + 10
            while good not in seen and time.monotonic() < until:
                time.sleep(0.1)
                kc._when["accounts"] = True
                self.wake()
            self.assertIn(good, seen)
            self.assertIsNot(kc._worker["thread"], first)
            while not kc.status()["pending"] and time.monotonic() < until:      # se apunta al acabar la vuelta, tras `good`
                time.sleep(0.02)
            got = kc.status()
            self.assertEqual((got["replaced"], got["waiting_for"], got["pending"]), (1, [bad], 1))
            release.set()
            first.join(10)
            self.assertFalse(first.is_alive(), "el que esperaba, al volver, termina")
            self.assertEqual(kc.status()["waiting_for"], [])

    def test_a_slow_disk_that_keeps_answering_is_waited_for(self):
        path = self.file("passwd", PASSWD)

        def slow(fd, size, sink):
            for at in range(0, size, 8):
                time.sleep(0.05)
                sink(memoryview(os.pread(fd, 8, at)))
            return True
        with mock.patch.object(pc, "disk_read", slow), mock.patch.object(kc, "account_paths", lambda: [path]):
            kc._when["accounts"] = True
            self.wake()
            self.addCleanup(self.stop_thread)
            until = time.monotonic() + 10
            while not kc._state["ok"] and time.monotonic() < until:
                time.sleep(0.1)
                self.wake()
        self.assertEqual((kc._state["ok"], kc._state["replaced"]), (1, 0))

    def test_it_says_that_nothing_goes_on(self):
        alive, done = mock.Mock(**{"is_alive.return_value": True}), mock.Mock(**{"is_alive.return_value": False})
        with mock.patch.dict(kc._worker, thread=alive), \
                mock.patch.dict(kc._step, name="x", at=time.monotonic() - 5):
            for held, want in (([alive] * kc.TRAPPED_MAX, True), ([alive, done] * 2, False)):
                kc._trapped[:] = [{"thread": t, "name": "x", "dev": None, "point": None} for t in held]
                self.assertIs(kc.status()["stalled"], want)
            kc._trapped[:] = [{"thread": alive, "name": "x", "dev": None, "point": None}] * kc.TRAPPED_MAX
            kc._step["at"] = None
            self.assertIs(kc.status()["stalled"], False)
        kc._trapped.clear()

    def test_a_slow_answer_about_packages_is_not_waited_for_again(self):
        path = self.file("libx.so", b"x" * 100)
        clock = [0.0]

        def slow(p, st):
            clock[0] += kc.SLOW_S + 1
            return "demo", {("sha256", "0" * 64)}
        with mock.patch.object(kc.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(pc, "_reference", side_effect=slow) as asked:
            self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "wait")
            self.assertEqual(self.look(path, kc.LIBRARY)["verdict"], "wait")
            self.assertEqual(asked.call_count, 1)
            clock[0] += kc.SLOW_OFF_S
            self.look(path, kc.LIBRARY)
            self.assertEqual(asked.call_count, 2)
        self.assertEqual(self.pushed, [])


class UnitsAside(Base):
    def test_a_unit_that_does_not_answer_is_left_aside(self):
        kc._state["said"] = {"/etc/systemd/system/x.service": 1}
        self.assertTrue(kc._units_changed())
        kc._trapped[:] = [{"thread": threading.current_thread(), "name": "units", "dev": None, "point": None}]
        self.assertFalse(kc._units_changed())


class TheList(Base):
    """refresh: qué entra, en qué orden y qué se olvida."""
    def setUp(self):
        super().setUp()
        self.units, self.dirs, self.pids = [], [], {}
        p = mock.patch.multiple(kc, _units=self.set_units, _units_changed=lambda: self.changed,
                                loaded=lambda pid: self.pids[pid])
        self.changed, self.lists = False, 0
        p.start()
        self.addCleanup(p.stop)
        for name, new in ((("arx.modules.proctable.pids"), lambda: list(self.pids)),):
            q = mock.patch(name, new)
            q.start()
            self.addCleanup(q.stop)

    def set_units(self, now):
        self.lists += 1
        kc._state["units"], kc._when["units"] = list(self.units), now

    def test_a_new_unit_enters_with_the_next_sweep(self):
        a, b = self.file("a", b"#!/bin/sh\n"), self.file("b", b"#!/bin/sh\n")
        self.units = [(a, kc.RUN, kc.ROUND_S)]
        kc.refresh(100.0)
        self.units.append((b, kc.RUN, kc.ROUND_S))
        kc.refresh(130.0)
        self.assertEqual((list(kc._files), self.lists), ([a], 1))
        self.changed = True
        kc.refresh(160.0)
        self.assertEqual(sorted(kc._files), [a, b])
        self.assertIn(b, kc._batch(160.0, 30.0), "lo nuevo se lee en ese barrido")

    def test_a_list_that_fails_keeps_the_last_and_is_tried_again(self):
        a = self.file("a", b"x")
        self.units = [(a, kc.RUN, kc.ROUND_S)]
        kc.refresh(100.0)
        with mock.patch.object(kc, "_units", side_effect=RuntimeError("x")) as tried:
            kc.refresh(100.0 + kc.UNITS_S)
            kc.refresh(130.0 + kc.UNITS_S)
            self.assertEqual(tried.call_count, 2)
        self.assertEqual(list(kc._files), [a])

    def test_what_does_not_fit_is_counted_and_the_units_go_first(self):
        self.units = [(self.file(f"u{i}", b"x"), kc.RUN, kc.ROUND_S) for i in range(6)]
        with mock.patch.object(kc, "FILES_MAX", 4):
            kc.refresh(100.0)
        self.assertEqual(list(kc._files), [u[0] for u in self.units[:4]])
        self.assertEqual(kc.status()["omitted"], 2)

    def test_what_leaves_every_list_is_forgotten(self):
        a, b = self.file("a", b"x"), self.file("b", b"y")
        self.units = [(a, kc.RUN, kc.ROUND_S), (b, kc.RUN, kc.ROUND_S)]
        kc.refresh(100.0)
        kc._turn([a, b], lambda: False)
        self.assertEqual((len(kc._known), len(kc._by_id)), (2, 2))
        self.units.pop()
        self.changed = True
        kc.refresh(130.0)
        self.assertEqual((list(kc._known), len(kc._by_id)), ([a], 1))


class TwoHundredContainers(Base):
    def test_the_same_image_counts_once_and_nobody_is_left_without_a_turn(self):
        maps = {}
        root = os.stat("/")

        def loaded(pid):   # el mismo fichero de la imagen, con otro dispositivo en cada contenedor
            out = {}
            for i in range(40):
                out[f"{i}:4194304:1:1|/usr/lib/l{i}.so"] = {
                    "path": f"/usr/lib/l{i}.so", "kind": kc.LIBRARY, "via": (pid, "1-2"), "dev": str(pid), "pids": {pid},
                    "round": kc.ROUND_S, "size": 4 << 20}
            maps[pid] = out
            return out
        self.assertTrue(root)
        import io
        stat_line = "1 (x) " + " ".join(["0"] * 19 + ["5", "9"])
        with mock.patch("arx.modules.proctable.pids", lambda: range(1, 201)), mock.patch.object(kc, "loaded", loaded), \
                mock.patch.object(kc, "_units", lambda now: kc._when.update(units=now)), \
                mock.patch.object(kc, "_units_changed", lambda: False), \
                mock.patch.object(kc.os, "stat", lambda *_a, **_k: mock.Mock(st_uid=0)), \
                mock.patch.object(kc, "open", lambda *_a, **_k: io.StringIO(stat_line), create=True):
            kc.refresh(0.0)
        self.assertEqual((len(maps), len(kc._files), kc._state["omitted"]), (200, 40, 0))
        self.assertTrue(all(len(f["vias"]) == kc.VIAS_MAX for f in kc._files.values()))

    def test_the_long_turns_advance_when_the_short_ones_do_not_fit(self):
        def add(name, n, size, turn):
            kc._files.update({f"/{name}{i}": {"path": f"/{name}{i}", "kind": kc.LIBRARY, "via": None, "pids": set(),
                                              "at": None, "born": 0.0, "size": size, "round": turn} for i in range(n)})
        add("l", 8000, 1 << 20, kc.ROUND_S)      # 8 GB cada cinco minutos: no caben
        add("p", 60, 30 << 20, kc.PROGRAMS_S)    # 1,8 GB de programas
        now, last = 0.0, {}
        while now < 7200:
            keys = kc._batch(now, 30.0 if now else 0.0)
            self.assertLessEqual(sum(kc._files[k]["size"] for k in keys), kc.SWEEP_BYTES + (32 << 20))
            for k in keys:
                last.setdefault(k, now)
                kc._files[k]["at"] = now
            now += 30.0
        self.assertEqual(len(last), len(kc._files), "todos tienen su turno")
        self.assertLessEqual(max(at for k, at in last.items() if k.startswith("/p")), 2 * kc.PROGRAMS_S)

    def test_the_containers_do_not_delay_the_files_of_the_host(self):
        def add(name, n, size, turn, via):
            kc._files.update({f"/{name}{i}": {"path": f"/{name}{i}", "kind": kc.LIBRARY, "via": via, "pids": set(),
                                              "at": 0.0, "born": 0.0, "size": size, "round": turn} for i in range(n)})
        add("l", 1100, 1 << 17, kc.ROUND_S, None)
        add("p", 40, 7 << 20, kc.PROGRAMS_S, None)
        add("c", 200 * 20, 1 << 20, kc.ROUND_S, (7, "1-2"))      # doscientas imágenes distintas
        add("d", 200, 20 << 20, kc.PROGRAMS_S, (7, "1-2"))
        now, worst, seen = 30.0, {}, set()
        while now < 7200:
            for k in kc._batch(now, 30.0):
                worst[k[1]] = max(worst.get(k[1], 0), now - kc._files[k]["at"])
                kc._files[k]["at"] = now
                seen.add(k)
            now += 30.0
        self.assertEqual(len(seen), len(kc._files))
        self.assertLessEqual(worst["l"], 300)
        self.assertLessEqual(worst["p"], 1230)

    def test_who_lets_people_in_goes_every_five_minutes(self):
        for path, short in (("/usr/sbin/sshd", True), ("/bin/login", True), ("/usr/bin/dockerd", False)):
            self.assertIs(kc._lets_in(path), short, path)


class WhatItReads(Base):
    def test_the_loader_cache_in_its_two_formats(self):
        rows = [("libc.so.6", "/lib/libc.so.6"), ("libpam.so.0", "/lib/libpam.so.0"), ("libc.so.6", "/lib32/libc.so.6")]
        want = {"libc.so.6": ["/lib/libc.so.6", "/lib32/libc.so.6"], "libpam.so.0": ["/lib/libpam.so.0"]}
        self.assertEqual(kc.ld_cache(cache_file(rows)), want)
        self.assertEqual(kc.ld_cache(cache_file(rows, old=True)), want)
        self.assertEqual(kc.ld_cache(b"otra cosa"), {})
        self.assertEqual(kc.ld_cache(cache_file(rows)[:60]), {})

    def test_what_a_program_needs_and_what_those_need(self):
        d = os.path.realpath(self.dir)
        libb = self.file("libb.so", elf())
        liba = self.file("liba.so", elf(["libb.so"]))
        own = os.path.join(d, "own")
        os.mkdir(own)
        mine = os.path.join(own, "libmine.so")
        with open(mine, "wb") as f:
            f.write(elf())
        prog = self.file("prog", elf(["liba.so", "libmine.so", "libno.so"], "$ORIGIN/own"))
        table = self.file("ld.so.cache", cache_file([("liba.so", liba), ("libb.so", libb), ("libno.so", "/no/existe")]))
        with mock.patch.object(kc, "LD_CACHE", table):
            self.assertEqual(sorted(kc.needs(os.path.join(d, "prog"))), sorted(map(os.path.realpath, (liba, libb, mine))))
            self.assertEqual(kc.needs(self.file("texto", b"#!/bin/sh\n")), [])
        self.assertTrue(prog)

    def test_what_could_not_be_opened_is_asked_again(self):
        liba = self.file("liba.so", elf())
        prog = os.path.realpath(self.file("prog", elf(["liba.so"])))
        table = self.file("ld.so.cache", cache_file([("liba.so", liba)]))
        real = kc._open
        with mock.patch.object(kc, "LD_CACHE", table):
            with mock.patch.object(kc, "_open", lambda i: None if i["path"] == prog else real(i)):
                self.assertEqual(kc.needs(prog), [])
            self.assertEqual(kc.needs(prog), [os.path.realpath(liba)])

    def test_a_copy_per_container_is_not_the_same_file(self):
        def keys(over):
            out = set()
            for dev in (7, 8):
                m = mock.Mock(key=(dev, 5), perms="r-xp", path="/usr/lib/l.so", lo=1, hi=2)
                there = mock.Mock(st_dev=dev, st_ino=5, st_size=9, st_mtime_ns=1, st_ctime_ns=1)
                with mock.patch("arx.modules.memint.mappings", lambda pid, m=m: [m]), \
                        mock.patch("arx.modules.proctable.exe_link", lambda pid: "/usr/bin/x"), \
                        mock.patch("arx.modules.fusefence.proc_stat", lambda p, there=there: there), \
                        mock.patch("arx.modules.containers._root_overlay", lambda pid: over):
                    out |= set(kc.loaded(dev))
            return out
        self.assertEqual((len(keys({"upperdir": "/u"})), len(keys({}))), (1, 2))

    def test_what_several_need_is_read_once_and_an_update_again(self):
        libb = self.file("libb.so", elf())
        liba = self.file("liba.so", elf(["libb.so"]))
        progs = [self.file(f"prog{i}", elf(["liba.so"])) for i in range(20)]
        table = self.file("ld.so.cache", cache_file([("liba.so", liba), ("libb.so", libb)]))
        real, read = kc.elf_needs, []
        with mock.patch.object(kc, "LD_CACHE", table), \
                mock.patch.object(kc, "elf_needs", lambda f: read.append(1) or real(f)), \
                mock.patch.object(kc.statsig, "stamp", lambda st: (st.st_ino, st.st_size, st.st_mtime_ns)):
            both = sorted(map(os.path.realpath, (liba, libb)))
            self.assertEqual(sorted(kc.needs(*progs)), both)
            self.assertEqual(len(read), 22)
            self.assertEqual(sorted(kc.needs(*progs)), both)
            self.assertEqual(len(read), 22, "las mismas versiones no se vuelven a leer")
            self.file("liba.so", elf(["libno.so", "libno2.so"]))
            self.assertEqual(kc.needs(*progs), [os.path.realpath(liba)])
            self.assertEqual(len(read), 23)

    def test_the_loader_is_one_of_them(self):
        ld = self.file("ld.so", elf())
        data = elf(interp=ld)
        self.assertEqual(kc.elf_needs(lambda at, n: data[at:at + n])[0], ld)
        for bad in (b"", b"\x7fELF", data[:70]):
            with self.assertRaises((ValueError, struct.error)):
                kc.elf_needs(lambda at, n, bad=bad: bad[at:at + n])

    def test_the_commands_of_a_unit(self):
        unit = self.file("x.service", b"[Service]\nExecStartPre=-/usr/bin/a --log /b\nExecStart=!!/bin/sh -c '/opt/c'\n"
                                      b"#ExecStart=/no\nWorkingDirectory=/tampoco\n")
        self.assertEqual(kc._words(unit, True), ["/usr/bin/a", "/b", "/bin/sh", "/opt/c"])
        cron = self.file("cron", b"# /no\n5 * * * * root cd / && /usr/local/bin/copia\n")
        self.assertIn("/usr/local/bin/copia", kc._words(cron, False))


class Turns(Base):
    def files(self, n, size, turn=None):
        kc._files.update({f"/l{i}": {"path": f"/l{i}", "kind": kc.LIBRARY, "via": None, "pids": set(), "at": None,
                                     "born": 0.0, "size": size, "round": turn or kc.ROUND_S} for i in range(n)})

    def run_for(self, seconds, gap=30.0):
        last, worst, most, now = {}, 0.0, 0, 0.0
        first = None
        while now <= seconds:
            keys = kc._batch(now, gap if now else 0.0)
            most = max(most, sum(kc._files[k]["size"] for k in keys))
            for k in keys:
                if k in last:
                    worst = max(worst, now - last[k])
                last[k] = kc._files[k]["at"] = now
            if first is None and len(last) == len(kc._files):
                first = now
            now += gap
        worst = max([worst, *(seconds - at for at in last.values())])
        return first, worst, most

    def test_everything_is_read_in_five_minutes(self):
        self.files(600, 1 << 20)
        first, worst, most = self.run_for(3600)
        self.assertLessEqual(first, 300)
        self.assertLessEqual(worst, 300)
        self.assertLess(most, 110 << 20)

    def test_a_sweep_has_a_limit(self):
        self.files(4000, 4 << 20)
        _first, _worst, most = self.run_for(600)
        self.assertLessEqual(most, kc.SWEEP_BYTES + (4 << 20))

    def test_the_programs_go_slower(self):
        self.files(10, 60 << 20, kc.PROGRAMS_S)
        _first, worst, _most = self.run_for(3600)
        self.assertGreater(worst, kc.ROUND_S)
        self.assertLessEqual(worst, kc.PROGRAMS_S)

    def test_what_was_read_at_once_does_not_fall_due_at_once(self):
        """Una racha (barridos cada 3 s y todo leído a la vez) y después la calma: ninguna se pasa de la vuelta ni hay
        un barrido que lo lea todo."""
        self.files(1000, 140 << 10)
        kc._files.update({f"/p{i}": {"path": f"/p{i}", "kind": kc.LIBRARY, "via": None, "pids": set(), "at": None,
                                     "born": 0.0, "size": 7 << 20, "round": kc.PROGRAMS_S} for i in range(40)})
        for f in kc._files.values():
            f["at"] = 0.0
        now, gap, worst, most = 3.0, 3.0, 0.0, 0
        while now < 3000:
            gap = 3.0 if now < 200 or 900 < now < 1200 else 30.0
            keys = kc._batch(now, gap)
            most = max(most, sum(kc._files[k]["size"] for k in keys))
            for k in keys:
                if k.startswith("/l"):
                    worst = max(worst, now - kc._files[k]["at"])
                kc._files[k]["at"] = now
            now += 3.0 if now < 200 or 900 < now < 1200 else 30.0
        self.assertLessEqual(worst, kc.ROUND_S)
        self.assertLess(most, 60 << 20)

    def test_something_urgent_goes_first_and_the_rest_is_kept(self):
        path = self.file("libx.so", b"x" * 100)
        kc._files.update({k: {"path": path, "kind": kc.LIBRARY, "via": None, "pids": set(), "at": None, "size": 1,
                              "round": 1.0} for k in ("a", "b", "c")})
        self.assertEqual(kc._turn(["a", "b", "c"], lambda: True), ["b", "c"])
        self.assertIsNotNone(kc._files["a"]["at"], "uno por llamada, aunque siempre haya algo urgente")

    def test_a_program_that_gives_powers_brings_its_libraries_and_the_accounts(self):
        lib = self.file("libx.so", b"x" * 100)
        with mock.patch.object(kc, "needs", lambda p: [lib]), mock.patch.object(kc, "loaded", lambda pid: {}), \
                mock.patch.object(kc, "check_accounts") as accounts:
            self.assertIsNone(kc.next_due())
            kc.ran("/usr/bin/sudo", [{"pid": 7}])
            self.assertLessEqual(kc.next_due(), time.monotonic())
            kc.work()
            self.assertEqual((accounts.call_count, kc._state["checks"]), (1, 1))
            self.assertIsNone(kc.next_due())
            kc.ran("/usr/bin/sudo", [{"pid": 8}])   # enseguida otra vez: se aplaza, no se salta
            self.assertGreater(kc.next_due(), time.monotonic())
            kc.work()
            self.assertEqual((accounts.call_count, kc._state["checks"]), (1, 1))
            self.assertEqual(kc._ran, {"/usr/bin/sudo": {8}})

    def test_a_failure_does_not_leave_work_pending_for_ever(self):
        with mock.patch.object(kc, "check_accounts", side_effect=RuntimeError("x")):
            kc.ran("/usr/bin/sudo", [])
            kc.work()
        self.assertIsNone(kc.next_due())

    def test_the_thread_serves_the_sweep(self):
        done = threading.Event()
        with mock.patch.object(kc, "check_accounts", done.set), mock.patch.object(kc, "refresh", lambda now: None):
            with kc._lock:
                kc._when["sweep"] = time.monotonic()
            self.wake()
            self.addCleanup(self.stop_thread)
            self.assertTrue(done.wait(10))


if __name__ == "__main__":
    unittest.main()

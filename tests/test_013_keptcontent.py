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
        self.direct, self.held, self.busy, self.pushed, self.reads = True, False, False, [], 0
        self.ahead = 3600.0
        self.names = {}
        for target, name, new in (
                (kc.os, "preadv", self._preadv), (kc.os, "pread", self._pread), (pc, "disk_read", self._disk),
                (pc, "evict", self._evict), (pc, "resident", lambda fd, size: None), (pc, "wake", lambda: None),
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
        if not self.direct:
            return False
        sink(memoryview(self._on_disk(fd)))
        return True

    def _evict(self, fd, size):
        if self.held:
            return False
        self.cache.pop(self._name(fd), None)
        return True

    def file(self, name, data):
        path = os.path.join(self.dir, name)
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
        calls = iter([False, True])
        self.assertEqual(kc._turn(["a", "b", "c"], lambda: next(calls)), ["b", "c"])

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
            with pc._cond:
                pc._cond.notify()
            pc._start()
            self.assertTrue(done.wait(10))


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · consumo: lo que en reposo no se repite, y la señal que hace repetirlo.

Cada prueba tiene dos mitades: sin cambios no se vuelve a hacer el trabajo caro; y con cada cosa que podría cambiar la
respuesta se hace en la llamada siguiente, no más tarde.
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cgroupfs, config, textio  # noqa: E402
from arx.modules import auditwake, fusefence, kguard, pkgdb, safepath, selfprotect, sensors, smbprobe  # noqa: E402
import _settled  # noqa: E402

PID = 4242


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.patch(config, "state_dir", lambda: Path(self.d))
        _settled.start(self)

    def patch(self, obj, name, new):
        p = mock.patch.object(obj, name, new)
        p.start()
        self.addCleanup(p.stop)

    def write(self, name, data):
        path = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return path


class ProcTrust(Base):
    """smbprobe.proc_trust: entero la primera vez; después, solo si algo de lo que depende cambió."""

    def setUp(self):
        super().setUp()
        self.patch(smbprobe, "PROC", self.d)
        self.lib, self.exe = self.write("lib/libsamba.so", "code"), self.write("smbd", "main")
        self.env, self.tracer, self.start, self.gen, self.own = b"PATH=/bin\0", "0", 1, 1, []
        self.write(f"{PID}/environ", self.env)
        self.extra = b""
        self.why = []
        self.full = []
        self.patch(smbprobe, "_status", lambda pid: {"TracerPid": self.tracer})
        self.patch(smbprobe, "_start", lambda pid: self.start)
        self.patch(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd")
        self.patch(smbprobe, "_maps", lambda pid: self.maps())
        self.patch(smbprobe, "_own_pages", lambda pid, zones: self.own)
        self.patch(smbprobe, "only_breakpoints", lambda *a, **k: False)
        self.patch(smbprobe, "_proc_trust", lambda pid, main=True: self.full.append(pid) or list(self.why))
        self.patch(fusefence, "safe_stat", lambda p: os.stat(p))
        self.patch(fusefence, "stat_proc_exe", lambda pid: os.stat(self.exe))
        self.patch(pkgdb, "generation", lambda: self.gen)
        self.patch(smbprobe, "_trusted", {})

    def maps(self):
        ino = os.stat(self.lib).st_ino
        return (f"7f0000001000-7f0000002000 r-xp 00001000 fd:01 {ino}    {self.lib}\n"
                f"7f0000002000-7f0000003000 rw-p 00002000 fd:01 {ino}    {self.lib}\n").encode() + self.extra

    def ask(self):
        self.full.clear()
        smbprobe.proc_trust(PID)
        return len(self.full)

    def test_idle_looks_once(self):
        self.assertEqual(self.ask(), 1)
        self.assertEqual([self.ask() for _ in range(5)], [0] * 5)

    def test_each_thing_it_depends_on_makes_it_look_at_once(self):
        def replaced():
            os.unlink(self.lib)
            self.lib = self.write("lib/libsamba.so", "edoc")

        def touched():
            st = os.stat(self.lib)
            self.write("lib/libsamba.so", "CODE")
            os.utime(self.lib, ns=(st.st_atime_ns, st.st_mtime_ns))   # el mtime vuelve; el ctime no

        cases = {
            "environment": lambda: self.write(f"{PID}/environ", b"LD_PRELOAD=/tmp/x.so\0"),
            "tracer": lambda: setattr(self, "tracer", "77"),
            "own pages": lambda: setattr(self, "own", [[b"7f0000001000-7f0000002000", b"r-xp", b"00001000"]]),
            "pages unreadable": lambda: setattr(self, "own", None),
            "new code zone": lambda: setattr(self, "extra", b"7f0000009000-7f000000a000 rwxp 00000000 00:00 0\n"),
            "file replaced": replaced,
            "file rewritten": touched,
            "its executable": lambda: self.write("smbd", "niam"),
            "another process": lambda: setattr(self, "start", 2),
            "packages": lambda: setattr(self, "gen", 2),
            "packages unknown": lambda: setattr(self, "gen", None),
            "seal": lambda: self.write("pkgseal.json", "{}"),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.write(f"{PID}/environ", self.env)
                self.tracer, self.start, self.gen, self.own, self.extra = "0", 1, 1, [], b""
                self.ask()
                self.assertEqual(self.ask(), 0)
                change()
                self.assertEqual(self.ask(), 1)

    def test_a_process_not_trusted_is_never_kept(self):
        self.why = [("traced", {"tracer": "7"})]
        self.assertEqual([self.ask() for _ in range(3)], [1, 1, 1])

    def test_it_is_looked_at_again_within_five_minutes(self):
        self.assertLessEqual(smbprobe.TRUST_FULL_S, 300)
        self.ask()
        with mock.patch.object(smbprobe.time, "monotonic", lambda t=time.monotonic(): t + smbprobe.TRUST_FULL_S):
            self.assertEqual(self.ask(), 1)


class OwnPages(unittest.TestCase):
    """smbprobe._own_pages: las páginas propias del proceso, las que están en swap también."""

    def test_flags(self):
        page = os.sysconf("SC_PAGE_SIZE")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(smbprobe, "PROC", d):
            os.mkdir(f"{d}/{PID}")
            zone = [b"%x-%x" % (0, 3 * page)]
            shared, own, swapped, none = 1 << 63 | 1 << 61, 1 << 63, 1 << 62, 0
            for pages, found in (((shared, none, shared), False), ((shared, own, shared), True),
                                 ((none, none, swapped), True), ((own, none, none), True)):
                with open(f"{d}/{PID}/pagemap", "wb") as f:
                    f.write(struct.pack("<3Q", *pages))
                self.assertEqual(smbprobe._own_pages(PID, [zone]), [zone] if found else [])
            with open(f"{d}/{PID}/pagemap", "wb") as f:
                f.write(b"\0" * 16)
            self.assertIsNone(smbprobe._own_pages(PID, [zone]))


class AuditLog(Base):
    """sensors._audit_poll: sin una línea nueva no se lee el registro."""

    def setUp(self):
        super().setUp()
        self.log = self.write("audit.log", "")
        self.patch(sensors, "AUDIT_LOG", self.log)
        self.patch(sensors, "AUDIT_CONF", os.path.join(self.d, "no-auditd.conf"))
        self.patch(sensors, "_audit_seen", {"key": None, "until": None})
        self.reads = []
        real = sensors._audit_read
        self.patch(sensors, "_audit_read", lambda p, now: self.reads.append(p) or real(p, now))
        for _ in range(3):
            sensors._audit_poll()
        self.reads.clear()

    def line(self, at, n=1):
        with open(self.log, "a") as f:
            f.write(f"type=SYSCALL msg=audit({at:.3f}:{n}): arch=c00000b7 syscall=56\n")

    def polls(self, n=1, now=None):
        self.reads.clear()
        for _ in range(n):
            sensors._audit_poll(now)
        return len(self.reads)

    def test_idle_reads_nothing(self):
        self.assertEqual(self.polls(5), 0)

    def test_a_new_line_is_read_in_the_next_call(self):
        self.line(time.time() - 60)
        self.assertEqual(self.polls(), 1)
        self.assertEqual(self.polls(3), 0)

    def test_the_last_event_left_for_later_is_read_when_it_is_no_longer_recent(self):
        now = time.time()
        self.line(now)
        self.polls(1, now)
        off = json.loads(Path(self.d, sensors.AUDIT_TAIL_STATE).read_text())["off"]
        self.assertEqual(off, 0)
        self.assertGreaterEqual(self.polls(1, now + sensors.AUDIT_YOUNG_S + 0.1), 1)
        off = json.loads(Path(self.d, sensors.AUDIT_TAIL_STATE).read_text())["off"]
        self.assertEqual(off, os.path.getsize(self.log))

    def test_rotated(self):
        os.rename(self.log, self.log + ".1")
        self.write("audit.log", "")
        self.assertEqual(self.polls(), 1)


class AuditWakeStops(unittest.TestCase):
    """auditwake espera sin plazo: stop() lo despierta."""

    def test_the_bell_ends_the_wait(self):
        w = auditwake._Watcher(lambda why: None, "/nowhere/audit.log")
        quiet, w.bell = os.pipe(), os.pipe()
        os.set_blocking(quiet[0], False)                # como el de inotify
        w.fd = quiet[0]
        self.addCleanup(os.close, quiet[1])
        w.thread = threading.Thread(target=w.loop, daemon=True)
        w.thread.start()
        t0 = time.monotonic()
        w.stop()
        self.assertFalse(w.thread.is_alive())
        self.assertLess(time.monotonic() - t0, 2)


def _event(wd, mask, name=b""):
    pad = (name + b"\0" * 16)[:16] if name else b""
    return struct.pack("iIII", wd, mask, 0, len(pad)) + pad


class Slices(Base):
    """kguard.Accounts.slices: user.slice se recorre cuando la vigilancia dice que algo cambió."""

    def setUp(self):
        super().setUp()
        self.r, self.w = os.pipe()
        self.addCleanup(os.close, self.w)
        self.addCleanup(os.close, self.r)
        self.watch = kguard.SliceWatch.__new__(kguard.SliceWatch)
        import select
        self.watch.fd, self.watch.paths, self.watch.wds = self.r, ("U", "S"), {1: "U", 2: "S"}
        self.watch.moved, self.watch.tried, self.watch.poller = True, 0.0, select.poll()
        self.watch.poller.register(self.r, select.POLLIN)
        self.added = []
        self.watch._add = self.added.append
        self.acc = kguard.Accounts.__new__(kguard.Accounts)
        self.acc.root, self.acc.watch, self.acc.slices_kept = "/x", self.watch, None
        self.entries, self.walks = [("user-1000.slice", True, 11)], []
        self.patch(selfprotect, "_cg_entries", lambda p: self.walks.append(p) or list(self.entries))

    def ask(self):
        self.walks.clear()
        self.acc.slices()
        return len(self.walks)

    def test_idle_walks_once(self):
        self.assertEqual([self.ask() for _ in range(4)], [1, 0, 0, 0])

    def test_what_appears_or_goes_is_seen_in_the_next_call(self):
        for mask, uids in ((kguard.IN_CREATE, {1001}), (kguard.IN_DELETE, set()), (kguard.IN_MOVED_FROM, set()),
                           (kguard.IN_Q_OVERFLOW, set())):
            with self.subTest(mask):
                self.ask()
                self.assertEqual(self.ask(), 0)
                os.write(self.w, _event(1, mask, b"" if mask == kguard.IN_Q_OVERFLOW else b"user-1001.slice"))
                self.assertEqual(self.watch.wait(1), uids)
                self.assertEqual(self.ask(), 1)

    def test_without_the_watch_it_is_walked_every_time(self):
        self.ask()
        os.write(self.w, _event(1, kguard.IN_IGNORED))
        self.watch.wait(1)
        self.assertEqual([self.ask() for _ in range(3)], [1, 1, 1])
        self.assertIn("U", self.added)                 # y se intenta vigilar otra vez
        self.acc.watch = None
        self.assertEqual([self.ask() for _ in range(3)], [1, 1, 1])

    def test_it_is_walked_again_within_five_minutes(self):
        self.assertLessEqual(kguard.SLICES_FULL_S, 300)
        self.ask()
        self.acc.slices_kept = (time.monotonic() - kguard.SLICES_FULL_S, {})
        self.assertEqual(self.ask(), 1)


class UnitCgroup(Base):
    """El cgroup de cada unidad: lo cuenta el núcleo en cada vuelta; con algo que no es de Arx, se recorre entero."""

    def setUp(self):
        super().setUp()
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.cfg = {}
        self.k._note_spared = lambda unit, pids: None
        self.seen = (5, 0, [10, 11])
        self.walks = []
        self.patch(selfprotect, "settings", lambda cfg: {"enabled": True})
        self.patch(selfprotect, "unit_cache_stale", lambda: False)
        self.patch(selfprotect, "_identity_units", lambda: ["arx.service"])
        self.patch(selfprotect, "_main_pid", lambda unit: 10)
        self.patch(selfprotect, "_cgroup_tree", lambda unit: self.walks.append(unit) or {})
        self.patch(selfprotect, "unit_view", lambda: types.SimpleNamespace(look=lambda unit: self.seen))

    def sweep(self):
        self.walks.clear()
        self.k._sweep_foreign({10: 1, 11: 1})
        return len(self.walks)

    def test_idle_does_not_walk(self):
        self.assertEqual([self.sweep() for _ in range(4)], [1, 0, 0, 0])

    def test_anything_else_walks_in_the_same_pass(self):
        for name, seen in {"another process": (5, 0, [10, 11, 99]), "a cgroup inside": (5, 1, [10, 11]),
                           "no answer": None, "too many": (5, 0, None)}.items():
            with self.subTest(name):
                self.seen = (5, 0, [10, 11])
                self.sweep()
                self.assertEqual(self.sweep(), 0)
                self.seen = seen
                self.assertEqual([self.sweep(), self.sweep()], [1, 1])

    def test_it_is_walked_within_five_minutes(self):
        self.assertLessEqual(selfprotect.FOREIGN_FULL_S, 300)
        self.sweep()
        self.k._foreign_full["arx.service"] -= selfprotect.FOREIGN_FULL_S
        self.assertEqual(self.sweep(), 1)

    def test_what_is_kept_open_answers_now_and_is_opened_again_when_it_is_gone(self):
        path, opened = self.write("procs", "10\n"), []
        kept = cgroupfs.KeptFiles()
        self.addCleanup(kept.close)

        def opener():
            opened.append(1)
            return os.open(path, os.O_RDONLY)
        self.assertEqual(kept.read("a", opener), "10\n")
        self.write("procs", "10\n99\n")
        self.assertEqual((kept.read("a", opener), len(opened)), ("10\n99\n", 1))
        os.close(kept.fds["a"])                         # el núcleo ya no contesta por ese descriptor
        kept.fds["a"] = os.open(self.d, os.O_RDONLY)
        self.assertEqual((kept.read("a", opener), len(opened)), ("10\n99\n", 2))


class Mounts(unittest.TestCase):
    """fusefence._table: el aviso de montajes la relee en la misma llamada; una tabla ya dada no cambia."""

    def test_the_notice_reads_it_again(self):
        line = "{} 1 0:{} / {} rw - ext4 /dev/x rw\n"
        with tempfile.TemporaryDirectory() as d, mock.patch.object(fusefence, "PROC", d), \
                mock.patch.object(fusefence.sys, "platform", "linux"), \
                mock.patch.object(fusefence, "_cache", {"now": {**fusefence._cache["now"], "at": None, "raw": None}}):
            os.mkdir(f"{d}/self")
            path, changed = f"{d}/self/mountinfo", [False]
            with mock.patch.object(fusefence, "_changed", lambda: changed[0]):
                with open(path, "w") as f:
                    f.write(line.format(20, 1, "/"))
                a = fusefence._table()
                with open(path, "a") as f:
                    f.write(line.format(21, 2, "/mnt"))
                self.assertIs(fusefence._table(), a)
                changed[0] = True
                b = fusefence._table()
            self.assertEqual((len(a["mounts"]), len(b["mounts"])), (1, 2))
            self.assertEqual(b["points"], {"/", "/mnt"})


class MountNumber(unittest.TestCase):
    """textio.mnt_id: el número del montaje de un descriptor, de una lectura y siempre preguntado otra vez."""

    def test_the_number_and_what_cannot_be_read(self):
        with tempfile.TemporaryDirectory() as d:
            path = f"{d}/3"
            for text, want in (("pos:\t0\nflags:\t02\nmnt_id:\t31\nino:\t7\n" + "x mnt_id:\t9\n" * 900, 31),
                               ("pos:\t0\nmnt_id:\t32\n", 32),
                               ("pos:\t0\nflags:\t02\n", None), ("mnt_id:\n", None), ("mnt_id:\tx\n", None)):
                with open(path, "w", newline="\n") as f:
                    f.write(text)
                self.assertEqual(textio.mnt_id(path), want)
            self.assertIsNone(textio.mnt_id(f"{d}/4"))

    @unittest.skipUnless(os.path.isdir("/proc/self/fdinfo"), "Linux")
    def test_the_three_readers_say_what_the_kernel_says(self):
        for path in ("/", "/proc", "/sys"):
            fd = os.open(path, os.O_RDONLY)
            try:
                with open(f"/proc/self/fdinfo/{fd}") as f:
                    want = next(int(line.split()[1]) for line in f if line.startswith("mnt_id:"))
                self.assertEqual([config.mnt_id(fd), safepath._mnt_id(fd), fusefence.mnt_id(fd)], [want] * 3)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()

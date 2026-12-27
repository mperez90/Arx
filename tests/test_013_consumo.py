"""0.1.3 · consumo: lo que en reposo no se repite, y la señal que hace repetirlo.

Cada prueba tiene dos mitades: sin cambios no se vuelve a hacer el trabajo caro; y con cada cosa que podría cambiar la
respuesta se hace en la llamada siguiente, no más tarde.
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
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
from _nohost import next_tick  # noqa: E402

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
                next_tick(self.d)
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

    def test_a_page_in_swap_is_compared_like_one_in_memory(self):
        page = os.sysconf("SC_PAGE_SIZE")
        unit, pat = 4, struct.pack("<I", 0xD42000A0)
        code = b"\x90" * page * 2
        rng = f"0-{2 * page:x}"
        with tempfile.TemporaryDirectory() as d, mock.patch.object(smbprobe, "PROC", d), \
                mock.patch.object(smbprobe.platform, "machine", lambda: "arm64"), \
                mock.patch.object(fusefence, "proc_stat", os.stat), \
                mock.patch.object(fusefence, "proc_open", lambda p: open(p, "rb")):
            os.makedirs(f"{d}/{PID}/map_files")
            with open(f"{d}/{PID}/map_files/{rng}", "wb") as f:
                f.write(code)
            for flag in (1 << 63, 1 << 62):
                for put, want in ((pat, True), (b"\0" * unit, False)):
                    with self.subTest(flag=flag, want=want):
                        with open(f"{d}/{PID}/mem", "wb") as f:
                            f.write(code[:page] + put + code[page + unit:])
                        with open(f"{d}/{PID}/pagemap", "wb") as f:
                            f.write(struct.pack("<2Q", 1 << 63 | 1 << 61, flag))
                        zone = [rng.encode(), b"r-xp", b"0"]
                        self.assertEqual(smbprobe._own_pages(PID, [zone]), [zone])
                        self.assertIs(smbprobe._only_breakpoints_in(PID, zone), want)

    def test_the_whole_look_counts_the_ones_in_swap(self):
        page = os.sysconf("SC_PAGE_SIZE")
        for flags, want in ((1 << 62, ["rewritten"]), (1 << 62 | 1 << 61, [])):
            with self.subTest(flags), tempfile.TemporaryDirectory() as d, mock.patch.object(smbprobe, "PROC", d), \
                    mock.patch.object(smbprobe, "_env_and_tracer", lambda pid: ([], True)), \
                    mock.patch.object(smbprobe, "_exe", lambda pid: "/x"), \
                    mock.patch.object(smbprobe, "only_breakpoints", lambda *a, **k: False):
                os.mkdir(f"{d}/{PID}")
                with open(f"{d}/{PID}/smaps", "w") as f:
                    f.write(f"0-{page:x} r-xp 00000000 fd:01 7    /lib/x.so\nAnonymous:  0 kB\nSwap:  4 kB\n")
                with open(f"{d}/{PID}/pagemap", "wb") as f:
                    f.write(struct.pack("<Q", flags))
                self.assertEqual([c for c, _ in smbprobe._proc_trust(PID) if c == "rewritten"], want)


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

    def test_rotated_and_the_new_one_does_not_open_once(self):
        self.line(time.time() - 60)
        os.rename(self.log, self.log + ".1")
        self.line(time.time() - 60, 2)
        real = open

        def fails(path, *a, **k):
            if str(path) == self.log:
                raise OSError(24, "too many open files")
            return real(path, *a, **k)
        with mock.patch.object(sensors, "open", fails, create=True):
            self.assertEqual(self.polls(), 1)
        self.assertEqual(self.polls(), 1)               # en la llamada siguiente, sin esperar a otra línea
        kept = json.loads(Path(self.d, sensors.AUDIT_TAIL_STATE).read_text())
        self.assertEqual((kept["ino"], kept["off"]), (os.stat(self.log).st_ino, os.path.getsize(self.log)))
        self.assertEqual(self.polls(3), 0)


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

    def test_without_the_bell_nothing_stays_open(self):
        from arx.modules import events
        fd = os.open(os.devnull, os.O_RDONLY)
        libc = types.SimpleNamespace(inotify_init1=lambda flags: fd, inotify_add_watch=lambda *a: 1)

        def no_pipe(flags):
            raise OSError(24, "too many open files")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(events, "_libc", lambda: libc), \
                mock.patch.object(auditwake.os, "pipe2", no_pipe, create=True):
            w = auditwake._Watcher(lambda why: None, f"{d}/audit.log")
            with self.assertRaises(OSError):
                w.arm()
        self.assertEqual(w.fd, -1)
        with self.assertRaises(OSError):
            os.fstat(fd)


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
        self.watch.set_at = time.monotonic()
        self.watch.poller.register(self.r, select.POLLIN)
        self.added, self.gone = [], []
        self.there = {"U": 1, "S": 2}                   # como inotify: a la misma carpeta, el mismo número
        self.watch._add = lambda p: self.added.append(p) or (
            p in self.there and self.watch.wds.update({self.there[p]: p}))
        self.watch.libc = types.SimpleNamespace(inotify_rm_watch=lambda fd, wd: self.gone.append(wd))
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
        self.there = {"S": 2}
        self.added.clear()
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

    def test_the_watch_is_put_again_on_what_is_there_now(self):
        for there, walks, left in (({"U": 1, "S": 2}, [0, 0], []), ({"U": 3, "S": 2}, [1, 0], [1]),
                                   ({"S": 2}, [1, 1], [3])):
            with self.subTest(there):
                self.ask()
                self.gone.clear()
                self.there = there
                self.assertEqual(self.ask(), 0)
                self.watch.set_at -= kguard.SLICES_FULL_S
                self.assertEqual(([self.ask(), self.ask()], self.gone), (walks, left))
                self.assertEqual(self.watch.wds, {wd: p for p, wd in there.items()})

    def test_a_session_noticed_elsewhere_puts_the_watch_on_the_new_one(self):
        self.ask()
        self.there = {"U": 3, "S": 2}
        self.assertEqual(self.ask(), 0)
        os.write(self.w, _event(2, kguard.IN_MOVED_TO, b"1001"))
        self.assertEqual(self.watch.wait(1), {1001})
        self.assertEqual((self.ask(), self.watch.wds, self.gone), (1, {2: "S", 3: "U"}, [1]))
        self.assertEqual(self.ask(), 0)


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

    def test_the_units_are_not_walked_in_the_same_pass(self):
        units = ["arx.service", "arx-gate.service", "arx-dnsearly.service"]
        self.patch(selfprotect, "_identity_units", lambda: units)
        clock, at = [1e6], {u: [] for u in units}
        self.patch(selfprotect, "time", types.SimpleNamespace(monotonic=lambda: clock[0], time=time.time))
        for _ in range(1000):
            self.sweep()
            for u in self.walks:
                at[u].append(clock[0])
            clock[0] += 2
        for u in units:
            gaps = [b - a for a, b in zip(at[u], at[u][1:])]
            self.assertLessEqual(max(gaps), selfprotect.FOREIGN_FULL_S)
            self.assertLessEqual(len(at[u]), 2000 / selfprotect.FOREIGN_FULL_S + 2)
        later = [t for u in units for t in at[u][1:]]   # la primera vez, todas
        self.assertEqual(len(later), len(set(later)))

    def test_a_long_list_is_read_to_the_end(self):
        pids = list(range(100000, 100900))
        text, real = "".join(f"{p}\n" for p in pids), os.pread
        path = self.write("procs", text)
        self.write("stat", "nr_descendants 0\nnr_dying_descendants 0\n")
        root = types.SimpleNamespace(stat=lambda d: os.stat(self.d),
                                     open=lambda p, flags: os.open(os.path.join(self.d, p.rsplit(".", 1)[1]), flags))
        view = contextlib.nullcontext((root, "x", True))
        self.patch(selfprotect, "_cg_view", lambda r: view)
        self.patch(selfprotect, "_unit_root", lambda unit, r: r)
        # como el núcleo: en cada lectura, una página como mucho y sin partir una línea
        self.patch(os, "pread", lambda fd, n, off: real(fd, min(n, 4096 // 7 * 7), off))
        look = selfprotect.UnitView()
        self.addCleanup(look.files.close)
        ino = os.stat(self.d).st_ino
        self.assertEqual(look.look("arx.service"), (ino, 0, pids))
        self.patch(selfprotect, "UNIT_VIEW_BYTES", len(text) - 7)
        self.assertEqual(look.look("arx.service"), (ino, 0, None))   # no cabe: no se da a medias
        self.assertTrue(os.path.exists(path))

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

    def table(self, d, text):
        """Una tabla de montajes de prueba y su reloj."""
        os.mkdir(f"{d}/self")
        with open(f"{d}/self/mountinfo", "w") as f:
            f.write(text)
        clock = [1000.0]
        for name, new in (("PROC", d), ("_hung", {}), ("_changed", lambda: False),
                          ("time", types.SimpleNamespace(monotonic=lambda: clock[0])),
                          ("_cache", {"now": {**fusefence._cache["now"], "at": None, "raw": None}})):
            p = mock.patch.object(fusefence, name, new)
            p.start()
            self.addCleanup(p.stop)
        return clock

    def test_a_mark_that_ends_is_judged_again(self):
        with tempfile.TemporaryDirectory() as d:
            clock = self.table(d, "1 0 8:1 / / rw - ext4 /dev/a rw\n2 1 0:50 / /nas rw - nfs4 h:/x rw\n")
            dev = fusefence._table()["by_id"][2]["dev"]
            for left in (20.0, 10.0):                   # en el trabajador: la marca llega en cada encargo
                fusefence.adopt_hung([["/nas", dev, left]])
                self.assertTrue(fusefence.risky("/nas/x"))
                clock[0] += 9
            clock[0] += 2
            fusefence.adopt_hung([])
            self.assertIsNone(fusefence.risky("/nas/x"))
            fusefence.note_hung("/nas", 30, dev)        # y en quien la pone
            self.assertTrue(fusefence.risky("/nas/x"))
            clock[0] += 31
            self.assertIsNone(fusefence.risky("/nas/x"))

    def test_what_another_thread_puts_meanwhile_stays(self):
        with tempfile.TemporaryDirectory() as d:
            clock = self.table(d, "1 0 8:1 / / rw - ext4 /dev/a rw\n2 1 0:50 / /nas rw - nfs4 h:/x rw\n")
            old, real = fusefence._table(), open
            for change in ("newer", "mark"):
                clock[0] += 6
                once = [1]

                def meanwhile(path, *a, **k):
                    f = real(path, *a, **k)
                    if once:
                        once.clear()
                        if change == "mark":
                            fusefence.note_hung("/nas", 60, old["by_id"][2]["dev"])
                        else:
                            fusefence._cache["now"] = {**old, "at": clock[0], "raw": "newer"}
                    return f
                with self.subTest(change), mock.patch.object(fusefence, "open", meanwhile, create=True):
                    got = fusefence._table()
                    self.assertIs(got, fusefence._cache["now"])
                    if change == "newer":
                        self.assertEqual(got["raw"], "newer")
                    else:
                        self.assertEqual([m["point"] for m in got["untrusted"]], ["/nas"])

    def test_a_notice_is_not_lost_when_another_thread_puts_an_older_one(self):
        with tempfile.TemporaryDirectory() as d:
            self.table(d, "1 0 8:1 / / rw - ext4 /dev/a rw\n")
            old, real, notices = fusefence._table(), open, [True]
            with real(f"{d}/self/mountinfo", "a") as f:
                f.write("2 1 0:50 / /mnt rw - ext4 /dev/b rw\n")
            once = [1]

            def meanwhile(path, *a, **k):
                if once:
                    once.clear()
                    fusefence._cache["now"] = {**old}
                return real(path, *a, **k)
            with mock.patch.object(fusefence.sys, "platform", "linux"), \
                    mock.patch.object(fusefence, "_changed", lambda: bool(notices and notices.pop())), \
                    mock.patch.object(fusefence, "open", meanwhile, create=True):
                self.assertEqual(fusefence._table()["points"], {"/", "/mnt"})
            self.assertEqual(fusefence._cache["now"]["points"], {"/", "/mnt"})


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

"""0.1.2 · heldfds: quién tiene ya abierto algo de lo que abrir pide una ventana, y qué unidad se lo pide a systemd.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import KEY, _Gate  # noqa: E402
from _nohost import next_tick  # noqa: E402
from arx import accounts  # noqa: E402
from arx.modules import coreguard as cg  # noqa: E402
from arx.modules import fusefence, heldfds, procguard, rawdisk, selfprotect  # noqa: E402

PROC, SYSFS, TRACE, EXT4 = procguard.PROC_MAGIC, procguard.SYSFS_MAGIC, cg.TRACEFS_MAGIC, 0xEF53
REG, CHR, BLK = stat.S_IFREG | 0o600, stat.S_IFCHR | 0o600, stat.S_IFBLK | 0o600
S, O, TOOLS, BOXES = cg.SESSIONS, cg.OTHERS, cg.TOOLS, cg.CONTAINERS
R, W, RW, PATH = os.O_RDONLY, os.O_WRONLY, os.O_RDWR, heldfds.O_PATH_FLAG
GATE, GUARD, OTHER = 40, 41, 900
# el número de cada fichero en su sistema de ficheros
ENTRIES = {"/proc/sysrq-trigger": 501, "/sys/devices/system/memory/hard_offline_page": 502,
           "/sys/devices/system/memory/soft_offline_page": 503, "/sys/kernel/tracing/uprobe_events": 504,
           "/sys/kernel/debug/tracing/uprobe_events": 504, "/sys/kernel/tracing/dynamic_events": 505}
KCORE_INO = 500


class Server(unittest.TestCase):
    """Un /proc de mentira: cada descriptor es un enlace a un fichero de verdad, y lo que ese fichero es se dice aparte."""
    NODES = {8 << 20 | 3: cg.SWAP, 8 << 20: cg.DISK, 21 << 20 | 0 | rawdisk.CHAR: cg.DISK}

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.proc, self.things, self.tables, self.n = f"{self.dir}/proc", {}, {}, 0
        os.mkdir(self.proc)
        self.process(GATE)
        os.symlink(str(GATE), f"{self.proc}/self")
        entry = lambda p: KCORE_INO if p == f"{self.proc}/kcore" else ENTRIES.get(p)  # noqa: E731
        for p in (mock.patch.object(heldfds, "_entry", entry), mock.patch.object(fusefence, "attributes", self.attributes),
                  mock.patch.object(heldfds.cgroupfs, "fstype", lambda fd: self.things[os.fstat(fd).st_ino][1]),
                  mock.patch.object(heldfds, "swap_files", lambda: {(77, 9)}),
                  mock.patch.object(heldfds, "_same_table", lambda a, b: self.tables.get(b, b) == self.tables.get(a, a))):
            p.start()
            self.addCleanup(p.stop)

    def attributes(self, fd):
        ino = os.fstat(fd).st_ino
        return self.things[ino][0] if ino in self.things else (REG, ino, 1, 0)

    def process(self, pid, name="p", login=None, exe=None, start=70, ns="pid:[1]", threads=()):
        base = f"{self.proc}/{pid}"
        for d in ("fd", "fdinfo", "ns", *(f"task/{t}/{d}" for t in (pid, *threads) for d in ("fd", "fdinfo"))):
            os.makedirs(f"{base}/{d}")
        self.tables.update(dict.fromkeys((pid, *threads), pid))
        for f, text in (("stat", f"{pid} ({name}) S 1 " + "0 " * 17 + f"{start} 0"),
                        ("status", f"Name:\t{name}\nUid:\t33\t33\t33\t33\n"),
                        ("loginuid", str(0xFFFFFFFF if login is None else login)), ("mem", ""), (f"task/{pid}/mem", "")):
            with open(f"{base}/{f}", "w") as out:
                out.write(text)
        os.symlink(ns, f"{base}/ns/pid")
        if exe:
            os.symlink(exe, f"{base}/exe")

    def opened(self, pid, what, fs=EXT4, flags=RW, path=None, thread=None):
        """`what`: (modo, inodo, dispositivo, de qué dispositivo es)."""
        self.n += 1
        path = path or f"{self.dir}/f{self.n}"
        if not os.path.exists(path):
            with open(path, "w"):
                pass
        self.things[os.stat(path).st_ino] = (what, fs)
        base = f"{self.proc}/{pid}" + (f"/task/{thread}" if thread else "")
        os.symlink(path, f"{base}/fd/{self.n}")
        with open(f"{base}/fdinfo/{self.n}", "w") as f:
            f.write(f"pos:\t0\nflags:\t0{flags | 0o100000:o}\nmnt_id:\t30\n")
        return path

    def seen(self, arx=(GATE,), pause_s=0):
        got, self.unread = heldfds.scan(heldfds.Watched(arx, self.proc, self.NODES), skip=arx, pause_s=pause_s)
        return [(i["pid"], i["what"]) for i in got]


def node(kind, major, minor):
    return kind, 3, 5, os.makedev(major, minor)


class WhatEachOneIs(Server):
    def one(self, what, fs=EXT4, flags=RW, **kw):
        if not os.path.isdir(f"{self.proc}/{OTHER}"):
            self.process(OTHER)
        self.opened(OTHER, what, fs, flags, **kw)
        got = [w for _pid, w in self.seen()]
        for d in ("fd", "fdinfo"):
            os.unlink(f"{self.proc}/{OTHER}/{d}/{self.n}")
        return got

    def test_the_devices(self):
        for minor in (1, 2, 4):
            for flags in (R, W, RW):
                self.assertEqual(self.one(node(CHR, 1, minor), flags=flags), ["devmem"], (minor, flags))
        for what in (node(CHR, 1, 3), node(CHR, 5, 1), node(BLK, 1, 1), (REG, 3, 5, os.makedev(1, 1))):
            self.assertEqual(self.one(what), [], what)

    def test_the_swap(self):
        for flags, want in ((R, ["swap"]), (RW, ["swap"]), (W, [])):
            self.assertEqual(self.one(node(BLK, 8, 3), flags=flags), want, flags)
            self.assertEqual(self.one((REG, 9, 77, 0), flags=flags), want, flags)
        for what in (node(BLK, 8, 4), node(CHR, 8, 3), (REG, 9, 78, 0), (REG, 10, 77, 0)):
            self.assertEqual(self.one(what), [], what)

    def test_a_whole_disk(self):
        for flags in (R, W, RW, 3):                         # también solo para hablarle con ioctl
            for what, want in ((node(BLK, 8, 0), ["disk"]), (node(CHR, 21, 0), ["disk"]), (node(CHR, 8, 0), []),
                               (node(BLK, 21, 0), []), (node(BLK, 8, 1), [])):
                self.assertEqual(self.one(what, flags=flags), want, (what, flags))
        self.assertEqual(self.one(node(BLK, 8, 0), flags=R | heldfds.O_PATH_FLAG), [])
        self.assertEqual(self.one(node(BLK, 8, 3), flags=3), [], "del swap, solo leerlo")

    def test_the_files_of_the_kernel(self):
        for ino, fs, what, needs in ((500, PROC, "kcore", R), (501, PROC, "sysrq", W), (502, SYSFS, "page", W),
                                     (503, SYSFS, "page", W), (504, TRACE, "probe", W), (505, TRACE, "probe", W)):
            for flags in (R, W, RW):
                self.assertEqual(self.one((REG, ino, 5, 0), fs, flags), [what] if flags in (needs, RW) else [], (ino, flags))
            for other in {PROC, SYSFS, TRACE, EXT4} - {fs}:
                self.assertEqual(self.one((REG, ino, 5, 0), other), [], (ino, other))
            self.assertEqual(self.one((stat.S_IFDIR | 0o700, ino, 5, 0), fs), [])

    def test_a_descriptor_that_neither_reads_nor_writes(self):
        self.assertEqual(self.one(node(CHR, 1, 1), flags=R | PATH), [])
        self.assertEqual(self.one(node(CHR, 1, 1), flags=os.O_ACCMODE), [])

    def test_the_memory_of_arx(self):
        mem = f"{self.proc}/{GATE}/mem"
        st = os.stat(mem)
        self.assertEqual(self.one((REG, st.st_ino, st.st_dev, 0), PROC, R), ["arx"])             # con otro nombre
        self.assertEqual(self.one((REG, 1, 1, 0), PROC, R, path=mem), ["arx"])                    # en otro /proc
        self.assertEqual(self.one((REG, 1, 1, 0), EXT4, R, path=mem), [])
        self.assertEqual(self.one((REG, 1, 1, 0), PROC, R, path=f"{self.proc}/{GATE}/task/{GATE}/mem"), ["arx"])
        self.assertEqual(self.one((REG, 1, 1, 0), PROC, R, path=f"{self.proc}/{OTHER}/mem"), [])
        for name in ("memory", "mem.old"):
            self.assertEqual(self.one((REG, 1, 1, 0), PROC, R, path=f"{self.proc}/{GATE}/{name}"), [], name)

    def test_the_numbers_of_another_pid_namespace_are_not_those_of_arx(self):
        self.process(OTHER, ns="pid:[2]")
        self.assertEqual(self.one((REG, 1, 1, 0), PROC, R, path=f"{self.proc}/{GATE}/mem"), [])

    def test_what_is_not_a_file(self):
        self.process(OTHER)
        for n, text in enumerate(("socket:[1]", "pipe:[2]", "anon_inode:[eventfd]", "anon_inode:bpf-prog")):
            os.symlink(text, f"{self.proc}/{OTHER}/fd/9{n}")
        os.symlink(f"{self.dir}/ya-no-esta", f"{self.proc}/{OTHER}/fd/99")
        with mock.patch.object(heldfds.os, "open", side_effect=AssertionError):
            os.unlink(f"{self.proc}/{OTHER}/fd/99")
            self.assertEqual(self.seen(), [])


class WhoHasIt(Server):
    MEM = node(CHR, 1, 1)

    def test_every_process_but_the_gate_and_the_guardian(self):
        self.process(GUARD)
        for pid in (1, 7, OTHER):
            self.process(pid)
        for pid in (1, GATE, GUARD, OTHER):
            self.opened(pid, self.MEM)
        self.opened(OTHER, self.MEM)                    # dos veces lo mismo, una
        self.opened(OTHER, (REG, 500, 5, 0), PROC)
        self.assertEqual(self.seen((GATE, GUARD)), [(1, "devmem"), (OTHER, "devmem"), (OTHER, "kcore")])

    def test_the_table_of_each_thread(self):
        self.process(OTHER, threads=(901, 902))
        self.tables[902] = 902                          # tiene la suya
        self.opened(OTHER, self.MEM, thread=901)
        self.assertEqual(self.seen(), [])               # la misma del proceso: ya se miró
        self.opened(OTHER, self.MEM, thread=902)
        self.assertEqual(self.seen(), [(OTHER, "devmem")])

    def test_where_the_kernel_does_not_tell_whose_table_it_is(self):
        self.process(OTHER, threads=(901, 902))
        self.opened(OTHER, self.MEM, thread=902)
        with mock.patch.object(heldfds, "_same_table", return_value=None):
            self.assertEqual(self.seen(), [(OTHER, "devmem")])       # no tiene los mismos números
            self.assertEqual([b.rsplit("/", 1)[1] for b, _f in heldfds._tables(self.proc, OTHER)], ["900", "902"])

    def test_one_that_is_another_by_then(self):
        self.process(OTHER)
        self.opened(OTHER, self.MEM)
        with mock.patch.object(heldfds, "_started", side_effect=[70, 71, 70]):
            self.assertEqual(self.seen(), [])

    def test_one_that_cannot_be_looked_at_is_counted(self):
        self.process(OTHER)
        listdir = os.listdir
        for error, n in ((PermissionError, 1), (ProcessLookupError, 0), (FileNotFoundError, 0)):
            def deny(path, error=error):
                if str(path) == f"{self.proc}/{OTHER}/fd":
                    raise error
                return listdir(path)
            with mock.patch.object(heldfds.os, "listdir", deny), mock.patch.object(heldfds.vitals, "swallowed") as told:
                self.assertEqual(self.seen(), [])
            self.assertEqual((self.unread, told.call_count), (n, n))

    def test_it_rests_between_processes(self):
        self.process(OTHER)
        with mock.patch.object(heldfds.time, "sleep") as rest:
            self.seen(pause_s=0.25)
        rest.assert_called_once_with(0.25)

    def test_who_it_is(self):
        self.process(OTHER, name="less", login=1000, exe="/usr/bin/less")
        self.assertEqual(heldfds._who(self.proc, OTHER), {"comm": "less", "exe": "/usr/bin/less", "uid": 33, "session": True,
                                                          "loginuid": 1000})
        self.process(901, name="Xorg")
        self.assertEqual(heldfds._who(self.proc, 901), {"comm": "Xorg", "exe": None, "uid": 33, "session": False})
        self.assertEqual(heldfds._who(self.proc, 5)["session"], False)


class WhatMayBeOpen(unittest.TestCase):
    KEY = b"k" * 16

    def rules(self, flags, exe=0, boxes=(), deny=(), daemons=(), readers=()):
        self.met = []
        core = cg.CoreGuard()
        core.flags, core.base = lambda: flags, {"boxes": list(boxes), "reader_boxes": list(readers), "week": 0}
        core.have, core.met = {"coreok": {self.KEY: struct.pack("<I", exe)}}, lambda exe, box: self.met.append((exe, box))
        guard = types.SimpleNamespace(denies=lambda code: code in deny, daemons=frozenset(daemons))
        return heldfds.Rules(core, guard)

    def allow(self, rules, what, session=False, **kw):
        with mock.patch.object(heldfds, "_exe_key", lambda *a: self.KEY):
            return rules.allow({"pid": 9, "what": what, "session": session, "exe": "/x", **kw})

    def test_what_the_programs_deny(self):
        both = self.rules({cg.KCORE: S | O, cg.DEVMEM: S})
        for what, session, want in (("kcore", True, False), ("kcore", False, False), ("devmem", True, False),
                                    ("devmem", False, True), ("swap", True, True), ("probe", False, True)):
            self.assertIs(self.allow(both, what, session), want, (what, session))

    def test_the_programs_that_may(self):
        may = self.rules({cg.KCORE: S | O, cg.SWAP: S | O | TOOLS, cg.PROBE: S | O}, exe=1 << cg.KCORE | 1 << cg.SWAP)
        for what, session, want in (("kcore", False, True), ("kcore", True, False), ("swap", False, True), ("swap", True, True),
                                    ("probe", False, False)):
            self.assertIs(self.allow(may, what, session), want, (what, session))
        with mock.patch.object(heldfds, "_exe_key", lambda *a: None):
            self.assertFalse(may.allow({"pid": 9, "what": "kcore", "session": False, "exe": None}))

    def test_in_the_first_week_what_is_of_a_checked_package(self):
        week = S | O | cg.VOUCH
        for flags, exe, session, want in ((week, cg.VOUCHED, False, True), (week, cg.VOUCHED, True, False), (week, 0, False, False),
                                          (S | O, cg.VOUCHED, False, False)):
            with mock.patch.object(cg.CoreGuard, "serves", lambda self, code, exe: exe == "/x"):
                self.assertIs(self.allow(self.rules({cg.KCORE: flags}, exe=exe), "kcore", session), want, (flags, exe, session))
        for flags, kind, at, session, want in ((week, cg.SCRIPT, 70, False, True), (week, cg.SCRIPT, 70, True, False),
                                               (week, cg.SCRIPT, 71, False, False), (week, cg.MANAGER, 70, False, False),
                                               (S | O, cg.SCRIPT, 70, False, False)):
            core = cg.CoreGuard()
            core.flags, core.base = lambda f=flags: {cg.KCORE: f}, {"boxes": [], "reader_boxes": [], "week": 0}
            core.have = {"coreok": {}, "corepid": {cg.PROC.pack(9, kind, 70): struct.pack("<I", 1)}}
            rules = heldfds.Rules(core, types.SimpleNamespace(denies=lambda code: False, daemons=frozenset()))
            with mock.patch.object(heldfds, "_process", lambda proc, pid, at=at: (pid, at)):
                self.assertIs(self.allow(rules, "kcore", session), want, (flags, kind, at, session))

    def test_a_container_that_already_did(self):
        for flags, boxes, box, session, want in ((S | O | BOXES, ("agente",), "agente", False, True),
                                                 (S | O | BOXES, ("agente",), "otro", False, False),
                                                 (S | O | BOXES, ("agente",), None, False, False),
                                                 (S | O | BOXES, ("agente",), "agente", True, False),
                                                 (S | O, ("agente",), "agente", False, False)):
            self.assertIs(self.allow(self.rules({cg.PROBE: flags}, boxes=boxes), "probe", session, box=box), want, (flags, box))
        kcore = self.rules({cg.KCORE: S | O | BOXES}, boxes=("agente",))
        self.assertFalse(self.allow(kcore, "kcore", box=None))
        disks = self.rules({cg.DISK: S | O | BOXES}, boxes=("agente",), readers=("copias",))
        self.assertTrue(self.allow(disks, "disk", box="copias"))
        self.assertFalse(self.allow(disks, "disk", box="agente"))

    def test_a_whole_disk(self):
        rule = S | O | TOOLS
        for exe, session, want in ((1 << cg.DISK, True, True), (1 << cg.DISK, False, True), (0, True, False), (0, False, False),
                                   (1 << cg.DISK + cg.SERVICE, False, True), (1 << cg.DISK + cg.SERVICE, True, False)):
            self.assertIs(self.allow(self.rules({cg.DISK: rule}, exe=exe), "disk", session), want, (exe, session))
            self.assertEqual(self.met, [])
            week = self.rules({cg.DISK: rule | cg.LEARN}, exe=exe)
            self.assertIs(self.allow(week, "disk", session, box="b"), True)
            self.assertEqual(self.met, [] if want or session else [("/x", "b")], "lo apunta como a quien lo abre")

    def test_the_files_of_the_kernel(self):
        for deny, what, want in (((1,), "sysrq", False), ((), "sysrq", True), ((2,), "sysrq", True), ((2,), "page", False),
                                 ((1,), "page", True)):
            self.assertIs(self.allow(self.rules({}, deny=deny), what), want, (deny, what))
        daemons = self.rules({}, deny=(1, 2), daemons=(self.KEY,))
        for what, session, want in (("page", False, True), ("page", True, False), ("sysrq", False, False)):
            self.assertIs(self.allow(daemons, what, session), want, (what, session))
        without = heldfds.Rules(cg.CoreGuard(), None)
        self.assertTrue(self.allow(without, "sysrq") and self.allow(without, "page"))

    def test_the_memory_of_arx_never(self):
        self.assertFalse(self.allow(self.rules({}), "arx"))

    def test_the_program_of_that_path_has_to_be_the_one_that_runs(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.mkdir(f"{d}/9")
        for name in ("a", "b"):
            with open(f"{d}/{name}", "w"):
                pass
        os.symlink(f"{d}/a", f"{d}/9/exe")
        with mock.patch.object(cg, "file_ids", lambda paths: {p: b"id" for p in paths}):
            for exe, want in ((f"{d}/a", b"id"), (f"{d}/b", None), (f"{d}/c", None), (None, None)):
                self.assertEqual(heldfds._exe_key(d, 9, exe), want, exe)


class WhichUnit(Server):
    def setUp(self):
        super().setUp()
        self.etc, self.lib = f"{self.dir}/etc", f"{self.dir}/lib"
        for d in (self.etc, self.lib, f"{self.lib}/b.service.d", f"{self.lib}/service.d", f"{self.lib}/x.wants"):
            os.makedirs(d)
        os.symlink(self.lib, f"{self.dir}/lib2")
        self.dirs = (self.etc, self.lib, f"{self.dir}/lib2", f"{self.dir}/nada")
        for p in (mock.patch.object(heldfds, "_units", {"at": None, "sig": None, "got": []}),
                  mock.patch.object(heldfds.unit_opens, "__defaults__", (self.dirs, None))):
            p.start()
            self.addCleanup(p.stop)

    def unit(self, name, text, d=None):
        with open(f"{d or self.lib}/{name}", "w") as f:
            f.write(text)

    def test_what_a_unit_asks_to_open(self):
        for text, want in (("[Socket]\nListenSpecial=/dev/x\n", ["/dev/x"]), ("ListenSpecial = /a b\n", ["/a b"]),
                           ("[Service]\nOpenFile=/etc/f:nombre:read-only\n", ["/etc/f"]), ('OpenFile="/etc/f"\n', ["/etc/f"]),
                           ("ListenSpecial=\n#ListenSpecial=/a\n;OpenFile=/b\n", []), ("ListenStream=/run/s\n", []),
                           ("OpenFile=\\\n/etc/g\n", ["/etc/g"]), ("ListenSpecial=%t/x\n", []),
                           ("ListenSpecial=/a%%b\nOpenFile=/c\n", ["/a%b", "/c"])):
            self.assertEqual(heldfds._opens(text), want, text)

    def test_where_it_looks(self):
        self.unit("a.socket", "ListenSpecial=/1\n")
        self.unit("a.socket", "ListenSpecial=/2\n", self.etc)
        self.unit("b.service.d/x.conf", "OpenFile=/3\n")
        self.unit("b.service.d/x.txt", "OpenFile=/4\n")
        self.unit("service.d/todos.conf", "OpenFile=/5\n")
        self.unit("x.wants/c.service", "OpenFile=/6\n")
        self.unit("d.timer", "OpenFile=/7\n")
        self.assertEqual(sorted(heldfds.unit_opens()), [("a.socket", "/1"), ("a.socket", "/2"), ("b.service", "/3"),
                                                        ("service", "/5")])

    def test_when_it_reads_them_again(self):
        self.unit("a.socket", "ListenSpecial=/1\n")
        with mock.patch.object(heldfds, "_unit_files", wraps=heldfds._unit_files) as reads:
            for now, change, n in ((100, None, 1), (159, None, 1), (160, None, 2), (161, "b.socket", 3)):
                if change:
                    self.unit(change, "ListenSpecial=/2\n")
                    os.utime(self.lib, ns=(1, 1))
                heldfds.unit_opens(self.dirs, now)
                self.assertEqual(reads.call_count, n, now)
        self.assertEqual(len(heldfds.unit_opens(self.dirs, 162)), 2)

    def test_which_ones_ask_for_that(self):
        with mock.patch.object(heldfds, "Watched", side_effect=AssertionError):
            self.assertEqual(heldfds.asked_by("kcore"), [])
        next_tick(self.lib)
        paths = {}
        for name, what, fs in (("m", node(CHR, 1, 1), EXT4), ("n", node(CHR, 1, 4), EXT4), ("k", (REG, 500, 5, 0), PROC)):
            paths[name] = f"{self.dir}/{name}"
            self.opened(GATE, what, fs, path=paths[name])
            self.unit(f"{name}.socket", f"ListenSpecial={paths[name]}\n")
        self.unit("nada.socket", f"ListenSpecial={self.dir}/nada\n")
        self.unit("p.service", "OpenFile=/proc//40/oom_score_adj:x\n")
        watched = heldfds.Watched
        self.opened(GATE, node(BLK, 8, 0), path=f"{self.dir}/sda")
        self.unit("sda.service", f"OpenFile={self.dir}/sda:x:read-only\n")
        with mock.patch.object(heldfds, "Watched", lambda arx, nodes: watched(arx, self.proc, nodes)):
            self.assertEqual(heldfds.asked_by("disk", (), self.NODES), ["sda.service"])
            self.assertEqual(heldfds.asked_by("disk"), [])
            self.assertEqual(heldfds.asked_by("devmem"), ["m.socket", "n.socket"])
            self.assertEqual(heldfds.asked_by("kcore"), ["k.socket"])
            self.assertEqual(heldfds.asked_by("swap"), [])
            self.assertEqual(heldfds.asked_by(heldfds.OWN, (GATE,)), ["p.service"])
            self.assertEqual(heldfds.asked_by(heldfds.OWN, (4,)), [])

    def test_what_is_known_of_an_attempt_of_pid_1(self):
        asked = []
        with mock.patch.object(heldfds, "asked_by", lambda *a, nodes=None: asked.append(a) or ["a", "b", "c", "d", "e"]):
            for sig, target, want in ((cg.CORE_MARK, cg.KCORE, ("kcore",)), (cg.CORE_MARK, cg.WIDE | cg.PROBE, ("probe",)),
                                      (cg.CORE_MARK, cg.DISK | cg.IN_BOX | cg.WIDE | 5 << cg.INO_SHIFT, ("disk",)),
                                      (cg.CORE_MARK, cg.MODULE, None), (procguard.KFILE_MARK, 1, ("sysrq",)),
                                      (procguard.KFILE_MARK, 3, ("page",)), (procguard.KFILE_MARK, 8, None),
                                      (procguard.PROCF_MARK, 40, (heldfds.OWN, (40,))), (procguard.PERF_MARK, 40, None)):
                asked.clear()
                self.assertEqual(heldfds.denied_to_init(sig, target), {"units": ["a", "b", "c", "d"]} if want else {})
                self.assertEqual(asked, [want] if want else [], (sig, target))


class TheRound(Server):
    def rules(self, allow=()):
        return types.SimpleNamespace(allow=lambda item, proc: item["what"] in allow, nodes=self.NODES)

    def test_when(self):
        h, a = heldfds.Held(), (GATE,)
        self.assertFalse(h.due(0, True, a))             # abierta: cuando se cierre
        self.assertTrue(h.due(1, False, a))
        self.assertFalse(h.due(5000, False, a))         # aún mira
        h.looking = False
        self.assertFalse(h.due(3600, False, a))
        self.assertTrue(h.due(3601, False, a))
        h.looking = False
        self.assertTrue(h.due(3602, False, (GATE, GUARD)))
        self.assertFalse(h.due(3603, True, a))          # se abre mientras mira
        h.looking = False
        self.assertFalse(h.due(3604, True, (GATE, GUARD)))
        self.assertTrue(h.due(3605, False, (GATE, GUARD)))
        h.looking = False
        self.assertFalse(h.due(3606, False, (GATE, GUARD)))

    def test_each_one_once(self):
        self.process(OTHER, name="Xorg")
        self.opened(OTHER, node(CHR, 1, 1), path=f"{self.dir}/mem")
        self.opened(OTHER, node(BLK, 8, 3))
        h = heldfds.Held()
        with mock.patch.object(heldfds, "asked_by", lambda what, arx, nodes: ["x.socket"] if (what, nodes) == (
                "devmem", self.NODES) else []), \
                mock.patch.object(heldfds, "PAUSE_S", 0):
            h.looking = True
            got = h.look((GATE,), self.rules(("swap",)), self.proc)
            self.assertFalse(h.looking)
            self.assertEqual(got, [{"pid": OTHER, "start": 70, "what": "devmem", "path": f"{self.dir}/mem", "comm": "Xorg",
                                    "exe": None, "uid": 33, "session": False, "units": ["x.socket"]}])
            self.assertEqual(h.status(), {"unread": 0, "more": 0, "held": [
                {"pid": OTHER, "comm": "Xorg", "path": f"{self.dir}/mem", "units": ["x.socket"]}]})
            self.assertEqual(h.look((GATE,), self.rules(("swap",)), self.proc), [])
            self.assertEqual(len(h.now), 1)
            self.assertEqual([i["what"] for i in h.look((GATE,), self.rules(), self.proc)], ["swap"])
            self.assertEqual(h.look((GATE,), self.rules(("swap", "devmem")), self.proc), [])
            self.assertEqual((h.now, len(h.told)), ([], 0))

    def test_the_container_of_a_probe(self):
        self.process(OTHER)
        self.opened(OTHER, (REG, 504, 5, 0), TRACE)
        self.opened(OTHER, (REG, 500, 5, 0), PROC)
        self.opened(OTHER, node(BLK, 8, 0))
        with mock.patch.object(cg, "box_of", lambda pid, proc: "agente"), mock.patch.object(heldfds, "asked_by", lambda *a: []):
            got = heldfds.Held().look((GATE,), self.rules(), self.proc)
        self.assertEqual([(i["what"], i.get("box")) for i in got], [("disk", "agente"), ("kcore", None), ("probe", "agente")])

    def test_no_more_than_so_many(self):
        for pid in range(900, 906):
            self.process(pid)
            self.opened(pid, node(CHR, 1, 1))
        h = heldfds.Held()
        with mock.patch.object(heldfds, "MAX_HELD", 4), mock.patch.object(heldfds, "asked_by", lambda *a: []):
            self.assertEqual([i["pid"] for i in h.look((GATE,), self.rules(), self.proc)], [900, 901, 902, 903])
            self.assertEqual((h.status()["more"], len(h.status()["held"])), (2, 4))
            self.assertEqual([i["pid"] for i in h.look((GATE,), self.rules(), self.proc)], [904, 905])


class InTheKeeper(unittest.TestCase):
    def setUp(self):
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.unlocked_until, k.mod_unlocked_until = threading.Lock(), [], 0.0, 0.0
        k.sg = types.SimpleNamespace()
        self.started, self.guard = [], GUARD
        k.__dict__["_coreguard"] = core = cg.CoreGuard()
        core.sec, core.flags = object(), dict
        thread = lambda **kw: types.SimpleNamespace(start=lambda: self.started.append(kw))  # noqa: E731
        for p in (mock.patch.object(selfprotect.threading, "Thread", thread),
                  mock.patch.object(selfprotect, "known_main", lambda unit: self.guard)):
            p.start()
            self.addCleanup(p.stop)

    def test_it_looks_in_a_thread_of_its_own(self):
        self.k._sync_held()
        one, = self.started
        self.assertEqual((one["name"], one["daemon"], one["target"]), ("arx-held", True, selfprotect.vitals.keep))
        fn, held, arx, _rules = one["args"]
        self.assertEqual(arx, (os.getpid(), GUARD))
        self.k._sync_held()
        self.assertEqual(len(self.started), 1)
        held.look = lambda arx, rules: [{"what": "kcore", "pid": 9}]
        fn(held, arx, _rules)
        self.assertEqual([(e["action"], e["held"]) for e in self.k.events], [("self_held_open", {"what": "kcore", "pid": 9})])
        f, = selfprotect.findings(self.k.events)
        self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "med"))

    def test_when_it_does_not(self):
        self.k._coreguard.sec = None
        self.k._sync_held()
        self.k._coreguard.sec = object()
        for name in ("unlocked_until", "mod_unlocked_until"):
            setattr(self.k, name, selfprotect.time.time() + 60)
            self.k._sync_held()
            setattr(self.k, name, 0.0)
        self.assertEqual(self.started, [])
        self.guard = None
        self.k._sync_held()
        self.assertEqual(self.started[0]["args"][2], (os.getpid(),))

    def test_an_attempt_of_pid_1_says_which_unit(self):
        with mock.patch.object(heldfds, "denied_to_init", lambda sig, at, nodes=None: {"units": [f"{sig}-{at}.socket"]}):
            for sender, want in ((1, [f"{cg.CORE_MARK}-{cg.KCORE}.socket"]), (9, None)):
                a = {"sender": sender, "sig": cg.CORE_MARK, "target": cg.KCORE}
                self.assertTrue(self.k._core_told(a, None))
                self.assertEqual(a.get("units"), want)
            guard = types.SimpleNamespace(noted=lambda sig, at, sender: sender == 1)
            sg = types.SimpleNamespace(procguard=guard)
            ask = lambda sender: selfprotect._procguard_extra(  # noqa: E731
                sg, {"sig": procguard.PROCF_MARK, "target": 40, "sender": sender})
            self.assertEqual(ask(1), {"noted": True, "units": [f"{procguard.PROCF_MARK}-40.socket"]})
            self.assertEqual(ask(9), {})

    def test_the_units_go_in_the_event(self):
        k = self.k
        k.sg = k.mg = k.kc = None
        k.sec = types.SimpleNamespace(attempts=lambda: [{"sender": 1, "comm": "systemd", "uid": 0, "sig": cg.CORE_MARK, "n": 1,
                                                         "target": cg.KCORE}])
        with mock.patch.object(heldfds, "denied_to_init", lambda sig, at, nodes=None: {"units": ["a.socket"]}), \
                mock.patch.object(selfprotect, "_tries_full", return_value=[]), \
                mock.patch.object(selfprotect, "_sysctl_guard", return_value=None), \
                mock.patch.object(selfprotect, "_main_pid", return_value=None), \
                mock.patch.object(selfprotect.Keeper, "_gates_that_left", lambda self: {}):
            got = [e for e in k.poll() if e["action"] == "self_denied"]
        self.assertEqual([e.get("units") for e in got], [["a.socket"]])


class InTheStatusOfTheGate(_Gate):
    def test_what_it_last_saw(self):
        self.start()
        self.assertIsNone(self.ask({"op": "status"})["heldfds"])
        self.k.__dict__["heldfds"] = heldfds.Held()
        self.assertEqual(self.ask({"op": "status"})["heldfds"], {"unread": 0, "more": 0, "held": []})

    def test_the_orders_of_the_accounts_go_on_after_the_first_look(self):
        k = self.start()
        with mock.patch.object(k, "_core", lambda: types.SimpleNamespace(sec=None)):
            k._sync_held()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        ok, why = accounts.passwd("mperez", "una clave nueva y bien larga")[:2]
        self.assertTrue(ok, why)

    def test_in_each_round_after_the_programs(self):
        k, done = self.start(), []
        for name in dir(selfprotect.Keeper):
            if name != "sync" and not name.startswith("__") and callable(getattr(selfprotect.Keeper, name)):
                setattr(k, name, mock.MagicMock())
        k.cfg, k.fg, k.sg, k.lin, k.kc_thread, k.signer = {"protect": {"enabled": True}}, None, mock.MagicMock(), None, None, None
        k._slice_writer_mode = lambda: "off"
        k._sync_core = lambda: done.append("core")
        k._sync_held = lambda: done.append("held")
        with mock.patch.object(selfprotect, "arx_procs", lambda *a, **kw: {}), \
                mock.patch.object(selfprotect, "_cgfiles_mode", ["off"]), \
                mock.patch.object(selfprotect.vitals, "slice_writer", lambda mode: None):
            k.sync()
        self.assertEqual(done, ["core", "held"])


class WhatThePersonSees(unittest.TestCase):
    ITEM = {"pid": 9, "comm": "Xorg", "exe": "/usr/lib/Xorg", "uid": 0, "what": "devmem", "path": "/dev/mem", "session": False}

    def test_the_alert(self):
        f = heldfds.finding(self.ITEM)
        self.assertEqual(f["detail"], "Xorg (pid 9, uid 0) tiene /dev/mem abierto desde antes; abrirlo ahora espera a una ventana")
        self.assertEqual(f["why"], "para cerrarlo, termina ese programa o reinicia su servicio; si es tuyo, no hay que hacer nada")
        self.assertEqual((f["kind"], f["sev"], f["fp_key"]), ("self_tamper", "med", "self_tamper|held|devmem|/usr/lib/Xorg"))
        self.assertEqual(f["target"], {"pid": 9, "exe": "/usr/lib/Xorg", "comm": "Xorg", "uid": 0})
        f = heldfds.finding({**self.ITEM, "units": ["a.socket", "b.service"]})
        self.assertEqual(f["why"], "a.socket, b.service le pide a systemd que lo abra y se lo dé; para cerrarlo, detén esa "
                                   "unidad; si es tuyo, no hay que hacer nada")
        self.assertEqual(heldfds.finding({**self.ITEM, "what": "arx"})["sev"], "crit")
        for outsider, want in ((True, "high"), (False, "med")):
            with mock.patch.object(cg, "_outsider", lambda e, outsider=outsider: outsider):
                self.assertEqual(heldfds.finding(self.ITEM)["sev"], want)
        self.assertIn("pid None, uid ?", heldfds.finding({})["detail"])

    def test_the_unit_in_what_pid_1_was_denied(self):
        e = {"sender": 1, "comm": "systemd", "uid": 0, "n": 1, "exe": "/usr/lib/systemd/systemd", "at": 0,
             "action": "self_denied", "units": ["a.socket"], "session": False}
        for sig, target in ((cg.CORE_MARK, cg.KCORE), (procguard.KFILE_MARK, 1), (procguard.PROCF_MARK, 40)):
            for units in (["a.socket"], None):
                f, = selfprotect.findings([{**e, "sig": sig, "target": target, "units": units}])
                self.assertIs(f["why"].startswith("a.socket le pide a systemd que lo abra y se lo dé; "), bool(units), sig)

    def test_in_the_status(self):
        st = {"heldfds": {"held": [self.ITEM], "more": 0}}
        self.assertEqual(heldfds.status_lines(st), ["  ya abierto     ⚠ Xorg (pid 9) tiene /dev/mem abierto desde antes"])
        st["heldfds"]["more"] = 3
        self.assertEqual(heldfds.status_lines(st)[1:], ["  ya abierto     ⚠ y 3 más"])
        for nothing in (None, {}, {"heldfds": None}, {"heldfds": {"held": [], "more": 0}}):
            self.assertEqual(heldfds.status_lines(nothing), [])
        on = {"enabled": True, "kernel": True, "unlocked_until": 0}
        with mock.patch.object(selfprotect, "status", lambda cfg: {**dict.fromkeys(("kernel_why", "unlocked_until"), 0), **on}), \
                mock.patch.object(selfprotect, "_stop_text", lambda st: "x"), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st if req == {"op": "status"} else {}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            selfprotect.run(types.SimpleNamespace(protect_cmd="status"))
        self.assertIn("  ya abierto     ⚠ Xorg (pid 9) tiene /dev/mem abierto desde antes\n", out.getvalue())


class WhatThisServerHas(unittest.TestCase):
    def test_the_swap_files(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for name in ("swap", "otro swap", "zram0"):
            with open(f"{d}/{name}", "w"):
                pass
        text = ("Filename\tType\tSize\tUsed\tPriority\n" f"{d}/swap  file 1 0 -2\n" f"{d}/otro\\040swap file 1 0 -3\n"
                f"{d}/zram0 partition 1 0 5\n" f"{d}/nada file 1 0 -4\n\n")
        with mock.patch.object(heldfds.textio, "textread", return_value=text):
            self.assertEqual(heldfds.swap_files(), {(os.stat(f"{d}/{n}").st_dev, os.stat(f"{d}/{n}").st_ino)
                                                    for n in ("swap", "otro swap")})
        with mock.patch.object(heldfds.textio, "textread", side_effect=FileNotFoundError):
            self.assertEqual(heldfds.swap_files(), set())

    def test_the_number_of_a_name_in_its_directory(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(f"{d}/a", "w"):
            pass
        with mock.patch.object(heldfds.os, "stat", side_effect=AssertionError):       # lo que haya montado encima no cuenta
            self.assertEqual(heldfds._entry(f"{d}/a"), os.lstat(f"{d}/a").st_ino)
        self.assertIsNone(heldfds._entry(f"{d}/b"))
        self.assertIsNone(heldfds._entry(f"{d}/c/d"))

    def test_whose_table_it_is(self):
        calls = []
        for machine, nr in (("x86_64", 312), ("aarch64", 272)):
            for got, want in ((0, True), (1, False), (2, False), (-1, None)):
                libc = types.SimpleNamespace(syscall=lambda *a, got=got: calls.append([x.value for x in a]) or got)
                with mock.patch.object(heldfds.os, "uname", lambda machine=machine: types.SimpleNamespace(machine=machine)), \
                        mock.patch.object(fusefence, "_libc", lambda libc=libc: libc):
                    self.assertIs(heldfds._same_table(7, 8), want)
                self.assertEqual(calls.pop(), [nr, 7, 8, 2, 0, 0])
        with mock.patch.object(heldfds.os, "uname", lambda: types.SimpleNamespace(machine="riscv64")):
            self.assertIsNone(heldfds._same_table(7, 8))

    def test_what_statx_says(self):
        raw = bytearray(256)
        for at, fmt, values in ((28, "=H", (0o20600,)), (32, "=Q", (1 << 40 | 7,)), (128, "=II", (1, 4)), (136, "=II", (0, 5))):
            struct.pack_into(fmt, raw, at, *values)
        with mock.patch.object(fusefence, "_statx", lambda fd, mask=0: bytes(raw) if mask in (0, 0x7FF) else None):
            self.assertEqual(fusefence.attributes(3), (0o20600, 1 << 40 | 7, os.makedev(0, 5), os.makedev(1, 4)))
            self.assertEqual(fusefence.disk_of(3), os.makedev(0, 5))

    def test_how_statx_is_asked(self):
        asked = []

        class Libc:
            @staticmethod
            def statx(fd, path, flags, mask, buf):
                asked.append((fd, path, flags, mask))
                return 0 if fd == 3 else -1
        with mock.patch.object(fusefence, "_libc", Libc):
            self.assertEqual((fusefence.disk_of(3), len(fusefence._statx(3))), (0, 256))
            self.assertIsNotNone(fusefence.attributes(3))
            self.assertIsNone(fusefence.disk_of(4))
        self.assertEqual(asked, [(3, b"", 0x5000, 0), (3, b"", 0x5000, 0), (3, b"", 0x5000, 0x7FF), (4, b"", 0x5000, 0)])

    def test_without_statx_only_what_makes_nobody_wait(self):
        with tempfile.TemporaryFile() as f, mock.patch.object(fusefence, "_statx", return_value=None):
            st = os.fstat(f.fileno())
            for mount, want in ((None, (st.st_mode, st.st_ino, st.st_dev, st.st_rdev)), ({"fstype": "nfs4"}, None)):
                with mock.patch.object(fusefence, "mount_of_fd", lambda fd, mount=mount: mount):
                    self.assertEqual(fusefence.attributes(f.fileno()), want)
            self.assertIsNone(fusefence.disk_of(f.fileno()))
        with mock.patch.object(fusefence, "_statx", return_value=None), \
                mock.patch.object(fusefence, "mount_of_fd", lambda fd: None):
            self.assertIsNone(fusefence.attributes(99999))


if __name__ == "__main__":
    unittest.main()

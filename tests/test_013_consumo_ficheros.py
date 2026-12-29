"""0.1.3 · lo que cuesta un servidor de ficheros en reposo: el montaje de un descriptor (textio.fd_mnt_id), el registro
de incidentes leído por lo añadido (logchain.Follower) y las copias que siguen valiendo (recovery.still_same).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import cli, fswalk, textio  # noqa: E402
from arx.modules import actionlog, gatesign, logchain, ransomware, recovery  # noqa: E402
import _nohost  # noqa: E402
import test_0112_copias as copias  # noqa: E402
import test_030_logchain as chain  # noqa: E402

T0 = 1_000_000.0


def setUpModule():
    """El Arx que haya instalado en este equipo no cuenta para ninguna de estas pruebas."""
    _nohost.no_installed_arx(mock.Mock(addCleanup=unittest.addModuleCleanup))


class MountByStatx(unittest.TestCase):
    def ask(self, mask, number, ret=0):
        calls = []

        def statx(fd, buf):
            calls.append(fd)
            struct.pack_into("<I", buf, 0, mask)
            struct.pack_into("<Q", buf, textio.STX_MNT_ID_AT, number)
            return ret
        with mock.patch.object(textio, "_statx", [statx]) as mem, \
                mock.patch.object(textio, "mnt_id", lambda path: ("fdinfo", path)):
            return textio.fd_mnt_id(7), textio.fd_mnt_id(7, "/proc/9/fdinfo/7"), len(calls), mem[0] is statx

    def test_the_number_the_kernel_gives(self):
        self.assertEqual(self.ask(textio.STATX_MNT_ID | 0x7ff, 31), (31, 31, 2, True))

    def test_a_kernel_without_it_is_asked_by_fdinfo_from_then_on(self):
        self.assertEqual(self.ask(0x7ff, 31), (("fdinfo", "/proc/self/fdinfo/7"), ("fdinfo", "/proc/9/fdinfo/7"), 1, False))

    def test_an_error_is_asked_by_fdinfo_that_time(self):
        self.assertEqual(self.ask(0, 0, ret=-1),
                         (("fdinfo", "/proc/self/fdinfo/7"), ("fdinfo", "/proc/9/fdinfo/7"), 2, True))

    @unittest.skipUnless(os.path.isdir("/proc/self/fdinfo"), "Linux")
    def test_it_says_what_fdinfo_says(self):
        for path in ("/", "/proc", "/sys", "/dev"):
            for flags in (os.O_RDONLY, os.O_PATH):
                fd = os.open(path, flags)
                try:
                    self.assertEqual(textio.fd_mnt_id(fd), textio.mnt_id(f"/proc/self/fdinfo/{fd}"))
                finally:
                    os.close(fd)


class OnlyWhatWasAdded(chain.Base):
    """logchain.Follower da siempre lo mismo que logchain.records, y lee solo lo añadido mientras nada más cambie."""

    def setUp(self):
        super().setUp()
        self.f = logchain.Follower(("config_changed",), lambda r: r.get("key") == "actions.max_mb")

    def cap(self, mb, key="actions.max_mb"):
        logchain.append(self.log, {"kind": "config_changed", "key": key, "new": mb, "at": "2026-12-01T00:00:00Z"}, now=T0)

    def ask(self):
        """(lo que dice, bytes leídos), comprobado contra la lectura entera."""
        was = self.f.read
        got = self.f.records(self.log)
        self.assertEqual(got, [r for r in logchain.records(self.log, ("config_changed",)) if r["key"] == "actions.max_mb"])
        return [r["new"] for r in got], self.f.read - was

    def test_what_is_added_is_seen_in_the_next_call(self):
        self.write(200)
        self.cap(100)
        size = os.path.getsize(self.log)
        self.assertEqual(self.ask(), ([100], size))
        self.assertLess(self.ask()[1], 1000)
        self.write(2)
        self.cap(300)
        self.cap(5, key="other.key")
        got, read = self.ask()
        self.assertEqual(got, [100, 300])
        self.assertLess(read, os.path.getsize(self.log) - size + 1000)

    def test_a_line_half_written_is_read_again_when_whole(self):
        self.cap(100)
        self.cap(200)
        data = chain.rd(self.log)
        chain.wr(self.log, data[:-20])
        self.assertEqual(self.ask()[0], [100])
        chain.wr(self.log, data[-20:], "ab")
        self.assertEqual(self.ask()[0], [100, 200])

    def test_any_other_change_reads_it_all(self):
        part = str(self.log).replace(".jsonl", "-000001-20261201.jsonl")

        def replaced():
            os.rename(self.log, str(self.log) + ".x")
            shutil.copy(str(self.log) + ".x", self.log)

        def shorter():
            rows = chain.rd(self.log).splitlines(True)
            chain.wr(self.log, b"".join(rows[:-3]))

        def last_line():
            rows = chain.rd(self.log).splitlines(True)
            chain.wr(self.log, b"".join(rows[:-1]) + rows[-1].replace(b"cosa", b"casa"))

        def rotated():
            os.rename(self.log, part)
            self.cap(400)
        for change in (replaced, shorter, last_line, rotated):
            with self.subTest(change.__name__):
                for p in (self.log, part, str(self.log) + ".x"):
                    if os.path.exists(p):
                        os.unlink(p)
                self.cap(100)
                self.write(50)
                self.ask()
                self.assertLess(self.ask()[1], 1000)
                change()
                self.assertGreater(self.ask()[1], 5000)

    def test_a_line_with_another_seal_is_never_kept(self):
        self.cap(100)
        self.ask()
        self.cap(200)
        rows = chain.rd(self.log).splitlines(True)
        row = json.loads(rows[-1])
        row["new"] = 900
        chain.wr(self.log, b"".join(rows[:-1]) + json.dumps(row).encode() + b"\n")
        self.assertEqual(self.ask()[0], [100])
        self.assertEqual(self.ask()[0], [100])

    def test_without_the_answer_of_the_gate_it_is_not_kept(self):
        self.cap(100)
        size = os.path.getsize(self.log)
        ep = json.loads(chain.rd(self.log))["logchain"]["ep"]
        said = [None]
        with mock.patch.object(logchain, "_held", lambda: True), \
                mock.patch.object(logchain, "_gate_state", lambda **k: {"ep": ep}), \
                mock.patch.object(gatesign, "lc_check", lambda recs: said * len(recs)):
            self.assertEqual(self.ask(), ([100], size))
            self.assertEqual(self.ask(), ([100], size))
            self.assertIsNone(self.f.walk)
            said[0] = False
            self.assertEqual(self.ask(), ([], size))
            said[0] = True
            self.f.walk = None
            self.assertEqual(self.ask(), ([100], size))
            self.assertIsNotNone(self.f.walk)

    def test_without_the_file(self):
        self.assertEqual(self.ask(), ([], 0))


class TheRecordedCap(unittest.TestCase):
    def test_it_is_read_only_when_it_can_change_something(self):
        asked = []
        with mock.patch.object(actionlog, "recorded_cap", lambda t: asked.append(t) or 1 << 40), \
                mock.patch.object(actionlog, "load_chain", lambda: {}):
            limit = actionlog.CAP_REARM * 1000
            r = {"cap_warned": 1}
            self.assertTrue(actionlog._cap({"bytes": limit - 1, "max_bytes": 1000}, T0, r=r))
            self.assertEqual((asked, r), ([], {}))
            self.assertFalse(actionlog._cap({"bytes": limit - 1, "max_bytes": 1000}, T0, r=r))
            self.assertEqual(asked, [])
            actionlog._cap({"bytes": limit, "max_bytes": 1000}, T0, r=r)
            self.assertEqual(asked, [T0])


class StillTheSame(copias._Base):
    """Una raíz sin cambios no se copia otra vez; cualquier cambio, sí, y en la misma vuelta."""

    def setUp(self):
        super().setUp()
        self.files(5)
        self.state = {}
        self.now = time.time()
        self.taken = []
        real = recovery.take
        for p in (mock.patch.object(recovery, "_load", lambda: self.state.setdefault("d", {"roots": {}})),
                  mock.patch.object(recovery, "_save", lambda d: None),
                  mock.patch.object(recovery, "_backend_cached", lambda *a: self.b),
                  mock.patch.object(recovery, "fs_id", lambda b: "x"),
                  mock.patch.object(recovery, "RACY_S", -1.0),       # lo de la prueba está todo recién escrito
                  mock.patch.object(ransomware, "quiet_since", lambda *a: False),
                  mock.patch.object(recovery, "take", lambda *a: self.taken.append(1) or real(*a))):
            p.start()
            self.addCleanup(p.stop)

    def tick(self):
        """¿Se hizo otra versión en esta vuelta?"""
        self.taken.clear()
        self.now += recovery.EVERY_S
        self.said = recovery.tick([self.root], {}, self.now)
        return len(self.taken)

    def p(self, rel):
        return os.path.join(self.root, rel)

    def row(self):
        return self.state["d"]["roots"][self.root]

    def test_nothing_changed(self):
        self.assertEqual([self.tick() for _ in range(4)], [1, 0, 0, 0])
        self.assertEqual(len(self.row()["versions"]), 1)
        got = recovery.status([self.root])[0]
        self.assertEqual((got["versions"], got["checked"]), (1, self.now))

    def test_arx_recover_says_it(self):
        def said():
            out = io.StringIO()
            with mock.patch.object(ransomware, "data_roots", lambda cfg: [self.root]), contextlib.redirect_stdout(out):
                cli.cmd_recover(argparse.Namespace(ref=None))
            return out.getvalue()
        self.tick()
        self.assertNotIn("sin cambios", said())
        self.tick()
        at = time.strftime("%Y-%m-%d %H:%M", time.gmtime(self.now))
        self.assertIn(f" · sin cambios desde entonces (comprobado {at} UTC)", said())

    def test_every_change_makes_another_in_the_same_pass(self):
        def content():        # el mismo tamaño y la misma fecha: la de cambio la pone el núcleo
            st = os.stat(self.p("a/f1"))
            with open(self.p("a/f1"), "r+") as f:
                f.write("y")
            os.utime(self.p("a/f1"), ns=(st.st_atime_ns, st.st_mtime_ns))

        def replaced():
            with open(self.p("n"), "w") as f:
                f.write("z")
            os.replace(self.p("n"), self.p("a/f2"))
        cases = {"content": content, "replaced": replaced,
                 "new": lambda: copias._Base.files(self, 1, "b"),
                 "gone": lambda: os.unlink(self.p("a/f3")),
                 "renamed": lambda: os.rename(self.p("a/f4"), self.p("a/f9")),
                 "mode": lambda: os.chmod(self.p("a/f0"), 0o600)}
        self.tick()
        for name, change in cases.items():
            with self.subTest(name):
                self.assertEqual(self.tick(), 0)
                change()
                self.assertEqual(self.tick(), 1)
                last = recovery._copies_root() / recovery._rootkey(self.root) / self.row()["versions"][-1]["name"] / "data"
                now = {r: open(self.p(r)).read() for r in self.rels(self.root)}
                self.assertEqual({r: open(last / r).read() for r in self.rels(last)}, now)

    @staticmethod
    def rels(top):
        return [os.path.relpath(os.path.join(d, f), top) for d, _s, fs in os.walk(top) for f in fs]

    def test_what_was_touched_around_the_copy_is_compared(self):
        with mock.patch.object(recovery, "RACY_S", 60.0):
            self.assertEqual([self.tick(), self.tick()], [1, 1])
        base = recovery._copies_root() / recovery._rootkey(self.root)
        inodes = {os.stat(base / v["name"] / "data/a/f0").st_ino for v in self.row()["versions"]}
        self.assertEqual(len(inodes), 1)        # y si dentro es lo mismo, se enlaza

    def test_the_last_one_gone_makes_another(self):
        self.tick()
        shutil.rmtree(recovery._copies_root() / recovery._rootkey(self.root) / self.row()["versions"][-1]["name"])
        self.assertEqual(self.tick(), 1)

    def last(self):
        return recovery._copies_root() / recovery._rootkey(self.root) / self.row()["versions"][-1]["name"] / "data"

    def test_a_copy_that_is_not_whole_is_made_again(self):
        def emptied():
            with open(self.last() / "a/f1", "w"):
                pass
        for name, harm in {"a file": lambda: os.unlink(self.last() / "a/f1"), "emptied": emptied,
                           "all of it": lambda: shutil.rmtree(self.last())}.items():
            with self.subTest(name):
                self.tick()
                harm()
                self.assertEqual([self.tick(), self.tick()], [1, 0])
                self.assertEqual({r: open(self.last() / r).read() for r in self.rels(self.last())},
                                 {r: open(self.p(r)).read() for r in self.rels(self.root)})

    def test_what_cannot_be_compared_is_tried_and_said(self):
        self.tick()
        with mock.patch.object(fswalk._Spool, "__init__", side_effect=OSError(errno.ENOSPC, "x")):
            self.assertEqual(self.tick(), 1)
        self.assertEqual(len(self.said), 1)
        self.assertEqual(self.tick(), 0)
        with mock.patch.object(recovery, "WALK_MAX", 3):
            self.assertEqual(self.tick(), 1)

    def test_a_clock_that_went_back_during_the_copy(self):
        self.assertFalse(recovery._settled(int(50e9), 60.0, 40.0))
        self.assertTrue(recovery._settled(int(30e9), 60.0, 40.0))

    def test_when_nothing_fits_no_empty_version_is_left(self):
        with mock.patch.object(recovery, "_disk_budget", lambda *a: 1):
            self.assertEqual(self.tick(), 1)
        self.assertIn("nada cabe", self.row()["error"])
        self.assertEqual(recovery._names(recovery._copies_root() / recovery._rootkey(self.root)), [])
        self.assertEqual([p for p in os.listdir(recovery._copies_root() / recovery._rootkey(self.root)) if ".part" in p], [])

    def test_what_did_not_fit_is_said_until_it_fits(self):
        with open(self.p("grande"), "w") as f:
            f.write("g" * 10_000)
        with mock.patch.object(recovery, "_disk_budget", lambda *a: 5000):
            self.assertEqual(self.tick(), 1)
            self.assertEqual(self.tick(), 0)
            self.assertIn("1 fichero(s) fuera", self.row()["error"])
        self.assertEqual(self.tick(), 1)
        self.assertIsNone(self.row()["error"])

    def test_a_version_that_lacks_something_does_not_stand(self):
        if os.geteuid() == 0:
            self.skipTest("root lee cualquier carpeta")
        self.assertEqual([self.tick(), self.tick()], [1, 0])
        os.makedirs(self.p("cerrada"))
        os.chmod(self.p("cerrada"), 0)
        self.addCleanup(os.chmod, self.p("cerrada"), 0o700)
        self.assertEqual([self.tick(), self.tick()], [1, 1])

    def test_a_guardian_that_leaves_in_the_middle_of_a_copy(self):
        """Lo que se queda a medias no es una versión, y el guardián siguiente la hace nada más empezar."""
        self.addCleanup(recovery._go.clear)
        base = recovery._copies_root() / recovery._rootkey(self.root)
        real = recovery._reflink_or_copy

        def second(*a, n=[0]):
            n[0] += 1
            if n[0] == 2:
                recovery._go.set()
            with mock.patch.object(recovery.fcntl, "ioctl", side_effect=OSError(errno.EOPNOTSUPP, "x")):
                real(*a)
        with mock.patch.object(recovery, "_reflink_or_copy", second):
            self.assertRaises(recovery._Leaving, self.tick)
        self.assertEqual((recovery._names(base), len([n for n in os.listdir(base) if n.endswith(".part")])), ([], 1))
        self.assertRaises(recovery._Leaving, self.tick)                 # ni empieza otra
        recovery._go.clear()
        self.now -= recovery.EVERY_S
        self.assertEqual(self.tick(), 1)
        self.assertEqual(recovery._names(base), [self.row()["versions"][-1]["name"]])
        self.assertEqual([n for n in os.listdir(base) if n.endswith(".part")], [])

    def test_a_version_half_removed_is_no_longer_one(self):
        self.addCleanup(recovery._go.clear)
        self.tick()
        base, name = recovery._copies_root() / recovery._rootkey(self.root), self.row()["versions"][-1]["name"]
        real = recovery.treeops.remove

        def one(*a, **k):
            recovery._go.set()
            return real(*a, **k)
        with mock.patch.object(recovery.treeops, "remove", one):
            self.assertRaises(recovery._Leaving, recovery._drop_copy, base, name)
        self.assertRaises(recovery._Leaving, recovery.drop, self.b, name)
        recovery._go.clear()
        self.assertEqual((recovery._names(base), os.path.isdir(base / (name + ".part"))), ([], True))
        recovery._leftovers(base)
        self.assertEqual((recovery._taken(base), [n for n in os.listdir(base) if name in n]), (0, []))

    def test_the_index_of_an_earlier_version(self):
        """Sin la ficha de cada fichero: no basta para darla por vigente, y lo suyo se enlaza si no cambió desde antes."""
        self.tick()
        vdir = recovery._copies_root() / recovery._rootkey(self.root) / self.row()["versions"][-1]["name"]
        db = sqlite3.connect(vdir / recovery.INDEX_DB)
        db.executescript("CREATE TABLE g (rel BLOB PRIMARY KEY, size INTEGER, mtime_ns INTEGER, mode INTEGER, uid INTEGER,"
                         " gid INTEGER) WITHOUT ROWID; INSERT INTO g SELECT rel, size, mtime_ns, mode, uid, gid FROM f;"
                         "DROP TABLE f; DROP TABLE o; DROP TABLE v; ALTER TABLE g RENAME TO f;")
        db.close()
        self.assertEqual([self.tick(), self.tick()], [1, 0])
        base = vdir.parent
        self.assertEqual(len({os.stat(base / v["name"] / "data/a/f0").st_ino for v in self.row()["versions"]}), 1)


class TheTotal(copias._Base):
    def real(self):
        with mock.patch.object(recovery, "_store_note", lambda b: b / "nada"):
            return recovery._store_bytes(recovery._copies_root() / recovery._rootkey(self.root))

    def test_it_is_the_one_counted_after_copies_and_prunes(self):
        base = recovery._copies_root() / recovery._rootkey(self.root)
        names = []
        for i in range(4):
            self.files(3, f"d{i}")
            with open(os.path.join(self.root, "cambia"), "w") as f:
                f.write("c" * (100 + i))
            names.append(f"arx-20261224T00000{i}")
            self.assertIsNone(recovery.copy_version(self.b, names[-1], {})[1])
            self.assertEqual(recovery._taken(base), self.real())
        with mock.patch.object(recovery, "_store_bytes", lambda b: self.fail("contado otra vez")):
            self.assertTrue(recovery.drop(self.b, names[0]))
            self.assertTrue(recovery.drop(self.b, names[2]))
            got = recovery._taken(base)
        self.assertEqual(got, self.real())

    def test_what_is_not_as_noted_is_counted(self):
        base = recovery._copies_root() / recovery._rootkey(self.root)
        self.files(3)
        for i in range(2):
            recovery.copy_version(self.b, f"arx-20261224T00000{i}", {})
        shutil.rmtree(base / "arx-20261224T000000")
        self.assertEqual(recovery._taken(base), self.real())


class WhatIsKept(unittest.TestCase):
    def test_one_that_stood_for_days_counts_in_each_of_them(self):
        now = 1_000_000_000.0
        new = [(f"n{i}", now - i * 3600) for i in range(40)]
        old = ("vieja", now - 30 * 86400)
        self.assertNotIn("vieja", recovery.keep([old, *new], now))
        self.assertIn("vieja", recovery.keep([old, *new], now, {"vieja": now - 3 * 86400}))
        self.assertNotIn("vieja", recovery.keep([old, *new], now, {"vieja": now - 8 * 86400}))

    def test_never_without_any(self):
        self.assertEqual(recovery.keep([("una", 0.0)], 1e9), {"una"})


if __name__ == "__main__":
    unittest.main()

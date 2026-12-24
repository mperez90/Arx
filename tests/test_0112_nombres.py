"""0.1.2 · Las rutas van en los bytes del sistema de ficheros: un nombre no tiene por qué ser UTF-8, puede llevar un salto
de línea y medir 255 bytes. El gate las marca, las cuenta y las dice; una que falla no para a las demás.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import ast  # noqa: E402
import collections  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from arx import config, fswalk  # noqa: E402
from arx.modules import filewatch, gate, gate_cli, opwrites, ransomcanary, vitals  # noqa: E402

NAMES = (b"x\xff\xfe", b"dos\nlineas", b"n" * 255)
KERNEL = ("fanotify_mark", "inotify_add_watch")


def _path_of(fd):
    if os.path.isdir("/proc/self/fd"):
        return os.readlink(b"/proc/self/fd/%d" % fd)
    import fcntl
    return fcntl.fcntl(fd, 50, bytes(1024)).rstrip(b"\0")   # F_GETPATH


class Libc:
    """Apunta cada ruta que recibe. `breaks`: con esa, un error que no es del sistema."""

    def __init__(self, breaks=None):
        self.paths, self.breaks = [], breaks

    def fanotify_mark(self, _fd, _flags, _mask, dirfd, path):
        path = _path_of(dirfd) if path is None else path
        assert isinstance(path, bytes)
        if self.breaks is not None and self.breaks in path:
            raise RuntimeError("x")
        self.paths.append(path)
        return 0


class _Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state"), ("ARX_LOG_DIR", "log")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            os.makedirs(os.environ[k])
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        vitals.reset()
        self.addCleanup(vitals.reset)
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        self.g.libc, self.g.dirwatch_fd, self.g.bait_fd = Libc(), 4, 5
        self.top = os.path.join(self.tmp, "zona")
        os.mkdir(self.top)

    @staticmethod
    def found(dirs):
        return lambda tops, limit, scan=None, unread=None, step=None: (list(dirs) if tops else [], collections.Counter(), len(dirs))

    def made(self):
        """Las carpetas con esos nombres que este sistema de ficheros admite (APFS no admite la que no es UTF-8)."""
        out = []
        for n in NAMES:
            with contextlib.suppress(OSError):
                os.mkdir(os.path.join(os.fsencode(self.top), n))
                out.append(os.path.join(os.fsencode(self.top), n))
        self.assertGreaterEqual(len(out), 2)
        return out


class EveryPathIsMarkedAsItIs(_Gate):
    def test_the_directories_of_a_zone(self):
        made = self.made()
        self.g.tops = [self.top]
        self.assertEqual(self.g._walk_dirs(), 1 + len(made))
        self.assertEqual(set(self.g.libc.paths), {os.fsencode(self.top), *made})
        self.assertEqual(self.g.failed, [])

    def test_wherever_the_gate_marks_one(self):
        for raw in (b"/srv/" + n for n in NAMES):
            path, g = os.fsdecode(raw), self.g
            g.libc.paths, g.data_marks, st = [], [], mock.Mock(st_dev=1, st_ino=2)
            with mock.patch.object(gate.os, "stat", lambda p: st), mock.patch.object(gate.os, "lstat", lambda p: st), \
                    mock.patch.object(filewatch, "sensitive_files", lambda: [path]), \
                    mock.patch.object(ransomcanary, "load", lambda: [{"path": path, "dev": 1, "ino": 2}]), \
                    mock.patch.object(gate, "_subdirs_wide", self.found([path])), \
                    mock.patch("arx.modules.ransomware.data_roots", lambda cfg: []), \
                    mock.patch("arx.modules.ransomware.watch_mounts", lambda roots: [path]):
                g.tops, g.dirwatch_fd = ["/srv"], -1
                self.assertEqual((g.mark_files(), g.mark_canaries(), g._walk_dirs(), g.mark_data()), (1, 1, 1, 1))
                g.watch_reader(7, 1, path + "/x", now=0.0)
                g.readers.clear()
                g.expire_readers(now=1.0)
            self.assertEqual(g.libc.paths, [raw] * 6, raw)

    def test_the_folders_of_the_scripts_too(self):
        made = [os.path.realpath(d) for d in self.made()]
        t = opwrites.Tracker(-1, self.g.libc, own_pid=1)
        t.keeper = types.SimpleNamespace(windows=[{"account": "ana", "loginuid": 1, "ses": 1, "since": 0,
                                                   "until": 1 << 60}])
        with mock.patch.object(opwrites, "script_dirs", lambda: [os.fsdecode(d) for d in made]):
            t.sync(1.0)
            t.keeper.windows = []
            t.sync(1.0)
        self.assertEqual((sorted(self.g.libc.paths), t.failed), (sorted(made * 2), []))      # puestas y quitadas

    def test_no_mark_takes_a_text(self):
        for name in ("gate.py", "opwrites.py"):
            with open(os.path.join(SRC, "arx", "modules", name), encoding="utf-8", newline="\n") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and getattr(n.func, "attr", "") in KERNEL:
                    self.assertFalse([a for a in n.args if isinstance(a, ast.Call) and
                                      getattr(a.func, "attr", "") == "encode"], f"{name}:{n.lineno}: usa os.fsencode")


class OneThatFailsDoesNotStopTheOthers(_Gate):
    def check(self, marked, want):
        self.assertEqual(marked, want)
        self.assertEqual(len(self.g.failed), 1)
        self.assertIn("mala", self.g.failed[0])
        self.assertIn("RuntimeError", self.g.failed[0])
        self.assertGreaterEqual(self.g.counts["path_errors"], 1)
        self.g.failed, self.g.counts = [], collections.Counter()

    def test_in_each_round(self):
        g, st = self.g, mock.Mock(st_dev=1, st_ino=2)
        g.libc = Libc(breaks=b"mala")
        three = ["/srv/a", "/srv/mala", "/srv/z"]
        with mock.patch.object(gate.os, "stat", lambda p: st), mock.patch.object(gate.os, "lstat", lambda p: st), \
                mock.patch.object(filewatch, "sensitive_files", lambda: three), \
                mock.patch.object(ransomcanary, "load", lambda: [{"path": p, "dev": 1, "ino": 2} for p in three]), \
                mock.patch.object(gate, "_subdirs_wide", self.found(three)), \
                mock.patch.object(gate, "tmpfs_zones", lambda: [{"path": p, "devno": p, "name": p} for p in three]), \
                mock.patch.object(gate, "root_dirs", lambda tmpfs: []), \
                mock.patch.object(gate, "container_zones", lambda images: [{"path": p, "container": p} for p in three]), \
                mock.patch("arx.modules.ransomware.data_roots", lambda cfg: []), \
                mock.patch("arx.modules.ransomware.watch_mounts", lambda roots: three):
            g.tops = ["/srv"]
            self.check(g.mark_files(), 2)
            g.mark_canaries()
            self.check(g.libc.paths[-2:], [b"/srv/a", b"/srv/z"])
            self.check(g._walk_dirs(), 2)
            self.check(g.mark_data(), 2)
            self.check(g.mark_zones(), 4)                     # dos zonas y dos contenedores
            g.bait_dirs = dict.fromkeys(three, 0.0)
            g.expire_readers(now=1.0)
            self.check(g.libc.paths[-2:], [b"/srv/a", b"/srv/z"])
            g.tops = ["/srv"]
            g._walk_dirs()
            g._walk_dirs()
            self.assertEqual((len(g.failed), g.counts["path_errors"]), (1, 2))      # dicha una vez, contadas todas

    def test_the_folders_of_the_scripts(self):
        a, mala, z = (os.path.join(os.path.realpath(self.top), n) for n in ("a", "mala", "z"))
        for d in (a, mala, z):
            os.mkdir(d)
        t = opwrites.Tracker(-1, Libc(breaks=b"mala"), own_pid=1)
        t.keeper = types.SimpleNamespace(windows=[{"account": "ana", "loginuid": 1, "ses": 1, "since": 0,
                                                   "until": 1 << 60}])
        with mock.patch.object(opwrites, "script_dirs", lambda: [a, mala, z + "/ya-no-esta", z]):
            t.sync(1.0)
        self.assertEqual((t.marked, t.failed), ([a, z], [mala + ": RuntimeError"]))
        self.g.authorship = t
        gate._save_status(self.g)
        self.assertEqual(config.read_json(gate._state_path(), {})["failed"], t.failed)

    def test_an_event_that_fails_is_answered_and_the_next_ones_too(self):
        g, answers = self.g, []
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        os.write(w, b"x")
        fds = [os.open(self.tmp, os.O_RDONLY) for _ in range(3)]
        g.fd, g.wake_fd, g.dirwatch_fd, g.bait_fd = r, -1, -1, -1
        g._respond = lambda efd, allow: answers.append((efd, allow))
        seen = []

        def handle(efd, pid):
            seen.append(efd)
            if efd == fds[1]:
                g.pending_since = 1.0
                raise RuntimeError("x")
            g.answered = False
            g._respond(efd, False)
        g.handle = handle
        with mock.patch.object(gate, "parse", lambda data: [(gate.FAN_OPEN_EXEC_PERM, fd, 7) for fd in fds]):
            g.loop_once()
        self.assertEqual(seen, fds)
        self.assertEqual(answers, [(fd, False) for fd in fds])
        self.assertEqual((g.counts["errors"], g.pending_since), (1, 0.0))
        for fd in fds:
            self.assertRaises(OSError, os.fstat, fd)          # y sus descriptores, cerrados


class AsDeepAsItGoes(_Gate):
    def test_no_recursion(self):
        d, deep = self.top, 0
        while deep < 200 and len(os.fsencode(d)) < 900:
            d = os.path.join(d, "a")
            os.mkdir(d)
            deep += 1
        with open(os.path.join(d, "x"), "w") as f:
            f.write("x")
        base = len(__import__("inspect").stack())
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(base + 80)
        try:
            dirs = gate._subdirs_wide([self.top], 4000)[0]
            found = gate._path_of_inode(os.stat(os.path.join(d, "x")).st_ino, [self.top])
        finally:
            sys.setrecursionlimit(old)
        self.assertEqual((len(dirs), found), (deep + 1, os.path.join(d, "x")))

    def test_by_levels_up_to_the_limit_and_no_links(self):
        for rel in ("a/a/a/a", "b/b", "c/c"):
            os.makedirs(os.path.join(self.top, rel))
        os.symlink("/", os.path.join(self.top, "enlace"))
        for dirs in (lambda top, n: gate._subdirs_wide([top], n)[0],
                     lambda top, n: [d for d, e in fswalk.walk(top, n) if e is None]):
            got = [os.path.relpath(d, self.top) for d in dirs(self.top, 5)]
            self.assertEqual((len(got), got[0], set(got[1:4])), (5, ".", {"a", "b", "c"}))
            self.assertIn(got[4], ("a/a", "b/b", "c/c"))
            self.assertEqual(len(dirs(self.top, 4000)), 9)
            self.assertEqual(dirs(os.path.join(self.top, "no"), 5), [])


class WhatCouldNotBeLookedAtIsSaid(_Gate):
    def setUp(self):
        super().setUp()
        self.dirs = [os.path.join(self.top, d) for d in ("a", "b", "c")]
        for d in self.dirs:
            os.makedirs(os.path.join(d, "x"))
        self.g.tops = [self.top]

    def without(self, code, *bad, stat_too=True):
        """Esas carpetas no se dejan mirar: `code`."""
        real, real_stat = os.scandir, os.stat

        def scandir(d):
            if d in bad:
                raise OSError(code, "x")
            return real(d)

        def stat(p, *a, **k):
            if p in bad and stat_too:
                raise OSError(code, "x")
            return real_stat(p, *a, **k)
        both = contextlib.ExitStack()
        both.enter_context(mock.patch.object(os, "scandir", scandir))
        both.enter_context(mock.patch.object(os, "stat", stat))
        return both

    def test_how_many_the_first_and_why(self):
        for stat_too, marked in ((True, 5), (False, 6)):
            with self.without(errno.ENAMETOOLONG, self.dirs[1], stat_too=stat_too):
                self.assertEqual(self.g._walk_dirs(), marked)           # las vecinas y lo suyo, marcadas
            self.assertEqual(self.g.dirs_unread, {"n": 1, "first": self.dirs[1], "why": "OSError ENAMETOOLONG"})
        gate._save_status(self.g)
        cover = config.read_json(gate._state_path(), {})["cover"]
        line = f"  ⚠ sin mirar    1 directorios (el primero: {self.dirs[1]}, OSError ENAMETOOLONG)"
        self.assertIn(line, gate.cover_lines(cover))
        self.assertNotIn(line, gate.cover_lines({**cover, "kernel": True, "kernel_roots": cover["tops"]}))
        self.g.dirs_unread = {**self.g.dirs_unread, "n": 2}             # aunque no cambie nada más, se escribe
        gate._save_status(self.g)
        self.assertEqual(config.read_json(gate._state_path(), {})["cover"]["unread"]["n"], 2)
        self.assertEqual(self.g._walk_dirs(), 7)                        # y si ya se pueden mirar, no hay nada que decir
        gate._save_status(self.g)
        self.assertIsNone(config.read_json(gate._state_path(), {})["cover"]["unread"])

    def test_one_that_is_gone_is_not_news(self):
        for code in (errno.ENOENT, errno.ENOTDIR):
            with self.without(code, *self.dirs):
                self.g._walk_dirs()
            self.assertIsNone(self.g.dirs_unread)
            lost = []
            with self.without(code, *self.dirs):
                self.assertEqual(len(list(fswalk.walk(self.top, 9, lost))), 1)
            self.assertEqual(lost, [])

    def test_whoever_walks_can_know(self):
        lost = []
        with self.without(errno.EIO, self.dirs[0]):
            got = [d for d, e in fswalk.walk(self.top, 9, lost) if e is None]
            self.assertEqual(len(got), len([d for d, e in fswalk.walk(self.top, 9) if e is None]))
        self.assertEqual((len(got), [(d, err.errno) for d, err in lost]), (5, [(self.dirs[0], errno.EIO)]))

    def test_what_was_marked_there_stays_marked(self):
        inside, out = os.path.join(self.dirs[0], "x"), os.path.join(self.tmp, "fuera")
        os.mkdir(out)
        os.mkdir(self.top + "-vecina")
        handles = {b"dentro": inside, b"fuera": out, b"vecina": self.top + "-vecina", b"honda": self.dirs[2], b"ida": None}
        dropped = []
        self.g._open_handle = lambda h: os.open(handles[h], os.O_RDONLY) if handles[h] else -1
        self.g._unmark_handle = dropped.append
        self.g._handle = lambda *a: None
        names = {}

        def fd_path(fd):
            st = os.fstat(fd)
            path = next(p for p in handles.values() if p and os.stat(p).st_ino == st.st_ino)
            names[path] = fd
            if path == handles[b"honda"]:
                raise OSError(errno.ENAMETOOLONG, "x")
            return path
        with mock.patch.object(gate, "_fd_path", fd_path):
            self.g.dir_handles = dict.fromkeys(handles, "+")
            with self.without(errno.ENAMETOOLONG, self.dirs[0]):
                self.assertEqual(self.g._walk_dirs(), 5 + 2)
            self.assertEqual((sorted(self.g.dir_handles), sorted(dropped)), ([b"dentro", b"honda"], [b"fuera", b"ida", b"vecina"]))
            for fd in names.values():
                self.assertRaises(OSError, os.fstat, fd)
            self.g._walk_dirs()                                          # visto todo: lo que no está, fuera
            self.assertEqual((self.g.dir_handles, sorted(dropped)), ({}, sorted(handles)))

    def test_a_path_is_said_short(self):
        self.g._not_marked("/a" * 3000, "x")
        self.assertLess(len(self.g.failed[-1]), 300)

    def test_a_new_one_that_fails_does_not_stop_the_others(self):
        fds = []

        def mark(fd):
            fds.append(fd)
            os.close(fd)
            if len(fds) == 1:
                raise RuntimeError("x")
            return True
        self.g._mark_tree_fd = mark
        self.g._open_handle = lambda h: os.open(self.top, os.O_RDONLY)
        with mock.patch.object(gate, "_dfid_names", lambda data: [(b"h", "a"), (b"h", "b")]):
            self.assertFalse(self.g.mark_new_dirs(b""))
            self.assertEqual((len(fds), self.g.counts["path_errors"], self.g.failed), (2, 1, ["a: RuntimeError"]))
            self.assertTrue(self.g.mark_new_dirs(b""))


class EveryNoticeCanBeWritten(_Gate):
    """De una ejecución en esa carpeta a lo que lee una persona: el registro, el estado, el aviso y la orden."""

    def strict(self, fn):
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", errors="strict", newline="\n")
        with contextlib.redirect_stdout(out):
            fn()
        out.flush()
        return raw.getvalue().decode("utf-8")

    def test_from_the_event_to_the_notice(self):
        g = self.g
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        g.fd = w
        for n in NAMES:
            path = os.path.join("/var/tmp", os.fsdecode(n), "x")
            for kind, who in (("service", {"kind": "service", "unit": "web.service",
                                           "cgroup": "system.slice/web.service"}),
                              ("session", {"kind": "session", "cgroup": "user.slice/user-1.slice/session-1.scope"})):
                with mock.patch.object(gate, "_fd_path", lambda efd: path), \
                        mock.patch.object(gate, "decide", lambda *a: (kind == "service", "por qué", who)):
                    g.handle(os.open(self.tmp, os.O_RDONLY), 7)
                self.assertEqual(struct.unpack("=iI", os.read(r, 8))[1],
                                 gate.FAN_DENY if kind == "service" else gate.FAN_ALLOW)
            g._not_marked(path, "motivo")
        g.zones = {1: {"kind": "dir", "name": os.path.join("/var/tmp", os.fsdecode(NAMES[0]))}}
        print_it = gate._zone_names(g.zones)
        self.assertEqual(self.strict(lambda: print(print_it)), "'/var/tmp/x\\udcff\\udcfe'\n")
        self.assertEqual(gate._zone_names({1: {"name": "/tmp"}, 2: {"name": "/dev/shm"}}), "/dev/shm, /tmp")
        self.assertEqual(gate._zone_names({}), "—")
        gate._append_events(gate._drain(g.queue))
        events = gate.read_events()
        paths = [os.path.join("/var/tmp", os.fsdecode(n), "x") for n in NAMES]
        self.assertEqual(collections.Counter(e["path"] for e in events if e["action"] == "denied"),
                         collections.Counter(paths))
        texts = [f"{f['detail']}\n{f.get('why')}" for f in gate.findings(events)]
        self.assertTrue(texts)
        for t in texts:
            self.assertEqual(t.encode("utf-8").count(b"\n"), 1, t)       # el nombre no añade líneas
        gate._save_status(g)
        st = config.read_json(gate._state_path(), {})
        self.assertEqual(st["failed"], [f"{p}: motivo" for p in paths])
        json.dumps(st).encode("ascii")
        for cmd in ("status", "log"):
            text = self.strict(lambda: self.assertEqual(gate_cli.run(argparse.Namespace(gate_cmd=cmd, n=30)), 0))
            self.assertIn("dos\\nlineas", text)
            self.assertFalse([line for line in text.split("\n") if line.startswith("lineas")])


if __name__ == "__main__":
    unittest.main()

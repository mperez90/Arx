"""0.1.2 · Las carpetas de una zona se recorren y se marcan por su descriptor: la que estaba ahí, aunque su ruta diga otra
cosa un momento después; a cualquier profundidad, por turnos entre raíces y sin dejar descriptores abiertos.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import errno  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from arx.modules import bpflsm, fusefence, gate, gaterounds, safepath, vitals, zonewalk  # noqa: E402

FDS = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
BOX = "a" * 64          # el id de un contenedor


class _Dirs(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.top, self.out = self.dirs("zona", "fuera")
        vitals.reset()
        self.addCleanup(vitals.reset)

    def dirs(self, *names, under=None):
        got = [os.path.join(under or self.tmp, n) for n in names]
        for d in got:
            os.makedirs(d, exist_ok=True)
        return got

    def tops(self, *paths):
        fds = {p: os.open(p, os.O_RDONLY) for p in paths or (self.top,)}
        for fd in fds.values():
            self.addCleanup(os.close, fd)
        return fds

    def rel(self, d):
        return os.path.relpath(d.path, self.tmp)


class TheWalk(_Dirs):
    def test_by_turns_between_roots(self):
        """Una raíz con muchas carpetas no deja las otras sin marca, y dentro de cada una, por anchura."""
        a, b = self.dirs("a", "b")
        self.dirs(*(f"n{i}" for i in range(50)), "n0/hondo", under=a)
        self.dirs("p/q", "r", under=b)
        walk = zonewalk.Walk(self.tops(a, b), 8, 100)
        got = [self.rel(d) for d in walk]
        self.assertEqual((len(got), got[:2]), (8, ["a", "b"]))
        self.assertEqual({x for x in got if x[0] == "b"}, {"b", "b/p", "b/r", "b/p/q"})
        self.assertNotIn("a/n0/hondo", got)
        self.assertEqual((walk.total, walk.seen, walk.owners), (56, 56, {os.getuid(): 54}))   # contadas, todas
        few = zonewalk.Walk(self.tops(a, b), 4, 10)
        self.assertEqual((len(list(few)), few.total), (4, 10))
        self.assertGreater(few.seen, 50)
        fd = os.open(a, os.O_RDONLY)
        self.addCleanup(os.close, fd)              # y de los nombres de una no guarda más que esos
        self.assertEqual(len(zonewalk.Walk({}, 4, 10)._names(zonewalk.Folder(None, a, a, fd, os.fstat(fd)))), 10)

    def test_what_is_handed_over_is_what_was_there(self):
        """Cada carpeta se entrega abierta y antes de leerla."""
        self.dirs("d/propia", "e", under=self.top)
        self.dirs("ajena", under=self.out)
        d = os.path.join(self.top, "d")
        ino = os.stat(d).st_ino
        got = {}
        for f in zonewalk.Walk(self.tops(), 99, 99):
            got[self.rel(f)] = os.fstat(f.fd).st_ino
            if f.path == d:                        # su sitio lo ocupa ahora un enlace, y le aparece otra dentro
                os.rename(d, os.path.join(self.out, "d"))
                os.symlink(self.out, d)
                self.dirs("nueva", under=os.path.join(self.out, "d"))
        self.assertEqual(set(got), {"zona", "zona/d", "zona/e", "zona/d/propia", "zona/d/nueva"})
        self.assertEqual(got["zona/d"], ino)

    def test_one_opened_again_is_the_same_one(self):
        """Con más carpetas que descriptores se vuelven a abrir, bajando desde su raíz sin seguir enlaces."""
        self.dirs("d/x/y", "e/x/y", "f/x", under=self.top)
        walk = zonewalk.Walk(self.tops(), 99, 99, hold=0)
        self.assertEqual((len(list(walk)), walk.moved, walk.lost), (9, False, []))
        before = len(os.listdir(FDS))
        for put in (lambda d: os.symlink(self.out, d), lambda d: self.dirs("ajena", under=d), lambda d: None,
                    lambda d: self.dirs("x/ajena", under=d)):
            self.dirs("ajena", under=self.out)
            walk, got = zonewalk.Walk(self.tops(), 99, 99, hold=0), []
            for f in walk:
                got.append(self.rel(f))
                if f.path == os.path.join(self.top, "e", "x"):
                    os.rename(os.path.join(self.top, "e"), os.path.join(self.tmp, "e"))
                    put(os.path.join(self.top, "e"))
            self.assertEqual((walk.moved, walk.lost), (True, []))
            self.assertFalse([p for p in got if "ajena" in p or p.startswith("zona/e/x/")], got)
            self.assertIn("zona/d/x/y", got)       # las demás, igual
            e = os.path.join(self.top, "e")
            if os.path.islink(e):
                os.unlink(e)
            else:
                shutil.rmtree(e, True)
            os.rename(os.path.join(self.tmp, "e"), e)
        self.assertEqual(len(os.listdir(FDS)), before + 4)         # las cuatro raíces de la prueba

    def test_no_more_open_than_that_and_none_left(self):
        self.dirs(*(f"{a}/{b}/{c}" for a in "abcd" for b in "abcd" for c in "ab"), under=self.top)
        tops = self.tops()
        before = len(os.listdir(FDS))
        most = 0
        walk = zonewalk.Walk(tops, 999, 999, hold=5)
        for _d in walk:
            most = max(most, len(os.listdir(FDS)) - before)
        self.assertEqual(walk.total, 1 + 4 + 16 + 32)
        self.assertLessEqual(most, 5 + 5)
        self.assertEqual((len(os.listdir(FDS)), walk.open), (before, 0))
        for stop in (1, 7, 30):                    # también si quien recorre lo deja a medias, o se llega al tope
            for d in (it := iter(zonewalk.Walk(tops, 999, 999))):
                stop -= 1
                if not stop:
                    it.close()
                    break
            list(zonewalk.Walk(tops, 3, 5))
            self.assertEqual(len(os.listdir(FDS)), before)
        real, tops = zonewalk.enter, {**tops, **self.tops(self.out)}
        self.dirs("p/q", under=self.out)
        before = len(os.listdir(FDS))

        def enter(name, up):
            if name == "q":
                raise RuntimeError("x")
            return real(name, up)
        try:
            with mock.patch.object(zonewalk, "enter", enter):
                list(zonewalk.Walk(tops, 99, 99))
            self.fail("sin error")
        except RuntimeError as err:                # con el error aún en la mano
            self.assertEqual((len(os.listdir(FDS)), str(err)), (before, "x"))

    def test_as_deep_as_it_goes(self):
        fd, name, deep = os.open(self.top, os.O_RDONLY), "n" * 60, 120       # una ruta de más de PATH_MAX
        for _ in range(deep):
            os.mkdir(name, dir_fd=fd)
            below = os.open(name, os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = below
        last = os.fstat(fd).st_ino
        os.close(fd)
        for hold in (0, 512):
            walk = zonewalk.Walk(self.tops(), 999, 999, hold=hold)
            inos = [os.fstat(d.fd).st_ino for d in walk]
            self.assertEqual((len(inos), inos[-1], walk.lost), (deep + 1, last, []))
        self.assertLess(max(len(d.path) for d in zonewalk.Walk(self.tops(), 999, 999)), 2 * zonewalk.SAID)

    def test_each_one_once(self):
        self.dirs("d/x", under=self.top)
        d = os.path.join(self.top, "d")
        os.symlink(self.out, os.path.join(self.top, "enlace"))
        tops = self.tops(self.top, d)
        before = len(os.listdir(FDS))
        walk = zonewalk.Walk(tops, 99, 99)
        self.assertEqual(sorted(self.rel(x) for x in walk), ["zona", "zona/d", "zona/d/x"])
        self.assertEqual((walk.seen, len(os.listdir(FDS))), (4, before))      # d, por las dos; el enlace no es una carpeta

    def test_what_could_not_be_looked_at(self):
        self.dirs("a/x", "b", "servida/x", under=self.top)
        real = zonewalk.enter

        def enter(name, up):
            if name == "a":
                raise OSError(errno.EIO, "x")
            if name == "b":
                raise FileNotFoundError(errno.ENOENT, "x")
            if name == "servida":
                raise fusefence.Served
            return real(name, up)
        walk = zonewalk.Walk(self.tops(), 99, 99)
        with mock.patch.object(zonewalk, "enter", enter):
            self.assertEqual([self.rel(d) for d in walk], ["zona"])
        self.assertEqual(sorted((os.path.basename(p), type(e)) for p, e in walk.lost),
                         [("a", OSError), ("servida", fusefence.Served)])

    def test_each_step_is_told_before_it_is_taken(self):
        self.dirs("d/x", under=self.top)
        said, real = [], zonewalk.enter

        def enter(name, up):
            self.assertEqual(os.path.basename(said[-1]), name)
            return real(name, up)
        with mock.patch.object(zonewalk, "enter", enter):
            list(zonewalk.Walk(self.tops(), 99, 99, said.append))
        self.assertEqual([os.path.relpath(p, self.tmp) for p in said],
                         ["zona", "zona/d", "zona/d", "zona/d/x", "zona/d/x"])


class ARoot(_Dirs):
    def test_the_links_of_root_only(self):
        """Los de una carpeta que solo cambia root (o quien corre Arx) se siguen; los que pudo poner una cuenta, no."""
        ours, theirs = self.dirs("nuestra", "suya")
        for d in (ours, theirs):
            os.symlink(self.top, os.path.join(d, "enlace"))
        os.chmod(ours, 0o755)
        os.chmod(theirs, 0o777)
        with mock.patch.object(safepath, "open_parent", self.parent):
            fd = zonewalk.open_top(os.path.join(ours, "enlace"))
            self.assertEqual(os.fstat(fd).st_ino, os.stat(self.top).st_ino)
            os.close(fd)
            with self.assertRaises(OSError) as e:
                zonewalk.open_top(os.path.join(theirs, "enlace"))
            self.assertEqual(e.exception.errno, errno.ELOOP)
            with self.assertRaises(FileNotFoundError):
                zonewalk.open_top(os.path.join(ours, "nada"))

    @staticmethod
    def parent(path):
        """open_parent, con lo de antes de la carpeta de la prueba dado por bueno."""
        d, name = os.path.split(path)
        return os.open(d, os.O_RDONLY), name

    def test_one_that_an_account_serves(self):
        with mock.patch.object(fusefence, "risky", lambda path: {"point": path}), self.assertRaises(fusefence.Served):
            zonewalk.open_top(self.top)
        with mock.patch.object(safepath, "open_parent", self.parent), \
                mock.patch.object(fusefence, "look", side_effect=fusefence.Served), self.assertRaises(fusefence.Served):
            zonewalk.open_top(self.top)
        with mock.patch.object(safepath, "open_parent", lambda path: None), \
                mock.patch.object(fusefence, "safe_stat", lambda path: fusefence._no("risky")), \
                self.assertRaises(fusefence.Served):
            zonewalk.open_top(self.top)

    def test_one_that_does_not_open(self):
        with mock.patch.object(safepath, "open_parent", self.parent), \
                mock.patch.object(zonewalk, "enter", side_effect=OSError(errno.EIO, "x")), self.assertRaises(OSError) as e:
            zonewalk.open_top(self.top)
        self.assertEqual(e.exception.errno, errno.EIO)

    def test_what_is_not_a_folder(self):
        with open(os.path.join(self.top, "f"), "w"):
            pass
        os.symlink(self.out, os.path.join(self.top, "l"))
        fd = os.open(self.top, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        before = len(os.listdir(FDS))
        for name in ("f", "l", "no"):
            with self.assertRaises(OSError) as e:
                zonewalk.enter(name, fd)
            self.assertIn(e.exception.errno, zonewalk.GONE)
        self.assertEqual(len(os.listdir(FDS)), before)


class Libc:
    """Apunta qué carpeta se marca en cada grupo (por su inodo) y con qué."""

    def __init__(self):
        self.marks = []

    def fanotify_mark(self, group, flags, mask, dirfd, path):
        assert path is None, path                  # por su descriptor, nunca por su ruta
        self.marks.append((group, mask, os.fstat(dirfd).st_ino))
        return 0

    def name_to_handle_at(self, dirfd, path, fh, mid, flags):
        assert path == b"" and flags == gate.AT_EMPTY_PATH, path
        body = os.fstat(dirfd).st_ino.to_bytes(8, "little")
        fh._obj.handle_type, fh._obj.handle_bytes = 1, 8
        for i, c in enumerate(body):
            fh._obj.f_handle[i] = c
        return 0


class TheGate(_Dirs):
    ZONE, NEW = 50, 51

    def setUp(self):
        super().setUp()
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        self.g.libc, self.g.fd, self.g.dirwatch_fd = Libc(), self.ZONE, self.NEW
        self.g.tops = [self.top]
        self.addCleanup(lambda: [os.close(fd) for fd in self.g.top_fds.values()])
        fd_path = mock.patch.object(gate, "_fd_path", lambda fd: self.where(os.fstat(fd).st_ino))
        fd_path.start()
        self.addCleanup(fd_path.stop)

    def where(self, ino):
        return next(d for d, _s, _f in os.walk(self.tmp) if os.stat(d).st_ino == ino)

    def ino(self, *rel):
        return os.stat(os.path.join(self.top, *rel)).st_ino

    def marked(self, group):
        return {i for g, _m, i in self.g.libc.marks if g == group}

    def test_the_mark_goes_to_the_folder_that_was_there(self):
        self.dirs("d", under=self.top)
        d, before = os.path.join(self.top, "d"), {self.ino(), self.ino("d")}
        real = self.g._mark

        def mark(flags, mask, path, fd):
            if path == d:                          # justo antes de la marca, en su ruta hay otra cosa
                os.rename(d, os.path.join(self.out, "d"))
                os.symlink(self.out, d)
            return real(flags, mask, path, fd)
        with mock.patch.object(self.g, "_mark", mark):
            self.assertEqual(self.g._walk_dirs(), 2)
        self.assertEqual((self.marked(self.ZONE), self.marked(self.NEW)), (before, before))
        self.assertNotIn(os.stat(self.out).st_ino, self.marked(self.ZONE))

    def test_with_its_mark_before_it_is_read(self):
        """Lo que aparece en una carpeta después de leerla da un evento: ya tiene la marca de las nuevas."""
        self.dirs("d/x", under=self.top)
        real = os.scandir

        def scandir(fd):
            if isinstance(fd, int):
                self.assertIn(os.fstat(fd).st_ino, self.marked(self.NEW))
            return real(fd)
        with mock.patch.object(os, "scandir", scandir):
            self.assertEqual(self.g._walk_dirs(), 3)
        self.assertEqual({m for g, m, _i in self.g.libc.marks if g == self.NEW}, {gate.NEW_DIRS})
        self.assertEqual(gate.NEW_DIRS & 0x180, 0x180)             # creadas ahí, o traídas de otra

    def test_one_that_changed_place_inside_keeps_its_mark(self):
        self.dirs("d", under=self.top)
        self.g._walk_dirs()
        (h,) = [h for h, p in self.g.dir_handles.items() if p.endswith("/d")]
        dropped = []
        self.g._unmark_handle = dropped.append
        self.g._open_handle = lambda x: os.open(where, os.O_RDONLY)
        with mock.patch.object(zonewalk.Walk, "_names", lambda walk, d: []):     # el recorrido no llega a verla
            where = os.path.join(self.top, "d")
            self.assertEqual((self.g._walk_dirs(), dropped, self.g.dir_handles[h]), (2, [], "+"))
            where = self.out
            self.assertEqual((self.g._walk_dirs(), dropped), (1, [h]))
            self.assertNotIn(h, self.g.dir_handles)

    def test_the_root_of_today(self):
        """La raíz se borró y se volvió a hacer: es otra carpeta, y se ve sin esperar al repaso de cada minuto."""
        self.g._walk_dirs()
        old, self.g.rewalk_due = self.g.top_ids, False
        self.assertEqual(old[self.top][0], self.ino())
        self.g.look_at_tops()
        self.assertFalse(self.g.rewalk_due)
        kept = os.path.join(self.tmp, "antes")     # (si se borrara, su inodo podría repetirse)
        os.rename(self.top, kept)
        self.g.look_at_tops()
        self.assertTrue(self.g.rewalk_due)
        self.g._walk_dirs()
        self.assertEqual((self.g.top_ids, self.g.top_fds), ({self.top: os.strerror(errno.ENOENT)}, {}))
        self.assertFalse(self.g.rewalk_due)
        self.g.look_at_tops()                      # y si sigue sin estar, nada nuevo
        self.assertFalse(self.g.rewalk_due)
        os.mkdir(self.top)
        self.g.look_at_tops()
        self.assertTrue(self.g.rewalk_due)
        self.g._walk_dirs()
        self.assertNotEqual(self.g.top_ids, old)
        self.assertIn(self.ino(), self.marked(self.ZONE))

    def test_one_that_was_moved_asks_for_another_walk(self):
        self.dirs("e/x/y", under=self.top)
        e, real, walk = os.path.join(self.top, "e"), self.g._mark, zonewalk.Walk

        def mark(flags, mask, path, fd):
            if path == e + "/x":
                os.rename(e, os.path.join(self.top, "otro"))
            return real(flags, mask, path, fd)
        with mock.patch.object(self.g, "_mark", mark), \
                mock.patch.object(zonewalk, "Walk", lambda *a, **k: walk(*a, **k, hold=0)):
            self.g._walk_dirs()
        self.assertTrue(self.g.rewalk_due)
        self.g._walk_dirs()
        self.assertFalse(self.g.rewalk_due)
        self.assertIn(self.ino("otro", "x", "y"), self.marked(self.ZONE))

    def test_what_is_not_marked_is_said(self):
        """Una raíz a la que se llega por el enlace de una cuenta, o lo que sirve una cuenta; la que no está, no es nada."""
        self.dirs("d", under=self.top)
        real_top, real, d = zonewalk.open_top, zonewalk.enter, os.path.join(self.top, "d")
        bad = {"/no": FileNotFoundError(errno.ENOENT, "x"), "/enlace": OSError(errno.ELOOP, "x"), "/servida": fusefence.Served()}

        def open_top(path):
            if path in bad:
                raise bad[path]
            return real_top(path)

        def enter(name, up):
            if name == "d":
                raise fusefence.Served
            return real(name, up)
        self.g.tops = [*bad, self.top]
        with mock.patch.object(zonewalk, "open_top", open_top), mock.patch.object(zonewalk, "enter", enter):
            self.assertEqual(self.g._walk_dirs(), 1)
        self.assertEqual([line.split(": ")[0] for line in self.g.failed], ["/enlace", "/servida", d])
        self.assertEqual((self.g.counts["foreign_mounts"], list(self.g.top_fds)), (2, [self.top]))
        self.assertEqual({t for t, k in self.g.top_ids.items() if isinstance(k, str)}, set(bad))
        self.assertEqual((self.g.dirs_unread["n"], self.g.dirs_unread["first"]), (1, d))

    def test_no_descriptor_is_left(self):
        self.dirs("d/x", under=self.top)
        self.g._walk_dirs()
        before = len(os.listdir(FDS))
        for _ in range(3):
            self.g._walk_dirs()
            self.g.look_at_tops()
        self.assertEqual(len(os.listdir(FDS)), before)

    def test_a_new_one_and_what_it_holds(self):
        self.dirs("d/x/y", "e", under=self.top)
        opened = []
        self.g._open_handle = lambda h: opened.append(os.open(self.top, os.O_RDONLY)) or opened[-1]
        before = len(os.listdir(FDS))
        for names, cap, ok, marks in ((["d"], 9, True, 3), (["no", "e"], 9, True, 1), (["d"], 2, False, 2), (["d"], 0, False, 0)):
            self.g.libc.marks.clear()
            self.g.dir_marks, self.g.dir_cap = 0, lambda: cap
            with mock.patch.object(gate, "_dfid_names", lambda data: [(b"h", n) for n in names]):
                self.assertIs(self.g.mark_new_dirs(b""), ok, (names, cap))
            self.assertEqual((len(self.marked(self.ZONE)), self.g.dir_marks), (marks, marks), (names, cap))
        with mock.patch.object(gate, "_dfid_names", lambda data: [(b"h", "d")]):
            self.g.dir_marks, self.g.dir_cap = 0, lambda: 9
            for err, ok, foreign in ((OSError(errno.EMFILE, "x"), False, 0), (OSError(errno.ENOENT, "x"), True, 0),
                                     (fusefence.Served(), True, 1)):
                with mock.patch.object(zonewalk, "enter", side_effect=err):
                    self.assertIs(self.g.mark_new_dirs(b""), ok, err)
                self.assertEqual(self.g.counts["foreign_mounts"], foreign)
        self.assertEqual(len(os.listdir(FDS)), before)

    def test_a_new_one_that_is_not_all_marked_asks_for_a_walk(self):
        self.dirs("d/x", "e", under=self.top)
        self.g._open_handle = lambda h: os.open(self.top, os.O_RDONLY)
        real, mark, x = zonewalk.enter, self.g._mark, self.ino("d", "x")

        def enter(name, up):
            if name == "x":
                raise OSError(errno.EIO, "x")
            return real(name, up)

        def moved(walk, d):
            walk.moved = True
            return []
        for patch in (mock.patch.object(zonewalk, "enter", enter), mock.patch.object(zonewalk.Walk, "_names", moved),
                      mock.patch.object(self.g, "_mark", lambda *a: os.fstat(a[3]).st_ino != x and mark(*a))):
            with patch, mock.patch.object(gate, "_dfid_names", lambda data: [(b"h", "d")]):
                self.assertIs(self.g.mark_new_dirs(b""), False)
        names = [(b"h", "d"), (b"h", "e")]
        with mock.patch.object(self.g, "_mark_tree", lambda name, fd: name == "e"), \
                mock.patch.object(gate, "_dfid_names", lambda data: names):
            self.assertIs(self.g.mark_new_dirs(b""), False)                     # basta con una
            names.reverse()
            self.assertIs(self.g.mark_new_dirs(b""), False)

    def test_a_whole_file_system_by_its_folder(self):
        st = os.stat(self.top)
        here = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
        z = {"kind": "tmpfs", "name": self.top, "path": self.top, "devno": "0:0"}
        self.assertFalse(self.g._mark_fs(z, ("fs", "0:0")))        # en esa ruta hay otro que el de la tabla de montajes
        self.assertFalse(self.g._mark_fs({**z, "path": self.top + "/no"}, ("fs", "no")))
        self.assertEqual((self.g.libc.marks, self.g.zones, self.g.marked), ([], {}, set()))
        before = len(os.listdir(FDS))
        self.assertTrue(self.g._mark_fs({**z, "devno": here}, ("fs", here)))
        self.assertFalse(self.g._mark_fs({**z, "devno": here}, ("fs", here)))                    # ya lo está
        self.assertEqual((self.marked(self.ZONE), self.g.zones[st.st_dev]["dev"]), ({st.st_ino}, st.st_dev))
        self.assertEqual(len(os.listdir(FDS)), before)

    def container(self, root, cgroup, upper="/capas/1", server=(1, 1)):
        """Una zona de contenedor cuyo proceso tiene hoy esa raíz (None: ya no hay proceso) y ese cgroup, en un /proc de
        mentira; la raíz del servidor es `server`."""
        proc = tempfile.mkdtemp(dir=self.tmp)
        os.mkdir(os.path.join(proc, "4321"))
        if root:
            os.symlink(root, os.path.join(proc, "4321", "root"))
        real = os.stat
        for patch in (mock.patch.object(fusefence, "PROC", proc),
                      mock.patch.object(gate, "_read", lambda path: cgroup if path == "/proc/4321/cgroup" else None),
                      mock.patch.object(gate.os, "stat", lambda path, *a, **k: types.SimpleNamespace(st_dev=server[0], st_ino=server[1])
                                        if path == "/" else real(path, *a, **k))):
            patch.start()
            self.addCleanup(patch.stop)
        return {"kind": "container", "name": "docker:" + BOX[:12], "path": "/proc/4321/root", "upper": upper,
                "container": BOX, "pid": 4321}

    def test_the_root_of_a_container(self):
        """La de su proceso, por el enlace del núcleo; y solo si ese proceso sigue siendo de ese contenedor."""
        mine, dev, key = f"0::/system.slice/docker-{BOX}.scope\n", os.stat(self.top).st_dev, ("fs", "ctr:" + BOX)
        z = self.container(self.top, mine)
        before = len(os.listdir(FDS))
        self.assertTrue(self.g._mark_fs(z, key))
        self.assertEqual((self.marked(self.ZONE), self.g.zones[dev]["container"], self.g.marked),
                         ({self.ino()}, BOX, {key}))
        self.assertFalse(self.g._mark_fs(z, key))
        self.g.libc.marks.clear()
        self.g.zones, self.g.marked = {}, set()
        other = f"0::/system.slice/docker-{'b' * 64}.scope\n"
        for name, root, cgroup, server in (
                ("su número es ya de otro contenedor", self.top, other, (1, 1)),
                ("o de un proceso del servidor", self.top, "0::/system.slice/cron.service\n", (1, 1)),
                ("o ya no hay proceso", self.top, None, (1, 1)), ("ni su raíz", None, mine, (1, 1)),
                ("está entrando: aún con la raíz del servidor", self.top, mine, (dev, self.ino()))):
            with self.subTest(name):
                self.assertFalse(self.g._mark_fs(self.container(root, cgroup, server=server), key))
                self.assertEqual((self.g.libc.marks, self.g.zones, self.g.marked, self.g.failed), ([], {}, set(), []))
        self.assertEqual(len(os.listdir(FDS)), before)

    def test_a_container_whose_root_is_on_the_server_is_said(self):
        z = self.container(self.top, f"0::/system.slice/docker-{BOX}.scope\n", server=(os.stat(self.top).st_dev, 1))
        self.assertFalse(self.g._mark_fs(z, ("fs", "c")))
        self.assertEqual((self.g.libc.marks, self.g.zones, self.g.marked), ([], {}, set()))
        self.assertEqual(self.g.failed, [f"docker:{BOX[:12]}: su raíz es una carpeta del disco del servidor"])

    def test_a_container_without_layers_is_said(self):
        mine, dev = f"0::/system.slice/docker-{BOX}.scope\n", os.stat(self.top).st_dev
        self.assertFalse(self.g._mark_fs(self.container(self.top, mine, None, (dev, self.ino())), ("fs", "c")))
        self.assertEqual(self.g.failed, [])                        # aún con la raíz del servidor: no se sabe
        for server in ((1, 1), (dev, 1)):
            self.g.failed = []
            self.assertFalse(self.g._mark_fs(self.container(self.top, mine, upper=None, server=server), ("fs", "c")))
            self.assertEqual((self.g.libc.marks, self.g.zones, self.g.marked), ([], {}, set()))
            self.assertEqual(self.g.failed, [f"docker:{BOX[:12]}: no tiene capas propias: sus ficheros están en el disco "
                                             "del servidor"])

    def test_a_container_whose_root_an_account_serves(self):
        z = self.container(self.top, f"0::/system.slice/docker-{BOX}.scope\n")
        before, asked = len(os.listdir(FDS)), []
        with mock.patch.object(fusefence, "fd_risky", lambda fd, pid=None: asked.append(pid) or True), \
                mock.patch.object(gate, "tmpfs_zones", lambda: []), mock.patch.object(gate, "root_dirs", lambda t: []), \
                mock.patch.object(gate, "container_zones", lambda images: [z]):
            self.assertEqual(self.g.mark_zones(), 0)
        self.assertEqual((asked, self.g.libc.marks, self.g.counts["foreign_mounts"]), ([4321], [], 1))
        self.assertEqual(len(os.listdir(FDS)), before)

    def test_the_zone_of_a_container_says_whose_it_is(self):
        from arx.modules import containers
        box = {"id": BOX, "runtime": "docker"}
        with mock.patch.object(gate.os, "listdir", lambda p: ["4321", "self"]), \
                mock.patch.object(gate, "_read", lambda p: "0::/x"), \
                mock.patch.object(containers, "identify", lambda raw: box), \
                mock.patch.object(containers, "layers", lambda pid, b: ("/capas/1", "web")), \
                mock.patch.object(gate, "_real_safe", lambda p: "/"):
            (z,) = gate.container_zones({"web"})
        self.assertEqual((z["pid"], z["container"], z["upper"]), (4321, BOX, "/capas/1"))

    def test_a_round_that_was_overtaken_leaves_the_roots_of_the_other(self):
        """Otro hilo siguió con los repasos mientras este esperaba: ni pone sus raíces ni cierra las de ese."""
        self.g._walk_dirs()
        good, before = dict(self.g.top_fds), len(os.listdir(FDS))
        beat, real = [], self.g._beat

        def overtaken(path):
            beat.append(path)
            if path is None:                       # ya las ha abierto todas
                raise gaterounds.Superseded
            real(path)
        with mock.patch.object(self.g, "_beat", overtaken), self.assertRaises(gaterounds.Superseded):
            self.g._walk_dirs()
        self.assertEqual((beat, self.g.top_fds), ([self.top, None], good))
        for fd in good.values():
            os.fstat(fd)                           # siguen abiertas
        self.assertEqual(len(os.listdir(FDS)), before)
        self.g.tops = [self.top, self.out]
        with mock.patch.object(self.g, "_top_key", side_effect=[self.g._top_key(self.top), gaterounds.Superseded]), \
                self.assertRaises(gaterounds.Superseded):
            self.g._walk_dirs()                    # o esperando en la segunda
        self.assertEqual((self.g.top_fds, len(os.listdir(FDS))), (good, before))

    def test_overtaken_in_the_middle_of_a_walk(self):
        self.dirs("d/x", "e/y", under=self.top)
        self.g._walk_dirs()
        self.g.dir_handles[b"otra"] = "+"
        marks, before = (self.g.dir_handles, self.g.dir_marks, self.g.last_walk), len(os.listdir(FDS))
        for left in range(2, 99):                  # en cualquier paso: hasta lo último que mira antes de apuntar lo visto
            steps = iter(range(left))
            with mock.patch.object(self.g, "_beat", lambda path, steps=steps: self.step(steps)), \
                    mock.patch.object(self.g, "_open_handle", lambda h: os.open(self.top, os.O_RDONLY)):
                try:
                    self.g._walk_dirs()
                    break
                except gaterounds.Superseded:
                    pass
            self.assertEqual((self.g.dir_handles, self.g.dir_marks, self.g.last_walk), marks)
            self.assertEqual(len(os.listdir(FDS)), before)
        else:
            self.fail("no acaba")
        self.assertGreater(left, 9)
        self.g.dir_handles = {b"otra": "+"}
        marks = (self.g.dir_handles, self.g.dir_marks, self.g.last_walk)
        late = []                                  # o mientras abría una de las que ya tenían marca

        def open_handle(h):
            late.append(h)
            return -1
        with mock.patch.object(self.g, "_open_handle", open_handle), mock.patch.object(self.g, "_unmark_handle", late.append), \
                mock.patch.object(self.g, "_beat", lambda path: self.step(iter(()) if late else iter((0,)))), \
                self.assertRaises(gaterounds.Superseded):
            self.g._walk_dirs()
        self.assertEqual((self.g.dir_handles, self.g.dir_marks, self.g.last_walk), marks)
        self.g.dir_handles = {}                    # o leyendo la última
        late.clear()
        with mock.patch.object(zonewalk.Walk, "_names", lambda walk, d: late.append(d.path) or []), \
                mock.patch.object(self.g, "_beat", lambda path: self.step(iter(()) if late else iter((0,)))), \
                self.assertRaises(gaterounds.Superseded):
            self.g._walk_dirs()
        self.assertEqual((self.g.dir_handles, late), ({}, [self.top]))

    @staticmethod
    def step(steps):
        if next(steps, None) is None:
            raise gaterounds.Superseded

    def test_a_round_that_was_overtaken_ends_there(self):
        """No es un error de la carpeta que miraba: ni se cuenta ni se dice, y no sigue con la siguiente."""
        self.dirs("d", "e", under=self.top)
        self.g._open_handle = lambda h: os.open(self.top, os.O_RDONLY)
        before, seen = len(os.listdir(FDS)), []

        def overtaken(path):
            seen.append(path)
            if len(seen) == 2:                     # ya con ella, y no antes de empezar
                raise gaterounds.Superseded
        for run in (lambda: self.g.mark_new_dirs(b""), self.g.mark_zones):
            seen.clear()
            with mock.patch.object(self.g, "_beat", overtaken), \
                    mock.patch.object(gate, "tmpfs_zones", lambda: [{"path": "/a", "devno": "0:1"}, {"path": "/b"}]), \
                    mock.patch.object(gate, "_dfid_names", lambda data: [(b"h", "d"), (b"h", "e")]), \
                    self.assertRaises(gaterounds.Superseded):
                run()
            self.assertEqual(len(seen), 2)
        self.assertEqual((self.g.failed, self.g.counts["path_errors"], self.g.counts["errors"]), ([], 0, 0))
        self.assertEqual(len(os.listdir(FDS)), before)

    def test_inside_by_where_the_root_is(self):
        """A una raíz se llega por un enlace de root: sus carpetas se dicen por donde están, y ahí se comparan."""
        link = os.path.join(self.tmp, "enlace")
        os.symlink(self.top, link)
        self.dirs("d", under=self.top)
        self.g.tops = [link]
        with mock.patch.object(safepath, "open_parent", ARoot.parent):
            self.g._walk_dirs()
        self.assertEqual((list(self.g.top_fds), self.g.top_paths), ([link], [self.top]))
        for where, inside in ((os.path.join(self.top, "d"), True), (self.top, True), (self.out, False),
                              (self.dirs("zona-otra")[0], False)):
            self.g._open_handle = lambda h, where=where: os.open(where, os.O_RDONLY)
            self.assertIs(self.g._still_inside(b"h"), inside, where)

    def test_the_kernel_gets_the_folder_that_was_opened(self):
        self.g._walk_dirs()
        with mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, dev=None: 5), \
                mock.patch("arx.modules.fusefence.mount_of_fd", lambda fd, pid=None: {"fstype": "ext4"}):
            fd, key, err = self.g._top_key(self.top)
        os.close(fd)
        self.assertEqual((key, err), ((self.ino(), 5, 0), None))
        got = []
        self.g.bpf = types.SimpleNamespace(set_zones=lambda z: None, protect=lambda cg: None,
                                           set_roots=lambda roots: got.append(roots) or {})
        self.g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm"}}
        self.g.load_policy()
        with mock.patch.object(gate, "service_cgroups", lambda skip=None: {}), \
                mock.patch.object(gate, "user_cgroups", lambda users: {}), \
                mock.patch.object(self.g, "_kernel_users", lambda: []), mock.patch.object(self.g, "_bpf_pin", lambda: None), \
                mock.patch.object(gate.unitpath, "running", lambda *a: []):
            self.g.bpf_sync()
        self.assertEqual(got, [self.g.top_ids])



@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0, "root: fanotify y un espacio de montajes")
class InTheKernel(_Dirs):
    def test_the_root_of_a_process_in_another_mount_namespace(self):
        """Su raíz es un tmpfs que solo está montado en su espacio de montajes: se abre y se marca por su /proc."""
        libc = ctypes.CDLL(None, use_errno=True)
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        pid = os.fork()
        if pid == 0:                                                       # sin exec: nada que el grupo tenga que contestar
            try:
                if libc.unshare(0x00020000) == 0 \
                        and libc.mount(b"none", b"/", None, 0x44000, None) == 0 \
                        and libc.mount(b"arx", os.fsencode(self.top), b"tmpfs", 0, None) == 0:   # CLONE_NEWNS, MS_REC|MS_PRIVATE
                    os.mkdir(os.path.join(self.top, "dentro"))
                    os.chroot(self.top)
                    os.chdir("/")
                    os.write(w, b"x")
                    time.sleep(60)
            finally:
                os._exit(1)
        self.addCleanup(os.waitpid, pid, 0)
        self.addCleanup(os.kill, pid, 9)
        os.close(w)
        self.assertEqual(os.read(r, 1), b"x")
        fd = zonewalk.open_root(pid)
        self.addCleanup(os.close, fd)
        self.assertEqual((os.listdir(fd), os.listdir(self.top)), (["dentro"], []))
        with mock.patch.object(gate, "_state_path", lambda: os.path.join(self.tmp, "gate.json")):
            g = gate.Gate({}, mode="prevent")
        g.fd = g.libc.fanotify_init(gate.FAN_CLASS_CONTENT | gate.FAN_CLOEXEC | gate.FAN_NONBLOCK, os.O_RDONLY)
        self.assertGreaterEqual(g.fd, 0)
        self.addCleanup(os.close, g.fd)
        z = {"kind": "container", "name": "docker:" + BOX[:12], "path": f"/proc/{pid}/root", "upper": "/capas/1",
             "container": BOX, "pid": pid}
        with mock.patch.object(gate, "_read", lambda path: f"0::/system.slice/docker-{BOX}.scope\n"):
            self.assertTrue(g._mark_fs(z, ("fs", "ctr:" + BOX)), g.failed)
        self.assertEqual((list(g.zones), g.failed), ([os.fstat(fd).st_dev], []))
        self.assertNotEqual(os.fstat(fd).st_dev, os.stat("/").st_dev)


if __name__ == "__main__":
    unittest.main()

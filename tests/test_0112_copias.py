"""0.1.2 · copias de recovery con la memoria acotada sea cual sea el árbol.

Lo pendiente del recorrido va en un fichero (fswalk.spooled), el índice de cada versión en el disco (sqlite, por tandas)
y el de la anterior se pregunta fila a fila; lo que ocupan las copias se cuenta sin apuntar inodos. Lo que no se copia
se dice, y la hora del intento se guarda antes de empezar (un guardián que muere a mitad no la repite al volver).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import tracemalloc  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, fswalk  # noqa: E402
from arx.modules import recovery  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.root = os.path.join(self.d, "datos")
        self.out = os.path.join(self.d, "copias")
        os.makedirs(self.root)
        for p in (mock.patch.object(recovery, "_copies_root", lambda: pathlib.Path(self.out)),
                  mock.patch.object(recovery, "_disk_budget", lambda *a: 1 << 30)):
            p.start()
            self.addCleanup(p.stop)
        self.b = {"root": self.root, "kind": "copies"}

    def files(self, n, sub="a"):
        d = os.path.join(self.root, sub)
        os.makedirs(d, exist_ok=True)
        for i in range(n):
            with open(os.path.join(d, f"f{i}"), "w") as f:
                f.write("x")

    def base(self):
        return os.path.join(self.out, recovery._rootkey(self.root))


class MemoryDoesNotGrowWithTheTree(_Base):
    def peak(self, n):
        self.files(n, sub=f"t{n}")
        tracemalloc.start()
        recovery.copy_version(self.b, f"arx-20261224T00{n % 100:02d}00", {})
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        return peak

    def test_the_same_peak_for_more_files(self):
        # tracemalloc cuenta lo de todos los hilos del proceso: uno de otra prueba suma en una medida, no en las tres
        for _ in range(3):
            shutil.rmtree(self.out, True)
            small = self.peak(3 * recovery.INDEX_BATCH)      # con la tanda y las cachés ya llenas
            shutil.rmtree(self.out, True)
            big = self.peak(9 * recovery.INDEX_BATCH)
            if big < small * 1.5 + 200_000:
                return
        self.fail((small, big))


class TheIndexOnDisk(_Base):
    def test_written_on_disk_and_read_row_by_row(self):
        self.files(5)
        name, why = recovery.copy_version(self.b, "arx-20261224T000000", {})
        self.assertIsNone(why)
        vdir = os.path.join(self.base(), name)
        self.assertTrue(os.path.isfile(os.path.join(vdir, recovery.INDEX_DB)))
        self.assertFalse(os.path.exists(os.path.join(vdir, "index.json")))
        self.assertEqual(recovery.existing(self.b), {name})
        idx = recovery._Index(vdir)
        self.addCleanup(idx.close)
        self.assertEqual(idx.get("a/f0")["size"], 1)
        self.assertIsNone(idx.get("a/no-esta"))
        self.assertEqual(idx.db.execute("SELECT type FROM sqlite_master").fetchall(), [("table",)] * 3,
                         "cada ruta una vez (WITHOUT ROWID: sin índice aparte)")
        idx.db.execute("PRAGMA query_only = 0")
        with self.assertRaises(sqlite3.OperationalError):    # abierto solo para leer (arx recover no lo cambia)
            idx.db.execute("INSERT INTO f VALUES (x'00', 0, 0, 0, 0, 0)")

    def test_the_unchanged_are_linked_from_the_one_before(self):
        self.files(3)
        a, _ = recovery.copy_version(self.b, "arx-20261224T000000", {})
        with open(os.path.join(self.root, "a", "f1"), "a") as f:
            f.write("cambio")
        b, _ = recovery.copy_version(self.b, "arx-20261224T010000", {})
        ino = lambda v, f: os.stat(os.path.join(self.base(), v, "data", "a", f)).st_ino   # noqa: E731
        self.assertEqual(ino(a, "f0"), ino(b, "f0"))
        self.assertNotEqual(ino(a, "f1"), ino(b, "f1"))

    def test_a_version_from_before_keeps_its_index_json(self):
        vdir = os.path.join(self.base(), "arx-20261223T000000")
        os.makedirs(os.path.join(vdir, "data", "a"))
        with open(os.path.join(vdir, "data", "a", "f0"), "w") as f:
            f.write("x")
        st = os.stat(os.path.join(vdir, "data", "a", "f0"))
        with open(os.path.join(vdir, "index.json"), "w") as f:
            json.dump({"a/f0": {"size": 1, "mtime_ns": st.st_mtime_ns, "mode": 0o600, "uid": 0, "gid": 0}}, f)
        self.assertEqual(recovery.existing(self.b), {"arx-20261223T000000"})
        idx = recovery._Index(vdir)
        self.assertEqual(idx.get("a/f0")["size"], 1)

    def test_a_name_that_is_not_utf8_round_trips(self):
        name = os.fsdecode(b"x\xff")
        w = recovery._IndexWriter(os.path.join(self.d, recovery.INDEX_DB))
        w.add(name, {"size": 1, "mtime_ns": 2, "mode": 3, "uid": 4, "gid": 5})
        w.close()
        r = recovery._Index(self.d)
        self.addCleanup(r.close)
        self.assertEqual(r.get(name)["gid"], 5)


class WhatIsNotCopiedIsSaid(_Base):
    def test_a_folder_that_cannot_be_read(self):
        if os.geteuid() == 0:
            self.skipTest("root lee cualquier carpeta")
        self.files(2)
        closed = os.path.join(self.root, "cerrada")
        os.makedirs(closed)
        os.chmod(closed, 0)
        self.addCleanup(os.chmod, closed, 0o700)
        name, why = recovery.copy_version(self.b, "arx-20261224T000000", {})
        self.assertTrue(name)
        self.assertIn("1 carpeta(s) sin recorrer", why)

    def test_over_the_budget(self):
        self.files(3)
        with mock.patch.object(recovery, "_disk_budget", lambda *a: 0):
            name, why = recovery.copy_version(self.b, "arx-20261224T000000", {})
        self.assertIsNone(name)


    def test_an_error_in_the_middle_is_said(self):
        self.files(3)

        def full(*a):
            raise sqlite3.OperationalError("database or disk is full")
        with mock.patch.object(recovery._IndexWriter, "add", full):
            name, why = recovery.take(self.b, 1_000_000.0, {})
        self.assertIsNone(name)
        self.assertEqual(why, "la copia no se pudo escribir en el disco (OperationalError)")


class WhatACutCopyLeft(_Base):
    def test_cleaned_before_the_next(self):
        self.files(2)
        os.makedirs(os.path.join(self.base(), "arx-20261223T000000.part", "data", "a"))
        name, why = recovery.copy_version(self.b, "arx-20261224T000000", {})
        self.assertIsNone(why)
        self.assertEqual(sorted(os.listdir(self.base())), [name])

    def test_the_queue_has_no_name_while_it_walks(self):
        self.files(2, sub="a")
        self.files(2, sub="b")
        spool = os.path.join(self.d, "cola")
        it = fswalk.spooled(self.root, spool)
        next(it)
        self.assertFalse(os.path.exists(spool), "si el proceso muere aquí, no queda nada")
        self.assertEqual(len(list(it)), 3)


class ARootThatHoldsTheCopies(_Base):
    def test_does_not_copy_them_whatever_their_name(self):
        """/var compartido, o la carpeta de las copias en la lista de raíces: no se baja por ellas (por dispositivo e
        inodo, no por nombre)."""
        self.files(3)
        b = {"root": self.d, "kind": "copies"}
        for i in range(3):
            name, why = recovery.copy_version(b, f"arx-20261224T0{i}0000", {})
            self.assertIsNone(why)
            idx = recovery._Index(os.path.join(self.out, recovery._rootkey(self.d), name))
            self.addCleanup(idx.close)
            self.assertEqual(idx.db.execute("SELECT COUNT(*) FROM f").fetchone()[0], 3, i)


    def test_also_if_it_is_a_mount_point(self):
        """En un punto de montaje (un disco aparte para las copias), el listado da el inodo de la carpeta tapada: se
        mira con stat."""
        self.files(3)
        real = os.scandir

        class Covered:
            def __init__(self, e):
                self.e = e

            def __getattr__(self, name):
                return getattr(self.e, name)

            def inode(self):
                return self.e.inode() + 12345

        class Listing:
            def __init__(self, d):
                self.it = real(d)

            def __enter__(self):
                return (Covered(e) for e in self.it.__enter__())

            def __exit__(self, *a):
                return self.it.__exit__(*a)
        b = {"root": self.d, "kind": "copies"}
        with mock.patch.object(fswalk.os, "scandir", Listing):
            for i in range(2):
                name, why = recovery.copy_version(b, f"arx-20261224T0{i}0000", {})
                self.assertIsNone(why)
                idx = recovery._Index(os.path.join(self.out, recovery._rootkey(self.d), name))
                self.addCleanup(idx.close)
                self.assertEqual(idx.db.execute("SELECT COUNT(*) FROM f").fetchone()[0], 3, i)


class TheWalkEnds(_Base):
    def test_a_folder_that_does_not_stop_filling(self):
        self.files(10)
        real, seen = fswalk.spooled, []

        def counted(*a, **k):
            for x in real(*a, **k):
                seen.append(1)
                yield x
        with mock.patch.object(recovery, "WALK_MAX", 5), mock.patch.object(recovery.fswalk, "spooled", counted):
            name, why = recovery.copy_version(self.b, "arx-20261224T000000", {})
        self.assertIn("más de 5 ficheros", why)
        self.assertEqual(len(seen), 6, "el recorrido para ahí")
        idx = recovery._Index(os.path.join(self.base(), name))
        self.addCleanup(idx.close)
        self.assertEqual(idx.db.execute("SELECT COUNT(*) FROM f").fetchone()[0], 5)

    def test_a_tree_that_grows_while_it_is_walked(self):
        """Una carpeta nueva por cada una mirada (dentro de la que aún no se ha mirado): sin el tope de la cola no
        terminaría; con él termina, y lo que no cupo se dice."""
        open(os.path.join(self.root, "f"), "w").close()
        os.mkdir(os.path.join(self.root, "s"))
        left, n = [], 0
        for d, _e in fswalk.spooled(self.root, os.path.join(self.d, "cola"), unreadable=left, max_bytes=64 << 10):
            n += 1
            self.assertLess(n, 10_000, "no termina")
            os.mkdir(os.path.join(d, "s", "s"))
            open(os.path.join(d, "s", "f"), "w").close()
        self.assertGreater(n, 50)
        self.assertEqual([e.errno for _d, e in left], [errno.EFBIG])


class TheRemovalIsBounded(unittest.TestCase):
    def tree(self, n):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cur = d
        while len(cur) < 600:
            cur = os.path.join(cur, "h" * 50)
        for i in range(n):
            os.makedirs(os.path.join(cur, f"c{i}"))
            open(os.path.join(cur, f"c{i}", "f"), "w").close()
        return d

    def peak(self, n):
        d = self.tree(n)
        tracemalloc.start()
        self.assertTrue(fswalk.rmtree(d))
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertFalse(os.path.exists(d))
        return peak

    def test_the_same_peak_for_more_folders(self):
        small = self.peak(1000)
        big = self.peak(4000)
        self.assertLess(big, small * 1.5 + 50_000, (small, big))

    def test_what_cannot_be_removed_stays_and_it_ends(self):
        if os.geteuid() == 0:
            self.skipTest("root quita de cualquier carpeta")
        d = self.tree(3)
        shut = os.path.join(d, "cerrada")
        os.makedirs(os.path.join(shut, "dentro"))
        open(os.path.join(shut, "f"), "w").close()
        os.chmod(shut, 0o500)
        self.addCleanup(os.chmod, shut, 0o700)
        away = self.tree(1)
        os.symlink(away, os.path.join(d, "enlace"))
        got = []
        t = threading.Thread(target=lambda: got.append(fswalk.rmtree(d)), daemon=True)
        t.start()
        t.join(60)
        self.assertFalse(t.is_alive(), "no termina")
        self.assertEqual(got, [False])
        self.assertEqual(sorted(os.listdir(d)), ["cerrada"])
        self.assertTrue(os.path.exists(os.path.join(shut, "f")))
        self.assertTrue(os.listdir(away), "el enlace se quita, no se sigue")


class ListingWhileRemoving(unittest.TestCase):
    """Un sistema de ficheros que se salta entradas cuando se quita algo de la carpeta que se está listando."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.listed = 0

    def tree(self, name, folders=4, files=30):
        top = os.path.join(self.d, name)
        for i in range(folders):
            os.makedirs(os.path.join(top, f"c{i}", "dentro"))
            for j in range(files):
                open(os.path.join(top, f"c{i}", f"f{j}"), "w").close()
        return top

    @contextlib.contextmanager
    def skipping(self, rnd):
        real, me = os.scandir, self

        class Listing:
            def __init__(self, d):
                me.listed += 1
                self.d = d
                with real(d) as it:
                    self.names = list(it)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def __iter__(self):
                full = len(self.names)
                for e in self.names:
                    if len(os.listdir(self.d)) < full and rnd.random() < 0.5:
                        continue           # ya se quitó algo de esta carpeta: esta entrada no sale
                    yield e
        with mock.patch.object(fswalk.os, "scandir", Listing):
            yield

    def test_nothing_is_left_behind(self):
        for seed in range(200):
            top = self.tree(f"t{seed}", folders=2, files=12)
            with self.skipping(random.Random(seed)):
                gone = fswalk.rmtree(top)
            self.assertEqual((gone, os.path.exists(top)), (True, False), seed)

    def test_the_real_file_system_many_times(self):
        for i in range(60):
            top = self.tree(f"r{i}", folders=3, files=60)
            self.assertTrue(fswalk.rmtree(top), i)
            self.assertFalse(os.path.exists(top))

    def test_only_what_cannot_be_removed_stays(self):
        top = self.tree("t")
        keep = os.path.join(top, "c1", "f7")

        def unlink(p):
            if p == keep:
                raise PermissionError(p)
            os.unlink(p)
        with self.skipping(random.Random(1)):
            self.assertFalse(fswalk.rmtree(top, unlink=unlink))
        self.assertEqual([os.path.join(r, f) for r, _d, fs in os.walk(top) for f in fs], [keep])
        self.assertEqual(os.listdir(top), ["c1"])
        self.assertLess(self.listed, 60)       # lo que no se deja quitar no se intenta sin fin

    def test_a_folder_that_never_empties_ends(self):
        top = self.tree("t", folders=1, files=1)
        n = [0]

        def unlink(p):
            os.unlink(p)
            n[0] += 1
            open(os.path.join(os.path.dirname(p), f"otro{n[0]}"), "w").close()
        with mock.patch.object(fswalk, "RM_PASSES", 20), self.skipping(random.Random(1)):
            self.assertFalse(fswalk.rmtree(top, unlink=unlink))
        self.assertLess(self.listed, 60)

    def test_one_listing_when_nothing_was_skipped(self):
        top = self.tree("t", folders=0)
        os.makedirs(top)
        for j in range(30):
            open(os.path.join(top, f"f{j}"), "w").close()
        real = os.scandir
        with mock.patch.object(fswalk.os, "scandir", side_effect=real) as listed:
            self.assertTrue(fswalk.rmtree(top))
        self.assertEqual(listed.call_count, 1)


class TheBudget(_Base):
    def test_the_index_counts_in_the_budget(self):
        self.files(3)
        with mock.patch.object(recovery, "_disk_budget", lambda *a: 3):   # los datos caben; con su índice, no
            name, why = recovery.copy_version(self.b, "arx-20261224T000000", {})
        self.assertIsNone(name)
        self.assertIn("nada cabe", why)

    def test_the_index_of_what_is_linked_counts_too(self):
        self.files(1)
        recovery.copy_version(self.b, "arx-20261224T000000", {})
        used = recovery._store_bytes(pathlib.Path(self.base()))
        with open(os.path.join(self.root, "a", "nuevo"), "w") as f:
            f.write("x")
        walk = recovery.fswalk.spooled      # el orden de una carpeta es el de su sistema de ficheros: aquí, por nombre
        in_order = mock.patch.object(recovery.fswalk, "spooled",
                                     lambda *a, **k: iter(sorted(walk(*a, **k), key=lambda x: x[1].path)))
        # lo nuevo cabe justo, sin la fila de lo enlazado (a/f0) en el índice; con ella, no
        with in_order, mock.patch.object(recovery, "_disk_budget", lambda *a: used + 1 + len("a/nuevo")):
            name, why = recovery.copy_version(self.b, "arx-20261224T010000", {})
        self.assertIn("1 fichero(s) fuera", why)

    def test_a_version_that_could_be_made_can_be_counted(self):
        """Las rutas de una versión son más largas que las de su origen: al contarla, el doble de cola."""
        got = []

        def spooled(top, spool, unreadable=None, max_bytes=fswalk.SPOOL_MAX, **k):
            got.append(max_bytes)
            return iter(())
        self.files(1)
        recovery.copy_version(self.b, "arx-20261224T000000", {})
        with mock.patch.object(recovery.fswalk, "spooled", spooled):
            recovery._store_bytes(pathlib.Path(self.base()))
        self.assertEqual(got, [2 * fswalk.SPOOL_MAX])

    def test_what_the_copies_take_up_cannot_be_counted(self):
        def cut(top, spool, unreadable=None, **k):
            unreadable.append((top, OSError(errno.EFBIG, "walk queue full")))
            return iter(())
        self.files(1)
        recovery.copy_version(self.b, "arx-20261224T000000", {})
        os.unlink(recovery._store_note(self.base()))      # sin lo que se apuntó al hacerla
        with mock.patch.object(recovery.fswalk, "spooled", cut):
            self.assertIsNone(recovery._store_bytes(pathlib.Path(self.base())))
            name, why = recovery.copy_version(self.b, "arx-20261224T010000", {})
        self.assertIsNone(name)
        self.assertIn("lo que ya ocupan las copias no se pudo contar", why)


class WhatTheCopiesTakeUp(_Base):
    def test_shared_files_count_once(self):
        self.files(4)
        recovery.copy_version(self.b, "arx-20261224T000000", {})
        recovery.copy_version(self.b, "arx-20261224T010000", {})
        seen, want = set(), 0
        for dp, _ds, fs in os.walk(self.base()):
            for f in fs:
                st = os.lstat(os.path.join(dp, f))
                if (st.st_dev, st.st_ino) not in seen:
                    seen.add((st.st_dev, st.st_ino))
                    want += st.st_size
        self.assertEqual(recovery._store_bytes(pathlib.Path(self.base())), want)
        for d in (self.base(), self.out):
            self.assertEqual([n for n in os.listdir(d) if n.startswith(".walk")], [], "el fichero de la cola, borrado")


class TheTryIsNotedBeforeStarting(_Base):
    def test_a_guardian_that_dies_in_the_middle(self):
        state = os.path.join(self.d, "estado")
        os.makedirs(state)

        def boom(*a, **k):
            raise SystemExit("el guardián muere a mitad")
        with mock.patch.object(config, "state_dir", lambda: pathlib.Path(state)), \
                mock.patch.object(recovery, "backend_for", lambda root, cfg=None, table=None, which=None: dict(self.b)), \
                mock.patch.object(recovery, "_root_dir", lambda p: True), \
                mock.patch.object(recovery, "take", boom):
            with self.assertRaises(SystemExit):
                recovery.tick([self.root], {}, now=1_000_000.0)
            self.assertEqual(recovery._load()["roots"][self.root]["last_try"], 1_000_000.0)


class TheSpooledWalk(unittest.TestCase):
    def test_wide_deep_skipped_and_cleaned(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cur = d
        for _ in range(60):
            cur = os.path.join(cur, "h")
        os.makedirs(cur)
        open(os.path.join(cur, "fondo"), "w").close()
        for i in range(50):
            open(os.path.join(d, f"a{i}"), "w").close()
        os.makedirs(os.path.join(d, "fuera"))
        open(os.path.join(d, "fuera", "no"), "w").close()
        spool = os.path.join(d, "..", os.path.basename(d) + ".cola")
        got = [e.name for _d, e in fswalk.spooled(d, spool, skip=("fuera",))]
        self.assertEqual(sorted(got), sorted([f"a{i}" for i in range(50)] + ["fondo"]))
        self.assertFalse(os.path.exists(spool))


if __name__ == "__main__":
    unittest.main()

"""0.1.3 · el sitio de las copias de recovery es uno para todas las raíces.

La mitad se reparte por igual y la otra es de quien la necesite; los repositorios de otros programas de copias van al final
y solo en la mitad del sitio; las copias de Arx que lleve dentro una copia del servidor no se vuelven a copiar; y las
versiones que ya nadie rota se quitan.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import pathlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import recovery  # noqa: E402

KIB = 1024
NOW = 1_798_000_000.0
DAY = 86400


class _Base(unittest.TestCase):
    budget = 400 * KIB

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.out = pathlib.Path(self.d, "copias")
        self.out.mkdir()
        self.state = {"roots": {}}
        for name, how in (("_copies_root", lambda: self.out), ("_disk_budget", lambda *a: self.budget),
                          ("_ceiling", lambda *a: self.budget), ("_load", lambda: self.state), ("_save", lambda d: None),
                          ("_backend_cached", lambda root, *a: {"root": root, "kind": "copies"})):
            p = mock.patch.object(recovery, name, how)
            p.start()
            self.addCleanup(p.stop)

    def root(self, name):
        p = os.path.join(self.d, name)
        os.makedirs(p, exist_ok=True)
        return p

    def put(self, root, rel, kib=1, data=None):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(os.urandom(int(kib * KIB)) if data is None else data)
        return p

    def store(self, root):
        return self.out / recovery._rootkey(root)

    def copied(self, root):
        """Lo que hay en la última versión de esa raíz."""
        base = self.store(root)
        top = base / recovery._names(base)[-1] / "data"
        return sorted(str(p.relative_to(top)) for p in top.rglob("*") if p.is_file())

    def held(self, root):
        return recovery._store_bytes(self.store(root))


class OneBudgetForAll(_Base):
    def test_the_first_leaves_room_for_the_rest(self):
        big, small = self.root("grande"), self.root("chica")
        for i in range(60):
            self.put(big, f"f{i:02}", 10)
        for i in range(5):
            self.put(small, f"g{i}", 10)
        recovery.tick([big, small], {}, NOW)
        self.assertEqual(len(self.copied(small)), 5)
        self.assertGreater(len(self.copied(big)), 20)                # su parte y la mitad de todos
        self.assertLessEqual(self.held(big) + self.held(small), self.budget)

    def test_all_of_them_full_stay_within_it(self):
        roots = [self.root(n) for n in "abcd"]
        for r in roots:
            for i in range(60):
                self.put(r, f"f{i:02}", 10)
        recovery.tick(roots, {}, NOW)
        self.assertLessEqual(sum(self.held(r) for r in roots), self.budget + len(roots) * 32 * KIB)   # y las tablas vacías
        for r in roots:
            self.assertGreaterEqual(len(self.copied(r)), 3)          # la mitad entre cuatro: 50 KiB, con su índice

    def test_alone_has_it_all(self):
        r = self.root("sola")
        self.assertEqual(recovery._limit({"root": r}, {}), self.budget)


class RepositoriesGoLast(_Base):
    def repos(self, r):
        self.put(r, "0/borg/README")
        self.put(r, "0/borg/config", data=b"[repository]\nversion = 1\n")
        self.put(r, "0/borg/data/0/1", 30)
        for n in ("index", "keys", "snapshots", "data"):
            self.put(r, f"0/restic/{n}/aa", 30)
        self.put(r, "0/restic/config", 0.1)
        self.put(r, "0/rs/daily.0/local/home/x", 30)
        self.put(r, "0/kopia/kopia.repository.f", 0.1)
        self.put(r, "0/kopia/p/ab", 30)

    def test_the_data_first(self):
        r = self.root("srv")
        self.repos(r)
        self.put(r, "z/hondo/mas/hoja.odt")
        order = [(rel, late) for _p, rel, _st, late in recovery._files(r, recovery._Count())]
        late = sorted(rel for rel, x in order if x)
        self.assertEqual(late, ["0/borg/data/0/1", "0/kopia/p/ab", "0/restic/data/aa", "0/restic/index/aa",
                                "0/restic/keys/aa", "0/restic/snapshots/aa", "0/rs/daily.0/local/home/x"])
        self.assertEqual([x for _rel, x in order], sorted(x for _rel, x in order))      # todos al final
        self.assertIn(("z/hondo/mas/hoja.odt", False), order)

    def test_they_use_half_of_the_room_and_the_data_all_of_it(self):
        r = self.root("srv")
        self.put(r, "borg/config", data=b"[repository]\n")
        for i in range(60):
            self.put(r, f"borg/data/{i:02}", 10)
        self.put(r, "doc", 10)
        name, why = recovery.copy_version({"root": r}, recovery.PREFIX + recovery._stamp(NOW))
        self.assertIsNotNone(why)
        self.assertLessEqual(self.held(r), self.budget // 2 + 40 * KIB)       # y las tablas vacías del índice
        for i in range(10):
            self.put(r, f"nuevo{i}", 10)
        recovery.copy_version({"root": r}, recovery.PREFIX + recovery._stamp(NOW + 3600))
        self.assertTrue({f"nuevo{i}" for i in range(10)} <= set(self.copied(r)))

    def test_attributes_that_were_left_out_are_read_again(self):
        r = self.root("srv")
        self.put(r, "doc")
        got, read = {"user.a": None, "user.b": b"1"}, []
        with mock.patch.object(recovery, "RACY_S", -1.0), \
                mock.patch.object(recovery.filecopy, "read", lambda fd: read.append(fd) or dict(got)):
            for i, (value, reads) in enumerate(((None, 1), (b"2", 2), (b"3", 2))):      # entero, ya no se vuelve a leer
                got["user.a"] = value
                name, _why = recovery.copy_version({"root": r}, recovery.PREFIX + recovery._stamp(NOW + i * 3600))
                index = recovery._Index(self.store(r) / name)
                self.addCleanup(index.close)
                self.assertEqual(recovery.filecopy.unpacked(index.get("doc")["attrs"]),
                                 {"user.a": b"2" if i == 2 else value, "user.b": b"1"})
                self.assertEqual(len(read), reads)

    def test_what_did_not_fit_does_not_repeat_the_version(self):
        r = self.root("srv")
        self.put(r, "borg/config", data=b"[repository]\n")
        for i in range(60):
            self.put(r, f"borg/data/{i:02}", 10)
        for base, _dirs, names in os.walk(r):
            for n in names:
                os.utime(os.path.join(base, n), (NOW - DAY, NOW - DAY))
        name = recovery.PREFIX + recovery._stamp(NOW)
        with mock.patch.object(recovery, "_settled", lambda *a: True):
            recovery.copy_version({"root": r}, name)
            self.assertTrue(recovery.still_same({"root": r}, name))
            self.budget *= 4
            self.assertFalse(recovery.still_same({"root": r}, name))          # ahora cabría

    def test_a_config_that_is_something_else(self):
        r = self.root("srv")
        self.put(r, "app/config", data=b"[core]\n")
        self.put(r, "app/data/x")
        self.put(r, "git/config", data=b"[repository]\n")                      # sin data/
        self.put(r, "git/objects/x")
        self.assertFalse([rel for _p, rel, _st, late in recovery._files(r, recovery._Count()) if late])

    def test_the_folder_itself_is_the_repository(self):
        r = self.root("borg")
        self.put(r, "config", data=b"[repository]\n")
        self.put(r, "data/0/1")
        self.assertEqual({late for *_x, late in recovery._files(r, recovery._Count())}, {False})


class CopiesInsideACopy(_Base):
    def test_are_not_copied_again(self):
        r = self.root("srv")
        self.put(r, "espejo/var/lib/arx/recovery/0123456789ab/arx-20261224T114009/data/x", 10)
        self.put(r, "rs/alpha.1/local/var/lib/arx/recovery/0123456789ab/arx-20261224T114009/data/x", 10)
        self.put(r, "rs/alpha.1/local/var/lib/arx/actions.jsonl")
        self.put(r, "obra/recovery/plano")
        recovery.tick([r], {}, NOW)
        self.assertEqual(self.copied(r), ["obra/recovery/plano", "rs/alpha.1/local/var/lib/arx/actions.jsonl"])


class VersionsNobodyRotates(_Base):
    def version(self, root, at, data="x"):
        self.put(root, "f", 10)
        name = recovery.PREFIX + recovery._stamp(at)
        recovery.copy_version({"root": root}, name)
        return name

    def test_of_a_folder_no_longer_watched(self):
        gone, r = self.root("ida"), self.root("srv")
        old, new = self.version(gone, NOW - 9 * DAY), self.version(gone, NOW - 2 * DAY)
        self.put(r, "f")
        recovery.tick([r], {}, NOW)
        self.assertEqual(recovery._names(self.store(gone)), [new])
        self.assertNotIn(old, os.listdir(self.store(gone)))

    def test_the_named_ones_stay(self):
        r = self.root("srv")
        name = self.version(r, NOW - 9 * DAY)
        recovery._forgotten({recovery._rootkey(r): {name}}, NOW)
        self.assertEqual(recovery._names(self.store(r)), [name])
        recovery._forgotten({}, NOW)
        self.assertEqual(recovery._names(self.store(r)), [])

    def test_a_budget_that_went_down(self):
        r = self.root("srv")
        with mock.patch.object(recovery, "_disk_budget", lambda *a: 1 << 30):
            at = [NOW - n * DAY for n in (5, 4, 3, 2, 0.5, 0.1)]
            vs = [{"name": self.version(r, t), "at": t} for t in at]
        used = self.held(r)
        self.budget = int(used / 1.1)
        recovery._slim({"root": r, "kind": "copies"}, vs, 1, {}, NOW)
        self.assertEqual(len(vs), 6)                                  # un poco por encima: se espera a que roten
        self.budget = used // 2
        recovery._slim({"root": r, "kind": "copies"}, vs, 1, {}, NOW)
        self.assertEqual([v["at"] for v in vs], at[3:])
        self.budget = 1
        recovery._slim({"root": r, "kind": "copies"}, vs, 1, {}, NOW)
        self.assertEqual([v["at"] for v in vs], at[4:])               # las del último día se quedan


if __name__ == "__main__":
    unittest.main()

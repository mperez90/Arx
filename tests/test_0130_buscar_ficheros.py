"""0.1.3 · fsworker.glob dice si quedó algo por contar, glob_all lo busca carpeta a carpeta, y qué hace con eso quien
decide por esa lista. También la llave del filtro de secretos, que tiene su propio fichero.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, statefile  # noqa: E402
from arx.modules import admins, fsworker, secretbloom  # noqa: E402


class Tree(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        for d in range(4):
            os.makedirs(os.path.join(self.root, f"d{d}"))
            for i in range(5):
                with open(os.path.join(self.root, f"d{d}", f"f{i}.conf"), "w"):
                    pass

    def test_it_says_when_there_were_more(self):
        one = os.path.join(self.root, "d0", "*.conf")
        for limit, n, cut in ((5, 5, False), (4, 4, True), (256, 5, False)):
            hits = fsworker.glob(one, limit)
            self.assertEqual((len(hits), hits.cut, fsworker.was_cut(hits)), (n, cut, cut), limit)
        self.assertTrue(fsworker.was_cut(None))
        self.assertFalse(fsworker.was_cut([]))

    def test_folder_by_folder(self):
        pat = os.path.join(self.root, "*", "*.conf")
        self.assertTrue(fsworker.glob(pat, 6).cut)
        hits = fsworker.glob_all(pat, most=100, limit=6)
        self.assertEqual((len(set(hits)), hits.cut), (20, False))
        hits = fsworker.glob_all(pat, most=12, limit=6)
        self.assertTrue(len(hits) >= 12 and hits.cut)
        self.assertIsNone(fsworker.glob_all(pat, until=time.monotonic() - 1))

    def test_one_name_in_each_folder_is_one_search(self):
        pat, asked, real = os.path.join(self.root, "*", "f0.conf"), [], fsworker.glob
        with mock.patch.object(fsworker, "glob", lambda *a: asked.append(a) or real(*a)):
            hits = fsworker.glob_all(pat, most=100, limit=2)
        self.assertEqual((len(hits), hits.cut, len(asked)), (4, False, 2))

    def test_a_folder_whose_name_has_a_wildcard(self):
        odd = os.path.join(self.root, "d[0]*")
        os.makedirs(odd)
        for i in range(3):
            with open(os.path.join(odd, f"g{i}.conf"), "w"):
                pass
        hits = fsworker.glob_all(os.path.join(self.root, "*", "g*.conf"), most=100, limit=2)
        self.assertEqual((len(hits), hits.cut), (3, False))

    def test_nobody_answers(self):
        calls = []

        def glob(pat, limit=256):
            calls.append(pat)
            if pat.count("*") > 1:
                out = fsworker.Hits(["/srv/a/x"])
                out.cut = True
                return out
            return fsworker.Hits([f"/srv/{i}" for i in range(500)]) if pat == "/srv/*" else None
        with mock.patch.object(fsworker, "glob", glob):
            self.assertTrue(fsworker.glob_all("/srv/*/*.env").cut)
        self.assertLess(len(calls), 20)


class WhoDecides(unittest.TestCase):
    def ask(self, cut, cmd):
        hits = fsworker.Hits(["/opt/tienda/bin/estado"])
        hits.cut = cut
        with mock.patch.object(fsworker, "glob", return_value=hits), mock.patch.object(admins._doubt, "v", False, create=True), \
                mock.patch.object(admins, "_others_can_write", return_value=False):
            return admins.grant_is_root(cmd), admins._doubt.v

    def test_more_commands_than_the_ones_looked_at(self):
        for cmd in ("/opt/tienda/bin/estado*", "sudoedit /opt/tienda/*"):
            self.assertEqual(self.ask(False, cmd), (False, False), cmd)
            self.assertEqual(self.ask(True, cmd), (False, True), cmd)


class TheKeyOfTheFilter(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.path = config.state_dir() / secretbloom.KEY_FILE

    def test_its_own_file(self):
        self.assertIsNone(secretbloom._key())
        self.assertFalse(self.path.exists(), "mirar no la crea")
        key = secretbloom._key(create=True)
        self.assertEqual(self.path.read_bytes(), key)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(secretbloom._key(create=True), key)
        self.assertIsNotNone(statefile.lookup(secretbloom.KEY_FILE))

    def test_half_written_is_made_again(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(b"corta")
        self.assertIsNone(secretbloom._key())
        self.assertEqual(len(secretbloom._key(create=True)), secretbloom.KEY_LEN)

    def test_without_its_key_the_filter_is_made_again(self):
        with mock.patch.object(secretbloom, "harvest", lambda root="": ({"Caballo9bateria"}, {})), \
                mock.patch.object(secretbloom, "_tried", [0.0]):
            secretbloom.update()
            self.assertFalse(secretbloom.due())
            os.unlink(self.path)
            self.assertTrue(secretbloom.due())
            secretbloom._key(create=True)            # otra llave, y el corte antes de hacer su filtro
            self.assertIsNone(secretbloom.load())
            self.assertTrue(secretbloom.due())
            secretbloom.update()
            self.assertFalse(secretbloom.due())
            self.assertIn("Caballo9bateria", secretbloom.load())

    def test_an_unfinished_pass_starts_again_when_it_is_full(self):
        key = bytes(range(32))
        before = secretbloom.Bloom(key)
        before.add("Caballo9bateria")
        with mock.patch.object(secretbloom, "harvest", lambda root="": ({"Grapa8correcta", "Caballo9bateria"}, {"partial": True})):
            bloom, _ = secretbloom.build(key=key, before=before)
            self.assertEqual(bloom.count, 2, "lo que ya estaba no se cuenta otra vez")
            before.count = secretbloom.MAX_VALUES
            bloom, _ = secretbloom.build(key=key, before=before)
            self.assertEqual(bloom.count, 2)


if __name__ == "__main__":
    unittest.main()

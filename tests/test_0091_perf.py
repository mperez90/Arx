"""0.0.9.1: lo que `arx profile` señaló en u24 y d13 (piloto E): resolver el directorio de estado en cada uso."""
import os

os.environ["ARX_LANG"] = "es"

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402


class StateDirCacheTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.env = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self.env)))
        config._dirs.clear()
        self.addCleanup(config._dirs.clear)

    def test_resolved_once_while_the_directory_exists(self):
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        first = config.state_dir()
        with mock.patch.object(config, "_first_writable", side_effect=AssertionError("resuelto otra vez")), \
                mock.patch.object(Path, "home", side_effect=AssertionError("Path.home en cada uso")):
            for _ in range(100):
                self.assertEqual(config.state_dir(), first)

    def test_a_new_variable_or_a_removed_directory_is_resolved_again(self):
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "a")
        a = config.state_dir()
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "b")
        self.assertNotEqual(config.state_dir(), a)
        shutil.rmtree(os.path.join(self.d, "b"))
        self.assertTrue(config.state_dir().is_dir())  # se vuelve a crear, privado
        self.assertEqual(os.stat(config.state_dir()).st_mode & 0o777, 0o700)

    def test_home_is_only_asked_when_the_system_directory_cannot_be_used(self):
        os.environ.pop("ARX_STATE_DIR", None)
        calls = []

        def first_writable(cands, private):
            if str(cands[0]) == "/var/lib/arx":
                return Path(self.d)  # el del sistema sirve
            calls.append(cands)
            return cands[0]
        with mock.patch.object(config, "_first_writable", first_writable), \
                mock.patch.object(Path, "home", side_effect=AssertionError("no hacía falta")):
            self.assertEqual(config.state_dir(), Path(self.d))
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()

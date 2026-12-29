"""Arx 0.1.3: rmdir never removes a directory with something inside, and package managers and clean-up scripts try it with
every directory of the package. The kernel asks before looking inside, so the gate reads the attempt afterwards: with
something inside it is counted; an empty or missing one, or any other place, is said as before.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import bpflsm, selfprotect, treeops  # noqa: E402


class _Set:
    def __init__(self):
        self.tries = []

    def anchors(self):
        return {}

    def attempts(self):
        out, self.tries = self.tries, []
        return out


class ADirectoryWithSomethingInside(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.etc, self.var, self.lib, self.units = (self.root / n for n in ("etc", "var", "lib", "units"))
        for d in (self.etc, self.var, self.lib, self.units):
            d.mkdir()
        for p in (mock.patch.object(config, "standing_config_dir", lambda: self.etc),
                  mock.patch.object(config, "standing_state_dir", lambda: self.var),
                  mock.patch.object(treeops, "PKG_DIR", str(self.lib)),
                  mock.patch.object(treeops, "UNIT_DIRS", (str(self.units), str(self.root / "missing"))),
                  mock.patch.object(selfprotect, "_tries_full", lambda s: []),
                  mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/bin/rmdir")):
            p.start()
            self.addCleanup(p.stop)
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.sec, self.k.sg, self.k.mg, self.k.kc = _Set(), None, None, None
        self.k.events, self.k.lock = [], threading.Lock()

    def tried(self, ino, sig=bpflsm.TREE_DIR_MARK, n=2):
        self.k.sec.tries = [{"sender": 4194304 + 7, "sig": sig, "n": n, "target": ino, "uid": 0, "comm": "rmdir"}]
        return [e for e in self.k.poll() if e.get("action") == "self_denied"]

    def quiet(self):
        return int(getattr(self.k, "full_dirs_quiet", 0) or 0)

    def full(self, *parts):
        d = self.root.joinpath(*parts)
        d.mkdir(exist_ok=True)
        (d / "x").write_text("1")
        return d.stat().st_ino

    def test_the_roots_their_folders_and_the_dropins_are_counted(self):
        for parts in (("etc",), ("var",), ("lib",), ("etc", "rules"), ("var", "vault"), ("units", "arx.service.d"),
                      ("units", "arx-gate.service.d")):
            with self.subTest(parts=parts):
                before = self.quiet()
                self.assertEqual(self.tried(self.full(*parts)), [])
                self.assertEqual(self.quiet(), before + 2)

    def test_an_empty_one_is_said(self):
        d = self.etc / "rules"
        d.mkdir()
        for ino in (d.stat().st_ino, self.lib.stat().st_ino):
            said = self.tried(ino)
            self.assertEqual([e["sig"] for e in said], [bpflsm.TREE_MARK])      # con el texto de siempre
        self.assertEqual(self.quiet(), 0)

    def test_one_that_is_gone_or_is_elsewhere_is_said(self):
        for ino in (1 << 40, 0, None, self.full("units", "other.service.d"), self.full("aside")):
            with self.subTest(ino=ino):
                self.assertEqual(len(self.tried(ino)), 1)
        self.assertEqual(self.quiet(), 0)

    def test_removing_a_file_is_said_whatever_it_names(self):
        self.assertEqual(len(self.tried(self.full("etc", "rules"), sig=bpflsm.TREE_MARK)), 1)
        self.assertEqual(self.quiet(), 0)

    def test_a_link_to_a_full_directory_does_not_count_as_one(self):
        aside = self.full("aside")
        (self.etc / "link").symlink_to(self.root / "aside")
        self.assertEqual(len(self.tried(aside)), 1)


if __name__ == "__main__":
    unittest.main()

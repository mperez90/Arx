"""Basic pieces: the package scripts' build, what the baseline and the event watch cover, the names of the package managers,
the folders of Arx's drop-ins and what the test runner closes between modules."""
import ast
import glob
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.TemporaryDirectory()
os.environ["ARX_CONFIG_DIR"] = _TMP.name
os.environ["ARX_STATE_DIR"] = _TMP.name
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx.modules import (events, exeid, integrity, pkgtx, procnames, procring, provenance, ransomware,  # noqa: E402
                         safepath)


def tearDownModule():
    _TMP.cleanup()


class TheBuildScripts(unittest.TestCase):
    def test_no_open_heredoc_runs_anything(self):
        """In a heredoc without quotes the shell runs what goes between backticks, also in a comment."""
        for path in sorted(glob.glob(os.path.join(ROOT, "packaging", "*.sh"))):
            end = None
            with open(path, encoding="utf-8", newline="\n") as f:
                for n, line in enumerate(f, 1):
                    if end is None:
                        word = line.rpartition("<<")[2].split()[:1] if "<<" in line and "<<<" not in line else []
                        if word and word[0].isidentifier():
                            end = word[0]
                    elif line.rstrip("\n") == end:
                        end = None
                    else:
                        self.assertNotIn("`", line.replace("\\`", ""), f"{os.path.basename(path)}:{n}")


if __name__ == "__main__":
    unittest.main()

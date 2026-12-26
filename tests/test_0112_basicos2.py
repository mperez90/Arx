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


class Dnf5(unittest.TestCase):
    def test_its_actions_are_in_the_baseline_and_watched(self):
        there = {"/etc/dnf/libdnf5-plugins/*.conf": ["/etc/dnf/libdnf5-plugins/actions.conf"],
                 "/etc/dnf/libdnf5-plugins/actions.d/*": ["/etc/dnf/libdnf5-plugins/actions.d/x.actions"]}
        with mock.patch.object(integrity.glob, "glob", lambda p, **k: there.get(p, [])):
            got = integrity.groups()["dnf_plugins"]
        self.assertEqual(got, [p for v in there.values() for p in v])
        for d in ("/etc/dnf/libdnf5-plugins", "/etc/dnf/libdnf5-plugins/actions.d"):
            self.assertIn(d, events._WHOLE)


class TheManagersNames(unittest.TestCase):
    # las que ya había, cada una con su uso: la lista solo encoge
    OWN = {"procnames.py": 1, "kguard.py": 1, "selfprotect.py": 1, "kdumpid.py": 1, "kshield.py": 1, "response/policy.py": 2}

    def test_one_list(self):
        self.assertEqual(pkgtx.MANAGER_COMMS, procnames.RPM_FRONTENDS)
        self.assertEqual(set(procring._RPM_PARENT_COMMS), {*procnames.RPM_FRONTENDS, "rpm"})

    def test_no_new_lists(self):
        top, found = os.path.join(ROOT, "src", "arx", "modules"), {}
        for path in glob.glob(os.path.join(top, "**", "*.py"), recursive=True):
            with open(path, encoding="utf-8", newline="\n") as f:
                src = f.read()
            if '"dnf' not in src:
                continue
            n = sum(1 for x in ast.walk(ast.parse(src)) if isinstance(x, (ast.Tuple, ast.List, ast.Set)) and len(
                {e.value for e in x.elts if isinstance(e, ast.Constant)} & {*procnames.RPM_FRONTENDS, "rpm"}) >= 3)
            if n:
                found[os.path.relpath(path, top)] = n
        self.assertEqual(found, self.OWN)


class TheDropinFolders(unittest.TestCase):
    def test_same_mode_whoever_asks(self):
        with tempfile.TemporaryDirectory() as d:
            new, old = os.path.join(d, "arx.service.d"), os.path.join(d, "arx-gate.service.d")
            os.mkdir(old, 0o700)
            umask = os.umask(0o077)
            try:
                for p in (new, old):
                    safepath.unit_folder(p)
            finally:
                os.umask(umask)
            self.assertEqual([stat.S_IMODE(os.stat(p).st_mode) for p in (new, old)], [0o755, 0o755])
            os.symlink(new, os.path.join(d, "x.d"))
            with self.assertRaises(OSError):
                safepath.unit_folder(os.path.join(d, "x.d"))


class TheRunner(unittest.TestCase):
    def test_what_arx_keeps_open_is_closed_with_its_module(self):
        code = ("import importlib.util, os, sys, tempfile\n"
                "s = importlib.util.spec_from_file_location('rt', 'scripts/run_tests.py')\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "sys.path.insert(0, 'src')\n"
                "from arx.modules import fsworker, gate\n"
                "with tempfile.TemporaryDirectory() as d:\n"
                "    m._count_fds('uno')\n"
                "    [gate._write_events([{'a': 1}], os.path.join(d, str(n))) for n in range(5)]\n"
                "    fsworker.call({'op': 'stat', 'path': d})\n"
                "    had = len(gate._event_fds), len(fsworker._idle)\n"
                "    m._count_fds(None)\n"
                "print(had, len(gate._event_fds), len(fsworker._idle), m._FDS)\n")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120,
                           env={**os.environ, "ARX_FSWORKER": "1"})
        self.assertEqual(r.stdout.strip(), "(5, 1) 0 0 {}", r.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()

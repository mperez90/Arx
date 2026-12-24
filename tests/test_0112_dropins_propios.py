"""Arx 0.1.2: the self-protection drop-ins (RefuseManualStop=yes) that Arx itself puts back, after an upgrade or when a
window closes, are Arx's own pieces with their exact text, not a new systemd unit or drop-in; with any other text they
are a change like any other.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprotect, service  # noqa: E402


class TheSelfProtectionDropinsAreArxs(unittest.TestCase):
    """Judged by what they say (service.own_dropin_text, which guard._own_artifacts uses through own_dropins_scan)."""

    def test_each_one_is_arxs_with_its_exact_text(self):
        for path, text in selfprotect.dropins().items():
            self.assertIs(service.own_dropin_text(path, text), True, path)

    def test_with_anything_else_inside_it_is_not(self):
        for path, text in selfprotect.dropins().items():
            self.assertIs(service.own_dropin_text(path, text + "ExecStartPre=/tmp/x\n"), False, path)

    def test_the_gates_one_too(self):
        self.assertIn(selfprotect.DROPIN_GATE, selfprotect.dropins())


if __name__ == "__main__":
    unittest.main()

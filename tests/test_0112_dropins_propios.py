"""Arx 0.1.2: the self-protection drop-ins (RefuseManualStop=yes) that Arx itself puts back, after an upgrade or when a
window closes, are Arx's own pieces with their exact text, not a new systemd unit or drop-in; with any other text they
are a change like any other.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import guard, selfprotect  # noqa: E402


class TheSelfProtectionDropinsAreArxs(unittest.TestCase):
    def test_each_one_is_expected_with_its_exact_text(self):
        own, _skip = guard._own_artifacts()
        for path, text in selfprotect.dropins().items():
            self.assertEqual(own.get(path), hashlib.sha256(text.encode()).hexdigest(), path)

    def test_the_gates_one_too(self):
        self.assertIn(selfprotect.DROPIN_GATE, guard._own_artifacts()[0])


if __name__ == "__main__":
    unittest.main()

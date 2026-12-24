"""0.1.2 · puertas: containing an intrusion asks doors from where the intruder came (its addresses go to sshd)."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import pwd  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import doors, intrusion, response  # noqa: E402


class FromWhereTheIntruderCame(unittest.TestCase):
    def test_its_addresses_go_to_doors(self):
        entry = pwd.struct_passwd(("dt", "x", 1001, 1001, "", "/home/dt", "/bin/bash"))
        with mock.patch.object(pwd, "getpwnam", return_value=entry), \
                mock.patch.object(response, "_login_shell", return_value=True), \
                mock.patch.object(doors, "can_get_in", return_value=True) as cg:
            self.assertTrue(intrusion._can_log_in("dt", ["203.0.113.9"]))
        self.assertEqual(cg.call_args.kwargs.get("origins"), ["203.0.113.9"])

    def test_root_and_no_shell_are_not_doors_here(self):
        root = pwd.struct_passwd(("root", "x", 0, 0, "", "/root", "/bin/bash"))
        with mock.patch.object(pwd, "getpwnam", return_value=root), \
                mock.patch.object(doors, "can_get_in", return_value=True) as cg:
            self.assertFalse(intrusion._can_log_in("root", ["203.0.113.9"]))
        cg.assert_not_called()


if __name__ == "__main__":
    unittest.main()

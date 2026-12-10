"""rc10 · cerrar una cuenta también en Samba: su base de contraseñas es otra y bloquear la de Unix no le quitaba el
acceso por SMB (señuelo, rc9: `compras` contenida seguía con «Account Flags: [U]»).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import subprocess  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402

PDB = "Unix username:        compras\nNT username:\nAccount Flags:        [{f}]\nUser SID: S-1-5-21-1\n"


class Samba(unittest.TestCase):
    def run_with(self, flags, rc=0):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            if argv[0] == "pdbedit":
                return subprocess.CompletedProcess(argv, rc, PDB.format(f=flags) if rc == 0 else "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return calls, run

    def test_enabled_samba_account_is_disabled(self):
        calls, run = self.run_with("U          ")
        with mock.patch.object(response.shutil, "which", return_value="/usr/bin/x"), \
                mock.patch.object(response.subprocess, "run", side_effect=run):
            self.assertTrue(response._samba_disable("compras"))
        self.assertIn(["smbpasswd", "-d", "compras"], calls)

    def test_already_disabled_or_not_in_samba_is_left_alone(self):
        for flags, rc in (("DU         ", 0), ("", 1)):
            calls, run = self.run_with(flags, rc)
            with mock.patch.object(response.shutil, "which", return_value="/usr/bin/x"), \
                    mock.patch.object(response.subprocess, "run", side_effect=run):
                self.assertFalse(response._samba_disable("compras"))
            self.assertFalse(any(c[0] == "smbpasswd" for c in calls))

    def test_no_samba_on_the_host(self):
        with mock.patch.object(response.shutil, "which", return_value=None):
            self.assertFalse(response._samba_disable("compras"))

    def test_unlock_gives_samba_back(self):
        import pwd
        calls = []
        with mock.patch.object(response.shutil, "which", return_value="/usr/bin/x"), \
                mock.patch.object(response.subprocess, "run",
                                  side_effect=lambda argv, **kw: calls.append(argv) or
                                  subprocess.CompletedProcess(argv, 0, "", "")), \
                mock.patch.object(pwd, "getpwnam", return_value=mock.Mock(pw_uid=1003)), \
                mock.patch.object(response, "note_own_write"):
            out = response._apply_revert({"tool": "usermod", "user": "compras", "uid": 1003, "was_locked": False,
                                          "expire": "", "samba": True})
        self.assertIn(["smbpasswd", "-e", "compras"], calls)
        self.assertIn("Samba", out)


if __name__ == "__main__":
    unittest.main()

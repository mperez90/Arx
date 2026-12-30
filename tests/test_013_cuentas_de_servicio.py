"""0.1.3 · /etc/passwd con las cuentas de servicio que crea un paquete: se dice, con su nivel."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx.modules import cfgsem  # noqa: E402

BASE = ("root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "ana:x:1000:1000::/home/ana:/bin/bash\n")
SVC = "nslcd:x:104:105:nslcd name service:/run/nslcd:/usr/sbin/nologin\n"
SVC2 = "openldap:x:105:106:OpenLDAP Server Account,,,:/var/lib/ldap:/bin/false\n"


def change(after, before=BASE):
    return cfgsem.classify("passwd", cfgsem.lines(before), cfgsem.lines(after))


class ServiceAccounts(unittest.TestCase):
    def test_the_accounts_a_package_creates_are_said_as_what_they_are(self):
        for new in (SVC, SVC2, SVC + SVC2):
            with self.subTest(new=new):
                c = change(BASE + new)
                self.assertEqual(c.sev, "med")
                self.assertIn("nslcd" if "nslcd" in new else "openldap", c.summary)

    def test_any_other_new_account_is_a_change_of_accounts(self):
        for new in ("svc:x:0:105::/run:/usr/sbin/nologin\n",        # número de root
                    "svc:x:00:105::/run:/usr/sbin/nologin\n",
                    "svc:x:104:0::/run:/usr/sbin/nologin\n",        # grupo de root
                    "svc:x:104:27::/run:/usr/sbin/nologin\n",       # un grupo del sistema
                    "svc:x:1:105::/run:/usr/sbin/nologin\n",        # el número de otra cuenta
                    "svc:x:104:105::/run:/bin/bash\n",              # con la que se entra
                    "svc:x:104:105::/run:\n",                       # sin programa es /bin/sh
                    "svc:x:1001:105::/home/svc:/usr/sbin/nologin\n",
                    "daemon:x:104:105::/run:/usr/sbin/nologin\n",   # el nombre de otra cuenta
                    "+svc:x:104:105::/run:/usr/sbin/nologin\n",
                    "+::::::\n",
                    "svc:x:-1:105::/run:/usr/sbin/nologin\n",
                    "svc:x:²:105::/run:/usr/sbin/nologin\n",
                    "svc:x:104\n"):
            with self.subTest(new=new):
                self.assertEqual(change(BASE + new).sev, "high")

    def test_one_that_is_not_of_a_service_keeps_the_level_of_all(self):
        self.assertEqual(change(BASE + SVC + "eva:x:1001:1001::/home/eva:/bin/sh\n").sev, "high")

    def test_two_new_ones_with_the_same_number(self):
        self.assertEqual(change(BASE + SVC + "otra:x:104:105::/run:/usr/sbin/nologin\n").sev, "high")

    def test_a_change_of_an_account_that_was_there(self):
        self.assertEqual(change(BASE.replace("/usr/sbin/nologin", "/bin/false") + SVC).sev, "high")
        self.assertEqual(change(BASE.replace("ana:x:1000:", "ana:x:0:")).sev, "high")

    def test_an_account_removed_stays_as_it_was(self):
        self.assertEqual(change(BASE, BASE + SVC).sev, "med")

    def test_a_file_that_was_not_there(self):
        self.assertEqual(cfgsem.classify("passwd", None, cfgsem.lines(SVC)).sev, "high")


if __name__ == "__main__":
    unittest.main()

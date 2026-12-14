"""0.1.2 · contención-identidad · revisión O2: quién administra, decidido por cuenta (`admins.py`).

Antes `_admin_accounts_now` enumeraba passwd (sin los usuarios de sssd/FreeIPA/AD), preguntaba a sudo solo por uid
≥ 1000 y no veía pam_wheel ni doas. Las respuestas de NSS (pwd, grp, getgrouplist) y de `sudo` se simulan: lo que se
prueba es la decisión y su caché. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import grp  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import admins, response  # noqa: E402

GROUPS = {"sudo": 27, "wheel": 10, "admin": 115, "devops": 2001, "ops": 2002, "users": 100}
USERS = {"root": 0, "ana": 1000, "deploy": 998, "bob": 1001, "carla": 1002, "dani": 1003}
DIRECTORY = {"jlopez@corp.example": (1500001, 1500000)}    # de sssd: getpwnam sí, getpwall no


def _pw(name, uid, gid=None, shell="/bin/bash"):
    return pwd.struct_passwd((name, "x", uid, gid if gid is not None else uid, "", f"/home/{name}", shell))


class Accounts(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.memberships = {"ana": {27}, "carla": {2001}, "jlopez@corp.example": {2002}}
        self.sudo_says, self.sudo_calls = {"deploy": True, "jlopez@corp.example": False}, []
        self.pam = os.path.join(self.d, "su")
        self.doas = os.path.join(self.d, "doas.conf")
        open(self.pam, "w").close()
        open(self.doas, "w").close()

        def getpwnam(name):
            if name in USERS:
                return _pw(name, USERS[name])
            if name in DIRECTORY:
                return _pw(name, *DIRECTORY[name])
            raise KeyError(name)

        def getgrnam(name):
            if name not in GROUPS:
                raise KeyError(name)
            return grp.struct_group((name, "x", GROUPS[name], []))

        def getgrgid(gid):
            for n, g in GROUPS.items():
                if g == gid:
                    return grp.struct_group((n, "x", g, []))
            raise KeyError(gid)

        def run(argv, **kw):
            self.sudo_calls.append(argv[-1])
            ok = self.sudo_says.get(argv[-1])
            grant = "(root) NOPASSWD: /usr/bin/systemctl restart nginx" if ok == "restricted" else "(ALL) NOPASSWD: ALL"
            out = f"User {argv[-1]} may run the following commands on h:\n    {grant}\n" if ok else \
                f"User {argv[-1]} is not allowed to run sudo on h.\n"
            return subprocess.CompletedProcess(argv, 0 if ok else 1, out, "")
        for obj, name, value in [
                (pwd, "getpwnam", getpwnam), (pwd, "getpwall", lambda: [_pw(n, u) for n, u in USERS.items()]),
                (grp, "getgrnam", getgrnam), (grp, "getgrgid", getgrgid),
                (admins.os, "getgrouplist", lambda name, gid: [gid, *self.memberships.get(name, ())]),
                (admins.subprocess, "run", run), (admins.shutil, "which", lambda c: "/usr/bin/sudo"),
                (admins, "PAM_SU", (self.pam,)), (admins, "DOAS_CONF", (self.doas,)),
                (admins, "SUDOERS", (os.path.join(self.d, "sudoers"),)),
                (admins, "SUDOERS_D", (os.path.join(self.d, "sudoers.d"),)),
                (admins, "WATCHED", (os.path.join(self.d, "group"),))]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        admins.invalidate()
        self.addCleanup(admins.invalidate)

    def test_root_groups_and_sudo_without_a_uid_filter(self):
        self.assertTrue(admins.account_is_admin("root"))
        self.assertTrue(admins.account_is_admin("ana"))                    # grupo sudo
        self.assertTrue(admins.account_is_admin("deploy"))                 # useradd -r con NOPASSWD (uid 998)
        self.assertFalse(admins.account_is_admin("bob"))
        self.assertIsNone(admins.account_is_admin("fantasma"))             # NSS no la conoce: no se sabe

    def test_a_directory_admin_through_its_groups(self):
        """sssd/AD: getpwall no la enumera, pero su sesión es de alguien que administra (por su %grupo en sudo)."""
        self.assertFalse(admins.account_is_admin("jlopez@corp.example"))
        self.memberships["jlopez@corp.example"] = {27}
        admins.invalidate()
        self.assertTrue(admins.account_is_admin("jlopez@corp.example"))

    def test_su_with_pam_wheel_and_doas(self):
        with open(self.pam, "w") as f:
            f.write("# auth required pam_wheel.so\nauth  required  pam_wheel.so  use_uid group=devops\n")
        self.assertTrue(admins.account_is_admin("carla"))
        with open(self.doas, "w") as f:
            f.write("# permit bob\npermit nopass keepenv :ops\npermit setenv { PATH } dani as root\npermit bob as www\n")
        admins.invalidate()
        self.assertTrue(admins.account_is_admin("jlopez@corp.example"))   # :ops
        self.assertTrue(admins.account_is_admin("dani"))
        self.assertFalse(admins.account_is_admin("bob"))                  # como otra cuenta, no como root

    def test_only_a_root_equivalent_grant_makes_an_administrator(self):
        """Verificación S-N6: un único comando NOPASSWD (la copia de seguridad, reiniciar nginx) o un permit de doas
        acotado no hacen administradora a una cuenta; ALL o una shell, sí. Y en doas manda la última regla."""
        self.assertTrue(admins._sudo_root("User x may run the following commands on h:\n    (ALL : ALL) ALL\n"))
        self.assertTrue(admins._sudo_root("User x may run the following commands on h:\n    (root) NOPASSWD: /bin/bash\n"))
        self.assertFalse(admins._sudo_root("User x may run the following commands on h:\n"
                                           "    (root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/rsync\n"))
        self.assertFalse(admins._sudo_root("User x may run the following commands on h:\n    (postgres) ALL\n"))
        with open(self.doas, "w") as f:
            f.write("permit nopass bob cmd /usr/bin/systemctl args restart nginx\n"
                    "permit :ops\ndeny dani\npermit dani\npermit carla\ndeny carla\n")
        admins.invalidate()
        self.assertFalse(admins._by_doas("bob", set()))                 # acotado
        self.assertTrue(admins._by_doas("dani", set()))                 # el último que la nombra es un permit
        self.assertFalse(admins._by_doas("carla", set()))               # un deny después
        self.assertTrue(admins._by_doas("x", {"ops"}))
        self.sudo_says["bob"] = "restricted"
        self.assertFalse(admins.account_is_admin("bob"))

    def test_cached_per_account_and_invalidated_by_its_sources(self):
        admins.account_is_admin("bob")
        admins.account_is_admin("bob")
        self.assertEqual(self.sudo_calls, ["bob"])
        os.makedirs(os.path.join(self.d, "sudoers.d"))
        with open(os.path.join(self.d, "sudoers.d", "bob"), "w") as f:
            f.write("bob ALL=(ALL) ALL\n")
        self.sudo_says["bob"] = True
        self.assertTrue(admins.account_is_admin("bob"))                    # cambió sudoers.d: se vuelve a preguntar

    def test_the_hot_path_never_waits_for_sudo(self):
        self.assertIsNone(admins.account_is_admin("deploy", 998, block=False))   # aún no se sabe: en segundo plano
        for _ in range(200):
            if admins.account_is_admin("deploy", 998, block=False) is not None:
                break
            time.sleep(0.01)
        self.assertTrue(admins.account_is_admin("deploy", 998, block=False))

    def test_admin_names_and_the_response_delegate(self):
        self.assertEqual(admins.admin_names(), {"root", "ana", "deploy"})
        response._admin_cache.clear()
        self.addCleanup(response._admin_cache.clear)
        self.assertEqual(response._admin_accounts_now(), {"root", "ana", "deploy"})


class MainSshdListener(unittest.TestCase):
    def test_only_the_main_sshd_listener_counts(self):
        """Revisión O11: un `ssh -R` o el X11 de una sesión de root también es un sshd de root escuchando; solo el
        principal (hijo de pid 1) dice cuál es el puerto de SSH."""
        listening = [{"proto": "tcp", "local": "0.0.0.0:22", "process": 'users:(("sshd",pid=700,fd=3))'},
                     {"proto": "tcp", "local": "127.0.0.1:6010", "process": 'users:(("sshd-session",pid=4100,fd=9))'},
                     {"proto": "tcp", "local": "0.0.0.0:8022", "process": 'users:(("sshd-session",pid=4100,fd=11))'}]
        parents = {700: 1, 4100: 4099}
        from arx.modules import procid
        with mock.patch.object(response.recon, "collect_ports", lambda: listening), \
                mock.patch.object(response, "_proc_uid", lambda pid: 0), \
                mock.patch.object(procid, "_status", lambda pid: {"ppid": parents[pid], "uid": [0, 0], "tracerpid": 0}), \
                mock.patch.object(procid, "protected", lambda exe, pid=None, **k: "sshd"):
            self.assertEqual(response._sshd_listen_ports_now(), {22})


if __name__ == "__main__":
    unittest.main()

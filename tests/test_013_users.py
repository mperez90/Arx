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
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import users  # noqa: E402

NOW = 1_800_000_000.0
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
    for patch in (mock.patch.object(admins, "_others_can_write", lambda path: False),
                  mock.patch.object(execcaps, "caps", lambda path, name=None: set(FAKE_CAPS.get(name, ()))),
                  mock.patch.object(execcaps, "systemd_version", lambda: None)):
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
        return users.context(root=self.root, now=NOW, **given)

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
        self.assertEqual(inv["pgonly"]["sudo"], [])               # como otra cuenta que no es root: no da poder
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
        inv = self.inv(suid=[("/usr/local/bin/x", os.lstat(prog))], caps={"/usr/bin/python3": "cap_setuid"})
        codes = [p["code"] for p in inv["alice"]["paths"]]
        self.assertEqual(inv["alice"]["level"], 4)
        self.assertIn("suid_unpackaged", codes)
        self.assertIn("caps_root", codes)
        self.assertEqual(inv["daemon"]["level"], 0)   # quien no puede actuar no gana nada por ellos
        os.chmod(py, 0o700)
        inv = self.inv(caps={"/usr/bin/python3": "cap_setuid"})
        self.assertEqual(inv["alice"]["level"], 2)    # no puede ejecutarlo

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
        self.assertIn("keys_recent", self.codes(bob))
        self.assertIn("key_after_seal", self.codes(bob))
        self.assertIn("hace 3 día(s)", next(s["text"] for s in bob["signals"] if s["code"] == "keys_recent"))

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
    """§9-5 (valor recomendado): el guardián avisa una vez de cada cuenta nueva que llega a nivel 3-4."""

    def run_guard(self, sig):
        with mock.patch.object(users, "_signature", lambda root="": sig), \
                mock.patch.object(users, "_window", lambda: None):
            return users.new_account_findings(ctx_factory=lambda: self.ctx(known=users.load_known()), now=NOW)

    def test_a_new_powerful_account_alerts_once_and_a_plain_one_does_not(self):
        users._last_sig[0] = None
        self.assertEqual(self.run_guard(("a",)), [])          # la primera vez: las de partida
        self.assertEqual(self.run_guard(("a",)), [])          # nada cambió: ni se mira
        extra = [("intruder", 1200, 1200, "/home/intruder", "/bin/bash"), ("plain", 1201, 1201, "/home/plain",
                                                                           "/bin/bash")]
        self.write("etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in [*self.passwd, *extra]))
        self.write("etc/shadow", "intruder:$6$x$y:20000:0:99999:7:::\nplain:$6$x$y:20000:0:99999:7:::\n", 0o600)
        self.write("etc/group", "docker:x:999:deploy,intruder\n")
        out = self.run_guard(("b",))
        self.assertEqual([f["target"]["user"] for f in out], ["intruder"])
        f = out[0]
        self.assertEqual((f["sev"], f["kind"]), ("crit", "account_new_powerful"))
        self.assertIn("docker", f["detail"])
        self.assertTrue(f["fp_key"].startswith("account_new_powerful|intruder|"))
        self.assertEqual(self.run_guard(("c",)), [])          # una vez
        from arx import kinds
        self.assertTrue(kinds.known("account_new_powerful"))

    def test_the_guard_says_it_while_learning(self):
        from arx.modules import guard
        self.assertTrue(guard.learning_keeps({"kind": "account_new_powerful", "sev": "high"}))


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
        self.assertEqual([(x["cmd"], x["nopasswd"], x["root"]) for x in g],
                         [("/usr/bin/apt", True, True), ("/usr/bin/dnf", True, True), ("ALL", False, True)])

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
        self.assertEqual((s["all"], s["users"], s["groups"], s["uids"]), (False, {"root", "ops"}, {"wheel"}, {"1500"}))
        with open(os.path.join(d, "etc/sudoers.d/91-alias"), "w") as f:
            f.write("User_Alias ADMINS = a, b\nADMINS ALL=(ALL) ALL\n")
        self.assertTrue(users.sudo_scope(d)["all"])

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

"""0.1.2 · cobertura-red, 06-H12: SSH como túnel y los proxies de 2025 (ttp), y el SSH saliente de una cuenta de
servicio o a varias máquinas internas (netnew.ssh_lateral)."""
import os
import pwd
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, intrusion, netnew, ttp  # noqa: E402

NOW = 1_765_400_000.0


def cls(argv, exe=None):
    r = ttp.classify(exe or f"/usr/bin/{os.path.basename(argv[0])}", argv)
    return (r["category"], r["sev"]) if r else None


class SshTunnels(unittest.TestCase):
    def test_reverse_socks_and_device_tunnels_without_a_command_are_high(self):
        self.assertEqual(cls(["ssh", "-fNR", "8080:localhost:80", "u@h"]), ("tunnel", "high"))
        self.assertEqual(cls(["ssh", "-D", "1080", "-N", "u@h"]), ("tunnel", "high"))
        self.assertEqual(cls(["ssh", "h", "-N", "-R", "2222:localhost:22"]), ("tunnel", "high"))
        self.assertEqual(cls(["autossh", "-M", "0", "-R", "2222:localhost:22", "u@h"]), ("tunnel", "high"))

    def test_a_session_with_forwarding_or_a_proxy_is_weak(self):
        self.assertEqual(cls(["ssh", "-R", "8080:localhost:80", "u@h"]), ("tunnel", "med"))
        self.assertEqual(cls(["ssh", "-w", "0:0", "root@h"]), ("tunnel", "med"))
        self.assertEqual(cls(["ssh", "-o", "RemoteForward=8080 localhost:80", "u@h"]), ("tunnel", "med"))
        self.assertEqual(cls(["ssh", "-fN", "-L", "5432:db:5432", "u@h"]), ("tunnel", "med"))
        self.assertEqual(cls(["ssh", "-o", "ProxyCommand=corkscrew proxy 8080 %h %p", "u@h"]), ("tunnel", "med"))

    def test_what_is_not_a_tunnel(self):
        """La -R de la orden remota, una ruta con -R dentro, -W de un salto y -L sin más: nada."""
        self.assertIsNone(cls(["ssh", "u@h"]))
        self.assertIsNone(cls(["ssh", "host", "rsync", "--server", "-R"]))
        self.assertIsNone(cls(["ssh", "-i", "/home/x/-Rkey", "u@h"]))
        self.assertIsNone(cls(["ssh", "-o", "ProxyCommand=ssh -W %h:%p jump", "u@h"]))
        self.assertIsNone(cls(["ssh", "-J", "jump", "u@h"]))
        self.assertIsNone(cls(["ssh", "-L", "5432:db:5432", "u@h"]))
        self.assertIsNone(cls(["ssh", "-o", "Tunnel=no", "h"]))
        self.assertIsNone(cls(["scp", "-R", "a", "b"]))

    def test_2025_proxies_by_name(self):
        for name in ("sing-box", "xray", "v2ray", "trojan-go", "mihomo", "hysteria2"):
            self.assertEqual(cls([name, "run"], exe=f"/usr/local/bin/{name}"), ("tunnel", "high"), name)
        self.assertEqual(cls(["tinyproxy"]), ("tunnel", "med"))
        self.assertEqual(attack.technique_ids("attack_tool", {"category": "tunnel"}), ["T1572", "T1090"])


class SshLateral(unittest.TestCase):
    def setUp(self):
        netnew._recent.clear()
        netnew._ssh_told.clear()
        self.addCleanup(netnew._recent.clear)

    def _accounts(self, table):
        def fake(uid):
            if uid not in table:
                raise KeyError(uid)
            name, shell = table[uid]
            return pwd.struct_passwd((name, "x", uid, uid, "", f"/home/{name}", shell))
        return mock.patch("pwd.getpwuid", side_effect=fake)

    def test_a_service_account_that_opens_ssh_is_high_once(self):
        netnew.remember(33, "203.0.113.7", 22, NOW - 30)
        with self._accounts({33: ("www-data", "/usr/sbin/nologin")}):
            found, lo, ll = netnew.ssh_lateral(False, now=NOW)
            again, _, _ = netnew.ssh_lateral(False, now=NOW + 10)
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in found], [("ssh_lateral", "high", "www-data")])
        self.assertEqual(found[0]["set"], "ssh_out")
        self.assertEqual(again, [])
        self.assertEqual((lo, ll), ([], []))
        sig = intrusion.signal_of(found[0])
        self.assertEqual(sig, ("discovery", 3))
        self.assertEqual(intrusion.actor_of(found[0])[0], "www-data")
        self.assertEqual(intrusion.tactic_of({"kind": "ssh_lateral", "cls": "discovery"}), "TA0008")

    def test_learning_and_accepted_service_accounts_are_quiet(self):
        netnew.remember(108, "203.0.113.7", 22, NOW - 30)
        with self._accounts({108: ("jenkins", "/bin/false")}):
            found, lo, _ = netnew.ssh_lateral(True, now=NOW)
            self.assertEqual((found, lo), ([], ["jenkins"]))
            found, _, _ = netnew.ssh_lateral(False, known_out={"jenkins"}, now=NOW)
            self.assertEqual(found, [])

    def test_a_person_to_three_internal_machines_is_medium_and_admins_are_not(self):
        for i, h in enumerate(("10.0.0.5", "10.0.0.6", "192.168.1.9")):
            netnew.remember(1001, h, 22, NOW - 60 + i)
        with self._accounts({1001: ("test", "/bin/bash")}):
            found, _, _ = netnew.ssh_lateral(False, now=NOW)
            netnew._ssh_told.clear()
            admin, _, _ = netnew.ssh_lateral(False, now=NOW, admins={"test"})
        self.assertEqual([(f["sev"], f["set"]) for f in found], [("med", "ssh_lateral")])
        self.assertEqual(admin, [])

    def test_two_internal_machines_or_old_connections_are_nothing(self):
        netnew.remember(1001, "10.0.0.5", 22, NOW - 60)
        netnew.remember(1001, "10.0.0.6", 22, NOW - 60)
        netnew.remember(1001, "10.0.0.7", 22, NOW - 3600)   # fuera de la ventana
        netnew.remember(1001, "10.0.0.8", 443, NOW - 60)    # no es SSH
        with self._accounts({1001: ("test", "/bin/bash")}):
            self.assertEqual(netnew.ssh_lateral(False, now=NOW)[0], [])

    def test_root_is_never_an_actor_here(self):
        netnew.remember(0, "203.0.113.7", 22, NOW - 30)
        self.assertEqual(netnew.ssh_lateral(False, now=NOW)[0], [])


if __name__ == "__main__":
    unittest.main()

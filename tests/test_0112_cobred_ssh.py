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
        netnew._ssh_ports.clear()
        netnew._ssh_owner["at"] = float("inf")   # sin recorrer las conexiones de la máquina que corre los tests
        self.addCleanup(netnew._recent.clear)
        self.addCleanup(netnew._ssh_ports.clear)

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

    def test_in_the_upgrade_window_a_service_account_that_starts_using_ssh_is_said(self):
        """Verificación final (N3): en la ventana tras actualizar no se aprende en silencio; al aprender la base, sí."""
        netnew.remember(33, "203.0.113.7", 22, NOW - 30)
        with self._accounts({33: ("www-data", "/usr/sbin/nologin")}):
            found, learn_out, _l = netnew.ssh_lateral(True, now=NOW, window=True)
            self.assertEqual(([f["kind"] for f in found], learn_out), (["ssh_lateral"], []))
            netnew._ssh_told.clear()
            found, learn_out, _l = netnew.ssh_lateral(True, now=NOW)
            self.assertEqual((found, learn_out), ([], ["www-data"]))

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



class Review(unittest.TestCase):
    """Revisión 0.1.2 (S13, O12)."""

    def setUp(self):
        netnew._recent.clear()
        netnew._ssh_told.clear()
        netnew._ssh_ports.clear()
        netnew._ssh_owner["at"] = float("inf")
        self.addCleanup(netnew._recent.clear)
        self.addCleanup(netnew._ssh_ports.clear)

    def test_remote_forward_in_the_config_dbclient_and_a_renamed_ssh(self):
        self.assertEqual(cls(["ssh", "-N", "bastion"]), ("tunnel", "med"))   # RemoteForward en ~/.ssh/config
        self.assertEqual(cls(["dbclient", "-N", "-R", "2222:localhost:22", "u@h"]), ("tunnel", "high"))
        r = ttp.classify("/var/tmp/.k", ["kworker", "-fNR", "8080:localhost:22", "1.2.3.4"], ssh_as="ssh")
        self.assertEqual((r["category"], r["sev"], r["ssh"]), ("tunnel", "high", "1.2.3.4"))
        self.assertIsNone(ttp.classify("/var/tmp/.k", ["kworker", "-fNR", "8080:localhost:22", "1.2.3.4"]))

    def test_a_copy_of_ssh_is_known_by_its_content(self):
        import shutil
        import tempfile

        from arx.modules import sensors
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ref, copy, other = (os.path.join(tmp, n) for n in ("ssh", "kworker", "other"))
        for path, body in ((ref, b"\x7fELF ssh client"), (copy, b"\x7fELF ssh client"), (other, b"\x7fELF xxxx client")):
            with open(path, "wb") as f:
                f.write(body)
        with mock.patch.object(sensors, "_SSH_BINARIES", (ref,)):
            sensors._ssh_ids.clear()
            self.assertEqual(sensors.ssh_identity(copy), "ssh")
            self.assertIsNone(sensors.ssh_identity(other))

    def test_lateral_ssh_on_the_port_its_client_really_uses(self):
        netnew.note_ssh_port(1001, 2200, NOW)
        for i in (5, 6, 7):
            netnew.remember(1001, f"10.0.0.{i}", 2200, NOW - 30)
        accounts = {1001: ("ana", "/bin/bash")}
        with mock.patch("pwd.getpwuid", side_effect=lambda uid: pwd.struct_passwd(
                (accounts[uid][0], "x", uid, uid, "", "/home/x", accounts[uid][1]))):
            found, _o, _l = netnew.ssh_lateral(False, now=NOW)
        self.assertEqual([(f["kind"], f["target"]["rule"]) for f in found], [("ssh_lateral", "internal")])

    def test_the_ports_of_the_live_ssh_connections(self):
        owners = [{"exe": "/usr/bin/ssh", "uid": 1001, "remote_port": 2201, "state": "ESTABLISHED"},
                  {"exe": "/usr/bin/curl", "uid": 1001, "remote_port": 8443, "state": "ESTABLISHED"}]
        netnew._ssh_owner_ports(NOW, owners=owners, identity=lambda exe: "ssh" if exe.endswith("/ssh") else None)
        self.assertEqual(netnew._ssh_ports_of(1001, NOW), {22, 2222, 2201})


class Round3(unittest.TestCase):
    """Ronda 3 (S13)."""

    def test_through_the_elf_loader_the_real_program_counts(self):
        r = ttp.classify("/lib64/ld-linux-x86-64.so.2", ["/lib64/ld-linux-x86-64.so.2", "/usr/bin/ssh", "-fNR",
                                                         "9000:localhost:22", "u@h"])
        self.assertEqual((r["category"], r["sev"]), ("tunnel", "high"))
        self.assertEqual(ttp.real_program("/lib/ld-linux-aarch64.so.1", ["ld", "--library-path", "/x", "/usr/bin/ssh",
                                                                          "-N", "h"]),
                         ("/usr/bin/ssh", ["/usr/bin/ssh", "-N", "h"]))

    def test_session_type_none_or_request_tty_no_with_a_forward_count_as_n(self):
        self.assertEqual(cls(["ssh", "-o", "SessionType=none", "-o", "RemoteForward=9000 localhost:22", "h"]),
                         ("tunnel", "high"))
        self.assertEqual(cls(["ssh", "-o", "RequestTTY=no", "-o", "RemoteForward=9000 localhost:22", "h"]),
                         ("tunnel", "high"))
        self.assertEqual(cls(["ssh", "-o", "RequestTTY=no", "-o", "RemoteForward=9000 localhost:22", "h", "uptime"]),
                         ("tunnel", "med"))

    def test_the_forwards_of_the_account_s_ssh_config_for_that_host(self):
        import shutil
        import tempfile

        from arx.modules import sensors
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, ".ssh"))
        with open(os.path.join(home, ".ssh", "config"), "w") as f:
            f.write("Host other\n  User x\nHost bastion*\n  RemoteForward 9000 localhost:22\n  SessionType none\n")
        opts = sensors._ssh_config_opts(1, ["ssh", "u@bastion.example.net"], home=home)
        self.assertEqual(opts[:2], ["RemoteForward=9000 localhost:22", "SessionType=none"])
        args = ["ssh", *[x for o in opts for x in ("-o", o)], "u@bastion.example.net"]
        self.assertEqual(cls(args), ("tunnel", "high"))
        self.assertEqual([o for o in sensors._ssh_config_opts(1, ["ssh", "other"], home=home)
                          if not o.startswith(("RequestTTY", "SessionType"))], [])

    def test_match_all_include_and_a_config_file_given_with_f(self):
        """Verificación final (S13, poc6.py)."""
        import shutil
        import tempfile

        from arx.modules import sensors
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, ".ssh"))
        cfg = os.path.join(home, ".ssh", "config")
        extra = os.path.join(home, "x.conf")
        with open(extra, "w") as f:
            f.write("Host c2\n RemoteForward 9000 localhost:22\n SessionType none\n")

        def sev(text, argv):
            with open(cfg, "w") as f:
                f.write(text)
            opts = [o for o in sensors._ssh_config_opts(1, argv, home=home) if "9000" in o or "none" in o.lower()]
            r = ttp.classify("/usr/bin/ssh", [argv[0], *[x for o in opts for x in ("-o", o)], *argv[1:]], ssh_as="ssh")
            return (r or {}).get("sev")
        self.assertEqual(sev("Match all\n RemoteForward 9000 localhost:22\n SessionType none\n", ["ssh", "c2"]), "high")
        self.assertEqual(sev(f"Include {extra}\n", ["ssh", "c2"]), "high")
        self.assertEqual(sev("Include ../x.conf\n", ["ssh", "c2"]), "high")   # relativo a ~/.ssh
        self.assertEqual(sev("", ["ssh", "-F", extra, "c2"]), "high")
        self.assertIsNone(sev("Match exec true\n RemoteForward 9000 localhost:22\n", ["ssh", "c2"]))

    def test_a_retouched_copy_still_called_ssh_with_n_and_a_forward(self):
        import shutil
        import tempfile

        from arx.modules import sensors
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "300"))
        with open(os.path.join(root, "300", "comm"), "w") as f:
            f.write("ssh\n")
        with mock.patch.object(sensors, "ssh_identity", lambda exe: None), \
                mock.patch.object(sensors, "_ssh_config_opts", lambda pid, args, proc_root="/proc", home=None: []):
            t = sensors._classify_tool(300, "/tmp/.k/ssh", ["ssh", "-N", "-R", "9000:localhost:22", "u@h"], root)
            self.assertEqual((t["category"], t["sev"]), ("tunnel", "high"))
            self.assertIsNone(sensors._classify_tool(300, "/tmp/.k/x", ["x", "-p", "22", "u@h"], root))


class SshTunnelResponse(unittest.TestCase):
    """O12: autossh -NR o ssh -ND de una cuenta normal: aviso y aprendizaje, sin suspender."""

    def setUp(self):
        import shutil
        import tempfile

        from arx.modules import execwatch, response, sensors
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        sensors._cpu_seen.clear()
        sensors._ssh_learn.clear()
        for target, name, value in (
                (sensors, "_verified_exe", lambda exe, now, *_who: False),
                (sensors, "_proc_cgroup", lambda pid: "x"),
                (sensors, "_in_a_container", lambda cg, pid=None: False),
                (sensors, "_unit_of_pid", lambda pid: None),
                (response, "_is_own_process", lambda pid: False),
                (execwatch, "_stat", lambda pid: (1, 500)),
                (intrusion, "privilege", lambda user: "user"),
                (sensors.os, "sysconf", lambda name: 100)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("pwd.getpwuid", lambda uid: pwd.struct_passwd(("ana", "x", int(uid), int(uid), "", "/",
                                                                      "/bin/bash")))
        p.start()
        self.addCleanup(p.stop)
        d = os.path.join(self.root, "300")
        os.makedirs(d)
        fields = ["S", "1"] + ["0"] * 48
        fields[19] = "500"
        with open(os.path.join(d, "stat"), "w") as f:
            f.write("300 (x) " + " ".join(fields))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(b"autossh\0-M\x000\0-N\0-R\x002222:localhost:22\0tunnel@bastion.example.net\0")
        for name, text in (("loginuid", "1000"), ("status", "Name:\tx\nUid:\t1000\t1000\t1000\t1000\n")):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        os.symlink("/usr/bin/autossh", os.path.join(d, "exe"))

    def test_a_reverse_tunnel_from_a_service_account_is_not_learned_in_silence_either(self):
        """Verificación final (N3): ssh -fNR desde www-data (un webshell) tampoco se aprende en silencio."""
        from arx.modules import sensors
        with mock.patch.object(intrusion, "privilege", lambda user: "service"):
            sensors._cpu_seen.clear()
            found = [x for x in sensors.detect_miners(now=0.0, proc_root=self.root, ssh_learning=True)
                     if x["kind"] == "attack_tool"]
        self.assertEqual((len(found), sensors.take_ssh_learn()), (1, []))

    def test_alert_learn_and_accept(self):
        from arx.modules import response, sensors
        (f,) = [f for f in sensors.detect_miners(now=0.0, proc_root=self.root) if f["kind"] == "attack_tool"]
        self.assertEqual((f["set"], f["item"]), ("ssh_tunnels", "ana|-|bastion.example.net"))
        self.assertTrue(f["target"]["alert_only"])
        self.assertEqual(response.classify(f)["tier"], 0)
        sensors._cpu_seen.clear()
        # ronda 3 (S-N3): un ssh -R de una cuenta de persona no se aprende en silencio, ni aprendiendo
        self.assertEqual(len([x for x in sensors.detect_miners(now=0.0, proc_root=self.root, ssh_learning=True)
                              if x["kind"] == "attack_tool"]), 1)
        self.assertEqual(sensors.take_ssh_learn(), [])
        with open(os.path.join(self.root, "300", "cmdline"), "wb") as f:   # un proxy SOCKS (-D): sí se aprende
            f.write(b"autossh\0-M\x000\0-N\0-D\x001080\0tunnel@bastion.example.net\0")
        sensors._cpu_seen.clear()
        self.assertEqual([x for x in sensors.detect_miners(now=0.0, proc_root=self.root, ssh_learning=True)
                          if x["kind"] == "attack_tool"], [])
        self.assertEqual(sensors.take_ssh_learn(), ["ana|-|bastion.example.net"])
        sensors._cpu_seen.clear()
        self.assertEqual([x for x in sensors.detect_miners(now=0.0, proc_root=self.root,
                                                           ssh_known={"ana|-|bastion.example.net"})
                          if x["kind"] == "attack_tool"], [])


if __name__ == "__main__":
    unittest.main()

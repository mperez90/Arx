"""v0.1.0 · lo que ejecuta un intruso tras entrar (ttp.py): túneles y proxies, escáneres, fuerza bruta, kits de escalada,
robo de credenciales, implantes y borrado de huellas, por su nombre y por la forma de su línea de órdenes (un binario
renombrado sigue teniendo los argumentos de chisel). Quién lo ejecuta decide: una cuenta normal o un servicio, se
suspende y retiene con su programa como evidencia; una cuenta de administración, solo aviso; un servicio que ya estaba
al sellar, nada. Y cuenta para la cadena por cuenta (intrusion.py).
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, execwatch, intrusion, response, sensors, ttp  # noqa: E402

HITS = [  # (exe, argv, categoría, ¿inequívoca?)
    ("/tmp/.x/chisel", "chisel client 1.2.3.4:8000 R:socks", "tunnel", False),
    ("/tmp/kworker", "kworker client 203.0.113.9:8000 R:socks", "tunnel", False),     # renombrado
    ("/tmp/k", "k server -p 8000 --reverse", "tunnel", False),
    ("/opt/gost", "gost -L socks5://:1080", "tunnel", False),
    ("/tmp/g", "g -L=:8080", "tunnel", False),
    ("/tmp/g", "g -L tcp://:2222/10.0.0.5:22 -F relay+tls://1.2.3.4:443", "tunnel", False),
    ("/usr/bin/frpc", "frpc -c /tmp/frpc.toml", "tunnel", False),
    ("/tmp/a", "a -connect 1.2.3.4:11601 -ignore-cert", "tunnel", False),               # ligolo
    ("/tmp/m", "m -p 22 --rate 100000 0.0.0.0/0", "scanner", False),                    # masscan
    ("/usr/bin/hydra", "hydra -l root -P p.txt ssh://1.2.3.4", "brute", True),
    ("/tmp/h", "h -l root -P p.txt ssh://1.2.3.4", "brute", True),
    ("/tmp/x", "x -h 1.2.3.4 -u root -P p -M ssh", "brute", True),                       # medusa
    ("/bin/bash", "bash linpeas.sh", "privesc_kit", True),
    ("/tmp/pspy64", "pspy64", "privesc_kit", True),
    ("/usr/bin/python3.12", "/usr/bin/python3 lazagne.py all", "cred_theft", True),
    ("/bin/sh", "sh -c shred -u /var/log/auth.log", "log_wiper", True),
    ("/tmp/gs-netcat", "gs-netcat -s x -l -i", "implant", True),
    ("/tmp/.tor", "tor", "tunnel", False),                                               # su nombre en argv[0]
]
LEGIT = [
    ("/usr/bin/curl", "curl -L http://example.com/x"), ("/usr/bin/curl", "curl -L http://1.2.3.4:8080/x"),
    ("/usr/bin/ssh", "ssh -L 8080:localhost:80 h"), ("/usr/bin/ssh", "ssh -p 22 -L 5432:db:5432 bastion"),
    ("/usr/bin/docker", "docker run -p 6379:6379 -e REDIS_URL=redis://x redis"),
    ("/usr/bin/docker", "docker run -p 80:80 redis"), ("/usr/sbin/sshd", "sshd: alice [priv]"),
    ("/usr/bin/python3", "python3 /usr/bin/unattended-upgrade"), ("/usr/bin/rsync", "rsync -avz -e ssh a b:"),
    ("/usr/bin/redis-cli", "redis-cli client list"), ("/usr/bin/iperf3", "iperf3 -c h -p 5201"),
    ("/usr/bin/sshpass", "sshpass -p x ssh u@h"), ("/usr/bin/mysql", "mysql -u root -p secret -h db"),
    ("/usr/sbin/nginx", "nginx: worker process"), ("/usr/local/bin/node", "node server.js --port 3000"),
    ("/usr/bin/socat", "socat -u FILE:/a FILE:/b"),
]


class Catalog(unittest.TestCase):
    def test_what_an_intruder_runs(self):
        for exe, cmd, cat, unamb in HITS:
            got = ttp.classify(exe, cmd.split())
            self.assertIsNotNone(got, cmd)
            self.assertEqual((got["category"], got["unambiguous"]), (cat, unamb), cmd)

    def test_what_admins_and_services_run_every_day(self):
        for exe, cmd in LEGIT:
            self.assertIsNone(ttp.classify(exe, cmd.split()), cmd)

    def test_tools_with_legitimate_uses_are_weak(self):
        for exe, cmd in (("/usr/bin/nmap", "nmap -sS 10.0.0.0/24"),
                         ("/usr/bin/socat", "socat TCP-LISTEN:8080,fork TCP:10.0.0.2:22")):
            got = ttp.classify(exe, cmd.split())
            self.assertEqual((got["sev"], got["weak"], got["unambiguous"]), ("med", True, False), cmd)

    def test_attack_techniques_come_from_the_category(self):
        self.assertEqual(attack.technique_ids("attack_tool", {"category": "tunnel"}), ["T1572", "T1090"])
        self.assertEqual(attack.technique_ids("attack_tool", {"category": "log_wiper"}), ["T1685.006"])
        self.assertEqual(attack.technique_ids("attack_tool", {"category": "T1059; rm -rf"}), [])
        for cat in ttp.CATEGORIES:
            for t in attack.technique_ids("attack_tool", {"category": cat}):
                self.assertIn(t, attack.NAMES, t)


class Sensor(unittest.TestCase):
    """detect_miners lee cada proceso nuevo una vez: en esa misma lectura, las herramientas."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        sensors._cpu_seen.clear()
        self.luid, self.units, self.priv, self.boxed = {}, {}, {}, set()
        for target, name, value in (
                (sensors, "_verified_exe", lambda exe, now, *_who: False),
                (sensors, "_proc_cgroup", lambda pid: "x"),
                (sensors, "_in_a_container", lambda cg, pid=None: pid in self.boxed),
                (sensors, "_unit_of_pid", lambda pid: self.units.get(int(pid))),
                (response, "_is_own_process", lambda pid: False),
                (execwatch, "_stat", lambda pid: (1, 500)),
                (intrusion, "privilege", lambda user: self.priv.get(user, "user")),
                (sensors.os, "sysconf", lambda name: 100)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        import pwd
        names = {1001: "test", 33: "www-data", 1000: "alice", 0: "root"}
        p = mock.patch("pwd.getpwuid", lambda uid: pwd.struct_passwd(
            (names.get(int(uid), "nobody"), "x", int(uid), int(uid), "", "/", "/bin/sh")))
        p.start()
        self.addCleanup(p.stop)

    def proc(self, pid, exe, cmd, uid=1001, luid=None):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        fields = ["S", "1"] + ["0"] * 48
        fields[19] = "500"
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) " + " ".join(fields))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(cmd.replace(" ", "\0").encode() + b"\0")
        with open(os.path.join(d, "loginuid"), "w") as f:
            f.write(str(uid if luid is None else luid))
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        os.symlink(exe, os.path.join(d, "exe"))

    def sweep(self, services=()):
        return [f for f in sensors.detect_miners(now=0.0, proc_root=self.root, services=services)
                if f["kind"] == "attack_tool"]

    def test_a_tunnel_in_the_session_of_a_normal_account(self):
        self.proc(200, "/var/tmp/.update-logs/kworker", "kworker client 203.0.113.9:8000 R:socks")
        ev = self.sweep()
        self.assertEqual(len(ev), 1)
        f = ev[0]
        self.assertEqual((f["sev"], f["target"]["category"], f["target"]["user"], f["target"]["context"]),
                         ("high", "tunnel", "test", "session"))
        self.assertEqual(response.classify(f)["tier"], 1)
        self.assertTrue(response._hold_worthy(f, {"tool": "sigstop"}))                    # retenido al caducar
        self.assertEqual(intrusion.actor_of(f)[0], "test")
        self.assertEqual(self.sweep()[0]["target"]["pids"], [200])                       # mientras viva

    def test_each_category_is_a_finding_of_its_own(self):
        tools = {"tunnel": ("/tmp/gost", "gost -L socks5://:1080"), "scanner": ("/tmp/m", "m -p 22 --rate 100000 0.0.0.0/0"),
                 "brute": ("/usr/bin/hydra", "hydra -l root -P p.txt ssh://1.2.3.4"), "privesc_kit": ("/tmp/pspy64", "pspy64"),
                 "cred_theft": ("/usr/bin/python3.12", "/usr/bin/python3 lazagne.py all"),
                 "implant": ("/tmp/gs-netcat", "gs-netcat -s x -l -i"),
                 "log_wiper": ("/bin/sh", "sh -c shred -u /var/log/auth.log")}
        self.assertEqual(set(tools), set(ttp.CATEGORIES))
        for n, (exe, cmd) in enumerate(tools.values()):
            self.proc(300 + n, exe, cmd)
        got = {f["target"]["category"]: (f["kind"], attack.technique_ids(f["kind"], f["target"])) for f in self.sweep()}
        self.assertEqual(got, {c: ("attack_tool", list(ttp.CATEGORIES[c][1])) for c in tools})

    def test_sudo_does_not_hide_who_logged_in(self):
        self.proc(201, "/tmp/pspy64", "pspy64", uid=0, luid=1001)
        f = self.sweep()[0]
        self.assertEqual((f["target"]["user"], f["sev"]), ("test", "high"))
        self.assertTrue(f["target"]["unambiguous"])

    def test_an_administrator_auditing_is_only_told(self):
        self.priv["alice"] = "admin"
        self.proc(202, "/usr/bin/hydra", "hydra -l root -P p.txt ssh://10.0.0.9", uid=1000)
        f = self.sweep()[0]
        self.assertEqual((f["sev"], f["target"]["alert_only"]), ("med", True))
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertFalse(f["target"]["unambiguous"])

    def test_a_service_account_running_a_scanner(self):
        self.units[203] = "php8.2-fpm.service"
        self.proc(203, "/tmp/m", "m -p 22 --rate 100000 0.0.0.0/0", uid=33, luid=4294967295)
        f = self.sweep(services=("php8.2-fpm.service",))
        self.assertEqual(f, [])      # el servicio ya estaba al sellar: su programa, no una herramienta suya
        sensors._cpu_seen.clear()
        f = self.sweep()[0]
        self.assertEqual((f["target"]["context"], f["target"]["user"], f["sev"]), ("service", "www-data", "high"))

    def test_containers_are_judged_elsewhere(self):
        self.boxed.add(204)
        self.proc(204, "/usr/bin/nmap", "nmap -sS 10.0.0.0/24")
        self.assertEqual(self.sweep(), [])

    def test_a_normal_program_is_not_a_tool(self):
        self.proc(205, "/usr/bin/curl", "curl -L http://example.com/x")
        self.assertEqual(self.sweep(), [])


class Chain(unittest.TestCase):
    def test_an_unambiguous_tool_confirms_alone_a_tunnel_needs_another_class(self):
        brute = {"cls": "exec", "sev": 3, "kind": "attack_tool", "u": True}
        tunnel = {"cls": "exec", "sev": 3, "kind": "attack_tool"}
        self.assertTrue(intrusion.confirmed([brute], "user"))
        self.assertFalse(intrusion.confirmed([tunnel], "user"))
        self.assertTrue(intrusion.confirmed([tunnel, {"cls": "access", "sev": 3, "kind": "login_users"}], "user"))
        self.assertFalse(intrusion.confirmed([brute], "admin"))


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · lim-red, L2-4: Landlock con lecturas, con UDP (ABI 10) y con recuperación segura sin la auditoría de Landlock.

  · lecturas: todo menos las casas de las personas (/home, /root), salvo las que el servicio usa de verdad;
  · UDP con ABI ≥ 10 (bind al 0 y connect/send a lo aprendido y al 53); UDP antes de la 10 y las IP: el perfil de salida;
  · Linux < 6.15: un arranque de prueba bajo la auditoría del núcleo, y solo se AMPLÍA con lo que el paquete o la
    configuración de root declaran; lo que pide un intruso con la cuenta del servicio no lo legitima nadie."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import landlock  # noqa: E402

W = landlock.WRITE_RIGHTS


class Reads(unittest.TestCase):
    def test_everything_but_the_homes_of_people_unless_used(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        for d in ("etc", "usr", "var", "home", "root", "srv", "tmp"):
            os.makedirs(os.path.join(root, d))
        os.symlink("usr/bin", os.path.join(root, "bin"))   # /usr fusionado: lo cubre su destino
        got = landlock.read_paths(["/home/web/public_html/index.php", "/usr/sbin/nginx"], root=root)
        self.assertIn("/etc", got)
        self.assertIn("/srv", got)
        self.assertNotIn("/home", got)
        self.assertNotIn("/root", got)
        self.assertNotIn("/bin", got)
        self.assertIn("/home/web", got)          # la casa de cuenta que usa (sus raíces web)
        self.assertNotIn("/home/ana", got)

    def test_the_plan_carries_the_read_rules(self):
        policy = {"handled_fs": int(landlock.HANDLED | landlock.FS_READ_FILE | landlock.FS_READ_DIR),
                  "paths": [["/etc", int(landlock.FS_READ_FILE | landlock.FS_READ_DIR)]], "net": True}
        hfs, _hn, _size, rules = landlock.ll_plan(policy, 1)
        self.assertTrue(hfs & landlock.FS_READ_FILE)
        self.assertIn((landlock.RULE_PATH_BENEATH, "/etc", landlock.FS_READ_FILE | landlock.FS_READ_DIR), rules)


class Udp(unittest.TestCase):
    POLICY = {"net": True, "bind": [80], "connect": [443, 53], "udp_connect": [53, 123], "udp_bind": [], "paths": []}

    def test_abi_10_limits_udp(self):
        _hfs, hn, _s, rules = landlock.ll_plan(self.POLICY, 10)
        self.assertTrue(hn & landlock.NET_BIND_UDP and hn & landlock.NET_CONNECT_SEND_UDP)
        self.assertIn((landlock.RULE_NET_PORT, 0, landlock.NET_BIND_UDP), rules)          # el efímero
        self.assertIn((landlock.RULE_NET_PORT, 53, landlock.NET_CONNECT_SEND_UDP), rules)
        self.assertIn((landlock.RULE_NET_PORT, 123, landlock.NET_CONNECT_SEND_UDP), rules)

    def test_older_abis_only_tcp(self):
        _hfs, hn, _s, rules = landlock.ll_plan(self.POLICY, 6)
        self.assertEqual(hn, landlock.NET_BIND_TCP | landlock.NET_CONNECT_TCP)
        self.assertFalse([r for r in rules if r[2] & (landlock.NET_BIND_UDP | landlock.NET_CONNECT_SEND_UDP)])
        _hfs, hn, _s, _r = landlock.ll_plan(dict(self.POLICY, _no_udp=True), 10)   # la vuelta atrás del lanzador
        self.assertFalse(hn & landlock.NET_BIND_UDP)

    def test_the_proposal_says_who_limits_udp_and_ip(self):
        pol = {"paths": [], "bind": [80], "connect": [443], "reads": ["/etc"], "egress_enforced": False}
        _t, why = landlock.proposal_text("nginx.service", pol, [80], 6)
        self.assertIn("perfil de salida", why)
        self.assertIn("/home", why)


def _rec(t, serial, body):
    return (t, str(serial), body)


class Trial(unittest.TestCase):
    MAIN = 4100

    def records(self):
        return [
            # el proceso principal abre para escribir un registro nuevo: EACCES (Landlock)
            _rec("SYSCALL", 1, f"arch=c00000b7 syscall=56 success=no exit=-13 a0=ffffff9c a1=1 a2=441 a3=1b6 "
                               f"pid={self.MAIN} uid=0 comm=\"nginx\" exe=\"/usr/sbin/nginx\" key=\"arx-lltrial\""),
            _rec("CWD", 1, 'cwd="/"'),
            _rec("PATH", 1, 'item=0 name="/var/log/nginx-new/" nametype=PARENT'),
            _rec("PATH", 1, 'item=1 name="/var/log/nginx-new/error.log" nametype=CREATE'),
            # lo mismo negado por SELinux: no cuenta
            _rec("SYSCALL", 2, f"arch=c00000b7 syscall=56 success=no exit=-13 a2=0 pid={self.MAIN}"),
            _rec("AVC", 2, "avc:  denied  { read } for pid=4100"),
            _rec("PATH", 2, 'item=0 name="/etc/selinux-only" nametype=NORMAL'),
            # un worker (otro pid): no cuenta
            _rec("SYSCALL", 3, "arch=c00000b7 syscall=221 success=no exit=-13 pid=4200"),
            _rec("PATH", 3, 'item=0 name="/bin/sh" nametype=NORMAL'),
            # el principal intenta escribir donde quiere el intruso
            _rec("SYSCALL", 4, f"arch=c00000b7 syscall=56 success=no exit=-13 a2=241 pid={self.MAIN}"),
            _rec("PATH", 4, 'item=1 name="/srv/loot/x" nametype=CREATE'),
            # y conectar a un puerto (SOCKADDR de AF_INET al 4444)
            _rec("SYSCALL", 5, f"arch=c00000b7 syscall=203 success=no exit=-13 pid={self.MAIN}"),
            _rec("SOCKADDR", 5, "saddr=0200115C0A000001"),
        ]

    def test_only_what_landlock_denied_to_the_main_process(self):
        got = landlock.trial_denials(self.records(), self.MAIN, machine="aarch64")
        self.assertIn({"op": "write", "path": "/var/log/nginx-new/error.log", "create": True}, got)
        self.assertIn({"op": "write", "path": "/srv/loot/x", "create": True}, got)
        self.assertIn({"op": "connect", "port": 4444}, got)
        self.assertFalse([d for d in got if d.get("path") in ("/etc/selinux-only", "/bin/sh")])

    def test_only_what_root_or_the_package_declares_widens_it(self):
        old = {"paths": [["/var/log/nginx", int(W)]], "connect": [443], "bind": [80]}
        new = {"paths": [["/var/log/nginx", int(W)], ["/var/log/nginx-new", int(W)]], "connect": [443], "bind": [80]}
        denials = landlock.trial_denials(self.records(), self.MAIN, machine="aarch64")
        legit, rest = landlock.heal_plan(denials, old, new, "/usr/sbin/nginx", dac=lambda d: True,
                                         package_of=lambda p: None)
        self.assertEqual([d["path"] for d in legit], ["/var/log/nginx-new/error.log"])
        self.assertEqual(sorted(str(d.get("path") or d.get("port")) for d in rest), ["/srv/loot/x", "4444"])

    def test_a_file_of_the_service_package_is_legitimate(self):
        d = {"op": "exec", "path": "/usr/lib/nginx/helper", "create": False}
        legit, rest = landlock.heal_plan([d], {"paths": []}, {"paths": []}, "/usr/sbin/nginx", dac=lambda d: True,
                                         package_of=lambda p: "nginx" if p.startswith(("/usr/lib/nginx", "/usr/sbin",
                                                                                         "/usr/bin")) else None)
        self.assertEqual(legit, [d])
        widened = landlock._widened({"paths": []}, legit)
        self.assertIn(["/usr/lib/nginx/helper", int(landlock.FS_EXECUTE)], widened["paths"])

    def test_what_the_normal_permissions_deny_is_not_landlock(self):
        d = {"op": "write", "path": "/var/log/nginx-new/error.log", "create": True}
        legit, rest = landlock.heal_plan([d], {"paths": []}, {"paths": [["/var/log/nginx-new", int(W)]]},
                                         "/usr/sbin/nginx", dac=lambda d: False, package_of=lambda p: None)
        self.assertEqual((legit, rest), ([], []))

    def test_heal_widens_and_never_removes(self):
        applied = []
        old = {"unit": "nginx.service", "paths": [["/var/log/nginx", int(W)]], "connect": [443], "bind": [80]}
        new = dict(old, paths=old["paths"] + [["/var/log/nginx-new", int(W)]])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "nginx.service.d"))
        with open(os.path.join(d, "nginx.service.d", landlock.LAUNCHER), "w") as f:
            f.write(f"POLICY = {old!r}\n")
        calls = []
        with mock.patch.object(landlock, "UNITS_DIR", d), \
                mock.patch.object(landlock, "_trial", lambda u, s, r, rec: landlock.trial_denials(
                    self.records(), self.MAIN, machine="aarch64")), \
                mock.patch.object(landlock, "_apply_policy", lambda u, p: applied.append(p) or True), \
                mock.patch.object(landlock, "_orig_exe", lambda u: "/usr/sbin/nginx"), \
                mock.patch("arx.modules.noexec._systemctl", lambda *a: calls.append(a) or
                           type("R", (), {"returncode": 0})()), \
                mock.patch("arx.modules.response.record", lambda *a, **k: None):
            f = landlock.trial_and_heal("nginx.service", {"User": ""}, dac=lambda d: True,
                                        package_of=lambda p: None, rebuild=lambda u: (new, ""))
        self.assertEqual(f["kind"], "landlock_healed")
        (pol,) = applied
        self.assertIn(["/var/log/nginx-new", int(W)], pol["paths"])
        self.assertIn(["/var/log/nginx", int(W)], pol["paths"])             # nada se quita
        self.assertNotIn("/srv/loot", str(pol["paths"]))                     # lo del intruso, no
        self.assertIn(("restart", "nginx.service"), calls)

    def test_without_anything_legitimate_the_confinement_stays_and_says_what_was_denied(self):
        old = {"unit": "app.service", "paths": [], "connect": [443], "bind": [80]}
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "app.service.d"))
        with open(os.path.join(d, "app.service.d", landlock.LAUNCHER), "w") as f:
            f.write(f"POLICY = {old!r}\n")
        recs = [r for r in self.records() if r[1] in ("4", "5")]
        with mock.patch.object(landlock, "UNITS_DIR", d), \
                mock.patch.object(landlock, "_trial", lambda u, s, r, rec: landlock.trial_denials(
                    recs, self.MAIN, machine="aarch64")), \
                mock.patch.object(landlock, "_apply_policy", lambda u, p: self.fail("never widened")), \
                mock.patch.object(landlock, "_orig_exe", lambda u: "/srv/app/run.py"):
            f = landlock.trial_and_heal("app.service", {"User": ""}, dac=lambda d: True,
                                        package_of=lambda p: None, rebuild=lambda u: (dict(old), ""))
        self.assertEqual((f["kind"], f["sev"]), ("landlock_suspect", "high"))
        self.assertIn("/srv/loot/x", f["detail"])


if __name__ == "__main__":
    unittest.main()

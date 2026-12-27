"""0.1.2 · lim-red, L2-4: Landlock con lecturas, con UDP (ABI 10) y con recuperación segura sin la auditoría de Landlock.

  · lecturas: todo menos las casas de las personas (/home, /root), salvo las que el servicio usa de verdad;
  · UDP con ABI ≥ 10 (bind al 0 y connect/send a lo aprendido y al 53); UDP antes de la 10 y las IP: el perfil de salida;
  · Linux < 6.15: un arranque de prueba bajo la auditoría del núcleo, y solo se AMPLÍA con lo que el paquete o la
    configuración de root declaran; lo que pide un intruso con la cuenta del servicio no lo legitima nadie."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import auditnl, landlock, landtrace  # noqa: E402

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

    def test_landlock_own_records_without_any_syscall_record(self):
        # Fedora («-a task,never»): ningún SYSCALL; con ABI 7+ queda lo que registra Landlock en el dominio del lanzador
        recs = [_rec("1424", 9, 'domain=15a2ce60d status=allocated mode=enforcing pid=3503 uid=0 '
                                'exe="/usr/bin/python3.14" comm="python3"'),
                _rec("1423", 10, 'domain=15a2ce60d blockers=fs.write_file path="/var/log/nginx-lr/error.log" '
                                 'dev="vda2" ino=6194'),
                _rec("1423", 11, 'domain=15a2ce60d blockers=net.connect_tcp daddr=127.0.0.1 dest=8080'),
                _rec("1423", 12, 'domain=99 blockers=fs.write_file path="/srv/other"')]   # otro dominio: no
        got = landlock.trial_denials(recs, 3503, machine="aarch64", exes={"/usr/bin/python3.14"})
        self.assertEqual(got, [{"op": "write", "path": "/var/log/nginx-lr/error.log", "create": False,
                                "landlock": True}, {"op": "connect", "port": 8080, "landlock": True}])
        # revisión (ronda 2): el dominio lo creó OTRO proceso con el mismo programa (no el principal): nada
        self.assertEqual(landlock.trial_denials(recs, 4242, machine="aarch64", exes={"/usr/bin/python3.14"}), [])
        self.assertEqual(landlock.trial_denials(recs, 0, machine="aarch64", exes={"/usr/bin/python3.14"}), [])
        old = {"paths": []}
        new = {"paths": [["/var/log/nginx-lr", int(W)]]}
        legit, rest = landlock.heal_plan(got, old, new, "/usr/bin/nginx", dac=lambda d: False,
                                         package_of=lambda p: None)
        self.assertEqual([d.get("path") for d in legit], ["/var/log/nginx-lr/error.log"])   # sin mirar el DAC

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


class TrialOnce(unittest.TestCase):
    """Revisión #5: la prueba no se repite en cada barrido (cada reinicio de la prueba es otra invocación)."""

    def test_four_sweeps_one_trial(self):
        import time as _t
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.environ["ARX_CONFIG_DIR"] = d
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in env.items()])
        inv, trials = {"n": 1}, []

        def fake_show(unit, keys=()):
            mono = _t.monotonic()
            return {"ActiveState": "failed", "SubState": "failed", "Result": "exit-code", "NRestarts": "0",
                    "InvocationID": f"inv{inv['n']}", "ExecMainCode": "1", "ExecMainPID": "0", "MainPID": "0",
                    "ExecMainStartTimestampMonotonic": str(int((mono - 5) * 1e6)),
                    "ExecMainExitTimestampMonotonic": str(int((mono - 4) * 1e6)), "ActiveEnterTimestampMonotonic": "0",
                    "Type": "simple"}

        def fake_trial(unit, show):
            trials.append(show["InvocationID"])
            inv["n"] += 1
            return {"kind": "landlock_suspect", "sev": "high"}
        with mock.patch.object(landlock, "applied", lambda: ["landlock:app.service"]), \
                mock.patch.object(landlock, "_show", fake_show), mock.patch.object(landlock, "available", lambda: 6), \
                mock.patch.object(landlock, "landlock_evidence", lambda *a, **k: False), \
                mock.patch.object(landlock, "_follow_exec_start", lambda unit, mark, text=None: False), \
                mock.patch.object(landlock, "_stale_binary", lambda pid: False), \
                mock.patch.object(landlock, "_quiet_trial", fake_trial), \
                mock.patch.object(landlock, "filter_sweep", lambda *a, **k: []):
            for _ in range(4):
                landlock._check["at"] = -1e9
                inv["n"] += 1   # cada barrido, el servicio vuelve a fallar con otra invocación
                landlock.sweep(now=_t.monotonic())
        self.assertEqual(len(trials), 1, trials)


class HealOnlyWhatIsLegit(unittest.TestCase):
    def test_widened_is_old_plus_exactly_the_covering_rules(self):
        old = {"paths": [["/var/log/nginx", int(W)]], "bind": [80], "connect": [443]}
        learned = {"paths": [["/var/log/nginx", int(W)], ["/var/log/nginx-lr", int(W)],
                             ["/var/www/html/uploads/evil", int(W)]], "bind": [], "connect": [443]}
        d = {"op": "write", "path": "/var/log/nginx-lr/error.log", "create": False}
        out = landlock._widened(old, [d], learned)
        self.assertIn(["/var/log/nginx-lr", int(W)], out["paths"])
        self.assertNotIn(["/var/www/html/uploads/evil", int(W)], out["paths"])   # lo sembrable no entra
        self.assertEqual(out["bind"], [80])                                        # nada se pierde


class AuditNetlink(unittest.TestCase):

    def test_task_never_is_held_during_the_trial_and_put_back(self):
        # revisión #7: nunca «-a task,always» (registraría cada llamada de cada tarea); el «never» se quita y se repone
        import shutil
        import struct
        import tempfile
        self.assertFalse(hasattr(auditnl, "task_always_data"))
        never = auditnl._pack(auditnl.AUDIT_FILTER_TASK, auditnl.AUDIT_NEVER, [])
        keyed = auditnl.rule_data(0, "arx-lltrial", machine="aarch64")
        msgs = b"".join(struct.pack("=IHHII", 16 + len(b), auditnl.AUDIT_LIST_RULES, 2, 1, 0) + b for b in (never, keyed))
        rules = auditnl.parse_rules(msgs)
        self.assertTrue(auditnl.has_task_never(rules))
        self.assertEqual([r["key"] for r in rules], [None, "arx-lltrial"])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        kernel = {never}
        calls = []

        def fake_rule(add, data):
            calls.append((add, data))
            (kernel.add if add else kernel.discard)(data)
            return True
        enabled = {"on": 0}

        def fake_set(on):
            enabled["on"] = on
            return True
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}), mock.patch.object(auditnl, "rule", fake_rule), \
                mock.patch.object(auditnl, "status", lambda: {"enabled": enabled["on"], "failure": 1}), \
                mock.patch.object(auditnl, "set_enabled", fake_set), \
                mock.patch.object(auditnl, "list_rules",
                                  lambda: auditnl.parse_rules(b"".join(struct.pack("=IHHII", 16 + len(b),
                                                                                    auditnl.AUDIT_LIST_RULES, 2, 1, 0)
                                                                       + b for b in kernel))):
            held = auditnl.hold_task_never()
            self.assertEqual(held, [never])
            self.assertEqual(kernel, set())
            self.assertTrue(os.path.exists(auditnl._held_path()))       # apuntado antes de quitarlo
            self.assertEqual(auditnl.restore_held(), 1)                  # Arx cayó a mitad: al arrancar, de vuelta
            self.assertEqual(kernel, {never})
            self.assertFalse(os.path.exists(auditnl._held_path()))
            self.assertEqual(auditnl.restore_held(), 0)
            # revisión (ronda 2): el encendido de la auditoría también se apunta y se deshace si Arx cae
            h = auditnl.hold(True)
            self.assertEqual((enabled["on"], kernel), (1, set()))
            self.assertTrue(json.load(open(auditnl._held_path()))["turned_on"])
            auditnl.restore_held()
            self.assertEqual((enabled["on"], kernel), (0, {never}))
            self.assertTrue(h["turned_on"])

    """Sin auditd: la regla y el multicast de la auditoría del núcleo, por netlink."""

    def test_no_trial_when_a_lost_record_panics_the_kernel(self):
        # revisión (ronda 2): «-f 2» hace de un registro perdido un pánico: la prueba no lo arriesga
        calls = []
        with mock.patch.object(auditnl, "status", lambda: {"enabled": 1, "failure": 2}), \
                mock.patch.object(auditnl, "available", lambda: True), \
                mock.patch.object(auditnl, "rule", lambda add, d: calls.append(add) or True), \
                mock.patch.object(landtrace, "start", lambda unit: None), \
                mock.patch.object(landlock, "_auditctl", lambda *a, **k: calls.append("auditctl") or True):
            self.assertIsNone(landlock._trial("x.service", {"User": "root"}))
        self.assertEqual(calls, [])

    def test_stopping_the_service_puts_the_audit_back(self):
        from arx.modules import service
        seen = []
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(auditnl, "restore_held", lambda: seen.append("held") or 0), \
                mock.patch.object(auditnl, "remove_key", lambda key: seen.append(key) or 0), \
                mock.patch.object(service, "_final_beat", lambda *a: None), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(d, "planned")):
            open(service.PLANNED_STOP, "w").close()
            service.stopped(env={})
        self.assertEqual(seen, [landlock.TRIAL_KEY, "held"])

    def test_the_rule_is_what_auditctl_would_send(self):
        import struct
        data = auditnl.rule_data(33, "arx-lltrial", machine="aarch64")
        self.assertEqual(len(data), 12 + 4 * 64 * 4 + 4 + len("arx-lltrial"))
        flags, action, count = struct.unpack_from("=III", data, 0)
        self.assertEqual((flags, action, count), (auditnl.AUDIT_FILTER_EXIT, auditnl.AUDIT_ALWAYS, 5))
        mask = struct.unpack_from("=64I", data, 12)
        self.assertTrue(all(m == 0xFFFFFFFF for m in mask))                       # -S all
        fields = struct.unpack_from("=5I", data, 12 + 256)
        values = struct.unpack_from("=5I", data, 12 + 512)
        self.assertEqual(fields, (auditnl.AUDIT_ARCH, auditnl.AUDIT_EXIT, auditnl.AUDIT_UID, auditnl.AUDIT_PPID,
                                  auditnl.AUDIT_FILTERKEY))
        # exit=-EACCES y, revisión ronda 2, ppid=1: solo el principal del servicio
        self.assertEqual(values, (0xC00000B7, 0xFFFFFFF3, 33, 1, len("arx-lltrial")))
        rules = auditnl.parse_rules(struct.pack("=IHHII", 16 + len(data), auditnl.AUDIT_LIST_RULES, 2, 1, 0) + data)
        self.assertEqual(rules[0]["key"], "arx-lltrial")   # ppid es un número, no texto en buf
        self.assertTrue(data.endswith(b"arx-lltrial"))

    def test_a_multicast_record_becomes_what_the_trial_reads(self):
        import struct
        body = b"audit(1797310531.793:2028): arch=c00000b7 syscall=56 success=no exit=-13 pid=7 ppid=1"
        msg = struct.pack("=IHHII", 16 + len(body), 1300, 0, 0, 0) + body
        self.assertEqual(auditnl.parse_stream(msg), [("1300", "2028", "arch=c00000b7 syscall=56 success=no "
                                                                         "exit=-13 pid=7 ppid=1")])


if __name__ == "__main__":
    unittest.main()

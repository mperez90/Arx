"""Arx · núcleo: respuesta: decisión por tipo, salvaguardas y sesiones vivas.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, legacy_signals, setUpModule, system_binaries, tearDownModule  # noqa: E402,F401
from arx import runcmd  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


@_fakeproc.isolated
class ResponseTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.response = response

    def test_tier_classification(self):
        self.assertEqual(self.response.classify({"kind": "integrity"})["tier"], 2)
        self.assertEqual(self.response.classify({"kind": "listen_ports"})["tier"], 1)
        self.assertEqual(self.response.classify({"kind": "gauge"})["tier"], 0)
        # binario nuevo: desde /tmp se suspende; de sistema (sev low) solo se observa (B9)
        self.assertEqual(self.response.classify({"kind": "executables", "sev": "high"})["tier"], 1)
        self.assertEqual(self.response.classify({"kind": "executables", "sev": "low"})["tier"], 0)

    def test_incident_preserves_exec_identity_and_containment_reason(self):
        target = {"pid": 4242, "start": 987654321, "exe": "/dev/shm/arx-b59-00",
                  "alert_only": True,
                  "alert_reason": "process already exited; retroactive containment is unavailable"}
        outcome = self.response.handle({"kind": "unexpected_exec", "sev": "high",
                                        "detail": "fanotify preserved its exec identity",
                                        "target": target}, cfg={})
        self.assertEqual(outcome["target"], target)
        incident = json.loads(self.response._incidents_path().read_text().splitlines()[-1])
        self.assertEqual(incident["kind"], "incident")
        self.assertEqual(incident["finding_kind"], "unexpected_exec")
        self.assertEqual(incident["target"], target)

    def test_pending_and_authorize(self):
        self.response.handle({"kind": "integrity", "sev": "high", "detail": "passwd cambió"})
        pend = self.response.list_pending()
        self.assertEqual(len(pend), 1)
        self.assertIsNotNone(self.response.authorize_pending(pend[0]["id"]))
        self.assertEqual(self.response.list_pending(), [])

    def test_block_auto_expiry(self):
        now = datetime.now(timezone.utc)
        self.response._save_blocks([])
        self.response.register_block({"detail": "p4444"}, {"tool": "ufw", "port": 4444, "proto": "tcp"},
                                     ttl_min=60, now=now)
        self.assertEqual(self.response.expire_blocks(now=now + timedelta(minutes=30)), [])
        self.assertEqual(len(self.response.expire_blocks(now=now + timedelta(minutes=61))), 1)
        self.assertEqual(self.response._load_blocks(), [])

    def test_unblock_lifts_a_temporary_ip_block_now(self):
        """F3: no había vía de operador para levantar un bloqueo IP antes de los 60 min (accept lo
        rechazaba y el nft delete manual se auto-reponía). unblock lo revierte ya, lo registra y,
        como al expirar, si reaparece escala al humano en vez de re-bloquear."""
        now = datetime.now(timezone.utc)
        self.response._save_blocks([])
        self.response.handle({"kind": "auth_bruteforce", "sev": "high", "detail": "42 fallos ssh",
                              "target": {"ip": "203.0.113.66"}})
        fp = next(iter(self.response.load_findings()))
        self.response.register_block({"kind": "auth_bruteforce", "detail": "42 fallos ssh"},
                                     {"tool": "nft_ip", "ip": "203.0.113.66"}, ttl_min=60, now=now)
        ran = []
        with mock.patch.object(self.response, "_is_linux_root", lambda: True), \
                mock.patch.object(self.response.subprocess, "run", lambda *a, **k: ran.append(a[0])):
            ok, msg = self.response.unblock("203.0.113.66", now=now + timedelta(minutes=5))
        self.assertTrue(ok, msg)
        self.assertEqual(ran, [["nft", "delete", "element", "inet", "arx", "block_ipv4",
                                "{ 203.0.113.66 }"]])
        self.assertEqual(self.response._load_blocks(), [])
        self.assertTrue(self.response.load_findings()[fp]["blocked_before"])  # si vuelve: escala
        # por huella (prefijo), como accept: la que el operador ve en el listado de `arx unblock`
        self.response.register_block({"kind": "port_scan", "detail": "scan"},
                                     {"tool": "nft_ip", "ip": "198.51.100.7"}, ttl_min=60, now=now)
        new_fp = self.response._load_blocks()[0]["fp"]
        with mock.patch.object(self.response, "_is_linux_root", lambda: True), \
                mock.patch.object(self.response.subprocess, "run", lambda *a, **k: None):
            ok, _ = self.response.unblock(new_fp[:10])
        self.assertTrue(ok)
        self.assertEqual(self.response._load_blocks(), [])
        # sin coincidencias / cuenta (eso es unlock) / ambigua
        ok, msg = self.response.unblock("192.0.2.99")
        self.assertFalse(ok)
        self.assertIn("bloqueo", msg)
        self.response._save_blocks([{"fp": "aaa111", "detail": "cuenta",
                                     "revert": {"tool": "usermod", "user": "u", "uid": 1000},
                                     "expires_at": None}])
        ok, msg = self.response.unblock("aaa")
        self.assertFalse(ok)
        self.assertIn("unlock", msg)


class ResponseSafetyTests(unittest.TestCase):
    """Salvaguardas contra el auto-daño: Arx no debe tumbar su propio servidor."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(" ".join(argv))
            return R()
        for target, value in [("_is_linux_root", lambda: True), ("_ufw_active", lambda: True),
                              ("ssh_ports", lambda: {22})]:
            self._patch(response, target, value)
        self._patch(response, "_ufw_has_port_rule", lambda port: False)
        self._patch(runcmd, "tool", lambda c: "/usr/sbin/ufw" if c == "ufw" else None)
        self._patch(response.subprocess, "run", fake_run)

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _port(self, port):
        return {"kind": "listen_ports", "sev": "high", "detail": f"nuevo en listen_ports: tcp {port} all",
                "target": {"proto": "tcp", "port": port, "exposed": "all"},
                "set": "listen_ports", "item": f"tcp {port} all"}

    def test_ssh_port_never_blocked(self):
        o = self.r.handle(self._port(22), enforce=True, cfg={})
        self.assertEqual(self.calls, [])
        self.assertEqual(o["tier"], 0)
        self.assertIn("SSH", o["status"])

    def test_out_of_bounds_port_never_blocked(self):
        self.r.handle(self._port(8443), enforce=True, cfg={"out_of_bounds": "8443, /srv/app"})
        self.assertEqual(self.calls, [])

    def test_same_finding_blocks_once_and_records_once(self):
        f = self._port(4444)
        outs = [self.r.handle(f, enforce=True, cfg={}) for _ in range(3)]
        self.assertEqual(self.calls, ["ufw prepend deny 4444/tcp comment arx"])   # 0.1.2 · estado: «arx» (7d)
        self.assertEqual([o["new"] for o in outs], [True, False, False])
        self.assertIn("ya contenido", outs[-1]["status"])
        inc = (self.r.config.state_dir() / "incidents.jsonl").read_text().splitlines()
        self.assertEqual(len(inc), 2)  # nuevo + cambio de estado (bloqueado→ya contenido), no 3

    def test_reappears_after_expiry_escalates_not_reblocks(self):
        f = self._port(4444)
        self.r.handle(f, enforce=True, cfg={})
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)
        self.calls.clear()
        o = self.r.handle(f, enforce=True, cfg={}, now=later)
        self.assertEqual(self.calls, [])  # nada de re-bloqueo en bucle
        self.assertEqual(o["tier"], 2)
        self.assertTrue(self.r.list_pending())

    def test_breaker_stops_automation(self):
        # 0.1.0: el freno es por clase (los puertos son «net») además de por origen y del techo total
        limit = self.r.CLASS_LIMIT["net"]
        for port in range(5001, 5001 + limit + 2):
            o = self.r.handle(self._port(port), enforce=True, cfg={})
        self.assertEqual(len(self.calls), limit)
        self.assertIn("FRENO", o["status"])

    def test_inactive_ufw_is_not_faked(self):
        self._patch(self.r, "_ufw_active", lambda: False)
        self._patch(runcmd, "tool",  # host sin nft: solo ufw inactivo
                    lambda c: "/usr/sbin/ufw" if c == "ufw" else None)
        o = self.r.handle(self._port(4444), enforce=True, cfg={})
        self.assertEqual(self.calls, [])
        self.assertIn("INACTIVO", o["status"])

    def test_revert_only_known_shapes(self):
        self.assertEqual(self.r._revert_argv({"tool": "ufw", "port": 80, "proto": "tcp"}),
                         ["ufw", "delete", "deny", "80/tcp"])
        self.assertEqual(self.r._revert_argv("ufw delete deny 80/tcp"), ["ufw", "delete", "deny", "80/tcp"])
        self.assertIsNone(self.r._revert_argv("rm -rf / ; ufw delete deny 80/tcp"))
        self.assertIsNone(self.r._revert_argv({"tool": "sh", "port": 80, "proto": "tcp"}))

    def test_gauge_fingerprint_stable_across_values(self):
        a = {"kind": "gauge", "detail": "load1=3.1 …", "fp_key": "gauge|load1"}
        b = {"kind": "gauge", "detail": "load1=4.7 …", "fp_key": "gauge|load1"}
        self.assertEqual(self.r.fingerprint(a), self.r.fingerprint(b))


@_fakeproc.isolated
@legacy_signals
class AdminLockoutTests(unittest.TestCase):
    """Pase lo que pase, siempre debe quedar alguien que pueda administrar el servidor."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response

    def test_a_regular_account_can_always_be_locked(self):
        with mock.patch.object(self.r, "_admin_accounts", lambda: {"root", "ana"}), \
             mock.patch.object(self.r, "_can_log_in", lambda u: False):
            self.assertFalse(self.r._leaves_no_admin("mallory"))

    def test_last_admin_with_access_is_protected(self):
        with mock.patch.object(self.r, "_admin_accounts", lambda: {"root", "ana"}), \
             mock.patch.object(self.r, "_can_log_in", lambda u: False):
            self.assertTrue(self.r._leaves_no_admin("ana"))

    def test_admin_with_another_admin_available_can_be_locked(self):
        with mock.patch.object(self.r, "_admin_accounts", lambda: {"root", "ana"}), \
             mock.patch.object(self.r, "_can_log_in", lambda u: u == "root"):
            self.assertFalse(self.r._leaves_no_admin("ana"))

    def test_can_log_in_reads_shadow(self):
        import types
        today = int(time.time() // 86400)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, ".ssh"))
        pw = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_dir=d))
        pw.start()
        self.addCleanup(pw.stop)
        rows = {"con-clave": ["u", "$6$abc", "", "", "", "", "", ""],
                "bloqueada": ["u", "!$6$abc", "", "", "", "", "", ""],
                "caducada": ["u", "$6$abc", "", "", "", "", "", str(today - 1)],
                "vigente": ["u", "$6$abc", "", "", "", "", "", str(today + 9)]}
        with mock.patch.object(self.r, "_shadow_entry", rows.get):
            self.assertTrue(self.r._can_log_in("con-clave"))
            self.assertFalse(self.r._can_log_in("bloqueada"))
            self.assertFalse(self.r._can_log_in("caducada"))
            self.assertTrue(self.r._can_log_in("vigente"))
            self.assertFalse(self.r._can_log_in("no-existe"))
            # contraseña bloqueada, pero con llave SSH (una imagen de nube): sí puede entrar
            open(os.path.join(d, ".ssh", "authorized_keys"), "w").write("ssh-ed25519 AAAA x\n")
            self.assertTrue(self.r._can_log_in("bloqueada"))

    @unittest.skipUnless(sys.platform.startswith("linux"), "/proc")
    def test_a_zombie_is_not_a_survivor(self):
        """Ya murió. Decir "sigue vivo" sería falso y el dueño perdería el tiempo buscándolo."""
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        self.addCleanup(os.waitpid, pid, 0)
        for _ in range(50):
            if self.r._is_zombie(pid):
                break
            time.sleep(0.05)
        self.assertTrue(self.r._is_zombie(pid))
        self.assertNotIn(pid, [p["pid"] for p in self.r._account_processes(os.getuid())])
        self.assertFalse(self.r._is_zombie(os.getpid()))

    def test_sessions_of_a_system_uid_are_never_closed(self):
        with mock.patch.object(self.r, "_account_processes") as procs, \
             mock.patch.object(self.r.os, "kill") as kill:
            self.assertEqual(self.r._close_sessions(0), ([], []))
            self.assertEqual(self.r._close_sessions(120), ([], []))
        procs.assert_not_called()
        kill.assert_not_called()

    def test_close_sessions_spares_itself_and_reports_survivors(self):
        me = os.getpid()
        with mock.patch.object(self.r, "_account_processes",
                               lambda uid: [{"pid": me, "cmd": "arx", "birth": 1}, {"pid": 91, "cmd": "evil", "birth": 2}]), \
             mock.patch.object(self.r.os, "kill") as kill, \
             mock.patch.object(self.r.time, "sleep"):
            closed, alive = self.r._close_sessions(1001)
        self.assertEqual({c.args[0] for c in kill.call_args_list}, {91})  # nunca a sí mismo
        self.assertEqual(closed, [])  # 91 sigue en la lista simulada: no se finge cerrado
        self.assertEqual(alive, [91])


class LiveSessionTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.modules import baseline, recon, response
        self.b, self.rc, self.r = baseline, recon, response
        import types
        p = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_uid=1001))
        p.start()
        self.addCleanup(p.stop)
        system_binaries(self)   # 0.1.2, 03-H1: el sshd del sistema, por su identidad
        for name, value in (("ssh_ports", lambda: {22}), ("logind_sessions", lambda uid=None, root=None: [])):
            p = mock.patch.object(response, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _check(self, who, conns, uids, user="ana", origin="203.0.113.9"):
        with mock.patch.object(self.b, "_login_users", lambda: who), \
             mock.patch.object(self.rc, "connection_owners", lambda: conns), \
             mock.patch.object(self.r, "_proc_uid", uids.get):
            return self.r.has_live_session(user, origin)

    def _sshd(self, pid=9, exe="/usr/sbin/sshd", ip="203.0.113.9", state="ESTABLISHED"):
        return {"remote_ip": ip, "state": state, "exe": exe, "pid": pid, "local_port": 22}

    def test_who_alone_is_not_enough(self):
        """0.1.2, 03-H3: con utempter un usuario escribe en utmp el origen que quiera: `who` no prueba nada."""
        with mock.patch.object(self.r, "logind_sessions", lambda uid=None, root=None: []):
            self.assertFalse(self._check(["ana@203.0.113.9"], [], {}))

    def test_the_root_monitor_counts_only_with_its_title(self):
        """`sshd: ana [priv]` nace antes que la sesión; solo root puede tener ese proceso."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        title = os.path.join(d, "cmdline")
        open(title, "wb").write(b"sshd: ana [priv]\0\0")
        real_open = open

        def fake_open(path, *a, **k):
            return real_open(title, *a, **k) if str(path).endswith("/cmdline") else real_open(path, *a, **k)
        with mock.patch("builtins.open", fake_open):
            with mock.patch.object(self.r, "_proc_uid", lambda p: 0):
                self.assertTrue(self.r._sshd_serves(9, "ana", 1001))
                self.assertFalse(self.r._sshd_serves(9, "bob", 1002))
            with mock.patch.object(self.r, "_proc_uid", lambda p: 3000):  # el mismo título, sin ser root
                self.assertFalse(self.r._sshd_serves(9, "ana", 1001))

    def test_session_without_terminal_is_seen_through_sshd(self):
        self.assertTrue(self._check([], [self._sshd()], {9: 1001}))
        self.assertTrue(self._check([], [self._sshd(exe="/usr/lib/openssh/sshd-session")], {9: 1001}))

    def test_someone_elses_process_proves_nothing(self):
        self.assertFalse(self._check([], [self._sshd()], {9: 2000}))
        self.assertFalse(self._check([], [self._sshd()], {}))

    def test_a_process_that_is_not_sshd_proves_nothing(self):
        self.assertFalse(self._check([], [self._sshd(exe="/tmp/sshd-falso")], {9: 1001}))

    def test_another_origin_proves_nothing(self):
        self.assertFalse(self._check(["ana@10.0.0.1"], [self._sshd(ip="10.0.0.1")], {9: 1001}))


class LocalPortTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response

    def _port(self, exposed):
        return {"kind": "listen_ports", "sev": "high", "detail": f"nuevo: tcp 5432 {exposed}",
                "target": {"proto": "tcp", "port": 5432, "exposed": exposed}}

    def test_a_local_only_port_is_only_watched(self):
        """Desde fuera no se llega: bloquearlo no protege nada y rompe lo que lo use."""
        self.assertEqual(self.r.classify(self._port("local"))["tier"], 0)

    def test_an_exposed_port_is_still_contained(self):
        self.assertEqual(self.r.classify(self._port("all"))["tier"], 1)


class ClassifyByProvenanceTests(unittest.TestCase):
    def setUp(self):
        from arx.modules import response
        self.r = response

    def test_verified_listener_only_alerts(self):
        f = {"kind": "listen_ports", "target": {"exposed": "all"}, "provenance": {"verified": True, "reason": "ok"}}
        self.assertEqual(self.r.classify(f)["tier"], 0)

    def test_unverified_listener_is_still_blocked(self):
        """Un programa desconocido que abre un puerto a la red: lo que haría una puerta trasera."""
        f = {"kind": "listen_ports", "target": {"exposed": "all"}, "provenance": {"verified": False}}
        self.assertEqual(self.r.classify(f)["tier"], 1)
        self.assertNotIn("confine", self.r.classify(f))

    def test_unverified_binary_without_harm_is_confined_and_with_harm_suspended(self):
        base = {"kind": "executables", "sev": "med", "provenance": {"verified": False}}
        self.assertTrue(self.r.classify(base).get("confine"))
        self.assertFalse(self.r.classify({**base, "harm": ["hidden path"]}).get("confine"))
        self.assertEqual(self.r.classify({**base, "harm": ["hidden path"]})["tier"], 1)

    def test_without_provenance_nothing_changes(self):
        self.assertEqual(self.r.classify({"kind": "executables", "sev": "low"})["tier"], 0)
        self.assertFalse(self.r.classify({"kind": "executables", "sev": "med"}).get("confine"))


class ContainerRootTests(unittest.TestCase):
    """Un contenedor que comparte el árbol de cgroups del host: los servicios se prueban anclados al PID 1."""

    def setUp(self):
        from arx.modules import provenance
        self.p = provenance

    def test_the_root_comes_from_pid_1(self):
        self.assertEqual(self.p.system_root("/init.scope"), "")
        self.assertEqual(self.p.system_root("/"), "")
        self.assertEqual(self.p.system_root("/system.slice/docker-abc.scope/init.scope"),
                         "system.slice/docker-abc.scope")

    def test_services_are_recognized_under_that_root(self):
        root = "system.slice/docker-abc.scope"
        self.assertEqual(self.p.unit_from_cgroup("/system.slice/docker-abc.scope/system.slice/nginx.service", root),
                         ("system.slice/docker-abc.scope/system.slice/nginx.service", "nginx.service"))
        self.assertIsNone(self.p.unit_from_cgroup("/system.slice/nginx.service", root))  # el del host, no el suyo

    def test_a_cgroup_made_up_under_a_session_is_never_a_service(self):
        """La razón de no buscar `system.slice` en cualquier punto de la ruta."""
        fake = "/user.slice/user-1000.slice/user@1000.service/system.slice/nginx.service"
        self.assertIsNone(self.p.unit_from_cgroup(fake, ""))
        self.assertIsNone(self.p.unit_from_cgroup("/system.slice/docker-abc.scope/user.slice/system.slice/nginx.service",
                                                  "system.slice/docker-abc.scope"))

    def test_deeper_services_get_a_deeper_set(self):
        _isolate(self)
        from arx.modules import response
        self.assertEqual(response._CONFINE_SETS[4], "confined4")
        self.assertTrue(response._CGROUP_PATH_RE.match("system.slice/docker-abc.scope/system.slice/nginx.service"))


class ProfileSetMigrationTests(unittest.TestCase):
    """B54: nft 1.0.9 muestra «cgroupv2 level 0» en el typeof de sets creados con «level 2» (medido en Ubuntu
    24.04; también los de versiones anteriores, creados igual). La jerarquía la compara la regla, y un proceso
    en un cgroup anidado coincide igual: setup() no borra ni recrea nada por ese texto (RC4 vaciaba los sets)."""

    # Renderizado literal de «nft list table inet arx» en u24 y en Lima Ubuntu 24.04.
    LISTING = ('table inet arx {\n'
               '\tset denied4 {\n'
               '\t\ttypeof socket cgroupv2 level 0 . meta l4proto . ip daddr . th dport\n'
               '\t\tsize 65535\n'
               '\t\tflags dynamic,timeout\n'
               '\t\ttimeout 1d\n'
               '\t}\n'
               '\tset watched2 {\n'
               '\t\ttypeof socket cgroupv2 level 0\n'
               '\t}\n'
               '\tchain output {\n'
               '\t\ttype filter hook output priority filter; policy accept;\n'
               '\t\tmeta oifname != "lo" ct state new socket cgroupv2 level 2 @watched2 socket cgroupv2 '
               'level 2 . meta l4proto . ip daddr . th dport != @ok4 add @denied4 { socket cgroupv2 '
               'level 2 . meta l4proto . ip daddr . th dport } drop # handle 42\n'
               '\t}\n'
               '}\n')

    def setUp(self):
        _isolate(self)
        from arx.modules import profile, response
        self.p = profile
        self.cmds = []
        for target, attr, value in ((response, "_nft_setup", lambda: True),
                                    (profile, "_nft", lambda *a: self.cmds.append(a) or True),
                                    (profile, "_nft_script", lambda text: self.cmds.append(tuple(text.split())) or True)):
            p = mock.patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)

    def test_sets_nft_renders_as_level_zero_are_never_deleted_or_recreated(self):
        for level in ("0", "2"):
            self.cmds.clear()
            listing = self.LISTING.replace("cgroupv2 level 0", f"cgroupv2 level {level}")
            from arx.modules import response
            with mock.patch.object(response, "_table_listing", lambda: listing):
                self.assertTrue(self.p.setup())
                self.assertTrue(self.p.setup())
            self.assertFalse([c for c in self.cmds if c[0] == "delete"], level)
            self.assertFalse([c for c in self.cmds if c[:2] == ("add", "set") and c[4] in ("denied4", "watched2")])
            self.assertFalse([c for c in self.cmds if any("l2probe" in str(x) for x in c)])  # ya no hay sonda


if __name__ == "__main__":
    unittest.main()

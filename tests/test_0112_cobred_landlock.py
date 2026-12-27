"""0.1.2 · cobertura-red, revisión (S1, S6, O6): el confinamiento Landlock solo se quita con evidencia de que lo
causó Landlock, una vez; lo escribible de nginx, PHP y la cola de correo; nada ejecutable dentro de lo escribible;
el lanzador no sigue enlaces; textos honestos; memfd; el ExecStart del paquete se sigue."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import landlock, noexec  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

UNIT = "app.service"


class _Units(unittest.TestCase):
    """systemd de mentira (sus propiedades), el resto de verdad."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)
        self.units = os.path.join(self.tmp, "units")
        os.makedirs(os.path.join(self.units, f"{UNIT}.d"))
        with open(os.path.join(self.units, f"{UNIT}.d", landlock.DROPIN), "w") as f:
            f.write("[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I x -- /usr/bin/app\n")
        self.show = {}
        self.calls = []
        self.listening = []
        for p in (mock.patch.object(landlock, "UNITS_DIR", self.units),
                  mock.patch.object(landlock, "_show", lambda unit, props: dict(self.show)),
                  mock.patch.object(landlock, "package_exec_start", lambda unit, text=None: None),
                  mock.patch.object(noexec, "_systemctl", self._systemctl),
                  mock.patch.object(landlock, "_listen_ports", lambda unit: list(self.listening))):
            p.start()
            self.addCleanup(p.stop)
        from arx import config
        config.write_json(landlock._state_path(), {"units": {UNIT: {"at": int(time.time()) - 60, "invocation": "A",
                                                                    "nrestarts": 0}}, "reverted": {}})
        landlock._check["at"] = -1e9
        self.mono = time.monotonic()

    def _systemctl(self, *args, timeout=20):
        self.calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    def _failed(self, code="1", ran=3.0, sub="failed", state="failed", result="exit-code", inv="B", restarts="0"):
        start = int((self.mono - 30) * 1e6)
        self.show.update(ActiveState=state, SubState=sub, Result=result, NRestarts=restarts, InvocationID=inv,
                         ExecMainCode=code, ExecMainStartTimestampMonotonic=str(start),
                         ExecMainExitTimestampMonotonic=str(start + int(ran * 1e6)),
                         ActiveEnterTimestampMonotonic=str(start), MainPID="0", ExecMainPID="4242")

    # la auditoría del núcleo con ABI 7+: el dominio lo creó el proceso principal de esa invocación (el lanzador)
    OWN = [("LANDLOCK_ACCESS", "30", "domain=1a6f blockers=fs.write_file path=\"/var/lib/app/x\""),
           ("LANDLOCK_DOMAIN", "30", "domain=1a6f status=allocated mode=enforcing pid=4242 uid=33 exe=\"/usr/bin/app\""),
           ("SYSCALL", "30", "arch=c00000b7 syscall=56 success=no exit=-13 pid=4242 comm=\"app\"")]

    def _run(self, evidence=True, abi=7, records=None):
        landlock._check["at"] = -1e9
        with mock.patch.object(landlock, "available", lambda: abi):
            return landlock.sweep(journal=list(self.OWN if evidence else []) if records is None else records)

@_fakeproc.isolated
class Sweep(_Units):
    def test_a_webshell_that_kills_the_service_does_not_get_the_confinement_removed(self):
        self._failed(code="2", result="signal")   # kill -9 $MAINPID
        (f,) = self._run(evidence=True)
        self.assertEqual(f["kind"], "landlock_suspect")
        self.assertTrue(os.path.exists(os.path.join(self.units, f"{UNIT}.d", landlock.DROPIN)))
        self.assertNotIn(("restart", UNIT), self.calls)
        self.assertEqual(self._run(evidence=True), [])   # una vez por invocación

    def test_a_failure_without_a_landlock_denial_in_the_audit_is_left_to_the_operator(self):
        self._failed()
        (f,) = self._run(evidence=False)
        self.assertEqual(f["kind"], "landlock_suspect")
        self.assertTrue(landlock.applied())

    def test_what_the_service_prints_is_never_evidence(self):
        """Ronda 3 (S1, PoC s1b_vm.sh): un webshell escribía «Permission denied» en su stderr y salía con 1: se revertía.
        El diario y los ficheros de registro del servicio ya no se miran: solo la auditoría del núcleo."""
        self._failed()
        journal_text = [("", "", "arx-landlock: app confined by Landlock (ABI 6)"),
                        ("", "", "PermissionError: [Errno 13] Permission denied: '/bin/sh'")]
        for abi in (6, 7):
            landlock._check["at"] = -1e9
            st = landlock._load_marks()
            st["units"][UNIT].pop("told", None)
            from arx import config
            config.write_json(landlock._state_path(), st)
            (f,) = self._run(records=journal_text, abi=abi)
            self.assertEqual(f["kind"], "landlock_suspect")
        self.assertTrue(landlock.applied())

    def test_below_abi_7_it_never_reverts_by_itself(self):
        self._failed()
        (f,) = self._run(evidence=True, abi=6)
        self.assertEqual(f["kind"], "landlock_suspect")
        self.assertIn("arx proposals revert landlock:", f["why"])
        self.assertTrue(landlock.applied())

    def test_the_audit_of_another_process_is_not_evidence(self):
        """Cualquier usuario puede crearse su propio dominio Landlock y provocar una negación: no cuenta."""
        other = [("LANDLOCK_ACCESS", "40", "domain=9f9f blockers=fs.write_file path=\"/tmp/x\""),
                 ("LANDLOCK_DOMAIN", "40", "domain=9f9f status=allocated mode=enforcing pid=777 uid=1000"),
                 ("SYSCALL", "40", "arch=c00000b7 syscall=56 success=no exit=-13 pid=777")]
        self.assertFalse(landlock.landlock_evidence([4242], 0, 2e9, abi=7, records=other))
        self.assertTrue(landlock.landlock_evidence([4242], 0, 2e9, abi=7, records=self.OWN))
        # verificación final (nuevo 1): el dominio es de todos los procesos del servicio; un worker (o un webshell) con
        # su propia negación no es el proceso principal
        worker = [r if r[0] != "SYSCALL" else ("SYSCALL", "30", "arch=c00000b7 syscall=56 exit=-13 pid=4250")
                  for r in self.OWN]
        self.assertFalse(landlock.landlock_evidence([4242], 0, 2e9, abi=7, records=worker))
        # y una negación de ejecutar una shell, un intérprete o algo de un temporal es lo que intenta un intruso
        for path in ("/bin/sh", "/usr/bin/python3.12", "/tmp/x"):
            shell = [("LANDLOCK_ACCESS", "60", f'domain=1a6f blockers=fs.execute path="{path}"'),
                     ("SYSCALL", "60", "arch=c00000b7 syscall=221 exit=-13 pid=4242")]
            self.assertFalse(landlock.landlock_evidence([4242], 0, 2e9, abi=7, records=shell), path)
        direct = [("1423", "50", "domain=aaaa blockers=fs.write_file path=\"/var/lib/app/state\""),
                  ("1300", "50", "arch=c00000b7 syscall=221 success=no exit=-13 pid=4242")]
        self.assertTrue(landlock.landlock_evidence([4242], 0, 2e9, abi=7, records=direct))
        self.assertFalse(landlock.landlock_evidence([4242], 0, 2e9, abi=6, records=direct))

    def test_kernel_audit_records_are_read_from_auditd_within_the_window(self):
        log = os.path.join(self.tmp, "audit.log")
        with open(log, "w") as f:
            f.write("type=LANDLOCK_ACCESS msg=audit(1700000000.268:30): domain=1a6f blockers=fs.write_file\n"
                    "type=LANDLOCK_DOMAIN msg=audit(1700000000.268:30): domain=1a6f status=allocated mode=enforcing "
                    "pid=4242 uid=33\ntype=SYSCALL msg=audit(1700000000.268:30): arch=c00000b7 syscall=56 pid=4242\n"
                    "type=UNKNOWN[1423] msg=audit(1600000000.1:9): domain=1 blockers=fs.execute\n")
        recs = landlock.audit_records(1699999990, 1700000010, journal=lambda args: [], log=log)
        self.assertEqual([r[0] for r in recs], ["LANDLOCK_ACCESS", "LANDLOCK_DOMAIN", "SYSCALL"])
        self.assertTrue(landlock.landlock_evidence([4242], 0, 0, abi=7, records=recs))

    def test_once_a_confined_invocation_listened_on_its_port_it_is_never_reverted(self):
        """Verificación final (nuevo 1): un servicio que llegó a escuchar arrancó sano; lo que falle después (un webshell
        que provoca una negación y hace salir al maestro) no es «no arranca por Landlock»."""
        self.listening = [8080]
        self.show.update(ActiveState="active", SubState="running", ActiveEnterTimestampMonotonic=str(int(self.mono * 1e6)),
                         NRestarts="0", InvocationID="A", MainPID="4242")
        self.assertEqual(self._run(), [])
        self.listening = []
        self._failed()
        self.assertEqual(self._run()[0]["kind"], "landlock_suspect")
        self.assertTrue(landlock.applied())

    def test_a_late_failure_is_not_landlock(self):
        self._failed(ran=landlock.REVERT_WINDOW_S + 60)
        self.assertEqual(self._run()[0]["kind"], "landlock_suspect")

    def test_a_quick_failure_with_the_audit_of_that_process_is_reverted_once_and_not_proposed_again(self):
        self._failed()
        (f,) = self._run()
        self.assertEqual(f["kind"], "landlock_reverted")
        self.assertEqual(landlock.applied(), [])
        self.assertIn(("restart", UNIT), self.calls)
        self.assertIn(UNIT, landlock._reverted())
        with mock.patch.object(noexec, "exposed_units", lambda: {UNIT: [80]}), \
                mock.patch.object(landlock, "available", lambda: 6), \
                mock.patch.object(landlock, "build_policy", lambda unit: ({"paths": [], "bind": [80], "connect": [53]},
                                                                          "")), \
                mock.patch.object(landlock, "memfd_proposal", lambda: None), \
                mock.patch.object(landlock, "filter_proposals", lambda units: []):
            self.assertEqual(landlock.proposals(), [])

    def test_a_restart_loop_is_seen_even_if_it_never_reaches_failed(self):
        self._failed(state="activating", sub="auto-restart", restarts="4")
        self.assertEqual(self._run()[0]["kind"], "landlock_reverted")

    def test_a_legitimate_automatic_restart_after_running_fine_is_not_an_alert(self):
        """Ronda 3 (O6): mark.nrestarts no se actualizaba y cada reinicio automático daba un landlock_suspect alto."""
        self._failed(state="active", sub="running", restarts="1", ran=3 * 86400, inv="C")
        self.assertEqual(self._run(evidence=False), [])
        self.assertEqual(landlock._load_marks()["units"][UNIT]["nrestarts"], 1)
        self._failed(state="activating", sub="auto-restart", restarts="2", ran=2.0, inv="D")
        self.assertEqual([f["kind"] for f in self._run(evidence=False)], ["landlock_suspect"])
        self.assertEqual(self._run(evidence=False), [])   # el mismo reinicio no se vuelve a contar

    def test_once_it_ran_fine_long_enough_nothing_removes_it(self):
        start = int((self.mono - landlock.PROVEN_AFTER_S - 5) * 1e6)
        self.show.update(ActiveState="active", SubState="running", ActiveEnterTimestampMonotonic=str(start),
                         NRestarts="0", InvocationID="A", MainPID="0")
        self.assertEqual(self._run(), [])
        self._failed()
        self.assertEqual(self._run()[0]["kind"], "landlock_suspect")

    def test_the_launcher_asks_the_kernel_to_log_denials_after_exec_from_abi_7(self):
        calls = []

        class Libc:
            def syscall(self, nr, *a):
                calls.append((nr.value, [getattr(x, "value", x) for x in a]))
                return os.open(os.devnull, os.O_RDONLY) if nr.value == landlock.SYS_CREATE else 0

            def prctl(self, *a):
                return 0
        for abi, want in ((7, 2), (6, 0)):
            calls.clear()
            with mock.patch.object(landlock, "ll_abi", lambda libc=None, abi=abi: abi):
                ok, _ = landlock.ll_restrict({"handled_fs": int(landlock.FS_WRITE_FILE), "paths": []}, Libc())
            self.assertTrue(ok)
            (restrict,) = [c for c in calls if c[0] == landlock.SYS_RESTRICT]
            self.assertEqual(restrict[1][1], want)


class MemfdFilter(_Units):
    """Ronda 3 (S6): donde no se puede proponer vm.memfd_noexec, un filtro por servicio, con el primer arranque
    comprobado."""

    def test_proposed_only_for_services_that_are_not_an_interpreter(self):
        exes = {"app.service": "/usr/sbin/nginx", "php8.2-fpm.service": "/usr/sbin/php-fpm8.2",
                "py.service": "/usr/bin/python3.12"}
        with mock.patch.object(landlock, "memfd_proposal", lambda: None), \
                mock.patch.object(landlock, "MEMFD", os.path.join(self.tmp, "nomemfd")), \
                mock.patch.object(landlock, "_main_exe", lambda unit: exes[unit]):
            got = landlock.filter_proposals(sorted(exes))
        self.assertEqual([p["id"] for p in got], ["memfd-filter:app.service"])
        self.assertIn("por servicio", got[0]["why"])   # ARX_LANG=es

    def test_the_first_start_that_fails_removes_it_once_and_a_proven_one_stays(self):
        with mock.patch.object(landlock, "_systemd_version", lambda: 252):
            self.assertIn("hecho", landlock.apply("memfd-filter:app.service"))
        path = os.path.join(self.units, f"{UNIT}.d", landlock.MEMFD_FILTER)
        self.assertIn("SystemCallFilter=~memfd_create:EPERM", open(path).read())
        self.assertIn("memfd-filter:app.service", landlock.applied())
        self.show.update(InvocationID="", ActiveState="active", SubState="running")
        self.assertEqual(landlock.filter_sweep(), [])            # aún no reinició: no está en vigor
        self._failed(inv="Z")
        # verificación final (nuevo 5): sin la evidencia del núcleo (un kill -9, un fallo cualquiera) el filtro se queda
        (f,) = landlock.filter_sweep(records=[])
        self.assertEqual(f["kind"], "landlock_suspect")
        self.assertTrue(os.path.exists(path))
        self.assertEqual(landlock.filter_sweep(records=[]), [])   # una vez por invocación
        self._failed(inv="Z2")
        nr = landlock._MEMFD_NR["x86_64"]
        with mock.patch("platform.machine", lambda: "x86_64"):
            (f,) = landlock.filter_sweep(records=[("SECCOMP", "70", f"auid=0 uid=33 pid=4242 comm=\"app\" "
                                                                   f"sig=31 arch=c000003e syscall={nr} code=0x80000000")])
        self.assertEqual(f["kind"], "landlock_reverted")
        self.assertFalse(os.path.exists(path))
        self.assertTrue(os.path.exists(os.path.join(self.units, f"{UNIT}.d", landlock.DROPIN)))   # Landlock se queda
        with mock.patch.object(landlock, "memfd_proposal", lambda: None), \
                mock.patch.object(landlock, "MEMFD", os.path.join(self.tmp, "nomemfd")), \
                mock.patch.object(landlock, "_main_exe", lambda unit: "/usr/sbin/nginx"):
            self.assertEqual(landlock.filter_proposals([UNIT]), [])   # no se vuelve a proponer
        # aplicado otra vez a mano y probado: ya no se quita solo
        with mock.patch.object(landlock, "_systemd_version", lambda: 245):
            landlock.apply("memfd-filter:app.service")
        self.assertIn("SystemCallFilter=~memfd_create\n", open(path).read())
        start = int((time.monotonic() - landlock.PROVEN_AFTER_S - 5) * 1e6)
        self.show.update(ActiveState="active", SubState="running", ActiveEnterTimestampMonotonic=str(start),
                         InvocationID="Y")
        self.assertEqual(landlock.filter_sweep(), [])
        self._failed(inv="X")
        self.assertEqual(landlock.filter_sweep(), [])
        self.assertTrue(os.path.exists(path))


class Policy(unittest.TestCase):
    def test_mail_and_database_servers_are_never_proposed(self):
        for unit in ("postfix.service", "postfix@-.service", "dovecot.service", "mariadb.service", "mysql.service",
                     "postgresql@16-main.service", "redis-server.service", "exim4.service"):
            self.assertTrue(landlock.NO_CONFINE.match(unit), unit)
        self.assertFalse(landlock.NO_CONFINE.match("nginx.service"))
        with mock.patch.object(noexec, "_execs_of", lambda unit: []):
            self.assertEqual(landlock.build_policy("postfix.service"), (None, "not a unit Arx confines"))

    def test_what_nginx_writes_comes_from_its_own_configuration(self):
        text = ("# configuration file /etc/nginx/nginx.conf:\n user www-data;\n pid /run/nginx.pid;\n"
                "  client_body_temp_path /srv/tmp/body 1 2;\n  proxy_temp_path /srv/tmp/proxy;\n"
                "  access_log /var/log/nginx/site.log combined;\n  error_log syslog:server=unix:/dev/log;\n")
        got = landlock._nginx_writes("/usr/sbin/nginx", run=lambda: subprocess.CompletedProcess([], 0, text, ""))
        for want in ("/srv/tmp/body", "/srv/tmp/proxy", "/run", "/var/log/nginx"):
            self.assertIn(want, got)
        self.assertEqual(landlock._nginx_writes("/usr/bin/node"), set())
        # ronda 3: `access_log /dev/stdout` no da escritura en todo /dev, y /dev/kmsg nunca
        text2 = text + "  access_log /dev/stdout;\n  error_log /proc/self/fd/2;\n"
        got = landlock._nginx_writes("/usr/sbin/nginx", run=lambda: subprocess.CompletedProcess([], 0, text2, ""))
        self.assertNotIn("/dev", got)
        self.assertNotIn("/dev/kmsg", landlock.DEVICES)
        self.assertIn("/dev", landlock.BROAD)

    def test_php_sessions_and_the_mail_queue(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ini = os.path.join(tmp, "www.conf")
        with open(ini, "w") as f:
            f.write('[www]\nphp_admin_value[session.save_path] = "2;/srv/sessions"\nupload_tmp_dir = /srv/up\n')
        with mock.patch.object(landlock, "_PHP_INI", (ini,)):
            got = landlock._php_writes("/usr/sbin/php-fpm8.2")
        self.assertIn("/srv/sessions", got)
        self.assertIn("/srv/up", got)
        spool = os.path.join(tmp, "maildrop")
        os.makedirs(spool)
        with mock.patch.object(landlock, "MAIL_SPOOLS", (spool,)):
            self.assertEqual(landlock._mail_writes(["/usr/sbin/sendmail"]), {spool})
            self.assertEqual(landlock._mail_writes(["/usr/bin/convert"]), set())

    def test_nothing_runnable_inside_what_it_may_write(self):
        self.assertTrue(landlock._under("/var/lib/app/bin/tool", {"/var/lib/app"}))
        self.assertFalse(landlock._under("/var/lib/application", {"/var/lib/app"}))

    def test_the_text_does_not_promise_what_it_cannot(self):
        base = {"paths": [["/usr/sbin/php-fpm8.2", landlock.FS_EXECUTE]], "bind": [80], "connect": [53]}
        _t, why = landlock.proposal_text("php8.2-fpm.service", {**base, "shell": True, "interpreter": True}, [80], 6)
        self.assertIn("shell", why)
        self.assertIn("memfd", why)
        self.assertNotIn("reverse shell", why)
        _t, why = landlock.proposal_text("nginx.service", {**base, "shell": False, "interpreter": False}, [80], 6)
        self.assertIn("reverse shell", why)

    def test_what_it_says_of_memfd_follows_the_kernel_shield(self):
        """0.1.2 · lim-kernel (L1-1): con el escudo del núcleo armado (memexec y mmapx decidiendo), la propuesta dice que
        lo niega; en observación, que lo apunta; si no, qué lo cubre."""
        st = {"kcover": ["credexec", "memexec", "memopen", "mmapx"], "kcover_enforcing": ["memexec", "mmapx"]}
        self.assertEqual(landlock.memfd_shield(st, lsms=["lockdown", "yama", "bpf"]), "armed")
        self.assertEqual(landlock.memfd_shield({**st, "kcover_enforcing": []}, lsms=["bpf"]), "observe")
        self.assertEqual(landlock.memfd_shield({**st, "kcover": ["memexec"]}, lsms=["bpf"]), "off")
        self.assertEqual(landlock.memfd_shield({}, lsms=["bpf"]), "off")             # el gate no contesta
        self.assertIsNone(landlock.memfd_shield(st, lsms=["lockdown", "apparmor"]))   # sin LSM bpf
        pol = {"paths": [["/usr/sbin/php-fpm8.2", landlock.FS_EXECUTE]], "bind": [80], "connect": [53],
               "shell": False, "interpreter": True}
        texts = {k: landlock.proposal_text("php8.2-fpm.service", pol, [80], 6, k)[1]
                 for k in ("armed", "observe", "off", None)}
        self.assertIn("niega ejecutar", texts["armed"])
        self.assertIn("modo observación", texts["observe"])
        self.assertIn("arx doctor", texts["off"])
        self.assertIn("propuesta de memfd", texts[None])
        for k, t in texts.items():
            self.assertIn("memfd", t, k)
            self.assertNotIn("aún puede", t, k)   # lo que hace Arx, nada más

    def test_the_package_exec_start_is_followed_without_arx_s_drop_in(self):
        cat = ("# /lib/systemd/system/app.service\n[Service]\nExecStart=/usr/bin/app --new-flag\n\n"
               f"# /etc/systemd/system/app.service.d/{landlock.DROPIN}\n[Service]\nExecStart=\n"
               "ExecStart=/usr/bin/python3 -I /etc/systemd/system/app.service.d/arx-landlock.py -- /usr/bin/app\n")
        self.assertEqual(landlock.package_exec_start(UNIT, cat), ("", "/usr/bin/app --new-flag"))


class MemfdAndLinks(unittest.TestCase):
    def test_memfd_is_not_proposed_where_containers_run(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        knob = os.path.join(tmp, "memfd_noexec")
        with open(knob, "w") as f:
            f.write("0\n")
        with mock.patch.object(landlock, "MEMFD", knob), \
                mock.patch.object(landlock, "MEMFD_DROPIN", os.path.join(tmp, "none.conf")):
            with mock.patch("shutil.which", lambda name, **kw: "/usr/bin/runc" if name == "runc" else None):
                self.assertIsNone(landlock.memfd_proposal())
            with mock.patch("shutil.which", lambda name, **kw: None):
                self.assertEqual(landlock.memfd_proposal()["id"], "landlock-memfd")

    @unittest.skipUnless(sys.platform.startswith("linux"), "openat2 / O_PATH: Linux")
    def test_the_launcher_never_follows_a_link_in_a_granted_path(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        real = os.path.join(tmp, "data")
        os.makedirs(real)
        os.symlink(real, os.path.join(tmp, "link"))
        fd = landlock.ll_open(real)
        os.close(fd)
        with self.assertRaises(OSError):
            landlock.ll_open(os.path.join(tmp, "link"))
        with self.assertRaises(OSError):
            landlock.ll_open(os.path.join(tmp, "link", "x"))


if __name__ == "__main__":
    unittest.main()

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

UNIT = "app.service"


class Sweep(unittest.TestCase):
    """systemd de mentira (sus propiedades), el resto de verdad."""

    def setUp(self):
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
        for p in (mock.patch.object(landlock, "UNITS_DIR", self.units),
                  mock.patch.object(landlock, "_show", lambda unit, props: dict(self.show)),
                  mock.patch.object(landlock, "package_exec_start", lambda unit, text=None: None),
                  mock.patch.object(noexec, "_systemctl", self._systemctl)):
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
                         ActiveEnterTimestampMonotonic=str(start), MainPID="0")

    def _run(self, evidence=True):
        audit = "type=1423 audit(1.2:3): domain=1a blockers=fs.write_file path=/var/lib/app/x" if evidence else ""
        landlock._check["at"] = -1e9
        return landlock.sweep(journal=lambda args: audit if "_TRANSPORT=audit" in args else "")

    def test_a_webshell_that_kills_the_service_does_not_get_the_confinement_removed(self):
        self._failed(code="2", result="signal")   # kill -9 $MAINPID
        (f,) = self._run(evidence=True)
        self.assertEqual(f["kind"], "landlock_suspect")
        self.assertTrue(os.path.exists(os.path.join(self.units, f"{UNIT}.d", landlock.DROPIN)))
        self.assertNotIn(("restart", UNIT), self.calls)
        self.assertEqual(self._run(evidence=True), [])   # una vez por invocación

    def test_a_failure_without_a_landlock_denial_in_the_journal_is_left_to_the_operator(self):
        self._failed()
        (f,) = self._run(evidence=False)
        self.assertEqual(f["kind"], "landlock_suspect")
        self.assertTrue(landlock.applied())

    def test_a_late_failure_is_not_landlock(self):
        self._failed(ran=landlock.REVERT_WINDOW_S + 60)
        self.assertEqual(self._run()[0]["kind"], "landlock_suspect")

    def test_a_quick_failure_with_the_denial_is_reverted_once_and_not_proposed_again(self):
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
                mock.patch.object(landlock, "memfd_proposal", lambda: None):
            self.assertEqual(landlock.proposals(), [])

    def test_a_restart_loop_is_seen_even_if_it_never_reaches_failed(self):
        self._failed(state="activating", sub="auto-restart", restarts="4")
        self.assertEqual(self._run()[0]["kind"], "landlock_reverted")

    def test_the_stderr_of_the_service_counts_only_after_the_launcher_line(self):
        self.assertTrue(landlock.landlock_evidence(UNIT, 0, journal=lambda a: "" if "_TRANSPORT=audit" in a else
                                                   "arx-landlock: app confined by Landlock (ABI 6)\n"
                                                   "sh: cannot create /var/lib/x: Permission denied\n"))
        self.assertFalse(landlock.landlock_evidence(UNIT, 0, journal=lambda a: "" if "_TRANSPORT=audit" in a else
                                                    "Permission denied\narx-landlock: app confined by Landlock\n"))

    def test_once_it_ran_fine_long_enough_nothing_removes_it(self):
        start = int((self.mono - landlock.PROVEN_AFTER_S - 5) * 1e6)
        self.show.update(ActiveState="active", SubState="running", ActiveEnterTimestampMonotonic=str(start),
                         NRestarts="0", InvocationID="A", MainPID="0")
        self.assertEqual(self._run(), [])
        self._failed()
        self.assertEqual(self._run()[0]["kind"], "landlock_suspect")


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
            with mock.patch("shutil.which", lambda name: "/usr/bin/runc" if name == "runc" else None):
                self.assertIsNone(landlock.memfd_proposal())
            with mock.patch("shutil.which", lambda name: None):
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

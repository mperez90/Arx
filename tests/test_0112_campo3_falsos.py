"""0.1.2 · campo rc3: falsos positivos con origen identificado.

  · H9: quién cambió un loginuid lo dice el SYSCALL de su mismo evento (un cron o un sshd que ya salió no es «?» en
    medio); lo que de verdad no se sabe, en bajo;
  · H10: un usuario en una ruta web pública (una cabecera Authorization de más) no es un acceso; lo aprendido así se
    olvida;
  · H11: un socket con la marca de Arx que es de su cgroup, o que ya se cerró, no es «alguien que se hace pasar por
    Arx»;
  · H13: quien abre el registro web y lo cierra sin escribir es un lector, aunque haya salido antes de mirarlo;
  · H16: lo que lanza Arx (systemd-run de sus scopes de mantenimiento) no es un ejecutable nuevo del sistema, ni
    unix_diag, que el núcleo carga cuando Arx pregunta por sus sockets.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import authsvc, baseline, flowwatch, kcover, recon, selfnet, sensors, weblog  # noqa: E402

GONE = 999999931   # un pid que no existe


def login(pid=GONE, auid=0, serial=25275):
    return (f"type=LOGIN msg=audit(1797607201.580:{serial}): pid={pid} uid=0 subj=? old-auid=4294967295 auid={auid} "
            f"tty=(none) old-ses=4294967295 ses=1595 res=1\x1dUID=\"root\" OLD-AUID=\"unset\" AUID=\"root\"")


def syscall(pid=GONE, exe="/usr/sbin/cron", comm="cron", serial=25275):
    return (f"type=SYSCALL msg=audit(1797607201.580:{serial}): arch=c000003e syscall=1 success=yes exit=1 a0=7 "
            f"a1=7ffd30fffb80 a2=1 a3=0 items=0 ppid=927 pid={pid} auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 "
            f"sgid=0 fsgid=0 tty=(none) ses=1595 comm=\"{comm}\" exe=\"{exe}\" subj=? key=(null)\x1dARCH=x86_64")


class LoginUid(unittest.TestCase):
    def test_cron_and_sshd_that_already_ended(self):
        got = kcover.login_records([[login(), syscall()],
                                    [login(serial=2, auid=1015), syscall(exe="/usr/sbin/sshd", comm="sshd", serial=2)]])
        self.assertEqual(got, [])

    def test_a_program_that_is_not_a_login_program_still_is_medium(self):
        got = kcover.login_records([[login(auid=0), syscall(exe="/usr/sbin/php-fpm8.3", comm="php-fpm8.3")]])
        self.assertEqual([(f["sev"], f["target"]["exe"]) for f in got], [("med", "/usr/sbin/php-fpm8.3")])
        self.assertIn("/usr/sbin/php-fpm8.3", got[0]["detail"])

    def test_a_name_does_not_exempt_a_program(self):
        """El comm lo pone el propio proceso (prctl): «cron» desde /tmp no es cron; «miniserv.pl» solo desde perl y
        dentro de la unidad de Webmin (M1 de la revisión)."""
        evs = [[login(), syscall(exe="/tmp/.x/cron", comm="cron")],
               [login(serial=3), syscall(exe="/usr/bin/perl", comm="miniserv.pl", serial=3)]]
        with mock.patch.object(kcover, "_cgroup_text", lambda pid: "0::/system.slice/webmin.service\n"):
            self.assertEqual([f["target"]["exe"] for f in kcover.login_records(evs)], ["/tmp/.x/cron"])
        with mock.patch.object(kcover, "_cgroup_text", lambda pid: "0::/system.slice/nginx.service\n"):
            self.assertEqual([f["target"]["exe"] for f in kcover.login_records(evs)], ["/tmp/.x/cron", "/usr/bin/perl"])

    def test_without_its_syscall_and_already_gone_it_is_low(self):
        got = kcover.login_records([[login()]])
        self.assertEqual([(f["sev"], f["target"]["exe"]) for f in got], [("low", "")])
        self.assertNotIn("?", got[0]["detail"].split("(pid")[0])

    def test_the_audit_reader_keeps_the_syscall_with_its_login(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        log = os.path.join(tmp, "audit.log")
        with open(log, "w") as f:
            f.write("type=DAEMON_START msg=audit(1797600000.000:1): op=start\n")
        sensors._audit_pending.clear()
        self.addCleanup(sensors._audit_pending.clear)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(tmp, "s")}), \
                mock.patch.object(sensors, "_audit_log_path", lambda: log):
            sensors._audit_poll()                      # la primera vez fija el punto de partida
            with open(log, "a") as f:
                f.write("\n".join([login(), "type=UNKNOWN[1420] msg=audit(1797607201.580:25275): subj=x", syscall(),
                                   "type=PROCTITLE msg=audit(1797607201.580:25275): proctitle=2F7573722F7362696E2F43524F4E",
                                   "type=EOE msg=audit(1797607201.580:25275): ",
                                   "type=SYSCALL msg=audit(1797607202.000:25276): pid=1 exe=\"/bin/true\""]) + "\n")
            sensors._audit_poll()
        got = sensors._audit_pending.get("arx_login")
        self.assertEqual(len(got), 1)
        self.assertEqual([r.split(" ", 1)[0] for r in got[0]], ["type=LOGIN", "type=SYSCALL"])
        self.assertEqual(kcover.login_records(got), [])


class WebAccess(unittest.TestCase):
    """Lo del servidor de pruebas: «149.245.195.53 - admin [...] "GET / " 200», con «/» pública y sin cuenta admin."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.tmp, "c")})
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1"})
        p.start()
        self.addCleanup(p.stop)
        self.log = os.path.join(self.tmp, "access.log")
        open(self.log, "w").close()
        self.now = 1000.0
        self.users = None
        self.scan()

    def scan(self):
        self.now += 30
        with mock.patch.object(authsvc, "web_users", lambda configs=None: self.users):
            return authsvc.scan(now=self.now, sources={"http": (self.log,)}, learning=False, known=set())

    def add(self, *lines):
        with open(self.log, "a") as f:
            f.write("".join(x + "\n" for x in lines))

    @staticmethod
    def line(ip="149.245.195.53", user="admin", path="/", status=200):
        return f'{ip} - {user} [17/Dec/2026:04:43:52 +0100] "GET {path} HTTP/1.1" {status} 612 "-" "Mozilla/5.0"'

    def test_a_user_on_a_public_page_is_not_a_login(self):
        self.users = {"oficina"}
        self.add(self.line())
        self.assertEqual(self.scan(), [])

    def test_nor_a_guessed_credential_after_failures(self):
        self.users = {"oficina"}
        self.add(*[self.line(user="admin", path="/documentos/", status=401) for _ in range(6)], self.line())
        self.assertNotIn("credential_guessed", {f["kind"] for f in self.scan()})

    def test_an_account_of_the_password_file_is_a_login(self):
        self.users = {"oficina"}
        self.add(self.line(user="oficina", path="/documentos/a.pdf"))
        self.assertEqual([f["kind"] for f in self.scan()], ["service_login_new"])

    def test_without_a_password_file_a_path_that_asked_for_one(self):
        """Sin fichero de contraseñas a la vista (LDAP, un .htaccess): cuenta la ruta que respondió 401 sin usuario."""
        self.add(self.line(user="ana", path="/intranet/x"))
        self.assertEqual(self.scan(), [])
        self.add(self.line(user="-", path="/intranet/", status=401), self.line(user="ana", path="/intranet/y"))
        self.assertEqual([f["kind"] for f in self.scan()], ["service_login_new"])
        self.add(self.line(user="admin", path="/", status=200))
        self.assertEqual(self.scan(), [])

    def test_what_was_learned_from_a_header_is_forgotten(self):
        authsvc.config.write_json(authsvc._origins_path(), {"http|admin": {"149.245.195.0/24": 1.0},
                                                             "http|oficina": {"10.20.0.0/24": 1.0}})
        self.users = {"oficina"}
        self.add(self.line(ip="10.20.0.9", user="oficina", path="/documentos/"))
        self.scan()
        self.assertEqual(sorted(k for k in authsvc.config.read_json(authsvc._origins_path(), {})
                                if not k.startswith("@")), ["http|oficina"])

    def test_the_password_files_of_the_web_configuration(self):
        conf = os.path.join(self.tmp, "site")
        users = os.path.join(self.tmp, "htpasswd")
        with open(conf, "w") as f:
            f.write(f"server {{\n  location /documentos/ {{\n    auth_basic \"x\";\n"
                    f"    auth_basic_user_file {users};\n  }}\n}}\n")
        with open(users, "w") as f:
            f.write("oficina:$apr1$abc$def\n# comentario\ndireccion:{SHA}xyz\n")
        authsvc._web_users_mem.update(sig=None, users=None)
        self.assertEqual(authsvc.web_users((conf,)), {"oficina", "direccion"})
        self.assertIsNone(authsvc.web_users((os.path.join(self.tmp, "none"),)))


class OwnMark(unittest.TestCase):
    def setUp(self):
        flowwatch._foreign_marks.clear()
        self.addCleanup(flowwatch._foreign_marks.clear)

    def sock(self, cgroup=None, inode=4242, cookie=0xA1):
        return {"mark": selfnet.OWN_MARK, "inode": inode, "uid": 0, "dst": "2a01:4ff:ff00::3:3", "dport": 443,
                "cgroup": cgroup, "cookie": cookie}

    def test_a_socket_is_arxs_if_this_process_opened_it(self):
        self.addCleanup(selfnet._opened.clear)
        with mock.patch.object(flowwatch, "_cgroup_path", lambda cg: {7: "system.slice/arx.service"}.get(cg)):
            selfnet._opened[0xA1] = True
            flowwatch.note([self.sock(cgroup=7), self.sock()], listening=set())     # lo abrió: abierto o ya cerrado
            self.assertEqual(flowwatch._foreign_marks, [])
            # el inodo de uno de Arx que se cerró, ahora en otro socket: lo abrió otro, esté donde esté
            flowwatch.note([self.sock(cgroup=7, cookie=0xA2)], listening=set())
            self.assertEqual(len(flowwatch._foreign_marks), 1)
            with mock.patch.object(flowwatch, "_owner_pid", lambda inode: None):
                out = flowwatch.foreign_mark_findings(now=1.0)
        self.assertEqual([f["kind"] for f in out], ["own_mark_foreign"])
        self.assertIn("system.slice/arx.service", out[0]["detail"])

    def test_what_it_marked_is_remembered_after_closing_and_up_to_a_limit(self):
        self.addCleanup(selfnet._opened.clear)
        from arx.modules import ownmark
        with mock.patch.object(ownmark, "grant", lambda s: True), mock.patch.object(ownmark, "cookie_of", lambda s: s.raw), \
                mock.patch.object(selfnet, "OPENED_MAX", 2):
            def mark(cookie):
                selfnet._set_mark(mock.Mock(raw=cookie.to_bytes(8, sys.byteorder)))
            mark(100)
            mark(101 << 32 | 5)
            self.assertTrue(selfnet.opened(101 << 32 | 5) and selfnet.opened(100))      # esta, la última que se vio en uso
            self.assertFalse(selfnet.opened(102) or selfnet.opened(None) or selfnet.opened("x"))
            mark(102)
        self.assertEqual([selfnet.opened(i) for i in (101 << 32 | 5, 100, 102)], [False, True, True])

    def test_the_cookie_of_a_listing_is_the_one_the_socket_gives(self):
        import struct
        self.assertEqual(flowwatch.cookie_int(struct.pack("=II", 5, 101)), 101 << 32 | 5)

    def test_whoever_owns_it_does_not_matter_if_arx_did_not_open_it(self):
        flowwatch._foreign_marks.append({"uid": os.geteuid(), "inode": 4242, "dst": "x", "port": 443, "cgroup": None})
        with mock.patch.object(flowwatch, "_owner_pid", lambda inode: None):
            self.assertEqual([f["kind"] for f in flowwatch.foreign_mark_findings(now=2.0)], ["own_mark_foreign"])


class WebLogReader(unittest.TestCase):
    def setUp(self):
        self.calls = []
        p = mock.patch.object(weblog, "note_event", lambda pid, p, now, **k: self.calls.append((pid, k.get("opened"))))
        p.start()
        self.addCleanup(p.stop)

    def test_open_and_close_without_writing_is_a_reader(self):
        weblog.judge_batch([(71324, "/var/log/nginx/access.log", weblog.FAN_OPEN),
                            (71324, "/var/log/nginx/access.log", weblog.FAN_CLOSE_NOWRITE)], 1.0)
        self.assertEqual(self.calls, [])

    def test_a_write_is_a_write_and_an_open_alone_is_looked_at(self):
        weblog.judge_batch([(1, "/l", weblog.FAN_OPEN), (1, "/l", weblog.FAN_MODIFY), (1, "/l", weblog.FAN_CLOSE_WRITE),
                            (2, "/l", weblog.FAN_OPEN)], 1.0)
        self.assertEqual(self.calls, [(1, None), (2, True)])


class OwnThingsAreNotNew(unittest.TestCase):
    def test_where_arx_runs(self):
        for text, mine in (("0::/arx.slice/arx-maintenance.slice/arx-maint-1-2-3.scope\n", True),
                           ("0::/system.slice/arx.service\n", True), ("0::/system.slice/cron.service\n", False),
                           ("0::/user.slice/user-0.slice/session-4.scope\n", False), (None, False)):
            self.assertEqual(baseline._in_arx_cgroup(text), mine, text)

    def test_modules_the_kernel_loads_for_arxs_own_questions(self):
        loaded = {"unix_diag": "", "tcp_diag": "", "inet_diag": "", "af_packet_diag": "", "evil": "", "unix_diag_x": ""}
        with mock.patch.object(sensors, "kernel_modules", lambda proc_root="/proc": dict(loaded)):
            got = sensors.detect_kernel_modules(known=(), check_hidden=False)
        self.assertEqual(sorted(f["target"]["module"] for f in got), ["evil", "unix_diag_x"])
        loaded["unix_diag"] = "O"   # fuera del árbol con ese nombre: crítico igual
        with mock.patch.object(sensors, "kernel_modules", lambda proc_root="/proc": dict(loaded)):
            got = sensors.detect_kernel_modules(known=(), check_hidden=False)
        self.assertIn(("unix_diag", "crit"), {(f["target"]["module"], f["sev"]) for f in got})


if __name__ == "__main__":
    unittest.main()

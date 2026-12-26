"""0.1.2 · quién sirve la web y quién escribe en ella, por lo que corre: la cuenta de cada sitio, sus raíces y sus
trabajadores salen de los procesos y de la configuración con la que corren.
Corre con:  python3 scripts/run_tests.py
"""
import errno
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (execwatch, guard, intrusion, privwatch, procid, proctable, recon, response, webrce,  # noqa: E402
                         webroots, webwalk, webworkers)

ME = os.getuid()
FILE_CLOCK = webroots._file_clock
SHELL = b"<?php system($_GET['c']); ?>"
PLAIN = b"<?php get_header(); ?>"
FPM, NODE = "system.slice/php8.4-fpm.service", "system.slice/tienda.service"
SESSION = "user.slice/user-1001.slice/session-7.scope"
CID = "b" * 64


def webrce_id(d):
    st = os.stat(d)
    return f"{st.st_dev}:{st.st_ino}"


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = self.d + "/s", self.d + "/c"
        webrce._state.update(mode="off", fd=-1, dirfd=-1, marked={}, followed={}, nofollow=False)
        for m in (webworkers.reset, webrce._by_handle.clear, webroots._waiting.clear, webroots._lost.clear,
                  webrce._events.clear, webrce._doubt.clear, webrce._fresh.clear, webrce._state["told"].clear):
            m()
            self.addCleanup(m)
        self.sessions = self.d + "/sesiones"      # las fichas de logind
        os.makedirs(self.sessions)
        self.patch(webworkers, "LOGIND_SESSIONS", self.sessions)
        self.patch(webworkers, "_SESSIONS_OWNER", ME)
        webroots._turn[0] = ""
        webroots._roots_seen.clear()
        self.root = self.d + "/sitio"
        os.makedirs(self.root + "/wp-content/uploads")

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def session(self, sid="7", **said):
        """La ficha de una sesión, como la escribe logind."""
        said = {"CLASS": "user", "SERVICE": "sshd", "REMOTE": "1", "REMOTE_HOST": "203.0.113.9", **said}
        with open(f"{self.sessions}/{sid}", "w") as f:
            f.write("# This is private data. Do not parse.\n" + "".join(f"{k}={v}\n" for k, v in said.items() if v is not None))

    def live(self, **kw):
        webworkers._state["live"] = {**webworkers._EMPTY, **{k: frozenset(v) for k, v in kw.items()}}

    def write(self, rel, data=SHELL):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def tick(self):
        """La hora que el núcleo pone a los ficheros avanza a saltos: hasta el siguiente, para que lo de antes quede antes."""
        now = webroots._file_clock()
        while webroots._file_clock() == now:
            time.sleep(0.001)


class WhatRuns(Base):
    def host(self, procs, ports=()):
        """procs: {pid: (ejecutable, línea de órdenes, cgroup, uid)}"""
        self.patch(proctable, "pids", lambda: list(procs))
        self.patch(proctable, "exe_link", lambda p: procs[p][0])
        self.patch(proctable, "cgroup_text", lambda p: f"0::/{procs[p][2]}\n")
        self.patch(webworkers, "_cmdline", lambda p: procs[p][1].replace(" ", "\0").encode())
        self.patch(webworkers, "_uid", lambda p: procs[p][3])
        self.patch(recon, "collect_ports", lambda: [
            {"proto": "tcp", "local": f"0.0.0.0:{port}", "process": f'users:(("x",pid={pid},fd=3))'} for port, pid in ports])
        return webworkers.scan()

    def test_the_accounts_are_those_of_the_workers(self):
        got = self.host({
            1: ("/usr/sbin/php-fpm8.4", "php-fpm: master process", FPM, 0),
            2: ("/usr/sbin/php-fpm8.4", "php-fpm: pool sitio1", FPM, 1001),
            3: ("/usr/sbin/php-fpm8.4", "php-fpm: pool sitio2", FPM, 1002),
            4: ("/usr/bin/python3.13", "/usr/bin/python3 /usr/bin/gunicorn app:app", "system.slice/api.service", 1003),
            5: ("/usr/bin/node", "node server.js", NODE, 1004),
            6: ("/usr/bin/python3.13", "python3 copia.py", "system.slice/copia.service", 1005),
            7: ("/usr/sbin/cron", "cron -f", "system.slice/cron.service", 0),
        }, ports=[(3000, 5), (22, 7)])
        self.assertEqual(got["servers"], {FPM})            # los otros sirven, pero no scripts de una raíz web
        self.assertEqual(got["uids"], {1001, 1002, 1003, 1004})

    def test_tomcat_serves_scripts_and_its_program_is_java(self):
        cmd = "/usr/bin/java -Dcatalina.base=/var/lib/tomcat10 org.apache.catalina.startup.Bootstrap start"
        got = self.host({1: ("/usr/lib/jvm/java-21/bin/java", cmd, "system.slice/tomcat10.service", 998),
                         2: ("/usr/lib/jvm/java-21/bin/java", "java -jar jenkins.war", "system.slice/jenkins.service", 997)},
                        ports=[(8080, 2)])
        self.assertEqual((got["servers"], got["uids"]), ({"system.slice/tomcat10.service"}, {997, 998}))

    def test_a_development_server_in_a_session_is_of_who_works_there(self):
        got = self.host({1: ("/usr/bin/php8.4", "php -S 0.0.0.0:8000", SESSION, 1001)}, ports=[(8000, 1)])
        self.assertEqual((got["servers"], got["uids"]), (frozenset(), frozenset()))

    def test_a_service_of_a_user_manager_and_a_container(self):
        cg = "user.slice/user-1001.slice/user@1001.service/app.slice/web.service"
        got = self.host({1: ("/usr/bin/caddy", "caddy run", cg, 1001),
                         2: ("/usr/sbin/php-fpm", "php-fpm", f"system.slice/docker-{CID}.scope", 82)})
        self.assertEqual((got["servers"], got["boxes"], got["uids"]), ({cg}, {CID}, {1001}))

    def test_a_failed_read_keeps_what_was_known(self):
        self.live(servers={FPM}, uids={1001})
        self.patch(webworkers, "scan", mock.Mock(side_effect=OSError))
        self.assertEqual(webworkers.refresh(force=True)["uids"], {1001})
        self.assertEqual(webworkers.site_uids(), {1001})

    def test_it_is_not_read_in_every_sweep(self):
        scan = mock.Mock(return_value=webworkers._EMPTY)
        self.patch(webworkers, "scan", scan)
        self.patch(webworkers, "declared_accounts", lambda: frozenset())
        for t in (1000.0, 1030.0, 1000.0 + webworkers.REFRESH_S + 1):
            webworkers.refresh(now=t)
        self.assertEqual(scan.call_count, 2)


class WhatIsConfigured(Base):
    def conf(self, rel, text):
        path = self.d + rel
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def site(self, rel):
        os.makedirs(self.d + rel, exist_ok=True)
        return self.d + rel

    def test_roots_follow_the_includes_of_the_panels(self):
        a, b, c = self.site("/home/a/public_html"), self.site("/home/b/web"), self.site("/srv/c")
        self.conf("/etc/nginx/nginx.conf", "http {\n  include /etc/nginx/panel/*.conf;\n  include extra.conf;\n}\n")
        self.conf("/etc/nginx/panel/a.conf", f"server {{ \n root {a};\n include /etc/nginx/panel/deep/*.inc;\n}}\n")
        self.conf("/etc/nginx/panel/deep/b.inc", f"  root \"{b}\";\n".replace('"', ""))
        self.conf("/etc/apache2/apache2.conf", f"ServerRoot \"/etc/apache2\"\nIncludeOptional sites/*.conf\n"
                                              f"Include {''}/etc/apache2/users\n")
        self.conf("/etc/apache2/sites/c.conf", f"<VirtualHost *:80>\n  DocumentRoot \"{c}\"\n</VirtualHost>\n")
        self.assertEqual(webroots.roots(self.d), sorted([a, b, c]))

    def test_an_include_loop_or_a_pipe_does_not_stop_it(self):
        self.conf("/etc/nginx/nginx.conf", "include /etc/nginx/*.conf;\ninclude /etc/nginx/tubo;\n")
        os.mkfifo(self.d + "/etc/nginx/tubo")
        self.assertEqual(webroots.roots(self.d), [])
        both = os.open(self.d + "/etc/nginx/tubo", os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, both)
        os.write(both, b"root /srv;\n")
        self.assertEqual(webworkers.read_conf(self.d + "/etc/nginx/tubo"), "")

    def test_each_site_of_a_shared_directory_is_its_own_root(self):
        for s in ("uno.es", "dos.es"):
            self.conf(f"/etc/nginx/sites-enabled/{s}", f"  root {self.site(f'/var/www/vhosts/{s}/httpdocs')};\n")
        one = self.site("/var/www/html/public")
        self.conf("/etc/nginx/sites-enabled/html", f"  root {one};\n")
        self.assertEqual(webroots.roots(self.d), sorted([self.d + "/var/www/vhosts/uno.es", self.d + "/var/www/vhosts/dos.es",
                                                         self.d + "/var/www/html"]))

    def test_the_accounts_of_the_pools_even_with_no_worker(self):
        import pwd
        uids = {"sitio1": 1001, "sitio2": 1002, "sitio3": 1003, "root": 0}
        self.patch(pwd, "getpwnam", lambda n: mock.Mock(pw_uid=uids[n]))
        self.conf("/etc/php/8.4/fpm/pool.d/a.conf", "[sitio1]\nuser = $pool\ngroup = $pool\npm = ondemand\n")
        self.conf("/opt/plesk/php/8.3/etc/php-fpm.d/b.conf", "[b]\nuser = \"sitio2\"\n; user = nadie\n")
        self.conf("/etc/php-fpm.d/r.conf", "[r]\nuser = root\n[n]\nuser = 4242\n")
        self.conf("/etc/apache2/apache2.conf", "<VirtualHost *:80>\n SuexecUserGroup sitio3 sitio3\n</VirtualHost>\n")
        self.assertEqual(webworkers.declared_accounts(self.d), {1001, 1002, 1003, 4242})
        self.patch(webworkers, "scan", lambda: webworkers._EMPTY)      # ningún trabajador ahora
        self.patch(webworkers, "declared_accounts", lambda: frozenset({1001}))
        webworkers.refresh(force=True)
        self.assertEqual(webworkers.site_uids(), {1001})

    def test_the_configuration_a_server_was_started_with(self):
        self.conf("/www/server/nginx/conf/nginx.conf", "")
        exe = self.d + "/www/server/nginx/sbin/nginx"
        self.assertEqual(webworkers._conf_of(exe, b"nginx: master process " + exe.encode()),
                         [("nginx", self.d + "/www/server/nginx/conf/nginx.conf")])
        self.conf("/otro.conf", "")
        title = f"nginx: master process {exe} -c {self.d}/otro.conf\0".encode()
        self.assertEqual(webworkers._conf_of(exe, title), [("nginx", self.d + "/otro.conf")])


class WhoWrites(Base):
    def writer(self, cg, chain=("sh",), boxes=(), sshd=(), logged=True, uid=0):
        """`chain`: su programa y los que lo lanzaron (pids 4242, 4243…); `sshd`: los pids que son el del sistema."""
        real = open

        def fake(path, *a, **k):
            if path == "/proc/4242/cgroup":
                return real(self.d + "/cg", *a, **k)
            return real(path, *a, **k)
        with real(self.d + "/cg", "w") as f:
            f.write(f"0::/{cg}\n" if cg else "1:name=systemd:/x\n")
        self.live(servers={FPM}, boxes=boxes, uids={ME})
        with mock.patch.object(webworkers, "open", fake, create=True), \
                mock.patch.object(webworkers, "_ancestors", lambda pid, depth=8: [(4242 + i, b) for i, b in enumerate(chain)]), \
                mock.patch.object(webworkers, "_logged_in", lambda pid: logged), \
                mock.patch.object(webworkers, "_uid", lambda pid: uid), \
                mock.patch.object(procid, "started_at", lambda pid: 1.0), \
                mock.patch.object(procid, "protected", lambda exe, pid=None, **k: "sshd" if pid in sshd else None):
            webworkers._sshd.clear()
            return webworkers.writer(4242)

    def test_by_its_unit_its_session_or_neither(self):
        self.assertEqual(self.writer(FPM), "web")
        self.assertEqual(self.writer(FPM + "/worker"), "web")
        self.assertEqual(self.writer(NODE), "other")           # una aplicación que despliega
        self.session()
        self.assertEqual(self.writer(SESSION), "session")
        self.assertEqual(self.writer("system.slice/cron.service", ("php8.4", "sh", "cron")), "other")
        self.assertEqual(self.writer("user.slice/user-1001.slice/user@1001.service/app.slice/x.service"), "other")
        self.assertEqual(self.writer(f"system.slice/docker-{CID}.scope", boxes={CID}), "web")
        self.assertEqual(self.writer(f"system.slice/docker-{CID}.scope"), "other")

    def test_without_cgroup_v2_by_its_parents(self):
        self.assertEqual(self.writer("", ("sh", "php-fpm8.4")), "web")
        self.assertEqual(self.writer("lve1001", ("sh", "lsphp")), "web")

    def test_a_session_is_what_logind_says_someone_opened(self):
        cases = (({}, "session"), ({"SERVICE": "login", "REMOTE": "0", "REMOTE_HOST": None}, "session"),
                 ({"SERVICE": "cockpit"}, "session"), ({"SERVICE": "gdm-password", "REMOTE": "0", "REMOTE_HOST": None}, "session"),
                 ({"SERVICE": "vsftpd", "CLASS": "background"}, "session"), ({"CLASS": "user-early"}, "session"),
                 # una tarea, un cambio de cuenta, el gestor de usuario, lo que no se conoce y lo que viene de aquí mismo
                 ({"SERVICE": "crond", "CLASS": "background"}, "other"), ({"SERVICE": "cron"}, "other"),
                 ({"SERVICE": "su"}, "other"), ({"SERVICE": "su-l"}, "other"), ({"SERVICE": "runuser-l"}, "other"),
                 ({"SERVICE": "doas"}, "other"), ({"SERVICE": "polkit-1"}, "other"), ({"SERVICE": "systemd-run0"}, "other"),
                 ({"SERVICE": "sudo"}, "other"), ({"SERVICE": "systemd-user", "CLASS": "manager"}, "other"),
                 ({"SERVICE": None}, "other"), ({"CLASS": "background"}, "other"), ({"CLASS": "greeter"}, "other"),
                 ({"REMOTE_HOST": "127.0.0.1"}, "other"), ({"REMOTE_HOST": "::ffff:127.0.0.1"}, "other"),
                 ({"REMOTE_HOST": "198.51.100.4"}, "other"), ({"REMOTE_HOST": "localhost"}, "other"))
        self.patch(recon, "local_ips", lambda: {"198.51.100.4"})
        for said, want in cases:
            with self.subTest(said):
                webworkers._sessions.clear()
                self.session(**said)
                self.assertEqual(self.writer(SESSION), want)

    def test_the_record_of_a_session_is_read_again_if_it_changes_and_has_to_be_of_root(self):
        self.assertEqual(self.writer(SESSION), "other")        # sin ficha no se da por hecho
        self.session(SERVICE="su")
        self.assertEqual(self.writer(SESSION), "other")
        os.unlink(self.sessions + "/7")
        time.sleep(0.01)
        self.session()
        self.assertEqual(self.writer(SESSION), "session")
        self.assertEqual(self.writer("system.slice/x.service/" + SESSION), "other")     # ese scope no es de logind
        self.patch(webworkers, "_SESSIONS_OWNER", ME + 1)
        self.assertEqual(self.writer(SESSION), "other")

    def test_this_server_by_its_names(self):
        import socket
        for name, text in (("HOSTS", "127.0.1.1 web1.casa.es web1 # el nombre\n198.51.100.4  tienda.es\n203.0.113.9 otro.es\nx y\n"),
                           ("RESOLV", "nameserver 9.9.9.9\nsearch interna.es\n")):
            with open(f"{self.d}/{name}", "w") as f:
                f.write(text)
            self.patch(webworkers, name, f"{self.d}/{name}")
        self.patch(socket, "gethostname", lambda: "WEB1")
        self.patch(recon, "local_ips", lambda: {"198.51.100.4"})
        mine = ("web1", "web1.casa.es", "Web1.Casa.es.", "tienda.es", "web1.interna.es", "localhost", "::1", "fe80::1%lo")
        self.assertEqual([webworkers._this_host(h) for h in mine[:-1]], [True] * 7)
        self.assertEqual([webworkers._this_host(h) for h in ("otro.es", "web1.otra.es", "203.0.113.9", "y")], [False] * 4)
        real, fail = webworkers.read_conf, [webworkers.HOSTS]
        webworkers._names.clear()
        self.patch(webworkers, "read_conf", lambda p: "" if p in fail else real(p))
        self.assertEqual([webworkers._this_host(h) for h in ("web1", "tienda.es")], [True, False])
        fail.clear()                                 # no se pudo leer, y no se recuerda: a la siguiente ya se sabe
        self.assertTrue(webworkers._this_host("tienda.es"))

    def test_this_server_by_the_address_the_network_gives_it(self):
        self.patch(recon, "local_ips", lambda: {"10.0.0.5"})
        rows = []
        self.patch(recon, "collect_connections", lambda: [
            {"local_port": here, "remote_ip": ip, "remote_port": there, "state": state} for here, ip, there, state in rows])
        seen, up = "203.0.113.9", "ESTABLISHED"
        for rows[:], mine in (
                ([], False),
                ([(22, seen, 50100, up)], False),                                              # alguien de fuera
                ([(22, seen, 50100, up), (50100, seen, 22, up)], True),                        # los dos extremos, aquí
                ([(22, seen, 50100, up), (50101, seen, 22, up)], False),                       # otra conexión
                ([(22, seen, 50100, up), (50100, "203.0.113.10", 22, up)], False),             # a otro sitio
                ([(22, seen, 50100, up), (50100, seen, 22, "SYN_SENT")], False),               # sin abrir
                ([(22, seen, 22, up)], False)):
            self.assertIs(webworkers._this_host(seen), mine, rows)
        rows[:] = [(22, seen, 50100, up), (50100, seen, 22, up)]
        self.assertTrue(webworkers._this_host(f"::ffff:{seen}"))
        said = {"CLASS": "user", "SERVICE": "sshd", "REMOTE": "1", "REMOTE_HOST": seen}
        self.assertFalse(webworkers._entered(said))
        rows.pop()
        self.assertTrue(webworkers._entered(said))

    def test_being_this_server_only_takes_trust_away(self):
        """Dos conexiones con los puertos cruzados no hacen de nadie una persona: al contrario. Y no hace falta que ningún nombre
        de este servidor lleve a esa dirección."""
        self.patch(recon, "local_ips", lambda: {"10.0.0.5"})
        rows = []
        self.patch(recon, "collect_connections", lambda: [
            {"local_port": here, "remote_ip": ip, "remote_port": there, "state": "ESTABLISHED"} for here, ip, there in rows])
        other, public = "198.51.100.66", "203.0.113.9"
        for name, ip in (("uno de fuera", other), ("la suya, sin nombre que lleve a ella", public)):
            with self.subTest(name), mock.patch.object(webworkers, "_own_names", side_effect=AssertionError("no hace falta")):
                said = {"CLASS": "user", "SERVICE": "sshd", "REMOTE": "1", "REMOTE_HOST": ip}
                rows[:] = [(443, ip, 5000)]
                self.assertTrue(webworkers._entered(said))
                rows.append((5000, ip, 443))
                self.assertFalse(webworkers._entered(said))

    def test_what_comes_out_of_the_ssh_of_the_system(self):
        unit, sftp = "system.slice/ssh.service", ("sftp-server", "sshd-session", "sshd")
        self.assertEqual(self.writer(unit, sftp, sshd={4244}), "session")
        self.assertEqual(self.writer("", sftp, sshd={4244}), "other")
        with mock.patch.object(webworkers, "_vouched", lambda pid, paths: "session" if (pid, paths) == (4244, None) else None):
            self.assertEqual(self.writer("", sftp, sshd={4244}), "session")   # sin unidades, además el fichero de su paquete
        self.assertEqual(self.writer(unit, sftp), "other")                                    # ninguno es el del sistema
        self.assertEqual(self.writer(unit, sftp, sshd={4244}, logged=False), "other")         # nadie ha entrado aún
        self.assertEqual(self.writer(unit, sftp, sshd={4244}, uid=1001), "other")             # lo arrancó una cuenta
        self.assertEqual(self.writer("system.slice/otra.service", sftp, sshd={4244}), "other")

    def test_the_sshd_that_could_not_be_read_is_looked_at_again(self):
        chain, exe, its = [(4243, "sshd")], [None], [None]
        for obj, name, value in ((webworkers, "_uid", lambda pid: 0), (webworkers, "_logged_in", lambda pid: True),
                                 (procid, "started_at", lambda pid: 1.0), (procid, "running_exe", lambda pid: exe[0]),
                                 (procid, "protected", lambda e, pid=None, **k: its[0])):
            self.patch(obj, name, value)

        def said():
            return webworkers._from_sshd(4242, "system.slice/ssh.service", chain)
        self.assertEqual((said(), webworkers._sshd), (None, {}))
        exe[0], its[0] = "/usr/sbin/sshd", "sshd"
        self.assertEqual((said(), webworkers._sshd), ("session", {(4243, 1.0): True}))
        webworkers._sshd.clear()
        its[0] = None                                # se leyó, y no es él: eso sí se recuerda
        self.assertEqual((said(), webworkers._sshd), (None, {(4243, 1.0): False}))

    def test_what_the_package_manager_did_not_answer_is_asked_again(self):
        path = self.write("vsftpd")
        st = os.stat(path)
        k = (path, st.st_dev, st.st_ino, st.st_ctime_ns)
        now, answers = [100.0], [None, None, "modified"]
        self.patch(webworkers._proofs, "clock", lambda: now[0])
        self.patch(procid, "package_state", lambda path: answers.pop(0))
        webworkers._judged[k] = None
        webworkers._prove()
        webworkers._prove()                          # aún no toca
        self.assertEqual((webworkers._judged[k], len(answers)), (None, 2))
        now[0] += webworkers.PROVE_AGAIN_S
        webworkers._prove()
        self.assertEqual((webworkers._judged[k], len(answers)), (None, 1))
        now[0] += webworkers.PROVE_AGAIN_S
        webworkers._prove()
        self.assertEqual((webworkers._judged[k], answers), (False, []))

    def test_the_server_of_files_is_the_one_its_package_put_there(self):
        unit, exe = "system.slice/vsftpd.service", "/usr/sbin/vsftpd"
        st = os.stat(self.write("vsftpd"))
        self.patch(procid, "running_exe", lambda pid: exe)
        self.patch(procid, "system_file", lambda path: st)
        same, asked = [True], []
        self.patch(procid, "_same_inode", lambda pid, s: same[0])
        self.patch(procid, "package_state", lambda path: asked.append(path) or "foreign")
        self.assertEqual(self.writer(unit, ("vsftpd",)), "session")
        self.assertEqual(self.writer("system.slice/xinetd.service", ("vsftpd",)), "session")
        self.assertEqual(self.writer("system.slice/otra.service", ("vsftpd",)), "other")
        with mock.patch.object(procid, "running_exe", lambda pid: "/usr/bin/dash"):
            self.assertEqual(self.writer(unit, ("vsftpd",)), "other")  # en su unidad, pero no es él
        same[0] = False
        self.assertEqual(self.writer(unit, ("vsftpd",)), "other")      # corre otro fichero
        same[0] = True
        path = self.write("a.php")
        webworkers.note(os.stat(path), self.writer(unit, ("vsftpd",)))
        self.assertEqual((webworkers.writer_of(os.stat(path)), asked), ("session", []))    # el gestor de paquetes no se espera
        real = os.stat
        with mock.patch.object(webworkers.os, "stat", lambda p, *a, **k: st if p == exe else real(p, *a, **k)):
            for _ in range(2):
                webworkers.refresh()                                   # el barrido
        self.assertEqual(asked, [exe])                                  # y una vez por fichero
        self.assertEqual(webworkers.writer_of(os.stat(path)), "other")  # lo apuntado se corrige
        self.assertEqual(self.writer(unit, ("vsftpd",)), "other")

    def test_a_process_that_is_gone_is_not_guessed(self):
        self.assertIsNone(webworkers.writer(2 ** 22 + 1))

    def test_a_renamed_file_keeps_who_wrote_it(self):
        path = self.write(".index.php.a1b2")
        webworkers.note(os.stat(path), "session")
        os.rename(path, self.root + "/index.php")
        self.assertEqual(webworkers.writer_of(os.stat(self.root + "/index.php")), "session")


class ASiteWithItsOwnAccount(Base):
    """La cuenta del sitio es la del proceso web y la de quien sube sus páginas."""

    def setUp(self):
        super().setUp()
        self.live(servers={FPM}, uids={ME})
        for name in ("on_uid", "on_fork"):    # las escaladas tienen sus pruebas
            self.patch(privwatch, name, lambda *a, **k: None)
        self.patch(proctable, "pids", lambda: [])
        webworkers._follow()
        self.assertEqual(self.scan(), [])     # siembra

    def scan(self):
        return webroots.scan([self.root], set(), sites={ME})

    def event(self, path, who):
        """El aviso de fanotify de quien cerró ese fichero."""
        fd = os.open(path, os.O_RDONLY)
        try:
            with mock.patch.object(webworkers, "writer", lambda pid: who), \
                    mock.patch.object(webrce, "_writer", lambda pid: (ME, "/usr/sbin/php-fpm8.4")):
                return webrce.handle(fd, 4242, [self.root], {33}, path=path)
        finally:
            os.close(fd)

    # los avisos del núcleo, como llegan
    def note(self, what, pid, child=0, ago=0.0):
        ts = time.monotonic_ns() - int(ago * 1e9)
        ev = struct.pack("=IIQIIII", what, 0, ts, pid, pid, child, child) + b"\0" * 8
        body = struct.pack("=IIIIHH", 1, 1, 0, 0, len(ev), 0) + ev
        privwatch.feed(struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body)

    def runs(self, pid, who):
        with mock.patch.object(webworkers, "_writer_now", lambda p: who):
            self.note(privwatch.PROC_EVENT_UID, pid)

    def fork(self, pid, child, ago=0.0):
        self.note(privwatch.PROC_EVENT_FORK, pid, child, ago)

    def end(self, *pids, ago=0.0):
        for pid in pids:
            self.note(privwatch.PROC_EVENT_EXIT, pid, ago=ago)

    def gone(self, path, pid):
        """El aviso de fanotify de un proceso que ya no está."""
        fd = os.open(path, os.O_RDONLY)
        try:
            with mock.patch.object(webworkers, "_writer_now", lambda p: None), \
                    mock.patch.object(webrce, "_writer", lambda p: (None, None)):
                return webrce.handle(fd, pid, [self.root], {33}, path=path)
        finally:
            os.close(fd)

    def test_what_the_web_process_writes_is_seen_and_moved(self):
        path = self.write("wp-content/uploads/a.php")
        self.assertIsNotNone(self.event(path, "web"))
        (f,) = [x for x in webrce.sweep(False, {}) if x["kind"] == "webshell_file"]
        self.assertEqual((f["sev"], f["target"]["path"]), ("crit", path))
        self.assertEqual(response.classify(f)["tier"], 1)
        (g,) = self.scan()                       # el barrido dice lo mismo: una sola huella
        self.assertEqual(g["fp_key"], f["fp_key"])
        for both in ([g, f], [f, g]):            # y una sola cosa que hacer: la que dice quién lo escribió
            self.assertEqual(webrce.one_per_script(both), [f])

    def test_a_sweep_answers_once_to_each_script(self):
        paths = [self.write(f"wp-content/uploads/{n}.php") for n in "ab"]
        for p in paths:
            self.assertIsNotNone(self.event(p, "web"))
        ran = {"webroots.scan": self.scan, "_coverage_012": lambda: webrce.sweep(False, {})}
        name = guard._detector_name

        def only_the_web(fn, default):
            return fn() if name(fn) == "one_per_script" else ran.get(name(fn), lambda: default)()
        self.patch(guard, "_quietly", only_the_web)
        out = guard._detectors_010({}, {}, {})
        self.assertEqual(sorted((f["kind"], f["target"]["path"]) for f in out), [("webshell_file", p) for p in paths])
        self.assertTrue(all(f["target"]["pid"] == 4242 for f in out))

    def test_of_the_same_script_the_gravest_stays_and_the_rest_is_not_touched(self):
        def one(sev, key="webshell_file|/w/a.php", kind="webshell_file", **target):
            return {"sev": sev, "kind": kind, "fp_key": key, "target": target}
        low, high, crit, said = one("low"), one("high", writer="other"), one("crit"), one("crit", writer="php-fpm")
        other, plain = one("low", "webshell_file|/w/b.php"), {"sev": "low", "kind": "webshell_file", "target": {}}
        self.assertEqual(webrce.one_per_script([low, high, other, crit, plain]), [other, crit, plain])
        self.assertEqual(webrce.one_per_script([high, crit, said, plain, plain]), [said, plain, plain])
        same = [one("med", "x", "cpu_heavy"), one("crit", "x", "cpu_heavy")]          # lo de otros detectores, como venía
        self.assertEqual(webrce.one_per_script(same), same)

    def test_what_a_session_uploads_is_not(self):
        path = self.write("wp-content/uploads/a.php")
        self.assertIsNone(self.event(path, "session"))
        self.assertEqual(self.scan() + self.scan(), [])
        self.assertEqual(webrce.sweep(False, {}), [])

    def test_code_injected_into_a_page_by_the_web_process(self):
        path = self.write("index.php", PLAIN)
        self.event(path, "session")
        self.scan()
        with open(path, "ab") as f:
            f.write(SHELL)
        self.assertIsNotNone(self.event(path, "web"))
        self.assertEqual([x["kind"] for x in webrce.sweep(False, {})], ["web_script_modified"])

    def test_a_plugin_installed_from_the_panel_and_a_script_among_the_uploads(self):
        a, b = self.write("wp-content/plugins/x/x.php", PLAIN), self.write("wp-content/uploads/x.php", PLAIN)
        for p in (a, b):
            self.event(p, "web")
        self.assertEqual({f["target"]["path"]: f["sev"] for f in self.scan()}, {a: "low", b: "high"})

    def test_unseen_with_a_signature_is_said_and_not_moved(self):
        path = self.write("a.php")
        self.assertEqual(self.scan(), [])        # puede estar subiéndose: se espera a su aviso
        (f,) = self.scan()
        self.assertEqual((f["sev"], f["target"]["writer"], f["target"]["path"]), ("high", "unknown", path))
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertIsNone(intrusion.signal_of(f))
        self.assertEqual(self.scan(), [])
        self.write("b.php", PLAIN)               # sin firma, nada
        self.assertEqual(self.scan() + self.scan(), [])

    def test_the_notice_that_arrives_while_waiting_decides(self):
        path = self.write("a.php")
        self.assertEqual(self.scan(), [])
        self.event(path, "session")
        self.assertEqual(self.scan() + self.scan(), [])

    def test_a_file_renamed_into_a_script(self):
        path = self.write("wp-content/uploads/foto.jpg")
        self.assertIsNone(self.event(path, "web"))
        os.rename(path, path[:-4] + ".php")
        (f,) = self.scan()
        self.assertEqual(f["sev"], "crit")

    def test_a_command_of_a_session_that_ended_before_its_notice(self):
        """git, cp o sftp-server: escriben y terminan."""
        self.runs(50, "session")
        self.fork(50, 51)
        self.end(51)
        path = self.write("wp-content/uploads/a.php")
        self.gone(path, 51)
        self.assertEqual(self.scan() + self.scan(), [])
        self.assertEqual(webrce.sweep(False, {}), [])

    def test_a_command_of_the_web_that_ended_before_its_notice(self):
        self.runs(60, "web")
        self.fork(60, 61)
        self.fork(61, 62)                        # lo que lanzó la orden que lanzó
        self.end(61, 62)
        path = self.write("index.php", PLAIN)
        self.event(path, "session")
        self.scan()
        with open(path, "ab") as f:
            f.write(SHELL)
        self.assertIsNotNone(self.gone(path, 62))
        self.assertEqual([x["kind"] for x in webrce.sweep(False, {})], ["web_script_modified"])

    def test_the_notice_of_its_birth_comes_later(self):
        self.runs(50, "session"), self.runs(60, "web")
        mine, theirs = self.write("mine.php"), self.write("theirs.php")
        self.assertIsNone(self.gone(mine, 51))
        self.assertIsNone(self.gone(theirs, 61))
        self.assertEqual(webrce.sweep(False, {}), [])         # aún no se sabe: se espera
        for parent, pid in ((50, 51), (60, 61)):
            self.fork(parent, pid, ago=1.0)
            self.end(pid)
        self.assertEqual([x["target"]["path"] for x in webrce.sweep(False, {})], [theirs])
        self.assertEqual([x["target"]["path"] for x in self.scan() + self.scan()], [theirs])

    def test_what_is_not_known_for_sure_is_not_guessed(self):
        self.runs(50, "session")
        self.fork(50, 51)
        self.assertEqual(webworkers.who_was(51), "session")
        self.fork(7, 51)                                      # el mismo pid, otro proceso
        self.assertIsNone(webworkers.who_was(51))
        self.fork(50, 52, ago=60)
        self.end(52, ago=40)                                  # terminó mucho antes
        self.assertIsNone(webworkers.who_was(52))
        self.fork(50, 53)
        self.assertIsNone(webworkers.who_was(53, time.monotonic_ns() - 10 ** 9))     # nació después
        self.runs(50, "other")                                # cambió de cuenta y ya no está en la sesión
        self.assertIsNone(webworkers.who_was(50))
        self.assertEqual(webworkers.who_was(53), "session")
        privwatch.lost()
        self.assertIsNone(webworkers.who_was(53))

    def test_only_when_a_site_has_its_own_account(self):
        with mock.patch.object(webroots, "named_uids", lambda now=None: {ME}):
            webworkers._follow()
        self.assertFalse(webworkers.tracking())
        self.runs(50, "session")
        self.assertIsNone(webworkers.who_was(50))

    def test_the_sessions_that_were_already_open_and_a_bound(self):
        self.session()
        cgs = {70: SESSION, 71: FPM + "/w", 72: "system.slice/cron.service"}
        with mock.patch.object(proctable, "pids", lambda: list(cgs)), \
                mock.patch.object(proctable, "cgroup_text", lambda pid: f"0::/{cgs[pid]}\n"):
            webworkers._follow()
        self.assertEqual([webworkers.who_was(p) for p in cgs], ["session", "web", None])
        with mock.patch.object(webworkers, "FAMILY_MAX", 100):
            for i in range(1000, 1400):
                self.fork(70, i)
                self.end(i)
        self.assertLessEqual(len(webworkers._family), 100)
        self.assertEqual(webworkers.who_was(70), "session")   # antes, los que ya terminaron
        self.assertEqual(webworkers.who_was(1399), "session")

    def appears(self, path, pid, who, name=None, mask=webrce.FAN_CREATE | webrce.FAN_ONDIR):
        """El aviso del núcleo de un directorio nuevo: el identificador de su padre y su nombre."""
        parent, key = os.path.dirname(path), struct.pack("=Ii", 8, 1) + b"padre-01"
        webrce._by_handle.clear()
        webrce._by_handle[key] = {parent, "/otro/disco"}
        info = b"\1" * 8 + key + os.fsencode(name or os.path.basename(path)) + b"\0"
        info = struct.pack("=BBH", 2, 0, 4 + len(info)) + info
        ev = struct.pack("=IBBHQii", 24 + len(info), 3, 0, 24, mask, -1, pid) + info
        with mock.patch.object(webworkers, "_writer_now", lambda p: who), \
                mock.patch.object(webrce, "_mark", lambda d, libc: self.marked.append(d) or True):
            return webrce._dir_events(ev, None)

    def test_what_a_new_directory_brings_is_of_who_created_it(self):
        self.marked = []
        self.write("repo/sub/x.php"), self.write("wp-content/plugins/mal/m.php")
        self.assertEqual(self.appears(self.root + "/repo", 50, "session"), 1)
        self.assertEqual(self.marked, [self.root + "/repo", self.root + "/repo/sub"])     # vigilados desde ya
        self.assertEqual(self.appears(self.root + "/wp-content/plugins/mal", 60, "web"), 1)
        self.assertEqual([x["target"]["path"] for x in self.scan() + self.scan()],
                         [self.root + "/wp-content/plugins/mal/m.php"])
        self.appears(self.root + "/wp-content/plugins/mal", 50, "session")     # moverlo después no lo blanquea
        self.assertEqual(webworkers.writer_of(os.stat(self.root + "/wp-content/plugins/mal/m.php")), "web")

    # ── otro programa de la misma cuenta ──
    def changed(self, path, who, data, how="ab"):
        with open(path, how) as f:
            f.write(data)
        return self.event(path, who)

    def told(self):
        """Lo que dicen dos vueltas del guardián."""
        return [f for _ in range(2) for f in webrce.sweep(False, {}) + self.scan()]

    def test_a_script_that_was_already_there_is_told_once_per_signature(self):
        path = self.write("index.php", PLAIN)
        self.event(path, "session")
        self.assertEqual(self.told(), [])
        self.assertIsNone(self.changed(path, "other", b"<?php echo 1; ?>\n"))
        self.assertEqual(self.told(), [])
        self.assertIsNotNone(self.changed(path, "other", SHELL + b"\n"))
        (f,) = self.told()
        self.assertEqual((f["sev"], f["kind"], f["target"]["writer"], f["target"]["modified"]),
                         ("high", "webshell_file", "other", True))
        self.assertIn("ya estaba", f["detail"])
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertIn("no lo escribió el servidor web", response.classify(f)["action"])
        self.assertIsNone(intrusion.signal_of(f))
        self.changed(path, "other", SHELL + b"\n" + PLAIN + b"\n<?php echo 2; ?>", "wb")       # la misma línea, en otra versión
        self.assertEqual(self.told(), [])
        self.changed(path, "other", b"\n<?php eval(base64_decode($x)); ?>\n")          # otra línea con firma
        self.assertEqual(len(self.told()), 1)
        self.changed(path, "session", PLAIN, "wb")                                       # quien lo gestiona lo limpió
        self.changed(path, "other", SHELL)
        self.assertEqual(len(self.told()), 1)
        self.changed(path, "other", PLAIN, "wb")                                         # o se quitó solo
        self.changed(path, "other", SHELL)
        self.assertEqual(len(self.told()), 1)

    def test_what_was_known_survives_a_restart(self):
        path = self.write("index.php", PLAIN)
        self.scan()
        self.changed(path, "other", b"\n" + SHELL)
        self.assertEqual(len(self.told()), 1)
        webroots._signed_file["path"] = None
        self.changed(path, "other", SHELL + b"\n", "wb")
        self.assertEqual(self.told(), [])

    def test_another_file_put_in_its_place(self):
        path = self.write("index.php", PLAIN)
        self.scan()
        tmp = self.write("sedXyz", PLAIN + b"\n" + SHELL)     # sed -i, mv: otro inodo con el mismo nombre
        self.event(tmp, "other")
        os.rename(tmp, path)
        (f,) = self.told()
        self.assertEqual((f["target"]["path"], f["target"]["writer"], f["target"].get("modified")), (path, "other", True))
        tmp = self.write("sedXyz", SHELL + b"\n")
        self.event(tmp, "other")
        os.rename(tmp, path)
        self.assertEqual(self.told(), [])

    def test_a_new_script_of_another_program_is_told_by_the_sweep_of_the_roots(self):
        path = self.write("nuevo.php")
        self.event(path, "other")
        (f,) = self.told()
        self.assertEqual((f["target"]["writer"], f["target"].get("modified")), ("other", None))
        self.assertIn("tarea programada", f["why"])
        self.write("otro.php", PLAIN)
        self.event(self.root + "/otro.php", "other")
        self.assertEqual(self.told(), [])
        os.unlink(path)
        self.scan()
        self.event(self.write("nuevo.php"), "other")          # se quitó y ha vuelto
        self.assertEqual(len(self.told()), 1)

    def test_only_in_the_files_of_the_account_of_a_site(self):
        path = self.write("index.php", PLAIN)
        self.scan()
        self.live(servers={FPM}, uids={ME + 1})
        self.assertIsNone(self.changed(path, "other", SHELL))
        self.assertEqual(webrce.sweep(False, {}), [])

    def test_the_author_that_never_came_and_the_one_that_came_late(self):
        for who, kinds in ((None, ["webshell_file"]), ("other", ["webshell_file"]), ("session", []), ("web", ["web_script_modified"])):
            with self.subTest(who):
                path = self.write(f"p-{who}.php", PLAIN)
                self.event(path, "session")
                self.scan()
                with open(path, "ab") as f:
                    f.write(SHELL)
                self.assertIsNone(self.gone(path, 900))
                self.assertEqual(webrce.sweep(False, {}), [])         # aún no se sabe
                with mock.patch.object(webworkers, "who_was", lambda pid, at=None: who), \
                        mock.patch.object(webrce, "DOUBT_NS", 0):
                    self.assertEqual([x["kind"] for x in webrce.sweep(False, {})], kinds)

    def test_the_line_of_a_signature_and_not_the_whole_file(self):
        one = webroots.signed_lines("/r/a.php", b"<?php\n" + SHELL + b"\necho 1;", "/r")
        self.assertEqual(one, webroots.signed_lines("/r/a.php", b"<?php // v2\n\n  " + SHELL + b"  \necho 2;", "/r"))
        self.assertEqual(webroots.signed_lines("/r/a.php", PLAIN, "/r"), ())
        many = b"\n".join(b"<?php system($_GET['c%d']); ?>" % i for i in range(100))
        self.assertEqual(len(webroots.signed_lines("/r/a.php", many, "/r")), webroots.SIGNED_LINES + 1)
        self.assertNotEqual(webroots.signed_lines("/r/a.php", many, "/r"),
                            webroots.signed_lines("/r/a.php", many + b"\n<?php system($_GET['z']); ?>", "/r"))
        long = b"x" * 9000 + b"system($_GET['c'])" + b"y" * 9000            # una sola línea: lo de alrededor
        self.assertEqual(len(webroots.signed_lines("/r/a.php", long, "/r")), 1)
        conf = b"AddHandler application/x-httpd-php .jpg\n"
        self.assertEqual(webroots.signed_lines("/r/.htaccess", conf, "/r"),
                         webroots.signed_lines("/r/.htaccess", b"# nota\n" + conf, "/r"))

    # ── un directorio que llega hecho ──
    def arrives(self, src, dst, pid, who):
        time.sleep(0.02)       # el cambio de sitio, en otro tic del reloj que lo último que se hizo dentro
        os.rename(src, dst)
        self.marked = []
        self.assertEqual(self.appears(dst, pid, who, mask=webrce.FAN_MOVED_TO | webrce.FAN_ONDIR), 1)

    def prepared(self, n=30):
        for i in range(n):
            self.write(f"../fuera/v2/lib/d{i}/m.php")
        return self.d + "/fuera/v2"

    def test_everything_a_directory_brought_is_of_who_brought_it(self):
        self.patch(webrce, "INSIDE_MAX", 5)
        self.patch(webrce, "MARK_NOW_MAX", 5)
        self.arrives(self.prepared(), self.root + "/v2", 50, "session")
        self.assertEqual(len(self.marked), 5)                  # los demás se vigilan en el barrido
        self.assertEqual(self.told(), [])
        self.arrives(self.prepared(), self.root + "/v3", 60, "web")
        self.assertEqual(len({f["target"]["path"] for f in self.scan()}), 30)

    def test_what_changed_or_came_later_is_not(self):
        self.arrives(self.prepared(3), self.root + "/v2", 50, "session")
        time.sleep(0.02)
        with open(self.root + "/v2/lib/d0/m.php", "ab") as f:       # cambiado después
            f.write(b"\n")
        os.makedirs(self.d + "/fuera2/x")
        self.write("../fuera2/x/n.php")
        time.sleep(0.02)
        os.rename(self.d + "/fuera2/x", self.root + "/v2/lib/d1/x")  # traído dentro después, por no se sabe quién
        self.assertEqual({(f["target"]["path"][len(self.root):], f["target"]["writer"]) for f in self.told()},
                         {("/v2/lib/d0/m.php", "unknown"), ("/v2/lib/d1/x/n.php", "unknown"), ("/v2/lib/d1/m.php", "unknown")})

    def test_its_own_author_goes_first_and_the_one_not_read_yet_is_waited_for(self):
        src = self.prepared(2)
        webworkers.note(os.stat(src + "/lib/d0/m.php"), "web")
        time.sleep(0.02)
        os.rename(src, self.root + "/v2")
        self.marked = []
        self.appears(self.root + "/v2", 51, None, mask=webrce.FAN_MOVED_TO | webrce.FAN_ONDIR)
        self.runs(50, "session")
        self.fork(50, 51, ago=1.0)
        self.assertEqual([f["target"]["path"] for f in self.told()], [self.root + "/v2/lib/d0/m.php"])

    def test_a_directory_that_changed_inside_does_not_say_when_it_came(self):
        os.makedirs(self.root + "/v2")
        st = os.stat(self.root + "/v2")
        same = mock.Mock(st_dev=st.st_dev, st_ino=st.st_ino, st_uid=ME, st_ctime_ns=st.st_ctime_ns, st_mtime_ns=st.st_ctime_ns)
        self.assertFalse(webworkers.arrived(same, "session", 50))
        self.assertIsNone(webworkers.writer_of(os.stat(self.write("v2/a.php")), self.root + "/v2/a.php", self.root))
        old = mock.Mock(st_dev=st.st_dev, st_ino=st.st_ino, st_uid=ME, st_ctime_ns=10 ** 18, st_mtime_ns=10 ** 18)
        self.assertTrue(webworkers.arrived(old, "session", 50))        # aquí no se apunta: la hora del aviso
        self.assertGreater(webworkers._arrived.get((st.st_dev, st.st_ino))[0], 10 ** 18)

    # ── avisos perdidos ──
    def test_after_a_lost_notice_a_script_without_author_is_told(self):
        self.scan()
        webworkers.missed()
        path = self.write("a/b.php", PLAIN)
        (f,) = self.scan()
        self.assertEqual((f["sev"], f["target"]["writer"], f["target"]["path"]), ("low", "unknown", path))
        self.write("a/c.php", PLAIN)
        self.assertEqual(self.scan(), [])                       # esa vuelta ya lo miró todo
        with mock.patch.object(webroots, "NEW_PER_SWEEP_MAX", 2):
            webworkers.missed()
            for i in range(5):
                self.write(f"b/{i}.php", PLAIN)
            self.assertEqual(len(self.scan()), 2)

    def test_the_hour_of_a_file_goes_behind_the_clock(self):
        """El núcleo pone a los ficheros la hora de su último tic: lo que cambió justo al empezar la vuelta también cuenta."""
        path = self.write("a.php", PLAIN)
        self.event(path, "session")
        webworkers.reset()
        self.live(servers={FPM}, uids={ME})
        self.patch(webroots, "time", mock.Mock(wraps=time, time_ns=lambda: time.time_ns() + 10**9))
        if sys.platform != "linux":                             # ahí lee su reloj, que no es el cambiado
            self.patch(webroots, "_file_clock", time.time_ns)
        self.scan(), self.scan()
        webworkers.missed()
        with open(path, "ab") as f:
            f.write(SHELL)
        self.assertEqual([(f["target"]["path"], f["target"]["modified"]) for f in self.told()], [(path, True)])
        with mock.patch.object(webroots.sys, "platform", "linux"):
            said = mock.Mock(side_effect=OSError(22, "no hay"))
            for real, want in ((lambda clock: clock, 5), (said, 7)):
                self.patch(webroots, "time", mock.Mock(clock_gettime_ns=real, time_ns=lambda: 7))
                self.assertEqual(FILE_CLOCK(), want)

    def test_a_script_that_changed_when_notices_were_lost(self):
        a, b = self.write("a.php", PLAIN), self.write("b.php", PLAIN)
        self.event(a, "session"), self.event(b, "session")
        self.scan(), self.scan()
        webworkers.reset()
        self.live(servers={FPM}, uids={ME})
        with open(a, "ab") as f:
            f.write(SHELL)
        self.tick()
        self.assertEqual(self.told(), [])                       # sin avisos perdidos, el directorio no ha cambiado
        webworkers.missed()
        with open(b, "ab") as f:
            f.write(SHELL)
        self.assertEqual({(f["target"]["path"], f["target"]["modified"]) for f in self.told()}, {(b, True)})
        webworkers.missed()
        with open(b, "ab") as f:
            f.write(b"\n<?php eval(base64_decode($x)); ?>")
        webworkers.note(os.stat(b), "web")                      # se sabe quién, pero su aviso no llegó a contarse
        self.assertEqual({(f["target"]["path"], f["kind"], f["sev"]) for f in self.told()}, {(b, "web_script_modified", "crit")})

    def test_a_file_or_a_link_is_not_a_new_directory(self):
        self.marked = []
        self.assertEqual(self.appears(self.write("a.txt"), 50, "session", mask=webrce.FAN_CREATE), 0)
        os.symlink("/etc", self.root + "/enlace")
        self.assertEqual(self.appears(self.root + "/enlace", 50, "session"), 0)
        self.assertEqual(self.appears(self.root + "/no-esta", 50, "session"), 0)
        self.assertEqual(self.marked, [])

    def test_a_directory_created_again_is_watched_again(self):
        calls = []

        class Libc:
            def fanotify_mark(self, fd, flags, mask, at, path):
                calls.append((fd, os.fsdecode(path)))
                return 0

            def name_to_handle_at(self, at, path, buf, mount, flags):
                struct.pack_into("=Ii8s", buf, 0, 8, 1, struct.pack("=Q", os.stat(path).st_ino))
                return 0
        webrce._state.update(fd=7, dirfd=8)
        d = self.root + "/wp-content"
        self.patch(webrce, "_web_dirs", lambda: {d: webrce_id(d)})
        self.assertEqual(webrce.mark_new(Libc()), 1)
        self.assertEqual(calls, [(7, d), (8, d)])
        self.assertEqual(webrce.mark_new(Libc()), 0)
        os.rename(d, d + "-viejo")
        os.makedirs(d)
        self.assertEqual(webrce.mark_new(Libc()), 1)
        self.assertEqual([len(v) for v in webrce._by_handle.values()], [1])     # el de antes, olvidado
        shutil.rmtree(d)
        self.patch(webrce, "_web_dirs", lambda: {})
        webrce.mark_new(Libc())
        self.assertEqual((webrce._state["marked"], webrce._state["followed"], webrce._by_handle), ({}, {}, {}))

    @unittest.skipUnless(sys.platform == "linux", "fanotify")
    def test_the_kernel_names_the_new_directory(self):
        libc = webrce._libc()
        fds = [libc.fanotify_init(webrce.FAN_CLASS_NOTIF | webrce.FAN_CLOEXEC | webrce.FAN_NONBLOCK | how, os.O_RDONLY)
               for how in (webrce.FAN_REPORT_DFID_NAME, webrce.FAN_REPORT_DFID_NAME)]
        self.addCleanup(lambda: [os.close(f) for f in fds if f >= 0])
        real = libc.fanotify_mark

        class Libc:   # el grupo de lo que se escribe pide ser root: aquí basta con el de directorios
            name_to_handle_at = libc.name_to_handle_at

            def fanotify_mark(self, fd, flags, mask, at, path):
                return 0 if fd == 10 ** 6 else real(fd, flags, mask, at, path)
        webrce._state.update(fd=10 ** 6, dirfd=fds[1])
        if fds[1] < 0 or not webrce._mark(self.root, Libc()) or self.root not in webrce._state["followed"]:
            self.skipTest("este núcleo o este sistema de ficheros no los nombra")
        os.makedirs(self.root + "/nuevo/dentro")
        self.assertEqual(webrce._dir_events(os.read(fds[1], 65536), Libc()), 1)
        self.assertIn(self.root + "/nuevo/dentro", webrce._state["followed"])

    def test_a_shell_from_the_web_unit_with_the_account_of_a_site(self):
        ev = {"exe": "/usr/bin/dash", "parent_exe": "/usr/sbin/php-fpm8.4", "parent_user": "sitio1", "unit": FPM}
        self.assertTrue(execwatch.webshell(ev))
        self.assertFalse(execwatch.webshell({**ev, "unit": "system.slice/otra.service"}))
        self.assertFalse(execwatch.webshell({**ev, "parent_user": "root"}))


class WhatEachOneTakes(unittest.TestCase):
    """Un registro acotado no lo llena uno solo."""

    def test_what_one_puts_does_not_take_out_what_another_put(self):
        s = webworkers.Shares(10, 6)
        for i in range(3):
            self.assertEqual(s.put(f"a{i}", i, "a"), 0)
        self.assertEqual(sum(s.put(f"b{i}", i, "b") for i in range(50)), 44)
        self.assertEqual([s.get(f"a{i}") for i in range(3)], [0, 1, 2])
        self.assertEqual((s.get("b49"), s.get("b43"), len(s)), (49, None, 9))
        for i in range(3):
            s.put(f"c{i}", i, "c")
        self.assertEqual((len(s), s.get("b44"), s.get("a0"), s.get("c0")), (10, None, 0, 0))    # sale de quien más ocupa
        s.put("a0", 7, "c")
        self.assertEqual((s.pop("a0"), s.get("a0", 5), s.pop("a0", 6), len(s)), (7, 5, 6, 9))
        s.clear()
        self.assertEqual((len(s), s.get("a1")), (0, None))

    def test_a_queue_keeps_the_order_and_says_what_it_lost(self):
        lost = []
        q = webworkers.FairQueue(4, lambda x: x[0], lambda: lost.append(1))
        for x in ("a1", "b1", "b2", "a2"):
            q.append(x)
        self.assertEqual(lost, [])
        q.append("b3")
        self.assertEqual((len(q), len(lost)), (4, 1))
        self.assertEqual([q.popleft() for _ in range(4)], ["a1", "b2", "a2", "b3"])
        self.assertRaises(IndexError, q.popleft)
        q.append("a3")
        q.clear()
        self.assertFalse(q)

    def test_the_authors_of_the_scripts_are_not_lost_to_a_cache(self):
        def st(i, uid):
            return mock.Mock(st_dev=1, st_ino=i, st_uid=uid)
        self.addCleanup(webworkers.reset)
        webworkers.reset()
        with mock.patch.object(webworkers, "_notes", webworkers.Shares(100, 40)):
            webworkers.note(st(1, 1001), "web")
            before = webworkers.misses()
            for i in range(1000, 1300):
                webworkers.note(st(i, 1001), "web", script=False)
            self.assertEqual(webworkers.misses(), before)          # lo que no es un script no cuenta
            for i in range(2000, 2300):
                webworkers.note(st(i, 1002), "web")
            self.assertGreater(webworkers.misses(), before)
            self.assertEqual(webworkers.writer_of(st(1, 1001)), "web")

    def test_the_author_that_was_waited_for_takes_the_place_it_had(self):
        st = mock.Mock(st_dev=1, st_ino=5, st_uid=1001)
        self.addCleanup(webworkers.reset)
        for script in (True, False):
            webworkers.reset()
            webworkers.note(st, None, 77, script)
            self.assertIsNone(webworkers.writer_of(st))
            with mock.patch.object(webworkers, "who_was", lambda pid, at=None: "web"):
                self.assertEqual(webworkers.writer_of(st), "web")
            self.assertEqual(webworkers._notes._who[(1, 5)], ("web", 1001, script))


class AnyName(unittest.TestCase):
    def test_it_is_shown_in_one_line_and_kept_as_it_is(self):
        path = "/srv/web/uploads/a\nb\udcff.php"
        for f in (webroots._finding(path, "/srv/web", True), webroots._blind(path, "/srv/web"), webroots._unseen(path, "/srv/web"),
                  webroots._unseen(path, "/srv/web", changed=True), webroots.injected(path, "/srv/web", 0)):
            self.assertTrue(f["detail"].isprintable(), f["detail"])
            self.assertIn("a\\nb\\xff.php", f["detail"])
            self.assertEqual(f["target"]["path"], path)


class AWholeLap(Base):
    """Cada raíz se recorre entera, quepa o no en un barrido."""

    def setUp(self):
        super().setUp()
        shutil.rmtree(self.root)
        for name, v in (("SWEEP_LOOKS", 150), ("SHARE_MIN", 20), ("DIRS_MAX", 20)):
            self.patch(webroots, name, v)
        self.patch(webwalk, "SLICE", 40)
        self.patch(webroots.statsig, "RACY_NS", 0)
        self.want = {self.write(f"{top}/n{i:03}/x.php", PLAIN) for top, n in (("grande", 60), ("a", 5), ("z", 5)) for i in range(n)}
        os.makedirs(self.root + "/vacio/uno/dos")

    def scan(self):
        return webroots.scan([self.root], {ME})

    def lap(self, most=60):
        """Los barridos que hacen falta para terminar la vuelta en curso."""
        got = []
        for n in range(1, most):
            got += self.scan()
            if (webroots.config.read_json(webroots._laps_path(), {}).get(self.root) or {}).get("top") is None:
                return n, [f["target"]["path"] for f in got]
        self.fail("no termina")

    def test_it_ends_and_sees_everything(self):
        n, got = self.lap()
        self.assertGreater(n, 2)
        self.assertEqual(got, [])
        s = webroots.state()[self.root]
        self.assertEqual((set(s["files"]), len(s["dirs"]), s["seeded"]), (self.want, 20, True))
        self.assertEqual(self.lap()[1], [])                                  # lo que no cupo se recuerda
        new = {self.write("grande/n059/y.php"), self.write("z/n004/y.php"), self.write("vacio/uno/dos/y.php")}
        self.assertEqual(set(self.lap()[1]) | set(self.lap()[1]), new)
        self.assertEqual(self.lap()[1] + self.lap()[1], [])

    def test_it_goes_on_where_it_was_after_a_restart(self):
        self.lap(), self.lap()
        visited = []
        real = webwalk.Walk._visit
        self.patch(webwalk.Walk, "_visit", lambda w, d, b: visited.append(d) or real(w, d, b))
        for _ in range(60):
            webroots._kept.update(sig=None, state=None)
            webroots._laps["path"] = None
            webroots._lost.clear()
            self.scan()
            if (webroots.config.read_json(webroots._laps_path(), {})[self.root]).get("top") is None:
                break
        self.assertEqual(len(visited), len(set(visited)))                    # ninguno dos veces en una vuelta
        self.assertEqual(len(visited), 1 + 4 + 70 + 2)

    def test_a_huge_directory_lets_the_others_pass(self):
        self.lap()
        order = []
        real = webwalk.Walk._visit
        self.patch(webwalk.Walk, "_visit", lambda w, d, b: order.append(d) or real(w, d, b))
        self.scan()
        self.assertIn(self.root + "/z", order)                                # en el mismo barrido
        self.assertNotIn(self.root + "/grande/n059", order)
        self.lap()
        self.assertLess(order.index(self.root + "/z/n004"), order.index(self.root + "/grande/n059"))

    def test_only_what_changed_is_listed_unless_notices_were_lost(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.patch(webroots, "SWEEP_LOOKS", 10000)
        self.scan(), self.scan()
        listed = []
        real = webwalk.Walk._list
        self.patch(webwalk.Walk, "_list", lambda w, d: listed.append(d) or real(w, d))
        self.scan()
        self.assertEqual(listed, [])
        new = self.write("grande/n030/y.php")
        self.assertEqual([f["target"]["path"] for f in self.scan()], [new])
        self.assertEqual(listed, [self.root + "/grande/n030"])
        listed.clear()
        webworkers.missed()
        self.scan()
        self.assertEqual(len(listed), 1 + 4 + 70 + 2)

    def test_what_was_not_reached_is_seen_even_if_where_it_was_is_lost(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.scan()
        for _ in range(8):                                                    # cada barrido, sin saber por dónde iba el anterior
            webroots._laps.update(path=None, laps={})
            os.path.exists(webroots._laps_path()) and os.unlink(webroots._laps_path())
            self.scan()
        self.assertEqual(set(webroots.state()[self.root]["files"]), self.want)

    def test_what_appears_and_goes_away_during_the_lap(self):
        self.lap()
        self.scan()
        lap = webroots.config.read_json(webroots._laps_path(), {})[self.root]
        self.assertTrue(lap["late"])
        shutil.rmtree(self.root + "/grande/n000"), shutil.rmtree(self.root + "/a")
        shutil.rmtree(lap["late"][self.root + "/grande"], True)               # justo por donde iba
        new = self.write("grande/n030b/y.php")
        got = self.lap()[1] + self.lap()[1]
        self.assertEqual(set(got), {new})
        s = webroots.state()[self.root]
        self.assertFalse([p for p in [*s["files"], *s["dirs"]] if p.startswith((self.root + "/a/", self.root + "/grande/n000"))])

    def test_a_directory_that_left_its_place_free_is_kept_later(self):
        self.lap()
        shutil.rmtree(self.root + "/a")
        self.lap(), self.lap()
        self.assertEqual(len(webroots.state()[self.root]["dirs"]), 20)

    def test_a_root_that_is_away_keeps_what_was_known_for_a_while(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.lap(), self.lap()
        known = {k: set(webroots.state()[self.root][k]) for k in ("dirs", "files")}
        away = self.root + ".otro"
        for empty in (False, True):
            self.scan()                                                       # a media vuelta y al empezar otra
            os.rename(self.root, away)
            if empty:
                os.mkdir(self.root)
            for _i in range(3):
                self.assertEqual(self.scan(), [])
                self.assertEqual({k: set(webroots.state()[self.root][k]) for k in known}, known)
            if empty:
                os.rmdir(self.root)
            os.rename(away, self.root)
            self.assertEqual(self.lap()[1] + self.lap()[1], [])
        os.rename(self.root, away)
        self.lap()
        later = time.time() + webwalk.AWAY_S + 1
        self.patch(webwalk.time, "time", lambda: later)
        self.lap()
        s = webroots.state()[self.root]
        self.assertEqual((len(s["dirs"]), len(s["files"])), (0, 0))

    def test_each_time_a_root_is_away_counts_on_its_own(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.patch(webroots, "SWEEP_LOOKS", 10000)
        up = self.d + "/srv"
        os.makedirs(up)
        os.rename(self.root, up + "/sitio")
        self.root = up + "/sitio"
        self.scan(), self.scan()
        known, real, day = set(webroots.state()[self.root]["files"]), time.time, [0]
        self.assertTrue(known)
        self.patch(webwalk.time, "time", lambda: real() + day[0] * 86400)
        for day[0] in (0, 1, 10):
            with self.subTest(day=day[0]):
                sig = os.stat(self.root).st_ctime_ns
                os.rename(up, up + ".otro")                                   # como un montaje: la raíz vuelve tal como estaba
                os.makedirs(self.root)
                self.assertEqual(self.scan() + self.scan(), [])
                self.assertEqual(set(webroots.state()[self.root]["files"]), known)
                shutil.rmtree(up)
                os.rename(up + ".otro", up)
                self.assertEqual(os.stat(self.root).st_ctime_ns, sig)
                self.assertEqual(self.scan() + self.scan(), [])
                self.assertFalse(webroots._laps["laps"][self.root].get("gone"))

    def test_a_root_out_of_the_list_while_it_does_not_exist_is_compared_when_it_comes_back(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.patch(webroots, "SWEEP_LOOKS", 10000)
        other, away = self.d + "/otra", self.root + ".otro"
        os.makedirs(other)

        def scan(listed=None):
            return [f["target"]["path"] for f in webroots.scan([r for r in (self.root, other) if os.path.isdir(r)]
                                                               if listed is None else listed, {ME})]
        scan(), scan()
        known = set(webroots.state()[self.root]["files"])
        os.rename(self.root, away)
        for _i in range(3):
            self.assertEqual(scan(), [])
            self.assertEqual(set(webroots.state()[self.root]["files"]), known)
        since = webroots._laps["laps"][self.root]["gone"][self.root]
        webroots._laps.update(path=None, laps={})             # un reinicio no empieza la cuenta de nuevo
        scan()
        self.assertEqual(webroots._laps["laps"][self.root]["gone"][self.root], since)
        with mock.patch.object(webroots.config, "write_json") as wrote:
            scan()
        self.assertEqual(wrote.call_count, 0)
        new = away + "/a/n000/nuevo.php"
        with open(new, "wb") as f:
            f.write(PLAIN)
        os.rename(away, self.root)
        self.assertEqual(scan([other]), [])                   # ha vuelto, y la lista aún no lo dice
        self.assertEqual(scan() + scan(), [self.root + "/a/n000/nuevo.php"])
        self.assertEqual(webroots.config.read_json(webroots._laps_path(), {})[self.root].get("gone"), {})
        scan([other])
        self.assertNotIn(self.root, webroots.state())         # existe y ya no se sirve
        scan(), scan()
        shutil.rmtree(self.root)
        scan()
        self.assertIn(self.root, webroots.state())
        later = time.time() + webwalk.AWAY_S + 1
        self.patch(webwalk.time, "time", lambda: later)
        scan(), scan()
        self.assertNotIn(self.root, webroots.state())

    def test_a_directory_is_forgotten_when_it_is_gone_not_when_it_cannot_be_looked_at(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.lap(), self.lap()
        known = set(webroots.state()[self.root]["files"])
        real, err = os.lstat, [errno.EIO]

        def lstat(path, *a, **k):
            if str(path).startswith(self.root + "/a"):
                raise OSError(err[0], "x")
            return real(path, *a, **k)
        with mock.patch.object(webwalk.os, "lstat", lstat):
            self.lap(), self.lap()
            self.assertEqual(set(webroots.state()[self.root]["files"]), known)
            err[0] = errno.ENOENT
            self.lap(), self.lap()
        self.assertFalse([p for p in webroots.state()[self.root]["files"] if p.startswith(self.root + "/a/")])

    def test_a_root_that_cannot_be_looked_at_does_not_hold_the_sweep(self):
        self.lap()
        self.scan()
        real = os.lstat

        def lstat(path, *a, **k):
            if str(path).startswith(self.root):
                raise OSError(errno.ESTALE, "x")
            return real(path, *a, **k)
        known = set(webroots.state()[self.root]["files"])
        with mock.patch.object(webwalk.os, "lstat", lstat):
            self.scan(), self.scan()
        self.assertEqual(set(webroots.state()[self.root]["files"]), known)
        self.assertEqual(self.lap()[1] + self.lap()[1], [])

    def test_an_empty_mount_point_keeps_what_was_mounted_there(self):
        self.patch(webroots, "DIRS_MAX", 200)
        self.lap(), self.lap()
        self.scan()
        known = {p for p in webroots.state()[self.root]["files"] if p.startswith(self.root + "/a/")}
        walk = webwalk.Walk(self.root, webroots.state()[self.root]["dirs"], {}, 9, webroots.SCRIPT_EXT.search)
        d = self.root + "/a"
        dev, sep, rest = walk.dirs[d].partition(":")
        walk.dirs[d] = f"{int(dev) + 1}{sep}{rest}"
        shutil.rmtree(d), os.mkdir(d)
        for x in (d + "/n000", d):
            self.assertEqual(walk._visit(x, [99]), ([], None))
        self.assertEqual((walk.gone, len(known)), ([], 5))
        walk.dirs[d] = f"{dev}{sep}{rest}"                                     # en el mismo dispositivo, se vació
        walk._visit(d, [99])
        self.assertEqual(len(walk.gone), 5)

    def test_without_room_to_remember_them_what_is_new_is_what_changed(self):
        self.patch(webroots, "FILES_LOOSE", 0)
        self.patch(webroots, "max", lambda a, b=None: b if a == 1000 else max(a) if b is None else max(a, b))
        self.tick()
        self.lap(), self.lap()
        self.assertLess(len(webroots.state()[self.root]["files"]), len(self.want))
        self.assertEqual(self.lap()[1], [])
        time.sleep(0.02)
        new = self.write("grande/n058/y.php")
        os.makedirs(self.d + "/fuera")
        self.write("../fuera/m/k.php")
        time.sleep(0.02)
        os.rename(self.d + "/fuera/m", self.root + "/grande/n059/m")          # llega con sus fechas de antes
        self.assertEqual(set(self.lap()[1]) | set(self.lap()[1]), {new, self.root + "/grande/n059/m/k.php"})

    def test_what_is_written_during_the_first_lap_is_not_taken_as_already_there(self):
        self.scan()
        time.sleep(0.02)
        new = self.write("grande/n059/y.php")
        self.assertEqual(self.lap()[1], [new])

    def test_what_was_lost_in_a_lap_counts_until_the_next_one_ends(self):
        def scan():
            return webroots.scan([self.root], set(), sites={ME})
        self.patch(self, "scan", scan)
        self.lap(), self.lap()
        self.scan()                                  # esta vuelta ya pasó por «a»
        webworkers.missed()
        a, b = self.write("a/n000/y.php", PLAIN), self.write("grande/n059/y.php", PLAIN)
        self.assertEqual((self.lap()[1], self.lap()[1]), ([b], [a]))
        c = self.write("a/n001/y.php", PLAIN)
        self.assertEqual(self.lap()[1], [])
        webroots._state_path()
        self.assertIn(c, webroots.state()[self.root]["files"])

    def test_where_nothing_is_watched_a_script_without_author_is_told(self):
        self.patch(self, "scan", lambda: webroots.scan([self.root], set(), sites={ME}))
        self.lap(), self.lap()
        far, near = self.write("grande/n059/y.php", PLAIN), self.write("a/n000/y.php", PLAIN)
        self.patch(webrce, "_state", {**webrce._state, "mode": "on"})
        self.assertEqual(self.lap()[1], [far])       # de los directorios que no caben no se vigila lo que se escribe
        self.assertIn(near, webroots.state()[self.root]["files"])

    def test_a_state_of_before_that_was_cut_short_seeds_the_rest(self):
        self.lap()
        st = webroots.state()[self.root]
        st = {"dirs": st["dirs"], "files": {p: v for p, v in st["files"].items() if os.path.dirname(p) in st["dirs"]},
              "truncated": True}
        webroots.config.write_json(webroots._state_path(), {self.root: st})
        os.unlink(webroots._laps_path())
        self.assertEqual(self.lap()[1], [])
        self.assertEqual(set(webroots.state()[self.root]["files"]), self.want)

    def test_how_long_it_takes_is_said_only_if_it_is_long(self):
        self.lap()
        self.assertEqual(webroots.slow_laps(), [])
        path = webroots._laps_path()
        webroots.config.write_json(path, {"/r": {"top": None, "start": 1, "took": 7300}, "/s": {"top": "/s/a", "start": 0},
                                          "/t": {"top": "/t/a", "start": int((time.time() - 4000) * 1e9)}})
        self.assertEqual([(r, round(s, -2)) for r, s in webroots.slow_laps()], [("/r", 7300), ("/t", 4000)])


class ManySites(Base):
    def test_with_more_sites_than_fit_each_has_its_turn(self):
        roots = [f"{self.d}/s{i}" for i in range(6)]
        for r in roots:
            os.makedirs(r + "/a")
        self.patch(webroots, "SWEEP_LOOKS", 12)      # una o dos raíces por barrido
        self.patch(webroots, "SHARE_MIN", 12)
        looks, real = [], webroots._Sweep.advance
        self.patch(webroots._Sweep, "advance", lambda s, site, share: looks.append(site.root) or real(s, site, share))
        webroots.scan(roots, {ME})
        self.assertLess(len(looks), 4)               # el tope es del barrido, tenga las raíces que tenga
        for _ in range(8):
            webroots.scan(roots, {ME})
        self.assertEqual([r for r in roots if not webroots.state()[r]["seeded"]], [])

    def test_by_turns_and_none_is_left_out(self):
        roots = []
        for i in range(6):
            r = f"{self.d}/s{i}"
            os.makedirs(r + "/a/b")
            roots.append(r)
        self.patch(webroots, "SWEEP_LOOKS", 30)      # dos raíces por barrido
        self.patch(webroots, "SHARE_MIN", 5)
        for _ in range(12):
            self.assertEqual(webroots.scan(roots, {ME}), [])
        self.assertTrue(all(s["seeded"] for s in webroots.state().values()))
        paths = []
        for r in roots:
            paths.append(r + "/a/x.php")
            with open(paths[-1], "wb") as f:
                f.write(SHELL)
        got = [f["target"]["path"] for _ in range(12) for f in webroots.scan(roots, {ME})]
        self.assertEqual(sorted(got), sorted(paths))

    def test_a_signature_is_never_left_out_of_a_long_sweep(self):
        webroots.scan([self.root], {ME})
        for i in range(webroots.NEW_PER_SWEEP_MAX + 5):
            self.write(f"wp-content/uploads/f{i:03}.php", PLAIN)
        path = self.write("wp-content/uploads/z.php")
        got = webroots.scan([self.root], {ME})
        self.assertIn(path, [f["target"]["path"] for f in got])
        self.assertEqual(len(got), webroots.NEW_PER_SWEEP_MAX + 1)
        self.patch(webroots, "NEW_PER_SWEEP_MAX", 0)
        path = self.write("wp-content/uploads/y.php")
        self.assertEqual([f["target"]["path"] for f in webroots.scan([self.root], {ME})], [path])


    def test_the_roots_known_stay_if_they_cannot_be_read_again(self):
        now, got = [100.0], [[self.root], OSError("no se puede leer"), [self.root, self.d]]

        def read():
            x = got.pop(0)
            if isinstance(x, Exception):
                raise x
            return x
        self.patch(webroots, "roots", read)
        self.patch(webroots._roots_seen, "clock", lambda: now[0])
        self.assertEqual(webroots._roots_now(), [self.root])
        now[0] += webroots.ROOTS_TTL_S
        self.assertEqual((webroots._roots_now(), webroots._roots_now(), len(got)), ([self.root], [self.root], 1))
        now[0] += 5
        self.assertEqual(webroots._roots_now(), [self.root, self.d])


if __name__ == "__main__":
    unittest.main()

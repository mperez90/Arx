"""0.1.2 · quién sirve la web y quién escribe en ella, por lo que corre: la cuenta de cada sitio, sus raíces y sus
trabajadores salen de los procesos y de la configuración con la que corren.
Corre con:  python3 scripts/run_tests.py
"""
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

from arx.modules import (execwatch, intrusion, privwatch, proctable, recon, response, webrce, webroots,  # noqa: E402
                         webworkers)

ME = os.getuid()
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
        webrce._state.update(fd=-1, dirfd=-1, marked={}, followed={}, nofollow=False)
        for m in (webworkers.reset, webrce._by_handle.clear, webroots._waiting.clear, webrce._events.clear, webrce._doubt.clear, webrce._fresh.clear,
                  webrce._state["told"].clear):
            m()
            self.addCleanup(m)
        webroots._turn[0] = ""
        webroots._roots_seen["at"] = None
        self.root = self.d + "/sitio"
        os.makedirs(self.root + "/wp-content/uploads")

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def live(self, **kw):
        webworkers._state["live"] = {**webworkers._EMPTY, **{k: frozenset(v) for k, v in kw.items()}}

    def write(self, rel, data=SHELL):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path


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
    def writer(self, cg, chain=("sh",), boxes=()):
        real = open

        def fake(path, *a, **k):
            if path == "/proc/4242/cgroup":
                return real(self.d + "/cg", *a, **k)
            return real(path, *a, **k)
        with real(self.d + "/cg", "w") as f:
            f.write(f"0::/{cg}\n" if cg else "1:name=systemd:/x\n")
        self.live(servers={FPM}, boxes=boxes, uids={ME})
        with mock.patch.object(webworkers, "open", fake, create=True), \
                mock.patch.object(webworkers, "_ancestors", lambda pid, depth=8: list(chain)):
            return webworkers.writer(4242)

    def test_by_its_unit_its_session_or_neither(self):
        self.assertEqual(self.writer(FPM), "web")
        self.assertEqual(self.writer(FPM + "/worker"), "web")
        self.assertEqual(self.writer(NODE), "other")           # una aplicación que despliega
        self.assertEqual(self.writer(SESSION), "session")
        self.assertEqual(self.writer("system.slice/ssh.service", ("sftp-server", "sshd-session")), "session")
        self.assertEqual(self.writer("system.slice/vsftpd.service", ("vsftpd",)), "session")
        self.assertEqual(self.writer("system.slice/cron.service", ("php8.4", "sh", "cron")), "other")
        self.assertEqual(self.writer("user.slice/user-1001.slice/user@1001.service/app.slice/x.service"), "other")
        self.assertEqual(self.writer(f"system.slice/docker-{CID}.scope", boxes={CID}), "web")
        self.assertEqual(self.writer(f"system.slice/docker-{CID}.scope"), "other")

    def test_without_cgroup_v2_by_its_parents(self):
        self.assertEqual(self.writer("", ("sh", "php-fpm8.4")), "web")
        self.assertEqual(self.writer("", ("sftp-server", "sshd")), "session")
        self.assertEqual(self.writer("lve1001", ("sh", "lsphp")), "web")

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


class ManySites(Base):
    def test_by_turns_and_none_is_left_out(self):
        roots = []
        for i in range(6):
            r = f"{self.d}/s{i}"
            os.makedirs(r + "/a/b")
            roots.append(r)
        self.patch(webroots, "SWEEP_DIRS", 6)
        for _ in range(3):
            self.assertEqual(webroots.scan(roots, {ME}), [])
        paths = []
        for r in roots:
            paths.append(r + "/a/x.php")
            with open(paths[-1], "wb") as f:
                f.write(SHELL)
        got = [f["target"]["path"] for _ in range(4) for f in webroots.scan(roots, {ME})]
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


if __name__ == "__main__":
    unittest.main()

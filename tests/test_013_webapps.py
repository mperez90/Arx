"""0.1.3 · de dónde sirve una aplicación, por su proceso: directorio, argumentos, lo que tiene abierto y su raíz."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import zipfile  # noqa: E402

from arx.modules import webapps  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "estado")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.root = os.path.join(self.tmp, "www")
        os.makedirs(self.root)
        self.addCleanup(self.clean)
        self.clean()

    def write(self, rel, data="x"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(data)
        return path

    def clean(self):
        webapps.reset()


class Apps(Base):
    def setUp(self):
        super().setUp()
        self.proc = os.path.join(self.tmp, "proc")
        for p in (mock.patch.object(webapps, "PROC", self.proc),
                  mock.patch.object(webapps, "_NEVER", ("/usr", "/etc", "/proc"))):
            p.start()
            self.addCleanup(p.stop)

    def process(self, pid, cwd, files=(), root="/"):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        os.symlink(cwd, os.path.join(d, "cwd"))
        os.symlink(root, os.path.join(d, "root"))
        for i, f in enumerate(files):
            os.symlink(f, os.path.join(d, "fd", str(i)))
        return pid

    def test_node_serves_from_its_directory(self):
        self.write("app/server.js")
        self.write("app/package.json", "{}")
        app = os.path.join(self.root, "app")
        self.assertEqual(webapps.roots_of(self.process(10, app), "node", ["node", "server.js"]), [app])

    def test_python_from_its_virtual_environment(self):
        self.write("app/venv/pyvenv.cfg", "home=/usr")
        self.write("app/venv/bin/gunicorn")
        self.write("app/wsgi.py")
        app = os.path.join(self.root, "app")
        got = webapps.roots_of(self.process(11, "/"), "python3.13", ["python3", f"{app}/venv/bin/gunicorn", "wsgi:app"])
        self.assertIn(app, got)

    def test_tomcat_by_its_base_and_by_an_open_library(self):
        self.write("tc/webapps/ROOT/index.jsp")
        jar = self.write("otra/WEB-INF/lib/a.jar")
        self.write("otra/index.jsp")
        got = webapps.roots_of(self.process(12, "/", [jar]), "java", ["java", f"-Dcatalina.base={self.root}/tc", "Bootstrap"])
        self.assertEqual(sorted(got), [f"{self.root}/otra", f"{self.root}/tc/webapps"])

    def test_a_chroot_is_looked_at_from_outside(self):
        self.write("jaula/htdocs/index.php")
        jail = os.path.join(self.root, "jaula")
        self.assertEqual(webapps.jail_roots(jail, "/"), [f"{jail}/htdocs"])
        self.assertEqual(webapps.jail_roots("/", "/"), [])

    def test_a_system_directory_is_never_a_root(self):
        for d in ("/", "/usr", "/etc", "/usr/share"):
            self.assertIsNone(webapps.usable(d), d)

    def test_roots_are_kept_and_expire(self):
        self.write("app/server.js")
        app = os.path.join(self.root, "app")
        now = time.time()
        webapps.note([{"roots": (app,), "unit": "a.service", "runtime": "node"}], now)
        self.assertEqual(webapps.roots(), [app])
        self.assertTrue(webapps.code(f"{app}/server.js"))
        self.assertFalse(webapps.code(f"{self.root}/server.js"))
        self.assertFalse(webapps.code(f"{app}/cache/server.js"))
        work = os.path.join(self.root, "work", "app")       # su carpeta puede llamarse como una de trabajo
        os.makedirs(work)
        webapps.note([{"roots": (app, work), "unit": "a.service", "runtime": "node"}], now)
        self.assertTrue(webapps.code(f"{work}/server.js"))
        webapps.note([], now + webapps.KEEP_S + 1)
        self.assertEqual(webapps.roots(), [])

    def test_a_new_root_is_known_at_once(self):
        from arx.modules import webrce, webroots
        app = os.path.join(self.root, "app")
        os.makedirs(app)
        for memo in (webroots._roots_seen, webrce._roots_cache):
            memo.put(None, ["/srv/antes"])
            self.addCleanup(memo.forget)
        webapps.note([{"roots": (app,), "unit": "a.service", "runtime": "node"}], time.time())
        with mock.patch.object(webroots, "declared", return_value=["/srv/antes"]):
            self.assertIn(app, webroots.known_roots())
            self.assertIn(app, webrce._roots())
        webapps._tell()
        with mock.patch.object(webroots, "declared", side_effect=OSError):
            self.assertIn(app, webrce._roots(), "si no se pueden leer, siguen las de antes")

    def test_what_comes_out_of_a_war_is_recognised(self):
        with zipfile.ZipFile(os.path.join(self.root, "t.war"), "w") as z:
            z.writestr("index.jsp", "hola")
        p = self.write("t/index.jsp", "hola")
        self.assertTrue(webapps.unpacked(p, self.root))
        self.write("t/index.jsp", "hol4")
        self.assertFalse(webapps.unpacked(p, self.root))
        self.assertFalse(webapps.unpacked(self.write("t/b.jsp", "hola"), self.root))

    def test_deployment_tools(self):
        self.assertTrue(webapps.deploying(b"/usr/bin/node\0/usr/bin/npm\0install\0"))
        self.assertTrue(webapps.deploying(b"git\0pull\0"))
        self.assertFalse(webapps.deploying(b"node\0server.js\0"))

    def test_a_war_that_is_not_a_file_or_lies_about_its_size_is_not_opened(self):
        path, war = self.write("tienda/index.jsp", "hola"), os.path.join(self.root, "tienda.war")
        os.mkfifo(war)
        self.assertFalse(webapps.unpacked(path, self.root))
        os.unlink(war)
        with zipfile.ZipFile(war, "w") as z:
            for i in range(30):
                z.writestr(f"{i}.txt", "x")
            z.writestr("index.jsp", "hola")
        with mock.patch.object(webapps, "WAR_ENTRIES", 10), mock.patch.object(zipfile, "ZipFile", side_effect=AssertionError):
            self.assertFalse(webapps.unpacked(path, self.root))
        webapps.reset()
        self.assertTrue(webapps.unpacked(path, self.root))

    def test_a_directory_in_a_mount_that_may_hang_is_not_looked_at(self):
        d = os.path.dirname(self.write("app/index.html"))
        link = os.path.join(self.tmp, "enlace")
        os.symlink(d, link)
        self.assertEqual(webapps.usable(link), d)
        real, seen = webapps.fusefence.risky, []
        with mock.patch.object(webapps.fusefence, "risky", lambda p: p.startswith(d) or real(p)), \
                mock.patch.object(webapps.os, "scandir", seen.append):
            self.assertIsNone(webapps.usable(d))
            self.assertIsNone(webapps.usable(link))
        self.assertEqual(seen, [])

    def test_a_root_served_by_two_languages_keeps_both_and_is_written_once(self):
        d = os.path.dirname(self.write("app/index.html"))
        apps = [{"runtime": r, "roots": (d,), "unit": "a.service"} for r in ("python", "node")]
        with mock.patch.object(webapps.config, "write_json", wraps=webapps.config.write_json) as w:
            for i in range(5):
                webapps.note(apps, 1_766_600_000.0 + 60 * i)
            webapps.note(apps[:1], 1_766_600_400.0)
            self.assertEqual(w.call_count, 1)
        self.assertEqual(webapps.found()[d]["runtime"], "node python")


if __name__ == "__main__":
    unittest.main()

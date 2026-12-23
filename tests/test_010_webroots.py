"""v0.1.0 · W3 · un script nuevo en la raíz de una web, escrito por el propio servidor web.

Un webshell llega así: el servidor web escribe un .php en su propia raíz y después se le llama por HTTP. Lo que
despliega una persona lo escribe otro usuario y no se mira. Firma → crit; en un directorio de subidas → high; otro
script del servidor web (un plugin desde el panel) → low. El primer recorrido solo siembra.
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

from arx.modules import response, webroots  # noqa: E402
from _debian_host import setUpModule, tearDownModule  # noqa: E402,F401 - un host Debian también en un runner RHEL
import _settled  # noqa: E402

ME = os.getuid()
SHELL = b"<?php @eval(base64_decode($_POST['x'])); ?>"
PLUGIN = b"<?php\n/* Plugin Name: Hello */\nfunction hello() { return 'hi'; }\n"


class _Root(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "cfg")
        self.root = os.path.join(self.tmp, "www")
        for d in ("wp-content/plugins/hello", "wp-content/uploads/2026/12", "assets"):
            os.makedirs(os.path.join(self.root, d))
        self.write("index.php", b"<?php require 'wp-blog-header.php';")

    def write(self, rel, data):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        # el mtime del directorio cambia en el mismo ns en sistemas rápidos: se fuerza que avance
        st = os.stat(os.path.dirname(path))
        os.utime(os.path.dirname(path), ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        return path

    def scan(self, uids=(ME,)):
        return webroots.scan([self.root], set(uids))


class Scan(_Root):
    def test_the_first_pass_only_seeds(self):
        self.assertEqual(self.scan(), [])
        self.assertEqual(self.scan(), [])

    def test_a_webshell_is_critical(self):
        self.scan()
        p = self.write("wp-content/themes/x/404.php", SHELL)
        out = self.scan()
        self.assertEqual([(f["kind"], f["sev"], f["target"]["path"]) for f in out], [("webshell_file", "crit", p)])
        self.assertTrue(out[0]["target"]["signature"])

    def test_a_script_in_uploads_is_high_and_a_plugin_is_low(self):
        self.scan()
        up = self.write("wp-content/uploads/2026/12/image.php", b"<?php echo 1;")
        pl = self.write("wp-content/plugins/hello/hello.php", PLUGIN)
        sev = {f["target"]["path"]: f["sev"] for f in self.scan()}
        self.assertEqual(sev, {up: "high", pl: "low"})

    def test_what_someone_else_deploys_is_not_looked_at(self):
        self.scan()
        self.write("deploy.php", SHELL)
        self.assertEqual(self.scan(uids={ME + 4242}), [])

    def test_each_file_once_and_again_if_it_comes_back(self):
        self.scan()
        p = self.write("a.php", SHELL)
        self.assertEqual(len(self.scan()), 1)
        self.assertEqual(self.scan(), [])
        os.unlink(p)
        st = os.stat(self.root)
        os.utime(self.root, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        self.scan()
        self.write("a.php", SHELL)
        self.assertEqual(len(self.scan()), 1)

    def test_framework_caches_only_count_with_a_signature(self):
        self.scan()
        for rel in ("bootstrap/cache/config.php", "var/cache/prod/ContainerAbc/getRouter.php",
                    "sites/default/files/php/twig/5f/abc.php", "storage/framework/views/1a2b.php",
                    "templates_c/x.tpl.php"):
            self.write(rel, b"<?php return [];")
        self.assertEqual(self.scan(), [])
        p = self.write("var/cache/prod/evil.php", SHELL)
        self.assertEqual([(f["sev"], f["target"]["path"]) for f in self.scan()], [("crit", p)])

    def test_only_scripts(self):
        self.scan()
        self.write("assets/logo.png", b"\x89PNG")
        self.write("assets/app.js", b"eval(atob(x))")
        self.assertEqual(self.scan(), [])

    def test_a_new_directory_is_seen(self):
        self.scan()
        p = self.write("brand/new/dir/x.phtml", SHELL)
        self.assertEqual([f["target"]["path"] for f in self.scan()], [p])

    def test_links_are_not_followed(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        self.scan()
        os.symlink(outside, os.path.join(self.root, "lnk"))
        st = os.stat(self.root)
        os.utime(self.root, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        with open(os.path.join(outside, "x.php"), "wb") as f:
            f.write(SHELL)
        self.assertEqual(self.scan(), [])

    def test_unchanged_directories_are_not_listed_again(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        self.scan()
        calls = []
        real = os.scandir
        with mock.patch.object(webroots.os, "scandir", lambda p: calls.append(p) or real(p)):
            self.scan()
        self.assertEqual(calls, [])

    def test_a_flood_is_capped(self):
        self.scan()
        for i in range(webroots.NEW_PER_SWEEP_MAX + 10):
            self.write(f"wp-content/uploads/f{i}.php", b"<?php")
        self.assertEqual(len(self.scan()), webroots.NEW_PER_SWEEP_MAX)


class Signatures(unittest.TestCase):
    def test_known_shapes(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        cases = {
            b"<?php system($_GET['c']); ?>": True,
            b"<?php $_POST['f']($_POST['a']); ?>": True,
            b"<?php assert($_REQUEST['x']);": True,
            b"<% Runtime.getRuntime().exec(request.getParameter(\"cmd\")); %>": True,
            b"<%@ Page %><% eval(Request.Item[\"z\"]) %>": True,
            PLUGIN: False,
            b"<?php echo htmlspecialchars($_GET['q']);": False,
        }
        for i, (data, expected) in enumerate(cases.items()):
            p = os.path.join(tmp, f"{i}.php")
            with open(p, "wb") as f:
                f.write(data)
            self.assertEqual(webroots.signature(p), expected, data)


class Roots(unittest.TestCase):
    def test_declared_roots_without_variables_system_paths_or_nesting(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        site, inner = os.path.join(tmp, "site"), os.path.join(tmp, "site", "blog")
        os.makedirs(inner)
        os.makedirs(tmp + "/etc/nginx/sites-enabled")
        with open(tmp + "/etc/nginx/sites-enabled/default", "w") as f:
            f.write(f"server {{\n  root {site};\n  location /b {{ root {inner}; }}\n  root $document_root;\n"
                    f"  root /etc;\n}}\n")
        self.assertEqual(webroots.roots(conf_root=tmp), [site])


class Respond(_Root):
    def test_critical_moves_the_script_to_quarantine(self):
        p = self.write("x.php", SHELL)
        with mock.patch.object(webroots, "roots", lambda: [self.root]):
            status, revert = response._quarantine_webshell({"path": p, "root": self.root})
        self.assertIsNone(revert)
        self.assertFalse(os.path.exists(p))
        self.assertIn("arx restore", status)
        self.assertEqual([q["origin"] for q in response.list_quarantine()], [p])

    def test_outside_its_root_or_through_a_link_nothing_moves(self):
        p = self.write("x.php", SHELL)
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        os.symlink(self.root, os.path.join(other, "via"))
        with mock.patch.object(webroots, "roots", lambda: [self.root]):
            for target in ({"path": p, "root": other}, {"path": os.path.join(other, "via", "x.php"), "root": other},
                           {"path": "/etc/passwd", "root": "/etc"}, {"path": p + "/../x.php", "root": self.root}):
                self.assertIsNone(response._quarantine_webshell(target)[1])
        self.assertTrue(os.path.exists(p))

    def test_a_directory_swapped_for_a_link_does_not_make_root_delete_outside(self):
        p = self.write("wp-content/uploads/x.php", SHELL)  # lo que se vio
        outside = os.path.join(self.tmp, "victim")
        os.makedirs(outside)
        with open(os.path.join(outside, "x.php"), "wb") as f:
            f.write(b"<?php // otro sitio")
        up = os.path.join(self.root, "wp-content", "uploads")
        shutil.rmtree(up)
        os.symlink(outside, up)  # el servidor web cambia el directorio por un enlace antes de que Arx actúe
        with mock.patch.object(webroots, "roots", lambda: [self.root]):
            self.assertIsNone(response._quarantine_webshell({"path": p, "root": self.root})[1])
        self.assertTrue(os.path.exists(os.path.join(outside, "x.php")))

    def test_a_moved_script_counts_for_the_brake(self):
        p = self.write("y.php", SHELL)
        with mock.patch.object(webroots, "roots", lambda: [self.root]):
            response._quarantine_webshell({"path": p, "root": self.root})
        self.assertEqual([e["cls"] for e in response._action_entries()], ["svc"])

    def test_low_is_only_logged(self):
        self.assertEqual(response.classify({"kind": "webshell_file", "sev": "low"})["tier"], 0)
        self.assertEqual(response.classify({"kind": "webshell_file", "sev": "crit"})["tier"], 1)

class WebUidsCache(unittest.TestCase):
    """rc12 (CPU en reposo): getpwnam de cada cuenta web en cada barrido costaba ~10 ms en Debian 13 (las que no
    existen van hasta systemd-userdb). Se guarda mientras /etc/passwd no cambie (firma con ctime) y como mucho 10 min."""
    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.passwd = os.path.join(self.d, "passwd")
        with open(self.passwd, "w") as f:
            f.write("root:x:0:0::/root:/bin/sh\n")
        old = os.stat(self.passwd).st_mtime - 60
        os.utime(self.passwd, (old, old))
        webroots._uids_cache.update(sig=None, uids=frozenset(), at=0.0)
        self.calls = []
        import pwd
        fake = {"www-data": 33}

        def getpwnam(name):
            self.calls.append(name)
            if name not in fake:
                raise KeyError(name)
            return mock.Mock(pw_uid=fake[name])
        p = mock.patch.object(pwd, "getpwnam", getpwnam)
        p.start()
        self.addCleanup(p.stop)
        self.fake = fake

    def uids(self, now):
        with mock.patch.object(webroots, "PASSWD", self.passwd), \
                mock.patch.object(webroots.statsig, "_clock", lambda: 10 ** 30):
            return webroots._web_uids(now=now)

    def test_unchanged_accounts_are_not_looked_up_again(self):
        self.assertEqual(self.uids(1000.0), {33})
        n = len(self.calls)
        self.assertEqual(self.uids(1030.0), {33})
        self.assertEqual(len(self.calls), n)

    def test_a_changed_passwd_is_looked_up_again(self):
        self.uids(1000.0)
        n = len(self.calls)
        self.fake["nginx"] = 101
        with open(self.passwd, "a") as f:
            f.write("nginx:x:101:101::/nonexistent:/usr/sbin/nologin\n")
        self.assertEqual(self.uids(1030.0), {33, 101})
        self.assertGreater(len(self.calls), n)

    def test_at_most_ten_minutes_without_looking(self):
        self.uids(1000.0)
        n = len(self.calls)
        self.uids(1000.0 + webroots.UIDS_TTL_S + 1)
        self.assertGreater(len(self.calls), n)


if __name__ == "__main__":
    unittest.main()

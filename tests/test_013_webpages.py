"""0.1.3 · páginas y JavaScript: qué se aprende de una web y qué cambio se cuenta."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import webapps, webpages  # noqa: E402

PAGE = "<html><title>Tienda</title><script src=\"/js/app.js\"></script><script src=\"https://cdn.uno.net/a.js\"></script></html>"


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
        webpages.reset()
        webapps.reset()


class Pages(Base):
    def seed(self, n=0):
        self.write("index.html", PAGE)
        self.write("js/app.js", "console.log(1)")
        for i in range(n):
            self.write(f"p/{i}.html", PAGE)
        time.sleep(0.02)
        self.now = time.time()
        for _i in range(5):
            self.assertEqual(self.sweep(), [])
        self.assertTrue(webpages._state["roots"][self.root]["seeded"])

    def sweep(self, later=0.0, sets=None):
        self.now += later
        return webpages.sweep(sets or {}, self.now, [self.root], {os.getuid()})

    def change(self, rel, data, who):
        p = self.write(rel, data)
        webpages.note(self.root, p, os.stat(p), who, os.getuid(), "/usr/sbin/php-fpm8.4", 0, 0, self.now, {os.getuid()},
                      webapps.code(p))
        return p

    def test_what_a_page_says(self):
        got = webpages.read(b"<script src='https://A.uno.net/x'></script><script>fetch('//api.dos.net/v')</script>"
                            b"<a href='https://enlace.net'>x</a><title> T </title>")
        self.assertEqual(got["loads"], {"a.uno.net", "api.dos.net"})
        self.assertEqual((got["tags"], got["odd"]), (2, False))
        self.assertEqual(webpages.read(b"<a href='https://enlace.net'>x</a>")["loads"], set())

    def test_the_first_look_only_learns(self):
        self.seed()
        self.assertIn("cdn.uno.net", webpages._state["roots"][self.root]["origins"])

    def test_a_person_or_a_tool_is_not_a_finding_and_is_learned(self):
        self.seed()
        self.change("index.html", PAGE + "<script src='https://cdn.dos.net/b.js'></script>", "session")
        self.assertEqual(self.sweep(400), [])
        self.change("otra.html", "<script src='https://cdn.dos.net/b.js'></script>", "web")
        self.assertEqual(self.sweep(400), [])

    def test_a_whole_package_replaced_by_its_panel_is_an_update(self):
        for i in range(6):
            self.write(f"wp-content/plugins/tienda/js/{i}.js", "var a=1")
        self.seed()
        for i in range(6):
            self.change(f"wp-content/plugins/tienda/js/{i}.js", "fetch('https://api.tres.net/v2')" if i == 0 else "var a=2", "web")
        self.assertEqual(self.sweep(400), [])

    def test_a_new_address_written_by_the_server_is_told_once_and_can_be_accepted(self):
        self.seed()
        p = self.change("index.html", PAGE + "<script src='https://cdn.cuatro.net/b.js'></script>", "web")
        got = self.sweep(400)
        self.assertEqual([(f["sev"], f["item"], f["target"]["path"]) for f in got], [("high", "cdn.cuatro.net", p)])
        self.assertEqual(self.sweep(400), [])
        webpages._told.clear()
        self.change("index.html", PAGE + "<script src='https://cdn.cuatro.net/c.js'></script>", "web")
        self.assertEqual(self.sweep(400, {"web_page_modified": ["cdn.cuatro.net"]}), [])

    def test_rewriting_a_page_with_the_same_content_is_nothing(self):
        self.seed()
        self.change("index.html", PAGE + "<p>otro texto</p>", "web")
        self.assertEqual(self.sweep(400), [])

    def test_state_survives_a_restart(self):
        self.seed(30)
        webpages._save(self.now + 9999)
        webpages.reset()
        webpages._load()
        self.assertEqual(len(webpages._state["roots"][self.root]["pages"]), 32)


if __name__ == "__main__":
    unittest.main()

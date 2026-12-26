"""0.1.3 · el libro de rutas web: quién escribió cada fichero ejecutable y cuándo se pidió por primera vez."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import webbook, webworkers  # noqa: E402

NOW = 1_766_600_000.0
DAY = 86400.0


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
        webbook.reset()


class Book(Base):
    def test_who_wrote_it_and_its_first_request(self):
        p = self.write("a.php")
        webbook.wrote(p, self.root, "session", 1000, "/usr/bin/vim", NOW)
        self.assertIsNone(webbook.asked(p, NOW + 5 * DAY))          # no lo creó el servidor
        self.assertIsNone(webbook.asked(p, NOW + 9 * DAY))
        self.assertEqual(webbook.story(p), {"writer": "session", "uid": 1000, "program": "/usr/bin/vim",
                                            "written": round(NOW), "first_request": round(NOW + 5 * DAY)})

    def test_the_first_request_counts_whenever_it_comes(self):
        p = self.write("b.php")
        webbook.born(p, "www-data", NOW, True, self.root)
        got = webbook.asked(p, NOW + 40 * DAY)
        self.assertEqual((got[1], got[3]), ("www-data", True))
        self.assertIsNone(webbook.asked(p, NOW + 41 * DAY))         # la segunda ya no es noticia

    def test_it_survives_a_restart(self):
        p = self.write("c.php")
        webbook.born(p, "www-data", NOW, True, self.root)
        self.assertTrue(webbook.flush(NOW))
        self.assertTrue((config.state_dir() / "webbook.json").exists())
        webbook.reset()
        self.assertTrue(webbook.asked(p, NOW + 30 * DAY)[3])

    def test_a_file_that_goes_away_keeps_its_story_only_if_the_server_made_it(self):
        a, b = self.write("d.php"), self.write("e.php")
        webbook.born(a, "www-data", NOW, True, self.root)
        webbook.asked(a, NOW + 1)
        webbook.wrote(b, self.root, "session", 0, None, NOW)
        self.write("index.php")
        os.unlink(a)
        os.unlink(b)
        webbook.check(NOW + 60)
        self.assertEqual([g["path"] for g in webbook.vanished(NOW)], [a])
        self.assertFalse(webbook.known(b))

    def test_it_is_bounded(self):
        with mock.patch.object(webbook, "_files", webworkers.Shares(50, 20)):
            for i in range(200):
                webbook.wrote(f"{self.root}/{i % 4}/{i}.php", f"{self.root}/{i % 4}", "session", 1000 + i % 3, None, NOW + i)
            self.assertLessEqual(len(webbook._files._who), 50)

    def test_a_finding_carries_the_route(self):
        p = self.write("f.php")
        webbook.wrote(p, self.root, "web", 33, "/usr/sbin/php-fpm", NOW)
        f = webbook.annotate([{"kind": "webshell_file", "target": {"path": p}}])[0]
        self.assertEqual(f["target"]["route"]["writer"], "web")

    def test_a_root_that_is_empty_for_a_moment_forgets_nothing(self):
        paths = [self.write(f"{i}.php") for i in range(3)]
        for p in paths:
            webbook.wrote(p, self.root, "session", 0, None, NOW)
        away = self.root + ".otro"
        os.rename(self.root, away)
        webbook.check(NOW + 60)
        os.mkdir(self.root)
        webbook.check(NOW + 120)
        self.assertTrue(all(webbook.known(p) for p in paths))
        webbook.check(NOW + 60 + webbook.BLANK_S)          # sigue vacía: ya no están
        self.assertFalse(any(webbook.known(p) for p in paths))

    def test_a_root_that_may_not_answer_is_not_looked_at_and_forgets_nothing(self):
        p = self.write("r.php")
        webbook.wrote(p, self.root, "session", 0, None, NOW)
        with mock.patch.object(webbook.fusefence, "risky", return_value=True), \
                mock.patch.object(webbook.os, "scandir", side_effect=AssertionError):
            webbook.check(NOW + 60)
        self.assertTrue(webbook.known(p))

    def test_a_repeated_request_costs_the_same_with_many_sites_and_sees_a_new_file(self):
        from arx.modules import webrce, webroots
        roots = [f"{self.root}/{i}" for i in range(200)]
        there = {r: {"files": {f"{r}/a.php": [1, 1]}} for r in roots}
        line = '192.0.2.9 - - [10/Dec/2026:10:00:00 +0000] "GET /{} HTTP/1.1" 200 5 "-" "x"'
        webrce._hits.clear()
        self.addCleanup(webrce._hits.clear)
        with mock.patch.object(webroots, "state", lambda: there):
            webrce.http_line(line.format("a.php"), NOW, roots)
            webrce.http_line(line.format("b/c.php"), NOW, roots)
            with mock.patch.object(webbook, "asked", side_effect=AssertionError):
                for _i in range(3):
                    webrce.http_line(line.format("a.php"), NOW, roots)
            path = roots[7] + "/b/c.php"
            webbook.born(path, "www-data", NOW, True, roots[7])
            webrce.http_line(line.format("b/c.php"), NOW + 1, roots)
        self.assertEqual([webrce._hits.popleft()["path"] for _i in range(len(webrce._hits))], [path])


if __name__ == "__main__":
    unittest.main()

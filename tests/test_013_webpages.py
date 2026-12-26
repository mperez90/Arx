"""0.1.3 · páginas y JavaScript: qué se aprende de una web y qué cambio se cuenta."""
import hashlib
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import _settled  # noqa: E402
from arx.modules import webapps, webdeploy, webpages, webworkers  # noqa: E402

PKG = "wp-content/plugins/tienda"
HOST = "fetch('https://api.tres.net/v2')"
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
        self.assertEqual([(f["sev"], f["item"]) for f in self.sweep(400)], [("info", "api.tres.net")])
        s = webpages._state["roots"][self.root]
        self.assertIn("api.tres.net", s["apart"]["/" + PKG])
        self.assertNotIn("api.tres.net", s["origins"])          # de ese paquete, hasta que lleve un tiempo ahí
        for _i in range(4):
            self.sweep(webpages.STABLE_S)
        self.assertIn("api.tres.net", s["origins"])

    def test_a_new_address_written_by_the_server_is_told_once_and_can_be_accepted(self):
        self.seed()
        p = self.change("index.html", PAGE + "<script src='https://cdn.cuatro.net/b.js'></script>", "web")
        got = self.sweep(400)
        self.assertEqual([(f["kind"], f["sev"], f["item"], f["target"]["path"]) for f in got],
                         [("web_page_modified", "high", "cdn.cuatro.net", p)])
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

    def test_a_package_that_arrives_in_pieces_is_one_update(self):
        for i in range(9):
            self.write(f"wp-content/plugins/tienda/js/{i}.js", "var a=1")
        self.seed()
        got = []
        for i in range(9):
            self.change(f"wp-content/plugins/tienda/js/{i}.js", f"fetch('https://api.tres.net/{i}')" if i % 3 == 0 else "var a=2", "other")
            if i % 3 == 2:
                got += self.sweep(120)
        self.assertEqual([f["sev"] for f in got], ["med", "info"])      # a medias, y al completarse

    def test_a_joined_file_repeats_the_site_and_its_address_is_not_learned(self):
        for i in range(3):
            self.write(f"build/js/{i}123456789abcdef0123456789abcdef.js", "var a=1")
        self.seed()
        self.change("build/js/fedcba9876543210fedcba9876543210.js", "fetch('https://api.tres.net/v2')", "web")
        self.assertEqual({f["sev"] for f in self.sweep(400)}, {"info"})
        self.assertNotIn("api.tres.net", webpages._state["roots"][self.root]["origins"])

    def test_a_package_renamed_into_place_is_an_update_with_one_notice(self):
        for i in range(12):
            self.write(f"wp-content/plugins/tienda/{i}.php", "<?php // 1")
            self.write(f"wp-content/plugins/tienda/js/{i}.js", "var a=1")
        self.seed()
        new = os.path.join(self.tmp, "nuevo")
        shutil.copytree(os.path.join(self.root, "wp-content/plugins/tienda"), new)
        for i in range(12):
            with open(os.path.join(new, "js", f"{i}.js"), "w", encoding="utf-8") as f:
                f.write("fetch('https://api.tres.net/v2')" if i == 0 else "var a=2")
        shutil.rmtree(os.path.join(self.root, "wp-content/plugins/tienda"))
        os.rename(new, os.path.join(self.root, "wp-content/plugins/tienda"))
        got = [f for _i in range(6) for f in self.sweep(60)]
        self.assertLessEqual({f["sev"] for f in got}, {"info"})

    def test_a_minified_library_is_not_hidden_code(self):
        for text in ("var f=Function('return this')();function a(e){return atob(e)}", "x.eval;String.fromCharCode(e>>10);setTimeout(t,0)"):
            self.assertFalse(webpages.read(b"<script>" + text.encode() + b"</script>")["odd"], text)

    def test_a_root_that_is_empty_or_away_for_a_moment_keeps_its_pages(self):
        self.seed(20)
        pages = dict(webpages._state["roots"][self.root]["pages"])
        away = self.root + ".otro"
        os.rename(self.root, away)
        self.assertEqual(self.sweep(400), [])
        os.mkdir(self.root)
        self.assertEqual(self.sweep(400), [])
        os.rmdir(self.root)
        os.rename(away, self.root)
        self.assertEqual(self.sweep(400), [])
        self.assertEqual(set(webpages._state["roots"][self.root]["pages"]), set(pages))

    def test_a_folder_full_of_images_is_not_listed_every_time(self):
        _settled.start(self)
        for i in range(400):
            self.write(f"img/{i}.jpg", "")
        self.seed()
        self.sweep(400)
        listed, real = [], os.scandir
        with mock.patch.object(webpages.os, "scandir", lambda d: listed.append(str(d)) or real(d)):
            for _i in range(4):
                self.sweep(60)
        self.assertNotIn(os.path.join(self.root, "img"), listed)

    def test_the_work_of_one_sweep_has_a_ceiling(self):
        for s in range(20):
            self.write(f"{s}/index.html", PAGE)
        with mock.patch.object(webpages, "CPU_S", 0.0):
            webpages.sweep({}, time.time(), [os.path.join(self.root, str(s)) for s in range(20)], {33})
        self.assertLess(sum(len(s["pages"]) for s in webpages._state["roots"].values()), 20)

    # ── una actualización, por partes ──
    def package(self, n=12):
        for i in range(n):
            self.write(f"{PKG}/js/{i}.js", "var a=1")
        self.seed()

    def told(self, got):
        return [(f["sev"], f["item"]) for f in got]

    def pieces(self, at, who, n=12, by=4):
        got = []
        for i in range(n):
            self.change(f"{PKG}/js/{i}.js", HOST if i == at else "var a=2", who)
            if i % by == by - 1:
                got += self.sweep(120)
        return got

    def test_an_update_in_pieces_ends_the_same_wherever_the_address_comes(self):
        for who in ("web", "other", "unknown"):
            for at, sevs in ((0, ["med", "info"]), (11, ["info"])):
                with self.subTest(who=who, at=at):
                    self.clean()
                    shutil.rmtree(self.root)
                    shutil.rmtree(os.environ["ARX_STATE_DIR"])
                    os.makedirs(os.environ["ARX_STATE_DIR"])
                    os.makedirs(self.root)
                    self.package()
                    self.assertEqual([f["sev"] for f in self.pieces(at, who)], sevs)
                    self.assertEqual(self.sweep(700), [])

    def test_a_package_too_large_for_one_sweep_is_one_update(self):
        self.package(60)
        for i in range(60):
            self.write(f"{PKG}/js/{i}.js", HOST if i in (0, 59) else "var a=2")
        got = []
        with mock.patch.object(webpages, "READS", 11), mock.patch.object(webworkers, "writer_of", return_value="web"):
            for _i in range(60):
                got += self.sweep(30)
        self.assertEqual(self.told(got), [("info", "api.tres.net")])
        self.assertEqual(webpages._state["roots"][self.root]["pages"][f"/{PKG}/js/59.js"][webpages.INO],
                         os.stat(f"{self.root}/{PKG}/js/59.js").st_ino)

    def test_a_package_under_way_goes_on_after_a_restart(self):
        self.package()
        got = []
        for i in range(12):
            self.change(f"{PKG}/js/{i}.js", HOST if i == 11 else "var a=2", "web")
            if i == 5:
                got += self.sweep(120)
                webpages._save(self.now + 9999)
                webpages.reset()
        got += self.sweep(120)
        self.assertEqual(self.told(got), [("info", "api.tres.net")])

    def test_an_update_that_never_ends_is_told_again(self):
        self.package()
        for i in range(3):
            self.change(f"{PKG}/js/{i}.js", HOST if i == 0 else "var a=2", "web")
        self.assertEqual([f["sev"] for f in self.sweep(60)], ["med"])
        self.assertEqual(self.told(self.sweep(700)), [("high", "api.tres.net")])
        self.assertEqual(self.sweep(60), [])

    def large(self, n, restart=False):
        """Una actualización de n ficheros: primero llegan cinco y, al minuto, los demás."""
        for i in range(n):
            self.write(f"{PKG}/{i % 40}/{i}.js", "1")
        self.write("index.html", PAGE)
        time.sleep(0.02)
        self.now = time.time()
        with mock.patch.object(webpages, "READS", 10 ** 6), mock.patch.object(webpages, "CPU_S", 60):
            for _i in range(200):
                self.sweep(1)
                if len(webpages._state["roots"][self.root]["pages"]) > n and not webpages._walks:
                    break
        self.assertTrue(webpages._state["roots"][self.root]["seeded"])
        self.now, got = time.time(), []
        for i in range(n):
            if i == 5:
                got += self.sweep(60)
            self.change(f"{PKG}/{i % 40}/{i}.js", HOST if i == 0 else "2", "web")
        with mock.patch.object(webpages, "CPU_S", 60):
            for i in range(60):
                got += self.sweep(60)
                if restart and i == 4:
                    webpages._state["dirty"] = True
                    webpages._save(self.now + 9999)
                    webpages.reset()
                    self.now += 900
        return self.told(got)

    def test_an_update_that_takes_long_to_read_is_not_an_unfinished_one(self):
        whole = [("med", "api.tres.net"), ("info", "api.tres.net")]
        for n in (3000, 6000):
            with self.subTest(files=n):
                self.clean()
                shutil.rmtree(self.root)
                if os.path.exists(webpages._path()):
                    os.unlink(webpages._path())
                self.assertEqual(self.large(n), whole)

    def test_an_update_that_takes_long_to_read_goes_on_after_a_restart(self):
        with mock.patch.object(webworkers, "writer_of", return_value="web"):
            self.assertEqual(self.large(3000, restart=True), [("med", "api.tres.net"), ("info", "api.tres.net")])

    def test_what_waits_to_be_read_does_not_hold_the_notice_for_ever(self):
        self.package()
        for i in range(3):
            self.change(f"{PKG}/js/{i}.js", HOST if i == 0 else "var a=2", "web")
        got = self.sweep(60)
        with mock.patch.object(webpages, "_gather"):
            self.change(f"{PKG}/js/5.js", "var a=2", "web")
            self.assertEqual(self.sweep(700), [])
            got += self.sweep(3000)
        self.assertEqual([f["sev"] for f in got], ["med", "high"])

    def test_the_version_in_the_top_folder_counts_as_the_rest(self):
        self.write("version.php", "<?php //1")
        for i in range(40):
            self.write(f"lib/{i}.php", "<?php //1")
            self.write(f"lib/{i}.js", "1")
        self.seed()
        self.change("version.php", "<?php //2", "web")
        for i in range(20):
            self.change(f"lib/{i}.php", "<?php //2", "web")
            self.change(f"lib/{i}.js", HOST if i == 0 else "2", "web")
        got = self.sweep(400) + self.sweep(60) + self.sweep(900)
        self.assertEqual({f["sev"] for f in got}, {"info"})
        self.assertIn("api.tres.net", [f["item"] for f in got])

    def test_a_batch_that_cannot_be_understood_does_not_stop_the_others(self):
        self.package()
        real = webdeploy.Disk.track

        def track(disk, pkg, done):
            if pkg == "/" + PKG:
                raise ValueError(pkg)
            return real(disk, pkg, done)
        self.change(f"{PKG}/js/1.js", "var a=2", "web")
        self.change("otra.html", "<script src='https://cdn.dos.net/b.js'></script>", "web")
        with mock.patch.object(webdeploy.Disk, "track", track):
            got = self.sweep(60) + self.sweep(60)
        self.assertEqual(([f["item"] for f in got], webpages._read), (["cdn.dos.net"], []))
        self.change("mas.html", "<script src='https://cdn.tres.net/b.js'></script>", "web")
        with mock.patch.object(webpages, "_left_over", side_effect=ValueError):
            self.assertEqual([f["item"] for f in self.sweep(60)], ["cdn.tres.net"])

    def test_packages_that_stopped_changing_are_dropped(self):
        self.package()
        self.change(f"{PKG}/js/1.js", "var a=2", "web")
        self.sweep(60)
        s = webpages._state["roots"][self.root]
        self.assertTrue(s["base"])
        self.sweep(2 * webdeploy.SPAN_NS // 10**9)
        self.assertEqual(s["base"], {})

    def test_an_unfinished_update_that_was_undone_is_not_told_again(self):
        self.package()
        for i in range(3):
            self.change(f"{PKG}/js/{i}.js", HOST if i == 0 else "var a=2", "web")
        self.sweep(60)
        self.write(f"{PKG}/js/0.js", "var a=1")
        self.assertEqual([f for f in self.sweep(700) if f["sev"] == "high"], [])

    def test_a_file_that_comes_after_the_update_is_judged_on_its_own(self):
        self.package()
        self.assertEqual(self.pieces(-1, "web"), [])
        self.change(f"{PKG}/js/suelto.js", HOST, "web")
        self.assertEqual(self.told(self.sweep(400)), [("high", "api.tres.net")])

    def test_each_file_is_judged_by_its_own_package(self):
        self.package()
        for i in range(12):
            self.change(f"{PKG}/js/{i}.js", "var a=2", "web")
        p = self.change("index.html", PAGE + "<script src='https://api.tres.net/a.js'></script>", "web")
        self.assertEqual([(f["sev"], f["target"]["path"]) for f in self.sweep(400)], [("high", p)])

    def test_an_address_of_one_package_is_new_in_another_place(self):
        self.package()
        self.assertEqual([f["sev"] for f in self.pieces(11, "web")], ["info"])
        self.change("index.html", PAGE + "<script src='https://api.tres.net/a.js'></script>", "web")
        webpages._told.clear()
        self.assertEqual(self.told(self.sweep(400)), [("high", "api.tres.net")])

    def test_permissions_are_not_a_change_of_the_package(self):
        self.package()
        self.change(f"{PKG}/js/3.js", HOST, "web")
        for i in range(12):
            os.chmod(f"{self.root}/{PKG}/js/{i}.js", 0o640)
        self.assertEqual([f["sev"] for f in self.sweep(400)], ["high"])

    def core(self, version, files=30):
        self.write("wp-includes/version.php", "<?php $v=1;")
        for i in range(files):
            self.write(f"wp-includes/{i}.php", "<?php // 1")
            self.write(f"wp-includes/js/{i}.js", "var a=1")
        self.seed()
        for i in range(files // 2):
            self.change(f"wp-includes/{i}.php", "<?php // 2", "web")
            self.change(f"wp-includes/js/{i}.js", HOST if i == 0 else "var a=2", "web")
        if version:
            self.change("wp-includes/version.php", "<?php $v=2;", "web")
        return self.sweep(400)

    def test_a_new_version_of_the_application_explains_the_files_that_changed(self):
        self.assertEqual({f["sev"] for f in self.core(True)}, {"info"})

    def test_a_new_version_that_takes_several_sweeps_to_read_is_one_update(self):
        for version in (True, False):
            with self.subTest(version=version):
                self.clean()
                shutil.rmtree(self.root)
                shutil.rmtree(os.environ["ARX_STATE_DIR"])
                os.makedirs(os.environ["ARX_STATE_DIR"])
                os.makedirs(self.root)
                rels = [f"wp-admin/js/{i}.js" for i in range(40)] + [f"wp-includes/{i}.php" for i in range(40)]
                for r in rels:
                    self.write(r, "var a=1" if r.endswith("js") else "<?php // 1")
                self.write("wp-includes/version.php", "<?php $v=1;")
                self.seed()
                for r in rels[:28] + rels[40:68]:
                    self.write(r, "var a=2" if r.endswith("js") else "<?php // 2")
                if version:
                    self.write("wp-includes/version.php", "<?php $v=2;")
                with mock.patch.object(webpages, "READS", 25), mock.patch.object(webworkers, "writer_of", return_value="web"):
                    got = [f for _i in range(40) for f in self.sweep(30)]
                self.assertEqual({f["sev"] for f in got} - {"info"}, set() if version else {"med"})

    def test_the_same_files_without_a_new_version_are_not_an_update(self):
        self.assertIn("med", {f["sev"] for f in self.core(False)})

    def test_the_version_of_the_application_does_not_explain_another_folder(self):
        self.core(True)
        self.change("wp-includes/version.php", "<?php $v=3;", "web")
        self.change("index.html", PAGE + "<script src='https://api.seis.net/a.js'></script>", "web")
        self.assertEqual(self.told(self.sweep(400)), [("high", "api.seis.net")])

    def commit(self, sha, files):
        """Un repositorio en ese commit, con esos ficheros en su índice (versión 2)."""
        rows = b""
        for rel, data in sorted(files.items()):
            blob = hashlib.sha1(b"blob %d\0" % len(data.encode()) + data.encode(), usedforsecurity=False).digest()
            row = bytes(40) + blob + len(rel).to_bytes(2, "big") + rel.encode()
            rows += row + bytes(8 - len(row) % 8)
        os.makedirs(f"{self.root}/.git", exist_ok=True)
        with open(f"{self.root}/.git/index", "wb") as f:
            f.write(b"DIRC" + (2).to_bytes(4, "big") + len(files).to_bytes(4, "big") + rows + bytes(20))
        self.write(".git/HEAD", "ref: refs/heads/main\n")
        self.write(".git/refs/heads/main", sha + "\n")

    def test_a_new_commit_explains_its_files_and_only_those(self):
        self.commit("a" * 40, {"index.html": PAGE})
        self.seed()
        page = PAGE + "<script src='https://api.tres.net/a.js'></script>"
        self.write(".git/FETCH_HEAD", "2")                       # traer novedades no despliega nada
        self.change("index.html", page, "web")
        self.assertEqual([f["sev"] for f in self.sweep(400)], ["high"])
        other = PAGE + "<script src='https://api.seis.net/a.js'></script>"
        self.commit("b" * 40, {"index.html": other, "js/app.js": "otro"})
        self.change("index.html", other, "web")
        self.change("js/app.js", "fetch('https://api.siete.net/')", "web")      # no es el del commit
        self.assertEqual(sorted(self.told(self.sweep(400))), [("high", "api.siete.net"), ("info", "api.seis.net")])

    # ── el coste y lo que se cuenta ──
    def test_what_is_not_judged_in_one_sweep_waits_and_nothing_is_lost(self):
        for i in range(8):
            self.write(f"p{i}/a.js", "var a=1")
        self.seed()
        with mock.patch.object(webpages, "_judge", side_effect=webpages._judge) as judge:
            for i in range(8):
                self.change(f"p{i}/a.js", f"fetch('https://h{i}.net/')", "web")
            got, clock = [], [0.0]
            with mock.patch.object(webpages.time, "thread_time", lambda: clock.__setitem__(0, clock[0] + webpages.CPU_S / 6) or clock[0]):
                for _i in range(30):
                    got += self.sweep(60)
            self.assertGreater(len({c.kwargs.get("now", c.args[-1]) for c in judge.call_args_list}), 1)     # en varios barridos
        self.assertEqual({f["item"] for f in got if f["sev"] == "high"}, {f"h{i}.net" for i in range(8)})
        self.assertEqual(len(webpages._state["roots"][self.root]["pages"]), 10)
        self.assertEqual(webpages._read, [])

    def test_a_file_with_many_addresses_is_one_notice(self):
        self.seed()
        self.change("js/app.js", ";".join(f"fetch('//h{i}.net/')" for i in range(300)), "web")
        got = self.sweep(400)
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertIn("299", got[0]["detail"])

    def test_an_update_with_many_addresses_is_one_notice(self):
        self.package()
        for i in range(12):
            self.change(f"{PKG}/js/{i}.js", f"fetch('https://h{i}.net/')", "web")
        got = self.sweep(400)
        self.assertEqual([(f["sev"], f["target"]["count"]) for f in got], [("info", 12)])

    def test_the_notices_that_do_not_fit_come_in_the_next_sweep(self):
        for i in range(30):
            self.write(f"p{i}/a.js", "var a=1")
        self.seed()
        for i in range(30):
            self.change(f"p{i}/a.js", f"fetch('https://h{i}.net/')", "web")
        first, then = self.sweep(400), self.sweep(60)
        self.assertEqual(len(first), webpages.PER_SWEEP)
        self.assertEqual(len({f["item"] for f in first + then}), 30)

    def test_a_joined_file_is_known_after_its_folder_was_emptied(self):
        name = "sites/default/files/js/js_{}x9Kq2mZ7vB4tR8wL1pN6cD3fG5hJ0sA.js"
        for i in range(3):
            self.write(name.format(i), "var a=1")
        self.seed()
        shutil.rmtree(f"{self.root}/sites/default/files/js")
        for _i in range(3):
            self.sweep(400)
        self.change(name.format(7), HOST, "web")
        self.assertEqual({f["sev"] for f in self.sweep(400)}, {"info"})

    def test_a_package_where_nearly_every_file_brings_the_same_is_not_an_update(self):
        self.package()
        for i in range(12):
            self.change(f"{PKG}/js/{i}.js", HOST, "web")
        self.assertIn("high", {f["sev"] for f in self.sweep(400)})

    def test_the_state_of_an_older_version_is_understood(self):
        self.package()
        webpages._save(self.now + 9999)
        path = webpages._path()
        got = webpages.config.read_json(path, {})
        s = got[self.root]
        s["pages"] = {p: e[:5] for p, e in s["pages"].items()}
        for k in ("base", "apart", "made"):
            s.pop(k)
        whole = {"at": 1, "last": 1, "of": 9, "from": 0, "full": 0, "ver": 0, "did": {}, "rest": [], "new": {}}
        s["base"] = {"x": {"at": "?"}, "y": {**whole, "new": {"x.net": [1, 2, None]}}, "z": {**whole, "did": {"/a": None}}}
        webpages.config.write_json(path, got)
        webpages.reset()
        self.assertEqual(self.sweep(400), [])
        self.assertEqual(webpages._state["roots"][self.root]["base"], {})
        self.assertEqual([f["sev"] for f in self.pieces(11, "web")], ["info"])

    def test_a_short_batch_does_not_wait_for_a_long_one(self):
        long = {f"wp-content/plugins/tienda/{i}.js": "a" for i in range(webpages.READS * 3)}
        for rel in long:
            self.write(rel, "a")
        self.seed()
        for rel in long:
            self.change(rel, "b", "web")
        self.sweep(1)
        self.change("index.html", PAGE + "<script src='https://cdn.otra-web.net/a.js'></script>", "web")
        self.assertEqual([f["sev"] for f in self.sweep(webpages.SETTLE_S + 1)], ["high"])
        self.sweep(webpages.YIELD_S)        # y la larga tampoco espera para siempre
        first = next(iter(webpages._pending.values()))
        left = len(first["items"])
        self.change("index.html", PAGE, "web")
        self.sweep(webpages.SETTLE_S + 1)
        self.assertTrue(not first["items"] or left - len(first["items"]) >= webpages.READS)

    def test_the_index_of_a_repository(self):
        def row(name, ver, drop=0):
            head = bytes(40) + hashlib.sha1(name, usedforsecurity=False).digest() + (1).to_bytes(2, "big")
            if ver == 4:
                return head + bytes([drop]) + name + b"\0"
            return head + name + bytes(8 - len(head + name) % 8)
        two = b"DIRC" + (2).to_bytes(4, "big") + (2).to_bytes(4, "big") + row(b"a/b.js", 2) + row(b"a/c.js", 2)
        four = b"DIRC" + (4).to_bytes(4, "big") + (2).to_bytes(4, "big") + row(b"a/b.js", 4) + row(b"c.js", 4, 4)
        self.assertEqual(set(webdeploy._index(two, 20)), {b"a/b.js", b"a/c.js"})
        self.assertEqual(set(webdeploy._index(four, 20)), {b"a/b.js", b"a/c.js"})
        self.assertEqual(webdeploy._index(b"otra cosa", 20), {})


if __name__ == "__main__":
    unittest.main()

"""Lo que Node puede cargar por un guion cuenta como parte de él (0.1.2): sus ficheros, los `node_modules` de ahí hacia
arriba y los de la cuenta. Los de un paquete que siguen como los dejó, no.
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_0112_lectores as lectores  # noqa: E402
from arx.modules import fsworker, fusefence, secretreads  # noqa: E402

NODE = "/usr/bin/node"


class WhatNodeLoads(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        p = mock.patch.object(fsworker, "INPROC", True)
        p.start()
        self.addCleanup(p.stop)
        self.put("srv/copia/copia.js")

    def put(self, *names):
        for name in names:
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(f"// {name}\n")

    def near(self, limit=100, homes=(), seconds=9.0, script="srv/copia/copia.js"):
        got = fsworker.node_modules(os.path.join(self.root, script), [os.path.join(self.root, h) for h in homes], limit,
                                    seconds)
        self.whole = got
        return [os.path.relpath(m[0], self.root) for m in got] if isinstance(got, list) else got

    def test_alone_nothing(self):
        self.put("srv/copia/nota.txt", "srv/copia/datos.json", "srv/copia/lib/a.css", "srv/otro/b.js", "srv/b.js",
                 "home/.node_modules/x/index.js")
        self.assertEqual(self.near(), [])

    def test_its_files_and_the_packages_above(self):
        want = ["home/.node_modules/x/index.js", "node_modules/y/addon.node", "srv/copia/.oculto/c.mjs", "srv/copia/lib/a.js",
                "srv/copia/node_modules/chart.js/index.cjs", "srv/copia/node_modules/chart.js/package.json",
                "srv/copia/package.json", "srv/copia/t.ts", "srv/node_modules/@z/w/lib/z.js"]
        self.put(*want, "srv/copia/node_modules/chart.js/LICENSE", "srv/node_modules/.package-lock.json")
        self.assertEqual(self.near(homes=["home/.node_modules", "home/.node_libraries"]), want)
        self.assertTrue(all(len(m[1]) == 5 and len(m[2]) == 64 for m in self.whole))

    def test_how_it_is_at_a_moment(self):
        def photo():
            return fsworker.photo(os.path.join(self.root, "srv/copia/copia.js"), "node", [os.path.join(self.root, "h")], 5)
        self.put("srv/node_modules/x/index.js")
        first = photo()
        self.put("srv/copia/copia.log", "srv/node_modules/x/README")
        self.assertEqual((photo(), len(first)), (first, 32))
        seen = {first}
        for name in ("srv/node_modules/x/index.js", "srv/copia/b.js", "h/y/index.js"):
            self.put(name)
            seen.add(photo())
        self.assertEqual(len(seen), 4)
        self.put(*[f"srv/copia/m{i}.js" for i in range(6)])
        self.assertIs(photo(), False)

    def test_through_a_link_once(self):
        self.put("fuera/w/index.js")
        os.makedirs(os.path.join(self.root, "srv/copia/node_modules"))
        for n in ("w", "w2"):
            os.symlink(os.path.join(self.root, "fuera/w"), os.path.join(self.root, "srv/copia/node_modules", n))
        os.symlink("..", os.path.join(self.root, "srv/copia/node_modules/vuelta"))
        self.assertEqual(len(self.near()), 1)
        os.makedirs(os.path.join(self.root, "bin"))
        os.symlink(os.path.join(self.root, "srv/copia/copia.js"), os.path.join(self.root, "bin/copia"))
        self.assertEqual(self.near(script="bin/copia"), self.near())          # Node busca desde el fichero de verdad

    def test_too_much_is_not_nothing(self):
        self.put(*[f"srv/copia/m{i}.js" for i in range(6)])
        self.assertEqual(len(self.near(limit=6)), 6)
        self.assertIs(self.near(limit=5), False)
        self.assertIs(self.near(seconds=0.0), False)
        with mock.patch.object(fsworker, "NAMES_CAP", 6):
            self.assertIs(self.near(), False)

    def test_what_cannot_be_looked_at_is_said(self):
        self.put("srv/copia/node_modules/x/a.js")
        names = fsworker._names
        for hidden, got in (("srv/copia", None), ("srv/copia/node_modules/x", ["srv/copia/node_modules/x"])):
            with mock.patch.object(fsworker, "_names", lambda at, h=os.path.join(self.root, hidden): None if at == h
                                   else names(at)):
                self.assertEqual(self.near(), got)
        self.assertEqual(self.near()[0], "srv/copia/node_modules/x/a.js")
        stat = fusefence.safe_stat
        with mock.patch.object(fusefence, "last_why", lambda: "hung"), \
                mock.patch.object(fusefence, "safe_stat", lambda p, **k: None if p == os.path.join(self.root, "srv/node_modules")
                                  else stat(p, **k)):
            self.assertIn("srv/node_modules", self.near())
        self.assertIsNone(self.near(script="srv/no-esta.js"))


class WhoItIs(lectores._Server):
    def mod(self, path, digest="a" * 64, at=1):
        return [path, [1, 5, 1, 1, at], digest]

    def test_a_script_with_its_modules(self):
        self.content["/opt/c/copia.js"] = "a"
        self.packages[NODE], self.versions["nodejs"] = "nodejs", "1.0"
        e = self.ev(NODE, "/opt/c/copia.js")
        alone = self.said(e)
        self.assertIn("arx accept", alone["why"])
        self.assertNotIn("de su alrededor", alone["why"])
        self.assertEqual(self.asked, [("/opt/c/copia.js", secretreads._node_homes(NODE, 0), secretreads.MAX_NODE)])
        self.near["/opt/c/copia.js"] = [self.mod("/opt/c/node_modules/x/a.js"), self.mod("/opt/c/package.json")]
        f = self.said(e)
        self.assertIn("Los módulos que puede cargar de su alrededor (2) cuentan como parte de él", f["why"])
        self.accept(f)
        self.assertIsNone(self.said(e))
        self.near["/opt/c/copia.js"][0] = self.mod("/opt/c/node_modules/x/a.js", "b" * 64)
        self.assertEqual(self.said(e)["sev"], "crit")
        self.near["/opt/c/copia.js"] = False
        self.assertIn("a su alrededor hay más módulos de los que Arx compara", self.nobody(e)["why"])

    def test_where_the_account_keeps_them(self):
        with mock.patch("pwd.getpwuid", lambda uid: mock.Mock(pw_dir="/root")):
            self.assertEqual(secretreads._node_homes("/opt/node/bin/node", 0),
                             ["/root/.node_modules", "/root/.node_libraries", "/opt/node/lib/node"])
        with mock.patch("pwd.getpwuid", mock.Mock(side_effect=KeyError)):
            self.assertEqual(secretreads._node_homes(NODE, 4_000_000), ["/usr/lib/node"])
        self.assertEqual(secretreads._node_homes(NODE, None), ["/usr/lib/node"])


if __name__ == "__main__":
    unittest.main()

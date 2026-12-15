"""0.1.2 · la suite en dos repositorios: el público y el privado de pruebas (misma forma: tests/, lab/, …).

scripts/run_tests.py monta, si hay pruebas privadas, un árbol con este repositorio (enlaces) y lo privado encima
(copias), y corre la suite desde ahí: cada prueba ve las rutas, el sys.path y las fijaciones de siempre.
scripts/split_private_tests.py pasa al privado lo que una lista clasifica como tal (ficheros enteros o clases de un
fichero), sin dejar nada público que dependa de lo privado, y es idempotente. scripts/ci_private_tests.py pone lo
privado encima del checkout desechable de la CI. Aquí todo con repositorios de juguete en un temporal.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402
import unittest  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _load(name):
    spec = importlib.util.spec_from_file_location(f"_arx_{name}", os.path.join(ROOT, "scripts", f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rt = _load("run_tests")
sp = _load("split_private_tests")
cp = _load("ci_private_tests")


def put(base, rel, text=""):
    path = os.path.join(base, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(textwrap.dedent(text))
    return path


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def snapshot(*dirs):
    out = {}
    for d in dirs:
        for top, _, files in os.walk(d):
            for f in files:
                p = os.path.join(top, f)
                with open(p, "rb") as fh:
                    out[p] = fh.read()
    return out


BOOT = ("    import os\n"
        "    import sys\n"
        "    import unittest\n"
        '    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))\n'
        "    sys.path.insert(0, os.path.dirname(__file__))\n")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pub = os.path.join(self.tmp, "Arx")
        self.priv = os.path.join(self.tmp, "arx-pruebas")
        put(self.pub, "src/toy.py", "VALUE = 7\n")
        put(self.pub, "tests/_fix.py", "def helper():\n    return 'fix'\n")
        put(self.pub, "tests/data/pub.txt", "pub\n")
        put(self.pub, "tests/test_pub.py", BOOT + """\
    import toy
    from _fix import helper


    class Pub(unittest.TestCase):
        def test_value(self):
            self.assertEqual((toy.VALUE, helper()), (7, "fix"))
    """)
        put(self.pub, "lab/pub-lab.sh", "echo pub\n")

    def run_split(self, lines, *extra):
        lst = put(self.tmp, "lista.txt", "\n".join(lines) + "\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = sp.main(["--list", lst, "--private", self.priv, "--root", self.pub, *extra])
        return code, out.getvalue()


class TheTree(Base):
    def setUp(self):
        super().setUp()
        put(self.priv, "README.md", "interno\n")
        put(self.priv, ".gitignore", "x\n")
        put(self.priv, "tests/test_priv.py", BOOT + """\
    from pathlib import Path
    import toy
    from _fix import helper


    class Priv(unittest.TestCase):
        def test_same_paths_and_fixtures(self):
            here = Path(__file__).resolve().parents[1]
            self.assertTrue((here / "src" / "toy.py").exists())
            self.assertTrue((here / "tests" / "data" / "pub.txt").exists())
            self.assertTrue((here / "tests" / "data" / "priv.txt").exists())
            self.assertEqual((toy.VALUE, helper()), (7, "fix"))
    """)
        put(self.priv, "tests/data/priv.txt", "priv\n")
        put(self.priv, "lab/priv-lab.sh", "echo priv\n")
        os.makedirs(os.path.join(self.pub, "tests", "__pycache__"))
        self.dst = os.path.join(self.tmp, "tree")

    def test_public_by_link_private_by_copy_and_nothing_else(self):
        before = snapshot(self.pub, self.priv)
        n = rt.build_tree(self.dst, self.priv, root=self.pub)
        self.assertEqual(n, 3)
        self.assertTrue(os.path.islink(os.path.join(self.dst, "src")))
        self.assertFalse(os.path.islink(os.path.join(self.dst, "tests")))
        self.assertTrue(os.path.islink(os.path.join(self.dst, "tests", "test_pub.py")))
        priv_copy = os.path.join(self.dst, "tests", "test_priv.py")
        self.assertFalse(os.path.islink(priv_copy))
        self.assertTrue(os.path.realpath(priv_copy).startswith(os.path.realpath(self.dst)))
        self.assertEqual(sorted(os.listdir(os.path.join(self.dst, "tests", "data"))), ["priv.txt", "pub.txt"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.dst, "lab"))), ["priv-lab.sh", "pub-lab.sh"])
        self.assertFalse(os.path.exists(os.path.join(self.dst, "tests", "__pycache__")))
        self.assertFalse(os.path.exists(os.path.join(self.dst, "README.md")))
        self.assertFalse(os.path.exists(os.path.join(self.dst, ".gitignore")))
        self.assertEqual(snapshot(self.pub, self.priv), before)          # en los dos repositorios no cambió nada

    def test_the_same_path_in_both_is_refused(self):
        put(self.priv, "tests/test_pub.py", "x = 1\n")
        with self.assertRaises(rt.Conflict):
            rt.build_tree(self.dst, self.priv, root=self.pub)

    def test_both_suites_run_from_the_tree_with_the_same_paths_and_fixtures(self):
        rt.build_tree(self.dst, self.priv, root=self.pub)
        r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=self.dst,
                           capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Ran 2 tests", r.stderr)

    def test_where_the_private_tests_are(self):
        self.assertEqual(rt.private_dir({"ARX_PRIVATE_TESTS": "off"}, self.pub), (None, True))
        self.assertEqual(rt.private_dir({"ARX_PRIVATE_TESTS": self.priv}, self.pub), (self.priv, True))
        self.assertEqual(rt.private_dir({}, self.pub), (os.path.join(self.tmp, "arx-pruebas"), False))


class TheSplit(Base):
    def setUp(self):
        super().setUp()
        put(self.pub, "tests/test_one.py", BOOT + """\
    class One(unittest.TestCase):
        def test_one(self):
            pass
    """)
        put(self.pub, "tests/test_mixed.py", BOOT + """\
    import json
    import shutil
    from _fix import helper


    def shared():
        return json.dumps(1)


    class Stays(unittest.TestCase):
        def test_stays(self):
            self.assertEqual(shared(), "1")


    # pegado a la clase: viaja con ella
    class Leaves(unittest.TestCase):
        def test_leaves(self):
            shutil.rmtree("/nonexistent", ignore_errors=True)
            self.assertEqual(helper(), "fix")


    if __name__ == "__main__":
        unittest.main()
    """)
        put(self.pub, "lab/one-lab.sh", "echo one\n")
        self.lines = ["publico tests/_fix.py", "publico tests/data/", "publico tests/test_pub.py",
                      "privado tests/test_one.py", "publico tests/test_mixed.py",
                      "privado tests/test_mixed.py::Leaves", "publico tests/test_mixed.py::Stays",
                      "publico lab/pub-lab.sh", "privado lab/one-lab.sh"]

    def test_files_and_classes_go_and_a_second_run_changes_nothing(self):
        code, out = self.run_split(self.lines)
        self.assertEqual(code, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.pub, "tests", "test_one.py")))
        self.assertTrue(os.path.exists(os.path.join(self.priv, "tests", "test_one.py")))
        self.assertTrue(os.path.exists(os.path.join(self.priv, "lab", "one-lab.sh")))
        self.assertTrue(os.path.exists(os.path.join(self.pub, "tests", "PRIVATE_TESTS.md")))
        self.assertTrue(os.path.exists(os.path.join(self.priv, "README.md")))
        pub = read(os.path.join(self.pub, "tests", "test_mixed.py"))
        priv = read(os.path.join(self.priv, "tests", "test_mixed_priv.py"))
        self.assertNotIn("class Leaves", pub)
        self.assertNotIn("pegado a la clase", pub)
        self.assertNotIn("import shutil", pub)                 # ya no lo usa nadie aquí
        self.assertIn("class Stays", pub)
        self.assertIn("class Leaves", priv)
        self.assertIn("pegado a la clase", priv)
        self.assertNotIn("class Stays", priv)
        self.assertIn("def shared", priv)                     # las ayudas del módulo van con su importación
        self.assertIn("import json", priv)
        for text in (pub, priv):
            compile(text, "x", "exec")
            self.assertIn('if __name__ == "__main__":', text)
        before = snapshot(self.pub, self.priv)
        code, out = self.run_split(self.lines)
        self.assertEqual(code, 0, out)
        self.assertIn("nada que mover", out)
        self.assertEqual(snapshot(self.pub, self.priv), before)

    def test_both_halves_still_run_together(self):
        self.assertEqual(self.run_split(self.lines)[0], 0)
        dst = os.path.join(self.tmp, "tree")
        rt.build_tree(dst, self.priv, root=self.pub)
        r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=dst,
                           capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Ran 4 tests", r.stderr)           # pub, one, stays, leaves: las mismas que antes de partir

    def test_an_interrupted_run_is_finished_by_the_next_one(self):
        put(self.priv, "tests/test_one.py", read(os.path.join(self.pub, "tests", "test_one.py")))
        code, out = self.run_split(self.lines)
        self.assertEqual(code, 0, out)
        self.assertIn("ya estaba en el privado", out)
        self.assertFalse(os.path.exists(os.path.join(self.pub, "tests", "test_one.py")))

    def test_a_different_copy_in_both_places_stops_everything(self):
        put(self.priv, "tests/test_one.py", "otra cosa\n")
        before = snapshot(self.pub, self.priv)
        self.assertEqual(self.run_split(self.lines)[0], 2)
        self.assertEqual(snapshot(self.pub, self.priv), before)

    def test_an_unlisted_test_stops_it_unless_allowed(self):
        put(self.pub, "tests/test_new.py", "x = 1\n")
        before = snapshot(self.pub, self.priv)
        code, out = self.run_split(self.lines)
        self.assertEqual(code, 2)
        self.assertIn("tests/test_new.py", out)
        self.assertEqual(snapshot(self.pub, self.priv), before)
        code, out = self.run_split(self.lines, "--allow-unlisted")
        self.assertEqual(code, 0, out)
        self.assertTrue(os.path.exists(os.path.join(self.pub, "tests", "test_new.py")))

    def test_nothing_public_may_import_what_goes_private(self):
        put(self.pub, "tests/test_pub.py", BOOT + "    import test_one  # noqa: F401\n")
        before = snapshot(self.pub, self.priv)
        code, out = self.run_split(self.lines)
        self.assertEqual(code, 2)
        self.assertIn("test_one", out)
        self.assertEqual(snapshot(self.pub, self.priv), before)

    def test_a_public_lab_may_not_load_a_private_one(self):
        put(self.pub, "lab/pub-lab.sh", 'source "$(dirname "$0")/one-lab.sh"\n')
        self.assertEqual(self.run_split(self.lines)[0], 2)
        put(self.pub, "lab/pub-lab.sh", "# antes: one-lab.sh\necho pub\n")      # nombrarlo en un comentario, sí
        self.assertEqual(self.run_split(self.lines)[0], 0)

    def test_imports_follow_their_users_and_keep_their_other_noqa(self):
        put(self.pub, "tests/test_mixed.py", BOOT + """\
    import io
    from _fix import helper  # noqa: E402


    class Stays(unittest.TestCase):
        def test_a(self):
            import io
            self.assertEqual(io.StringIO("a").read(), "a")


    class Leaves(unittest.TestCase):
        def test_b(self):
            self.assertEqual((io.StringIO("b").read(), helper()), ("b", "fix"))
    """)
        self.assertEqual(self.run_split(self.lines)[0], 0)
        pub = read(os.path.join(self.pub, "tests", "test_mixed.py"))
        priv = read(os.path.join(self.priv, "tests", "test_mixed_priv.py"))
        self.assertNotIn("\nimport io", pub)           # Stays importa el suyo: el del módulo ya no lo usa nadie
        self.assertNotIn("from _fix", pub)              # un noqa de otra regla no lo retiene
        self.assertIn("\nimport io", priv)
        self.assertIn("from _fix import helper  # noqa: E402", priv)

    def test_a_moved_class_cannot_lean_on_one_that_stays(self):
        put(self.pub, "tests/test_mixed.py", BOOT + """\
    class Stays(unittest.TestCase):
        def test_a(self):
            pass


    class Leaves(Stays):
        def test_b(self):
            pass
    """)
        self.assertEqual(self.run_split(self.lines)[0], 2)

    def test_a_base_without_tests_goes_to_both_halves(self):
        put(self.pub, "tests/test_mixed.py", BOOT + """\
    class Base(unittest.TestCase):
        def setUp(self):
            self.x = 1


    class Stays(Base):
        def test_a(self):
            self.assertEqual(self.x, 1)


    class Leaves(Base):
        def test_b(self):
            self.assertEqual(self.x, 1)
    """)
        self.assertEqual(self.run_split(self.lines)[0], 0)
        pub = read(os.path.join(self.pub, "tests", "test_mixed.py"))
        priv = read(os.path.join(self.priv, "tests", "test_mixed_priv.py"))
        self.assertIn("class Base", pub)
        self.assertIn("class Base", priv)
        self.assertNotIn("class Leaves", pub)
        self.assertNotIn("class Stays", priv)

    def test_a_new_class_in_a_split_file_must_be_classified(self):
        with open(os.path.join(self.pub, "tests", "test_mixed.py"), "a", encoding="utf-8") as f:
            f.write("\n\nclass Newer(unittest.TestCase):\n    def test_c(self):\n        pass\n")
        before = snapshot(self.pub, self.priv)
        code, out = self.run_split(self.lines)
        self.assertEqual(code, 2)
        self.assertIn("test_mixed.py::Newer", out)
        self.assertEqual(snapshot(self.pub, self.priv), before)
        self.assertEqual(self.run_split(self.lines + ["publico tests/test_mixed.py::Newer"])[0], 0)

    def test_the_private_directory_cannot_live_inside_the_public_one(self):
        lst = put(self.tmp, "lista.txt", "\n".join(self.lines) + "\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = sp.main(["--list", lst, "--private", os.path.join(self.pub, "p"), "--root", self.pub])
        self.assertEqual(code, 2)


class TheCiOverlay(Base):
    def test_private_files_go_on_top_and_never_replace_a_public_one(self):
        put(self.priv, "README.md", "interno\n")
        put(self.priv, "lab/priv-lab.sh", "echo priv\n")
        put(self.priv, "tools/network-worker/test/x.test.mjs", "//\n")
        self.assertEqual(cp.overlay(self.priv, self.pub), 2)
        self.assertTrue(os.path.exists(os.path.join(self.pub, "lab", "priv-lab.sh")))
        self.assertFalse(os.path.exists(os.path.join(self.pub, "README.md")))
        self.assertEqual(cp.overlay(self.priv, self.pub), 0)              # otra vez: igual, nada que copiar
        put(self.priv, "lab/pub-lab.sh", "otra cosa\n")
        with self.assertRaises(SystemExit):
            cp.overlay(self.priv, self.pub)

    def test_outside_the_ci_it_refuses(self):
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "ci_private_tests.py"), "--overlay"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()

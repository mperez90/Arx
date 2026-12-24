"""0.1.2 · la suite en dos repositorios: el público y el privado de pruebas (misma forma: tests/, lab/, …).

scripts/run_tests.py monta, si hay pruebas privadas, un árbol con este repositorio (enlaces) y lo privado encima
(copias), y corre la suite desde ahí: cada prueba ve las rutas, el sys.path y las fijaciones de siempre.
scripts/split_private_tests.py pasa al privado lo que una lista clasifica como tal (ficheros enteros o clases de un
fichero), sin dejar nada público que dependa de lo privado, y es idempotente. scripts/ci_private_tests.py saca lo
privado del espacio de trabajo de la CI, lo corre aparte con la salida sellada y cifra ese registro (los de la CI son
públicos). Aquí todo con repositorios de juguete en un temporal.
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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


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

    def test_outside_the_ci_it_refuses_to_move_or_copy(self):
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        for cmd in (["prepare"], ["tree", os.path.join(self.tmp, "t")]):
            r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "ci_private_tests.py"), *cmd],
                               capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 2, cmd)


class WithoutThePrivateTests(unittest.TestCase):
    """Sin lo privado: una etiqueta de versión no pasa nunca, en una rama de versión se avisa, y en las demás se dice."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "Arx")
        os.makedirs(os.path.join(self.root, "tests"))

    def prepare(self, ref, split=False):
        if split:
            put(self.root, cp.MARKER, "partido\n")
        env = {k: v for k, v in os.environ.items() if k not in ("ARX_PRIVATE_DEMO", "GITHUB_ENV")}
        env.update(GITHUB_REF=ref, RUNNER_TEMP=os.path.join(self.tmp, "runner"))
        out, old_root, old_env = io.StringIO(), cp.ROOT, dict(os.environ)
        cp.ROOT = self.root
        os.environ.clear()
        os.environ.update(env)
        try:
            with contextlib.redirect_stdout(out):
                code = cp.cmd_prepare([])
        finally:
            cp.ROOT = old_root
            os.environ.clear()
            os.environ.update(old_env)
        return code, out.getvalue()

    def test_a_version_tag_never_goes_without_them(self):
        for split in (False, True):
            code, out = self.prepare("refs/tags/v0.1.2", split)
            self.assertEqual(code, 1, (split, out))
            self.assertIn("::error::", out)

    def test_a_release_branch_is_warned(self):
        code, out = self.prepare("refs/heads/release/0.1.2")
        self.assertEqual(code, 0, out)
        self.assertIn("::warning::", out)

    def test_any_other_branch_is_told(self):
        code, out = self.prepare("refs/heads/feat/x")
        self.assertEqual(code, 0, out)
        self.assertIn("::notice::", out)
        code, out = self.prepare("refs/heads/feat/x", split=True)
        self.assertIn("::warning::", out)


MARK = "MARCADOR-QUE-NO-SALE"


class TheSealedCiRun(unittest.TestCase):
    """Los registros de la CI son públicos: con ARX_PRIVATE_LOG, nada de lo privado sale por la terminal."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.priv = os.path.join(self.tmp, "privado")
        put(self.priv, "tests/test_zz_toy_sellada.py", f"""\
            import subprocess
            import sys
            import unittest


            class ToySellada(unittest.TestCase):
                def test_falla_y_lo_cuenta_todo(self):
                    print("{MARK} salida")
                    print("{MARK} error", file=sys.stderr)
                    subprocess.run([sys.executable, "-c", "print('{MARK} hijo')"], check=True)
                    self.assertEqual("{MARK} traza", "otra cosa")

                def test_pasa(self):
                    pass
            """)
        self.logs = os.path.join(self.tmp, "logs")
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("ARX_PRIVATE_TESTS_REQUIRED", "ARX_TESTS_KEEP_TMP", "GITHUB_OUTPUT", "GITHUB_ENV")}
        self.env.update(ARX_PRIVATE_TESTS=self.priv, ARX_PRIVATE_LOG=os.path.join(self.logs, "tests.log"),
                        ARX_PRIVATE_LOGS=self.logs)

    def test_the_private_part_runs_apart_and_only_numbers_reach_the_terminal(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "run_tests.py"), "-v", "-k", "zz_toy_sellada"],
                           capture_output=True, text=True, env=self.env, cwd=ROOT)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(MARK, r.stdout + r.stderr)
        self.assertNotIn("ToySellada", r.stdout + r.stderr)
        self.assertNotIn("test_falla_y_lo_cuenta_todo", r.stdout + r.stderr)
        self.assertIn("pruebas privadas: 2, 1 fallos", r.stderr)
        self.assertIn("pública 0 + privada 2 = suite entera 2", r.stderr)
        log = read(os.path.join(self.logs, "tests.log"))
        for where in ("salida", "error", "hijo", "traza"):
            self.assertIn(f"{MARK} {where}", log)

    def test_a_sealed_command_leaves_one_line(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "ci_private_tests.py"), "sealed", "--label",
                            "juguete", "--", sys.executable, "-c", f"import sys; print('{MARK}'); sys.exit(3)"],
                           capture_output=True, text=True, env=self.env)
        self.assertEqual(r.returncode, 3)
        self.assertEqual(r.stdout.strip(), "✗ juguete: fallo (código 3)")
        self.assertNotIn(MARK, r.stdout + r.stderr)
        self.assertIn(MARK, read(os.path.join(self.logs, "juguete.log")))

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgconf"), "hace falta gpg")
    def test_the_log_is_encrypted_for_the_ci_key_and_opens_with_its_private_half(self):
        import _chainkit as ck
        g = ck.GPG(name="CI log de juguete", algo="ed25519")
        self.addCleanup(ck.rm_gnupg, g.home)
        g.run("--quick-add-key", g.primary, "cv25519", "encr", "1y")
        pub = os.path.join(self.tmp, "ci-log-key.asc")
        with open(pub, "wb") as f:
            f.write(g.run("--armor", "--export", g.primary).stdout)
        put(self.logs, "tests.log", f"{MARK} sellado\n")
        out, gh = os.path.join(self.tmp, "private-log.gpg"), os.path.join(self.tmp, "gh-output")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "ci_private_tests.py"), "seal", "--key", pub,
                            "--logs", self.logs, "--out", out], capture_output=True, text=True,
                           env={**self.env, "GITHUB_OUTPUT": gh})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("sealed=true", read(gh))
        with open(out, "rb") as f:
            self.assertNotIn(MARK.encode(), f.read())
        plain = g.run("--decrypt", out).stdout
        import io as _io
        import tarfile as _tar
        with _tar.open(fileobj=_io.BytesIO(plain), mode="r:gz") as t:
            self.assertIn(MARK, t.extractfile("private-logs/tests.log").read().decode())

    def test_nothing_to_seal_says_so(self):
        gh = os.path.join(self.tmp, "gh-output")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "ci_private_tests.py"), "seal", "--logs",
                            os.path.join(self.tmp, "vacio")], capture_output=True, text=True,
                           env={**self.env, "GITHUB_OUTPUT": gh})
        self.assertEqual(r.returncode, 0)
        self.assertIn("sealed=false", read(gh))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root lo lee todo")
    def test_sealing_while_something_still_writes_keeps_what_it_can_read_and_names_the_rest(self):
        put(self.logs, "tests.log", f"{MARK} uno\n")
        put(self.logs, "field-out/stress/cpu.json", "{}\n")
        ajeno = put(self.logs, "field-out/flight.log", "de otro usuario\n")
        os.chmod(ajeno, 0)
        self.addCleanup(os.chmod, ajeno, 0o600)
        bundle = os.path.join(self.tmp, "b.tar.gz")
        cp._snapshot(self.logs, bundle)
        import tarfile as _tar
        with _tar.open(bundle, "r:gz") as t:
            names = set(t.getnames())
            self.assertIn(MARK, t.extractfile("private-logs/tests.log").read().decode())
            self.assertIn("private-logs/field-out/stress/cpu.json", names)
            self.assertNotIn("private-logs/field-out/flight.log", names)
            self.assertIn("field-out/flight.log", t.extractfile("private-logs/SIN-LEER.txt").read().decode())

    def test_with_a_private_stress_everything_of_the_field_lab_goes_to_the_sealed_logs(self):
        tree = os.path.join(self.tmp, "arbol")
        put(tree, "lab/stress-lab.sh", "true\n")
        script = os.path.join(ROOT, "scripts", "ci_private_tests.py")

        def env_of(**extra):
            e = {k: v for k, v in self.env.items() if k not in ("ARX_PRIVATE_TREE", "ARX_PRIVATE_LOGS")}
            r = subprocess.run([sys.executable, script, "stress-env"], capture_output=True, text=True,
                               env={**e, **extra})
            self.assertEqual(r.returncode, 0, r.stderr)
            return dict(line.split("=", 1) for line in r.stdout.splitlines())

        sealed = env_of(ARX_PRIVATE_TREE=tree, ARX_PRIVATE_LOGS=self.logs)
        self.assertEqual(sealed["STRESS_SEALED"], "true")
        self.assertEqual(sealed["STRESS_OUT"], os.path.join(self.logs, "field-out"))
        self.assertIn(" sealed --label stress -- bash ", sealed["STRESS"])
        public = env_of()
        self.assertEqual((public["STRESS_SEALED"], public["STRESS_OUT"]), ("false", "field-out"))
        wf = read(os.path.join(ROOT, ".github", "workflows", "field-stress.yml"))
        self.assertIn('OUT="$STRESS_OUT" PHASE=prepare', wf)           # field-lab.sh y su registrador, también
        self.assertIn("env.STRESS_SEALED != 'true'", wf)                # field-out solo se sube si es público


class TheTestElStep(unittest.TestCase):
    """test-el corre la suite en un contenedor con set -euo pipefail: si falla, lo público se ve siempre (sus FAIL/ERROR
    si los hay, y la cola del registro aunque no haya ninguno); lo privado va sellado a otro fichero."""

    def failure_branch(self):
        lines = read(os.path.join(ROOT, ".github", "workflows", "ci.yml")).splitlines()
        i = next(n for n, line in enumerate(lines) if line.strip().startswith("if ! su t -c "))
        j = next(n for n in range(i + 1, len(lines)) if lines[n].strip() == "fi")
        return "\n".join(line.strip() for line in lines[i + 1:j])

    @unittest.skipUnless(shutil.which("bash"), "hace falta bash")
    def test_a_failed_suite_shows_its_public_tail_with_or_without_fail_lines(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        log = os.path.join(tmp, "suite.log")
        body = self.failure_branch().replace("/tmp/suite.log", log)
        filler = "".join(f"test_{n} (m.C.test_{n}) ... ok\n" for n in range(60))
        cases = (
            (filler + "Ran 60 tests\nOK\n✗ pruebas privadas: 3, 1 fallos\n▸ pública 60 + privada 3 = suite entera 63\n",
             ["✗ pruebas privadas: 3, 1 fallos", "suite entera 63"]),
            (filler + "Fatal Python error: Segmentation fault\n", ["Fatal Python error"]),
            ("FAIL: test_x (m.C.test_x)\nTraceback\nAssertionError: 1 != 2\n" + filler + "FAILED (failures=1)\n",
             ["FAIL: test_x (m.C.test_x)", "AssertionError: 1 != 2", "FAILED (failures=1)"]),
        )
        for text, wanted in cases:
            with open(log, "w", encoding="utf-8") as f:
                f.write(text)
            r = subprocess.run(["bash", "-c", f"set -euo pipefail\nif true; then\n{body}\nfi\n"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stderr)
            for w in wanted:
                self.assertIn(w, r.stdout)


if __name__ == "__main__":
    unittest.main()

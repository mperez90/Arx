"""0.1.2 · saltos: lo que la suite se salta lo dice una lista fija, cada prueba con su porqué, y la CI falla si se salta
algo que no está en ella (scripts/run_tests.py, ARX_TESTS_SKIPS). Lo que solo corre como root lo corre el trabajo
«root» de la CI: la lista dice cuáles, y ese trabajo los saca de ella."""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import contextlib  # noqa: E402
import importlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTS = os.path.join(ROOT, "tests")
LISTS = {name: os.path.join(ROOT, ".github", "skips", name) for name in ("test.txt", "root.txt", "test-el.txt")}
ON_THE_RUNNER = "corre en el trabajo root"
IN_THE_VM = "corre en el trabajo root, en la VM Debian 13 (núcleo de Debian al día)"


def _load(name):
    spec = importlib.util.spec_from_file_location(f"_arx_{name}", os.path.join(ROOT, "scripts", f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rt = _load("run_tests")


def read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class _Fixtures:
    """Pruebas de juguete, fuera del alcance de la búsqueda de unittest (no son de un TestCase del módulo)."""

    class Case(unittest.TestCase):
        def test_runs(self):
            pass

        def test_skipped(self):
            self.skipTest("a propósito")

        def test_skips_a_subtest(self):
            with self.subTest(n=1):
                self.skipTest("una subprueba, a propósito")

    @unittest.skip("la clase entera")
    class Held(unittest.TestCase):
        def test_x(self):
            pass

    class HeldInSetUp(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            raise unittest.SkipTest("su setUpClass se salta")

        def test_x(self):
            pass


class CheckSkips(unittest.TestCase):
    """check_skips: 0 si todo lo saltado está en la lista; SKIPS_GREW, y cuáles, si no."""

    def run_case(self, *names, cls=_Fixtures.Case):
        result = rt._EnvResult(io.StringIO(), True, 0)
        unittest.TestSuite(cls(n) for n in names).run(result)
        return result

    def check(self, result, *lines, path=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        if path is None:
            path = os.path.join(d, "saltos.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# cabecera\n" + "".join(f"{ln}\n" for ln in lines))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = rt.check_skips(result, path)
        return rc, err.getvalue()

    def ident(self, name, cls=_Fixtures.Case):
        return f"{cls.__module__}.{cls.__qualname__}.{name}"

    def test_a_skip_that_is_not_in_the_list_fails_and_says_which(self):
        rc, err = self.check(self.run_case("test_runs", "test_skipped"))
        self.assertEqual(rc, rt.SKIPS_GREW)
        self.assertIn(self.ident("test_skipped") + "  # a propósito", err)

    def test_a_skip_in_the_list_passes(self):
        rc, err = self.check(self.run_case("test_runs", "test_skipped"), self.ident("test_skipped") + "  # su porqué")
        self.assertEqual(rc, 0, err)
        self.assertIn("saltadas: 1", err)

    def test_one_more_skip_than_the_list_fails(self):
        rc, _ = self.check(self.run_case("test_skipped", "test_skips_a_subtest"),
                           self.ident("test_skipped") + "  # su porqué")
        self.assertEqual(rc, rt.SKIPS_GREW)

    def test_a_skipped_subtest_counts_as_its_test(self):
        result = self.run_case("test_skips_a_subtest")
        self.assertEqual(len(result.skipped), 1)
        self.assertEqual(self.check(result)[0], rt.SKIPS_GREW)
        self.assertEqual(self.check(result, self.ident("test_skips_a_subtest") + "  # su porqué")[0], 0)

    def test_a_skipped_class_counts_test_by_test(self):
        result = self.run_case("test_x", cls=_Fixtures.Held)
        self.assertEqual(self.check(result)[0], rt.SKIPS_GREW)
        self.assertEqual(self.check(result, self.ident("test_x", _Fixtures.Held) + "  # su porqué")[0], 0)

    def test_a_skipped_setupclass_counts_as_the_class(self):
        result = unittest.TestResult()
        suite = unittest.TestSuite([unittest.TestSuite([_Fixtures.HeldInSetUp("test_x")])])
        suite.run(result)
        self.assertEqual(len(result.skipped), 1)
        self.assertEqual(self.check(result)[0], rt.SKIPS_GREW)
        held = f"{_Fixtures.HeldInSetUp.__module__}.{_Fixtures.HeldInSetUp.__qualname__}.setUpClass"
        self.assertEqual(self.check(result, held + "  # su porqué")[0], 0)

    def test_an_entry_that_now_runs_is_said(self):
        rc, err = self.check(self.run_case("test_runs"), self.ident("test_runs") + "  # ya no")
        self.assertEqual(rc, 0)
        self.assertIn(self.ident("test_runs"), err)
        self.assertIn("ya corren aquí", err)

    def test_without_a_list_nothing_is_checked(self):
        result = self.run_case("test_skipped")
        with mock.patch.dict(os.environ):
            os.environ.pop(rt.SKIPS_ENV, None)
            self.assertEqual(rt.check_skips(result), 0)

    def test_a_list_that_cannot_be_read_fails(self):
        rc, err = self.check(self.run_case("test_runs"), path=os.path.join(tempfile.gettempdir(), "no-está-aquí.txt"))
        self.assertEqual(rc, rt.SKIPS_GREW)
        self.assertIn("no se puede leer", err)


class InSeveralProcesses(unittest.TestCase):
    """ARX_TESTS_JOBS: cada módulo entero en un solo proceso, todo una vez, y un fallo o un resto en cualquiera cuenta."""

    @staticmethod
    def tests(**modules):
        out = []
        for name, many in modules.items():
            cls = type("T", (unittest.TestCase,), {"__module__": name, "runTest": lambda self: None})
            out += [cls() for _ in range(many)]
        return out

    def test_the_parts_make_the_whole_and_keep_modules_together(self):
        every = self.tests(a=9, b=1, c=4, d=4, e=2)
        parts = [rt.shard_of(every, f"{k}/3") for k in (1, 2, 3)]
        self.assertCountEqual([t for p in parts for t in p], every)
        mods = [{type(t).__module__ for t in p} for p in parts]
        self.assertEqual([len(p) for p in parts], [9, 6, 5])
        self.assertFalse(mods[0] & mods[1] or mods[0] & mods[2] or mods[1] & mods[2])
        self.assertEqual(rt.shard_of(every, ""), every)
        with self.assertRaises(ValueError):
            rt.shard_of(every, "4/3")

    def test_how_many(self):
        self.assertEqual(rt.jobs(["-v"], {rt.JOBS_ENV: "4"}), 4)
        self.assertEqual(rt.jobs([], {}), 1)
        self.assertEqual(rt.jobs(["-p", "test_x.py"], {rt.JOBS_ENV: "4"}), 1)
        for bad in ("x", "0", "-2", "99"):
            with self.assertRaises(ValueError):
                rt.jobs([], {rt.JOBS_ENV: bad})

    def run_it(self, **files):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "scripts"))
        os.makedirs(os.path.join(d, "tests"))
        shutil.copy2(os.path.join(ROOT, "scripts", "run_tests.py"), os.path.join(d, "scripts"))
        for name, body in files.items():
            with open(os.path.join(d, "tests", f"test_{name}.py"), "w", encoding="utf-8") as f:
                f.write("import os, tempfile, unittest\nclass T(unittest.TestCase):\n    def test_it(self):\n"
                        f"        {body}\n")
        env = {**os.environ, rt.JOBS_ENV: "2", "ARX_PRIVATE_TESTS": "off"}
        env.pop("ARX_TESTS_SKIPS", None)
        return subprocess.run([sys.executable, os.path.join(d, "scripts", "run_tests.py"), "-v"], env=env, text=True,
                              capture_output=True, timeout=120)

    def test_each_runs_once_and_nobody_below_inherits_the_split(self):
        r = self.run_it(a="self.assertNotIn('ARX_TESTS_SHARD', os.environ)", b="self.assertNotIn('ARX_TESTS_JOBS', os.environ)")
        self.assertEqual(r.returncode, 0, r.stderr)
        for m in ("test_a", "test_b"):
            self.assertEqual(len(re.findall(rf"^test_it \({m}\.T.* \.\.\. ok$", r.stderr, re.M)), 1, r.stderr)
        self.assertIn("parte 2 de 2 (código 0)", r.stderr)

    def test_a_failure_or_a_leftover_in_any_part_fails(self):
        for bad, code in (("self.fail('no')", 1), ("tempfile.mkdtemp()", 3)):
            for files in ({"a": bad, "b": "pass"}, {"a": "pass", "b": bad}):
                with self.subTest(files=files):
                    self.assertEqual(self.run_it(**files).returncode, code)


class TheLists(unittest.TestCase):
    """Las listas de la CI: cada entrada es una prueba que existe y lleva su porqué."""

    @classmethod
    def setUpClass(cls):
        cls.lists = {name: rt.allowed_skips(path) for name, path in LISTS.items()}

    def test_every_entry_has_its_reason(self):
        for name, entries in self.lists.items():
            for ident, why in entries.items():
                self.assertTrue(why, (name, ident))

    def test_every_entry_is_a_test_that_exists(self):
        if TESTS not in sys.path:
            sys.path.insert(0, TESTS)
            self.addCleanup(sys.path.remove, TESTS)
        for name, entries in self.lists.items():
            for ident in entries:
                mod, cls, meth = ident.rsplit(".", 2)
                with self.subTest(lista=name, prueba=ident):
                    self.assertTrue(os.path.isfile(os.path.join(TESTS, mod + ".py")), ident)
                    klass = getattr(importlib.import_module(mod), cls, None)
                    self.assertTrue(isinstance(klass, type) and issubclass(klass, unittest.TestCase), ident)
                    self.assertTrue(meth == "setUpClass" or callable(getattr(klass, meth, None)), ident)

    def test_what_runs_as_root_is_said_in_one_of_two_ways(self):
        # el trabajo root saca sus pruebas de la lista por el porqué exacto: otra forma de decirlo no correría nunca
        for ident, why in self.lists["test.txt"].items():
            if "root" in why:
                self.assertIn(why, (ON_THE_RUNNER, IN_THE_VM), ident)
        whys = set(self.lists["test.txt"].values())
        self.assertIn(ON_THE_RUNNER, whys)
        self.assertIn(IN_THE_VM, whys)

    def test_the_ci_uses_the_lists(self):
        ci = read(".github/workflows/ci.yml")
        test_job = ci.split("\n  test:\n", 1)[1].split("\n  worker:\n", 1)[0]
        self.assertRegex(test_job, r"ARX_TESTS_SKIPS: \.github/skips/test\.txt\n        run: python scripts/run_tests\.py")
        el_job = ci.split("\n  test-el:\n", 1)[1].split("\n  # ", 1)[0]
        self.assertIn('cat /src/.github/skips/test.txt /src/.github/skips/test-el.txt > "$S"', el_job)
        self.assertIn("ARX_TESTS_SKIPS=$S ", el_job)
        self.assertFalse(set(self.lists["test.txt"]) & set(self.lists["test-el.txt"]))
        root_job = ci.split("\n  root:\n", 1)[1].split("\n  # ", 1)[0]
        for why in (ON_THE_RUNNER, IN_THE_VM):
            pattern = f"  # {why}$"
            self.assertIn(f"sed -n 's/^\\([^ #]*\\){pattern}/\\1/p' .github/skips/test.txt", root_job)
        self.assertIn("ARX_TESTS_SKIPS=.github/skips/root.txt", root_job)
        self.assertIn("ARX_TESTS_SKIPS=.github/skips/root.txt", read("scripts/ci-root-vm.sh"))

    def test_the_sed_of_the_ci_takes_exactly_the_root_entries(self):
        text = read(".github/skips/test.txt")
        for why in (ON_THE_RUNNER, IN_THE_VM):
            got = re.findall(r"(?m)^([^ #]*)  # " + re.escape(why) + "$", text)
            want = [i for i, w in self.lists["test.txt"].items() if w == why]
            self.assertEqual(sorted(got), sorted(want), why)


class NothingWaitsForEver(unittest.TestCase):
    """Una prueba que no acaba dice cuál es y dónde está, en vez de ocupar el trabajo de la CI sin una línea."""

    def test_a_test_that_does_not_end_is_named(self):
        code = ("import sys, time, unittest\n"
                f"sys.path.insert(0, {os.path.join(ROOT, 'scripts')!r})\n"
                "import run_tests as rt\n"
                "class T(unittest.TestCase):\n"
                "    def test_waits(self): time.sleep(60)\n"
                "rt._HANG['after'] = 1\n"
                "unittest.main(testRunner=unittest.TextTestRunner(resultclass=rt._EnvResult))\n")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=50)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("test_waits", r.stderr)

    def test_only_the_launcher_sets_the_limit(self):
        rt = _load("run_tests")
        with mock.patch.object(rt.faulthandler, "dump_traceback_later") as later:
            rt._watch_hang()
            later.assert_not_called()
            with mock.patch.dict(rt._HANG, after=rt.HANG_S):
                rt._watch_hang()
            later.assert_called_once()

    def test_the_agents_of_gpg_are_stopped_with_a_limit(self):
        import _chainkit as ck
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        fake, pids = os.path.join(d, "gpgconf"), os.path.join(d, "pids")
        with open(fake, "w", encoding="utf-8") as f:
            f.write(f"#!/bin/sh\nsleep 60 &\necho $! >> {pids}\nwait\n")
        os.chmod(fake, 0o755)
        with mock.patch.dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"]):
            ck.kill_agents(d, wait=4)
        with open(pids, encoding="utf-8") as f:
            left = f.read().split()
        self.assertEqual(len(left), 2)
        for pid in left:              # el hijo también acabó: lo recoge init, que puede tardar un instante
            out = subprocess.run(["ps", "-o", "stat=", "-p", pid], capture_output=True, text=True).stdout.strip()
            self.assertTrue(not out or out.startswith("Z"), out)


class EachFileRunsAlone(unittest.TestCase):
    """Cada fichero de pruebas que usa arx dice dónde está el código (él mismo o el módulo de apoyo que importa): así
    se puede pasar solo, sin depender de que otro fichero de la suite haya puesto antes la ruta."""

    @staticmethod
    def _imports(tree) -> set:
        out = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                out.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                out.add(node.module.split(".")[0])
        return out

    @staticmethod
    def _sets_the_path(tree) -> bool:
        """Al cargar el fichero (no dentro de una prueba) se pone en sys.path un directorio «src», escrito ahí o en una
        constante del fichero."""
        code = [ast.unparse(n) for n in tree.body if isinstance(n, (ast.Expr, ast.Assign, ast.For))]
        src = [m.group(1) for text in code if (m := re.match(r"(\w+) = .*'src'\)$", text))]
        where = "|".join(["'src'", *(rf"\b{name}\b" for name in src)])
        return any(re.search(r"sys\.path(\.insert|\.append|\[:0\])", text) and re.search(where, text) for text in code)

    def test_a_file_that_uses_arx_says_where_it_is(self):
        trees = {name[:-3]: ast.parse(read(os.path.join("tests", name)))
                 for name in os.listdir(TESTS) if name.endswith(".py")}
        ready = {mod for mod, tree in trees.items() if self._sets_the_path(tree)}
        self.assertGreater(len(ready), 100)
        for mod, tree in sorted(trees.items()):
            used = self._imports(tree)
            if mod.startswith("test_") and "arx" in used:
                with self.subTest(fichero=mod):
                    self.assertTrue(mod in ready or used & ready, "falta sys.path.insert(…, \"src\") antes de importar arx")


if __name__ == "__main__":
    unittest.main()

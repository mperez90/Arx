"""0.1.3 · Una prueba que no corre en ningún trabajo de la CI es un fallo (scripts/ci_never_run.py): lo que cada trabajo
corrió y se saltó (scripts/run_tests.py, ARX_TESTS_RAN) contra las listas de .github/skips."""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _load(name):
    spec = importlib.util.spec_from_file_location(f"_arx_{name}", os.path.join(ROOT, "scripts", f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


never = _load("ci_never_run")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class Never(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.write("skips/test.txt", "# cabecera\nm.C.test_root  # corre en el trabajo root\n")

    def write(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)

    def go(self, *args):
        out, err = io.StringIO(), io.StringIO()
        os.makedirs(os.path.join(self.d, "ran"), exist_ok=True)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = never.main([os.path.join(self.d, "ran"), "--lists", os.path.join(self.d, "skips"), *args])
        return rc, err.getvalue()

    def test_what_another_job_runs_is_fine(self):
        self.write("ran/ran-test/ran.txt", "ran m.C.test_a\nskip m.C.test_root\n")
        self.write("ran/ran-root/ran.txt", "ran m.C.test_root\n")
        self.assertEqual(self.go(), (0, ""))

    def test_what_nobody_runs_fails_and_says_which(self):
        self.write("ran/ran-test/ran.txt", "ran m.C.test_a\nskip m.C.test_root\nskip m.C.test_new\n")
        rc, err = self.go()
        self.assertEqual(rc, 1)
        self.assertIn("m.C.test_root  # corre en el trabajo root", err)
        self.assertIn("m.C.test_new  # no está en ninguna lista", err)

    def test_a_listed_one_no_job_mentions_fails(self):
        self.write("ran/ran-test/ran.txt", "ran m.C.test_a\n")
        self.assertEqual(self.go()[0], 1)

    def test_a_class_counts_if_any_of_its_tests_ran(self):
        self.write("skips/test.txt", "m.C.setUpClass  # corre en el trabajo root\n")
        self.write("ran/a/ran.txt", "ran m.D.test_a\nskip m.C.setUpClass\n")
        self.assertEqual(self.go()[0], 1)
        self.write("ran/b/ran.txt", "ran m.C.test_x\n")
        self.assertEqual(self.go()[0], 0)

    def test_the_kernels_are_only_excused_where_they_do_not_run(self):
        self.write("skips/test.txt", "m.C.test_se  # corre en kernels.yml (Fedora)\n")
        self.write("ran/a/ran.txt", "ran m.C.test_a\nskip m.C.test_se\n")
        self.assertEqual(self.go("--kernels", "skipped")[0], 0)
        for result in ("success", "failure"):
            self.assertEqual(self.go("--kernels", result)[0], 1)

    def test_nothing_reported_fails(self):
        self.assertEqual(self.go()[0], 1)

    def test_a_report_that_has_to_be_there_and_is_not_fails(self):
        self.write("ran/ran-test/ran.txt", "ran m.C.test_a\nran m.C.test_root\n")
        self.assertEqual(self.go("--expect", "ran-test/ran.txt")[0], 0)
        rc, err = self.go("--expect", "ran-test/ran.txt", "ran-root/ran.txt")
        self.assertEqual(rc, 1)
        self.assertIn("faltan informes: ran-root/ran.txt", err)

    def test_an_unreadable_report_is_not_ignored(self):
        self.write("ran/a/ran.txt", "algo\n")
        with self.assertRaises(ValueError):
            self.go()


class TheRunnerSaysIt(unittest.TestCase):
    def test_in_several_processes_and_nobody_below_inherits_it(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for sub in ("scripts", "tests"):
            os.makedirs(os.path.join(d, sub))
        shutil.copy2(os.path.join(ROOT, "scripts", "run_tests.py"), os.path.join(d, "scripts"))
        for name in ("a", "b"):
            with open(os.path.join(d, "tests", f"test_{name}.py"), "w", encoding="utf-8") as f:
                f.write("import os, unittest\nclass T(unittest.TestCase):\n    def test_it(self):\n"
                        "        self.assertNotIn('ARX_TESTS_RAN', os.environ)\n"
                        "    def test_no(self):\n        self.skipTest('x')\n")
        out = os.path.join(d, "ran.txt")
        env = {**os.environ, "ARX_TESTS_JOBS": "2", "ARX_PRIVATE_TESTS": "off", "ARX_TESTS_RAN": out}
        env.pop("ARX_TESTS_SKIPS", None)
        r = subprocess.run([sys.executable, os.path.join(d, "scripts", "run_tests.py")], env=env, text=True,
                           capture_output=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out, encoding="utf-8") as f:
            self.assertEqual(sorted(f.read().split("\n")), ["", "ran test_a.T.test_it", "ran test_b.T.test_it",
                                                            "skip test_a.T.test_no", "skip test_b.T.test_no"])


class TheCiAsks(unittest.TestCase):
    def test_every_job_with_tests_leaves_its_report_and_one_joins_them(self):
        ci = read(".github/workflows/ci.yml")
        jobs = dict(re.findall(r"(?ms)^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)", ci.split("\njobs:\n", 1)[1]))
        for job in ("test", "test-el", "root"):
            self.assertIn("ARX_TESTS_RAN", jobs[job], job)
            self.assertRegex(jobs[job], r"name: ran-", job)
        kernels = read(".github/workflows/kernels.yml")
        self.assertRegex(kernels, r"name: ran-kernels-")
        uploads = re.findall(r"(?ms)^          name: ran-.*?(?=^      - |^  [^ ]|\Z)", ci + "\n" + kernels)
        self.assertEqual(len(uploads), 4)
        for step in uploads:      # sin informe no hay subida, y el trabajo lo dice
            self.assertIn("if-no-files-found: error", step)
        self.assertIn("ARX_TESTS_RAN=", read("scripts/ci-root-vm.sh"))
        self.assertIn("needs: [test, test-el, root, kernels]", jobs["every-test"])
        self.assertIn("scripts/ci_never_run.py ran --kernels \"$KERNELS\" --expect ran-root/ran.txt ran-root/root-vm/ran.txt",
                      jobs["every-test"])
        for job in ("repos", "release"):
            self.assertRegex(jobs[job], r"(?m)^    needs: \[.*\bevery-test\b", job)
        self.assertIn("needs.every-test.result == 'success'", jobs["repos"])


if __name__ == "__main__":
    unittest.main()

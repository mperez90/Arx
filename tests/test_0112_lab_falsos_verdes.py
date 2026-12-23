"""0.1.2 · las comprobaciones de los labs y de la CI exigen que lo comprobado haya corrido.

Una comprobación que pasa por ausencia («no hay traceback», «no está», «ve 0 puertos») pasa también cuando lo que
tenía que mirar no corrió: el journal leído con una marca que no es un instante, un nmap que no salió, un fichero que
no existe. Aquí:
  · las funciones del journal de lab/chaos-lab.sh, corridas con un `v` de mentira: sin marca, sin salida o con un
    traceback, rojo; con salida limpia, verde;
  · reglas sobre lab/*.sh y los `run:` de .github/workflows/ci.yml (ver cada clase).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LAB = os.path.join(ROOT, "lab")


def read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def function(text: str, name: str) -> str:
    """La definición de una función de shell de un guion (de una línea, o hasta su «}» a principio de línea)."""
    m = re.search(rf"^{re.escape(name)}\(\) \{{.*?(?:\}}$|^\}}$)", text, re.M | re.S)
    if not m:
        raise AssertionError(f"no está la función {name}")
    return m.group(0)


@unittest.skipUnless(shutil.which("bash"), "sin bash")
class TheChaosJournal(unittest.TestCase):
    """lab/chaos-lab.sh: «sin traceback en el journal» solo pasa si el journal de arx desde la marca se leyó."""

    def run_check(self, mark: str, journal: str, rc: int = 0) -> int:
        text = read("lab/chaos-lab.sh")
        script = "\n".join([
            # el `v` de mentira: «date +%s» da un instante; journalctl, lo que diga la prueba
            'v() { if [ "$1" = date ]; then echo 1703345678; return 0; fi; printf "%s" "$JOURNAL"; return $RC; }',
            function(text, "_mark_journal"), function(text, "_no_traceback_since"),
            '_no_traceback_since "$MARK"'])
        r = subprocess.run(["bash", "-c", script], env={**os.environ, "MARK": mark, "JOURNAL": journal, "RC": str(rc)},
                           capture_output=True, text=True, timeout=20)
        return r.returncode

    def test_the_mark_is_an_instant(self):
        text = read("lab/chaos-lab.sh")
        r = subprocess.run(["bash", "-c", 'v() { echo 1703345678; }\n' + function(text, "_mark_journal") +
                            "\n_mark_journal"], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.stdout.strip(), "1703345678")

    def test_clean_output_passes(self):
        self.assertEqual(self.run_check("1703345678", "Dec 23 arx[1]: sweep done\n"), 0)

    def test_a_traceback_fails(self):
        self.assertNotEqual(self.run_check("1703345678", "Traceback (most recent call last):\n  File x\n"), 0)

    def test_nothing_read_fails(self):
        self.assertNotEqual(self.run_check("1703345678", ""), 0, "salida vacía: lo que había que mirar no se leyó")
        self.assertNotEqual(self.run_check("1703345678", "algo", rc=1), 0, "journalctl falló")
        self.assertNotEqual(self.run_check("", "algo"), 0, "sin marca")
        self.assertNotEqual(self.run_check("1703345678123456x", "algo"), 0, "una marca que no es un instante")


def job(ci: str, name: str) -> str:
    """El texto de un trabajo de ci.yml, hasta el siguiente."""
    m = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", ci)
    if not m:
        raise AssertionError(f"no está el trabajo {name}")
    return m.group(1)


def steps(job_text: str) -> list[dict]:
    """Los pasos de un trabajo: {name, id, if, run} (run, el bloque entero)."""
    out = []
    for block in re.split(r"(?m)^      - ", job_text.split("\n    steps:\n", 1)[1])[1:]:
        step = {}
        for key in ("name", "id", "if"):
            m = re.search(rf"(?m)^(?:        )?{key}: (.+)$", block)
            step[key] = m.group(1).strip() if m else ""
        m = re.search(r"(?m)^        run: \|\n((?:(?:          .*)?\n)*)", block) or \
            re.search(r"(?m)^        run: (.+)$", block)                 # el bloque (sus líneas, más sangradas) o la línea
        step["run"] = m.group(1) if m else ""
        out.append(step)
    return out


@unittest.skipUnless(shutil.which("bash"), "sin bash")
class EveryLabRuns(unittest.TestCase):
    """Un lab que falla no tapa a los siguientes: cada uno corre, y el trabajo acaba en rojo si falló cualquiera."""

    def ci_sh(self, *commands: str) -> subprocess.CompletedProcess:
        text = read("lab/ci.sh")
        tail = text[text.index('if [ "${#FAILED[@]}" != 0 ]'):]
        script = "\n".join(["set -euo pipefail", "FAILED=()", function(text, "run"), *commands, tail])
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)

    def test_after_a_failing_lab_the_next_one_runs_and_the_end_is_red(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        mark = os.path.join(d, "corrió")
        r = self.ci_sh("run false", f"run touch {mark}")
        self.assertTrue(os.path.exists(mark), "el lab de después de uno que falla no corrió")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("1 lab(s) fallaron", r.stdout)
        self.assertEqual(self.ci_sh("run true", "run true").returncode, 0)

    def test_everything_in_ci_sh_goes_through_run(self):
        text = read("lab/ci.sh")
        body = text[text.index("\n}\n", text.index("run() {")) + 3:text.index('if [ "${#FAILED[@]}" != 0 ]')]
        for line in body.splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                self.assertTrue(line.startswith("run "), line)

    def test_each_lab_step_of_the_ci_runs_after_another_failed(self):
        ci = read(".github/workflows/ci.yml")
        lab = steps(job(ci, "lab"))
        prepare = next(s for s in lab if s["name"].startswith("Private tests out of the workspace"))
        self.assertEqual(prepare["id"], "prepare")
        labs = [s for s in lab if "lab/" in s["run"]]
        self.assertGreaterEqual(len(labs), 5)                         # testigo: los pasos de lab se encontraron
        first, *rest = labs
        self.assertEqual(first["if"], "")                             # el primero, tras preparar lo privado
        for s in rest:
            self.assertIn("!cancelled()", s["if"], s["name"])
            self.assertIn("steps.prepare.outcome == 'success'", s["if"], s["name"])

    def test_the_unit_tests_run_even_if_the_lint_failed(self):
        ci = read(".github/workflows/ci.yml")
        unit = next(s for s in steps(job(ci, "test")) if s["name"] == "Unit tests")
        self.assertEqual(unit["if"], "${{ !cancelled() && steps.prepare.outcome == 'success' }}")

    def test_each_package_check_runs_after_another_failed(self):
        ci = read(".github/workflows/ci.yml")
        build = steps(job(ci, "build-package"))
        self.assertEqual(next(s for s in build if s["name"].startswith("Build arx.pyz"))["id"], "build")
        checks = [s for s in build if s["name"].startswith(("Smoke test", "Install & verify", "Verify on"))]
        self.assertEqual(len(checks), 4)
        for s in checks:
            self.assertEqual(s["if"], "${{ !cancelled() && steps.build.outcome == 'success' }}", s["name"])


if __name__ == "__main__":
    unittest.main()

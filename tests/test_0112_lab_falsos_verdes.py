"""0.1.2 · las comprobaciones de los labs y de la CI exigen que lo comprobado haya corrido.

Una comprobación que pasa por ausencia («no hay traceback», «no está», «ve 0 puertos») pasa también cuando lo que
tenía que mirar no corrió: el journal leído con una marca que no es un instante, un nmap que no salió, un fichero que
no existe. Aquí:
  · las funciones del journal de lab/chaos-lab.sh, corridas con un `v` de mentira: sin marca, sin salida o con un
    traceback, rojo; con salida limpia, verde;
  · cada lab corre aunque falle el anterior, en lab/ci.sh y en la CI;
  · las cuatro reglas de tests/_shell_rules.py, sobre todo lab/, scripts/*.sh, packaging/*.sh y los `run:` de la CI,
    sin nada perdonado: listas && sueltas con set -e, un testigo en lo que pasa por ausencia, journalctl acotado a
    esta pasada y nada de `tr -d` sobre una marca de tiempo. Cada regla, también contra un trozo que la rompe.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

import _shell_rules as rules  # noqa: E402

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


class TheFourRules(unittest.TestCase):
    """Las cuatro reglas, primero contra trozos que las rompen y luego sobre todo lo de verdad, sin lista de perdonados."""

    # 1 · listas && sueltas con set -e
    def test_rule1_marks_a_loose_list(self):
        self.assertTrue(rules.loose_lists("set -e\ncd /x && make\necho hecho\n"))
        self.assertTrue(rules.loose_lists("set -e\nmkdir -p a && cp b a/\nls\n"))

    def test_rule1_lets_what_is_not_loose(self):
        for ok in ("set -e\ncd /x\nmake\n",
                   "set -e\ncd /x && make || exit 1\nls\n",
                   "set -e\n[ -n \"$X\" ] && PRIV=(-v x)\nls\n",
                   "set -e\ngrep -q a f && echo si\nls\n",
                   "set -e\nfound() { grep -q a f; }\nfound && return 0\nls\n",
                   "set -e\nf() { a && b; }\nls\n",
                   "set -e\nif a && b; then c; fi\nls\n",
                   "set -e\n{ apt-get update && apt-get install x; } >>log 2>&1 || exit 1\nls\n",
                   "set -e\nls\nlast && one\n",
                   "set -e\nx=$(a && b)\nls\n",
                   "set -e\nbash -c 'cd /x && make'\nls\n",
                   "set -e\nmake 2>&1 && echo bien\n"):
            self.assertEqual(rules.loose_lists(ok), [], ok)

    # 2 · lo que pasa por ausencia lleva su testigo
    def test_rule2_marks_an_absence_without_witness(self):
        for bad in ('check "no está" v test ! -e /run/x\n',
                    'check "nada" bash -c "! docker exec $C test -e /x"\n',
                    'check "vacío" test -z "$LEFT"\n',
                    'check "pocos" test "$N" -le 3\n',
                    'gone() { ! limactl shell $VM test -e /x; }\n'):
            text = bad
            hits = rules.unwitnessed(text) + rules.remote_negations(text)
            self.assertTrue(hits, bad)

    def test_rule2_takes_a_witness_and_lets_positives_and_exit_codes(self):
        for ok in ('# testigo: la VM contesta\ncheck "no está" v test ! -e /run/x\n',
                   'check "no está" v test ! -e /run/x  # testigo: /run existe\n',
                   'check "está" v test -e /run/x\n',
                   'check "terminó (rc=$RC)" [ "$RC" = 0 ]\n',
                   'check "sano" [ "$CODE" -le 1 ]\n',
                   'if ! docker exec "$c" true; then echo caído; exit 1; fi\n'):
            self.assertEqual(rules.unwitnessed(ok) + rules.remote_negations(ok), [], ok)

    # 3 · el journal de esta pasada
    def test_rule3_marks_an_unbounded_journal(self):
        self.assertTrue(rules.unbounded_journals('j=$(journalctl -u arx -n 200)\n'))
        self.assertTrue(rules.unbounded_journals('journalctl -b -u arx | grep -q x\n'))   # sin reinicio, -b no acota
        self.assertTrue(rules.unbounded_journals('echo "$(journalctl -u arx)"\n'))

    def test_rule3_takes_since_invocation_cursor_and_the_boot_of_a_rebooting_lab(self):
        for ok in ('journalctl -u arx --since "@$T0"\n',
                   "journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value arx)\n",
                   'journalctl --after-cursor "$C" -u arx\n',
                   'journalctl -u arx -n 0 --show-cursor\n',
                   'echo "arx: fix it (journalctl -u arx) and start it: \\$X" >&2\n',        # se lo dice a alguien: no lee
                   'limactl stop "$VM"\nlimactl start "$VM"\njournalctl -b 0 -u arx\n'):
            self.assertEqual(rules.unbounded_journals(ok), [], ok)

    # 4 · tr -d sobre una marca de tiempo
    def test_rule4_marks_tr_on_a_time(self):
        self.assertTrue(rules.trimmed_times('T0=$(v date +%s | tr -d "\\r")\n'))
        self.assertEqual(rules.trimmed_times('N=$(v wc -l < f | tr -d " ")\n'), [])

    # sobre todo lo de verdad
    def test_nothing_breaks_the_four_rules(self):
        bad, looked = [], {"files": 0, "checks": 0, "journals": 0, "blocks": 0}
        for path in rules.shell_files():
            text = rules.read(path)
            looked["files"] += 1
            looked["checks"] += len(re.findall(r"(?m)^\s*check\b", text))
            looked["journals"] += text.count("journalctl")
            name = rules.rel(path)
            if rules.set_e(text):
                bad += [f"1 {name}:{ln}: {t}" for ln, t in rules.loose_lists(text)]
            if name.startswith("lab/"):
                bad += [f"2 {name}:{ln}: {t}" for ln, t in rules.unwitnessed(text) + rules.remote_negations(text)]
            bad += [f"3 {name}:{ln}: {t}" for ln, t in rules.unbounded_journals(text)]
            bad += [f"4 {name}:{ln}: {t}" for ln, t in rules.trimmed_times(text)]
        for path in rules.python_labs():
            bad += [f"3 {rules.rel(path)}:{ln}: {t}" for ln, t in rules.unbounded_journals(rules.read(path))]
        for start, body in rules.run_blocks(read(".github/workflows/ci.yml")):
            looked["blocks"] += 1
            bad += [f"1 ci.yml:{start + ln - 1}: {t}" for ln, t in rules.loose_lists(body)]
            for at, inner in rules.inner_scripts(body):
                if rules.set_e(inner):
                    bad += [f"1 ci.yml:{start + at + ln - 2}: {t}" for ln, t in rules.loose_lists(inner)]
            bad += [f"3 ci.yml:{start + ln - 1}: {t}" for ln, t in rules.unbounded_journals(body)]
            bad += [f"4 ci.yml:{start + ln - 1}: {t}" for ln, t in rules.trimmed_times(body)]
        # testigo: se miró de verdad (los guiones, sus comprobaciones, sus journalctl y los bloques de la CI)
        self.assertGreater(looked["files"], 60)
        self.assertGreater(looked["checks"], 800)
        self.assertGreater(looked["journals"], 40)
        self.assertGreater(looked["blocks"], 30)
        self.assertEqual(bad, [], "\n".join(bad[:40]))


if __name__ == "__main__":
    unittest.main()

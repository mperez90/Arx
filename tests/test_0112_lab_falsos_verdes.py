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


if __name__ == "__main__":
    unittest.main()

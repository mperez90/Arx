"""Dónde busca sus módulos cada Python (0.1.2): lo que pymods deduce leyendo, comparado con lo que dice cada intérprete de
verdad de esta máquina. Corre con la suite en la CI: Ubuntu, Rocky 9, Alma 10, Fedora y Amazon Linux 2023."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src")]

from unittest import mock  # noqa: E402

from arx.modules import fsworker, pymods, secretreads  # noqa: E402

ASK = ("import json, site, sys\n"
       "print(json.dumps([sys.path, site.getsitepackages(), [site.getusersitepackages()], sys.prefix]))\n")


def says(exe, *flags):
    """Lo que dice él: sus directorios, y cuál es el de la cuenta."""
    r = subprocess.run([exe, *flags, "-c", ASK], capture_output=True, text=True, timeout=60, cwd="/",
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8",
                                                      **{k: v for k, v in os.environ.items() if k == "LD_LIBRARY_PATH"}})
    if r.returncode:
        raise AssertionError(f"{exe}: {r.stderr[-300:]}")
    path, site, user, prefix = json.loads(r.stdout)
    return [p for p in path if p], site, user, prefix


class WhatEachPythonSays(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(fsworker, "INPROC", True)
        p.start()
        self.addCleanup(p.stop)

    def check(self, exe, call, names, where):
        """Todo lo que recorre ese Python, se le llame como se le llame, está en `where`."""
        for flags in ((), ("-I",), ("-S",), ("-I", "-S"), ("-s",)):
            path, site, user, _prefix = says(call, *flags)
            for p in path + site + (user if sys.platform == "linux" else []):
                self.assertIn(os.path.realpath(p), where, f"{call} {' '.join(flags)}: {p} (de {exe}, {names})")

    @unittest.skipUnless(sys.platform == "linux", "los Python de un Linux")
    def test_the_ones_of_this_system(self):
        pythons = pymods.interpreters()
        if not pythons:
            self.skipTest("aquí no hay ningún Python del sistema")
        with mock.patch.object(pymods, "_running", lambda: set()):
            system = pymods.places(pythons)                        # con lo que añaden los .pth
        for exe, names in pythons.items():
            mine = {os.path.realpath(p) for p in pymods.search(exe, names, os.getuid())[0]} | set(system)
            for call in names:
                with self.subTest(call):
                    self.check(exe, call, names, mine)
            print(f"▸ {exe} ({', '.join(names)}): {len(says(names[0])[0])} directorios, todos deducidos", file=sys.stderr)

    def test_where_a_distribution_looks_inside_a_virtualenv(self):
        """El Python de Debian busca en un entorno también en sus dos dist-packages, y arranca con lo que haya ahí."""
        with tempfile.TemporaryDirectory() as d:
            at = os.path.realpath(d)
            os.makedirs(at + "/bin")
            with open(at + "/pyvenv.cfg", "w", encoding="utf-8", newline="\n") as f:
                f.write("home = /usr/bin\nversion = 3.13.5\n")
            call = at + "/bin/python3"
            own = [at + "/local/lib/python3.13/dist-packages", at + "/lib/python3/dist-packages"]
            self.assertLessEqual(set(own), set(pymods.search("/usr/bin/python3.13", [call], os.getuid())[0]))
            code = []
            for p in own:
                os.makedirs(p)
                code.append(p + "/sitecustomize.py")
                open(code[-1], "w").close()
            self.assertLessEqual(set(code), set(secretreads._site_code("/usr/bin/python3.13", call, os.getuid())))

    def test_a_virtualenv(self):
        """Con enlaces y con copias, con los paquetes del sistema y sin ellos."""
        for args in (["--symlinks"], ["--symlinks", "--system-site-packages"],
                     *([["--copies"]] if sys.platform == "linux" else [])):      # una copia del de un Mac no arranca
            with self.subTest(args), tempfile.TemporaryDirectory() as d:
                at = os.path.join(os.path.realpath(d), "v")
                r = subprocess.run([sys.executable, "-m", "venv", "--without-pip", *args, at], capture_output=True, text=True)
                if r.returncode:
                    self.skipTest(f"este Python no hace entornos: {r.stderr[-200:]}")
                call = at + "/bin/python3"
                real = os.path.realpath(call)
                dirs, steers = pymods.search(real, [call], os.getuid())
                self.assertIn(at + "/pyvenv.cfg", steers)
                self.assertEqual(says(call)[3], at, "es el entorno")
                every = [q for p in dirs for q in ((fsworker.glob(p) or []) if "*" in p else [p])]
                self.check(real, call, [call], {os.path.realpath(p) for p in every})


if __name__ == "__main__":
    unittest.main()

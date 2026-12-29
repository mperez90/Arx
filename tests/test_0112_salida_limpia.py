"""0.1.2 · una orden que ha ido bien termina sin nada en stderr, también con Python 3.12.

Al cerrar, Python 3.12 desmonta los tipos del sistema (pwd.struct_passwd) antes que los objetos de esos tipos que un
módulo tenga guardados, y deja «Exception ignored in tp_clear of: <class 'dict'>» en stderr. `cli.entry` recoge lo que
queda en ciclos y aparta lo demás del recolector como último paso de la salida.
Corre con:  python3 scripts/run_tests.py
"""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

from arx import cli  # noqa: E402

RUN = """
import atexit, pwd, sys, types
sys.path.insert(0, sys.argv[1])
from arx import cli, state_migrate

class Loop:
    def __del__(self):
        print("ciclo", flush=True)

def main(argv=None):
    m = sys.modules["guarda"] = types.ModuleType("guarda")
    m.cache = {"rows": [pwd.struct_passwd(("a", "x", 1, 1, "", "/", "/bin/sh"))] * 3, "all": pwd.getpwall()}
    from arx.modules import integrity
    integrity.local_accounts()
    a = Loop(); a.me = a
    atexit.register(lambda: print("orden", flush=True))
    return int(sys.argv[2])

cli.main, state_migrate.ensure = main, lambda: None
cli.entry()
"""


class TheExit(unittest.TestCase):
    def run_it(self, code: int):
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d, "PYTHONDONTWRITEBYTECODE": "1"}
            return subprocess.run([sys.executable, "-c", RUN, SRC, str(code)], env=env, capture_output=True,
                                  text=True, timeout=60)

    def test_nothing_is_left_in_stderr(self):
        r = self.run_it(0)
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_the_code_is_the_one_of_the_order(self):
        self.assertEqual(self.run_it(3).returncode, 3)

    def test_what_is_in_a_cycle_is_finished_after_the_exit_steps_of_the_order(self):
        self.assertEqual(self.run_it(0).stdout.split(), ["orden", "ciclo"])

    def test_it_is_the_first_thing_that_is_registered(self):
        seen = []
        with mock.patch.object(cli.atexit, "register", side_effect=lambda f, *a: seen.append(f)), \
                mock.patch("arx.state_migrate.ensure", side_effect=lambda: seen.append("ensure")), \
                mock.patch.object(cli, "main", side_effect=lambda: seen.append("main") or 0), \
                mock.patch.object(sys, "argv", ["arx", "status"]), self.assertRaises(SystemExit):
            cli.entry()
        self.assertEqual(seen, [cli._settle_objects, "ensure", "main"])

    def test_the_gate_that_starts_is_known_before_the_first_reading(self):
        from arx import hostns
        from arx.modules import selfprotect
        for args, known in ((["gate", "run"], True), (["gate", "status"], False), (["status"], False)):
            seen = []
            with self.subTest(args=args), mock.patch.dict(selfprotect._in_force_cache, {"told": False}), \
                    mock.patch.object(cli.atexit, "register"), mock.patch.object(hostns, "join"), \
                    mock.patch("arx.state_migrate.ensure",
                               side_effect=lambda: seen.append(selfprotect._in_force_cache["told"])), \
                    mock.patch.object(cli, "main", return_value=0), \
                    mock.patch.object(sys, "argv", ["arx", *args]), self.assertRaises(SystemExit):
                cli.entry()
            self.assertEqual(seen, [known])


if __name__ == "__main__":
    unittest.main()

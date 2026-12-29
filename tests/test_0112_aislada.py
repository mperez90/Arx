"""0.1.2 · la suite se aísla sola: con `python -m unittest` a secas (sin scripts/run_tests.py, sin ARX_STATE_DIR ni
ARX_CONFIG_DIR) nada va al /var/lib/arx, /etc/arx o ~/.arx de la máquina (tests/__init__.py)."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENV_DIRS = ("ARX_STATE_DIR", "ARX_CONFIG_DIR", "ARX_RUN_DIR", "ARX_WITNESS_DIR")


class TheSuiteIsolatesItself(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, True)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_bare(self, *args: str, **extra: str) -> subprocess.CompletedProcess:
        """Python como lo lanza quien no usa run_tests.py: sin los directorios de Arx, con un HOME y un temporal propios."""
        env = {k: v for k, v in os.environ.items() if k not in ENV_DIRS}
        env.update(HOME=self.home, TMPDIR=self.tmp, PYTHONDONTWRITEBYTECODE="1", **extra)
        return subprocess.run([sys.executable, *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)

    def test_a_test_that_writes_state_writes_it_to_a_temporary_of_its_own(self):
        # test_0117_modguard escribe gate-auth.json en el estado: sin aislarse, en ~/.arx/state (o /var/lib/arx como root)
        r = self.run_bare("-m", "unittest", "tests/test_0117_modguard.py")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("OK", r.stderr)                                   # testigo: las pruebas corrieron
        self.assertEqual(os.listdir(self.home), [], "algo fue al HOME de la máquina")
        self.assertEqual(os.listdir(self.tmp), [], "el temporal de la ejecución no se borró al salir")

    def test_the_package_sets_both_and_only_if_missing(self):
        code = "import os, tests; print(os.environ['ARX_STATE_DIR']); print(os.environ['ARX_CONFIG_DIR'])"
        state, conf = self.run_bare("-c", code).stdout.split()
        for p in (state, conf):
            self.assertTrue(os.path.realpath(p).startswith(os.path.realpath(self.tmp) + os.sep), p)
        mine = os.path.join(self.tmp, "mio")
        got = self.run_bare("-c", code, ARX_STATE_DIR=mine, ARX_CONFIG_DIR=mine).stdout.split()
        self.assertEqual(got, [mine, mine])
        self.assertEqual(os.listdir(self.tmp), [])                      # ni un temporal de más cuando ya venían puestos

    def test_the_runner_takes_every_file_pattern(self):
        """unittest se queda con el último -p: el lanzador corre los ficheros de todos."""
        def ran(*args):
            r = self.run_bare("scripts/run_tests.py", "-v", *args, ARX_PRIVATE_TESTS="off")
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            return [m for m in ("test_0112_cadena_ci", "test_0112_saltos", "test_0112_marcas") if f"({m}." in r.stderr]
        self.assertEqual(ran("-p", "test_0112_saltos.py", "--pattern=test_0112_marcas.py"),
                         ["test_0112_saltos", "test_0112_marcas"])
        self.assertEqual(ran("-ptest_0112_saltos.py"), ["test_0112_saltos"])

    def test_as_root_other_accounts_get_through_its_temporary(self):
        # hay pruebas que, como root, corren algo como otra cuenta: su carpeta está dentro del temporal de la suite
        code = ("import importlib.util, os, stat; from unittest import mock\n"
                "s = importlib.util.spec_from_file_location('rt', 'scripts/run_tests.py')\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "for uid in (0, 1000):\n"
                "    with mock.patch.object(os, 'geteuid', lambda: uid):\n"
                "        print(oct(stat.S_IMODE(os.stat(m._base()).st_mode)))\n")
        self.assertEqual(self.run_bare("-c", code).stdout.split(), ["0o711", "0o700"])

    def test_what_a_module_opens_is_its_own(self):
        """Los descriptores que deja un módulo se miran con su tearDown hecho y antes del setUpClass del siguiente."""
        code = ("import importlib.util, io, os, sys, types, unittest\n"
                "s = importlib.util.spec_from_file_location('rt', 'scripts/run_tests.py')\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "def case(name, before, after):\n"
                "    fds = []\n"
                "    up = classmethod(lambda c: fds.extend(os.open(os.devnull, 0) for _ in range(before)))\n"
                "    down = classmethod(lambda c: [os.close(fds.pop()) for _ in range(before - after)])\n"
                "    sys.modules[name] = types.ModuleType(name)\n"
                "    c = type(name, (unittest.TestCase,), {'setUpClass': up, 'tearDownClass': down, 'test_x': lambda t: None,\n"
                "                                         '__module__': name})\n"
                "    return unittest.defaultTestLoader.loadTestsFromTestCase(c)\n"
                "all_ = unittest.TestSuite([case('uno', 0, 0), case('dos', 40, 3), case('tres', 40, 0)])\n"
                "unittest.TextTestRunner(stream=io.StringIO(), resultclass=m._EnvResult).run(all_)\n"
                "print(m._say_fds(), sorted(m._FDS.items()))\n")
        self.assertEqual(self.run_bare("-c", code).stdout.strip(), "True [('dos', 3)]")

    def test_the_retired_roots_beyond_the_first_count_as_left_open(self):
        code = ("import importlib.util, sys, types\n"
                "s = importlib.util.spec_from_file_location('rt', 'scripts/run_tests.py')\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "sp = sys.modules['arx.modules.selfprotect'] = types.ModuleType('sp')\n"
                "sp._cgother = {}\n"
                "for name, n in (('uno', 1), ('dos', 3), ('tres', 20)):\n"
                "    m._count_fds(name)\n"
                "    sp._cgroot = {'root': None, 'retired': [object()] * n}\n"
                "    m._count_fds(None)\n"
                "print(m._say_fds(), sorted(m._FDS.items()), 'retired' in sp._cgroot)\n")
        self.assertEqual(self.run_bare("-c", code).stdout.strip(), "False [('dos', 2), ('tres', 19)] False")

    @unittest.skipUnless(sys.platform.startswith("linux"), "PR_SET_DUMPABLE es de Linux")
    def test_a_module_that_leaves_the_process_without_dumps_is_named_and_undone(self):
        code = ("import ctypes, importlib.util\n"
                "s = importlib.util.spec_from_file_location('rt', 'scripts/run_tests.py')\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "for name in ('uno', 'dos', 'tres'):\n"
                "    m._count_fds(name)\n"
                "    name == 'dos' and ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\n"
                "print(m._say_fds(), m._DUMP['left'], m._dumpable())\n")
        self.assertEqual(self.run_bare("-c", code).stdout.strip(), "False ['dos'] 1")


if __name__ == "__main__":
    unittest.main()

"""El temporal de la suite: lo que llega tarde (un hilo que sobrevive a su prueba, lo que el guardián guarda al salir)
no vuelve a crear el temporal de una prueba que ya lo borró.

La CI dejó «tmpkjesgfum» (3.10) y otra entrada en test-el (al2023). Rastreado con un gancho en la suite (Debian 13 y
macOS), quién escribe en el temporal de una prueba que no es la suya:
  · el escritor del gate (arx-gate-writer) esperaba hasta 60 s a despertar tras parar run_service y escribía
    gate_state.json en el directorio de estado de la prueba que corriera entonces: carrera con su rmtree (solo Linux;
    se arregla en gate.run_service, que lo despierta y lo espera; prueba en test_0112_gatefix);
  · las comprobaciones de doctor que una prueba retiene seguían, soltadas al acabar, en la prueba siguiente
    (test_doctor.DeadlineTests las espera);
  · y lo que llega tarde, cuando el temporal ya no está: `config.state_dir()` hacía mkdir(parents=True) y lo resucitaba
    entero. Así lo hace el guardado de lo observado al salir (guard → atexit → obstime.save_now) en cada proceso que
    corre el guardián sin restaurar el entorno (el de _statefile_audit, por ejemplo). Esto es lo que se prueba aquí."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))

from arx import config  # noqa: E402


class _Env(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):
            if k in os.environ:
                self.addCleanup(os.environ.__setitem__, k, os.environ[k])
            else:
                self.addCleanup(os.environ.pop, k, None)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")


class ARemovedTreeStaysRemoved(_Env):
    def test_the_whole_tree_removed_is_not_created_again(self):
        self.assertTrue(config.state_dir().is_dir())
        self.assertTrue(config.config_dir().is_dir())
        shutil.rmtree(self.d)
        with self.assertRaises(FileNotFoundError):
            config.state_dir()
        with self.assertRaises(FileNotFoundError):
            config.config_dir()
        self.assertFalse(os.path.exists(self.d))

    def test_emptying_the_cache_does_not_bring_it_back(self):
        config.state_dir()
        shutil.rmtree(self.d)
        config._dirs.clear()
        with self.assertRaises(FileNotFoundError):
            config.state_dir()
        self.assertFalse(os.path.exists(self.d))

    def test_the_directory_alone_removed_is_made_again(self):
        """Lo de siempre: si se borra /var/lib/arx (y /var/lib sigue), Arx lo rehace y sigue."""
        first = config.state_dir()
        shutil.rmtree(first)
        self.assertEqual(config.state_dir(), first)
        self.assertTrue(first.is_dir())

    def test_a_new_place_is_still_made_with_its_parents(self):
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "a", "b", "state")
        self.assertTrue(config.state_dir().is_dir())

    def test_what_is_saved_on_exit_after_the_tree_is_gone_leaves_nothing(self):
        from arx import obstime
        config.state_dir()
        obstime._cache.clear()
        shutil.rmtree(self.d)
        obstime.save_now()
        self.assertFalse(os.path.exists(self.d))

    def test_a_late_thread_does_not_create_it_again(self):
        config.state_dir()
        shutil.rmtree(self.d)
        errors = []

        def late():
            try:
                config.write_json(config.state_dir() / "x.json", {"a": 1}, soft=True)
            except OSError as e:
                errors.append(type(e).__name__)
        t = threading.Thread(target=late)
        t.start()
        t.join(10)
        self.assertEqual(errors, ["FileNotFoundError"])
        self.assertFalse(os.path.exists(self.d))


class TheGuardSavesOnExit(unittest.TestCase):
    def test_a_process_that_ran_the_guard_leaves_no_temporary_behind(self):
        """Como en el proceso de _statefile_audit: el guardián registra lo que guarda al salir, la prueba borra su
        temporal y no restaura el entorno; al salir, nada vuelve a aparecer."""
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        code = (
            "import atexit, os, shutil, sys, tempfile\n"
            "sys.path.insert(0, %r)\n"
            "from arx import obstime\n"
            "def quietly():\n"
            "    try:\n"
            "        obstime.save_now()\n"
            "    except Exception:\n"
            "        pass\n"
            "atexit.register(quietly)\n"
            "d = tempfile.mkdtemp()\n"
            "os.environ['ARX_STATE_DIR'] = os.path.join(d, 'state')\n"
            "obstime.now()\n"
            "shutil.rmtree(d)\n") % os.path.join(HERE, "..", "src")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                           env={**os.environ, "TMPDIR": base, "ARX_LANG": "es"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.listdir(base), [])


class TheRunnerSaysWhatIsInside(unittest.TestCase):
    def test_a_leftover_comes_with_what_it_holds(self):
        import run_tests
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        os.makedirs(os.path.join(base, "tmpabcdefgh", "state"))
        open(os.path.join(base, "tmpabcdefgh", "state", "obstime.json"), "w").close()
        os.makedirs(os.path.join(base, run_tests.DEFAULT))
        open(os.path.join(base, "tmpsolo1234"), "w").close()
        self.assertEqual(run_tests._left(base, (run_tests.DEFAULT,)),
                         ["tmpabcdefgh (state, state/obstime.json)", "tmpsolo1234"])


if __name__ == "__main__":
    unittest.main()

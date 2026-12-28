"""0.1.2 · apunte: una prueba con pids inventados no se fía de que no sean el propio proceso.

En la CI de la release 4faf0432 (test-el, rocky9, Python 3.11), `test_a_new_process_that_cannot_be_confined_is_held_until_you_decide`
falló con `KeyError: 'stopped'` dentro de la ejecución auditada de test_0112_refactors_statefile. En el contenedor los pids
empiezan en 1 y, a esa altura de la suite, el proceso de la prueba era el 7000 que la prueba inventa: Arx no se para a sí
mismo, así que el bloqueo era una suspensión del 7002 (apuntada) y no el confinamiento que la prueba esperaba. Reproducido
con `os.getpid` en 7000. Lo parado quedaba apuntado: el producto no perdía nada, la prueba miraba otra cosa. Una prueba
así corre ahora en otro proceso, donde su pid inventado no es el suyo.
"""
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import _fakeproc  # noqa: E402


RAN: list = []

NAMED = 7001   # un pid inventado, con nombre


def _invents():
    """Una prueba con un pid inventado (dentro de una función: el cargador de la suite no la corre por su cuenta)."""
    @_fakeproc.isolated
    class Invents(unittest.TestCase):
        def test_with_its_pid(self):
            RAN.append(7000)
    return Invents("test_with_its_pid")


def _run(own: set[int]) -> unittest.TestResult:
    RAN.clear()
    with mock.patch.object(_fakeproc, "_own_ids", lambda: set(own)):
        result = unittest.TestResult()
        _invents().run(result)
    return result


class APidThatIsThisProcess(unittest.TestCase):
    def test_it_runs_in_another_process_and_not_here(self):
        sent = []
        with mock.patch.object(_fakeproc, "_in_another_process", lambda test: (
                sent.append(test._testMethodName), setattr(test, "_callTestMethod", lambda method: None))):
            result = _run({7000})
        self.assertEqual((result.skipped, result.errors, result.failures), ([], [], []))
        self.assertEqual((sent, RAN), (["test_with_its_pid"], []))

    def test_what_fails_there_fails_here(self):
        """La de dentro de una función no se puede cargar por su nombre en otro proceso: no pasa por buena."""
        result = _run({7000})
        self.assertEqual((len(result.failures), result.skipped, RAN), (1, [], []))
        self.assertIn("en otro proceso", result.failures[0][1])

    def test_otherwise_it_runs(self):
        result = _run({4_200_000})
        self.assertEqual((result.skipped, result.errors, result.failures), ([], [], []))
        self.assertEqual(RAN, [7000])

    def test_the_integers_of_the_test_and_its_setup_count(self):
        self.assertIn(7000, _fakeproc._written_ints(_invents()))

    def test_a_constant_of_its_module_counts_by_its_name(self):
        """El pid que la prueba pone por el nombre de una constante, también con un doble puesto por decorador."""
        class Named(unittest.TestCase):
            def test_with_a_name(self):
                RAN.append(NAMED)

            @mock.patch.object(os, "getpid", lambda: 1)
            def test_with_a_name_and_a_double(self):
                RAN.append(NAMED)
        for name in ("test_with_a_name", "test_with_a_name_and_a_double"):
            self.assertIn(NAMED, _fakeproc._written_ints(Named(name)))

    def test_its_own_threads_count_too(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("en Linux, cada hilo tiene su número en /proc/self/task")
        self.assertIn(os.getpid(), _fakeproc._own_ids())
        self.assertTrue(_fakeproc._own_ids() <= {os.getpid(), *map(int, os.listdir("/proc/self/task"))})

    def test_the_ci_case_runs_to_its_end(self):
        import test_core_actuators as t
        test = t.ConfinementTests("test_a_new_process_that_cannot_be_confined_is_held_until_you_decide")
        real, sent = _fakeproc._in_another_process, []
        with mock.patch.object(os, "getpid", lambda: 7000), \
                mock.patch.object(_fakeproc, "_in_another_process", lambda one: (sent.append(1), real(one))):
            result = unittest.TestResult()
            test.run(result)
        self.assertEqual((result.errors, result.failures, result.skipped), ([], [], []))
        self.assertEqual((sent, result.testsRun), ([1], 1))


if __name__ == "__main__":
    unittest.main()

"""Ninguna prueba escribe en ~/.arx (ni ~/.arx_history): el último módulo que carga `unittest discover` (por orden de
nombre) mira lo que apuntó el gancho de test_0000_entorno.py durante toda la ejecución. Corrido solo, sin aquel, no
hay nada que mirar y se salta.
"""
import sys
import unittest


class HomeArxUntouched(unittest.TestCase):
    def test_no_test_wrote_under_home_arx(self):
        env = sys.modules.get("test_0000_entorno")
        if env is None:
            self.skipTest("test_0000_entorno no se cargó en este proceso (corre la suite entera)")
        seen = sorted({f"{where}: {event} {path}" for event, path, where in env.WRITES})
        self.assertEqual(seen, [], "estas pruebas escribieron en ~/.arx; aíslalas con mock.patch.dict(os.environ, "
                                   "{'ARX_STATE_DIR': …, 'ARX_CONFIG_DIR': …}) y addCleanup(stop)")


if __name__ == "__main__":
    unittest.main()

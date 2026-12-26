"""Una prueba que llena el disco no deja «disco lleno» puesto para la siguiente del mismo proceso."""
import os
os.environ["ARX_LANG"] = "es"
import importlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
from arx import config  # noqa: E402

FILL_IT = {"test_0112_estado_writeahead": ("NowhereToWrite", "OnlyRunTakesIt", "RunIsNotTheOverlay"),
           "test_0112_robustez_config": ("DiskFull",), "test_0112_robustez_logchain": ("DiskFull", "QueueFlood"),
           "test_0112_robustez_revision": ("StrictByDefault",),
           "test_0112_cuentas_disco_lleno": ("AccountCodes", "SignedChallenges"),
           "test_0112_cuentas_rev_varios": ("O6_O7_TheMessagesSayWhatHappened",)}


class WhatTheyLeave(unittest.TestCase):
    def setUp(self):
        config.forget_failures()
        self.addCleanup(config.forget_failures)

    def test_nothing_is_left_noted(self):
        for module, classes in FILL_IT.items():
            mod = importlib.import_module(module)
            for name in classes:
                for test in unittest.defaultTestLoader.loadTestsFromTestCase(getattr(mod, name)):
                    result = unittest.TestResult()
                    with redirect_stdout(io.StringIO()):
                        test.run(result)
                    with self.subTest(test=test.id()):
                        self.assertEqual(result.testsRun, 1)
                        left = config.unwritable()
                        self.assertEqual((left["since"], left["paths"]), (None, {}))
                    config.forget_failures()


if __name__ == "__main__":
    unittest.main()

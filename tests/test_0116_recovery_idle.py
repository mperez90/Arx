"""rc10 · B96: la copia horaria de recuperación se salta una raíz en la que no se escribió nada desde la versión
anterior (el vigilante de ransomware ve cada escritura).  Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import ransomware  # noqa: E402


class Quiet(unittest.TestCase):
    def setUp(self):
        self.addCleanup(ransomware._writes.clear)
        self.addCleanup(ransomware._watch.update, since=None, roots=())
        old = ransomware._state["mode"]
        self.addCleanup(ransomware._state.__setitem__, "mode", old)
        ransomware._state["mode"] = "on"
        ransomware._writes.clear()
        ransomware.watched_since(["/srv", "/home"], 100.0)

    def test_quiet_root_since_the_last_version(self):
        self.assertTrue(ransomware.quiet_since("/srv", 200.0))

    def test_a_write_after_the_last_version_is_not_quiet(self):
        ransomware.wrote("/srv/empresa/a.docx", ["/srv", "/home"], at=250.0)
        self.assertFalse(ransomware.quiet_since("/srv", 200.0))
        self.assertTrue(ransomware.quiet_since("/home", 200.0))      # otra raíz, quieta

    def test_never_quiet_without_watching_from_before(self):
        self.assertFalse(ransomware.quiet_since("/srv", 50.0))        # la versión es de antes de vigilar
        self.assertFalse(ransomware.quiet_since("/data", 200.0))      # raíz no vigilada
        ransomware._state["mode"] = "off"
        self.assertFalse(ransomware.quiet_since("/srv", 200.0))

    def test_prefix_is_a_path_not_a_string(self):
        ransomware.wrote("/srvx/a", ["/srv"], at=300.0)
        self.assertTrue(ransomware.quiet_since("/srv", 200.0))


if __name__ == "__main__":
    unittest.main()

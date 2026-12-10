"""rc10 · B97: un ejecutable «sin paquete» o «sin verificar» mientras un gestor de paquetes trabaja no se confina: se
vuelve a juzgar, como nuevo, cuando la transacción termina (Rocky 9: instalar podman confinó NetworkManager-dispatcher).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402

F = {"kind": "executables", "sev": "med", "set": "executables", "item": "/usr/libexec/nm-dispatcher",
     "detail": "new in executables: /usr/libexec/nm-dispatcher",
     "provenance": {"verified": False, "package": "NetworkManager", "reason": "unknown package"},
     "target": {"exe": "/usr/libexec/nm-dispatcher"}}


class Recheck(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_CONFIG_DIR", "c"), ("ARX_STATE_DIR", "s")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))

    def test_during_a_transaction_it_waits_and_is_judged_again_after(self):
        with mock.patch.object(response, "_package_manager_running", return_value=True):
            plan = response.classify(F)
            self.assertEqual(plan["tier"], 0)
            self.assertTrue(plan.get("recheck_tx"))
            o1 = response.handle(dict(F), enforce=False)
            self.assertTrue(o1["new"])
            o2 = response.handle(dict(F), enforce=False)
            self.assertFalse(o2["new"])                      # mientras dure, no se repite
        with mock.patch.object(response, "_package_manager_running", return_value=False):
            self.assertNotEqual(response.classify(F).get("recheck_tx"), True)
            o3 = response.handle(dict(F), enforce=False)
            self.assertTrue(o3["new"])                       # terminó: otra vez, como nuevo
            o4 = response.handle(dict(F), enforce=False)
            self.assertFalse(o4["new"])

    def test_package_manager_detection(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "10").mkdir()
        (d / "10" / "cmdline").write_bytes(b"/usr/bin/python3\0/usr/bin/dnf\0install\0podman\0")
        self.assertTrue(response._package_manager_running(str(d)))
        (d / "10" / "cmdline").write_bytes(b"/usr/bin/bash\0-c\0ls\0")
        self.assertFalse(response._package_manager_running(str(d)))



class OwnConfineDropin(unittest.TestCase):
    """B98: el drop-in de confinamiento (systemd < 254) es de Arx: registrado al escribirlo, retirado al quitarlo."""

    def test_registered_and_retired(self):
        import hashlib
        from arx.modules import integrity
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_CONFIG_DIR", "c"), ("ARX_STATE_DIR", "s")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        with mock.patch.object(response, "_systemd_nftset", return_value=False), \
                mock.patch.object(response, "_SYSTEMD_DIR", d), \
                mock.patch.object(response.subprocess, "run"):
            response._pin_confinement("nm.service", "system.slice/nm.service", "confined2")
            path = os.path.join(d, "nm.service.d", response._CONFINE_DROPIN)
            own = integrity.own_artifacts()
            self.assertEqual(own.get(path), hashlib.sha256(Path(path).read_bytes()).hexdigest())
            with mock.patch("arx.modules.baseline.adopt_integrity_files"):
                response._unpin_confinement("nm.service")
            self.assertNotIn(path, integrity.own_artifacts())
            self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()

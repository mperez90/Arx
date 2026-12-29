"""rc10: lo que cierra la puerta a un rootkit de núcleo, en el informe de endurecimiento (con su porqué y sin aplicarlo)."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import hardening, hookmode  # noqa: E402


def _items(files: dict[str, str]) -> dict[str, dict]:
    """Con lo que dice este arranque, en un núcleo que no admite los programas de otra forma que por la lista."""
    def read(path):
        return files.get(path)
    with mock.patch.object(hardening, "_read", side_effect=read), \
            mock.patch.object(hookmode, "decides", lambda: False), mock.patch.object(hookmode, "unasked", lambda: False):
        return {i["id"]: i for i in hardening._sysctls()}


class RootkitPrevention(unittest.TestCase):
    def test_hardened_kernel(self):
        got = _items({"/sys/kernel/security/lockdown": "none [integrity] confidentiality",
                      "/proc/sys/kernel/modules_disabled": "1",
                      "/sys/kernel/security/lsm": "lockdown,capability,landlock,yama,apparmor,bpf"})
        self.assertEqual(got["kernel-lockdown"]["got"], 1.0)
        self.assertEqual(got["modules-disabled"]["got"], 1.0)
        self.assertEqual(got["bpf-lsm"]["got"], 1.0)
        self.assertEqual(got["module-signatures"]["got"], 1.0)   # lockdown integrity también obliga a firmar

    def test_stock_ubuntu(self):
        got = _items({"/sys/kernel/security/lockdown": "[none] integrity confidentiality",
                      "/proc/sys/kernel/modules_disabled": "0",
                      "/sys/kernel/security/lsm": "lockdown,capability,landlock,yama,apparmor,ima,evm"})
        for k in ("kernel-lockdown", "modules-disabled", "bpf-lsm"):
            self.assertEqual(got[k]["got"], 0.0, k)
            self.assertTrue(got[k]["fix"], k)
            self.assertEqual(got[k]["group"], "kernel")
        self.assertIn("lsm=", got["bpf-lsm"]["fix"])
        self.assertIn("reiniciar", got["modules-disabled"]["fix"])   # se avisa de que no tiene vuelta atrás

    def test_unknown_does_not_count(self):
        got = _items({})
        for k in ("kernel-lockdown", "modules-disabled", "bpf-lsm"):
            self.assertIsNone(got[k]["got"], k)

    def test_never_a_proposal_arx_applies(self):
        # sin vuelta atrás hasta reiniciar o del arranque: Arx lo explica, no lo aplica él
        got = _items({"/proc/sys/kernel/modules_disabled": "0"})
        self.assertIsNone(got["modules-disabled"]["proposal"])
        self.assertNotIn("kernel.modules_disabled", hardening.SYSCTLS)


if __name__ == "__main__":
    unittest.main()

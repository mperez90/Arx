"""v0.1.0 · W4 · un corte de salida se avisa al momento.

El núcleo corta desde el primer paquete lo que un servicio vigilado no hacía, pero el aviso esperaba al barrido (hasta
30 s). Un vigía mira cada 2 s, por netlink, las claves de `denied`/`novel` y despierta al guardián si aparece algo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import nftnl, profile  # noqa: E402


class EgressWatch(unittest.TestCase):
    def setUp(self):
        self.sets = {"denied4": [], "denied6": nftnl.ABSENT, "novel4": [], "novel6": []}
        for p in (mock.patch.object(nftnl, "set_elements", lambda name: self.sets[name]),
                  mock.patch.object(profile.os, "geteuid", lambda: 0, create=True),
                  mock.patch.object(profile, "EGRESS_WATCH_S", 0.01)):
            p.start()
            self.addCleanup(p.stop)
        profile._egress["mode"] = "off"
        self.addCleanup(profile.egress_watch_stop)
        self.woken = []

    def wait(self, pred, timeout=2.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end and not pred():
            time.sleep(0.01)
        return pred()

    def test_a_new_cut_wakes_the_guard_once(self):
        self.assertTrue(profile.egress_watch_start(self.woken.append))
        time.sleep(0.05)
        self.assertEqual(self.woken, [])
        self.sets["denied4"] = [{"key": b"\x01\x02"}]
        self.assertTrue(self.wait(lambda: self.woken == ["egress"]))
        time.sleep(0.05)
        self.assertEqual(self.woken, ["egress"])  # lo mismo no vuelve a despertar

    def test_without_netlink_it_does_not_start(self):
        self.sets["denied4"] = None
        self.assertFalse(profile.egress_watch_start(self.woken.append))
        self.assertEqual(profile._egress["mode"], "unavailable")

    def test_without_root_it_does_not_start(self):
        with mock.patch.object(profile.os, "geteuid", lambda: 1000, create=True):
            self.assertFalse(profile.egress_watch_start(self.woken.append))


if __name__ == "__main__":
    unittest.main()

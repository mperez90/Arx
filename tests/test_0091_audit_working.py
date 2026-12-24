"""0.0.9.1: auditd instalado no es auditd activo.

En un LXC sin privilegios `auditctl -s` falla (el núcleo no deja hablar con la auditoría) y el banner del guardián
seguía diciendo «sensores: auditd». Ahora solo cuenta si llega al núcleo, y si no, se dice.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import sensors  # noqa: E402


class R:
    def __init__(self, rc, out=""):
        self.returncode, self.stdout = rc, out


class AuditWorkingTests(unittest.TestCase):
    def _with(self, which=True, root=True, run=None):
        which_f = (lambda name: f"/usr/sbin/{name}") if which else (lambda name: None)
        return mock.patch.multiple(sensors, _is_root=lambda: root), \
            mock.patch.object(runcmd, "tool", which_f), \
            mock.patch.object(sensors.subprocess, "run", run or (lambda *a, **k: R(0, "enabled 1\n")))

    def _call(self, **kw):
        a, b, c = self._with(**kw)
        with a, b, c:
            return sensors.audit_working()

    def test_a_kernel_that_answers_is_working(self):
        self.assertTrue(self._call())

    def test_an_unprivileged_container_is_not(self):
        self.assertFalse(self._call(run=lambda *a, **k: R(255, "")))  # Operation not permitted

    def test_no_daemon_registered_is_not(self):
        """LXC: la auditoría del host contesta, pero en el contenedor no hay daemon (pid 0): ni un evento."""
        self.assertFalse(self._call(run=lambda *a, **k: R(0, "enabled 1\nfailure 1\npid 0\nrate_limit 0\n")))
        self.assertTrue(self._call(run=lambda *a, **k: R(0, "enabled 1\nfailure 1\npid 812\n")))

    def test_the_status_tells_a_missing_daemon_from_an_unreachable_kernel(self):
        def status(rc, out):
            a, b, c = self._with(run=lambda *x, **k: R(rc, out))
            with a, b, c:
                return sensors.audit_status()
        self.assertEqual(status(0, "enabled 1\npid 812\n"), "ok")
        self.assertEqual(status(0, "enabled 1\npid 0\n"), "no-daemon")  # aún no arrancó: no se desactiva nada
        self.assertEqual(status(255, ""), "unreachable")
        self.assertEqual(status(0, "enabled 0\npid 0\n"), "off")   # apagada (auditd no arrancó): no se desactiva

    def test_audit_disabled_in_the_kernel_is_not(self):
        self.assertFalse(self._call(run=lambda *a, **k: R(0, "enabled 0\n")))

    def test_not_installed_is_not(self):
        self.assertFalse(self._call(which=False))

    def test_without_root_it_is_unknown_not_false(self):
        self.assertIsNone(self._call(root=False))

    def test_a_hung_auditctl_is_unknown(self):
        def hang(*a, **k):
            raise sensors.subprocess.TimeoutExpired("auditctl", 10)
        self.assertIsNone(self._call(run=hang))


if __name__ == "__main__":
    unittest.main()

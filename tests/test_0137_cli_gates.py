"""rc14 · con cuentas, lo que afloja, apaga o configura pide una cuenta con el permiso (diseño de cuentas, §6).

Antes bastaba root en la terminal para `arx accept`, volver a aprender sobre una base sellada, quitar el servicio,
la telemetría, la licencia, la red de Arx, la consola central, las vacunas o las reglas YARA. Sin cuentas, sigue igual.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, cli  # noqa: E402

CASES = [
    (["accept", "abc123"], "decide", "arx.modules.response.accept"),
    (["vaccines", "remove", "v1"], "decide", "arx.modules.vaccines.run"),
    (["network", "join"], "configure", "arx.modules.peers.cli"),
    (["network", "leave"], "configure", "arx.modules.peers.cli"),
    (["telemetry", "enable"], "configure", "arx.telemetry.run"),
    (["telemetry", "disable"], "configure", "arx.telemetry.run"),
    (["license", "deactivate"], "configure", "arx.license.deactivate"),
    (["fleet", "enroll", "--console", "https://c", "--token-stdin"], "configure", "arx.modules.fleet.enroll"),
    (["yara", "rm", "x.yar"], "configure", "arx.modules.yara.remove"),
]


class Gates(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")

    def _run(self, argv, target, exist=True, granted=None):
        with mock.patch.object(accounts, "exist", lambda: exist), \
                mock.patch.object(accounts, "authorize", return_value=granted) as au, \
                mock.patch(target, side_effect=AssertionError("no debía llegar aquí")) as t, \
                mock.patch.object(cli, "_is_root", lambda: True), \
                mock.patch("sys.stdin", __import__("io").StringIO("tok\n")), \
                mock.patch("arx.modules.response._is_linux_root", lambda: True):
            try:
                rc = cli.main(argv)
            except AssertionError:
                rc = "ran"
        return rc, au, t

    def test_with_accounts_each_needs_its_permission(self):
        for argv, perm, target in CASES:
            with self.subTest(argv=argv):
                rc, au, t = self._run(argv, target)
                self.assertEqual(rc, 1)
                self.assertEqual(au.call_args.args[0], perm)
                t.assert_not_called()

    def test_with_the_permission_it_goes_on(self):
        for argv, _perm, target in CASES:
            with self.subTest(argv=argv):
                rc, _au, _t = self._run(argv, target, granted="mperez")
                self.assertEqual(rc, "ran")

    def test_without_accounts_nothing_changes(self):
        for argv, _perm, target in CASES:
            with self.subTest(argv=argv):
                rc, au, _t = self._run(argv, target, exist=False)
                self.assertEqual(rc, "ran")
                au.assert_not_called()

    def test_learning_again_on_a_sealed_baseline_is_loosening(self):
        from arx.modules import baseline
        with mock.patch.object(baseline, "load", lambda: {"meta": {"sealed": True}}):
            rc, au, _t = self._run(["learn", "--seal"], "arx.modules.baseline.run")
            self.assertEqual((rc, au.call_args.args[0]), (1, "decide"))
            rc, au, _t = self._run(["learn", "--status"], "arx.modules.baseline.run")
            self.assertEqual(rc, "ran")
            au.assert_not_called()
        with mock.patch.object(baseline, "load", lambda: {"meta": {"sealed": False}}), \
                mock.patch("arx.stateseal.governs", return_value=True):
            rc, au, _t = self._run(["learn"], "arx.modules.baseline.run")
            self.assertEqual((rc, au.call_args.args), (1, ("decide", "learn")), "con su gate, aprender pide la cuenta")
            with mock.patch("arx.accounts.governed", return_value=False):
                rc, au, _t = self._run(["learn"], "arx.modules.baseline.run")
            self.assertEqual(rc, "ran", "sin cuentas, el aprendizaje inicial no pide nada")
            with mock.patch("arx.stateseal.governs", return_value=False):
                for argv in (["learn"], ["learn", "--seal"]):
                    rc, au, _t = self._run(argv, "arx.modules.baseline.run")
                    self.assertEqual(rc, "ran", "con cuentas y sin gate todavía, la primera base tampoco")
                    au.assert_not_called()

    def test_removing_the_service_needs_configure_or_the_removal_permit(self):
        from arx.modules import upgrade_permit
        with mock.patch.object(upgrade_permit, "permitted", return_value=None):
            rc, au, _t = self._run(["service", "uninstall"], "arx.modules.service.run")
            self.assertEqual((rc, au.call_args.args[0]), (1, "configure"))
        with mock.patch.object(upgrade_permit, "permitted", return_value={"what": "remove", "by": "mperez"}):
            rc, au, _t = self._run(["service", "uninstall"], "arx.modules.service.run")
            self.assertEqual(rc, "ran", "el prerm con permiso no vuelve a preguntar")
            au.assert_not_called()


if __name__ == "__main__":
    unittest.main()

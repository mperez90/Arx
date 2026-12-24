"""M5.3 · `restore_kernel_blocks` no pregunta a nft si nada pudo cambiar (0,12 % de un núcleo en u24).

Un bloqueo solo sale del kernel por una transacción de nftables, y cada una sube la generación. Con la misma generación,
los mismos bloqueos y el mismo cgroup en cada confinado, no se pregunta. Un servicio confinado que se reinicia estrena
cgroup sin tocar nftables: eso SÍ obliga a mirar (si no, saldría a la red hasta 5 min). Corre con:
python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response, selfprotect, sweepcache  # noqa: E402

NGINX = "system.slice/nginx.service"


class RestoreByGeneration(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        response._kernel_verified.update(gen=None, sig=None, at=0.0)
        self.calls, self.gen, self.ino, self.add_ok = [], [7], [100], True

        def run(argv, **kw):
            self.calls.append(" ".join(argv))

            class R:
                stdout, stderr = "", ""
                returncode = 0 if (argv[:3] != ["nft", "add", "element"] or self.add_ok) else 1
            return R()

        real_stat = os.stat

        def stat(path, *a, **k):
            if str(path).startswith("/sys/fs/cgroup/"):
                return os.stat_result((0o40755, self.ino[0], 0, 1, 0, 0, 0, 0, 0, 0))
            return real_stat(path, *a, **k)
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_nft_available", lambda: True),
                                 (response, "_nft_setup", lambda: True), (response, "_nft_setup_confine", lambda: True),
                                 (response, "_ruleset_generation", lambda: self.gen[0]),
                                 (response.subprocess, "run", run), (response.os.path, "isdir", lambda p: True),
                                 (selfprotect, "_cg_stat", lambda p, *a, **k: stat(p)),
                                 (response.os, "stat", stat), (response, "_pin_confinement", lambda *a: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        response.register_block({"detail": "nginx"}, {"tool": "confine", "units": [
            {"unit": "nginx.service", "path": NGINX, "set": "confined2"}], "scopes": []})
        response.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": "203.0.113.7"}, ttl_min=30)

    def _sweep(self):
        sweepcache.begin_sweep()
        try:
            return response.restore_kernel_blocks()
        finally:
            sweepcache.end_sweep()

    def _asked(self):
        n = len(self.calls)
        self._sweep()
        return len(self.calls) - n

    def test_same_generation_same_blocks_asks_nothing(self):
        self.assertGreater(self._asked(), 0)
        self.assertEqual(self._asked(), 0)

    def test_a_new_generation_checks_again(self):
        self._asked()
        self.gen[0] = 8  # un flush, un `delete element`, cualquier transacción
        self.assertGreater(self._asked(), 0)

    def test_a_restarted_confined_service_is_checked_at_once(self):
        self._asked()
        self.ino[0] = 101  # nginx se reinició: cgroup nuevo, nftables ni se enteró
        self.assertGreater(self._asked(), 0)

    def test_a_new_block_checks_again(self):
        self._asked()
        response.register_block({"detail": "ip2"}, {"tool": "nft_ip", "ip": "203.0.113.8"}, ttl_min=30)
        self.assertGreater(self._asked(), 0)

    def test_a_failed_put_back_is_not_taken_as_done(self):
        def missing(argv, **kw):
            self.calls.append(" ".join(argv))

            class R:
                stdout, stderr = "", ""
                returncode = 1  # ni get (no está) ni add (falla)
            return R()
        with mock.patch.object(response.subprocess, "run", missing), \
                mock.patch.object(response, "_nft_cgroup", return_value=False):
            self._asked()
            self.assertGreater(self._asked(), 0, "lo que no se pudo reponer se vuelve a intentar")

    def test_at_most_five_minutes_without_asking(self):
        with mock.patch.object(response.time, "monotonic", return_value=1000.0):
            self._asked()
        with mock.patch.object(response.time, "monotonic", return_value=1000.0 + response.STRUCTURE_EVERY_S + 1):
            self.assertGreater(self._asked(), 0)

    def test_outside_a_sweep_it_always_asks(self):
        self._asked()
        n = len(self.calls)
        response.restore_kernel_blocks()
        self.assertGreater(len(self.calls), n)


if __name__ == "__main__":
    unittest.main()

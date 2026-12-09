"""Lo que destapó el soak de 0.1.0rc4 (Ubuntu 24.04, Debian 13, Rocky 9, Hetzner): los systemd-run de mantenimiento
hablaban a systemd en nombre de arx.service (ruido en el diario a cada actualización)."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import maintenance, trust  # noqa: E402


class LauncherEnv(unittest.TestCase):
    def test_systemd_run_does_not_inherit_the_notify_socket(self):
        env = {"PATH": "/usr/bin", "NOTIFY_SOCKET": "/run/systemd/notify", "WATCHDOG_USEC": "60000000",
               "WATCHDOG_PID": "42", "LANG": "C.UTF-8"}
        launched = {}

        class Fake:
            def __init__(self, argv, cwd=None, env=None, **kw):
                launched["env"], launched["argv"] = env, argv
                self.pid, self.returncode = 1, 0

        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(maintenance, "_in_arx_service", lambda: True), \
                mock.patch.object(maintenance.shutil, "which", lambda name: "/usr/bin/systemd-run"), \
                mock.patch.object(maintenance.subprocess, "Popen", Fake):
            proc = maintenance.Popen(["dpkg-query", "-S", "/usr/bin/apt"])
            proc._lock.release() if getattr(proc, "_lock", None) and proc._lock.locked() else None
        self.assertEqual(launched["argv"][0], "/usr/bin/systemd-run")
        self.assertNotIn("NOTIFY_SOCKET", launched["env"])
        self.assertNotIn("WATCHDOG_USEC", launched["env"])
        self.assertEqual(launched["env"]["PATH"], "/usr/bin")


class TrustMemo(unittest.TestCase):
    """Tras actualizar libc6, cada servicio queda en revisión y cada barrido releía la caché de confianza por servicio
    y librería (Debian 13, 0,72 % de CPU en reposo). Lo decidido se recuerda mientras no cambie la base de paquetes ni
    el fichero de confianza."""

    def setUp(self):
        trust._memo.clear()
        self.addCleanup(trust._memo.clear)
        self.calls = 0
        self.gen = "g1"

        def cached(pkg, deep=False):
            self.calls += 1
            return {"score": 1.0, "trusted": True, "checks": []}
        for target, name, value in ((trust, "cached", cached),
                                    (trust.pkgdb, "generation", lambda: self.gen),
                                    (trust.config, "_file_sig", lambda p: ("sig",))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_decided_verdict_is_not_recomputed_every_sweep(self):
        for _ in range(5):
            self.assertEqual(trust.assess_async("nginx")["state"], "done")
        self.assertEqual(self.calls, 1)

    def test_a_new_package_version_is_judged_again(self):
        trust.assess_async("nginx")
        self.gen = "g2"                      # dpkg cambió: otra versión puede haber llegado
        trust.assess_async("nginx")
        self.assertEqual(self.calls, 2)

    def test_without_a_package_generation_nothing_is_remembered(self):
        self.gen = None
        trust.assess_async("nginx")
        trust.assess_async("nginx")
        self.assertEqual(self.calls, 2)


if __name__ == "__main__":
    unittest.main()

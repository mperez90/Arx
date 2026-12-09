"""Lo que destapó el soak de 0.1.0rc4 (Ubuntu 24.04, Debian 13, Rocky 9, Hetzner): los systemd-run de mantenimiento
hablaban a systemd en nombre de arx.service (ruido en el diario a cada actualización)."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import maintenance  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()

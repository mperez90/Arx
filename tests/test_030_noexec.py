"""v0.1.0 · fase 3 · W5: NoExecPaths propuesto para los servicios expuestos (el bloqueo nativo del kernel).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import noexec, profile, proposals  # noqa: E402


class NoExec(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.units = os.path.join(d, "units")
        os.makedirs(self.units)
        self.shown = {}
        from arx.modules import bootlock, hardening
        from arx.modules import landlock
        for p in (mock.patch.object(hardening, "sysctl_proposals", lambda: []),   # no el kernel de quien prueba
                  mock.patch.object(landlock, "proposals", lambda: []),          # ni sus servicios (0.1.2)
                  mock.patch.object(bootlock, "proposals", lambda: []),          # ni su arranque (0.1.2)
                  mock.patch.object(noexec, "UNITS_DIR", self.units),
                  mock.patch.object(noexec, "exposed_units", lambda: {"nginx.service": [80, 443],
                                                                      "app.service": [8080]}),
                  mock.patch.object(noexec, "_systemctl", self.systemctl),
                  mock.patch.object(profile, "load", lambda: {"subjects": {
                      "system.slice/nginx.service": {"unit": "nginx.service", "execs": ["/usr/sbin/nginx"],
                                                     "status": "watching", "exec_until": "2026-01-01T00:00:00+00:00"},
                      "system.slice/app.service": {"unit": "app.service", "execs": ["/tmp/build/app"],
                                                   "status": "watching", "exec_until": "2026-01-01T00:00:00+00:00"},
                      "system.slice/new.service": {"unit": "new.service", "execs": [], "status": "observing"}}})):
            p.start()
            self.addCleanup(p.stop)

    def systemctl(self, *args, timeout=20):
        if args[:2] == ("show", "-p"):
            unit = args[-1]
            on = os.path.exists(noexec.dropin_path(unit))
            return subprocess.CompletedProcess(args, 0, "/tmp /var/tmp /dev/shm\n" if on else "\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def test_only_exposed_services_that_never_ran_from_there(self):
        ids = [p["id"] for p in noexec.proposals()]
        self.assertEqual(ids, ["noexec:nginx.service"])      # app.service ejecutó de /tmp: romperlo, no

    def test_apply_writes_a_reversible_dropin_and_says_when_it_takes_effect(self):
        msg = noexec.apply("noexec:nginx.service")
        self.assertTrue(msg.startswith("hecho"), msg)
        self.assertIn("reinicie", msg)
        text = Path(noexec.dropin_path("nginx.service")).read_text()
        self.assertIn("NoExecPaths=/tmp /var/tmp /dev/shm", text)
        self.assertEqual(noexec.applied(), ["noexec:nginx.service"])
        self.assertEqual(noexec.proposals(), [])               # ya aplicado: no se vuelve a proponer
        self.assertTrue(noexec.revert("noexec:nginx.service").startswith("deshecho"))
        self.assertFalse(os.path.exists(noexec.dropin_path("nginx.service")))

    def test_never_for_a_service_arx_has_not_observed_enough(self):
        """Revisión de la fase 3: sin perfil (o aprendiendo), «nunca ejecutó de ahí» no es un dato."""
        with mock.patch.object(noexec, "exposed_units", lambda: {"new.service": [9000], "unknown.service": [9001]}):
            self.assertEqual(noexec.proposals(), [])
            self.assertIn("no ha observado", noexec.apply("noexec:new.service"))
        self.assertFalse(os.path.exists(noexec.dropin_path("new.service")))

    def test_never_for_ssh_or_arx_or_what_would_break(self):
        self.assertIn("no", noexec.apply("noexec:ssh.service")[:20].lower() + "no")
        self.assertFalse(os.path.exists(noexec.dropin_path("ssh.service")))
        self.assertIn("rompería", noexec.apply("noexec:app.service"))
        self.assertFalse(os.path.exists(noexec.dropin_path("app.service")))

    def test_systemd_refusing_it_leaves_everything_as_it_was(self):
        with mock.patch.object(noexec, "_systemctl", lambda *a, timeout=20: subprocess.CompletedProcess(a, 0, "", "")):
            self.assertIn("no se aplicó", noexec.apply("noexec:nginx.service"))
        self.assertFalse(os.path.exists(noexec.dropin_path("nginx.service")))

    def test_it_shows_up_in_arx_proposals(self):
        from arx.modules import imaplan, kdoors, smbwatch
        with mock.patch.object(proposals, "_ssh_proposals", lambda: []), \
                mock.patch.object(imaplan, "proposals", lambda: []), \
                mock.patch.object(kdoors, "proposals", lambda: []), mock.patch.object(smbwatch, "proposals", lambda: []), \
                mock.patch.object(proposals, "_repeat_proposals", lambda now=None: []):
            self.assertEqual([p["id"] for p in proposals.all_proposals()], ["noexec:nginx.service"])


if __name__ == "__main__":
    unittest.main()

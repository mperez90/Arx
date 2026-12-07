"""v0.1.0 · B82 (señuelo HTV-FS01, 2026-12-07): tras sellar, el `journalctl -f` que lanza el propio Arx salía como
«nuevo en executables» (low, T0), porque mientras se aprendía no había guardián que lo lanzara. Un ejecutable nuevo
que solo corre dentro de Arx (su pid o su cgroup) no es del sistema vigilado; uno que corre también fuera sí avisa.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import guard, response  # noqa: E402

NEW = {"kind": "executables", "sev": "low", "item": "/usr/bin/journalctl", "target": {"exe": "/usr/bin/journalctl"},
       "detail": "nuevo en executables: /usr/bin/journalctl"}


class OwnHelpers(unittest.TestCase):
    def check(self, pids, own):
        with mock.patch.object(response, "_pids_for_exe", lambda exe, births=None: pids), \
                mock.patch.object(response, "_is_own_process", lambda pid: pid in own):
            return guard._only_arx_runs_it(NEW)

    def test_a_helper_only_arx_runs_is_not_a_finding(self):
        self.assertTrue(self.check([29604], {29604}))

    def test_the_same_program_also_run_outside_arx_still_counts(self):
        self.assertFalse(self.check([29604, 5000], {29604}))

    def test_a_program_no_longer_running_is_not_hidden(self):
        self.assertFalse(self.check([], set()))

    def test_other_kinds_are_untouched(self):
        self.assertFalse(guard._only_arx_runs_it({**NEW, "kind": "listen_ports"}))


if __name__ == "__main__":
    unittest.main()

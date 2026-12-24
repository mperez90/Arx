"""v0.1.0 · B82 (servidor de pruebas, 2026-12-07): tras sellar, el `journalctl -f` que lanza el propio Arx salía como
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

    def test_the_whole_sweep_with_one_walk_of_proc(self):
        # soak de rc4: un recorrido de /proc (con el nacimiento de cada proceso) por hallazgo y barrido; ahora uno
        links = {"100": "/usr/bin/journalctl", "200": "/usr/bin/journalctl", "300": "/opt/x/agent",
                 "400": "/opt/x/agent (deleted)", "self": "/usr/bin/python3"}
        other = {**NEW, "item": "/opt/x/agent", "target": {"exe": "/opt/x/agent"}, "detail": "nuevo: /opt/x/agent"}
        port = {"kind": "listen_ports", "sev": "med", "item": "tcp 8080 all"}
        walks = []

        def listdir(path):
            walks.append(path)
            return list(links)
        with mock.patch.object(guard.os, "listdir", listdir), \
                mock.patch.object(guard.os, "readlink", lambda p: links[p.split("/")[2]]), \
                mock.patch.object(response, "_in_container", lambda pid: False), \
                mock.patch.object(response, "_is_own_process", lambda pid: pid in (100, 200)):
            kept = guard._drop_only_arx([NEW, other, port])
        self.assertEqual(kept, [other, port])          # journalctl solo lo corre Arx; el agente corre fuera
        self.assertEqual(walks, ["/proc"])


if __name__ == "__main__":
    unittest.main()


class OwnCgroupIsAnchored(unittest.TestCase):
    """Revisión de fase 1: sin anclar, `systemd-run --user --unit=arx-minero` (cualquier usuario, sin root) casaba con
    la expresión y su proceso pasaba por el propio Arx: el minero no se veía y su reverse shell quedaba protegida."""

    def own(self, cg, own_root="", arx=True, task=False, maybe=False, ask=None):
        """`arx`: lo dice su identidad (selfprotect.is_arx); `task`: systemd, de una unidad de tarea (service.runs_unit)."""
        from arx.modules import containers, selfprotect, service
        self.asked = []
        with mock.patch.object(response, "_cgroup_of", lambda pid: cg), \
                mock.patch.object(containers, "_own", [own_root]), \
                mock.patch.object(selfprotect, "is_arx", lambda pid: arx), \
                mock.patch.object(selfprotect, "maybe_arx", lambda pid: maybe), \
                mock.patch.object(service, "runs_unit", lambda pid, c: self.asked.append(c) or task):
            return (ask or response._is_own_process)(4242)

    def test_arx_units_are_arx_if_the_process_is(self):
        for cg in ("system.slice/arx.service", "system.slice/arx-learn.service",
                   "arx.slice/arx-maintenance.slice/run-r1.scope"):
            self.assertTrue(self.own(cg), cg)
            self.assertFalse(self.own(cg, arx=False), cg)          # estar en su cgroup no hace a nadie Arx
        self.assertTrue(self.own("system.slice/arx-learn.service", arx=False, task=True))
        self.assertEqual(self.asked, ["system.slice/arx-learn.service"])

    def test_a_user_unit_with_that_name_is_not(self):
        for cg in ("user.slice/user-1000.slice/user@1000.service/app.slice/arx-miner.service",
                   "user.slice/user-1000.slice/user@1000.service/arx.service",
                   "system.slice/notarx.service", "system.slice/docker-ab.scope/system.slice/arx.service"):
            self.assertFalse(self.own(cg), cg)

    def test_inside_its_own_container_its_units_are_still_its_own(self):
        own = "system.slice/docker-" + "c" * 64 + ".scope"
        self.assertTrue(self.own(own + "/system.slice/arx.service", own_root=own))
        self.assertTrue(self.own(own + "/system.slice/arx-learn.service", own_root=own, arx=False, task=True))
        self.assertEqual(self.asked, ["system.slice/arx-learn.service"])

    def test_a_service_of_arx_in_doubt_is_not_stopped_but_is_not_arx(self):
        spared = response._spared
        cg = "system.slice/arx.service"
        self.assertTrue(self.own(cg, arx=False, maybe=True, ask=spared))
        self.assertFalse(self.own(cg, arx=False, maybe=True))
        self.assertFalse(self.own(cg, arx=False, ask=spared))
        self.assertFalse(self.own("user.slice/x.scope", maybe=True, ask=spared))    # fuera de sus cgroups, ni se mira
        self.assertTrue(self.own(cg, ask=spared))

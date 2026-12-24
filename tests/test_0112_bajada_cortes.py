"""0.1.2 · una bajada con permiso cuyo gestor de paquetes muere a medias (corte 1 de c7v-d13: kill -9 de dpkg y apt tras
«Stopped arx.service»).

El gate la da por muerta cuando el gestor al que quedó atado el permiso (pid y nacimiento) ya no vive, nadie tiene la base
de dpkg o de rpm y nadie instala Arx, durante TX_DEAD_S: el permiso se da por gastado, los secretos de los códigos que
devolvió vuelven a ser suyos (el guardián los quita de secrets.json al volver), las marcas de la parada planeada fuera y
lo que paró la transacción vuelve a arrancar, dicho una vez. Si el guardián no queda en marcha (el código a medias), un
crítico con la orden exacta. Lo mismo con rpm y dnf.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import selfprotect  # noqa: E402
from test_0112_bajada_vuelta import BORN, MANAGER, _RoundTrip  # noqa: E402


class TheDatabaseOfThePackageManager(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-locks-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.lock = os.path.join(self.d, "lock-frontend")
        open(self.lock, "w").close()
        st = os.stat(self.lock)
        self.dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"

    def locks(self, text):
        path = os.path.join(self.d, "locks")
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_held_or_not(self):
        held = self.locks(f"1: POSIX  ADVISORY  WRITE 4029 {self.dev} 0 EOF\n")
        self.assertTrue(selfprotect.package_db_busy((self.lock,), held))
        other = self.locks("1: POSIX  ADVISORY  WRITE 4029 fd:00:999999 0 EOF\n2: FLOCK ADVISORY WRITE 1 08:01:12 0 EOF\n")
        self.assertFalse(selfprotect.package_db_busy((self.lock,), other))
        waiting = self.locks(f"1: POSIX  ADVISORY  WRITE 4029 fd:00:1 0 EOF\n1: -> POSIX ADVISORY WRITE 5000 {self.dev} 0 "
                             "EOF\n")
        self.assertTrue(selfprotect.package_db_busy((self.lock,), waiting))

    def test_without_its_files_nobody_has_it_and_without_proc_locks_somebody_may(self):
        self.assertFalse(selfprotect.package_db_busy((os.path.join(self.d, "no"),), self.locks("")))
        self.assertTrue(selfprotect.package_db_busy((self.lock,), os.path.join(self.d, "sin-proc-locks")))


class TheGateSeesTheTransactionDie(_RoundTrip):
    def setUp(self):
        super().setUp()
        self.run = tempfile.mkdtemp(prefix="arx-run-")
        self.addCleanup(__import__("shutil").rmtree, self.run, True)
        self.planned, self.active_mark = os.path.join(self.run, "planned-stop"), os.path.join(self.run, "upgrade")
        for path in (self.planned, self.active_mark):
            open(path, "w").close()
        self.units = {"arx.service": "inactive", "arx-dnsearly.service": "active"}
        self.started = []
        self.busy = False
        self.manager = None
        for p in (mock.patch.object(selfprotect, "PLANNED_STOP", self.planned),
                  mock.patch.object(selfprotect, "UPGRADE_ACTIVE", self.active_mark),
                  mock.patch.object(selfprotect, "package_db_busy", lambda *a, **k: self.busy),
                  mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: self.manager),
                  mock.patch.object(selfprotect, "_systemd_show",
                                    lambda unit, props: {"ActiveState": self.units.get(unit, "inactive")}),
                  mock.patch.object(selfprotect.Keeper, "_start_units",
                                    staticmethod(lambda units, mode: self.started.extend(units) or list(units)))):
            p.start()
            self.addCleanup(p.stop)

    def downgrade_used(self, totp_back=False):
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "labadmin",
                                       "until": time.time() + 600, "used_at": None, "gate": True,
                                       **({"totp_back": True, "totp_names": ["labadmin"]} if totp_back else {})}
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        by = self.k.permits["downgrade"]["used_by"]
        self.assertEqual((by["via_pid"], by["via_born"]), (MANAGER, BORN))

    def check(self, at):
        with mock.patch.object(selfprotect, "_stat", self.stat):
            self.k._package_tx_check(now=at)

    def said(self, *actions):
        return [e for e in self.k.events if e["action"] in actions]

    def test_dpkg_killed_after_stopping_the_guardian(self):
        self.downgrade_used(totp_back=True)
        self.assertTrue(self.k._totp_handed_back())
        self.check(100.0)
        self.assertIn("downgrade", self.k.permits, "con dpkg vivo, sigue")
        self.alive = False                                   # kill -9
        self.check(101.0)
        self.assertIn("downgrade", self.k.permits, "un instante no basta: apt lanza dpkg varias veces")
        self.check(101.0 + selfprotect.TX_DEAD_S)
        self.assertNotIn("downgrade", self.k.permits, "el permiso, gastado")
        self.assertFalse(self.k._totp_handed_back(), "los secretos vuelven a ser del gate: el guardián los quita")
        self.assertFalse(os.path.exists(self.planned) or os.path.exists(self.active_mark))
        self.assertEqual(self.started, ["arx.service"], "lo que estaba parado, y solo eso")
        self.assertEqual(len(self.said("self_package_tx_dead")), 1)
        self.check(300.0)
        self.assertEqual(len(self.said("self_package_tx_dead")), 1, "dicho una vez")

    def test_the_guardian_that_does_not_start_is_said_in_critical_with_the_command(self):
        self.downgrade_used()
        self.alive = False
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S)
        self.units["arx.service"] = "failed"                 # el código del disco, a medias
        with mock.patch.object(selfprotect, "repair_command", lambda version=None: "ORDEN"):
            self.check(10.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_CHECK_S + 1)
            self.check(10.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_CHECK_S + 50)
        broken = self.said("self_package_tx_broken")
        self.assertEqual([(e["state"], e["cmd"]) for e in broken], [("failed", "ORDEN")])
        found = selfprotect.gate_event_findings(broken) if hasattr(selfprotect, "gate_event_findings") else None
        if found is not None:
            self.assertEqual(found[0]["sev"], "crit")

    def test_the_guardian_back_says_nothing_more(self):
        self.downgrade_used()
        self.alive = False
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S)
        self.units["arx.service"] = "active"
        self.check(10.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_CHECK_S + 1)
        self.assertEqual(self.said("self_package_tx_broken"), [])

    def test_not_while_another_one_holds_the_database_or_installs_arx(self):
        self.downgrade_used()
        self.alive = False
        for busy, manager in ((True, None), (False, 4321)):
            self.busy, self.manager = busy, manager
            self.check(10.0)
            self.check(10.0 + selfprotect.TX_DEAD_S * 3)
            self.assertIn("downgrade", self.k.permits, (busy, manager))
        self.assertEqual(self.started, [])

    def test_with_rpm_too(self):
        """dnf muerto a mitad: el permiso atado a dnf (su pid y nacimiento), lo mismo; la orden, la de dnf."""
        self.downgrade_used()
        self.k.permits["downgrade"]["used_by"]["via"] = "/usr/bin/dnf"
        self.alive = False
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S)
        self.assertNotIn("downgrade", self.k.permits)
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: False):
            cmd = selfprotect.repair_command("0.1.2rc8")
        self.assertEqual(cmd, "sudo arx authorize-upgrade --to 0.1.2rc8 && sudo dnf reinstall -y arx-0.1.2~rc8")

    def test_the_deb_command_uses_the_package_in_apts_cache(self):
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: path == "/var/lib/dpkg/status"), \
                mock.patch("glob.glob", lambda pat: ["/var/cache/apt/archives/arx_0.1.2~rc8_all.deb"]):
            self.assertEqual(selfprotect.repair_command("0.1.2rc8"),
                             "sudo arx authorize-upgrade --to 0.1.2rc8 && sudo dpkg -i "
                             "/var/cache/apt/archives/arx_0.1.2~rc8_all.deb")
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: path == "/var/lib/dpkg/status"), \
                mock.patch("glob.glob", lambda pat: []):
            self.assertIn("apt-get download arx=0.1.2~rc8 && sudo dpkg -i arx_0.1.2~rc8_*.deb",
                          selfprotect.repair_command("0.1.2rc8"))

    def test_the_planned_stop_left_by_a_transaction_that_ended_well_goes(self):
        self.start()
        self.units["arx.service"] = "active"
        self.manager = 4321                                   # aún instalando: se queda
        self.check(5.0)
        self.assertTrue(os.path.exists(self.planned))
        self.manager = None
        self.check(6.0)
        self.assertFalse(os.path.exists(self.planned))


if __name__ == "__main__":
    unittest.main()

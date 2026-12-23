"""Pista Q · M3 parte 3 — adopción durante la maduración: SOLO lo verificado (reescrita tras los 4 HZ de arx-98).

La puerta exige que la UNIDAD que lo arranca sea de un paquete (installed_only + intacto + confianza TERMINADA y
buena, NO transitoria, NO dejada a mano); mientras la confianza esté pendiente se RETIENE el hallazgo. El reloj
de pared no reabre la ventana. Spec §3; HZ#M3-1..4.
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
import unittest.mock as mock
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard  # noqa: E402

NOW = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)


def _state_dir(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
    os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
    os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
    import importlib
    from arx import config
    importlib.reload(config)


def _sealed_base(days_ago=1, immature=False, mature_log=True):
    sealed_at = (NOW - timedelta(days=days_ago)).isoformat(timespec="seconds")
    log = [{"at": (NOW - timedelta(days=days_ago) - timedelta(hours=29 - h)).isoformat(), "new": 0}
           for h in range(30)]
    return {"meta": {"sealed": True, "sealed_at": sealed_at, "sealed_immature": immature,
                     "sample_log": log if mature_log else []},
            "sets": {"services": {}, "executables": {}}}


class MaturationDecision(unittest.TestCase):
    """La decisión ok/pending/no con la unidad y el binario inyectados (deterministas)."""

    def setUp(self):
        _state_dir(self)

    def _d(self, finding, base=None, unit_ok=lambda u: "ok", strict=lambda p: "ok",
           starting_unit=lambda e: "pkg.service", now=NOW):
        return guard.maturation_decision(finding, base or _sealed_base(), strict=strict, unit_ok=unit_ok,
                                         starting_unit=starting_unit, now=now)

    # ── servicios (HZ#M3-1) ──
    def test_service_from_a_package_unit_is_adopted(self):
        self.assertEqual(self._d({"kind": "services", "set": "services", "item": "polkit.service"},
                                 unit_ok=lambda u: "ok"), "ok")

    def test_service_with_a_transient_or_nonpackage_unit_is_not_adopted(self):
        f = {"kind": "services", "set": "services", "item": "run-r123.service"}
        self.assertEqual(self._d(f, unit_ok=lambda u: "no"), "no")

    # ── ejecutables (HZ#M3-2) ──
    def test_executable_under_a_package_unit_with_package_binary_is_adopted(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/lib/pk/packagekitd"}
        self.assertEqual(self._d(f, unit_ok=lambda u: "ok", strict=lambda p: "ok"), "ok")

    def test_executable_under_a_transient_unit_is_not_adopted(self):
        # «apt install socat; systemd-run socat …»: binario de paquete, pero unidad transitoria
        f = {"kind": "executables", "set": "executables", "item": "/usr/bin/socat"}
        self.assertEqual(self._d(f, unit_ok=lambda u: "no", starting_unit=lambda e: "run-r9.service"), "no")

    def test_executable_not_started_by_any_system_unit_is_not_adopted(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/bin/python3"}
        self.assertEqual(self._d(f, starting_unit=lambda e: None), "no")

    def test_executable_whose_binary_is_not_from_a_package_is_not_adopted(self):
        f = {"kind": "executables", "set": "executables", "item": "/opt/x/bin"}
        self.assertEqual(self._d(f, unit_ok=lambda u: "ok", strict=lambda p: "no"), "no")

    # ── confianza pendiente (HZ#M3-3): se retiene ──
    def test_pending_trust_on_the_unit_is_retained_not_adopted(self):
        f = {"kind": "services", "set": "services", "item": "x.service"}
        self.assertEqual(self._d(f, unit_ok=lambda u: "pending"), "pending")

    def test_pending_trust_on_the_binary_is_retained(self):
        f = {"kind": "executables", "set": "executables", "item": "/usr/bin/x"}
        self.assertEqual(self._d(f, unit_ok=lambda u: "ok", strict=lambda p: "pending"), "pending")

    # ── nunca ──
    def test_temp_paths_integrity_sessions_are_never_adopted(self):
        for p in ("/tmp/x", "/dev/shm/y", "/var/tmp/z", "/run/user/1000/a"):
            self.assertEqual(self._d({"kind": "executables", "set": "executables", "item": p}), "no", p)
        for kind in ("integrity", "login_users", "listen_ports", "unexpected_exec"):
            self.assertEqual(self._d({"kind": kind, "item": "/usr/bin/x"}), "no", kind)

    def test_outside_the_period_nothing_is_adopted(self):
        self.assertEqual(self._d({"kind": "services", "item": "polkit.service"},
                                 base=_sealed_base(days_ago=8)), "no")


class StrictVerificationClosesHZ3(unittest.TestCase):
    """_pkg_file_strict: installed_only + intacto + confianza terminada; .deb local = no; pendiente = pending."""

    def setUp(self):
        _state_dir(self)

    def test_local_deb_named_as_repo_is_not_ok(self):
        with mock.patch("arx.modules.provenance.package_of", return_value="nginx"), \
             mock.patch("arx.modules.provenance.intact", return_value=True), \
             mock.patch("arx.modules.provenance.signed_origin",
                        side_effect=lambda pkg, installed_only=False: (not installed_only, "x")):
            self.assertEqual(guard._pkg_file_strict("/usr/sbin/nginx"), "no")  # installed_only=True → no firmado

    def test_signed_intact_but_pending_trust_is_pending(self):
        with mock.patch("arx.modules.provenance.package_of", return_value="nginx"), \
             mock.patch("arx.modules.provenance.intact", return_value=True), \
             mock.patch("arx.modules.provenance.signed_origin", return_value=(True, "repo")), \
             mock.patch("arx.modules.trust.assess_async", return_value={"state": "pending"}):
            self.assertEqual(guard._pkg_file_strict("/usr/sbin/nginx"), "pending")

    def test_signed_intact_and_trusted_is_ok(self):
        with mock.patch("arx.modules.provenance.package_of", return_value="nginx"), \
             mock.patch("arx.modules.provenance.intact", return_value=True), \
             mock.patch("arx.modules.provenance.signed_origin", return_value=(True, "repo")), \
             mock.patch("arx.modules.trust.assess_async", return_value={"state": "done", "trusted": True}):
            self.assertEqual(guard._pkg_file_strict("/usr/sbin/nginx"), "ok")

    def test_not_a_package_is_no(self):
        with mock.patch("arx.modules.provenance.package_of", return_value=None):
            self.assertEqual(guard._pkg_file_strict("/opt/x"), "no")


class UnitOkRejectsTransientAndNonPackage(unittest.TestCase):

    def setUp(self):
        _state_dir(self)

    def test_transient_unit_name_is_no(self):
        self.assertEqual(guard._unit_ok("run-r123.service"), "no")
        self.assertEqual(guard._unit_ok("foo.scope"), "no")

    def test_fragmentpath_under_run_is_no(self):
        with mock.patch.object(guard, "_unit_files", return_value=("/run/systemd/transient/x.service", [])):
            self.assertEqual(guard._unit_ok("x.service"), "no")

    def test_all_files_must_be_ok(self):
        with mock.patch.object(guard, "_unit_files",
                               return_value=("/lib/systemd/system/x.service", ["/etc/systemd/system/x.service.d/e.conf"])), \
             mock.patch.object(guard, "_pkg_file_strict", side_effect=["ok", "no"]):  # el drop-in no es de paquete
            self.assertEqual(guard._unit_ok("x.service"), "no")


class UnitExecAndTemplateChecks(unittest.TestCase):
    """HZ#M3-6 (Exec* de paquete) y HZ#M3-7 (nunca plantillas @)."""

    def setUp(self):
        _state_dir(self)

    def test_a_template_instance_is_never_ok(self):
        self.assertEqual(guard._unit_ok("openvpn@client.service"), "no")
        self.assertEqual(guard._unit_ok("getty@tty1.service"), "no")

    def test_a_unit_running_a_nonpackage_script_is_no(self):
        # rc-local.service: fichero de systemd (ok) pero ExecStart=/etc/rc.local (no de paquete)
        with mock.patch.object(guard, "_unit_files", return_value=("/lib/systemd/system/rc-local.service", [])), \
             mock.patch.object(guard, "_exec_entries", return_value=[("/etc/rc.local", ["/etc/rc.local", "start"])]), \
             mock.patch.object(guard, "_unit_env_files", return_value=[]), \
             mock.patch.object(guard, "_pkg_file_strict",
                               side_effect=lambda p: "ok" if p.startswith("/lib/systemd") else "no"):
            self.assertEqual(guard._unit_ok("rc-local.service"), "no")

    def test_a_unit_with_all_package_execs_is_ok(self):
        with mock.patch.object(guard, "_unit_files", return_value=("/lib/systemd/system/pk.service", [])), \
             mock.patch.object(guard, "_exec_entries",
                               return_value=[("/usr/lib/pk/packagekitd", ["/usr/lib/pk/packagekitd"])]), \
             mock.patch.object(guard, "_unit_env_files", return_value=[]), \
             mock.patch.object(guard, "_pkg_file_strict", return_value="ok"):
            self.assertEqual(guard._unit_ok("pk.service"), "ok")

    def test_a_unit_without_known_execs_is_not_adopted(self):
        with mock.patch.object(guard, "_unit_files", return_value=("/lib/systemd/system/x.service", [])), \
             mock.patch.object(guard, "_exec_entries", return_value=[]), \
             mock.patch.object(guard, "_unit_env_files", return_value=[]), \
             mock.patch.object(guard, "_pkg_file_strict", return_value="ok"):
            self.assertEqual(guard._unit_ok("x.service"), "no")


class InterpreterScriptsAndEnvFiles(unittest.TestCase):
    """HZ#M3-8 (el script de un intérprete) y HZ#M3-9 (EnvironmentFiles) también se verifican."""

    def setUp(self):
        _state_dir(self)

    def test_an_interpreter_running_a_nonpackage_script_is_no(self):
        # ExecStart=/usr/bin/python3 /opt/evil.py: python3 es de paquete, pero el script no
        with mock.patch.object(guard, "_unit_files", return_value=("/lib/systemd/system/x.service", [])), \
             mock.patch.object(guard, "_exec_entries",
                               return_value=[("/usr/bin/python3", ["/usr/bin/python3", "/opt/evil.py"])]), \
             mock.patch.object(guard, "_unit_env_files", return_value=[]), \
             mock.patch.object(guard, "_pkg_file_strict",
                               side_effect=lambda p: "no" if p == "/opt/evil.py" else "ok"):
            self.assertEqual(guard._unit_ok("x.service"), "no")

    def test_an_interpreter_with_a_package_script_is_ok(self):
        with mock.patch.object(guard, "_unit_files", return_value=("/lib/systemd/system/x.service", [])), \
             mock.patch.object(guard, "_exec_entries",
                               return_value=[("/usr/bin/python3", ["/usr/bin/python3", "/usr/share/app/run.py"])]), \
             mock.patch.object(guard, "_unit_env_files", return_value=[]), \
             mock.patch.object(guard, "_pkg_file_strict", return_value="ok"):
            self.assertEqual(guard._unit_ok("x.service"), "ok")

    def test_a_nonpackage_environmentfile_blocks_adoption(self):
        with mock.patch.object(guard, "_unit_files", return_value=("/lib/systemd/system/x.service", [])), \
             mock.patch.object(guard, "_exec_entries", return_value=[("/usr/sbin/x", ["/usr/sbin/x"])]), \
             mock.patch.object(guard, "_unit_env_files", return_value=["/etc/default/attacker"]), \
             mock.patch.object(guard, "_pkg_file_strict",
                               side_effect=lambda p: "no" if "default" in p else "ok"):
            self.assertEqual(guard._unit_ok("x.service"), "no")

    def test_interp_scripts_extracts_only_absolute_file_args(self):
        self.assertEqual(guard._interp_scripts("/usr/bin/python3",
                                               ["/usr/bin/python3", "-u", "/opt/a.py", "--flag"]), ["/opt/a.py"])
        self.assertEqual(guard._interp_scripts("/usr/sbin/nginx", ["/usr/sbin/nginx", "/x"]), [])  # no es intérprete


class StartingUnitRequiresTheUnitsOwnBinary(unittest.TestCase):
    """HZ#M3-5: el exe debe ser el binario de ExecStart/MainPID de la unidad, no un descendiente."""

    def setUp(self):
        _state_dir(self)

    def _with_proc(self, exe, unit, mainpid_exe, exec_bins):
        return [
            mock.patch.object(guard.os, "listdir", return_value=["100", "notapid"]),
            mock.patch.object(guard.os, "readlink", return_value=exe),
            mock.patch.object(guard.sensors, "_unit_of_pid", return_value=unit),
            mock.patch.object(guard, "_mainpid_exe", return_value=mainpid_exe),
            mock.patch.object(guard, "_unit_exec_bins", return_value=exec_bins),
        ]

    def test_a_descendant_of_a_package_unit_is_not_its_binary(self):
        # socat corre bajo cron.service (de paquete) pero no es su binario → None
        patches = self._with_proc("/usr/bin/socat", "cron.service", "/usr/sbin/cron", ["/usr/sbin/cron"])
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertIsNone(guard._starting_unit("/usr/bin/socat"))

    def test_the_units_main_binary_is_accepted(self):
        patches = self._with_proc("/usr/lib/pk/packagekitd", "packagekit.service",
                                  "/usr/lib/pk/packagekitd", ["/usr/lib/pk/packagekitd"])
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertEqual(guard._starting_unit("/usr/lib/pk/packagekitd"), "packagekit.service")

    def test_a_login_session_process_has_no_unit(self):
        patches = self._with_proc("/usr/bin/bash", None, None, [])
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertIsNone(guard._starting_unit("/usr/bin/bash"))


class MonotonicWindow(unittest.TestCase):
    """HZ#M3-4: retrasar el reloj no reabre ni alarga la ventana."""

    def setUp(self):
        _state_dir(self)

    def test_rewinding_the_clock_does_not_reopen_the_window(self):
        base = _sealed_base(days_ago=1)
        # primero el reloj avanza más allá de los 7 días: la ventana se cierra para siempre
        self.assertFalse(baseline.in_maturation(base, now=NOW + timedelta(days=10)))
        # ahora el atacante retrasa el reloj a dentro de la ventana: no debe reabrirse
        self.assertFalse(baseline.in_maturation(base, now=NOW + timedelta(hours=1)))

    def test_within_window_is_true(self):
        self.assertTrue(baseline.in_maturation(_sealed_base(days_ago=3), now=NOW))


class MaturationPeriod(unittest.TestCase):

    def setUp(self):
        _state_dir(self)

    def test_sealed_immature_stays_until_mature_within_7_days(self):
        self.assertTrue(baseline.in_maturation(_sealed_base(days_ago=2, immature=True, mature_log=False), now=NOW))
        self.assertFalse(baseline.in_maturation(_sealed_base(days_ago=2, immature=True, mature_log=True), now=NOW))

    def test_unsealed_is_not_in_maturation(self):
        self.assertFalse(baseline.in_maturation({"meta": {"sealed": False}}, now=NOW))


class SweepStep(unittest.TestCase):

    def setUp(self):
        _state_dir(self)

    def test_ok_adopted_pending_retained_no_kept(self):
        base = _sealed_base()
        a = {"kind": "executables", "set": "executables", "item": "/usr/lib/ok", "sev": "low"}
        b = {"kind": "executables", "set": "executables", "item": "/usr/lib/pend", "sev": "low"}
        c = {"kind": "login_users", "set": "login_users", "item": "root@1.2.3.4", "sev": "high"}
        dec = {id(a): "ok", id(b): "pending", id(c): "no"}
        with mock.patch.object(guard, "maturation_decision", side_effect=lambda f, bse, **k: dec[id(f)]), \
             mock.patch.object(guard.baseline, "accept", return_value=True):
            kept = guard._maturation_step([a, b, c], base)
        self.assertNotIn(a, kept)              # adoptado
        self.assertIn(b, kept)                 # retenido
        self.assertTrue(b.get("postponed"))    # marcado para volver
        self.assertIn(c, kept)                 # alerta


if __name__ == "__main__":
    unittest.main()

"""`arx service install` antes de sellar no deja un bucle de reinicios: el servicio queda pendiente y lo arranca
el sellado (a mano o el de `arx learn --auto`). El aviso final de --auto solo dice «ya vigila» si es verdad."""
import os

os.environ["ARX_LANG"] = "es"

import importlib  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))


class _StateDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        d = self._tmp.name
        self._env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"),
                                                 "ARX_CONFIG_DIR": os.path.join(d, "c")})
        self._env.start()
        self.addCleanup(self._env.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        from arx import config
        importlib.reload(config)
        from arx.modules import service
        self.service = service
        # R3 (rev-sudopath4): install mira quién puede escribir el intérprete y el paquete; el árbol de las pruebas no es de root
        p = mock.patch.object(service, "install_writers", return_value=[])
        p.start()
        self.addCleanup(p.stop)
        from arx.modules import dnsearly, gate, tpmlock
        for mod in (dnsearly, gate, tpmlock):     # ni las del host que corre las pruebas
            p = mock.patch.object(mod, "UNIT_PATH", str(Path(d) / mod.__name__))
            p.start()
            self.addCleanup(p.stop)
        self.units = {n: str(Path(d) / n) for n in ("UNIT_PATH", "EARLY_UNIT_PATH", "DOWN_UNIT_PATH",
                                                     "REVIVE_UNIT_PATH", "REVIVE_TIMER_PATH", "SCRUB_UNIT_PATH",
                                                     "TXWATCH_UNIT_PATH", "TXWATCH_TIMER_PATH",
                                                     "MAINTENANCE_SLICE_PATH", "SLICE_PATH")}

    def _systemd(self, rc_for=None):
        calls = []

        def run(cmd, check=False, **kw):
            calls.append(cmd)
            rc = (rc_for or {}).get(tuple(cmd), 0)
            if cmd[:2] == ["systemctl", "is-active"] and tuple(cmd) not in (rc_for or {}):
                rc = 3
            return subprocess.CompletedProcess(cmd, rc, stdout="inactive\n" if rc else "active\n")
        return calls, run

    def _install(self, sealed: bool, active: bool = False):
        calls, run = self._systemd({("systemctl", "is-active", "--quiet", "arx"): 0} if active else None)
        s = self.service
        with mock.patch.multiple(s, **self.units), \
                mock.patch.object(s, "_prereqs_ok", return_value=sealed), \
                mock.patch.object(s, "_systemd_available", return_value=True), \
                mock.patch.object(s, "_is_root", return_value=True), \
                mock.patch.object(s, "_seal_units"), \
                mock.patch.object(s.subprocess, "run", side_effect=run), \
                mock.patch("builtins.print") as out:
            rc = s.install("/usr/bin/arx", enforce=False)
        return rc, calls, " ".join(str(c.args[0]) for c in out.call_args_list if c.args)


class InstallBeforeSeal(_StateDir):

    def test_unsealed_install_does_not_start_or_enable_the_guard(self):
        rc, calls, out = self._install(sealed=False)
        self.assertEqual(rc, 0)
        self.assertNotIn(["systemctl", "enable", "--now", "arx"], calls)
        self.assertNotIn(["systemctl", "start", "arx"], calls)
        self.assertTrue(self.service.start_pending())
        self.assertIn("Arranca solo cuando se selle", out)
        # la unit está escrita y el resto de piezas, habilitadas: solo falta arrancar
        self.assertTrue(Path(self.units["UNIT_PATH"]).exists())
        self.assertIn(["systemctl", "enable", "--now", "arx-revive.timer"], calls)

    def test_the_pending_mark_is_there_before_the_timers(self):
        # arx-revive puede correr en cuanto se habilita su temporizador, y mira la marca
        seen, (calls, run) = [], self._systemd()

        def look(cmd, *a, **kw):
            if cmd[:3] == ["systemctl", "enable", "--now"]:
                seen.append((cmd[3], self.service.start_pending()))
            return run(cmd, *a, **kw)
        with mock.patch.object(self, "_systemd", return_value=(calls, look)):
            self._install(sealed=False)
        self.assertIn(("arx-revive.timer", True), seen)
        self.assertEqual([u for u, marked in seen if not marked], [])

    def test_sealed_install_starts_now_and_clears_a_stale_pending_mark(self):
        self._install(sealed=False)
        self.assertTrue(self.service.start_pending())
        rc, calls, _ = self._install(sealed=True)
        self.assertEqual(rc, 0)
        self.assertIn(["systemctl", "enable", "--now", "arx"], calls)
        self.assertFalse(self.service.start_pending())


class StartIfPending(_StateDir):

    def _start(self, rc=0, pending=True, sealed=True, unit=True):
        s = self.service
        if pending:
            from arx import config
            config.write_json(s._pending_path(), {"at": "x"})
        if unit:
            Path(self.units["UNIT_PATH"]).write_text("[Unit]\n")
        calls, run = self._systemd({("systemctl", "enable", "--now", "arx"): rc})
        with mock.patch.multiple(s, **self.units), \
                mock.patch.object(s, "_prereqs_ok", return_value=sealed), \
                mock.patch.object(s, "_systemd_available", return_value=True), \
                mock.patch.object(s, "_is_root", return_value=True), \
                mock.patch.object(s.subprocess, "run", side_effect=run):
            return s.start_if_pending(), calls

    def test_nothing_pending_touches_nothing(self):
        got, calls = self._start(pending=False)
        self.assertEqual((got, calls), ("none", []))

    def test_pending_service_starts_after_the_seal(self):
        got, calls = self._start()
        self.assertEqual(got, "started")
        self.assertEqual(calls, [["systemctl", "enable", "--now", "arx"]])
        self.assertFalse(self.service.start_pending())

    def test_a_failed_start_keeps_it_pending(self):
        got, _ = self._start(rc=1)
        self.assertEqual(got, "failed")
        self.assertTrue(self.service.start_pending())

    def test_still_unsealed_stays_pending_without_starting(self):
        got, calls = self._start(sealed=False)
        self.assertEqual((got, calls), ("none", []))
        self.assertTrue(self.service.start_pending())

    def test_removed_unit_is_not_started(self):
        got, calls = self._start(unit=False)
        self.assertEqual((got, calls), ("none", []))


class ReviveBeforeSetup(_StateDir):
    """arx-revive con el servicio instalado y sin configurar: el guardián espera al sellado; lo demás se devuelve."""

    def setUp(self):
        super().setUp()
        from arx.modules import dnsearly, selfprotect
        self.dns, self.marks, self.window = dnsearly.UNIT, False, False
        for obj, name, fn in ((dnsearly, "present", lambda: True),
                              (self.service, "dead_package_marks", lambda: self.marks),
                              (selfprotect, "window_stop_due", lambda mark=None: self.window)):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def _due(self, failed=(), dns_up=True, pending=True, configured=False):
        from arx import config
        if pending:
            config.write_json(self.service._pending_path(), {"at": "x", "enforce": False})
        started = []

        def run(argv):
            verb, units = argv[1], [a for a in argv[2:] if not a.startswith("-")]
            if verb == "is-failed":
                return 0 if set(units) & set(failed) else 1
            if verb == "is-active":
                return 0 if dns_up else 3
            if verb == "start":
                started.extend(units)
            return 0
        with mock.patch.object(self.service, "_prereqs_ok", return_value=configured):
            return self.service.revive_due(run=run), started

    def test_nothing_down_starts_nothing(self):
        self.assertEqual(self._due(), (1, []))

    def test_the_dns_watch_comes_back_without_the_guard(self):
        self.assertEqual(self._due(dns_up=False), (1, [self.dns]))

    def test_the_gate_comes_back_without_the_guard(self):
        self.assertEqual(self._due(failed=("arx-gate.service",)), (1, ["arx-gate.service"]))
        self.marks = True
        self.assertEqual(self._due(), (1, ["arx-gate.service"]))
        self.marks, self.window = False, True
        self.assertEqual(self._due(), (1, ["arx-gate.service"]))

    def test_a_guard_that_failed_for_want_of_setup_is_not_started_again(self):
        self.assertEqual(self._due(failed=("arx.service",)), (1, []))

    def test_configured_or_not_pending_it_is_revived_as_always(self):
        self.assertEqual(self._due(failed=("arx.service",), configured=True), (0, []))
        self.service._pending_path().unlink()
        self.assertEqual(self._due(failed=("arx.service",), pending=False), (0, []))
        self.assertEqual(self._due(dns_up=False, pending=False), (0, []))
        self.assertEqual(self._due(pending=False), (1, []))

    def test_a_systemctl_that_does_not_answer_is_tried_again_later(self):
        from arx import config
        config.write_json(self.service._pending_path(), {"at": "x", "enforce": False})

        def run(argv):
            raise subprocess.TimeoutExpired(argv, 10)
        with mock.patch.object(self.service, "_prereqs_ok", return_value=False):
            self.assertEqual(self.service.revive_due(run=run), 1)


class AutoLearnNotice(_StateDir):

    def _tick(self, guarding: bool):
        from arx.modules import baseline
        importlib.reload(baseline)
        s = self.service
        with mock.patch.object(baseline, "auto_state", return_value={"started_at": "x", "days": 3}), \
                mock.patch.object(baseline, "run"), \
                mock.patch.object(baseline, "load", return_value={"meta": {}}), \
                mock.patch.object(baseline, "auto_due_to_seal", return_value=True), \
                mock.patch.object(s, "remove_auto_timer"), \
                mock.patch.object(s, "guarding", return_value=guarding), \
                mock.patch("arx.config.load_config", return_value={"x": 1}), \
                mock.patch("arx.notify.channels", return_value=["telegram"]), \
                mock.patch("arx.notify.send") as send, \
                mock.patch("builtins.print"):
            baseline.auto_tick()
        return send.call_args.args[0]

    def test_says_it_guards_only_when_the_service_runs(self):
        self.assertIn("Ya vigila", self._tick(guarding=True))

    def test_otherwise_says_how_to_start_guarding(self):
        msg = self._tick(guarding=False)
        self.assertNotIn("Ya vigila", msg)
        self.assertIn("sudo arx service install", msg)


class LearnCancel(unittest.TestCase):
    """`arx learn --cancel` sin --auto cancelaba nada y tomaba una muestra: ahora cancela siempre."""

    def _cli(self, *argv):
        from arx import cli
        from arx.modules import baseline
        with mock.patch.object(baseline, "auto_cancel", return_value=0) as cancel, \
                mock.patch.object(baseline, "auto_start", return_value=0) as start, \
                mock.patch.object(baseline, "run", return_value=0) as run:
            args = cli.build_parser().parse_args(["learn", *argv])
            cli.cmd_learn(args)
        return cancel, start, run

    def test_cancel_alone_cancels_and_never_samples(self):
        cancel, start, run = self._cli("--cancel")
        cancel.assert_called_once()
        start.assert_not_called()
        run.assert_not_called()

    def test_auto_cancel_still_cancels(self):
        cancel, start, run = self._cli("--auto", "--cancel")
        cancel.assert_called_once()
        start.assert_not_called()


def _host_run(argv, *a, **k):
    """Un host con el reloj en hora y sin la tabla de Arx (en un runner con systemd, timedatectl también se consulta:
    con la salida de nft, el reloj salía «no sincronizado» y su arreglo tapaba el que se comprueba)."""
    if argv and argv[0] == "timedatectl":
        return 0, "yes\n"
    return 0, "table inet filter\n"


class DoctorPending(_StateDir):

    def test_waiting_for_the_seal_is_a_warning_with_the_right_fix(self):
        from arx.modules import doctor
        s = self.service
        from arx import config
        config.write_json(s._pending_path(), {"at": "x"})
        with mock.patch.object(doctor, "_systemd", return_value=True), \
                mock.patch.object(doctor, "_show", return_value={"ActiveState": "inactive", "SubState": "dead",
                                                                 "NRestarts": "0"}):
            got = doctor.check_service({"now": None})
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("learn --seal", got["fix"])
        self.assertNotIn("systemctl start arx", got["fix"])

    def test_watch_checks_do_not_suggest_starting_a_pending_service(self):
        from arx.modules import doctor, guard
        from arx import config
        config.write_json(self.service._pending_path(), {"at": "x"})
        with mock.patch.object(guard, "watch_status", return_value={}):
            for check in (doctor.check_exec_watch, doctor.check_file_watch):
                got = check({"now": None})
                self.assertIn("learn --seal", got["fix"])
                self.assertNotIn("systemctl start arx", got["fix"])

    def test_unsealed_host_does_not_count_the_missing_nft_table(self):
        from arx.modules import doctor
        with mock.patch.object(doctor, "_baseline_sealed", return_value=False), \
                mock.patch.object(doctor, "_run", _host_run):
            got = doctor.check_host({"now": None, "cfg": {}})
        self.assertNotIn("systemctl restart arx", got["fix"])
        self.assertIn("al sellar", got["detail"])

    def test_sealed_host_without_the_nft_table_is_still_flagged(self):
        from arx.modules import doctor
        with mock.patch.object(doctor, "_baseline_sealed", return_value=True), \
                mock.patch.object(doctor, "_run", _host_run):
            got = doctor.check_host({"now": None, "cfg": {}})
        self.assertIn("systemctl restart arx", got["fix"])

    def test_inactive_without_pending_is_still_a_failure(self):
        from arx.modules import doctor
        with mock.patch.object(doctor, "_systemd", return_value=True), \
                mock.patch.object(doctor, "_show", return_value={"ActiveState": "inactive", "SubState": "dead",
                                                                 "NRestarts": "0"}):
            got = doctor.check_service({"now": None})
        self.assertEqual(got["status"], doctor.FAIL)


if __name__ == "__main__":
    unittest.main()

"""Pista Q · M3 parte 2 — arx learn --auto: aprende solo y sella al madurar. Spec §2."""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
import unittest.mock as mock
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

NOW = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)


def _mature_base():
    log = [{"at": (NOW - timedelta(hours=29 - h)).isoformat(), "new": 0} for h in range(30)]
    return {"meta": {"sample_log": log, "samples": 30}, "sets": {}}


class AutoSealDecision(unittest.TestCase):

    def setUp(self):
        from arx.modules import baseline
        self.b = baseline

    def test_mature_and_enough_days_seals(self):
        state = {"started_at": (NOW - timedelta(days=3)).isoformat(), "days": 3}
        self.assertTrue(self.b.auto_due_to_seal(_mature_base(), state, now=NOW))

    def test_mature_but_too_soon_does_not_seal(self):
        state = {"started_at": (NOW - timedelta(days=1)).isoformat(), "days": 3}
        self.assertFalse(self.b.auto_due_to_seal(_mature_base(), state, now=NOW))

    def test_enough_days_but_immature_does_not_seal(self):
        state = {"started_at": (NOW - timedelta(days=5)).isoformat(), "days": 3}
        immature = {"meta": {"sample_log": [{"at": NOW.isoformat(), "new": 2}], "samples": 1}, "sets": {}}
        self.assertFalse(self.b.auto_due_to_seal(immature, state, now=NOW))


class AutoTickFlow(unittest.TestCase):

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        import importlib
        from arx import config
        importlib.reload(config)
        from arx.modules import baseline
        importlib.reload(baseline)
        self.b = baseline

    def test_tick_without_state_does_nothing(self):
        with mock.patch.object(self.b, "run") as run:
            self.assertEqual(self.b.auto_tick(), 0)
            run.assert_not_called()

    def test_tick_not_due_samples_but_does_not_seal(self):
        # auto_tick usa el reloj real: el started_at va relativo a ahora
        real = datetime.now(timezone.utc)
        self.b.config.write_json(self.b._auto_path(),
                                 {"started_at": (real - timedelta(days=1)).isoformat(), "days": 3})
        with mock.patch.object(self.b, "run") as run, \
             mock.patch.object(self.b, "load", return_value=_mature_base()), \
             mock.patch("arx.modules.service.remove_auto_timer") as rm:
            self.b.auto_tick()
            run.assert_called_once_with(samples=1)  # muestra, pero NO sella
            rm.assert_not_called()
        self.assertTrue(self.b.auto_state())  # sigue activo

    def test_tick_due_seals_removes_and_clears(self):
        real = datetime.now(timezone.utc)
        self.b.config.write_json(self.b._auto_path(),
                                 {"started_at": (real - timedelta(days=4)).isoformat(), "days": 3})
        calls = []
        with mock.patch.object(self.b, "run", side_effect=lambda **k: calls.append(k)), \
             mock.patch.object(self.b, "load", return_value=_mature_base()), \
             mock.patch("arx.modules.service.remove_auto_timer") as rm, \
             mock.patch("arx.notify.channels", return_value=[]):
            self.b.auto_tick()
        self.assertIn({"samples": 1}, calls)      # tomó una muestra
        self.assertIn({"seal": True}, calls)      # y selló
        rm.assert_called_once()                   # retiró el temporizador
        self.assertEqual(self.b.auto_state(), {})  # limpió el estado

    def test_over_a_sealed_baseline_the_timer_retires_and_no_sample_is_taken(self):
        base = _mature_base()
        base["meta"]["sealed"] = True
        for gate in False, True:
            for what in self.b.auto_already_sealed, *(() if gate else (self.b.auto_tick,)):
                with self.subTest(gate=gate, what=what.__name__):
                    self.b.config.write_json(self.b._auto_path(), {"started_at": NOW.isoformat(), "days": 3})
                    with mock.patch.object(self.b, "run") as run, mock.patch.object(self.b, "load", return_value=base), \
                         mock.patch("arx.stateseal.governs", return_value=gate), \
                         mock.patch("arx.modules.service.remove_auto_timer") as rm:
                        self.assertEqual(what(), 0)
                    run.assert_not_called()
                    self.assertEqual(rm.call_count, 0 if gate else 1)   # con un gate que firma, el guardián
                    self.assertEqual(self.b.auto_state(), {})

    def test_the_guardian_retires_what_is_left_of_the_timer(self):
        sealed = {"meta": {"sealed": True}}
        for base, state, units, want in ((sealed, True, True, 1), (sealed, True, False, 1), (sealed, False, True, 1),
                                         (sealed, False, False, 0), ({}, True, True, 0), ({}, False, True, 1), (None, False, False, 0)):
            with self.subTest(base=base, state=state, units=units):
                self.b._auto_path().unlink(missing_ok=True)
                if state:
                    self.b.config.write_json(self.b._auto_path(), {"started_at": NOW.isoformat(), "days": 3})
                with mock.patch.object(self.b.config, "in_service", return_value=True), \
                     mock.patch("arx.stateseal.governs", return_value=True), \
                     mock.patch("arx.modules.service.auto_timer_left", return_value=units), \
                     mock.patch("arx.modules.service.remove_auto_timer") as rm:
                    self.assertEqual(self.b.auto_upkeep(base), [])
                self.assertEqual(rm.call_count, want)
                self.assertEqual(self.b._auto_path().exists(), state and not want)

    def test_with_a_gate_that_signs_the_guard_takes_the_samples(self):
        self.b.config.write_json(self.b._auto_path(), {"started_at": NOW.isoformat(), "days": 3})
        with mock.patch.object(self.b, "run") as run, mock.patch.object(self.b, "load", return_value=_mature_base()), \
             mock.patch("arx.stateseal.governs", return_value=True), \
             mock.patch("arx.modules.service.remove_auto_timer") as rm:
            self.assertEqual(self.b.auto_tick(), 0)
        run.assert_not_called()
        rm.assert_not_called()
        self.assertTrue(self.b.auto_state())

    def test_sealing_again_once_mature_is_no_longer_immature(self):
        for mature in False, True:
            base = _mature_base()
            base["meta"].update(sealed=True, sealed_immature=True)
            if not mature:
                base["meta"]["sample_log"] = base["meta"]["sample_log"][:1]
            saved = []
            with mock.patch.object(self.b, "load", return_value=base), \
                 mock.patch.object(self.b, "save", side_effect=lambda b: saved.append("sealed_immature" in b["meta"])), \
                 mock.patch.object(self.b, "_door_seals"), mock.patch.object(self.b, "integrity_paths", return_value=[]), \
                 mock.patch.object(self.b.recon, "collect_users", return_value={}), \
                 mock.patch.object(self.b.recon, "last_sgid", return_value=None), \
                 mock.patch.object(self.b.recon, "file_caps", return_value=None), \
                 mock.patch("arx.modules.rootpast.leave_out", return_value=[]), \
                 mock.patch("arx.modules.integrity.existing", return_value=[]), \
                 mock.patch("arx.modules.response.backup_critical", return_value=0), \
                 mock.patch("arx.modules.response.ensure_nft_tracking", return_value=False), \
                 mock.patch("arx.modules.sensors.kernel_modules", return_value={}), \
                 mock.patch("arx.modules.service.start_if_pending", return_value=""), \
                 mock.patch("arx.modules.report.after_seal"), mock.patch("sys.stdin.isatty", return_value=False):
                self.assertEqual(self.b.run(seal=True), 0)
            self.assertEqual(saved[0], not mature)

    def test_cancel_removes_without_sealing(self):
        self.b.config.write_json(self.b._auto_path(), {"started_at": NOW.isoformat(), "days": 3})
        with mock.patch("arx.modules.service.remove_auto_timer") as rm, \
             mock.patch.object(self.b, "run") as run:
            self.b.auto_cancel()
            rm.assert_called_once()
            run.assert_not_called()  # cancelar NUNCA sella
        self.assertEqual(self.b.auto_state(), {})


class TheTimerOfTheUnits(unittest.TestCase):
    def test_it_stops_being_of_arx_before_it_goes(self):
        from arx.modules import integrity, service
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        paths = {n: os.path.join(d, n) for n in ("AUTO_SERVICE_PATH", "AUTO_TIMER_PATH", "AUTO_TIMER_WANTS")}
        for p in paths.values():
            with open(p, "w", encoding="utf-8") as f:
                f.write("[Unit]\n")
        seen, own = [], {paths["AUTO_SERVICE_PATH"]: "x"}

        def step(what):
            return lambda *_a, **_k: seen.append((what, all(os.path.lexists(p) for p in list(paths.values())[:2])))
        with mock.patch.multiple(service, **paths, _systemd_available=lambda: True, _is_root=lambda: True,
                                 _seal_extra=step("seal"), systemctl=step("systemctl")), \
                mock.patch.multiple(integrity, retire_own=step("retire"), own_artifacts=lambda: own):
            self.assertTrue(service.auto_timer_left())
            service.remove_auto_timer()
            self.assertEqual(seen, [("retire", True)] * 3 + [("seal", True), ("systemctl", True), ("systemctl", False)])
            os.unlink(paths["AUTO_TIMER_WANTS"])
            self.assertTrue(service.auto_timer_left())       # ya no hay ficheros, y sigue apuntado como pieza de Arx
            own.clear()
            self.assertFalse(service.auto_timer_left())

    def removed(self, *there):
        from arx.modules import service
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        paths = {n: os.path.join(d, n) for n in ("AUTO_SERVICE_PATH", "AUTO_TIMER_PATH", "AUTO_TIMER_WANTS")}
        for n in there:
            with open(paths[n], "w", encoding="utf-8") as f:
                f.write("[Unit]\n")
        with mock.patch.multiple(service, **paths, _systemd_available=lambda: True, _is_root=lambda: True), \
             mock.patch("arx.modules.integrity.retire_own"), \
             mock.patch.object(service, "_seal_extra") as seal, mock.patch.object(service, "systemctl") as ctl:
            service.remove_auto_timer()
        self.assertEqual(seal.call_args.kwargs, {"add": False})
        self.assertFalse(os.path.exists(paths["AUTO_SERVICE_PATH"]) or os.path.exists(paths["AUTO_TIMER_PATH"]))
        return [c.args[0] for c in ctl.call_args_list]

    def test_systemd_is_asked_only_about_a_timer_that_is_there(self):
        self.assertEqual(self.removed(), [])
        for n in ("AUTO_SERVICE_PATH", "AUTO_TIMER_PATH", "AUTO_TIMER_WANTS"):
            with self.subTest(n):
                self.assertEqual(self.removed(n), ["disable", "daemon-reload"])


if __name__ == "__main__":
    unittest.main()

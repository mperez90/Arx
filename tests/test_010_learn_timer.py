"""v0.1.0 · W0 · B80 y B81, encontrados al montar un servidor de pruebas (2026-12-06).

B80: `learn --auto` → `learn --cancel` → `learn --auto` en el mismo arranque dejaba `arx-learn.timer` sin próxima
ejecución (OnBootSec ya vencido y OnUnitActiveSec sin activación de referencia): el aprendizaje se paraba en silencio.
Ahora el temporizador es por reloj (OnCalendar=hourly con desfase fijo por host), una actualización reescribe el que
siga exactamente como Arx lo escribió, y `learn --status` avisa si el temporizador no tiene próxima ejecución.

B81: `auto_start` toma la primera muestra y DESPUÉS escribe sus unidades; cada muestra siguiente avisaba de un
«cambio en ficheros críticos → systemd_units» provocado por el propio Arx. Ahora la huella de aprendizaje ignora las
piezas propias intactas; una pieza propia ALTERADA sí cuenta (el guardián aún no corre mientras se aprende).
Corre con:  python -m unittest discover -s tests
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, integrity, service  # noqa: E402

OLD_TIMER = ("[Unit]\nDescription=Arx - hourly auto-learn sample (random offset per host)\n\n"
             "[Timer]\nOnBootSec=10min\nOnUnitActiveSec=1h\nRandomizedDelaySec=20min\nPersistent=true\n\n"
             "[Install]\nWantedBy=timers.target\n")


class _Dirs(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")

    def write(self, name, text):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        return p


class TimerIsWallClock(unittest.TestCase):
    def test_the_timer_no_longer_depends_on_the_last_activation(self):
        _svc, tmr = service._auto_texts()
        self.assertIn("OnCalendar=hourly", tmr)
        self.assertIn("FixedRandomDelay=yes", tmr)
        self.assertIn("Persistent=true", tmr)
        self.assertNotIn("OnUnitActiveSec", tmr)
        self.assertNotIn("OnBootSec", tmr)


class RefreshOldTimer(_Dirs):
    def setUp(self):
        super().setUp()
        self.path = self.write("systemd/arx-learn.timer", OLD_TIMER)
        for target, value in ((service, "AUTO_TIMER_PATH"),):
            p = mock.patch.object(target, value, self.path)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []
        p = mock.patch.object(service.subprocess, "run", lambda cmd, **k: self.calls.append(cmd))
        p.start()
        self.addCleanup(p.stop)

    def test_an_untouched_old_timer_is_rewritten_and_restarted(self):
        integrity.register_own(self.path, OLD_TIMER)
        self.assertTrue(service._refresh_auto_timer())
        with open(self.path) as f:
            text = f.read()
        self.assertIn("OnCalendar=hourly", text)
        self.assertEqual(integrity.own_artifacts()[self.path], hashlib.sha256(text.encode()).hexdigest())
        self.assertIn(["systemctl", "restart", "arx-learn.timer"], self.calls)

    def test_a_timer_someone_edited_is_left_alone_and_reported(self):
        integrity.register_own(self.path, OLD_TIMER)
        with open(self.path, "a") as f:
            f.write("OnCalendar=*:0/5\n")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertFalse(service._refresh_auto_timer())
        with open(self.path) as f:
            self.assertIn("OnCalendar=*:0/5", f.read())
        self.assertIn("no está como lo escribió Arx", out.getvalue())
        self.assertEqual(self.calls, [])

    def test_a_current_timer_is_not_touched(self):
        _svc, tmr = service._auto_texts()
        with open(self.path, "w") as f:
            f.write(tmr)
        integrity.register_own(self.path, tmr)
        self.assertFalse(service._refresh_auto_timer())
        self.assertEqual(self.calls, [])

    def test_no_timer_no_work(self):
        os.remove(self.path)
        self.assertFalse(service._refresh_auto_timer())


class TimerScheduled(unittest.TestCase):
    def _show(self, text):
        return mock.patch.object(service.subprocess, "run",
                                 lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=text, stderr=""))

    def setUp(self):
        p = mock.patch.object(service, "_systemd_available", lambda: True)
        p.start()
        self.addCleanup(p.stop)

    def test_the_b80_state_is_reported_as_not_scheduled(self):
        with self._show("ActiveState=active\nNextElapseUSecRealtime=\nNextElapseUSecMonotonic=infinity\n"):
            self.assertIs(service.auto_timer_scheduled(), False)

    def test_a_wall_clock_next_run_is_scheduled(self):
        with self._show("ActiveState=active\nNextElapseUSecRealtime=Mon 2026-12-07 19:13:00 CET\n"
                        "NextElapseUSecMonotonic=infinity\n"):
            self.assertIs(service.auto_timer_scheduled(), True)

    def test_an_inactive_timer_is_not_scheduled(self):
        with self._show("ActiveState=inactive\nNextElapseUSecRealtime=\nNextElapseUSecMonotonic=0\n"):
            self.assertIs(service.auto_timer_scheduled(), False)

    def test_without_systemd_it_cannot_say(self):
        with mock.patch.object(service, "_systemd_available", lambda: False):
            self.assertIsNone(service.auto_timer_scheduled())


class StatusWarns(_Dirs):
    def _summary(self, scheduled, guarding=False, timer=True):
        b = baseline.new_baseline()
        out = io.StringIO()
        path = self.write("systemd/arx-learn.timer", "[Timer]\n") if timer else os.path.join(self.d, "no-timer")
        with mock.patch.object(baseline, "auto_state", lambda: {"started_at": "2026-12-06T18:00:00+00:00", "days": 1}), \
                mock.patch.object(service, "AUTO_TIMER_PATH", path), \
                mock.patch.object(service, "guarding", lambda: guarding), \
                mock.patch.object(service, "auto_timer_scheduled", lambda: scheduled), redirect_stdout(out):
            baseline.summary(b)
        return out.getvalue()

    def test_a_stalled_auto_learn_is_reported(self):
        self.assertIn("no tiene próxima ejecución", self._summary(False))

    def test_the_guard_takes_the_samples_itself(self):
        self.assertNotIn("⚠ aprendizaje", self._summary(False, guarding=True, timer=False))

    def test_without_guard_nor_timer_it_says_how_to_go_on(self):
        said = self._summary(False, timer=False)
        self.assertIn("sudo arx service install", said)
        self.assertNotIn("arx-learn.timer", said)

    def test_a_healthy_or_unknown_timer_says_nothing(self):
        self.assertNotIn("próxima ejecución", self._summary(True))
        self.assertNotIn("próxima ejecución", self._summary(None))


class OwnPiecesDoNotAccuseThemselves(_Dirs):
    def setUp(self):
        super().setUp()
        self.unit = self.write("systemd/nginx.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
        self.paths = {"systemd_units": [self.unit]}
        p = mock.patch.object(baseline, "integrity_paths", lambda: self.paths)
        p.start()
        self.addCleanup(p.stop)

    def fp(self):
        return baseline.integrity_fingerprint(include_suid=False)

    def test_an_intact_own_timer_written_after_the_first_sample_changes_nothing(self):
        first = self.fp()
        _svc, tmr = service._auto_texts()
        timer = self.write("systemd/arx-learn.timer", tmr)
        integrity.register_own(timer, tmr)
        self.paths["systemd_units"].append(timer)
        self.assertEqual(self.fp(), first)

    def test_an_own_piece_that_was_altered_does_change_the_fingerprint(self):
        first = self.fp()
        _svc, tmr = service._auto_texts()
        timer = self.write("systemd/arx-learn.timer", tmr)
        integrity.register_own(timer, tmr)
        self.paths["systemd_units"].append(timer)
        with open(timer, "a") as f:
            f.write("ExecStartPre=/tmp/x\n")
        self.assertNotEqual(self.fp(), first)

    def test_a_foreign_unit_still_changes_the_fingerprint(self):
        first = self.fp()
        self.paths["systemd_units"].append(self.write("systemd/evil.service", "[Service]\nExecStart=/tmp/x\n"))
        self.assertNotEqual(self.fp(), first)

    def test_a_group_with_only_own_intact_pieces_drops_out(self):
        _svc, tmr = service._auto_texts()
        timer = self.write("systemd/arx-learn.timer", tmr)
        integrity.register_own(timer, tmr)
        self.paths["systemd_units"] = [timer]
        self.assertNotIn("systemd_units", self.fp())


class OneNumberOfDays(_Dirs):
    """W0: el asistente preguntaba «7 días de ventana» que nadie usaba y `learn --auto` usaba 3."""

    def _cfg(self, value):
        from arx import config
        config.save_config({"baseline_days": value})

    def test_learn_auto_uses_the_days_from_setup(self):
        self._cfg(5)
        self.assertEqual(baseline.configured_days(), 5)

    def test_without_setup_or_with_nonsense_it_is_three(self):
        self.assertEqual(baseline.configured_days(), 3)
        for bad in (0, 99, "x", None):
            self._cfg(bad)
            self.assertEqual(baseline.configured_days(), 3)

    def test_auto_start_records_the_configured_days_unless_overridden(self):
        from arx import config
        self._cfg(4)
        with mock.patch.object(baseline, "run", lambda **k: 0), \
                mock.patch.object(service, "install_auto_timer", lambda: True), redirect_stdout(io.StringIO()):
            baseline.auto_start()
            self.assertEqual(config.read_json(baseline._auto_path())["days"], 4)
            baseline.auto_start(days=2)
            self.assertEqual(config.read_json(baseline._auto_path())["days"], 2)


if __name__ == "__main__":
    unittest.main()

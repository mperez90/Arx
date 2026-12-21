"""Pista Q · M3 parte 2 — arx learn --auto: aprende solo y sella al madurar. Spec §2."""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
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

    def test_cancel_removes_without_sealing(self):
        self.b.config.write_json(self.b._auto_path(), {"started_at": NOW.isoformat(), "days": 3})
        with mock.patch("arx.modules.service.remove_auto_timer") as rm, \
             mock.patch.object(self.b, "run") as run:
            self.b.auto_cancel()
            rm.assert_called_once()
            run.assert_not_called()  # cancelar NUNCA sella
        self.assertEqual(self.b.auto_state(), {})


if __name__ == "__main__":
    unittest.main()

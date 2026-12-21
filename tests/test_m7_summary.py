"""Pista Q · M7 — el resumen del día mejorado (v0.0.9.1). Spec §M7."""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import json
import sys
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timezone
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


class DaySummary(unittest.TestCase):

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        import importlib
        from arx import config
        importlib.reload(config)
        self.config = config
        now = datetime.now(timezone.utc).isoformat()
        incs = [{"kind": "incident_group", "at": now, "sev": "crit", "members": ["a", "b", "c"]},
                {"kind": "adopted_while_maturing", "at": now, "detail": "x"},
                {"kind": "adopted_while_maturing", "at": now, "detail": "y"},
                {"kind": "package_update_adopted", "at": now, "detail": "z"}]
        (config.state_dir() / "incidents.jsonl").write_text("\n".join(json.dumps(e) for e in incs) + "\n")

    def _m7(self):
        import importlib
        from arx.modules import telegram
        importlib.reload(telegram)
        return telegram._m7_day()

    def test_includes_groups_adoptions_and_health(self):
        self.config.write_json(self.config.state_dir() / "baseline.json",
                               {"meta": {"sealed": False, "sample_log": [{"at": "2026-11-10T00:00:00+00:00",
                                                                          "new": 2}]}, "sets": {}})
        text = self._m7()
        self.assertIn("1", text)                     # 1 grupo
        self.assertIn("2", text)                     # 2 adoptados madurando
        self.assertTrue("madurez" in text.lower() or "madurez de la base" in text.lower())
        self.assertIn("auditd", text.lower())
        self.assertIn("veredictos", text.lower())

    def test_reminds_when_sealed_immature(self):
        self.config.write_json(self.config.state_dir() / "baseline.json",
                               {"meta": {"sealed": True, "sealed_immature": True,
                                         "sample_log": [{"at": "2026-11-10T00:00:00+00:00", "new": 5}]}, "sets": {}})
        self.assertIn("inmadura", self._m7().lower())

    def test_daily_text_fits_in_4096(self):
        self.config.write_json(self.config.state_dir() / "baseline.json", {"meta": {"sealed": True}, "sets": {}})
        import importlib
        from arx.modules import telegram
        importlib.reload(telegram)
        self.assertLessEqual(len(telegram.daily_text()), 4096)


class QuietHours(unittest.TestCase):

    def _at(self, h, m=0):
        return datetime(2026, 11, 10, h, m)

    def test_quiet_hours_off_by_default(self):
        from arx import notify
        self.assertFalse(notify.in_quiet_hours({}, now=self._at(3)))

    def test_within_a_window_crossing_midnight(self):
        from arx import notify
        cfg = {"notify": {"quiet_hours": "22:00-07:00"}}
        self.assertTrue(notify.in_quiet_hours(cfg, now=self._at(23)))   # dentro (noche)
        self.assertTrue(notify.in_quiet_hours(cfg, now=self._at(3)))    # dentro (madrugada)
        self.assertFalse(notify.in_quiet_hours(cfg, now=self._at(12)))  # fuera (mediodía)

    def test_non_crit_is_deferred_crit_is_not(self):
        from arx import notify
        cfg = {"notify": {"quiet_hours": "00:00-23:59"}}  # siempre en silencio
        with unittest.mock.patch.object(notify, "in_quiet_hours", return_value=True):
            self.assertFalse(notify.worth_alerting("high", cfg))  # se difiere
            self.assertTrue(notify.worth_alerting("crit", cfg))   # el crit sale


if __name__ == "__main__":
    import unittest.mock  # noqa: F401
    unittest.main()

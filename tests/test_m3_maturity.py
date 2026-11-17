"""Pista Q · M3 parte 1 — la base sabe cuándo ha madurado (v0.0.9.1).

Madura = abarca ≥24 h, muestras en las 4 franjas de 6 h UTC (00–06, 06–12, 12–18, 18–24) y las 3 últimas no
aportaron nada nuevo. Spec: DevelopDocs/pistas/s/m3-madurez-spec.md §1.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline  # noqa: E402

T0 = datetime(2026, 11, 1, 1, 0, tzinfo=timezone.utc)  # 01:00 → franja 00–06


def _base(entries):
    """entries: lista de (horas_desde_T0, elementos_nuevos)."""
    log = [{"at": (T0 + timedelta(hours=h)).isoformat(timespec="seconds"), "new": n} for h, n in entries]
    return {"meta": {"sample_log": log, "samples": len(log)}}


def _mature_entries():
    # una muestra por hora durante 30 h: cubre las 4 franjas y >24 h; las últimas 3 no aportan nada
    return [(h, 3 if h < 5 else 0) for h in range(0, 30)]


class MaturityComputation(unittest.TestCase):

    def test_a_fresh_base_is_not_mature(self):
        m = baseline.maturity(_base([(0, 5), (0.33, 2)]))  # 2 muestras en 20 min
        self.assertFalse(m["mature"])
        self.assertLess(m["pct"], 100)
        self.assertTrue(m["missing"])

    def test_a_base_covering_24h_all_bands_and_stable_is_mature(self):
        m = baseline.maturity(_base(_mature_entries()))
        self.assertTrue(m["mature"], m["missing"])
        self.assertEqual(m["pct"], 100)
        self.assertEqual(m["missing"], [])
        self.assertEqual(m["bands"], [0, 1, 2, 3])

    def test_a_missing_band_keeps_it_immature_and_is_reported(self):
        # solo franjas 00–06 y 06–12 durante 30 h (horas 0..11 repetidas sin pasar de 12)
        entries = [(h % 12, 0 if i >= 3 else 2) for i, h in enumerate(range(0, 60, 2))]
        m = baseline.maturity(_base(entries))
        self.assertFalse(m["mature"])
        self.assertTrue(any("12–18" in s or "18–24" in s for s in m["missing"]), m["missing"])

    def test_instability_in_the_last_three_samples_keeps_it_immature(self):
        entries = _mature_entries()
        entries[-1] = (29, 4)  # la última muestra aporta 4 elementos nuevos
        m = baseline.maturity(_base(entries))
        self.assertFalse(m["mature"])
        self.assertEqual(m["recent_new"], 4)

    def test_under_24h_is_immature(self):
        entries = [(h, 0) for h in range(0, 20)]  # 20 h, 4 franjas, estable, pero < 24 h
        m = baseline.maturity(_base(entries))
        self.assertFalse(m["mature"])
        self.assertTrue(any("24" in s for s in m["missing"]))

    def test_a_clock_that_goes_back_does_not_advance_maturity(self):
        # base casi madura, luego una muestra con fecha MUY anterior (reloj atrasado): el lapso se encoge
        entries = [(h, 0) for h in range(0, 26)]            # madura
        self.assertTrue(baseline.maturity(_base(entries))["mature"])
        entries.append((-100, 0))                            # muestra 100 h en el pasado
        m = baseline.maturity(_base(entries))
        self.assertFalse(m["mature"], "un reloj atrasado no debe dejar/volver madura la base")
        self.assertLess(m["span_hours"], 24)


class FoldRecordsSamples(unittest.TestCase):

    def test_fold_appends_a_sample_log_entry_with_new_count(self):
        b = baseline.new_baseline()
        snap = {"at": "t", "sets": {"executables": ["/usr/bin/a", "/usr/bin/b"]}, "gauges": {}}
        import unittest.mock as mock
        with mock.patch.object(baseline, "integrity_fingerprint", lambda include_suid=True: {}), \
             mock.patch("arx.modules.integrity.snapshot", lambda *a, **k: ({}, [])):
            baseline.fold(b, snap, check_integrity=False)
            log = b["meta"]["sample_log"]
            self.assertEqual(len(log), 1)
            self.assertEqual(log[0]["new"], 2)  # dos ejecutables nuevos
            baseline.fold(b, snap, check_integrity=False)  # mismos: 0 nuevos
            self.assertEqual(b["meta"]["sample_log"][1]["new"], 0)


if __name__ == "__main__":
    unittest.main()

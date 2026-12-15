"""v0.1.0 · M03 (servidor de pruebas): los indicadores aprendidos en 24 h de un servidor tranquilo tenían rangos
estrechísimos (load1 [0,0-0,1], memoria [12,9-13,7] %, disco [8,6-8,9] %) y cualquier variación normal salía como
anomalía. Ahora hay un margen mínimo, y lo que de verdad se sale sigue saliendo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline  # noqa: E402


def _g(lo, hi):
    return {"min": lo, "max": hi, "sum": (lo + hi) * 2, "n": 4}


BASE = {"sets": {}, "gauges": {"load1": _g(0.0, 0.1), "mem_used_pct": _g(12.9, 13.7),
                               "disk_used_pct": _g(8.6, 8.9), "conn_count": _g(2.0, 6.0)}}


def anomalies(**vals):
    return {a["fp_key"] for a in baseline.compare(BASE, {"sets": {}, "gauges": vals})}


class Margins(unittest.TestCase):
    def test_normal_variation_of_a_quiet_server_is_not_an_anomaly(self):
        self.assertEqual(anomalies(load1=0.6, mem_used_pct=22.0, disk_used_pct=10.5, conn_count=20.0), set())

    def test_what_really_leaves_the_range_still_does(self):
        self.assertEqual(anomalies(load1=4.0, mem_used_pct=40.0, disk_used_pct=20.0, conn_count=90.0),
                         {"gauge|load1", "gauge|mem_used_pct", "gauge|disk_used_pct", "gauge|conn_count"})

    def test_a_wide_learned_range_keeps_its_own_half_range_margin(self):
        g = _g(10.0, 70.0)
        self.assertEqual(baseline.gauge_ceiling("mem_used_pct", g), 100.0)

    def test_busy_servers_get_a_relative_margin_for_connections(self):
        self.assertEqual(baseline.gauge_ceiling("conn_count", _g(900.0, 1000.0)), 1500.0)


if __name__ == "__main__":
    unittest.main()

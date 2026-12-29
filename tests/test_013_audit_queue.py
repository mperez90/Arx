"""Los eventos de auditd que esperan a su lector: caben los de un barrido, y si alguno no cupiera se cuenta y se dice."""
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import guard, pressure, sensors  # noqa: E402


class Queue(unittest.TestCase):
    def setUp(self):
        for name, value in (("_audit_pending", {}), ("_audit_dropped", 0), ("AUDIT_PENDING_MAX", 300)):
            p = mock.patch.object(sensors, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_long_sweep_keeps_every_event(self):
        for i in range(300):
            sensors._audit_queue("arx_privbit", [[f"ev{i}"]])
        self.assertEqual(sensors._audit_pending["arx_privbit"][0], ["ev0"])
        self.assertEqual((len(sensors._audit_pending["arx_privbit"]), sensors.audit_dropped()), (300, 0))

    def test_what_does_not_fit_is_counted_for_every_key(self):
        sensors._audit_queue("arx_login", [[str(i)] for i in range(310)])
        sensors._audit_queue("arx_units", [[str(i)] for i in range(301)])
        self.assertEqual(sensors._audit_pending["arx_login"][0], ["10"])
        self.assertEqual(sensors.audit_dropped(), 11)

    def test_and_it_is_said(self):
        with mock.patch.dict(pressure._state, {"prev": None}), mock.patch.object(pressure, "psi", lambda: {}), \
                mock.patch.object(pressure, "measure", lambda kinds: {k: [] for k in kinds}), \
                mock.patch.object(pressure, "exec_rates", lambda _now: []):
            pressure.check(guard._sensor_counters(), now=1000.0)
            sensors._audit_queue("arx_privbit", [[str(i)] for i in range(305)])
            out = pressure.check(guard._sensor_counters(), now=1030.0)
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("sensor_loss", "high")])
        self.assertIn("audit_overflow 5", out[0]["detail"])


if __name__ == "__main__":
    unittest.main()

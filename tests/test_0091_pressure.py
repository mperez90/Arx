"""0.0.9.1: un Arx que pierde eventos, o un host saturado, se dicen; y el origen de una inundación se frena.

Laboratorio de saturación (field-stress 47105042460): una tormenta de exec de un usuario sin privilegios llevaba a Arx a
su techo y le hacía descartar decenas de miles de avisos de exec. En u24 y d13, 27 h de uso normal: cero pérdidas.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import pressure, response  # noqa: E402

STORM = "user.slice/user-1001.slice/session-3.scope"


class CheckTests(unittest.TestCase):
    def setUp(self):
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        pressure.reset()
        self.addCleanup(pressure.reset)
        self.psi = {"cpu": 1.0, "memory": 0.0, "io": 0.0}
        for name, value in (("psi", lambda: dict(self.psi)),
                            ("top_consumers", lambda now: [(STORM, 95.0), ("system.slice/arx.service", 48.0)]),
                            ("describe", lambda cg: cg.rsplit("/", 1)[-1])):
            p = mock.patch.object(pressure, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.c = {"netlink_lost": 0, "exec_overflow": 0, "exec_dropped": 0, "file_overflow": 0}

    def sweep(self, t, **delta):
        for k, v in delta.items():
            self.c[k] += v
        return pressure.check(dict(self.c), now=t)

    def test_normal_use_says_nothing(self):
        for t in range(0, 600, 30):
            self.assertEqual(self.sweep(t), [])

    def test_lost_events_are_high_once_per_episode_and_name_the_source(self):
        self.sweep(0)
        f = self.sweep(30, netlink_lost=7, exec_dropped=5000)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("sensor_loss", "high")])
        self.assertIn("netlink_lost 7", f[0]["detail"])
        self.assertIn("session-3.scope 95.0 %", f[0]["detail"])
        self.assertEqual(f[0]["target"]["cgroup"], STORM)  # el origen que se puede frenar, no Arx
        self.assertEqual(self.sweep(60, netlink_lost=3), [])  # el mismo episodio
        self.assertEqual(self.sweep(400), [])  # calma...
        self.assertEqual(len(self.sweep(430, exec_overflow=1)), 1)  # ...y otro episodio

    def test_a_few_dropped_exec_snapshots_are_not_a_loss(self):
        self.sweep(0)
        self.assertEqual(self.sweep(30, exec_dropped=pressure.DROPPED_MIN - 1), [])
        self.assertEqual(len(self.sweep(60, exec_dropped=pressure.DROPPED_MIN)), 1)

    def test_a_watcher_restart_resetting_its_counters_is_not_a_loss(self):
        self.sweep(0, netlink_lost=10)
        self.c["netlink_lost"] = 0
        self.assertEqual(self.sweep(30), [])

    def test_sustained_saturation_is_medium_once(self):
        self.sweep(0)
        self.psi["cpu"] = 92.0
        self.assertEqual(self.sweep(30), [])  # un barrido: puede ser un pico
        f = self.sweep(60)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("saturation", "med")])
        self.assertIn("cpu 92 %", f[0]["detail"])
        self.assertEqual(self.sweep(90), [])


class ThrottleableTests(unittest.TestCase):
    def test_sessions_containers_and_transient_scopes_yes_services_and_arx_never(self):
        for cg in (STORM, "user.slice/user-1001.slice/user@1001.service", "machine.slice/x.scope",
                   "system.slice/docker-" + "a" * 64 + ".scope", "system.slice/run-r1234.scope"):
            self.assertTrue(pressure.throttleable(cg), cg)
        for cg in ("system.slice/nginx.service", "system.slice/arx.service", "system.slice/arx-maint-7.scope",
                   "init.scope", "", "/user.slice/x.scope", "user.slice/../system.slice/sshd.service"):
            self.assertFalse(pressure.throttleable(cg), cg)


class ThrottleTests(unittest.TestCase):
    def setUp(self):
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        d = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        self.runs = []

        class R:
            returncode, stderr = 0, ""
        p = mock.patch.object(response.subprocess, "run", lambda argv, **k: self.runs.append(argv) or R())
        p.start()
        self.addCleanup(p.stop)

    def _finding(self, cg):
        return {"kind": "sensor_loss", "sev": "high", "fp_key": "sensor_loss|1", "detail": "x",
                "target": {"cgroup": cg}}

    def test_the_source_of_a_flood_gets_a_reversible_cpu_quota(self):
        with mock.patch("builtins.open", mock.mock_open(read_data="max 100000\n")):
            status, revert = response._throttle(STORM, self._finding(STORM))
        self.assertEqual(self.runs, [["systemctl", "set-property", "--runtime", "session-3.scope", "CPUQuota=20%"]])
        self.assertEqual(revert, {"tool": "cpuquota", "unit": "session-3.scope", "cgroup": STORM})
        self.assertIn("limited to 20%", status)
        self.assertEqual(response._revert_argv(revert),
                         ["systemctl", "set-property", "--runtime", "session-3.scope", "CPUQuota="])
        blocks = response._load_blocks()
        self.assertEqual(len(blocks), 1)
        self.assertIsNotNone(blocks[0]["expires_at"])  # caduca sola

    def test_a_system_service_is_never_slowed_down(self):
        status, revert = response._throttle("system.slice/nginx.service", self._finding("system.slice/nginx.service"))
        self.assertIsNone(revert)
        self.assertEqual(self.runs, [])
        self.assertIn("never slowed down automatically", status)

    def test_a_container_with_its_own_limit_is_not_touched(self):
        cg = "system.slice/docker-" + "b" * 64 + ".scope"
        with mock.patch("builtins.open", mock.mock_open(read_data="50000 100000\n")):
            status, revert = response._throttle(cg, self._finding(cg))
        self.assertIsNone(revert)
        self.assertEqual(self.runs, [])

    def test_a_tampered_revert_is_not_run(self):
        self.assertIsNone(response._revert_argv({"tool": "cpuquota", "unit": "x; reboot"}))

    def test_the_plan_is_tier_1_and_saturation_only_alerts(self):
        self.assertEqual(response.classify({"kind": "sensor_loss"})["tier"], 1)
        self.assertEqual(response.classify({"kind": "saturation"})["tier"], 0)


if __name__ == "__main__":
    unittest.main()


class UsageTests(unittest.TestCase):
    def test_leaf_cgroups_are_measured_and_ranked(self):
        d = tempfile.mkdtemp()

        def cg(rel, usec):
            os.makedirs(os.path.join(d, rel), exist_ok=True)
            with open(os.path.join(d, rel, "cpu.stat"), "w") as f:
                f.write(f"usage_usec {usec}\nuser_usec 0\n")
        cg("system.slice", 999999)  # un padre: no cuenta, lo cuentan sus hijos
        cg("system.slice/arx.service", 1000)
        cg("system.slice/nginx.service", 1000)
        cg(STORM, 1000)
        pressure.reset()
        with mock.patch.object(pressure, "CGROUP_ROOT", d):
            self.assertEqual(pressure.top_consumers(100.0), [])  # la primera vez no hay con qué comparar
            cg(STORM, 1000 + 9_500_000)                         # 9,5 s de CPU en 10 s
            cg("system.slice/arx.service", 1000 + 4_800_000)
            top = pressure.top_consumers(110.0)
        self.assertEqual(top[0], (STORM, 95.0))
        self.assertEqual(top[1], ("system.slice/arx.service", 48.0))
        self.assertNotIn("system.slice", [c for c, _ in top])

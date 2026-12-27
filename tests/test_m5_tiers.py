"""M5.3 · barrido entero o ligero. Con los eventos sanos, la integridad de ficheros, SUID y uid 0 van por eventos y un
barrido entero de respaldo cada BACKUP_SWEEP_S; el ligero de 30 s sigue con la red, los procesos y los sensores. Si los
eventos no están sanos, o algo cambió debajo de una vigilancia (bind mount), todo vuelve a ir entero (RV de Q).
Corre con:  python -m unittest discover -s tests
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import burst, events, guard  # noqa: E402


class NeedsFull(unittest.TestCase):
    def setUp(self):       # las ventanas de cambios que recuerde este proceso son de otra prueba
        burst.reset()
        self.addCleanup(burst.reset)
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, ignore_errors=True)
        p = mock.patch.object(burst, "_file", return_value=os.path.join(home, "bursts.json"))
        p.start()
        self.addCleanup(p.stop)

    def _needs(self, healthy=True, why=(), woken=(), since_full=10.0):
        with mock.patch.object(events, "check", return_value=(healthy, list(why))):
            return guard._needs_full(list(woken), time.monotonic() - since_full)

    def test_healthy_quiet_and_recent_is_light(self):
        self.assertFalse(self._needs())

    def test_unhealthy_events_mean_a_full_sweep_every_time(self):
        self.assertTrue(self._needs(healthy=False))

    def test_something_changed_under_a_watch(self):
        self.assertTrue(self._needs(why=["changed-under:/etc/sudoers.d"]))

    def test_an_event_wakes_a_full_sweep(self):
        self.assertTrue(self._needs(woken=["integrity:/etc/cron.d/x"]))

    def test_the_backup_sweep_comes_anyway(self):
        self.assertTrue(self._needs(since_full=events.BACKUP_SWEEP_S + 1))

    def test_the_backup_is_a_net_not_the_main_path(self):
        self.assertGreaterEqual(events.BACKUP_SWEEP_S, 120)
        self.assertLessEqual(events.BACKUP_SWEEP_S, 600)


class LightSweep(unittest.TestCase):
    def _sweep(self, full):
        calls = []
        stubs = {(guard, "_detectors_010"): lambda base, snap, sets: [],
                 (guard, "_integrity_drift"): lambda *a, **k: calls.append("integrity") or [],
                 (guard.sensors, "detect_uid0_accounts"): lambda **k: calls.append("uid0") or [],
                 (guard.sensors, "collect_events"): lambda: calls.append("sensors") or [],
                 (guard.response, "restore_kernel_blocks"): lambda: None,
                 (guard.response, "ensure_nft_tracking"): lambda: True,
                 (guard.baseline, "snapshot"): lambda: {}, (guard.baseline, "compare"): lambda b, s: [],
                 (guard.canaries, "check"): lambda: [], (guard.vaccines, "findings"): lambda **k: [],
                 (guard.profile, "sweep"): lambda **k: calls.append("profile") or []}
        ps = [mock.patch.object(o, n, v) for (o, n), v in stubs.items()]
        ps.append(mock.patch.object(guard, "_self_checked", [time.monotonic()]))
        for p in ps:
            p.start()
        try:
            guard.sweep({}, full=full)
        finally:
            for p in ps:
                p.stop()
        return calls

    def test_the_light_sweep_leaves_files_to_the_events(self):
        calls = self._sweep(full=False)
        self.assertNotIn("integrity", calls)
        self.assertIn("uid0", calls)      # barato: cada barrido, sin fiarlo a los eventos (RV de Q)
        self.assertIn("sensors", calls)   # la red y los sensores no tienen eventos: siguen cada 30 s
        self.assertIn("profile", calls)

    def test_the_full_sweep_does_everything(self):
        calls = self._sweep(full=True)
        self.assertIn("integrity", calls)
        self.assertIn("uid0", calls)


class ChangedUnderTheWatch(unittest.TestCase):
    def test_a_directory_replaced_under_the_watch_is_rearmed_and_reported(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        w = events._Watcher(lambda r: None, {"inotify": False, "dpkg": False}, {d: None})
        self.addCleanup(w.stop)
        st = os.stat(d)
        w.ids = {d: (st.st_dev, st.st_ino)}
        w.thread = mock.Mock(is_alive=lambda: True)
        self.assertEqual(w.check(), (False, []))  # sin inotify no está sana, pero nada cambió debajo
        fake = os.stat_result((st.st_mode, st.st_ino + 1, st.st_dev, 1, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(events.os, "stat", return_value=fake), mock.patch.object(w, "arm") as arm:
            healthy, why = w.check()
        self.assertFalse(healthy)
        self.assertEqual(why, [f"changed-under:{d}"])
        arm.assert_called_once()


if __name__ == "__main__":
    unittest.main()

"""0.0.9.1: `arx profile` — en qué gasta CPU el guardián, medido dentro del servicio y sin reiniciarlo.

Pilotos C-E: u24 (enforce, días de estado) gastaba 0,31-0,40 % de un núcleo en reposo y d13 0,26 %, sin forma de saber
en qué. El perfilado mide CPU por hilo y de los hijos, cuenta los programas lanzados y muestrea las pilas de los hilos.
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import selfprofile  # noqa: E402

LINUX = os.path.exists("/proc/self/task")


class RequestTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.object(config, "state_dir", lambda: __import__("pathlib").Path(d))
        p.start()
        self.addCleanup(p.stop)
        selfprofile._running.clear()

    def test_a_request_is_bounded_and_taken_once(self):
        self.assertEqual(selfprofile.request(5)["seconds"], 10)
        self.assertEqual(selfprofile.request(10 ** 6)["seconds"], selfprofile.MAX_SECONDS)
        started = []
        with mock.patch.object(selfprofile, "_run", lambda s: started.append(s)), \
                mock.patch.object(selfprofile.threading, "Thread",
                                  lambda target, args, **k: mock.Mock(start=lambda: target(*args))):
            self.assertTrue(selfprofile.maybe_start())
            self.assertFalse(selfprofile.maybe_start())  # la petición se consume
        self.assertEqual(started, [selfprofile.MAX_SECONDS])

    def test_no_second_profile_while_one_runs(self):
        selfprofile.request(30)
        selfprofile._running.set()
        self.addCleanup(selfprofile._running.clear)
        self.assertFalse(selfprofile.maybe_start())
        self.assertIsNotNone(selfprofile.pending())  # queda para cuando termine el que corre

    def test_a_failed_profile_never_reaches_the_guard_and_says_why(self):
        with mock.patch.object(selfprofile, "measure", side_effect=RuntimeError("boom")):
            selfprofile._run(10)
        self.assertEqual(selfprofile.last_report(), (None, "RuntimeError: boom"))
        self.assertFalse(selfprofile._running.is_set())

    def test_the_report_is_saved_root_only(self):
        with mock.patch.object(selfprofile, "measure", return_value="# report\n"):
            selfprofile._run(10)
        text, err = selfprofile.last_report()
        self.assertEqual((text, err), ("# report\n", None))
        meta = config.read_json(config.state_dir() / "profile-last.json")
        self.assertEqual(os.stat(meta["file"]).st_mode & 0o777, 0o600)


class MeasureTests(unittest.TestCase):
    def test_spawns_are_counted_by_program_and_the_wrapper_is_removed(self):
        original = subprocess.Popen.__init__
        busy = threading.Event()

        def worker():
            while not busy.is_set():
                subprocess.run([sys.executable, "-c", "pass"])
                time.sleep(0.05)
        t = threading.Thread(target=worker, name="arx-test-worker", daemon=True)
        t.start()
        try:
            report = selfprofile.measure(1, hz=20)
        finally:
            busy.set()
            t.join(5)
        self.assertIs(subprocess.Popen.__init__, original)
        self.assertIn("## programs launched", report)
        self.assertIn(os.path.basename(sys.executable), report)
        self.assertIn("from test_0091_selfprofile.py:worker", report)  # quién lo lanzó, por encima de subprocess

    def test_a_busy_thread_shows_where_it_spends(self):
        stop = threading.Event()

        def spin_here():
            x = 0
            while not stop.is_set():
                x += 1

        t = threading.Thread(target=spin_here, name="arx-test-spin", daemon=True)
        t.start()
        try:
            report = selfprofile.measure(1, hz=50)
        finally:
            stop.set()
            t.join(5)
        self.assertIn("## thread arx-test-spin", report)
        self.assertIn("spin_here", report)
        if LINUX:
            self.assertIn("arx-test-spin", report.split("## CPU by thread")[1].split("##")[0])

    def test_python_waits_are_not_busy(self):
        stop = threading.Event()
        t = threading.Thread(target=lambda: stop.wait(10), name="arx-test-idle", daemon=True)
        t.start()
        try:
            report = selfprofile.measure(1, hz=50)
        finally:
            stop.set()
            t.join(5)
        self.assertNotIn("## thread arx-test-idle", report)


if __name__ == "__main__":
    unittest.main()

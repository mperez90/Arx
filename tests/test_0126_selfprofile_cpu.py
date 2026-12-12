"""rc12 · `arx profile` reparte la CPU de verdad, no muestras «ocupadas».

Al medir la subida de CPU en reposo de rc11 (0,6 → 0,86-1,4 % de un núcleo), el perfilado contaba muestras: una
espera dentro de C (recv, poll) pesaba igual que un cálculo, las lambdas del barrido salían todas como una sola
(«guard.py:<lambda>») y el propio muestreo costaba 2,7 % de un núcleo. Con el reloj de CPU de cada hilo, cada muestra
reparte los nanosegundos gastados desde la anterior; un hilo que no gastó no se recorre."""
import os
import sys
import threading
import time
import unittest

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprofile  # noqa: E402

LINUX_CLOCK = hasattr(time, "pthread_getcpuclockid")


def spin_here(stop):
    x = 0
    while not stop.is_set():
        x += 1


class CpuWeighted(unittest.TestCase):
    def test_the_cpu_of_each_thread_goes_to_its_functions(self):
        stop = threading.Event()
        spin = threading.Thread(target=spin_here, args=(stop,), name="arx-test-spin", daemon=True)
        idle = threading.Thread(target=lambda: stop.wait(10), name="arx-test-idle", daemon=True)
        spin.start()
        idle.start()
        ticks = {}

        def fake_cpu_ns(ident):       # el que gira gasta 10 ms por muestra; el que espera, nada
            if ident == spin.ident:
                ticks[ident] = ticks.get(ident, 0) + 10_000_000
                return ticks[ident]
            return 5
        try:
            report = selfprofile.measure(1, hz=50, cpu_ns=fake_cpu_ns)
        finally:
            stop.set()
            spin.join(5)
            idle.join(5)
        self.assertIn("CPU clock per thread", report)
        head = [ln for ln in report.splitlines() if ln.startswith("## thread arx-test-spin")]
        self.assertEqual(len(head), 1, report)
        self.assertIn("ms of CPU", head[0])
        ms = float(head[0].split(": ", 1)[1].split(" ms", 1)[0])
        self.assertGreater(ms, 100)                       # ~50 muestras × 10 ms, menos la primera
        self.assertIn("spin_here", report.split(head[0], 1)[1])
        self.assertNotIn("## thread arx-test-idle", report)

    def test_work_that_ended_between_samples_goes_to_what_was_running(self):
        busy = ["guard.py:run", "guard.py:sweep", "rootcheck.py:_read"]
        waiting = ["guard.py:run", "time.py:sleep"]
        self.assertEqual(selfprofile._charged(busy, None), busy)
        self.assertEqual(selfprofile._charged(waiting, busy), busy)
        self.assertIsNone(selfprofile._charged(waiting, None))   # una ráfaga que nadie vio: aparte, no a «sleep»

    def test_each_lambda_has_its_own_name(self):
        frames = {}
        first = lambda: frames.setdefault("a", sys._getframe())   # noqa: E731
        second = lambda: frames.setdefault("b", sys._getframe())  # noqa: E731
        first()
        second()
        a, b = selfprofile._frames_key(frames["a"])[-1], selfprofile._frames_key(frames["b"])[-1]
        self.assertTrue(a.startswith("test_0126_selfprofile_cpu.py:<lambda>@"), a)
        self.assertNotEqual(a, b)

    @unittest.skipUnless(LINUX_CLOCK, "reloj de CPU por hilo: Linux")
    def test_the_thread_clock_is_read_for_real(self):
        me = threading.get_ident()
        a = selfprofile._thread_cpu_ns(me)
        t = time.monotonic()
        while time.monotonic() - t < 0.05:
            pass
        b = selfprofile._thread_cpu_ns(me)
        self.assertIsInstance(a, int)
        self.assertGreater(b - a, 10_000_000)

    def test_without_a_thread_clock_it_falls_back_to_samples(self):
        report = selfprofile.measure(1, hz=20, cpu_ns=lambda ident: None)
        self.assertIn("busy samples", report.splitlines()[1])


if __name__ == "__main__":
    unittest.main()

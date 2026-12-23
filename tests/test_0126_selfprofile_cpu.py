"""rc12 · `arx profile` reparte la CPU de verdad, no muestras «ocupadas».

Al medir la subida de CPU en reposo de rc11 (0,6 → 0,86-1,4 % de un núcleo), el perfilado contaba muestras: una
espera dentro de C (recv, poll) pesaba igual que un cálculo, las lambdas del barrido salían todas como una sola
(«guard.py:<lambda>») y el propio muestreo costaba 2,7 % de un núcleo. Con el reloj de CPU de cada hilo, cada muestra
reparte los nanosegundos gastados desde la anterior; un hilo que no gastó no se recorre."""
import os
import shutil
import sys
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprofile  # noqa: E402

LINUX_CLOCK = hasattr(time, "pthread_getcpuclockid")


def spin_here(stop):
    x = 0
    while not stop.is_set():
        x += 1


def fake_clock(test, on_sleep=None):
    """El reloj y la espera de la medida, propios (sin tocar el módulo time del proceso): cada espera adelanta el reloj
    lo pedido (y hace `on_sleep`, si se da). Así una medida de 1 s a 50 Hz son 50 muestras, cargue lo que cargue la
    máquina: antes, en una CI cargada, a veces solo daba tiempo a una."""
    now = [1000.0]

    def sleep(s):
        if on_sleep is not None:
            on_sleep()
        now[0] = round(now[0] + s, 9)   # al nanosegundo: sin el error acumulado de sumar 0,02 cincuenta veces
    for name, value in (("_clock", lambda: now[0]), ("_sleep", sleep)):
        p = mock.patch.object(selfprofile, name, value)
        p.start()
        test.addCleanup(p.stop)
    return now


class CpuWeighted(unittest.TestCase):
    def test_the_cpu_of_each_thread_goes_to_its_functions(self):
        stop = threading.Event()
        spin = threading.Thread(target=spin_here, args=(stop,), name="arx-test-spin", daemon=True)
        idle = threading.Thread(target=lambda: stop.wait(10), name="arx-test-idle", daemon=True)
        spin.start()
        idle.start()
        ticks = {}

        def fake_cpu_ns(ident):       # el que gira gasta 10 ms por lectura; el que espera, nada
            if ident == spin.ident:
                ticks[ident] = ticks.get(ident, 0) + 10_000_000
                return ticks[ident]
            return 5
        fake_clock(self)
        # /proc fingido: el hilo que gira, 50 ticks de 100 por segundo en la ventana (el 50 % de un núcleo)
        task = iter([{spin.native_id: 0}, {spin.native_id: 50}])
        with mock.patch.object(selfprofile, "_threads_cpu", lambda: next(task)), \
                mock.patch.object(selfprofile, "_process_cpu", lambda: (0, 0)), \
                mock.patch.object(selfprofile, "_clk", lambda: 100):
            try:
                report = selfprofile.measure(1, hz=50, cpu_ns=fake_cpu_ns)
            finally:
                stop.set()
                spin.join(5)
                idle.join(5)
        self.assertIn("CPU clock per thread", report)
        self.assertIn("50.000 %  arx-test-spin", report)
        head = [ln for ln in report.splitlines() if ln.startswith("## thread arx-test-spin")]
        self.assertEqual(len(head), 1, report)
        self.assertIn("ms of CPU", head[0])
        ms = float(head[0].split(": ", 1)[1].split(" ms", 1)[0])
        # el punto de partida, 50 muestras y la del final: lo que reparte es lo que gastó desde el punto de partida
        samples = ticks[spin.ident] // 10_000_000
        self.assertEqual(samples, 52)
        self.assertEqual(ms, (samples - 1) * 10.0)
        self.assertIn("spin_here", report.split(head[0], 1)[1])
        self.assertNotIn("## thread arx-test-idle", report)

    def test_a_single_sample_still_counts_from_the_start(self):
        """Con la máquina cargada el muestreo puede tomar una sola muestra: lo gastado desde el principio de la ventana
        se reparte igual (antes, esa primera muestra solo fijaba el punto de partida y el hilo no salía)."""
        stop = threading.Event()
        spin = threading.Thread(target=spin_here, args=(stop,), name="arx-test-spin", daemon=True)
        spin.start()
        ticks = {}

        def fake_cpu_ns(ident):
            if ident == spin.ident:
                ticks[ident] = ticks.get(ident, 0) + 10_000_000
                return ticks[ident]
            return 5
        now = fake_clock(self)
        with mock.patch.object(selfprofile, "_sleep", lambda s: now.__setitem__(0, now[0] + 5.0)):  # una y se acabó
            try:
                report = selfprofile.measure(1, hz=50, cpu_ns=fake_cpu_ns)
            finally:
                stop.set()
                spin.join(5)
        head = [ln for ln in report.splitlines() if ln.startswith("## thread arx-test-spin")]
        self.assertEqual(len(head), 1, report)
        self.assertEqual(float(head[0].split(": ", 1)[1].split(" ms", 1)[0]), 20.0)   # la muestra y la del final

    def test_a_thread_born_in_the_window_counts_from_zero(self):
        """Un hilo que nace dentro de la ventana: lo que gastó antes de su primera muestra también es de la ventana (su
        reloj de CPU empieza en 0 al nacer). Antes se tomaba su primera lectura como punto de partida y se perdía."""
        stop = threading.Event()
        born = []

        def start_one():
            if not born:
                t = threading.Thread(target=spin_here, args=(stop,), name="arx-test-late", daemon=True)
                t.start()
                born.append(t)

        def fake_cpu_ns(ident):       # el que nace ya gastó 30 ms al verlo por primera vez, y 10 más en cada muestra
            if born and ident == born[0].ident:
                fake_cpu_ns.n = getattr(fake_cpu_ns, "n", 20_000_000) + 10_000_000
                return fake_cpu_ns.n
            return 5
        fake_clock(self, on_sleep=start_one)
        try:
            report = selfprofile.measure(1, hz=10, cpu_ns=fake_cpu_ns)
        finally:
            stop.set()
            for t in born:
                t.join(5)
        head = [ln for ln in report.splitlines() if ln.startswith("## thread arx-test-late")]
        self.assertEqual(len(head), 1, report)
        self.assertEqual(float(head[0].split(": ", 1)[1].split(" ms", 1)[0]), fake_cpu_ns.n / 1e6)   # desde 0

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
        """Se gira hasta que el reloj de CPU de este hilo avanza (por CPU, no por reloj de pared: en una máquina cargada,
        50 ms de pared podían ser menos de 10 ms de CPU)."""
        me = threading.get_ident()
        a = selfprofile._thread_cpu_ns(me)
        self.assertIsInstance(a, int)
        t = time.monotonic()
        while selfprofile._thread_cpu_ns(me) - a < 20_000_000 and time.monotonic() - t < 30:
            pass
        self.assertGreater(selfprofile._thread_cpu_ns(me) - a, 10_000_000)

    def test_without_a_thread_clock_it_falls_back_to_samples(self):
        fake_clock(self)
        report = selfprofile.measure(1, hz=20, cpu_ns=lambda ident: None)
        self.assertIn("busy samples", report.splitlines()[1])

class GateProfile(unittest.TestCase):
    """rc12: el gate (arx-gate) es otro proceso; su CPU en reposo subió en rc11 y no había forma de ver en qué.
    `arx profile --gate` deja su propia petición, que recoge el gate y no el guardián, y su propio informe."""
    def setUp(self):
        import pathlib
        import tempfile
        from arx import config
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.object(config, "state_dir", lambda: d)
        p.start()
        self.addCleanup(p.stop)
        selfprofile._running.clear()
        self.d = d

    def test_each_process_takes_only_its_own_request(self):
        selfprofile.request(30, gate=True)
        self.assertIsNone(selfprofile.pending())                    # el guardián no la ve
        self.assertEqual(selfprofile.pending(gate=True)["seconds"], 30)
        started = []
        with mock.patch.object(selfprofile, "_run", lambda s, gate=False: started.append((s, gate))), \
                mock.patch.object(selfprofile.threading, "Thread",
                                  lambda target, args, kwargs=None, **k: mock.Mock(
                                      start=lambda: target(*args, **(kwargs or {})))):
            self.assertFalse(selfprofile.maybe_start())
            self.assertTrue(selfprofile.maybe_start(gate=True))
        self.assertEqual(started, [(30, True)])

    def test_the_gate_report_has_its_own_name(self):
        with mock.patch.object(selfprofile, "measure", return_value="# gate\n"):
            selfprofile._run(10, gate=True)
        self.assertEqual(selfprofile.last_report(gate=True), ("# gate\n", None))
        self.assertEqual(selfprofile.last_report(), (None, None))    # el del guardián no se pisa
        self.assertTrue(any(f.name.startswith("profile-gate-") for f in self.d.iterdir()))

class Sections(unittest.TestCase):
    """rc12: lo que dura menos que una muestra (los repasos de 2 s del gate, cada detector del barrido) no lo ve el
    muestreo. Cada tramo marcado suma su CPU exacta (reloj de CPU del hilo) y sus llamadas, solo mientras se perfila."""
    def tearDown(self):
        selfprofile._sections_stop()

    def test_off_it_costs_nothing_and_records_nothing(self):
        self.assertIs(selfprofile.section("x"), selfprofile.section("y"))   # el mismo objeto nulo
        with selfprofile.section("x"):
            pass
        self.assertEqual(selfprofile._sections, {})

    def test_on_each_section_adds_its_cpu_and_calls(self):
        selfprofile._sections_start()
        for _ in range(3):
            with selfprofile.section("outer"):
                with selfprofile.section("inner"):
                    t = time.thread_time()   # la CPU de este hilo (la del proceso la suben los demás hilos)
                    while time.thread_time() - t < 0.005:
                        pass
        got = selfprofile._sections_stop()
        self.assertEqual(got["outer"][1], 3)
        self.assertEqual(got["inner"][1], 3)
        self.assertGreaterEqual(got["outer"][0], got["inner"][0])
        self.assertGreater(got["inner"][0], 10_000_000)            # 3 × 5 ms
        with selfprofile.section("after"):
            pass
        self.assertNotIn("after", selfprofile._sections)

    def test_the_report_lists_them(self):
        def work():   # un tramo en cada espera de la medida: siempre cae dentro de la ventana
            with selfprofile.section("gate.every2s"):
                t = time.thread_time()
                while time.thread_time() - t < 0.002:
                    pass
        fake_clock(self, on_sleep=work)
        report = selfprofile.measure(1, hz=20, cpu_ns=lambda i: None)
        self.assertIn("## exact CPU by section", report)
        self.assertIn("gate.every2s", report.split("## exact CPU by section", 1)[1])

    def test_the_guard_marks_each_detector(self):
        from arx.modules import guard
        selfprofile._sections_start()
        guard._quietly(lambda: 1, None)
        got = selfprofile._sections_stop()
        self.assertTrue(any(k.startswith("guard:test_0126_selfprofile_cpu.py:<lambda>@") for k in got), got)

class StateWrites(unittest.TestCase):
    """rc12: el 99 % de lo que se escribía en el disco en reposo era el estado de Arx (~25 ficheros por barrido), y
    cada escritura despierta al gate. El perfilado cuenta las escrituras reales, por fichero y por quién."""
    def test_real_writes_are_counted_by_file_and_caller(self):
        import pathlib
        import tempfile
        from arx import config
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        config.write_json(d / "same.json", {"x": 1})              # ya escrito antes de medir
        n = [0]

        def writer_here():   # en cada espera de la medida: siempre dentro de la ventana
            config.write_json(d / "busy.json", {"i": n[0]})
            config.write_json(d / "same.json", {"x": 1})          # igual que lo ya escrito: no cuenta
            n[0] += 1
        fake_clock(self, on_sleep=writer_here)
        report = selfprofile.measure(1, hz=20, cpu_ns=lambda i: None)
        part = report.split("## state files written", 1)[1].split("\n## ", 1)[0]
        self.assertIn("busy.json", part)
        self.assertIn("writer_here", part)
        self.assertNotIn("same.json", part)
        self.assertEqual(config._write_observers, [])             # se quita al acabar


if __name__ == "__main__":
    unittest.main()

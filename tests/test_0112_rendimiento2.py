"""0.1.2 · rendimiento (cuarta ronda): los manejadores de señales solo apuntan (el SIGTERM del gate y el del guardián
sin su hilo), y los topes del guardián se comparan con lo que instala Arx y con los de los cgroups de encima.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import subprocess  # noqa: E402
import sys  # noqa: E402
import textwrap  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from arx.modules import gate, selfprotect  # noqa: E402

CFG = {"protect": {"enabled": True}}


class TheGateStopHandlerOnlyNotes(unittest.TestCase):
    """R7a: el SIGTERM del gate con el hilo principal dentro de g.stop (su cerrojo, no reentrante) no se queda colgado:
    el manejador solo apunta la señal, y el bucle o el vigía hacen g.stop fuera de él."""

    def test_the_signal_with_the_stop_lock_held(self):
        code = textwrap.dedent(f"""
            import os, signal, sys, time
            os.environ["ARX_LANG"] = "es"
            sys.path.insert(0, {SRC!r})
            from unittest import mock
            from arx.modules import gate
            with mock.patch.object(gate, "_libc", lambda: None):
                g = gate.Gate({{}}, mode="observe")
            gate._stop_on_signals(g)
            with g.stop._cond:                     # lo que tiene el hilo principal dentro de g.stop.set()/wait()
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.2)
            print("apuntada", g.stop_signal == signal.SIGTERM, g.stop.is_set())
            print("parar", gate._take_stop_signal(g), g.stop.at is not None)
        """)
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20,
                           env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.stdout.split("\n")[:2], ["apuntada True False", "parar True True"], r.stderr)

    def test_without_a_signal_nothing_stops(self):
        g = mock.Mock(stop=gate._Stop(), stop_signal=None)
        self.assertFalse(gate._take_stop_signal(g))
        self.assertFalse(g.stop.is_set())


class TheGuardStopHandlerWithoutItsThread(unittest.TestCase):
    """R7b: el SIGTERM del guardián cuando el hilo que decide no está vivo: el manejador solo lo apunta; lo decide
    `poll` (desde el barrido), que antes vuelve a arrancar el hilo, y si no puede, decide allí, fuera del manejador."""

    def setUp(self):
        self.left = []
        self.done = threading.Event()

        def exit_now(code=0, budget=None, first=None):
            self.left.append((code, threading.current_thread().name))
            self.done.set()
            raise SystemExit(code)
        for p in (mock.patch.object(selfprotect, "exit_now", exit_now),
                  mock.patch.object(selfprotect, "guardian_leave_secrets", lambda: None),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None),
                  mock.patch.object(selfprotect, "shutting_down", lambda: True),
                  mock.patch.object(selfprotect.signal, "signal", lambda *a: None)):
            p.start()
            self.addCleanup(p.stop)

    def installed_without_thread(self, starts: bool):
        pol = selfprotect.StopPolicy(CFG)
        with mock.patch.object(selfprotect.threading, "Thread", side_effect=RuntimeError("sin tareas")):
            pol.install()
        self.addCleanup(pol.close)
        self.assertIsNone(pol._thread)
        if not starts:
            p = mock.patch.object(selfprotect.threading, "Thread", side_effect=RuntimeError("sin tareas"))
            p.start()
            self.addCleanup(p.stop)
        return pol

    def test_the_handler_only_notes_it(self):
        pol = self.installed_without_thread(starts=True)
        with mock.patch.object(pol, "decide", side_effect=AssertionError("no se decide en el manejador")):
            pol.on_term(15, None)
        self.assertTrue(pol._pending)
        self.assertEqual(self.left, [])

    def test_the_sweep_starts_the_thread_again_and_it_decides(self):
        pol = self.installed_without_thread(starts=True)
        pol.on_term(15, None)
        selfprotect.poll_stop()
        self.assertTrue(self.done.wait(5))
        self.assertEqual(self.left, [(0, "arx-stop")])

    def test_without_a_thread_at_all_the_sweep_decides(self):
        pol = self.installed_without_thread(starts=False)
        pol.on_term(15, None)
        with self.assertRaises(SystemExit):
            selfprotect.poll_stop()
        self.assertEqual(self.left, [(0, threading.current_thread().name)])

    def test_a_dead_thread_comes_back_without_a_signal(self):
        pol = self.installed_without_thread(starts=True)
        pol.poll()
        self.assertTrue(pol._thread is not None and pol._thread.is_alive())
        self.assertEqual(self.left, [])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · apagado: el SIGTERM del guardián se decide en su propio hilo y la salida no depende del hilo principal.

Antes el manejador decidía en el hilo principal y salía con SystemExit desde donde estuviera ese hilo: un
`except (OSError, SystemExit)` de lo que hacía en ese momento (leer el directorio de estado) lo paraba, el proceso seguía
y systemd esperaba su plazo entero (90 s) en el apagado, con la protección y sin ella. Y si los trabajos de systemd no
se podían leer al llegar la señal, la parada se negaba sin volver a mirar."""
import os
import sys
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprotect  # noqa: E402

CFG = {"protect": {"enabled": True}}


class Base(unittest.TestCase):
    def setUp(self):
        self.left = []
        self.left_from = []
        self.done = threading.Event()

        def exit_now(code=0):
            self.left.append(code)
            self.left_from.append(threading.current_thread().name)
            self.done.set()
            raise SystemExit(code)   # como os._exit, no vuelve (en un hilo, SystemExit lo termina sin ruido)
        for p in (mock.patch.object(selfprotect, "exit_now", exit_now),
                  mock.patch.object(selfprotect, "guardian_leave_secrets", lambda: None),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None),
                  mock.patch.object(selfprotect, "STOP_RECHECK_S", 0.01),
                  mock.patch.object(selfprotect.signal, "signal", lambda *a: None)):
            p.start()
            self.addCleanup(p.stop)

    def policy(self, **kw):
        pol = selfprotect.StopPolicy(CFG, **kw)
        pol.install()
        self.addCleanup(pol.close)
        return pol


class TheSignalOnlyWakesTheDecider(Base):
    def test_a_shutdown_leaves_from_its_own_thread_and_the_main_one_is_not_interrupted(self):
        pol = self.policy()
        with mock.patch.object(selfprotect, "shutting_down", lambda: True):
            pol.on_term(15, None)                     # vuelve enseguida, sin lanzar nada
            self.assertTrue(self.done.wait(5))
        self.assertEqual((self.left, self.left_from, pol.left), ([0], ["arx-stop"], "shutdown"))

    def test_what_the_main_thread_was_doing_cannot_keep_it_from_leaving(self):
        """El caso del apagado colgado: la señal llega mientras el hilo principal está dentro de un
        `except (OSError, SystemExit)`."""
        pol = self.policy()

        def state_dir_lookup():
            try:
                pol.on_term(15, None)                 # aquí antes saltaba el SystemExit, y aquí se quedaba
                time.sleep(0.05)
            except (OSError, SystemExit):
                return "swallowed"
            return "ok"
        with mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.assertEqual(state_dir_lookup(), "ok")
            self.assertTrue(self.done.wait(5))
        self.assertEqual(self.left, [0])

    def test_without_self_protection_it_leaves_as_well(self):
        pol = selfprotect.StopPolicy({})
        pol.install()
        self.addCleanup(pol.close)
        pol.on_term(15, None)
        self.assertTrue(self.done.wait(5))
        self.assertEqual(pol.left, "off")

    def test_without_its_thread_it_decides_in_the_handler(self):
        pol = selfprotect.StopPolicy(CFG)
        with mock.patch.object(selfprotect, "shutting_down", lambda: True), self.assertRaises(SystemExit):
            pol.on_term(15, None)
        self.assertEqual(self.left_from, [threading.current_thread().name])

    def test_a_forked_child_does_not_decide_for_the_guard(self):
        pol = selfprotect.StopPolicy(CFG)
        pol._pid = os.getpid() + 1                    # como si este proceso fuera el hijo de un fork
        codes = []
        with mock.patch.object(selfprotect.os, "_exit", lambda code: codes.append(code)), \
                mock.patch.object(pol, "decide", side_effect=AssertionError("el hijo no decide")):
            pol.on_term(15, None)
        self.assertEqual(codes, [128 + 15])


class ARefusedStopKeepsLooking(Base):
    def setUp(self):
        super().setUp()
        self.recorded = []

    def jobs(self, *answers):
        """Lo que irían diciendo los trabajos de systemd (None: no se pudieron leer); el último se repite."""
        seq = list(answers)

        def read(run=None):
            return seq.pop(0) if len(seq) > 1 else seq[0]
        return read

    def test_jobs_that_could_not_be_read_are_not_a_no(self):
        """Al llegar la señal no se pudo leer; al momento siguiente, es un apagado: se va, sin acusar a nadie."""
        pol = self.policy(record=self.recorded.append, unit="arx.service")
        answers = [None, True]
        with mock.patch.object(selfprotect, "shutting_down", lambda: answers.pop(0) if len(answers) > 1 else answers[0]):
            pol.on_term(15, None)
            self.assertTrue(self.done.wait(5))
        self.assertEqual((pol.left, self.recorded), ("shutdown", []))

    def test_while_systemd_waits_for_the_stop_a_shutdown_seen_later_lets_it_go(self):
        pol = self.policy(record=self.recorded.append, unit="arx.service")
        down = [False, False, False, True]
        pending = "7 arx.service stop running\n"
        with mock.patch.object(selfprotect, "shutting_down", lambda: down.pop(0) if len(down) > 1 else down[0]), \
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs(pending)):
            pol.on_term(15, None)
            self.assertTrue(self.done.wait(5))
        self.assertEqual(pol.left, "shutdown")
        self.assertEqual(len(self.recorded), 1)         # la negativa, que sí lo fue en su momento, se anotó una vez

    def test_a_kill_without_a_pending_stop_is_recorded_and_nothing_is_awaited(self):
        pol = self.policy(record=self.recorded.append, unit="arx.service")
        checks = []
        with mock.patch.object(selfprotect, "shutting_down", lambda: checks.append(1) or False), \
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs("3 apt-daily.service start waiting\n")):
            pol.on_term(15, None)
            deadline = time.monotonic() + 5
            while len(checks) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.1)
        self.assertEqual(self.left, [])
        self.assertEqual([r["kind"] for r in self.recorded], ["self_tamper"])
        self.assertEqual(len(checks), 2)                # la de la señal y una más: sin parada pendiente, se acabó

    def test_a_stop_that_is_not_a_shutdown_stays_refused(self):
        pol = self.policy(record=self.recorded.append, unit="arx.service")
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs("7 arx.service stop running\n")), \
                mock.patch.object(selfprotect, "STOP_RECHECK_MAX_S", 0.2):
            pol.on_term(15, None)
            time.sleep(0.5)
        self.assertEqual(self.left, [])
        self.assertEqual(len(self.recorded), 1)

    def test_a_new_signal_while_looking_is_attended(self):
        pol = self.policy(record=self.recorded.append, unit="arx.service")
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs("7 arx.service stop running\n")):
            pol.on_term(15, None)
            time.sleep(0.05)
            pol.on_term(15, None)
            time.sleep(0.05)
        self.assertEqual(len(self.recorded), 2)
        self.assertEqual(self.left, [])


class Pieces(unittest.TestCase):
    def test_the_pending_stop_of_a_unit(self):
        jobs = "12 poweroff.target start waiting\n7 arx.service stop running\n9 arx-gate.service stop waiting\n"
        self.assertTrue(selfprotect.stop_pending(jobs, "arx.service"))
        self.assertTrue(selfprotect.stop_pending(jobs, "arx-gate.service"))
        self.assertFalse(selfprotect.stop_pending(jobs, "arx-dnsearly.service"))
        self.assertFalse(selfprotect.stop_pending("7 arx.service start waiting\n", "arx.service"))

    def test_its_own_unit_from_its_cgroup(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, True))
        p = os.path.join(d, "cgroup")
        with open(p, "w") as f:
            f.write("0::/system.slice/arx.service\n")
        self.assertEqual(selfprotect.own_unit(p), "arx.service")
        with open(p, "w") as f:
            f.write("0::/user.slice/user-1000.slice/session-3.scope\n")
        self.assertIsNone(selfprotect.own_unit(p))
        self.assertIsNone(selfprotect.own_unit(os.path.join(d, "nope")))

    def test_leaving_saves_what_atexit_saves_flushes_and_exits_with_the_code(self):
        order = []
        with mock.patch.object(selfprotect.atexit, "_run_exitfuncs", lambda: order.append("atexit")), \
                mock.patch.object(selfprotect.sys, "stdout", mock.Mock(flush=lambda: order.append("flush"))), \
                mock.patch.object(selfprotect.sys, "stderr", mock.Mock(flush=lambda: order.append("flush"))), \
                mock.patch.object(selfprotect.os, "_exit", lambda code: order.append(("exit", code))):
            selfprotect.exit_now(0)
        self.assertEqual(order, ["atexit", "flush", "flush", ("exit", 0)])

    def test_a_failure_while_saving_does_not_keep_it_from_leaving(self):
        codes = []

        def broken():
            raise RuntimeError("disco lleno")
        with mock.patch.object(selfprotect.atexit, "_run_exitfuncs", broken), \
                mock.patch.object(selfprotect.os, "_exit", lambda code: codes.append(code)):
            selfprotect.exit_now(0)
        self.assertEqual(codes, [0])


if __name__ == "__main__":
    unittest.main()

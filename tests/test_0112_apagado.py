"""0.1.2 · apagado: el SIGTERM del guardián se decide en su propio hilo y la salida no depende del hilo principal, esté
donde esté (también dentro de un `except (OSError, SystemExit)`), con la protección y sin ella. Si los trabajos de
systemd no se pueden leer al llegar la señal, se vuelve a decidir mientras systemd espera la parada."""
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

        def exit_now(code=0, budget=None, first=None):
            if first is not None:
                first()
            self.left.append(code)
            self.left_from.append(threading.current_thread().name)
            self.done.set()
            raise SystemExit(code)   # como os._exit, no vuelve (en un hilo, SystemExit lo termina sin ruido)
        for p in (mock.patch.object(selfprotect, "exit_now", exit_now),
                  mock.patch.object(selfprotect, "guardian_leave_secrets", lambda: None),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None),
                  mock.patch.object(selfprotect, "STOP_RECHECK_S", 0.01),
                  mock.patch.object(selfprotect.signal, "signal", lambda *a: None),
                  mock.patch.dict(selfprotect._jobs_seen, {"at": float("-inf"), "jobs": None})):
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
        """La señal llega mientras el hilo principal está dentro de un `except (OSError, SystemExit)`."""
        pol = self.policy()

        def state_dir_lookup():
            try:
                pol.on_term(15, None)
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
        pending = [("arx.service", "stop")]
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
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs([("apt-daily.service", "start")])):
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
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs([("arx.service", "stop")])), \
                mock.patch.object(selfprotect, "STOP_RECHECK_MAX_S", 0.2):
            pol.on_term(15, None)
            time.sleep(0.5)
        self.assertEqual(self.left, [])
        self.assertEqual(len(self.recorded), 1)

    def test_a_new_signal_while_looking_is_attended(self):
        pol = self.policy(record=self.recorded.append, unit="arx.service")
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "systemd_jobs", self.jobs([("arx.service", "stop")])):
            pol.on_term(15, None)
            time.sleep(0.05)
            pol.on_term(15, None)
            time.sleep(0.05)
        self.assertEqual(len(self.recorded), 2)
        self.assertEqual(self.left, [])


class Pieces(unittest.TestCase):
    def test_the_pending_stop_of_a_unit(self):
        jobs = [("poweroff.target", "start"), ("arx.service", "stop"), ("arx-gate.service", "stop")]
        self.assertTrue(selfprotect.stop_pending(jobs, "arx.service"))
        self.assertTrue(selfprotect.stop_pending(jobs, "arx-gate.service"))
        self.assertFalse(selfprotect.stop_pending(jobs, "arx-dnsearly.service"))
        self.assertFalse(selfprotect.stop_pending([("arx.service", "start")], "arx.service"))
        for kind in ("restart", "try-restart"):          # por una dependencia, también paran el proceso
            self.assertTrue(selfprotect.stop_pending([("arx.service", kind)], "arx.service"))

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
        with open(p, "w") as f:                        # cgroup v1: la jerarquía name=systemd
            f.write("12:pids:/system.slice/arx.service\n1:name=systemd:/system.slice/arx.service\n0::/\n")
        self.assertEqual(selfprotect.own_unit(p), "arx.service")
        self.assertIsNone(selfprotect.own_unit(os.path.join(d, "nope")))

    def test_leaving_saves_what_atexit_saves_flushes_and_exits_with_the_code(self):
        order = []
        with mock.patch.object(selfprotect.atexit, "_run_exitfuncs", lambda: order.append("atexit")), \
                mock.patch.object(selfprotect.config, "quiesce_writes", lambda budget: order.append("quiesce")), \
                mock.patch.object(selfprotect.sys, "stdout", mock.Mock(flush=lambda: order.append("flush"))), \
                mock.patch.object(selfprotect.sys, "stderr", mock.Mock(flush=lambda: order.append("flush"))), \
                mock.patch.object(selfprotect.os, "_exit", lambda code: order.append(("exit", code))):
            selfprotect.exit_now(0, budget=30, first=lambda: order.append("first"))
        self.assertEqual(order, ["first", "atexit", "quiesce", "flush", "flush", ("exit", 0)])

    def test_a_save_that_hangs_does_not_keep_it_from_leaving_in_its_budget(self):
        exits = []
        gone = threading.Event()

        def fake_exit(code):
            exits.append(code)
            gone.set()
        release = threading.Event()
        self.addCleanup(release.set)
        with mock.patch.object(selfprotect.atexit, "_run_exitfuncs", lambda: release.wait(30)), \
                mock.patch.object(selfprotect.config, "quiesce_writes", lambda budget: None), \
                mock.patch.object(selfprotect.os, "_exit", fake_exit):
            t = threading.Thread(target=selfprotect.exit_now, args=(0, 0.2), daemon=True)
            t.start()
            self.assertTrue(gone.wait(5))               # el plazo sale aunque lo de atexit siga esperando
            self.assertEqual(exits[0], 0)
            release.set()
            t.join(5)

    def test_a_failure_while_saving_does_not_keep_it_from_leaving(self):
        codes = []

        def broken():
            raise RuntimeError("disco lleno")
        with mock.patch.object(selfprotect.atexit, "_run_exitfuncs", broken), \
                mock.patch.object(selfprotect.config, "quiesce_writes", lambda budget: None), \
                mock.patch.object(selfprotect.os, "_exit", lambda code: codes.append(code)):
            selfprotect.exit_now(0, budget=30)
        self.assertEqual(codes[0], 0)


if __name__ == "__main__":
    unittest.main()

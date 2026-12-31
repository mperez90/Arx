"""0.1.2 · rendimiento (cuarta ronda): los manejadores de señales solo apuntan (el SIGTERM del gate y el del guardián
sin su hilo), y los topes del guardián se comparan con lo que instala Arx y con los de los cgroups de encima.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import collections  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import textwrap  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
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

    def test_with_its_thread_the_handler_takes_no_lock(self):
        """R2: con el hilo vivo, el manejador solo apunta y escribe un byte en la tubería (antes Event.set, que toma su
        cerrojo, y ahora el barrido también toca lo apuntado desde el hilo principal)."""
        pol = selfprotect.StopPolicy(CFG)
        pol.install()
        self.addCleanup(pol.close)
        self.assertTrue(pol._thread.is_alive())
        with pol._take:                           # lo que tendría el hilo principal en ese instante
            done = []
            t = threading.Thread(target=lambda: (pol.on_term(15, None), done.append(1)))
            t.start()
            t.join(2)
            self.assertEqual(done, [1])            # el manejador volvió sin esperar a nadie
        self.assertTrue(self.done.wait(5))         # y el hilo que decide, despierto por la tubería, decidió
        self.assertEqual(self.left, [(0, "arx-stop")])

    def test_a_refusal_is_counted_once(self):
        """R2: el barrido y el vigía de la memoria llaman a poll a la vez, sin hilo que decida: se decide una vez."""
        pol = self.installed_without_thread(starts=True)
        calls = []

        def handle(watch=True):
            calls.append(watch)
            time.sleep(0.1)
            return False
        pol._pending = True
        with mock.patch.object(pol, "handle", handle), mock.patch.object(pol, "_start", lambda: None):
            ts = [threading.Thread(target=pol.poll) for _ in range(2)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(2)
        self.assertEqual(calls, [False])

    def test_a_dead_thread_comes_back_without_a_signal(self):
        pol = self.installed_without_thread(starts=True)
        pol.poll()
        self.assertTrue(pol._thread is not None and pol._thread.is_alive())
        self.assertEqual(self.left, [])


class TheTargetIsOnlyTheCallerForProcesses(unittest.TestCase):
    """En los programas del LSM cuyo «destino» es un inodo (ficheros de control de cgroup, mkdir) o un número de
    dispositivo, no hay «el propio proceso»: un proceso con ese pid (buscado a base de fork) pasaba. Sí en los de
    procesos (señales, ptrace), donde el destino es un tgid."""

    @staticmethod
    def self_check(code: bytes) -> bool:
        """¿Lleva un «jeq r9, r8» (quien lo intenta == el destino)?"""
        return any(code[i] == 0x1D and code[i + 1] == (8 << 4 | 9) for i in range(0, len(code), 8))

    def test_files_and_devices_have_no_caller_shortcut(self):
        from arx.modules import bpflsm
        off = {"f_mode": 1, "f_inode": 2, "i_sb": 3, "i_ino": 4, "s_magic": 5, "i_rdev": 6, "kill": 1, "ptrace": 2,
               "tgid": 100}
        for build in (bpflsm.cgfile_program, bpflsm.mkdir_program):
            self.assertFalse(self.self_check(build(off, 3, 4, 5, 6)), build.__name__)
        self.assertFalse(self.self_check(bpflsm.devfile_program(collections.defaultdict(lambda: 8, off), 3, 4, 5, 6)))
        for build in (bpflsm.kill_program, bpflsm.ptrace_program):
            self.assertTrue(self.self_check(build(off, 3, 4, 5)), build.__name__)


class SystemdThawingTheSliceIsNotAnAttack(unittest.TestCase):
    """systemd 25x descongela el slice de encima (escribe 0 en system.slice/cgroup.freeze) cada vez que arranca un
    servicio. El núcleo se lo niega a pid 1 (congelar el slice congelaría a Arx): eso no es un crítico, salvo que
    systemd sí lo esté congelando."""

    def setUp(self):
        import shutil
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sl = os.path.join(self.d, "system.slice")
        os.makedirs(os.path.join(self.sl, "arx.service"))
        for d in (self.d, self.sl):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        open(os.path.join(self.sl, "cgroup.freeze"), "w").close()
        self.ino = os.stat(os.path.join(self.sl, "cgroup.freeze")).st_ino
        # el disco vuelve a dar los números de inodo: lo que otra prueba apuntó con este mismo no cuenta aquí
        seen = mock.patch.object(selfprotect, "_limits_seen", {})
        seen.start()
        self.addCleanup(seen.stop)

    def found(self, state, sender=1, target=None, **more):
        from arx import sdbus
        ev = {"action": "self_denied", "sender": sender, "comm": "systemd", "exe": "/usr/lib/systemd/systemd",
              "uid": 0, "sig": 254, "n": 1, "target": self.ino if target is None else target, "at": 1797781388.0,
              **more}
        with mock.patch.object(sdbus, "show_many", lambda units, props, path=None: {"system.slice":
                                                                                    {"FreezerState": state}}), \
                mock.patch.object(selfprotect, "CGROUP", self.sl), \
                mock.patch.object(selfprotect, "_slice_thaw",
                                  lambda target, root=None, f=selfprotect._slice_thaw: f(target, self.sl)):
            return [(f["sev"], f["kind"]) for f in selfprotect.findings([ev])]

    def test_the_thaw_of_each_start_is_said_quietly(self):
        self.assertEqual(self.found("running"), [("info", "self_tamper")])

    def test_one_read_by_the_gate_is_said_quietly_after_the_machine_restarts(self):
        gone = self.ino + 99999                      # the inode numbers of that boot are no longer the ones of this one
        self.assertEqual(self.found("running", target=gone, thaw="system.slice"), [("info", "self_tamper")])
        self.assertEqual(self.found("running", target=gone), [("crit", "self_tamper")])
        self.assertEqual(self.found("running", target=gone, thaw="system.slice", sender=77), [("crit", "self_tamper")])

    def test_what_the_gate_notes_of_it(self):
        from arx import sdbus
        real = selfprotect._slice_thaw
        a = {"sender": 1, "sig": 254, "target": self.ino}
        for state, want in (("running", {"thaw": "system.slice"}), ("freezing", {})):
            with mock.patch.object(sdbus, "show_many", lambda units, props, path=None, s=state:
                                   {units[0]: {"FreezerState": s}}), \
                    mock.patch.object(selfprotect, "_slice_thaw", lambda t: real(t, self.sl)):
                self.assertEqual(selfprotect._thaw_noted(a), want)
                self.assertEqual(selfprotect._thaw_noted({**a, "sender": 77}), {})
                self.assertEqual(selfprotect._thaw_noted({**a, "sig": 9}), {})

    def test_what_is_known_to_be_usual_has_an_action_of_its_own(self):
        base = {"at": 1797781388.0, "action": "self_denied", "sender": 1, "comm": "systemd", "uid": 0, "sig": 254, "n": 1,
                "target": self.ino + 99999}
        for more in ({"thaw": "arx.slice"}, {"relay_cg": True}, {"limit": "pids.max"}, {"shutdown": True}):
            with self.subTest(more):
                ev = selfprotect._usual_named({**base, **more})
                self.assertEqual(ev["action"], selfprotect.USUAL_ACTION)
                self.assertEqual([f["sev"] for f in selfprotect.findings([ev])], ["info"])
                self.assertEqual(selfprotect.findings([ev]), selfprotect.findings([{**base, **more}]))
                other = {**base, **more, "sender": 77}        # from anyone else, it is what it was
                self.assertEqual(selfprotect._usual_named(other), other)
        self.assertEqual(selfprotect._usual_named(base), base)
        self.assertEqual(selfprotect._usual_named({**base, "sender": 80, "watch_state": True})["action"],
                         selfprotect.USUAL_ACTION)

    def test_the_one_where_the_version_before_lived_too(self):
        own = os.path.join(self.d, "arx.slice")
        os.makedirs(own)
        for n in ("cgroup.controllers", "cgroup.freeze"):
            open(os.path.join(own, n), "w").close()
        from arx import sdbus
        for state, want in (("running", "system.slice"), ("freezing", None)):
            with mock.patch.object(sdbus, "show_many", lambda units, props, path=None, s=state:
                                   {units[0]: {"FreezerState": s}}):
                self.assertEqual(selfprotect._slice_thaw(self.ino, own), want)
                self.assertIsNone(selfprotect._slice_thaw(self.ino + 99999, own))

    def test_a_thaw_still_under_way_is_said_quietly_too(self):
        self.assertEqual(self.found("thawing"), [("info", "self_tamper")])

    def test_when_the_socket_does_not_answer_systemctl_is_asked(self):
        for state, want in (("running", "info"), ("frozen", "crit"), (None, "crit")):
            with self.subTest(state=state), \
                    mock.patch.object(selfprotect, "_systemd_show", lambda unit, props, s=state: {"FreezerState": s}):
                self.assertEqual(self.found(None), [(want, "self_tamper")])

    def test_a_freeze_in_progress_is_still_critical(self):
        self.assertEqual(self.found("freezing"), [("crit", "self_tamper")])

    def test_someone_else_or_another_file_is_still_critical(self):
        self.assertEqual(self.found("running", sender=4242), [("crit", "self_tamper")])
        self.assertEqual(self.found("running", target=self.ino + 99999), [("crit", "self_tamper")])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · el vigilante de los hilos esenciales del gate (threads_vigil).

  · el de fanotify, muerto, saca al gate en el acto (systemd lo vuelve a arrancar);
  · el que atiende conexiones y el de kcover, solo si llevan muertos al menos un latido y nadie los sustituyó;
  · parando a propósito, nada;
  · sin el vigilante vivo, el gate no late (systemd lo arranca otra vez a los WatchdogSec).
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, turns  # noqa: E402


class Dead:
    def is_alive(self):
        return False


class Alive:
    def is_alive(self):
        return True


class TheVigil(unittest.TestCase):
    def run_vigil(self, threads, steps=10, step=0.5):
        clock = [100.0]
        stop = threading.Event()
        exits = []

        def sleep(s):
            clock[0] += step
            if len(exits) or clock[0] > 100.0 + steps * step:
                stop.set()

        def exit_(code):
            exits.append((code, clock[0]))
            stop.set()
        with mock.patch.object(turns, "essentials", lambda: dict(threads)):
            gate.threads_vigil(stop, exit_=exit_, sleep=sleep, now=lambda: clock[0])
        return exits

    def test_fanotify_dead_leaves_at_once(self):
        self.assertEqual(self.run_vigil({"fanotify": Dead()}), [(gate.THREAD_EXIT, 100.0)])

    def test_accept_dead_leaves_after_a_beat(self):
        (code, at), = self.run_vigil({"accept": Dead(), "kcover": Alive()})
        self.assertEqual(code, gate.THREAD_EXIT)
        self.assertGreaterEqual(at - 100.0, gate.WATCHDOG_PING_S)

    def test_a_replaced_one_is_not_dead(self):
        threads = {"accept": Dead()}
        clock = [100.0]
        stop = threading.Event()
        exits = []

        def sleep(s):
            clock[0] += 0.5
            if clock[0] >= 101.0:
                threads["accept"] = Alive()        # lo sustituyeron antes del latido
            if clock[0] > 106.0:
                stop.set()
        with mock.patch.object(turns, "essentials", lambda: dict(threads)):
            gate.threads_vigil(stop, exit_=exits.append, sleep=sleep, now=lambda: clock[0])
        self.assertEqual(exits, [])

    def test_watchdog_and_writer_are_left_to_turns(self):
        self.assertEqual(self.run_vigil({"watchdog": Dead(), "writer": Dead()}), [])

    def test_it_leaves_also_when_it_cannot_say_so(self):
        exits = []
        with mock.patch.object(turns, "essentials", lambda: {"fanotify": Dead()}), \
                mock.patch("builtins.print", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):         # el de verdad ya se fue con os._exit
                gate.threads_vigil(threading.Event(), exit_=exits.append, sleep=lambda s: None)
        self.assertEqual(exits, [gate.THREAD_EXIT])

    def test_stopping_on_purpose_is_not_a_dead_thread(self):
        stop = threading.Event()
        stop.set()
        exits = []
        with mock.patch.object(turns, "essentials", lambda: {"fanotify": Dead()}):
            gate.threads_vigil(stop, exit_=exits.append, sleep=lambda s: None)
        self.assertEqual(exits, [])


class NoBeatWithoutTheVigil(unittest.TestCase):
    def test_the_main_thread_checks_it_before_each_beat(self):
        keeper = mock.Mock(accept_ok=lambda: True)
        going = threading.Event()        # otra prueba del mismo proceso puede haber dejado la suya parando
        with mock.patch.dict(gate._vigil, {"thread": Alive(), "stop": going}), \
                mock.patch.dict(gate._giving_up, {"done": False}):
            self.assertTrue(gate._beats(keeper))
        with mock.patch.dict(gate._vigil, {"thread": Dead(), "stop": going}), \
                mock.patch.dict(gate._giving_up, {"done": False}):
            self.assertFalse(gate._beats(keeper))

    def test_stopping_on_purpose_keeps_the_beat(self):
        stop = __import__("threading").Event()
        stop.set()
        with mock.patch.dict(gate._vigil, {"thread": Dead(), "stop": stop}):
            self.assertTrue(gate._vigil_ok())

    def test_the_first_beat_starts_it(self):
        stop = threading.Event()
        self.addCleanup(stop.set)
        with mock.patch.dict(gate._vigil, {"thread": None, "stop": stop}), \
                mock.patch.object(turns, "essentials", lambda: {}):
            self.assertTrue(gate._vigil_ok())
            t = gate._vigil["thread"]
            self.assertEqual(t.name, "arx-gate-vigil")
            self.assertTrue(t.daemon)
        stop.set()
        t.join(2)


if __name__ == "__main__":
    unittest.main()

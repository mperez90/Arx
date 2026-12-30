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


class ForTheLoop(unittest.TestCase):
    """El bucle espera al núcleo más que un latido: late el vigilante por él, hasta KERNEL_STEP_MAX_S."""

    def setUp(self):
        self.sent = []
        self.keeper = mock.Mock()
        self.keeper.accept_ok.return_value = True
        self.inside = [True]
        for p in (mock.patch.dict(gate._beat, {"thread": threading.current_thread(), "at": 100.0, "keeper": self.keeper,
                                               "stood": 0.0}),
                  mock.patch.dict(gate._giving_up, {"done": False}),
                  mock.patch.object(gate, "_sd_notify", self.sent.append),
                  mock.patch.object(gate, "_in_the_kernel", lambda t: self.inside[0])):
            p.start()
            self.addCleanup(p.stop)

    def until(self, seconds, step=0.5):
        now, at = 100.0, []
        while now < 100.0 + seconds:
            now += step
            if gate.stand_in(now):
                at.append(now - 100.0)
        return at

    def test_it_beats_while_the_kernel_works_and_no_longer(self):
        at = self.until(200)
        self.assertEqual(at[0], 2 * gate.WATCHDOG_PING_S)
        self.assertLessEqual(at[-1], gate.KERNEL_STEP_MAX_S)
        self.assertGreater(at[-1], gate.KERNEL_STEP_MAX_S - 10)
        self.assertLessEqual(max(b - a for a, b in zip(at, at[1:])), 3.0)       # muy por debajo de WatchdogSec
        self.assertEqual(self.sent, ["WATCHDOG=1"] * len(at))
        self.assertEqual(self.keeper.alive.call_count, len(at))

    def test_a_loop_stuck_elsewhere_is_left_to_systemd(self):
        self.inside[0] = False
        self.assertEqual(self.until(60), [])

    def test_a_deaf_gate_or_one_that_gives_up_does_not_beat(self):
        self.keeper.accept_ok.return_value = False
        self.assertEqual(self.until(30), [])
        self.keeper.accept_ok.return_value = True
        with mock.patch.dict(gate._giving_up, {"done": True}):
            self.assertEqual(self.until(30), [])

    def test_a_loop_that_beats_needs_nobody(self):
        gate.beat(self.keeper, now=100.0)
        self.assertFalse(gate.stand_in(103.0))
        gate.beat_between(108.0)
        self.assertFalse(gate.stand_in(111.0))
        other = threading.Thread(target=gate.beat_between, args=(500.0,))        # otro hilo no habla por el bucle
        other.start()
        other.join(5)
        self.assertEqual(gate._beat["at"], 108.0)

    def test_what_is_kept_in_the_kernel_hears_it_too(self):
        with mock.patch.object(gate.kept, "beat_due") as due:
            at = self.until(20)
            self.assertEqual(due.call_count, len(at))
            gate.beat(self.keeper, now=300.0)
            gate.beat_between(302.0)
            self.assertEqual(due.call_count, len(at) + 1)

    def test_the_vigil_asks_it_each_round(self):
        stop, asked = threading.Event(), []

        def sleep(s):
            if len(asked) >= 3:
                stop.set()

        def stand_in(now):
            asked.append(now)
            raise ValueError("x")                # lo que falle aquí no deja al gate sin vigilante
        with mock.patch.object(gate, "stand_in", stand_in), mock.patch.object(turns, "essentials", lambda: {}):
            gate.threads_vigil(stop, exit_=self.fail, sleep=sleep, now=lambda: 1.0)
        self.assertEqual(asked, [1.0] * 3)


class InTheKernel(unittest.TestCase):
    def test_during_a_long_order_and_only_then(self):
        from arx.modules import bpflsm
        me, seen = threading.current_thread(), []
        fake = mock.Mock()
        fake.syscall.side_effect = lambda *a: seen.append(bpflsm.in_the_kernel(me.ident)) or 3
        with mock.patch.object(bpflsm, "_libc", fake), mock.patch.object(bpflsm.platform, "machine", lambda: "x86_64"):
            bpflsm._sys(28, b"\0" * 16)
            bpflsm._sys(1, b"\0" * 16)
            fake.syscall.side_effect = lambda *a: seen.append(bpflsm.in_the_kernel(me.ident)) or -1
            with self.assertRaises(bpflsm.BpfError):
                bpflsm._sys(28, b"\0" * 16)
        self.assertEqual(seen, [True, False, True])
        self.assertFalse(bpflsm.in_the_kernel(me.ident))

    def test_a_wait_that_nothing_interrupts(self):
        from arx.modules import arxprog
        me = threading.current_thread()
        for state, want in ((b"D", True), (b"I", True), (b"S", False), (b"R", False)):
            with mock.patch.object(arxprog, "stat_fields", lambda p, s=state: [s, b"1"]):
                self.assertIs(gate._in_the_kernel(me), want, state)
        with mock.patch.object(arxprog, "stat_fields", side_effect=OSError(2, "no")):
            self.assertFalse(gate._in_the_kernel(me))
        self.assertFalse(gate._in_the_kernel(None))


if __name__ == "__main__":
    unittest.main()

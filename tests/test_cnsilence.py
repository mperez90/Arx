"""¿Sigue contando el núcleo los procesos que nacen? (cnsilence, y lo que hacen con ello los dos lectores del conector)."""
import errno
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import born, cnsilence, doctor, execwatch, privwatch, procid, procring  # noqa: E402
from arx.modules.response import tier1  # noqa: E402


def fork_msg(child, parent=1, thread_of=None, ns=0):
    tgid = child if thread_of is None else thread_of
    body = struct.pack("=IIIIHH", 1, 1, 0, 0, 40, 0) + struct.pack("=IIQ", 0x1, 0, ns) + struct.pack("=IIII", parent, parent, child, tgid)
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


class Kernel:
    """El conector: un contador de nacimientos, uno de quién escucha, y a cada conexión suscrita su copia de cada aviso."""

    def __init__(self):
        self.n, self.listeners, self.socks, self.now, self.threads = 100, 0, [], 1000.0, 0
        self.room = True

    def fork(self, n=1, thread_of=None):
        for _ in range(n):
            self.n += 1
            if self.listeners > 0:
                for s in self.socks:
                    s.queue.append(fork_msg(self.n, thread_of=thread_of))

    def untold(self):
        """Uno de cuyo aviso no hubo sitio."""
        self.n += 1

    def thread(self, **kw):
        kernel = self

        class T:
            def start(self):
                if not kernel.room:
                    raise RuntimeError("can't start new thread")
                kernel.threads += 1
                kernel.fork(thread_of=os.getpid())
        return T()

    def subscribe(self):
        s = Sock(self)
        ask(s)
        return s


class Sock:
    def __init__(self, kernel):
        self.kernel, self.queue, self.closed = kernel, [], False
        kernel.socks.append(self)

    def close(self):
        self.closed = True
        self.kernel.socks.remove(self)

    def settimeout(self, _s):
        pass


def ask(sock, times=1):
    sock.kernel.listeners += times


class Base(unittest.TestCase):
    def setUp(self):
        self.k = Kernel()
        cnsilence.reset()
        self.addCleanup(cnsilence.reset)
        for name, value in (("clock", lambda: self.k.now), ("_told_here", lambda: True),
                            ("_waiting", lambda sock, seconds=0.0: bool(sock.queue)),
                            ("procid", types.SimpleNamespace(births=lambda: self.k.n)),
                            ("time", types.SimpleNamespace(time=lambda: 1.8e9 + self.k.now, monotonic=lambda: self.k.now,
                                                            strftime=time.strftime, gmtime=time.gmtime)),
                            ("threading", types.SimpleNamespace(Thread=self.k.thread))):
            p = mock.patch.object(cnsilence, name, value)
            p.start()
            self.addCleanup(p.stop)

    def ear(self, name="exec", review=None):
        self.reviews = []
        e = cnsilence.Ear(name, ask, self.k.subscribe, review or (lambda since: self.reviews.append(since) or 2))
        e.sock = self.k.subscribe()
        return e

    def beat(self, *ears, s=5.0):
        """Un latido: cada lector lee lo que tenga, y si no tiene nada, lo comprueba."""
        self.k.now += s
        for e in ears:
            if e.sock.queue:
                e.sock.queue.clear()
                e.heard()
            else:
                e.sock = e.quiet(e.sock)


class Hears(Base):
    def test_with_nothing_born_it_does_not_try(self):
        e = self.ear()
        for _ in range(10):
            self.beat(e)
        self.assertEqual((self.k.threads, cnsilence.findings()), (0, []))

    def test_without_the_count_it_does_not_try(self):
        e = self.ear()
        with mock.patch.object(cnsilence.procid, "births", lambda: None):
            for _ in range(3):
                self.beat(e)
        self.assertEqual((self.k.threads, e.deaf, cnsilence.findings()), (0, False, []))

    def test_one_whose_notice_did_not_fit_is_one_try_and_no_finding(self):
        e = self.ear()
        for _ in range(3):
            self.k.untold()
        self.beat(e)
        self.assertEqual(self.k.threads, 1)
        for _ in range(6):
            self.beat(e)
        self.assertEqual((self.k.threads, cnsilence.findings(), e.deaf), (1, [], False))

    def test_a_long_suspension_is_not_silence(self):
        e = self.ear()
        self.k.fork(3)
        self.beat(e, s=8 * 3600)
        self.k.untold()
        self.beat(e, s=8 * 3600)
        self.beat(e)
        self.assertEqual((cnsilence.findings(), self.reviews), ([], []))

    def test_without_room_for_a_thread_nothing_is_said(self):
        e = self.ear()
        self.k.room = False
        self.k.untold()
        for _ in range(4):
            self.beat(e)
        self.assertEqual((cnsilence.findings(), e.deaf), ([], False))

    def test_where_the_kernel_never_tells_nothing_is_said(self):
        self.k.listeners = -10**9
        e = self.ear()
        with mock.patch.object(cnsilence, "_told_here", lambda: False):
            for _ in range(3):
                self.k.fork()
                self.beat(e)
        self.assertEqual((cnsilence.findings(), e.deaf, self.k.threads), ([], False, 0))      # ni se prueba: allí nunca llegaría

    def test_one_notice_lost_for_lack_of_memory_is_not_silence(self):
        e = self.ear()
        self.k.untold()
        real, tries = self.k.fork, []

        def fork(n=1, thread_of=None):
            tries.append(1)
            if len(tries) == 1:
                self.k.n += 1
            else:
                real(n, thread_of)
        self.k.fork = fork
        self.beat(e)
        self.assertEqual((len(tries), e.deaf, cnsilence.findings()), (2, False, []))

    def test_the_tries_of_the_readers_do_not_make_them_try_again(self):
        a, b = self.ear("exec"), self.ear("credentials")
        self.k.untold()
        for _ in range(6):
            self.beat(a, b)
        self.assertEqual((self.k.threads, a.deaf, b.deaf), (1, False, False))

    @mock.patch.object(cnsilence, "_tries", [0])
    def test_a_try_of_one_is_not_a_birth_for_the_other(self):
        e, seen, fork = self.ear(), [], self.k.fork
        self.k.untold()
        self.k.fork = lambda **kw: (fork(**kw), seen.append(cnsilence.births()))       # el otro lector mira en medio
        self.beat(e)
        self.beat(e)
        self.assertEqual((seen, cnsilence.births(), cnsilence._tries), ([101], 101, [1]))
        self.k.room = False
        self.k.untold()
        self.beat(e)
        self.assertEqual((cnsilence.births(), cnsilence._tries), (102, [1]))           # sin sitio para el hilo no se cuenta

    def test_a_short_wait_is_not_a_beat(self):
        e = self.ear()
        self.k.untold()
        for _ in range(4):
            self.beat(e, s=1.0)
        self.assertEqual(self.k.threads, 0)


class Silence(Base):
    def silence(self, e, depth=1):
        self.k.fork()
        self.beat(e)
        cnsilence.findings()
        self.k.listeners = 1 - depth
        self.k.fork(4)

    def test_it_asks_again_checks_what_was_born_and_says_it_once(self):
        e = self.ear()
        self.silence(e)
        heard = self.k.now
        self.beat(e)
        self.assertEqual(self.reviews, [heard])
        self.assertGreater(self.k.listeners, 0)
        first = cnsilence.findings()
        self.assertEqual([(f["sev"], f["kind"]) for f in first], [("high", "sensor_loss")])
        self.assertIn("sigue", first[0]["detail"])
        self.assertIsNotNone(cnsilence.silent_s())
        self.assertEqual(cnsilence.status()["deaf"], ["exec"])
        self.beat(e)
        last = cnsilence.findings()
        self.assertEqual(self.reviews, [heard, heard])
        self.assertIn("vuelve", last[0]["detail"])
        self.assertEqual(last[0]["fp_key"], first[0]["fp_key"])
        self.assertEqual((last[0]["target"]["checked"], last[0]["target"]["readers"]), (2, ["exec"]))
        self.assertEqual(last[0]["target"]["born"], 4)
        self.beat(e)
        self.assertEqual((cnsilence.findings(), cnsilence.silent_s(), cnsilence.status()["deaf"]), ([], None, []))

    def test_it_insists_more_each_time_with_a_new_connection(self):
        e = self.ear()
        self.silence(e, depth=3000)
        old = e.sock
        for _ in range(5):
            self.beat(e)
        self.assertTrue(old.closed)
        self.assertEqual((e.deaf, len(self.k.socks), e.asks), (False, 1, 1))

    def test_what_is_born_while_it_lasts_is_checked_too(self):
        e = self.ear()
        self.silence(e, depth=10**9)
        self.beat(e)
        n = len(self.reviews)
        self.k.fork(2)
        self.beat(e)
        self.assertEqual(len(self.reviews), n + 1)
        self.beat(e)
        self.assertEqual(len(self.reviews), n + 1)
        self.assertEqual(len({f["fp_key"] for _ in range(3) for f in cnsilence.findings()}), 1)

    def test_a_connection_that_fails_is_replaced(self):
        e = self.ear()
        self.silence(e, depth=10**9)
        old = e.sock

        def refuse(_sock, _times=1):
            raise OSError(errno.ENOTCONN, "x")
        e.ask = refuse
        self.beat(e)
        self.assertTrue(old.closed)
        self.assertIsNot(e.sock, old)

    def test_without_another_connection_it_keeps_the_one_it_has(self):
        e = self.ear()
        self.silence(e, depth=10**9)
        old = e.sock
        with mock.patch.object(e, "subscribe", side_effect=OSError(errno.EMFILE, "x")):
            self.beat(e)
        self.assertIs(e.sock, old)
        self.assertFalse(old.closed)

    def test_two_readers_are_one_episode(self):
        a, b = self.ear("exec"), self.ear("credentials")
        self.k.fork()
        self.beat(a, b)
        self.k.listeners = -10**9
        self.k.fork()
        self.beat(a, b)
        got = cnsilence.findings()
        self.assertEqual((len(got), got[0]["target"]["readers"]), (1, ["exec", "credentials"]))
        self.k.listeners = 1
        self.k.fork()
        self.beat(a)
        self.assertIsNotNone(cnsilence.silent_s())   # el otro aún no oye
        self.beat(b)
        self.assertIsNone(cnsilence.silent_s())

    def test_soon_after_is_the_same_episode_and_later_is_another(self):
        e = self.ear()
        keys = []
        for wait in (0, 60, 3600):
            self.k.now += wait
            self.silence(e)
            self.beat(e)
            self.beat(e)
            keys.append(cnsilence.findings()[0]["fp_key"])
        self.assertEqual(keys[0], keys[1])
        self.assertNotEqual(keys[1], keys[2])

    def test_it_says_how_many_were_born(self):
        e = self.ear()
        self.k.listeners = -10**9
        self.k.fork(13)
        self.beat(e)
        (f,) = cnsilence.findings()
        self.assertEqual(f["target"]["born"], 13)              # sin los hilos con que se probó el lector
        self.assertIn("13 procesos e hilos nacieron entretanto", f["detail"])

    def test_never_heard_where_it_should_is_said(self):
        self.k.listeners = -10**9
        e = self.ear()
        self.k.fork()
        self.beat(e)
        self.assertEqual(len(cnsilence.findings()), 1)

    def test_what_was_heard_once_is_expected(self):
        e = self.ear()
        self.silence(e)
        with mock.patch.object(cnsilence, "_told_here", lambda: False):
            self.beat(e)
        self.assertEqual(len(cnsilence.findings()), 1)


class Unseen(Base):
    def setUp(self):
        super().setUp()
        self.proc = tempfile.mkdtemp(prefix="arx-cns-")
        self.addCleanup(shutil.rmtree, self.proc, True)
        born._alive.clear()
        born._state.update(since=None, lost=0, events=0)
        self.addCleanup(born._alive.clear)
        self.addCleanup(born._state.update, since=None)
        self.mono = 500.0
        real = born.missed
        for target, name, value in ((born, "_boot_offset_ns", lambda: 0), (born, "missed", lambda: real(self.proc)),
                                    (cnsilence.time, "monotonic", lambda: self.mono)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        born.feed(b"", now=500.0)
        self.u = cnsilence.Unseen()
        self.sock = types.SimpleNamespace(queue=[])

    def process(self, pid, at, state="S"):
        os.makedirs(os.path.join(self.proc, str(pid)))
        fields = [state, "1"] + ["0"] * 17 + [str(int(at * born.CLK_TCK))] + ["0"] * 5
        with open(os.path.join(self.proc, str(pid), "stat"), "w", encoding="ascii", newline="\n") as f:
            f.write(f"{pid} (a b) c) " + " ".join(fields))
        self.k.n += 1

    def look(self, after=20.0):
        self.mono += after
        return self.u.look(self.sock)

    def test_a_process_without_notice_is_found_once(self):
        self.process(200, 510.0)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.look(2.0), [200])
        got = cnsilence.findings()
        self.assertEqual([(f["sev"], f["kind"], f["target"]["born"]) for f in got], [("med", "sensor_loss", 1)])
        self.assertIn("pid 200", got[0]["detail"])
        self.process(201, 530.0)
        born.feed(fork_msg(201), now=530.0)
        self.assertEqual([self.look() for _ in range(4)], [[]] * 4)
        self.assertEqual(cnsilence.findings(), [])

    def test_its_notice_may_still_be_in_the_queue(self):
        self.process(200, 510.0)
        self.look()
        self.sock.queue.append(fork_msg(200))
        self.assertEqual(self.look(2.0), [])
        born.feed(self.sock.queue.pop(), now=523.0)
        self.assertEqual([self.look(2.0), self.look(), self.look(2.0)], [[], [], []])
        self.assertEqual(cnsilence.findings(), [])

    def test_it_waits_for_the_notice_to_leave(self):
        self.process(200, 510.0)
        self.look()
        self.assertEqual(self.look(0.2), [])
        self.assertEqual(self.look(1.0), [200])

    def test_what_was_there_before_or_has_ended_is_not_missing(self):
        self.process(200, 400.0)
        self.process(201, 510.0, state="Z")
        self.process(202, 500.5)
        self.assertEqual([self.look(), self.look(2.0)], [[], []])

    def test_a_full_book_cannot_tell(self):
        self.process(200, 510.0)
        with mock.patch.object(born, "MAX", 3):
            for pid in (300, 301, 302):
                born.feed(fork_msg(pid), now=505.0)
            self.assertEqual([self.look(), self.look(2.0)], [[], []])

    def test_another_process_with_the_same_pid_is_not_the_one_found(self):
        self.process(200, 510.0)
        self.look()
        shutil.rmtree(os.path.join(self.proc, "200"))
        self.process(200, 520.0)
        self.assertEqual(self.look(2.0), [])

    def test_it_does_not_look_if_nothing_was_born(self):
        self.look()
        with mock.patch.object(born, "missed", side_effect=AssertionError):
            self.look()

    def test_looking_takes_a_hundredth_of_the_time_at_most(self):
        def slow():
            self.mono += 2.0
            return {}
        with mock.patch.object(born, "missed", side_effect=slow) as missed:
            for n in range(20):
                self.k.n += 1
                self.look()
        self.assertLessEqual(missed.call_count, 3)


class Readers(unittest.TestCase):
    """Lo que hacen los lectores con lo que `cnsilence` les dice."""

    def setUp(self):
        cnsilence.reset()
        self.addCleanup(cnsilence.reset)

    def run_exec(self, steps, ear, unseen=None):
        sock = mock.Mock()
        sock.recv.side_effect = steps

        def stop():
            execwatch._gen[0] += 1
            raise TimeoutError
        steps.append(None)
        real = sock.recv.side_effect
        it = iter(steps[:-1])

        def recv(_n):
            step = next(it, None)
            if step is None:
                stop()
            if isinstance(step, BaseException):
                raise step
            return step
        del real
        sock.recv.side_effect = recv
        with mock.patch.object(cnsilence, "Ear", return_value=ear), \
                mock.patch.object(cnsilence, "Unseen", return_value=unseen or mock.Mock(look=mock.Mock(return_value=[]))), \
                mock.patch.object(born, "feed"), mock.patch.object(born, "lost"), mock.patch.object(procring, "lost"), \
                mock.patch.object(privwatch, "has_reader", return_value=True):
            execwatch._listen(sock, "", lambda: False)
        return sock

    def test_the_exec_reader_says_what_it_hears_and_when_it_does_not(self):
        ear = mock.Mock(ever=False, deaf=False)
        ear.quiet.side_effect = lambda s: s
        self.run_exec([b"", OSError(errno.ENOBUFS, "x"), TimeoutError()], ear)
        self.assertEqual(ear.heard.call_count, 2)
        self.assertEqual(ear.quiet.call_count, 2)

    def test_the_exec_reader_goes_on_with_the_new_connection(self):
        new = mock.Mock()

        def recv(_n):
            execwatch._gen[0] += 1
            return b""
        new.recv.side_effect = recv
        ear = mock.Mock(ever=False, deaf=False)
        ear.quiet.side_effect = lambda s: new
        self.run_exec([TimeoutError()], ear)
        self.assertEqual(new.recv.call_count, 1)

    def test_what_started_unseen_is_judged_as_an_exec(self):
        ear = mock.Mock(ever=True, deaf=False)
        ear.quiet.side_effect = lambda s: s
        unseen = mock.Mock(look=mock.Mock(side_effect=[[41, 42], []]))
        with mock.patch.object(execwatch, "_judge") as judge, mock.patch.object(privwatch, "lost") as lost:
            self.run_exec([b""], ear, unseen)
        self.assertEqual(judge.call_args.args[0], [41, 42])
        self.assertEqual(lost.call_count, 1)

    def test_while_it_does_not_hear_it_does_not_look_for_single_ones(self):
        for ever, deaf in ((False, False), (True, True)):
            ear = mock.Mock(ever=ever, deaf=deaf)
            ear.quiet.side_effect = lambda s: s
            unseen = mock.Mock(look=mock.Mock(return_value=[41]))
            self.run_exec([b""], ear, unseen)
            self.assertEqual(unseen.look.call_count, 0)

    def catch_up(self, starts, seen=None, exe=lambda p: "/usr/bin/x", reader=True):
        ticks = {p: int(s * born.CLK_TCK) for p, s in starts.items()}
        with mock.patch.object(execwatch.os, "listdir", return_value=[str(p) for p in starts] + ["self"]), \
                mock.patch.object(execwatch.os, "readlink", side_effect=lambda p: exe(int(p.split("/")[2]))), \
                mock.patch.object(execwatch, "_stat", side_effect=lambda p: (1, ticks[p])), \
                mock.patch.object(execwatch, "_observe"), mock.patch.object(execwatch, "_on_exec") as on_exec, \
                mock.patch.object(born, "lost") as b, mock.patch.object(procring, "lost") as p, \
                mock.patch.object(privwatch, "has_reader", return_value=reader), \
                mock.patch.object(privwatch, "lost"):
            n = execwatch._catch_up(100.0, "", None, {} if seen is None else seen)
        self.assertEqual((b.call_count, p.call_count), (1, 0 if reader else 1))   # el anillo es de quien lo alimenta
        return n, [c.args[0] for c in on_exec.call_args_list]

    def test_what_was_born_since_is_judged_in_order_of_birth(self):
        self.assertEqual(self.catch_up({7: 50.0, 9: 140.0, 8: 120.0, 6: 99.5}), (3, [6, 8, 9]))
        self.assertEqual(self.catch_up({7: 50.0, 9: 140.0, 8: 120.0}, reader=False), (2, [8, 9]))

    def test_each_program_is_judged_once_while_it_lasts(self):
        seen = {}
        self.assertEqual(self.catch_up({8: 120.0}, seen)[1], [8])
        self.assertEqual(self.catch_up({8: 120.0, 9: 121.0}, seen)[1], [9])
        self.assertEqual(self.catch_up({8: 120.0, 9: 121.0}, seen, exe=lambda p: f"/usr/bin/{p}")[1], [8, 9])

    def test_the_credentials_reader(self):
        ear = mock.Mock()
        new = mock.Mock()
        new.recv.side_effect = [b"dos"]
        ear.quiet.return_value = new
        sock = mock.Mock()
        sock.recv.side_effect = [b"uno", OSError(errno.ENOBUFS, "x"), TimeoutError()]
        turns = iter([False] * 4 + [True])
        with mock.patch.object(cnsilence, "Ear", return_value=ear), mock.patch.object(privwatch, "feed") as feed, \
                mock.patch.object(privwatch, "lost") as lost:
            privwatch._read_loop(sock, None, stop=lambda: next(turns))
        self.assertEqual([c.args[0] for c in feed.call_args_list], [b"uno", b"dos"])
        self.assertEqual((ear.heard.call_count, ear.quiet.call_count), (3, 1))
        self.assertEqual(lost.call_args_list, [mock.call(None), mock.call(None, again=True)])    # y otra con la cola vacía
        self.assertEqual(sock.settimeout.call_args_list, [mock.call(cnsilence.BEAT_S), mock.call(0.0)])
        new.settimeout.assert_called_once_with(cnsilence.BEAT_S)

    def test_a_new_connection_waits_like_the_one_before(self):
        sock, new = mock.Mock(), mock.Mock()
        sock.recv.side_effect = [b"uno", TimeoutError()]
        new.recv.side_effect = [b"dos"]
        turns = iter([False] * 3 + [True])
        with mock.patch.object(cnsilence, "Ear", return_value=mock.Mock(quiet=lambda s: new)), \
                mock.patch.object(privwatch, "feed") as feed:
            privwatch._read_loop(sock, None, stop=lambda: next(turns))
        self.assertEqual([c.args[0] for c in feed.call_args_list], [b"uno", b"dos"])
        for s in (sock, new):
            s.settimeout.assert_called_once_with(cnsilence.BEAT_S)

    def test_the_credentials_reader_replaces_a_connection_that_fails(self):
        sock, new = mock.Mock(), mock.Mock()
        sock.recv.side_effect = OSError(errno.EBADF, "x")
        new.recv.side_effect = [b"x"]
        turns = iter([False] * 4 + [True])
        with mock.patch.object(cnsilence, "Ear"), mock.patch.object(privwatch, "feed") as feed, \
                mock.patch.object(privwatch, "lost") as lost, mock.patch.object(privwatch, "_subscribe", return_value=new), \
                mock.patch.object(privwatch.time, "sleep") as sleep:
            privwatch._read_loop(sock, None, stop=lambda: next(turns))
        self.assertEqual((sleep.call_count, lost.call_count, feed.call_count), (3, 1, 1))
        self.assertTrue(sock.close.called)

    def test_the_request_goes_as_many_times_as_asked(self):
        for mod in (execwatch, privwatch):
            sock = mock.Mock()
            sock.getsockname.return_value = (77, 1)
            mod._ask(sock, 5)
            self.assertEqual(sock.send.call_count, 5)

    def test_there_is_nothing_to_slow_down(self):
        text, revert = tier1._respond_sensor_loss({}, {"readers": ["exec"]}, None, 10)
        self.assertIsNone(revert)
        self.assertIn("solo aviso", text)

    def test_the_sweep_collects_it(self):
        import inspect

        from arx.modules import guard
        self.assertIn("_quietly(cnsilence.findings, [])", inspect.getsource(guard.sweep))

    def test_the_doctor_says_it(self):
        from arx.modules import guard
        for deaf, status in ((["exec"], doctor.FAIL), ([], doctor.OK)):
            process = {"mode": "notif", "connector": {"deaf": deaf}, "capture": {"mode": "notif"}}
            with mock.patch.object(guard, "watch_status", return_value={"process": process}), \
                    mock.patch.object(doctor, "_watch_status", return_value=doctor.OK):
                self.assertEqual(doctor.check_exec_watch({})["status"], status)


class Here(unittest.TestCase):
    def test_another_pid_space_or_a_kernel_without_them_is_not_told(self):
        for ino, text, want in ((cnsilence.INIT_PID_NS, "Name ID\ncn_proc 1:1\n", True), (cnsilence.INIT_PID_NS, "Name ID\n", False),
                                (4026532200, "Name ID\ncn_proc 1:1\n", False)):
            with mock.patch.object(cnsilence.os, "stat", return_value=types.SimpleNamespace(st_ino=ino)), \
                    mock.patch("builtins.open", mock.mock_open(read_data=text)):
                self.assertEqual(cnsilence._told_here(), want)

    def test_who_has_been_born(self):
        d = tempfile.mkdtemp(prefix="arx-cns-")
        self.addCleanup(shutil.rmtree, d, True)

        def there(name, text):
            with open(f"{d}/{name}", "w", encoding="ascii", newline="\n") as f:
                f.write(text)
        there("loadavg", "0.00 0.01 0.05 2/345 6789\n")
        with mock.patch.object(procid, "PROC", d), mock.patch.object(cnsilence, "_tries", [3]):
            self.assertIsNone(cnsilence.births())
            for text, want in (("cpu  1 2\nintr 9 0\nctxt 5\nprocesses 70\nprocs_running 2\n", 70), ("processes 71\n", 71),      # con el mismo último pid
                               ("cpu  1 2\n", None), ("processes x\n", None), ("processes \n", None)):
                there("stat", text)
                self.assertEqual((procid.births(), cnsilence.births()), (want, want and want - 3))

    def test_a_real_thread_start_is_seen_by_poll(self):
        import socket
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.assertFalse(cnsilence._waiting(a))
        b.send(b"x")
        self.assertTrue(cnsilence._waiting(a))
        self.assertIs(cnsilence.threading, threading)


def run_filter(prog, data):
    """Lo que hace el núcleo con un filtro clásico: cuántos bytes deja pasar de ese aviso (0: lo descarta)."""
    ins = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    a = x = pc = 0
    while True:
        code, jt, jf, k = ins[pc]
        pc += 1
        if code == 0x20:
            if k + 4 > len(data):
                return 0
            a = struct.unpack_from("!I", data, k)[0]
        elif code == 0x80:
            a = len(data)
        elif code == 0x07:
            x = a
        elif code in (0x15, 0x1D):
            pc += jt if a == (k if code == 0x15 else x) else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(hex(code))


def notice(what, *data):
    body = struct.pack("=IIIIHH", 1, 1, 7, 0, 40, 0) + struct.pack("=IIQ", what, 0, 5) + struct.pack("=6I", *data, *[0] * (6 - len(data)))
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


class OnlyProcesses(unittest.TestCase):
    ME = 700

    def passes(self, data):
        return run_filter(cnsilence.processes_filter(self.ME), data) != 0

    def test_the_threads_of_others_do_not_arrive(self):
        self.assertFalse(self.passes(notice(0x1, 50, 50, 61, 60)))
        self.assertFalse(self.passes(notice(0x80000000, 61, 60, 0, 17)))

    def test_every_process_arrives(self):
        self.assertTrue(self.passes(notice(0x1, 50, 50, 60, 60)))
        self.assertTrue(self.passes(notice(0x80000000, 60, 60, 0, 17)))

    def test_the_thread_a_reader_tests_itself_with_arrives(self):
        self.assertTrue(self.passes(notice(0x1, self.ME, self.ME, 701, self.ME)))

    def test_every_other_kind_arrives_also_from_a_thread(self):
        for what in (0x0, 0x2, 0x4, 0x40, 0x80, 0x100, 0x200, 0x40000000, 0x3, 0x80000001, 0x1000000):
            with self.subTest(what=hex(what)):
                self.assertTrue(self.passes(notice(what, 61, 60, 61, 60)))

    def test_what_is_not_one_plain_notice_arrives(self):
        thread = notice(0x1, 50, 50, 61, 60)
        for data in (thread + notice(0x1, 50, 50, 60, 60), thread + b"\0" * 4, thread[:-4], b"", thread[:20],
                     struct.pack("=I", 72) + thread[4:], thread[:16] + struct.pack("=I", 2) + thread[20:],
                     thread[:20] + struct.pack("=I", 2) + thread[24:]):
            self.assertTrue(self.passes(data))

    def test_a_kernel_that_refuses_it_tells_everything(self):
        asked = []

        class S:
            def setsockopt(self, *a):
                asked.append(a)
                raise OSError(errno.EINVAL, "no")
        with mock.patch.object(cnsilence, "_told_here", lambda: True):
            self.assertFalse(cnsilence.only_processes(S()))
            self.assertFalse(cnsilence.only_processes(object()))
        self.assertEqual(asked[0][1], 26)

    def test_both_readers_put_it_before_asking(self):
        for mod in (execwatch, privwatch):
            order = []

            class S:
                def bind(self, _a):
                    order.append("bind")

                def getsockname(self):
                    return (9, 1)

                def setsockopt(self, _l, opt, _v):
                    order.append(opt)

                def getsockopt(self, *_a):
                    return 1

                def send(self, _m):
                    order.append("ask")
            with mock.patch("socket.socket", lambda *_a: S()), mock.patch("socket.AF_NETLINK", 16, create=True), \
                    mock.patch.object(cnsilence, "_told_here", lambda: True):
                mod._subscribe()
            self.assertEqual(order[:3], ["bind", 26, "ask"], mod.__name__)


if __name__ == "__main__":
    unittest.main()

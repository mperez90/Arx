"""Los hilos esenciales del gate: cuándo dio cada uno su última vuelta útil, qué se dice cuando no, y que un error no los para."""
import contextlib
import errno
import inspect
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx import config, obstime  # noqa: E402
from arx.modules import gate, kbrake, kguard, response, selfprotect, turns, vitals  # noqa: E402


class Clean(unittest.TestCase):
    """Sin nada de otra prueba: los hilos apuntados, lo callado y el estado en un directorio propio."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.now, self.wall = 1000.0, 5e8
        for p in (mock.patch.dict(turns._turns, {}, clear=True), mock.patch.dict(turns._looked, {"at": None, "from": float("-inf")}),
                  mock.patch.dict(vitals._silenced, {}, clear=True), mock.patch.dict(gate._giving_up, {"done": False, "next": 0.0}),
                  mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.dir, "ARX_CONFIG_DIR": self.dir})):
            p.start()
            self.addCleanup(p.stop)

    def clock(self):
        for p in (mock.patch.object(turns.time, "monotonic", lambda: self.now), mock.patch.object(turns.time, "time", lambda: self.wall)):
            p.start()
            self.addCleanup(p.stop)

    def counted(self):
        return {k: v["n"] for k, v in (vitals.silenced_status() or {"where": {}})["where"].items()}


class Turns(Clean):
    def setUp(self):
        super().setUp()
        self.clock()

    def go(self, seconds, step=1.0):
        """Pasa el tiempo con alguien mirando cada `step`."""
        end = self.now + seconds
        while self.now < end:
            self.now, self.wall = self.now + step, self.wall + step
            turns.look()

    def test_past_its_limit_it_is_late_and_past_two_there_is_no_hope(self):
        for name, (limit, always, needed) in turns.RULES.items():
            if not always:
                continue
            with self.subTest(name):
                turns._turns.clear()
                turns.mark(name)
                self.go(limit - 1)
                self.assertEqual((turns.late(), turns.hopeless()), ({}, None))
                self.go(1)
                self.assertEqual((turns.late(), turns.hopeless()), ({name: limit}, None))
                self.go(limit - 1)
                self.assertIsNone(turns.hopeless())
                self.go(1)
                self.assertEqual(turns.hopeless(), name if needed else None)
                turns.mark(name)
                self.assertEqual((turns.late(), turns.hopeless()), ({}, None))

    def test_the_gate_starts_again_only_for_what_it_cannot_do_without(self):
        self.assertEqual({n for n, (_s, _always, needed) in turns.RULES.items() if needed}, {"fanotify", "kcover", "accept"})

    def test_the_first_turn_of_the_one_that_loads_programs_has_longer(self):
        turns.essential("kcover", threading.current_thread())
        self.go(179)
        self.assertEqual(turns.late(), {})
        self.go(1)
        self.assertEqual(turns.late(), {"kcover": 180.0})
        turns.mark("kcover")
        self.go(60)
        self.assertEqual(turns.late(), {"kcover": 60.0})

    def test_the_one_that_waits_for_calls_only_counts_while_it_fails(self):
        turns.essential("accept", threading.current_thread())
        self.go(5000)
        self.assertEqual((turns.late(), turns.status()["accept"]["age"]), ({}, 0.0))
        turns.failed("accept", OSError(errno.EMFILE, "x"))
        self.go(19)
        turns.failed("accept", ValueError())                      # desde el primero, no desde el último
        self.assertEqual(turns.late(), {})
        self.go(1)
        self.assertEqual((turns.late(), turns.hopeless()), ({"accept": 20.0}, None))
        self.go(20)
        self.assertEqual(turns.hopeless(), "accept")
        turns.mark("accept")
        self.assertEqual((turns.late(), turns.hopeless()), ({}, None))

    def test_time_in_which_nobody_was_looking_is_nobodys(self):
        turns.mark("fanotify")
        self.go(5)
        self.now += 3600                                          # la máquina, parada
        turns.look()
        self.assertEqual((turns.late(), turns.hopeless()), ({}, None))
        self.go(19)
        self.assertEqual(turns.late(), {})
        self.go(1)
        self.assertEqual(turns.late(), {"fanotify": 20.0})

    def test_an_episode_is_told_while_it_lasts_and_an_hour_after(self):
        t = threading.Thread(target=int)
        turns.essential("kcover", t)
        turns.mark("kcover")
        turns.failed("kcover", KeyError("x"))
        self.go(59)
        self.assertNotIn("late", turns.status()["kcover"])
        began = self.wall - 59
        self.go(5)
        self.assertEqual(turns.status()["kcover"], {"alive": False, "age": 64.0, "fails": 1, "error": "KeyError",
                                                    "late": {"since": began, "until": None, "error": "KeyError"}})
        turns.mark("kcover")
        self.go(1)
        ended = self.wall
        self.assertEqual(turns.status()["kcover"]["late"], {"since": began, "until": ended, "error": "KeyError"})
        for _ in range(400):                                      # vivo desde entonces: el episodio, hasta una hora después
            turns.mark("kcover")
            self.go(9)
        self.assertNotIn("late", turns.status()["kcover"])
        self.go(60)                                               # y otro es otro
        self.assertGreater(turns.status()["kcover"]["late"]["since"], ended)

    def test_a_new_thread_takes_the_place_of_the_old_one_with_its_count(self):
        a, b = threading.Thread(target=int), threading.Thread(target=int)
        turns.essential("kcover", a)
        turns.mark("kcover")
        self.go(50)
        turns.essential("kcover", b)
        self.assertEqual(turns.essentials(), {"kcover": b})
        self.go(10)
        self.assertEqual(turns.late(), {"kcover": 60.0})          # relanzarlo no es una vuelta útil
        with self.assertRaises(ValueError):
            turns.mark("otro")


class GivingUp(Clean):
    """El gate deja de latir por un hilo que no vuelve: apuntado antes, y no más de una vez por hora."""

    def setUp(self):
        super().setUp()
        self.name, self.out = "kcover", io.StringIO()
        p = mock.patch.object(turns, "hopeless", lambda now=None: self.name)
        p.start()
        self.addCleanup(p.stop)
        self.keeper = mock.Mock(accept_ok=lambda: True)

    def look(self):
        with contextlib.redirect_stdout(self.out):
            gate._look_threads()

    def again(self):
        """El gate que arranca después."""
        gate._giving_up.update(done=False, next=0.0)

    def events(self):
        p = gate.events_path()
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []

    def test_once_an_hour_and_written_down_each_time(self):
        turns.failed("kcover", KeyError("x"))
        with mock.patch.dict(gate._vigil, {"thread": mock.Mock(is_alive=lambda: True)}):   # el de verdad acaba el proceso
            self.assertTrue(gate._beats(self.keeper))
        self.look()
        self.assertFalse(gate._beats(self.keeper))
        self.look()
        self.assertEqual([(e["action"], e["thread"], e["error"]) for e in self.events()], [("gate_gave_up", "kcover", "KeyError")])
        self.assertIn("kcover", self.out.getvalue())
        self.again()
        self.look()
        self.assertTrue(gate._beats(self.keeper), "el gate nuevo sigue con lo demás")
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(config.read_json(gate._state_path(), {})["gave_up"]["name"], "kcover")
        with mock.patch.object(obstime, "elapsed", lambda m: 3599.0):
            gate._giving_up["next"] = 0.0
            self.look()
            with mock.patch.dict(gate._vigil, {"thread": mock.Mock(is_alive=lambda: True)}):
                self.assertTrue(gate._beats(self.keeper))
        with mock.patch.object(obstime, "elapsed", lambda m: 3600.0):
            self.look()
            self.assertTrue(gate._beats(self.keeper), "se vuelve a mirar al minuto, no en cada vuelta")
            gate._giving_up["next"] = 0.0
            self.look()
        self.assertFalse(gate._beats(self.keeper))
        self.assertEqual(len(self.events()), 2)

    def test_without_observed_time_by_the_clock_and_a_clock_set_back_does_not_hold_it(self):
        with mock.patch.object(obstime, "elapsed", lambda m: None), mock.patch.object(obstime, "mark", lambda *a: None):
            for ago, beats in ((10, True), (3601, False), (-50, False)):
                self.again()
                config.write_json(gate._state_path(), {"gave_up": {"name": "kcover", "at": time.time() - ago, "o": None}})
                self.look()
                self.assertEqual(gate._beats(self.keeper), beats, ago)

    def test_what_cannot_be_written_down_is_not_done(self):
        for change in (mock.Mock(return_value=False), mock.Mock(side_effect=OSError(errno.ENOSPC, "x"))):
            self.again()
            with mock.patch.object(gate, "_update_state", change):
                self.look()
            with mock.patch.dict(gate._vigil, {"thread": mock.Mock(is_alive=lambda: True)}):
                self.assertTrue(gate._beats(self.keeper))
        self.assertEqual(self.events(), [])
        self.assertEqual(self.counted(), {"gate._look_threads": 1})

    def test_every_look_keeps_the_count_of_the_threads(self):
        self.name = None
        with mock.patch.object(turns, "look") as look:
            self.look()
        look.assert_called_once_with()

    def test_the_loops_of_the_gate_look_before_they_beat(self):
        alone, whole = inspect.getsource(gate._verifier_only), inspect.getsource(gate._run_service)
        self.assertRegex(alone, r"_look_threads\(\)\n +if _beats\(keeper\):\n +_sd_notify\(\"WATCHDOG=1\"\)")
        self.assertIn('looker.start()\n        turns.essential("watchdog", looker)\n', whole)
        self.assertIn('if g.bait_error is None:\n                turns.mark("fanotify")\n            else:\n'
                      '                turns.failed("fanotify", g.bait_error)\n', whole)

    def test_nothing_happens_without_a_reason_and_deaf_it_does_not_beat(self):
        self.name = None
        self.look()
        with mock.patch.dict(gate._vigil, {"thread": mock.Mock(is_alive=lambda: True)}):   # el de verdad acaba el proceso
            self.assertTrue(gate._beats(self.keeper))
        self.assertEqual(self.events(), [])
        self.assertFalse(gate._beats(mock.Mock(accept_ok=lambda: False)))

    def test_each_one_goes_to_the_chain_and_the_notice_is_one_for_each_thread(self):
        rows = [{"at": 5e8 + n * 3600, "action": "gate_gave_up", "thread": t, "error": e}
                for n, (t, e) in enumerate((("kcover", "KeyError"), ("kcover", None), ("accept", "OSError")))]
        chained = []
        with mock.patch.object(response, "record", chained.append):
            got = gate.findings(rows)
        self.assertEqual([(c["kind"], c["sev"], c["fp_key"]) for c in chained],
                         [("gate_gave_up", "info", "gate_gave_up|kcover|500000000"), ("gate_gave_up", "info", "gate_gave_up|kcover|500003600"),
                          ("gate_gave_up", "info", "gate_gave_up|accept|500007200")])
        self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("high", "gate_gave_up|kcover"), ("high", "gate_gave_up|accept")])
        self.assertIn("1985-11-05", got[0]["detail"])
        self.assertTrue(any(a in json.dumps(rows[0]).encode() for a in gate.WAKE_ACTIONS), "el guardián lo lee en el momento")


class Told(Clean):
    def test_the_guardian_tells_each_thread_that_was_late(self):
        late = {"since": 5e8, "until": None, "error": "KeyError"}
        got = selfprotect.gate_health_findings({"threads": {
            "kcover": {"alive": True, "age": 70.0, "late": late}, "accept": {"alive": True, "age": 0.0, "late": {**late, "until": 5e8 + 90, "error": None}},
            "writer": {"alive": True, "age": 300.0, "late": late}, "fanotify": {"alive": None, "age": 0.1}, "raro": {"late": late}, "x": 3}})
        self.assertEqual([(f["kind"], f["sev"], f["fp_key"]) for f in got],
                         [("gate_thread_late", "high", "gate_thread_late|accept|500000000"),
                          ("gate_thread_late", "high", "gate_thread_late|kcover|500000000")])
        self.assertIn("dejó de atender las órdenes y al guardián desde las 1985-11-05 00:53:20 UTC hasta las 1985-11-05 00:54:50 UTC", got[0]["detail"])
        self.assertNotIn("falla cada vez", got[0]["why"])
        self.assertIn("no logra leer lo que el núcleo vio y paró desde las", got[1]["detail"])
        self.assertIn("(KeyError)", got[1]["why"])
        (f,) = selfprotect.gate_health_findings({"threads": {"rounds": {"alive": False, "age": 70.0, "late": late}}})
        self.assertIn("no logra repasar sus marcas desde las", f["detail"])
        self.assertIn("arranca otra vez ese hilo él solo", f["why"])
        self.assertNotIn("el gate se arranca otra vez", f["why"])
        self.assertIn("(KeyError)", f["why"])
        for odd in (None, [], "x", {"threads": None}, {"threads": []}):
            self.assertEqual(selfprotect.gate_health_findings(odd), [])

    def test_it_goes_with_the_state_of_the_gate(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        turns.mark("fanotify")
        self.assertIn("fanotify", k._health()["threads"])


class Accepting(Clean):
    class Flaky:
        """Un socket que escucha y falla las primeras veces."""

        def __init__(self, sock, errors):
            self.sock, self.errors, self.threads = sock, errors, []

        def accept(self):
            self.threads.append(threading.get_ident())
            if self.errors:
                raise self.errors.pop(0)
            return self.sock.accept()

        def fileno(self):
            return self.sock.fileno()

        def setblocking(self, flag):
            self.sock.setblocking(flag)

        def close(self):
            self.sock.close()

    def keeper(self, *errors, slots=2):
        d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        self.path = os.path.join(d, "s")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.path)
        srv.listen(16)
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._server = self.server = self.Flaky(srv, list(errors))
        k._handle = lambda c: (c.recv(64), c.sendall(b"ok"))
        k._slots = threading.BoundedSemaphore(slots)
        k._reserve = {}
        for p in (mock.patch.object(selfprotect, "ACCEPT_AGAIN_S", 0.0),):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.stop, k)
        return k

    def stop(self, k):
        t = getattr(k, "_accept_thread", None)
        k._server = None
        with contextlib.suppress(OSError):
            self.server.sock.shutdown(socket.SHUT_RDWR)
        self.server.close()
        if t is not None and t.is_alive():
            with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.connect(self.path)
            t.join(5)

    def ask(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(5)
            c.connect(self.path)
            try:
                c.sendall(b"hola")
                return c.recv(64)
            except (BrokenPipeError, ConnectionResetError):
                return b""

    def test_a_connection_that_could_not_be_taken_does_not_end_the_thread(self):
        k = self.keeper(OSError(errno.EMFILE, "x"), ValueError("raro"), OSError(errno.ECONNABORTED, "se fue"))
        self.assertTrue(k.start_accepting())
        first = k._accept_thread
        self.assertEqual(self.ask(), b"ok")
        self.assertEqual(self.ask(), b"ok")
        self.assertIs(k._accept_thread, first)
        self.assertEqual(len(set(self.server.threads)), 1)
        self.assertEqual(self.counted(), {"selfprotect.Keeper._accept": 2}, "el que ya se había ido no es un fallo")
        self.assertEqual(turns.status()["accept"], {"alive": True, "age": 0.0})
        self.assertIs(turns.essentials()["accept"], first)

    def test_a_client_that_gets_no_thread_gives_its_place_back(self):
        for err in (RuntimeError("can't start new thread"), MemoryError()):
            with self.subTest(type(err).__name__):
                k = self.keeper(slots=2)
                self.assertTrue(k.start_accepting())
                start, left = threading.Thread.start, [5]

                def no(t):
                    if t.name == "arx-gate-client" and left[0]:
                        left[0] -= 1
                        raise err
                    return start(t)
                with mock.patch.object(threading.Thread, "start", no):
                    self.assertEqual([self.ask() for _ in range(5)], [b""] * 5)
                    self.assertEqual(self.ask(), b"ok", "más veces que sitios, y el siguiente entra")
                self.assertTrue(k._accept_thread.is_alive())

    def test_what_fails_all_the_time_counts_and_waits_between_one_and_the_next(self):
        slept, k = [], self.keeper(OSError(errno.EMFILE, "x"), OSError(errno.EMFILE, "x"))

        def accept(_real=self.server.accept):
            if not self.server.errors:
                self.server.close()                               # se cierra mientras espera: no es un fallo, es el final
                raise OSError(errno.EBADF, "cerrado")
            return _real()
        self.server.accept = accept
        caller = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)    # alguien espera en la cola: hay a quien aceptar
        self.addCleanup(caller.close)
        caller.connect(self.path)
        with mock.patch.object(selfprotect, "ACCEPT_AGAIN_S", 0.25), mock.patch.object(selfprotect.time, "sleep", slept.append):
            k._accept()
        self.assertEqual(slept, [0.25, 0.25])
        self.assertEqual((turns._turns["accept"].fails, turns._turns["accept"].last), (2, None))
        self.assertEqual(self.counted(), {"selfprotect.Keeper._accept": 2})

    def test_with_every_place_taken_the_next_is_told_at_once(self):
        k = self.keeper(slots=1)
        k._slots.acquire()
        self.assertTrue(k.start_accepting())
        self.assertEqual(self.ask(), b"")
        k._reserve = {"guard": threading.BoundedSemaphore(1)}
        k._priority_peer = lambda c: "guard"
        self.assertEqual(self.ask(), b"ok", "el guardián tiene el suyo")

    def test_closed_it_ends(self):
        k = self.keeper()
        self.server.close()
        k._accept()                                               # vuelve
        k._server = None
        k._accept()
        self.assertEqual(self.counted(), {})


class Covering(Clean):
    """El hilo que lee lo que el núcleo vio: vuelve a arrancar, y una vuelta que falla no se lleva lo que ya había leído."""

    def setUp(self):
        super().setUp()
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.maps, k.accounts, k.mg, k.kc = threading.Lock(), [], None, None, None, None
        k._sync_kcover = k._lineage_tick = k._peek_readers = lambda: None

    def loop(self, *waits, **over):
        """Una vuelta por cada valor de `waits` (lo que devuelve o lanza la espera), y sale."""
        steps, slept = list(waits), []

        class Watch:
            def wait(_self, timeout):
                if not steps:
                    raise SystemExit
                got = steps.pop(0)
                if isinstance(got, BaseException):
                    raise got
                return got
        self.k._kc_at = {"accounts": 0.0, "mounted": 0.0}
        with mock.patch.object(kguard, "SliceWatch", over.pop("watch", Watch)), mock.patch.object(selfprotect.time, "sleep", slept.append), \
                self.assertRaises(SystemExit):
            self.k._kc_loop()
        return slept

    def test_a_wait_that_fails_is_counted_and_waited_for(self):
        slept = self.loop(ValueError("x"), OSError(errno.EBADF, "y"), set())
        self.assertEqual(slept, [kguard.POLL_S] * 2)
        self.assertEqual(self.counted(), {"selfprotect.Keeper._kc_loop": 1})
        self.assertEqual(turns._turns["kcover"].fails, 0)         # la última vuelta acabó bien
        self.assertIsNotNone(turns._turns["kcover"].last)

    def test_a_watch_that_cannot_be_opened_is_tried_again(self):
        made = []

        def watch():
            made.append(1)
            if len(made) == 1:
                raise MemoryError
            return mock.Mock(wait=mock.Mock(side_effect=[set(), SystemExit]))
        self.assertEqual(self.loop(watch=watch), [kguard.POLL_S])
        self.assertEqual(len(made), 2)

    def test_what_was_read_is_told_even_if_the_rest_of_the_turn_fails(self):
        rows = [{"pid": 11, "hook": "a"}, {"pid": 12, "hook": "b", "class": "unknown", "loginuid": 1005}, {"pid": 13, "hook": "c"}]

        def act(ev):
            if ev["pid"] == 11:
                raise KeyError("exe")
            return {**ev, "exe": "/x"}
        self.k.kc = mock.Mock(retry_pin_guard=lambda: False, seq=lambda: 7, last_seq=1, drain=lambda: rows)
        self.k.accounts = mock.Mock(seen=set())
        self.k._learn_self_clones = mock.Mock(side_effect=TypeError("raro"))
        with mock.patch.object(kguard, "act", act), mock.patch.object(kguard, "mounted_devs", side_effect=lambda **k: {}), \
                mock.patch.object(kguard, "sensitive_gids", lambda: set()):
            self.k._valuable_sync = self.k._shield_refresh = lambda *a: None
            self.k._shield_verify = lambda *a: None
            self.k.zfs_at = None
            self.loop(set())
        self.assertEqual([(e["action"], e["pid"], e.get("exe")) for e in self.k.events],
                         [("kcover", 11, None), ("kcover", 12, "/x"), ("kcover", 13, "/x")])
        self.assertEqual(self.k.accounts.seen, {1005})
        self.assertEqual(turns._turns["kcover"].fails, 1)
        self.assertEqual(self.counted(), {"selfprotect.Keeper._kc_loop": 2})

    def test_a_step_that_always_fails_does_not_leave_the_kernel_unread(self):
        for step in ("_lineage_tick", "_peek_readers"):
            with self.subTest(step):
                self.k.events = []
                self.k.kc = mock.Mock(retry_pin_guard=lambda: False, seq=lambda: 7, last_seq=1, drain=lambda: [{"pid": 12, "hook": "b"}])
                self.k._valuable_sync = self.k._shield_refresh = self.k._shield_verify = lambda *a: None
                self.k._own_managers = self.k._learn_self_clones = self.k._classify_root = self.k._valuable_tick = lambda *a: None
                with mock.patch.object(self.k, step, mock.Mock(side_effect=TypeError("raro"))), \
                        mock.patch.object(kguard, "act", lambda ev: ev):
                    self.assertEqual(self.loop(set()), [kguard.POLL_S])
                self.assertEqual([(e["action"], e["pid"]) for e in self.k.events], [("kcover", 12)])
                self.assertEqual(turns._turns["kcover"].last, None)

    def test_a_turn_that_could_not_be_told_is_not_a_good_one(self):
        self.k._kc_tell = mock.Mock(side_effect=TypeError("raro"))
        self.assertEqual(self.loop(set()), [kguard.POLL_S])
        self.assertEqual((turns._turns["kcover"].fails, turns._turns["kcover"].last), (1, None))

    def test_one_that_cannot_be_named_is_told_without_the_name(self):
        with mock.patch.object(selfprotect, "_exe", side_effect=[TypeError, "/b"]), mock.patch.object(selfprotect, "_user", lambda u: f"u{u}"):
            self.k._kc_tell([], [{"pid": 1, "uid": 0}, {"pid": 2, "uid": 5, "loginuid": None}])
        self.assertEqual([(e["action"], e["pid"], e.get("exe"), e.get("user")) for e in self.k.events],
                         [("kernel_code", 1, None, None), ("kernel_code", 2, "/b", "u5")])

    def test_it_is_started_again_if_it_ended(self):
        ran, go = [], threading.Event()
        self.k._kc_loop = lambda: (ran.append(1), go.wait(5) if len(ran) > 1 else None)
        self.k._start_fast()
        self.k.kc_thread.join(5)
        first = self.k.kc_thread
        self.k._start_fast()
        second = self.k.kc_thread
        self.assertIsNot(second, first)
        self.k._start_fast()
        self.assertIs(self.k.kc_thread, second, "vivo, el mismo")
        self.assertIs(turns.essentials()["kcover"], second)
        go.set()
        second.join(5)
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("sin sitio")):
            self.k._start_fast()
        self.assertIs(self.k.kc_thread, second)
        self.assertEqual((turns._turns["kcover"].fails, self.counted()), (1, {"selfprotect.Keeper._start_fast": 1}))

    def test_every_look_of_the_gate_sees_whether_it_is_there(self):
        text = Path(selfprotect.__file__).read_text(encoding="utf-8")
        body = text[text.index("    def sync(self, cfg: dict | None = None) -> None:"):]
        self.assertIn('if getattr(self, "maps", None) is not None:\n                self._start_fast()', body[:body.index("\n    def ")])


class Watching(Clean):
    def run_watchdog(self, rounds, **over):
        """El vigía del gate, `rounds` vueltas; lo que miró de lo atascado, y si lo soltó."""
        left, stuck, freed = [rounds], [], []

        class Stop:
            def wait(self, _s):
                left[0] -= 1
                return left[0] < 0

            def is_set(self):
                return False
        g = mock.Mock(stop=Stop(), stop_signal=None, pending_since=1.0, fd=9)
        writer = mock.Mock(check=over.pop("check", lambda: None))

        def is_stuck(waited, since_brake):
            stuck.append(since_brake)
            return over.get("stuck", False)
        with mock.patch.object(gate, "throttle_mark", lambda **k: over.get("mark", lambda: 5)()), mock.patch.object(gate, "_stuck", is_stuck), \
                mock.patch.object(gate, "_watch_stop", lambda g: freed.append("fin")), mock.patch.object(gate, "_look_threads", over.get("look", lambda: None)), \
                mock.patch.object(gate.fanfd, "retire", lambda fd: freed.append(fd)), \
                mock.patch.object(gate.os, "_exit", mock.Mock(side_effect=SystemExit)):
            try:
                gate._watchdog(g, writer)
            except SystemExit:
                freed.append("sale")
        return stuck, freed

    def test_what_fails_of_one_thing_does_not_stop_the_others(self):
        looks = []
        stuck, end = self.run_watchdog(3, mark=mock.Mock(side_effect=ValueError), check=mock.Mock(side_effect=OSError(5, "x")),
                                       look=lambda: looks.append(1))
        self.assertEqual((stuck, end, len(looks)), ([None] * 3, ["fin"], 3))
        self.assertEqual(self.counted(), {"gate._watchdog": 6})
        self.assertEqual((turns._turns["watchdog"].fails, turns._turns["watchdog"].last), (6, None))
        self.run_watchdog(1)
        self.assertEqual(turns._turns["watchdog"].fails, 0)

    def test_a_brake_of_the_kernel_counts_from_when_it_was_seen(self):
        marks = [5, None, 5, 6, None, 6]
        stuck, _ = self.run_watchdog(6, mark=lambda: marks.pop(0))
        self.assertEqual([s is None for s in stuck], [True, True, True, False, False, False])

    def test_an_answer_that_got_stuck_is_let_go_even_with_nowhere_to_say_it(self):
        with mock.patch("builtins.print", side_effect=OSError(errno.EPIPE, "x")):
            _, freed = self.run_watchdog(1, stuck=True)
        self.assertEqual(freed, [9, "sale"])

    def test_a_signal_to_stop_is_taken_from_here(self):
        g = mock.Mock(stop=threading.Event(), stop_signal=15, pending_since=0.0)
        done = []
        with mock.patch.object(gate, "_watch_stop", done.append), mock.patch.object(gate, "_look_threads", lambda: None), \
                mock.patch.object(g.stop, "wait", lambda s, real=g.stop: real.is_set()):
            gate._watchdog(g, mock.Mock())
        self.assertEqual(done, [g])


class Writing(Clean):
    def test_each_turn_of_the_writer_counts_only_if_it_was_good(self):
        g = mock.Mock(stop=threading.Event())
        rounds, seen, w = [False, True, KeyError("x")], [], gate._Writer(g)

        def turn():
            seen.append((turns._turns["writer"].last is not None) if "writer" in turns._turns else False)
            got = rounds.pop(0)
            if isinstance(got, Exception):
                raise got
            return got
        w.round = turn
        self.assertTrue(w.start())
        w.thread.join(5)
        self.assertEqual((rounds, seen), ([], [False, False, True]))
        self.assertEqual((turns._turns["writer"].fails, turns._turns["writer"].error), (1, "KeyError"))
        self.assertIs(turns.essentials()["writer"], w.thread)


class Others(Clean):
    def test_the_one_that_decides_a_stop_goes_on(self):
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}}, shutdown=lambda: False, unit="arx.service")
        steps, slept, seen = [ValueError("x"), OSError(9, "y"), True, True], [], []

        def woken(_t):
            got = steps.pop(0)
            if isinstance(got, Exception):
                raise got
            return got

        def handle():
            seen.append(1)
            if len(seen) == 1:
                raise KeyError("z")
            pol._closed = True
        with mock.patch.multiple(pol, _woken=woken, _drain=lambda: None, _take_pending=lambda: True, handle=handle, _watch=lambda recorded: seen.append("mira")), \
                mock.patch.object(selfprotect.time, "sleep", slept.append):
            pol._loop()
        self.assertEqual((seen, slept), ([1, "mira", 1], [selfprotect.STOP_AGAIN_S] * 2))
        self.assertEqual(self.counted(), {"selfprotect.StopPolicy._loop": 3})

    def test_a_hook_that_does_not_hold_is_tried_in_the_next_turn(self):
        br = object.__new__(kbrake.Brake)
        hook = next(iter(kbrake.ON_DEMAND))
        turns_left = [3]

        class Wake:
            def wait(self, _s):
                turns_left[0] -= 1
                if turns_left[0] < 0:
                    br.stop.set()

            def clear(self):
                pass
        br.stop, br.wake, br._count, br.idle_since = threading.Event(), Wake(), 1, 0.0
        br.hooks, br.progs, br.links = [hook], [77], {}
        with mock.patch.object(kbrake.b, "attach", side_effect=[kbrake.b.BpfError("x"), TypeError("y"), 88]) as attach:
            br._links_loop()
        self.assertEqual((attach.call_count, br.links), (3, {hook: 88}))
        self.assertEqual(self.counted(), {"kbrake.Brake._links_loop": 2})

    def test_notices_that_cannot_be_read_do_not_hold_the_rest(self):
        g = gate.Gate.__new__(gate.Gate)
        g.fd, g.bait_fd, g.dirwatch_fd, g.wake_fd, g.authorship = 90, 91, -1, -1, None
        g.readers, g.stopped_pids, g.rewalk_due, g.tops = {}, set(), False, []
        g.own = gate.gateown.Own(g, gate.parse, gate.PERM_EVENTS)
        asked, now, err = [], [100.0], [OSError(errno.EMFILE, "x")]

        def ready(r, w, x, t):
            asked.append(list(r))
            return [f for f in r if f == 91], [], []

        def read(fd):
            if err[0]:
                raise err[0]
            return b"", True
        with mock.patch.object(gate.select, "select", ready), mock.patch.object(gate.fanfd, "read", read), \
                mock.patch.object(gate.time, "monotonic", lambda: now[0]):
            g.loop_once()
            self.assertIs(g.bait_error, err[0])
            g.loop_once()                                         # enseguida, no
            now[0] += gate.BAIT_AGAIN_S
            g.loop_once()
            now[0] += gate.BAIT_AGAIN_S
            err[0] = None
            g.loop_once()
            self.assertIsNone(g.bait_error)
            err[0] = OSError(errno.EAGAIN, "x")
            g.loop_once()
            self.assertIsNone(g.bait_error)
        self.assertEqual(asked, [[90, 91], [90], [90, 91], [90, 91], [90, 91]])
        self.assertEqual(self.counted(), {"gate.Gate.loop_once": 2})

    def test_the_one_that_wakes_the_guardian_starts_again_slower(self):
        libc = mock.Mock(inotify_init1=lambda f: 50, inotify_add_watch=lambda *a: 1)
        began, threads = [], []
        with mock.patch("arx.modules.events._libc", lambda: libc), mock.patch.object(gate.threading, "Thread", lambda **k: threads.append(k) or mock.Mock()), \
                mock.patch.dict(gate._wake_state, {"mode": "off"}):
            self.assertTrue(gate.wake_watch_start(began.append))
            self.assertIs(threads[0]["target"], vitals.keep)
            loop = threads[0]["args"][0]
            poll = mock.Mock(return_value=mock.Mock(poll=lambda ms: [1]))
            with mock.patch.object(gate.select, "poll", poll, create=True), mock.patch.object(gate.os, "read", side_effect=OSError(errno.EBADF, "x")):
                with self.assertRaises(OSError):
                    loop()
            gate.events_path().write_text('{"action": "denied"}\n', encoding="utf-8")
            name = os.fsencode(gate.events_path().name)
            data = gate.struct.pack("iIII", 1, 2, 0, len(name) + 1) + name + b"\0"

            def read(_fd, _n):
                gate._wake_state["mode"] = "off"
                return data
            with mock.patch.object(gate.select, "poll", poll, create=True), mock.patch.object(gate.os, "read", read), mock.patch.object(gate.os, "close"):
                loop()                                            # al empezar otra vez, lo escrito entretanto no se pierde
        self.assertEqual(began, ["gate"])


if __name__ == "__main__":
    unittest.main()

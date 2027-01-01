"""0.1.2 · El gate repasa sus marcas en un hilo aparte del que contesta al núcleo: lo que tarda un sistema de ficheros
no hace esperar a quien ejecuta o abre algo, y un repaso que no vuelve no para a los demás.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import collections  # noqa: E402
import contextlib  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import select  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from arx.modules import fusefence, gate, gaterounds, opwrites, turns, vitals  # noqa: E402

FUSE = {"id": 9, "dev": 77, "point": "/var/tmp/m", "fstype": "fuse.x", "opts": {"allow_other", "user_id=1000"}}
DISK = {"id": 1, "dev": 1, "point": "/", "fstype": "ext4", "opts": {"rw"}}


def until(cond, s=5.0):
    end = time.monotonic() + s
    while not cond() and time.monotonic() < end:
        time.sleep(0.005)
    return cond()


class _Rounds(unittest.TestCase):
    def setUp(self):
        self.did, self.hold, self.held = [], {}, threading.Event()
        g = self.g = types.SimpleNamespace(
            stop=threading.Event(), written=threading.Event(), queue=collections.deque(), counts=collections.Counter(),
            zones={}, tops=[], top_ids={}, dirwatch_fd=-1, rewalk_due=False, failed=[], authorship=None,
            _walk_due=lambda: False, chosen_dirs=lambda: [])
        g._not_marked = lambda path, why: g.failed.append(f"{path}: {why}")
        for name in ("mark_data", "mark_files", "mark_privileged", "mark_canaries", "mark_zones", "_walk_dirs",
                     "_dirwatch_read", "look_at_tops"):
            setattr(g, name, lambda name=name, **_how: self.work(name))
        self.r = g.rounds = gaterounds.Rounds(g)
        self.addCleanup(self.end)
        vitals.reset()
        self.addCleanup(vitals.reset)
        p = mock.patch.dict(turns._turns, {}, clear=True)
        p.start()
        self.addCleanup(p.stop)

    def end(self):
        self.g.stop.set()
        self.r._poke(self.r.wake_w)
        for ev in self.hold.values():
            ev.set()
        for t in [self.r.thread, *self.r.waiting]:
            if t is not None and t.ident:
                t.join(5)
        self.r.close()

    def work(self, name):
        """Un repaso: un paso en su ruta y, si toca, una espera que no acaba hasta que la prueba lo diga."""
        self.r.beat(f"/x/{name}")
        ev = self.hold.get(name)
        if ev is not None:
            self.held.set()
            ev.wait(20)
        self.r.beat(f"/x/{name}/2")
        self.did.append(name)


class InTheirOwnThread(_Rounds):
    def test_the_first_ones_in_order_and_then_what_is_asked(self):
        self.r.start("zones", "canaries", "data", "files")
        self.assertTrue(self.r.first.wait(5))
        self.assertEqual(self.did, ["mark_data", "mark_files", "mark_canaries", "mark_zones"])
        self.r.ask("canaries", "privileged")
        self.assertTrue(until(lambda: len(self.did) == 6))
        self.assertEqual(self.did[-2:], ["mark_privileged", "mark_canaries"])

    def test_the_first_is_done_when_all_of_it_is(self):
        self.hold["mark_zones"] = threading.Event()
        self.r.start("files", "zones")
        self.assertTrue(self.held.wait(5))
        self.assertEqual((self.did, self.r.first.is_set()), (["mark_files"], False))
        self.hold["mark_zones"].set()
        self.assertTrue(self.r.first.wait(5))

    def test_whoever_asks_does_not_wait(self):
        self.hold["mark_zones"] = threading.Event()
        t0 = time.monotonic()
        self.r.start("zones")
        self.r.ask("files", "zones")
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertTrue(self.held.wait(5))
        self.assertFalse(self.r.first.is_set())

    def test_a_round_that_fails_is_counted_and_the_next_ones_go_on(self):
        def bad():
            raise OSError(5, "io")
        self.g.mark_files = bad
        self.r.start("files", "zones")
        self.assertTrue(self.r.first.wait(5))
        self.assertEqual(self.did, ["mark_zones"])
        self.assertIn("gaterounds.Rounds._do", vitals.silenced_status()["where"])

    def test_new_zones_are_told_to_the_loop_once(self):
        def zones():
            self.g.zones = {**self.g.zones, 5: {"name": "/dev/shm"}}
        self.g.mark_zones = zones
        self.r.start("zones")
        self.assertTrue(self.r.first.wait(5))
        self.assertTrue(until(lambda: self.r.piece is None))
        self.assertTrue(select.select([self.r.tell_r], [], [], 5)[0])   # el aviso llega después de soltar la pieza
        self.assertEqual(os.read(self.r.tell_r, 10)[:1], b"x")
        self.assertEqual((self.r.took_zones(), self.r.took_zones()), (True, False))
        self.g.mark_zones = lambda: self.did.append("igual")
        self.r.ask("zones")
        self.assertTrue(until(lambda: self.did == ["igual"] and self.r.piece is None))
        self.assertFalse(self.r.took_zones())

    def test_a_new_root_is_told_to_the_loop(self):
        for ids, told in (({"/tmp": (1, 2)}, True), ({"/tmp": (1, 2)}, False), ({"/tmp": (1, 3)}, True)):
            self.did.clear()
            self.g.mark_zones = lambda: (setattr(self.g, "top_ids", ids), self.did.append("zonas"))
            if self.r.thread is None:
                self.r.start("zones")
            else:
                self.r.ask("zones")
            self.assertTrue(until(lambda: self.did == ["zonas"] and self.r.piece is None and self.r.first.is_set()))
            self.assertEqual(self.r.took_zones(), told, ids)

    def test_the_roots_are_looked_at_every_so_often(self):
        def after(piece):
            self.did.clear()
            self.r.ask(piece, "authorship")
            self.assertTrue(until(lambda: f"mark_{piece}" in self.did))
            self.assertTrue(until(lambda: self.r.piece is None and not self.r.asked))
            self.r.ask("files")                                   # (la vuelta siguiente: la de antes ya acabó)
            self.assertTrue(until(lambda: "mark_files" in self.did))
            return "look_at_tops" in self.did, "_walk_dirs" in self.did
        self.g.tops = ["/tmp"]
        self.r.start("data")
        self.assertTrue(until(lambda: self.did == ["mark_data", "look_at_tops"]))
        self.assertEqual(after("canaries"), (False, False))
        self.r.tops_at -= gaterounds.IDLE_S
        self.assertEqual(after("canaries"), (True, False))
        self.r.tops_at -= gaterounds.IDLE_S
        self.r.held["zones"] = time.monotonic() + 60              # dejó un hilo esperando: ahora no se mira
        self.g._walk_due = lambda: True
        self.assertEqual(after("canaries"), (False, False))
        self.r.held.clear()
        self.assertEqual(after("canaries"), (True, True))

    def test_the_new_folders_are_seen_here(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        self.g.dirwatch_fd = r
        self.g._dirwatch_read = lambda: self.did.append(os.read(r, 10))
        self.r.start()
        os.write(w, b"nueva")
        self.assertTrue(until(lambda: self.did == [b"nueva"]))


class AStepThatDoesNotComeBack(_Rounds):
    def stuck(self, mounts):
        self.hold["mark_zones"] = threading.Event()
        self.out = io.StringIO()
        self.r.start("files", "zones")
        self.assertTrue(self.held.wait(5))
        self.fenced = []
        for name, fn in (("mount_for", lambda p: mounts),
                         ("note_hung", lambda p, dev=None: self.fenced.append((p, dev)))):
            p = mock.patch.object(fusefence, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def check(self, after):
        with contextlib.redirect_stdout(self.out):
            return self.r.check(self.r.beat_at + after + 0.001)       # sumar y restar el reloj redondea, a veces hacia abajo

    def test_another_thread_goes_on_and_it_is_said(self):
        self.stuck(FUSE)
        first = self.r.thread
        self.assertFalse(self.check(gaterounds.STUCK_S - 1))
        hold = self.hold.pop("mark_zones")                        # (la vez siguiente, su montaje ya queda fuera)
        self.assertTrue(self.check(gaterounds.STUCK_S))
        self.assertEqual(self.fenced, [("/var/tmp/m", 77)])
        self.assertTrue(self.r.first.wait(5))
        self.assertEqual(self.did, ["mark_files", "mark_zones"])
        self.assertIsNot(self.r.thread, first)
        (e,) = self.g.queue
        self.assertEqual((e["action"], e["path"], e["mount"]), ("rounds_stuck", "/x/mark_zones", "/var/tmp/m"))
        self.assertIn("/x/mark_zones: el sistema de ficheros no contesta", self.g.failed)
        self.assertIn("un sistema de ficheros no contesta (/x/mark_zones)", self.out.getvalue())
        (f,) = gate.findings([e])
        self.assertEqual((f["kind"], f["sev"], f["item"]), ("gate_rounds_stuck", "high", "/var/tmp/m"))
        hold.set()                                                # y el que esperaba, al volver, se va sin seguir
        first.join(5)
        self.assertFalse(first.is_alive())
        self.assertEqual(self.did, ["mark_files", "mark_zones"])

    def test_a_disk_of_the_system_is_never_left_out(self):
        self.stuck({**DISK, "point": "/var/tmp"})
        self.assertTrue(self.check(gaterounds.STUCK_S))
        self.assertEqual((self.fenced, self.g.queue[0]["mount"], self.g.queue[0]["fstype"]), ([], None, "ext4"))
        self.r.ask("canaries")                                    # lo demás sigue; las zonas, más tarde
        self.assertTrue(until(lambda: "mark_canaries" in self.did))
        self.assertNotIn("mark_zones", self.did)
        self.r.held.clear()
        self.hold.pop("mark_zones").set()
        self.r.ask("zones")
        self.assertTrue(until(lambda: "mark_zones" in self.did))

    def test_no_more_than_a_few_threads_wait(self):
        self.stuck(FUSE)
        for i in range(gaterounds.WAITING_MAX):
            self.held.clear()
            self.assertTrue(self.check(gaterounds.STUCK_S), i)
            self.assertTrue(self.held.wait(5), i)
        self.assertEqual((self.r.state, [e["action"] for e in self.g.queue]),
                         ("local", ["rounds_stuck"] * gaterounds.WAITING_MAX + ["rounds_local"]))
        self.assertFalse(self.check(gaterounds.STUCK_S - 1))
        self.assertEqual(self.r.state, "local")
        self.g.queue.clear()
        for _ in range(3):                                        # y si el último tampoco vuelve, se dice una vez
            self.assertFalse(self.check(gaterounds.STUCK_S))
        self.assertEqual((len(self.r.waiting), self.r.state), (gaterounds.WAITING_MAX, "stopped"))
        (e,) = self.g.queue
        self.assertEqual((e["action"], e["n"]), ("rounds_stopped", gaterounds.WAITING_MAX + 1))
        out = self.out.getvalue()
        self.assertIn("3 sistemas de ficheros no contestan; hasta que lo haga uno, el gate solo repasa las marcas de los", out)
        self.assertIn("4 sistemas de ficheros no contestan; hasta que lo haga uno, el gate no repasa ninguna marca", out)
        for action, sev, says in (("rounds_local", "high", "discos de esta máquina"), ("rounds_stopped", "crit", "ninguna marca")):
            (f,) = gate.findings([{"at": 1, "action": action, "n": 3, "path": "/x"}])
            self.assertEqual((f["kind"], f["sev"], f["fp_key"]), ("gate_rounds_stuck", sev, f"gate|{action}"))
            self.assertIn(says, f["detail"])
        self.hold.pop("mark_zones").set()                         # vuelven: el último sigue, y otra vez todo
        self.assertTrue(until(lambda: not any(t.is_alive() for t in self.r.waiting)))
        self.did.clear()
        self.assertFalse(self.check(0))
        self.assertEqual((self.r.state, self.r.waiting), ("", []))
        self.r._poke(self.r.wake_w)
        self.assertTrue(until(lambda: set(self.did) >= {"mark_data", "mark_files", "mark_canaries", "mark_zones"}))

    def test_where_the_last_one_goes(self):
        """Con los demás esperando, ni a la red ni a un FUSE; en las zonas, nunca a un FUSE que no se eligió."""
        nfs = {"id": 3, "dev": 5, "point": "/srv/nfs", "fstype": "nfs4", "opts": {"rw"}}
        fuse = {"id": 4, "dev": 6, "point": "/mnt/datos", "fstype": "fuse.mergerfs", "opts": {"allow_other", "user_id=0"}}
        table = {"mounts": (DISK, nfs, fuse), "untrusted": ()}
        got = {}

        def look(name):
            got[name] = [bool(fusefence.risky(p)) for p in ("/srv/nfs/a", "/mnt/datos/zona/b", "/tmp/c")]
        for name in ("mark_data", "mark_zones", "_walk_dirs"):
            setattr(self.g, name, lambda name=name: look(name))
        self.g._walk_due = lambda: "_walk_dirs" not in got
        with mock.patch.object(fusefence, "_table", lambda: table):
            for waiting, chosen, data, zones in ((0, [], [False] * 3, [False, True, False]),
                                                 (0, ["/mnt/datos/zona"], [False] * 3, [False] * 3),
                                                 (3, ["/mnt/datos/zona"], [True, True, False], [True, True, False])):
                got.clear()
                self.g.chosen_dirs = lambda: chosen
                self.r.waiting = [threading.current_thread()] * waiting
                self.r.start("data", "zones")
                self.assertTrue(until(lambda: len(got) == 3))
                self.assertEqual(got, {"mark_data": data, "mark_zones": zones, "_walk_dirs": zones}, (waiting, chosen))
                old, self.r.thread = self.r.thread, None
                self.r._poke(self.r.wake_w)
                old.join(5)
            self.assertFalse(fusefence.risky("/srv/nfs/a"))       # lo que evita es de cada hilo
            self.r.waiting = []

    def test_one_that_answers_again_is_looked_at_again(self):
        """El disco de red que vuelve, o el que montó root; el de una cuenta, no."""
        nfs = {"id": 3, "dev": 5, "point": "/srv/nfs", "fstype": "nfs4", "opts": {"rw"}}
        for mount, again in ((nfs, True), ({**FUSE, "opts": {"user_id=0"}}, True), (FUSE, False)):
            free = []
            self.did.clear()
            self.held.clear()
            hold = self.hold["mark_data"] = threading.Event()
            self.r.start("data")
            self.assertTrue(self.held.wait(5))
            first = self.r.thread
            self.out = io.StringIO()
            with mock.patch.object(fusefence, "mount_for", lambda p: mount), \
                    mock.patch.object(fusefence, "note_hung", lambda *a, **k: None), \
                    mock.patch.object(fusefence, "forget_hung", lambda *a: free.append(a)):
                del self.hold["mark_data"]
                self.assertTrue(self.check(gaterounds.STUCK_S))
                self.assertTrue(until(lambda: self.did == ["mark_data"]))
                self.did.clear()
                hold.set()
                first.join(5)
                self.assertFalse(self.r.check())
            self.assertEqual((free, self.r.waiting, self.r.away), ([(mount["point"], mount["dev"])] if again else [], [], {}))
            self.assertEqual(until(lambda: self.did == ["mark_data"], 5.0 if again else 0.2), again)
            self.end()
            self.g.stop.clear()
            self.r = self.g.rounds = gaterounds.Rounds(self.g)

    def test_one_that_dies_is_started_again(self):
        self.r.start("files")
        self.assertTrue(self.r.first.wait(5))
        first = self.r.thread
        with mock.patch.object(self.r, "thread", None):           # deja de ser el bueno: acaba solo
            self.r._poke(self.r.wake_w)
            first.join(5)
        self.assertFalse(first.is_alive())
        self.assertTrue(self.r.check())
        self.r.ask("canaries")
        self.assertTrue(until(lambda: "mark_canaries" in self.did))

    def test_with_no_threads_left_it_tries_again(self):
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            self.r.start("files")
            self.assertFalse(self.r.check())
        self.assertEqual((turns.status()["rounds"]["fails"], turns.status()["rounds"]["error"]), (2, "RuntimeError"))
        self.assertTrue(self.r.check())
        self.assertTrue(self.r.first.wait(5))
        self.assertTrue(until(lambda: "fails" not in turns.status()["rounds"]))
        self.assertTrue(turns.status()["rounds"]["alive"])

    def late(self):
        """¿Cuánto hace de su última vuelta? (de la que tenía hace una hora, si no dio otra)"""
        return time.monotonic() - turns._turns["rounds"].last > 3000

    def test_when_it_last_went_round(self):
        old = lambda: setattr(turns._turns["rounds"], "last", time.monotonic() - 3600)  # noqa: E731
        self.r.start("files")
        self.assertTrue(self.r.first.wait(5) and until(lambda: self.r.piece is None and not self.r.asked))
        self.assertIs(turns.essentials()["rounds"], self.r.thread)
        old()
        self.r.ask("authorship")                                  # sin ninguna ruta: la vuelta entera
        self.assertTrue(until(lambda: not self.late()))
        old()
        self.hold["mark_files"] = threading.Event()               # a mitad de un repaso: cada paso
        self.held.clear()
        self.r.ask("files")
        self.assertTrue(self.held.wait(5))
        self.assertFalse(self.late())
        self.hold.pop("mark_files").set()

    def test_one_that_cannot_wait_for_work_stops_going_round(self):
        self.r.start("files")
        self.assertTrue(self.r.first.wait(5) and until(lambda: self.r.piece is None and not self.r.asked))
        with mock.patch.object(gaterounds.fdwait, "wait", side_effect=ValueError("x")):
            self.r._poke(self.r.wake_w)
            self.assertTrue(until(lambda: turns.status()["rounds"].get("fails", 0) >= 2))
            self.assertEqual(turns.status()["rounds"]["error"], "ValueError")
        self.r._poke(self.r.wake_w)
        self.assertTrue(until(lambda: "fails" not in turns.status()["rounds"]))

    def test_what_is_already_told_is_not_told_twice(self):
        self.stuck(FUSE)
        for i in range(gaterounds.WAITING_MAX):
            self.held.clear()
            self.assertTrue(self.check(gaterounds.STUCK_S), i)
            self.assertTrue(self.held.wait(5), i)
        turns._turns["rounds"].last -= 3600
        self.assertFalse(self.check(gaterounds.STUCK_S))
        self.assertEqual((self.r.state, self.late()), ("stopped", False))


class TheLoopTouchesNoTree(unittest.TestCase):
    ROUNDS = {"mark_files", "mark_privileged", "mark_canaries", "mark_data", "mark_zones", "_walk_dirs", "_dirwatch_read",
              "mark_new_dirs"}

    def test_the_gate_asks_for_its_rounds(self):
        """Fuera de sí mismos, solo gaterounds los llama."""
        with open(gate.__file__, encoding="utf-8", newline="\n") as f:
            tree = ast.parse(f.read())
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef) and fn.name not in self.ROUNDS:
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call):
                        self.assertNotIn(getattr(n.func, "attr", None), self.ROUNDS, f"{fn.name}:{n.lineno}")
                        if getattr(n.func, "attr", "") == "sync":
                            self.assertNotIn("authorship", ast.unparse(n.func), f"{fn.name}:{n.lineno}")

    def test_the_watcher_looks_at_them_every_second(self):
        """También en la vuelta en que falle otra de sus tareas."""
        g = mock.Mock(pending_since=0.0, stop=mock.Mock(wait=mock.Mock(side_effect=[False, False, True])))
        writer = mock.Mock(check=mock.Mock(side_effect=[None, OSError(28, "x")]))
        with mock.patch.object(gate, "_take_stop_signal"), mock.patch.object(gate, "throttle_mark", return_value=None), \
                mock.patch.object(gate, "_look_threads"), mock.patch.object(gate, "_watch_stop") as leaving, \
                mock.patch.dict(turns._turns, {}, clear=True):
            gate._watchdog(g, writer)
        self.assertEqual((g.rounds.check.call_count, writer.check.call_count, leaving.call_count), (2, 2, 1))

    def test_each_step_says_where_it_is(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="prevent")
        g.rounds = gaterounds.Rounds(g)
        self.addCleanup(g.rounds.close)
        g.rounds.thread = threading.current_thread()
        with g._each("/x/a"):
            self.assertEqual(g.rounds.path, "/x/a")
            g._step("/x/b")
            self.assertEqual(g.rounds.path, "/x/b")
        g.rounds.thread, g.rounds.waiting = None, [threading.current_thread()]
        for call in (lambda: g._step("/x/c"), lambda: g._step(None), lambda: g._each("/x/c").__enter__()):
            with self.assertRaises(gaterounds.Superseded):
                call()

    def test_ready_is_with_the_first_round_done_or_past_its_time(self):
        from test_0112_tmpleak import _serve
        for limit, held in ((60.0, True), (0.0, False)):
            told, go = [], threading.Event()

            def zones(g):
                go.wait(5)

            def loop_once(g):
                told.append(len([c for c in r_calls if c == "READY=1"]))
                if len(told) == 3:
                    go.set()
                    g.rounds.first.wait(5)
                if len(told) == 5:
                    g.stop.set()
            r_calls = []
            r = _serve(loop_once, writes=lambda *a, **k: None, status=lambda g: None, warm=False, patches=[
                mock.patch.object(gate.Gate, "mark_zones", zones), mock.patch.object(gate, "READY_MARKS_S", limit),
                mock.patch.object(gate, "_sd_notify", r_calls.append)])
            self.assertIsNone(r["err"])
            self.assertEqual(told[:3], [0, 0, 0] if held else [1, 1, 1], limit)
            self.assertEqual(r_calls.count("READY=1"), 1)
        (limit,) = re.findall(r"^TimeoutStartSec=(\d+)$", gate.unit_text("/usr/bin/arx gate run"), re.M)
        self.assertLessEqual(gate.READY_MARKS_S + gate.READY_HANDOVER_S, int(limit) - 10)

    def test_the_state_says_how_far_they_go(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="prevent")
        g.rounds, saved = types.SimpleNamespace(state=""), []

        def update(fill):
            saved.append({})
            fill(saved[-1])
            return True
        with mock.patch.object(gate, "_update_state", update):
            for state, says in (("", None), ("local", "solo las de los discos de esta máquina"), ("stopped", "no se repasan")):
                g.rounds.state = state
                gate._save_status(g)
                gate._save_status(g)
                cover = saved[-1]["cover"]
                self.assertEqual(cover["rounds"], state)
                self.assertEqual([x for x in gate.cover_lines(cover) if "marcas  " in x and says and says in x] != [],
                                 says is not None, gate.cover_lines(cover))
                self.assertEqual("⚠" in "".join(gate.cover_lines(cover)), says is not None)
        self.assertEqual(len(saved), 3)

    def test_the_loop_wakes_up_with_what_they_tell(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="prevent")
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        g.fd = r
        g.rounds = gaterounds.Rounds(g)
        self.addCleanup(g.rounds.close)
        g.rounds._poke(g.rounds.tell_w)
        t0 = time.monotonic()
        g.loop_once()
        self.assertLess(time.monotonic() - t0, 1.0)
        with self.assertRaises(BlockingIOError):
            os.read(g.rounds.tell_r, 1)


class WhatAnAccountServesIsNotTouched(unittest.TestCase):
    """Un FUSE de un usuario se reconoce en la tabla de montajes, antes de cualquier llamada sobre él."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m = os.path.join(self.tmp, "m")
        for d in ("a", "m/dentro", "z"):
            os.makedirs(os.path.join(self.tmp, d))
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        self.marks = []
        self.g.libc = types.SimpleNamespace(
            fanotify_mark=lambda fd, fl, mask, dfd, path: self.marks.append(path or os.fstat(dfd).st_ino) or 0)
        self.g.fd = 50
        for p in (mock.patch.object(fusefence, "risky", self.risky),
                  *(mock.patch.object(os, n, self.not_there(getattr(os, n))) for n in ("stat", "lstat", "scandir"))):
            p.start()
            self.addCleanup(p.stop)

    def risky(self, path):
        return FUSE if path == self.m or path.startswith(self.m + "/") else None

    def not_there(self, real):
        def call(path=".", *a, **k):
            if isinstance(path, str) and self.risky(path):
                raise AssertionError(f"se tocó {path}")
            return real(path, *a, **k)
        return call

    def test_the_folders_of_a_zone(self):
        self.g.tops = [self.tmp + "/"]
        real = fusefence.look

        def look(name, dfd, pid=None):
            if name == "m":
                raise fusefence.Served
            return real(name, dfd, pid)
        with mock.patch.object(fusefence, "look", look):
            self.assertEqual(self.g._walk_dirs(), 3)
        self.assertEqual(sorted(self.marks), sorted(os.stat(os.path.join(self.tmp, d)).st_ino for d in ("", "a", "z")))
        self.assertEqual(self.g.counts["foreign_mounts"], 1)
        self.assertEqual(self.g.dirs_unread["n"], 1)
        self.assertIn("la sirve un programa (FUSE) o la red: el gate no entra", self.g.dirs_unread["why"])

    def test_the_zones_the_baits_and_the_files(self):
        from arx.modules import filewatch, ransomcanary, ransomware
        inside = os.path.join(self.m, "x")
        with mock.patch.object(filewatch, "sensitive_files", lambda: [inside]), \
                mock.patch.object(ransomcanary, "load", lambda: [{"path": inside, "dev": 1, "ino": 2}]), \
                mock.patch.object(ransomware, "data_roots", lambda cfg: []), \
                mock.patch.object(ransomware, "watch_mounts", lambda roots: [self.m]), \
                mock.patch.object(gate, "tmpfs_zones", lambda: [{"path": self.m, "devno": "0:9", "name": self.m}]), \
                mock.patch.object(gate, "root_dirs", lambda t: [self.m]), \
                mock.patch.object(gate, "container_zones", lambda i: [{"path": self.m, "container": "c"}]):
            self.g.bait_fd = 51
            self.assertEqual((self.g.mark_files(), self.g.mark_canaries(), self.g.mark_data(), self.g.mark_zones()),
                             (0, 0, 0, 0))
        self.assertEqual((self.marks, self.g.top_fds), ([], {}))
        self.assertEqual(self.g.top_ids, {self.m: "la sirve un programa (FUSE) o la red: el gate no entra"})
        self.assertEqual((self.g.counts["foreign_mounts"], self.g.counts["path_errors"]), (6, 0))

    def test_the_folders_of_the_scripts(self):
        t = opwrites.Tracker(-1, self.g.libc, own_pid=1)
        t.keeper = types.SimpleNamespace(windows=[{"account": "ana", "loginuid": 1, "ses": 1, "since": 0,
                                                   "until": 1 << 60}])

        def safe_open(path, flags=0, follow=True):
            fusefence._why.v = "risky" if self.risky(path) else None
            return None if self.risky(path) else os.open(path, os.O_RDONLY)
        with mock.patch.object(opwrites, "script_dirs", lambda: [self.m, os.path.join(self.tmp, "a")]), \
                mock.patch.object(fusefence, "safe_open", safe_open):
            self.assertTrue(t.due())
            t.sync(1.0)
        self.assertEqual((t.marked, t.failed), ([os.path.join(self.tmp, "a")], [self.m + ": risky"]))

    def test_no_path_is_opened_with_the_lock_the_loop_waits_for(self):
        t = opwrites.Tracker(-1, self.g.libc, own_pid=1)
        t.keeper = types.SimpleNamespace(windows=[{"account": "ana", "loginuid": 1, "ses": 1, "since": 0,
                                                   "until": 1 << 60}])
        free = []
        real = fusefence.safe_open

        def safe_open(*a, **k):
            free.append(not t.lock.locked())
            return real(*a, **k)
        with mock.patch.object(opwrites, "script_dirs", lambda: [os.path.join(self.tmp, "a")]), \
                mock.patch.object(fusefence, "safe_open", safe_open):
            t.sync(1.0)
            t.keeper.windows = []
            t.sync(1.0)
        self.assertEqual((free, t.marked), ([True, True], []))
        self.assertFalse(t.due())

    def test_no_descriptor_is_left(self):
        t = opwrites.Tracker(-1, self.g.libc, own_pid=1)
        d = os.path.join(self.tmp, "a")
        for fails in (False, True):
            if fails:
                t.libc = types.SimpleNamespace(fanotify_mark=mock.Mock(side_effect=RuntimeError("x")))
            ((_d, fd),) = t._opened([d])
            t._mark_dir(opwrites.FAN_MARK_ADD, d, fd)
            with self.assertRaises(OSError):
                os.fstat(fd)


class TheSensitiveFiles(unittest.TestCase):
    def test_the_worker_looks_for_them(self):
        """Varios están en la casa de una cuenta: los busca y los mira fsworker (con plazo, sin entrar en un FUSE ajeno)."""
        from arx.modules import filewatch, fsworker
        with tempfile.TemporaryDirectory() as d:
            for n in ("id_x", "id_x.pub"):
                open(os.path.join(d, n), "w").close()
            os.mkdir(os.path.join(d, "id_carpeta"))
            hits = {"/a/*": [os.path.join(d, n) for n in ("id_x", "id_x.pub", "id_carpeta", "ya-no")], "/b/*": None}
            with mock.patch.object(filewatch, "SENSITIVE", tuple(hits)), \
                    mock.patch.object(fsworker, "glob", lambda p, n: hits.pop(p)):
                self.assertEqual(filewatch.sensitive_files(), [os.path.join(d, "id_x")])
            self.assertEqual(hits, {})


if __name__ == "__main__":
    unittest.main()

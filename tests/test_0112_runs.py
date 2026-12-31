"""0.1.2 · ftguard.Runs: el gate comprueba cada segundo que los programas de Arx corren. El programa que contesta
(bpflsm.kill_program con sus dos mapas), la pregunta (SelfGuard.check), los tramos sin respuesta y lo que se dice de ellos.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _bpfvm import CTX, VM, HashMap  # noqa: E402

from arx import accounts  # noqa: E402
from arx.modules import bpflsm, doctor, ftguard, gate, kcover, kept, kshield, selfprotect, vitals, witness_server  # noqa: E402

OFF = {"tgid": 24}
PROTECT, STATE, TRIES, ASK, ANSWER = 3, 4, 5, 6, 7
TARGET, ZERO = 0x30000, bytes(4)


class Kernel:
    """El programa de verdad (kill_program), con sus mapas, en el intérprete."""

    def __init__(self, gate_pid=100):
        self.maps = {PROTECT: HashMap(4, 4, {struct.pack("<I", gate_pid): struct.pack("<I", bpflsm.ROLE_GATE)}),
                     STATE: HashMap(4, 24, {ZERO: bytes(24)}), TRIES: HashMap(4, 48),
                     ASK: HashMap(4, 16, {ZERO: bytes(16)}), ANSWER: HashMap(4, 8, {ZERO: bytes(8)})}
        self.code = bpflsm.kill_program(OFF, PROTECT, STATE, TRIES, ASK, ANSWER)

    def ask(self, number, deny, pid, tid):
        self.maps[ASK].items[ZERO] = struct.pack("<IIQ", number, deny, pid << 32 | tid)

    def kill(self, target, sig, pid, tid=None):
        vm = VM(self.maps, pid=pid, tid=tid)
        vm.put(TARGET + OFF["tgid"], struct.pack("<I", target))
        vm.put(CTX, struct.pack("<QQQQ", TARGET, 0, sig, 0))
        got = vm.run(self.code)
        for fd in (ANSWER, TRIES):
            self.maps[fd].items = vm.items(fd)
        return got

    def answer(self):
        return struct.unpack("<Q", self.maps[ANSWER].items[ZERO])[0]


class Program(unittest.TestCase):
    def setUp(self):
        self.k = Kernel()

    def test_it_copies_the_number_and_answers_what_it_is_asked(self):
        for number, deny, got in ((7, 0, 0), (0xFFFFFFFF, 1, -1), (1, 1, -1), (2, 0, 0)):
            self.k.ask(number, deny, 100, 105)
            self.assertEqual(self.k.kill(100, 0, 100, 105), got)
            self.assertEqual(self.k.answer(), number)
        self.assertEqual(self.k.maps[TRIES].items, {})

    def test_only_to_the_thread_that_asks_about_itself(self):
        self.k.ask(7, 1, 100, 105)
        for target, pid, tid in ((100, 100, 106), (100, 200, 105), (200, 200, 200), (200, 100, 105)):
            self.assertEqual(self.k.kill(target, 0, pid, tid), 0, (target, pid, tid))
            self.assertEqual(self.k.answer(), 0)

    def test_with_nothing_asked_or_another_signal_it_goes_on(self):
        self.assertEqual(self.k.kill(100, 0, 100, 105), 0)
        self.k.ask(0, 1, 100, 105)
        self.assertEqual(self.k.kill(100, 0, 100, 105), 0)
        self.k.ask(7, 1, 100, 105)
        self.assertEqual(self.k.kill(100, 15, 100, 105), 0)            # el propio proceso, como siempre
        self.assertEqual(self.k.answer(), 0)
        self.assertEqual(self.k.kill(100, 9, 200), -1)                 # y otro, también
        self.assertEqual(len(self.k.maps[TRIES].items), 1)

    def test_without_its_maps_it_is_the_program_it_was(self):
        plain = bpflsm.kill_program(OFF, PROTECT, STATE, TRIES)
        self.assertLess(len(plain), len(self.k.code))
        self.assertNotIn(bpflsm.ld_map_fd(1, ASK), plain)


class Check(unittest.TestCase):
    """SelfGuard.check, con el programa de verdad detrás de os.kill."""

    def setUp(self):
        self.k = Kernel(os.getpid())
        self.g = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        self.g.ask_fd, self.g.answer_fd = ASK, ANSWER
        self.asked = []
        self.runs = lambda pid, sig: self.k.kill(pid, sig, os.getpid(), bpflsm.threading.get_native_id())

        def update(fd, key, value):
            self.asked.append(value)
            self.k.maps[fd].items[key] = value

        def kill(pid, sig):
            self.assertEqual((pid, sig), (os.getpid(), 0))
            if self.runs(pid, sig) < 0:
                raise PermissionError(errno.EPERM, "kill")
        for p in (mock.patch.object(bpflsm, "map_update", update), mock.patch.object(bpflsm.os, "kill", kill),
                  mock.patch.object(bpflsm, "_elem", lambda cmd, fd, key, value=None: self.k.maps[fd].items[key])):
            p.start()
            self.addCleanup(p.stop)

    def test_it_runs(self):
        for _ in range(3):
            self.assertTrue(self.g.check())
        numbers = [struct.unpack("<IIQ", v)[:2] for v in self.asked[::2]]
        self.assertEqual([d for _n, d in numbers], [0, 1] * 3)
        self.assertEqual(len({n for n, _d in numbers}), 6)
        self.assertEqual(self.asked[1::2], [bytes(16)] * 6)            # y lo preguntado se quita

    def test_it_does_not_run(self):
        self.runs = lambda pid, sig: 0
        self.assertFalse(self.g.check())
        self.assertEqual(self.asked[-1], bytes(16))

    def test_a_copy_without_the_answer_or_the_answer_without_a_copy(self):
        real = self.runs
        self.runs = lambda pid, sig: real(pid, sig) and 0              # copia, y nunca niega
        self.assertFalse(self.g.check())
        self.runs = lambda pid, sig: -struct.unpack("<IIQ", self.k.maps[ASK].items[ZERO])[1]      # niega sin copiar
        self.assertFalse(self.g.check())
        self.runs = lambda pid, sig: real(pid, sig) or -1              # copia, y niega siempre
        self.assertFalse(self.g.check())

    def test_what_was_asked_goes_also_when_the_call_fails(self):
        def broken(pid, sig):
            raise OSError(errno.EIO, "kill")
        self.runs = broken
        self.assertRaises(OSError, self.g.check)
        self.assertEqual(self.k.maps[ASK].items[ZERO], bytes(16))


class Clock(unittest.TestCase):
    def setUp(self):
        self.now, self.set, self.answers = 1000.0, [], []
        self.r = ftguard.Runs()
        for p in (mock.patch.object(ftguard.time, "monotonic", lambda: self.now),
                  mock.patch.object(ftguard, "_boot", lambda: self.now + 5000),
                  mock.patch.object(ftguard, "switch_on", lambda key, phase="load": self.set.append((key, phase)))):
            p.start()
            self.addCleanup(p.stop)

    def look(self, *answers, wait=1.0, **k):
        """Una vuelta `wait` segundos después; `answers`, lo que contesta el programa cada vez que se le pregunta."""
        self.now += wait
        self.answers = list(answers)
        return self.r.look(lambda: self.answers.pop(0), **k)


class Runs(Clock):
    def test_once_a_second(self):
        self.assertIsNone(self.r.ok)
        self.assertTrue(self.look(True))
        self.assertTrue(self.look(wait=0.5))                           # aún no toca: lo de la última vez
        self.assertTrue(self.look(True, wait=0.1, now=True))
        self.assertFalse(self.look(False, False, wait=1.0))
        self.assertFalse(self.look(wait=0.5))
        self.assertEqual(self.r.status(), {"ok": False, "gaps": 1})

    def test_one_that_answers_after_setting_the_switches(self):
        self.look(True)
        self.assertEqual((self.set, self.r.drain()), ([], []))
        self.assertTrue(self.look(False, True, wait=3))
        self.assertEqual(self.set, [(ftguard.JIT_KEY, "check"), (ftguard.FTRACE_KEY, "check")])
        e, = self.r.drain()
        self.assertEqual((e["what"], e["ok"], e["from"], e["to"], e["n"], e["longest"]), ("quiet", True, 6001.0, 6004.0, 1, 3.0))
        self.assertEqual(self.r.status(), {"ok": True, "gaps": 1})
        self.assertEqual(self.r.drain(), [])

    def test_a_switch_that_cannot_be_set_does_not_stop_the_other(self):
        def switch_on(key, phase="load"):
            self.set.append(key)
            raise ftguard.SwitchOff(key, "0", "refused")
        with mock.patch.object(ftguard, "switch_on", switch_on):
            self.assertFalse(self.look(False, False))
        self.assertEqual(self.set, list(ftguard.SWITCHES))

    def test_one_that_goes_on_without_answering(self):
        self.look(True)
        self.assertFalse(self.look(False, False))
        e, = self.r.drain()
        self.assertEqual((e["what"], e["ok"], e["from"]), ("quiet", False, 6001.0))
        for _ in range(3):
            self.assertFalse(self.look(False, False))
        self.assertEqual(self.r.drain(), [])
        self.assertFalse(self.look(False, False, wait=3600))           # cada hora, otra vez
        self.assertEqual([e["ok"] for e in self.r.drain()], [False])
        self.assertTrue(self.look(True))
        e, = self.r.drain()
        self.assertEqual((e["ok"], e["from"], e["longest"]), (True, 6001.0, 3605.0))
        self.assertEqual(self.r.gaps, 1)

    def test_it_ends_with_the_switches_set_again(self):
        self.look(True)
        self.look(False, False)
        self.assertTrue(self.look(False, True))
        self.assertEqual([(e["ok"], e.get("longest")) for e in self.r.drain()], [(False, None), (True, 2.0)])
        self.assertEqual(self.r.gaps, 1)

    def test_those_of_a_minute_go_together(self):
        self.look(True)
        self.look(False, True, wait=2)
        self.assertEqual(len(self.r.drain()), 1)
        self.look(False, True, wait=7)
        self.look(False, True, wait=2)
        self.assertEqual(self.r.drain(), [])
        self.look(True, wait=60)
        e, = self.r.drain()
        self.assertEqual((e["n"], e["longest"], e["from"], e["to"]), (2, 7.0, 6003.0, 6012.0))
        self.assertEqual(self.r.gaps, 3)

    def test_never_yet(self):
        self.assertFalse(self.look(False, False))
        e, = self.r.drain()
        self.assertIsNone(e["from"])
        self.assertTrue(self.look(True))
        e, = self.r.drain()
        self.assertIsNone(e["longest"])
        f, = ftguard.findings([e])
        self.assertIn("al arrancar", f["detail"])

    def test_a_check_that_fails_is_one_without_an_answer(self):
        def broken():
            raise bpflsm.BpfError(errno.EBADF, "map")
        with mock.patch.object(vitals, "swallowed") as told:
            self.assertFalse(self.r.look(broken))
        self.assertEqual(told.call_count, 2)
        self.assertIs(self.r.ok, False)


class Told(unittest.TestCase):
    def test_the_findings(self):
        got = ftguard.findings([
            {"at": 7200.0, "what": "quiet", "ok": False, "from": 1.0},
            {"at": 7200.0, "what": "quiet", "ok": True, "from": 1.0, "to": 4.2, "n": 3, "longest": 2.6}])
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in got], [("kernel_switch", "crit", "runs")] * 2)
        self.assertIn("fanotify", got[0]["detail"])
        self.assertIn("3 s", got[1]["detail"])
        self.assertIn("(veces: 3)", got[1]["detail"])
        self.assertNotEqual(got[0]["fp_key"], got[1]["fp_key"])

    def test_status_and_doctor(self):
        on = {"kernel.ftrace_enabled": {"value": "1", "ok": True, "why": None}}
        off = {"kernel.ftrace_enabled": {"value": "0", "ok": False, "why": "refused"}}
        for switches, runs, level, todo in ((on, {"ok": True, "gaps": 0}, doctor.OK, None), (on, None, doctor.OK, None),
                                            (on, {"ok": None, "gaps": 0}, doctor.OK, None),
                                            (on, {"ok": False, "gaps": 1}, doctor.FAIL, "reinici"),
                                            (off, {"ok": False, "gaps": 1}, doctor.FAIL, "sysctl -w")):
            st = {"switches": switches, "runs": runs}
            lines = ftguard.status_lines(st)
            self.assertEqual(any("no contestan" in x for x in lines), bool(runs) and runs["ok"] is False)
            with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: st):
                got = doctor.check_kernel_switches({})
            self.assertEqual(got["status"], level, runs)
            self.assertEqual("cada segundo" in got["detail"], bool(runs) and runs["ok"] is True)
            if todo:
                self.assertEqual([x for x in lines if todo not in x], [])
                self.assertIn(todo, got["fix"])

    def test_the_shield_does_not_count_as_verified(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.runs, k.lin = ftguard.Runs(), None
        kc = types.SimpleNamespace(verify=lambda: {"ok": 9, "total": 9, "bad": []})
        for ok, good in ((True, 9), (None, 9), (False, 0)):
            k.runs.ok = ok
            k._shield_verify(kc, 1.0)
            self.assertEqual(k.shield_verified["ok"], good)
            parts = kcover.shield_parts(kcover.shield_report({"kcover": ["kill"], "shield_verified": k.shield_verified}))
            self.assertEqual(any("no contestan" in p for p in parts), ok is False)


class TheShieldIsAskedForReal(unittest.TestCase):
    """El canario del escudo, y lo que vale su respuesta según el gate lleve o no su latido."""

    def setUp(self):
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.runs, self.k.lin = ftguard.Runs(), object()
        self.k.runs.ok = True
        self.kc = types.SimpleNamespace(verify=lambda: {"ok": 9, "total": 9, "bad": []}, armed=True,
                                        enforcing={"credexec"})
        self.asked = []

    def ask(self, now, answer, lapsed=False):
        with mock.patch.object(kshield, "canary", lambda lin: self.asked.append(now) or answer), \
                mock.patch.object(kept, "lapsed", lambda *a: lapsed):
            self.k._shield_verify(self.kc, now)
        return self.k.shield_verified["canary"]

    def test_a_good_answer_holds_for_ten_minutes(self):
        self.assertIs(self.ask(1000.0, True), True)
        self.assertIs(self.ask(1030.0, False), True)
        self.assertIs(self.ask(1000.0 + self.k.CANARY_EVERY_S, True), True)
        self.assertEqual(self.asked, [1000.0, 1000.0 + self.k.CANARY_EVERY_S])

    def test_a_bad_one_is_told_and_asked_again_at_the_next_round(self):
        self.assertIs(self.ask(1000.0, False), False)
        self.assertIs(self.ask(1030.0, False), False)
        self.assertIs(self.ask(1060.0, True), True)
        self.assertEqual(self.asked, [1000.0, 1030.0, 1060.0])

    def test_with_no_beat_a_bad_answer_says_nothing_and_is_asked_again(self):
        self.assertIsNone(self.ask(1000.0, False, lapsed=True))
        self.assertIs(self.ask(1030.0, False), False)
        self.assertEqual(self.asked, [1000.0, 1030.0])

    def test_with_no_beat_a_good_answer_is_good(self):
        self.assertIs(self.ask(1000.0, True, lapsed=True), True)

    def test_the_beat_lapses_a_second_before_the_kernel_says_so(self):
        book = types.SimpleNamespace(fds={"hb": 3}, last=100.0)
        with mock.patch.object(kept, "current", book):
            self.assertFalse(kept.lapsed(100.0 + kept.ORPHAN_S - 1.5))
            self.assertTrue(kept.lapsed(100.0 + kept.ORPHAN_S - 1))
        for none in (None, types.SimpleNamespace(fds={}, last=0.0)):
            with mock.patch.object(kept, "current", none):
                self.assertFalse(kept.lapsed(1e6))


class InTheKeeper(unittest.TestCase):
    def setUp(self):
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.sg, self.k.runs, self.k.lock, self.k.events = None, ftguard.Runs(), contextlib.nullcontext(), []
        self.k.sec = self.k.mg = self.k.kc = None
        self.k.gap = types.SimpleNamespace(restart=lambda: False)
        self.ok = True
        # con los pids del núcleo, corra donde corra la suite; en un contenedor, la prueba que lo dice
        p = mock.patch.object(kshield, "nested_pidns", lambda *a: False)
        p.start()
        self.addCleanup(p.stop)

    def said(self, fn):
        with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(ftguard, "switch_on", lambda *a: None):
            fn()
        return out.getvalue()

    def test_what_it_announces_waits_for_the_answer(self):
        self.assertEqual(self.said(lambda: self.k._announce("uno")), "")            # aún no se sabe si habrá quien pregunte
        self.k.sg = types.SimpleNamespace(check=lambda: self.ok, attempts=lambda: [], tpm_strict=True)
        self.assertEqual(self.said(lambda: self.k._announce("dos")), "")
        self.ok = False
        self.assertIn("no contestaron", self.said(lambda: self.k.check_runs(now=True)))
        self.assertEqual(self.said(lambda: self.k.check_runs(now=True)), "")        # una vez
        self.assertEqual(self.said(lambda: self.k._announce("tres")), "")
        self.ok = True
        self.assertEqual(self.said(lambda: self.k.check_runs()), "")                # aún no toca
        self.assertEqual(self.said(lambda: self.k.check_runs(now=True)), "uno\ndos\ntres\n")
        self.assertEqual(self.said(lambda: self.k._announce("cuatro")), "cuatro\n")
        with mock.patch.object(selfprotect, "_tries_full", lambda s: []):
            got = [e for e in self.k.poll() if e["action"] == "kernel_switch"]
            self.assertEqual([(e["what"], e["ok"]) for e in got], [("quiet", False), ("quiet", True)])
            self.assertEqual(self.k.poll(), [])

    def test_its_own_switches_before_it_is_registered_are_no_attempt(self):
        tries = [{"sender": who, "n": 1, "sig": bpflsm.SWITCH_MARK, "target": 0, "uid": 0, "comm": "x"}
                 for who in (os.getpid(), 4_000_000)]
        self.k.sec = types.SimpleNamespace(attempts=lambda: tries, anchors=dict, fds={})
        with mock.patch.object(selfprotect, "_tries_full", lambda s: []), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: None):
            self.assertEqual([e["sender"] for e in self.k.poll() if e["action"] == "self_denied"], [4_000_000])

    def test_without_self_protection_in_the_kernel_it_says_it_at_once(self):
        self.k._announce("antes")
        self.k.why_code = "off"
        self.assertEqual(self.said(lambda: self.k._announce("uno")), "antes\nuno\n")
        self.k.to_say.append("dos")
        self.assertEqual(self.said(self.k.check_runs), "dos\n")
        self.assertIsNone(self.k.runs.ok)

    def test_in_a_container_with_its_own_pids_there_is_nobody_to_ask(self):
        self.k.sg = types.SimpleNamespace(check=lambda: self.fail("no se pregunta"))
        self.k.to_say = ["antes"]
        with mock.patch.object(kshield, "nested_pidns", lambda: True):
            self.assertEqual(self.said(self.k.check_runs), "antes\n")
            self.assertEqual(self.said(lambda: self.k._announce("uno")), "uno\n")
        self.assertIsNone(self.k.runs.ok)

    def test_the_programs_are_asked_as_soon_as_they_are_loaded(self):
        asked = []

        class SelfGuard:
            tpm_guarded = False

            def __init__(self, ring=None):
                pass

            def gate_alive(self):
                asked.append("alive")

            def check(self):
                asked.append("check")
                return True

            def protect(self, procs):
                asked.append("protect")

            def allow_systemd(self, yes):
                asked.append("systemd")
        with tempfile.TemporaryDirectory(prefix="arx-runs-") as d, \
                mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d, "ARX_STATE_DIR": d}), \
                mock.patch.object(bpflsm, "SelfGuard", SelfGuard), mock.patch.object(bpflsm, "available", lambda: (True, "")), \
                mock.patch.object(selfprotect, "arx_procs", lambda *a, **k: {}):
            k = selfprotect.Keeper({"protect": {"enabled": True}})
            for name in ("_sync_modules", "_sync_binds", "_sync_kcover", "_audit_units", "_identity_events", "_sweep_foreign",
                         "_sync_cgfiles", "_sync_arx_files"):
                setattr(k, name, lambda *a, **kw: None)
            out = self.said(k.sync)
            sent = []
            for sg in (k.sg, None):
                k.sg = sg
                k._answer(types.SimpleNamespace(sendall=lambda b: sent.append(json.loads(b))), {"op": "status"}, os.getpid())
        self.assertEqual([st["runs"] for st in sent], [{"ok": True, "gaps": 0}, None])
        self.assertEqual(asked[:3], ["alive", "check", "protect"])
        self.assertIn("autoprotección en el núcleo", out)
        self.assertTrue(k.runs.ok)


class InTheGate(unittest.TestCase):
    def test_what_the_gate_announces_goes_through_the_keeper(self):
        g, said = gate.Gate.__new__(gate.Gate), []
        with contextlib.redirect_stdout(io.StringIO()) as out:
            g._announce("uno")
            g.keeper = types.SimpleNamespace(_announce=said.append)
            g._announce("dos")
        self.assertEqual((out.getvalue(), said), ("uno\n", ["dos"]))

    def test_its_state(self):
        runs = ftguard.Runs()
        for keeper, got in ((None, None), (types.SimpleNamespace(sg=None, runs=runs), None),
                            (types.SimpleNamespace(sg=object(), runs=runs), {"ok": None, "gaps": 0})):
            self.assertEqual(gate._runs_now(types.SimpleNamespace(keeper=keeper)), got)

    def test_its_state_file_follows_them(self):
        k = types.SimpleNamespace(sg=object(), runs=ftguard.Runs(), fg=None)
        with tempfile.TemporaryDirectory(prefix="arx-runs-") as d, \
                mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d, "ARX_STATE_DIR": d}), \
                mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="observe")
            g.keeper = k
            for ok in (True, False):
                k.runs.ok = ok
                gate._save_status(g)
                with open(os.path.join(d, "gate_state.json"), encoding="utf-8", newline="\n") as f:
                    self.assertEqual(json.load(f)["runs"], {"ok": ok, "gaps": 0})

    def test_every_turn_of_the_whole_gate(self):
        from test_0112_tmpleak import _serve
        turns = []

        class Keeper:
            extra_fds = None

            def __init__(self, *a, **k):
                pass

            def serve(self, *a, **k):
                return None

            start_follow = sync = close = loose = serve

            def poll(self):
                return []

            def accept_ok(self):
                return False

            def config_in_force(self, current):
                return current

            def check_runs(self):
                turns.append(1)

        def once(g):
            if len(turns) == 3:
                g.stop.set()
        self.assertIsNone(_serve(once, patches=[mock.patch.object(selfprotect, "Keeper", Keeper)])["err"])
        self.assertEqual(len(turns), 3)

    def test_every_turn_of_its_loop(self):
        turns = []

        class Keeper:
            taken_by = desk = None

            def __init__(self, cfg, watch_path=None):
                pass

            def check_runs(self):
                turns.append(1)
                if len(turns) == 3:
                    raise KeyboardInterrupt

            def __getattr__(self, name):
                return lambda *a, **k: None
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(gate, "_barriers", lambda: None), \
                mock.patch.object(selfprotect, "Keeper", Keeper), mock.patch.object(gate, "_rest", lambda g, s: False), \
                mock.patch.object(gate, "_stop_on_signals", lambda g: None), \
                mock.patch.object(selfprotect, "start_unit_cache", lambda: None), \
                mock.patch.object(selfprotect, "lock_memory", lambda: None), \
                mock.patch.object(gate, "_limits_watch", lambda *a: None), \
                mock.patch.object(gate, "_drop_stale_gate_pins", lambda k: None), \
                mock.patch.object(gate.tpmseal, "set_budget", lambda *a, **k: None), \
                mock.patch.object(gate, "_sd_notify", lambda m: None):
            self.assertEqual(gate._verifier_only({}, ftguard.Guard()), 0)
        self.assertEqual(len(turns), 3)


class InTheGuardian(unittest.TestCase):
    def test_it_looks_at_the_switches_while_the_gate_uses_them(self):
        seen = []
        with mock.patch.object(ftguard._local, "round", lambda wanted: seen.append(wanted) or []):
            for st in ({"switches": {"kernel.ftrace_enabled": {"ok": True}}}, {"switches": None}, {}):
                with mock.patch.object(gate, "status", lambda st=st: st):
                    self.assertEqual(ftguard.local_findings(), [])
            with mock.patch.object(gate, "status", side_effect=OSError("disco")), mock.patch.object(vitals, "swallowed") as told:
                self.assertEqual(ftguard.local_findings(), [])
            self.assertEqual(told.call_count, 1)
        self.assertEqual(seen, [True, False, False, False])


class InTheWitness(unittest.TestCase):
    def alerts(self, old, new, **k):
        srv, got = witness_server.Witness.__new__(witness_server.Witness), []
        srv.alert = lambda a, sev, key, text, **kw: got.append((sev, text))
        gate_ = lambda runs, started=1: {"started": started, "accounts": "a", "files": "f", "auth": {}, "runs": runs}  # noqa: E731
        srv._gate_transition({"last": {"gate": gate_(old)}} if old != "none" else {}, {"gate": gate_(new, **k)})
        return got

    def test_when_they_stop_answering(self):
        good, bad = {"ok": True, "gaps": 0}, {"ok": False, "gaps": 1}
        for old in (good, None, {}, "none", {"ok": None, "gaps": 0}):
            (sev, text), = self.alerts(old, bad)
            self.assertEqual(sev, "crit")
            self.assertIn("no contestan", text)
        self.assertEqual(self.alerts(bad, bad), [])
        self.assertEqual(self.alerts(bad, {"ok": True, "gaps": 1}), [])
        self.assertEqual(self.alerts(good, good), [])

    def test_a_gap_between_two_beats(self):
        good = {"ok": True, "gaps": 1}
        (sev, text), = self.alerts(good, {"ok": True, "gaps": 2})
        self.assertEqual(sev, "crit")
        self.assertIn("no contestaron", text)
        self.assertEqual(self.alerts({"ok": True, "gaps": 0}, {"ok": True, "gaps": 2}, started=2), [])   # otro gate

    def test_an_arx_that_does_not_send_it(self):
        for old, new in ((None, None), ({"ok": True, "gaps": 0}, None), (None, {"ok": True, "gaps": 4}), ("x", [1]),
                         ({"ok": True, "gaps": "1"}, {"ok": True, "gaps": "2"})):
            self.assertEqual(self.alerts(old, new), [])

    def test_the_guardian_passes_on_what_the_gate_says(self):
        self.addCleanup(accounts._forget_gate)
        with mock.patch.dict(selfprotect._gate_seen, {"started": 1000.0, "accounts": "a1", "tainted": False}, clear=True), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: None), \
                mock.patch.object(bpflsm, "secret_sets", lambda *a: []):
            for runs in ({"ok": True, "gaps": 0}, {"ok": False, "gaps": 1}, None):
                selfprotect.gate_restart_findings({"started": 1000.0, "accounts": "a1", "runs": runs})
                self.assertEqual(selfprotect.gate_beat()["runs"], runs)

    def test_the_beat_carries_it(self):
        st = {"started": 5, "accounts": "a", "files": "f", "auth": {}, "runs": {"ok": True, "gaps": 0}, "otra": 1}
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: st):
            got = selfprotect.gate_beat(ask=True)
        self.assertEqual(got["runs"], {"ok": True, "gaps": 0})
        self.assertNotIn("otra", got)


if __name__ == "__main__":
    unittest.main()

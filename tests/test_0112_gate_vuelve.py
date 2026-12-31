"""0.1.2 · gate-vuelve: cómo vuelve el gate y qué dice.

  · lo que PID 1 intenta con los cgroups de Arx durante un apagado (también uno que se cancela) es el apagado: se dice
    como información, no como un ataque; fuera de un apagado, crítico como siempre.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, selfprotect  # noqa: E402


class WhatSystemdDoesInAShutdown(unittest.TestCase):
    def poll(self, keeper, sender=1, sig=None):
        sig = bpflsm.CG_MARK if sig is None else sig
        keeper.sg = SimpleNamespace(attempts=lambda: [{"sender": sender, "sig": sig, "n": 8, "target": 9, "uid": 0,
                                                       "comm": "systemd"}], tpm_strict=True, lost=0, seen={})
        keeper.sec = None
        with mock.patch.object(selfprotect, "_tries_full", lambda sg: []), \
                mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/lib/systemd/systemd"):
            return [e for e in keeper.poll() if e["action"] in ("self_denied", selfprotect.USUAL_ACTION)]

    def test_in_a_shutdown_or_just_after_one_that_was_cancelled_it_is_information(self):
        k = selfprotect.Keeper({})
        k.shutdown = True
        (ev,) = self.poll(k)
        self.assertTrue(ev["shutdown"])
        (f,) = selfprotect.findings([ev])
        self.assertEqual(f["sev"], "info")
        self.assertNotIn("target", f)
        k.shutdown = False
        k.shutdown_last = time.monotonic() - 30                      # cancelado hace 30 s
        self.assertTrue(self.poll(k)[0].get("shutdown"))

    def test_otherwise_it_is_critical(self):
        k = selfprotect.Keeper({})
        k.shutdown, k.shutdown_last = False, time.monotonic() - 3600
        (ev,) = self.poll(k)
        self.assertNotIn("shutdown", ev)
        self.assertEqual(selfprotect.findings([ev])[0]["sev"], "crit")
        k.shutdown = True
        (ev,) = self.poll(k, sender=4242)                              # otro que no es PID 1, en pleno apagado
        self.assertEqual(selfprotect.findings([ev])[0]["sev"], "crit")
        (ev,) = self.poll(k, sig=9)                                    # PID 1 con una señal: lo de siempre
        self.assertNotIn("shutdown", ev)

    def test_the_end_of_a_shutdown_is_remembered(self):
        k = selfprotect.Keeper({})
        k.shutdown = True
        with mock.patch.object(k, "_allow_systemd", lambda: None), mock.patch.object(k, "_rest", lambda on: None), \
                mock.patch.object(k, "_unmark", lambda: None):
            k._shutdown_ends()
        self.assertTrue(k._in_shutdown())


class AStopWithTheWindowLastsAsLongAsTheWindow(unittest.TestCase):
    def setUp(self):
        import tempfile, shutil
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.clock = [1000.0]
        from arx.modules import opwrites
        for obj, name, fn in ((opwrites, "boot_now", lambda: self.clock[0]),
                              (selfprotect, "_boot_id", lambda: "b1")):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def keeper(self):
        return SimpleNamespace(windows=[{"account": "ana", "until": time.time() + 180, "b_until": 1180.0}],
                               unlocked_until=time.time() + 180)

    def test_said_when_it_stops_and_when_it_comes_back(self):
        ev = selfprotect.window_stop_event(self.keeper())
        self.assertEqual((ev["action"], ev["account"]), ("self_gate_window_stop", "ana"))
        self.assertIn("vuelve cuando se cierre", selfprotect.findings([ev])[0]["detail"])
        self.assertFalse(selfprotect.window_stop_due())
        self.clock[0] = 1181.0
        self.assertTrue(selfprotect.window_stop_due())
        back = selfprotect.window_return_event()
        self.assertEqual((back["action"], back["closed"]), ("self_gate_window_back", True))
        self.assertIn("volvió al cerrarse la ventana de ana", selfprotect.findings([back])[0]["detail"])
        self.assertIsNone(selfprotect.window_stop())                # la marca ya no vale

    def test_started_again_inside_the_window_is_said_too(self):
        selfprotect.window_stop_event(self.keeper())
        back = selfprotect.window_return_event()
        self.assertFalse(back["closed"])
        self.assertIn("antes de que se cerrara", selfprotect.findings([back])[0]["detail"])

    def test_a_mark_of_another_boot_is_not_this_ones(self):
        selfprotect.window_stop_event(self.keeper())
        with mock.patch.object(selfprotect, "_boot_id", lambda: "b2"):
            self.assertIsNone(selfprotect.window_stop())

    def test_the_guard_and_revive_bring_it_back_when_it_closes(self):
        from arx.modules import service
        selfprotect.window_stop_event(self.keeper())
        started = []
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "inactive"}):
            self.assertFalse(selfprotect.window_return(start=started.append))
            self.assertEqual(service.revive_due(run=lambda argv: 1), 1)
            self.clock[0] = 1200.0
            self.assertTrue(selfprotect.window_return(start=lambda u: started.append(u) or True))
            self.assertEqual(service.revive_due(run=lambda argv: 1), 0)
        self.assertEqual(started, ["arx-gate.service"])
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "active"}):
            self.assertFalse(selfprotect.window_return(start=lambda u: self.fail("ya está")))
        self.assertEqual(service.revive_due(run=lambda argv: 0), 0)       # en fallo, como siempre

    def test_revive_leaves_what_a_living_gate_has_pinned(self):
        """arx-revive suelta a quien esperaba solo sin gate: ni el de su unidad, ni otro registrado que siga vivo."""
        from arx.modules import service, unithome
        me, went = selfprotect._stat(os.getpid()) or (0, 1), []
        who = {}
        fd = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        mine = {(os.getpid(), 1): (0, me[1])}
        with mock.patch.object(unithome, "let_go", lambda **kw: went.append(kw) or 0), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/s/arx-sec-1"]), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: os.dup(fd)), \
                mock.patch.object(bpflsm, "map_items", lambda *a, **k: dict(who)), \
                mock.patch.object(selfprotect, "_stat", lambda pid: mine.get((pid, 1))):
            for main, entry, want in ((4242, None, 0), (None, (bpflsm.ROLE_GATE, me[1]), 0),
                                      (None, (bpflsm.ROLE_GATE, me[1] + 1), 1), (None, (bpflsm.ROLE_GUARD, me[1]), 1),
                                      (None, None, 1)):
                who.clear(), went.clear()
                if entry:
                    who[bpflsm.who_key(os.getpid(), *entry)] = bytes(4)
                with mock.patch.object(selfprotect, "_systemd_main", lambda unit: main):
                    service.revive_due(run=lambda argv: 1)
                self.assertEqual(len(went), want, (main, entry))
        self.assertEqual(went, [{"late": True}])

    def test_a_new_guard_waits_until_the_gate_knows_it(self):
        from arx.modules import knownunits
        t, gate, known = knownunits.Teller(), [True], [False]
        with mock.patch.object(selfprotect, "gate_in_place", lambda: gate[0]), \
                mock.patch.object(selfprotect, "registered_as", lambda pid, role: known[0]
                                  and (pid, role) == (os.getpid(), bpflsm.ROLE_GUARD)):
            self.assertFalse(t._known(100.0))
            known[0] = True
            self.assertTrue(t._known(110.0))
            known[0] = False
            self.assertTrue(t._known(120.0))                    # ya lo conocía: el gate que venga también
            t = knownunits.Teller()
            self.assertEqual([t._known(100.0), t._known(100.0 + knownunits.KNOWN_S)], [False, True])
            gate[0] = False
            self.assertTrue(knownunits.Teller()._known(100.0))


class OnlyStartsThatDieBeforeReadyCount(unittest.TestCase):
    def setUp(self):
        import tempfile, shutil
        from arx.modules import gate
        self.gate = gate
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.clock = [100.0]
        self.anchors = []
        for obj, name, fn in ((gate, "_boot_now", lambda: self.clock[0]), (selfprotect, "_boot_id", lambda: "b1"),
                              (bpflsm, "anchor_entries", lambda root=None: list(self.anchors))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(gate._ready_state.update, {"sent": False, "hook": None})
        gate._ready_state.update(sent=False, hook=None)

    def start(self):
        self.clock[0] += 1
        return self.gate.start_wait()

    def test_each_start_that_does_not_get_ready_waits_more_up_to_a_minute(self):
        waits = [self.start()[0] for _ in range(10)]
        self.assertEqual(waits, [0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0])

    def test_one_that_got_ready_and_died_comes_back_at_once(self):
        for _ in range(5):
            self.start()
        self.gate._ready_state["sent"] = False
        self.gate._sd_notify("READY=1")                         # sin NOTIFY_SOCKET: solo cuenta
        self.assertTrue(self.gate._ready_state["sent"])
        self.assertEqual(self.start(), (0.0, 0))

    def test_the_kernel_says_it_got_ready_whatever_run_says(self):
        for _ in range(5):
            self.start()
        self.anchors.append({"kind": bpflsm.ANCHOR_GATE_READY, "at": self.clock[0] + 0.5, "aux": 0, "id": 7,
                             "digest": bytes(32), "set": "x"})
        self.clock[0] += 0.5
        self.assertEqual(self.start(), (0.0, 0))                 # aunque /run dijera lo contrario

    def test_another_boot_starts_from_zero(self):
        for _ in range(5):
            self.start()
        with mock.patch.object(selfprotect, "_boot_id", lambda: "b2"):
            self.assertEqual(self.start(), (0.0, 0))

    def test_ready_is_anchored_in_the_kernel(self):
        put = []
        keeper = SimpleNamespace(sec=SimpleNamespace(anchor_put=lambda *a, **k: put.append((a, k))))
        self.gate._ready_state["hook"] = lambda: self.gate._anchor_ready(keeper)
        self.gate._ready_reached()
        (args, kw), = put
        self.assertEqual(args[0], bpflsm.ANCHOR_GATE_READY)
        self.assertTrue(kw.get("only"))

    def test_not_ready_in_time_leaves(self):
        exits = []
        idle = {"spent": lambda: 0.0, "inside": lambda: False}
        t = self.gate._ready_deadline(0.05, exit_=exits.append, **idle)
        t.join(1)
        self.assertEqual(exits, [self.gate.PRE_READY_EXIT])
        self.gate._ready_state["sent"] = True
        exits.clear()
        self.gate._ready_deadline(0.05, exit_=exits.append, **idle).join(1)
        self.assertEqual(exits, [])

    def test_a_slow_tpm_does_not_count_toward_getting_ready(self):
        """Un TPM de mentira que tarda 40 s: lo que se le espera no cuenta en el plazo, systemd recibe más plazo
        mientras tanto y se dice una vez."""
        import io
        from contextlib import redirect_stdout
        now = [0.0]
        sent, exits = [], []
        t = self.gate._ReadyDeadline(30, exits.append, clock=lambda: now[0],
                                     tpm_since=lambda: 5.0 if 5.0 <= now[0] < 45.0 else None, notify=sent.append,
                                     spent=lambda: 0.0, inside=lambda: False)
        out = io.StringIO()
        with redirect_stdout(out):
            while now[0] < 68.0:                 # 30 s que cuentan + 40 s del TPM (mirado cada segundo)
                now[0] += 1.0
                self.assertTrue(t.step(), now[0])
            self.assertEqual(exits, [])
            now[0] = 71.0
            self.assertFalse(t.step())
        self.assertEqual(exits, [self.gate.PRE_READY_EXIT])
        self.assertTrue(sent and all(m.startswith("EXTEND_TIMEOUT_USEC=") for m in sent))
        self.assertEqual(len(sent), 40)
        left = [int(m.split("=")[1]) / 1e6 for m in sent]
        self.assertAlmostEqual(left[-1], 30 - 5 + self.gate.EXTEND_MARGIN_S, delta=1.5)
        self.assertEqual(out.getvalue().count("TPM"), 1)

    def deadline(self, spent=lambda now: 0.0, inside=lambda now: False):
        """Cuándo se va un arranque que nunca llega a READY, y lo que se le dijo a systemd."""
        import io
        from contextlib import redirect_stdout
        now, exits, sent = [0.0], [], []
        t = self.gate._ReadyDeadline(30, exits.append, clock=lambda: now[0], tpm_since=lambda: None, notify=sent.append,
                                     spent=lambda: spent(now[0]), inside=lambda: inside(now[0]))
        with redirect_stdout(io.StringIO()):
            while t.step():
                now[0] += 1.0
        self.assertEqual(exits, [self.gate.PRE_READY_EXIT])
        return now[0], sent

    def test_a_start_that_keeps_working_has_more_time(self):
        """Lo que pasa gastando procesador, o con el núcleo haciendo algo suyo, no cuenta: hasta READY_BUSY_MAX_S."""
        most = self.gate.READY_BUSY_MAX_S
        at, sent = self.deadline()
        self.assertAlmostEqual(at, 30, delta=1.5)               # sin hacer nada: el plazo de siempre
        self.assertEqual(sent, [])
        at, sent = self.deadline(spent=lambda now: now * 0.3)
        self.assertAlmostEqual(at, 30 + most, delta=1.5)
        self.assertTrue(sent and all(m.startswith("EXTEND_TIMEOUT_USEC=") for m in sent))
        self.assertAlmostEqual(self.deadline(inside=lambda now: True)[0], 30 + most, delta=1.5)
        self.assertAlmostEqual(self.deadline(spent=lambda now: min(now, 20.0))[0], 50, delta=1.5)   # trabajó y se paró
        self.assertAlmostEqual(self.deadline(spent=lambda now: now * 0.01)[0], 30, delta=1.5)

    def test_a_tpm_that_never_answers_counts_after_a_while(self):
        now, exits = [0.0], []
        t = self.gate._ReadyDeadline(30, exits.append, clock=lambda: now[0], tpm_since=lambda: 0.0,
                                     notify=lambda m: None, spent=lambda: 0.0, inside=lambda: False)
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            while t.step():
                now[0] += 1.0
        self.assertEqual(exits, [self.gate.PRE_READY_EXIT])
        self.assertAlmostEqual(now[0], self.gate.READY_TPM_MAX_S + 30, delta=1.5)

    def test_while_the_tpm_is_in_use_it_is_known(self):
        from arx import tpmseal
        self.assertIsNone(tpmseal.waiting_since())
        with tpmseal.waiting():
            with tpmseal.waiting():
                self.assertIsNotNone(tpmseal.waiting_since())
            self.assertIsNotNone(tpmseal.waiting_since())
        self.assertIsNone(tpmseal.waiting_since())
        with self.assertRaises(OSError):
            with tpmseal._Tpm("/nonexistent/tpm"):
                pass
        self.assertIsNone(tpmseal.waiting_since())

    def test_a_real_wait_on_the_tpm_holds_the_deadline(self):
        import io
        import threading as th
        from contextlib import redirect_stdout
        from arx import tpmseal
        exits, sent = [], []
        held, go = th.Event(), th.Event()

        def slow_tpm():
            with tpmseal.waiting():
                held.set()
                go.wait(2)
        w = th.Thread(target=slow_tpm)
        w.start()
        held.wait(1)
        with redirect_stdout(io.StringIO()):
            t = self.gate._ReadyDeadline(0.2, exits.append, notify=sent.append, tick=0.02)
            t.start()
            time.sleep(0.6)                       # el TPM tarda el triple del plazo
            self.assertEqual(exits, [])
            go.set()
            w.join(2)
            self.gate._ready_state["sent"] = True
            t.join(1)
        self.assertEqual(exits, [])
        self.assertTrue(sent)

    def test_the_unit_never_stops_trying(self):
        text = self.gate.unit_text("/usr/bin/arx").splitlines()
        self.assertIn("StartLimitIntervalSec=0", text)
        self.assertIn("RestartSec=500ms", text)
        self.assertIn("TimeoutStartSec=95", text)
        self.assertGreaterEqual(95, self.gate.START_WAIT_MAX_S + self.gate.READY_LIMIT_S)


class FakeSet:
    path, pinned, fds = "", False, {}

    def __init__(self):
        self.a, self.p = {}, {}

    def anchors(self):
        return dict(self.a)

    def anchor_put(self, kind, aux, aid, at, digest, only=False):
        if only:
            for k in [k for k in self.a if k[0] == kind]:
                self.a.pop(k)
        self.a[(kind, aux, aid)] = (at, digest)
        return True

    def anchor_drop(self, kind, aux, aid):
        self.a.pop((kind, aux, aid), None)

    def progs(self):
        return dict(self.p)

    def prog_put(self, kind, aux, aid, at, digest):
        self.p[(kind, aux, aid)] = (at, digest)
        return True

    def prog_drop(self, kind, aux, aid):
        self.p.pop((kind, aux, aid), None)

    def vacate(self, entry):
        return True

    def close(self):
        pass


class WhatTheKernelFailedWithIsSealed(unittest.TestCase):
    def setUp(self):
        self.sec = FakeSet()
        bpflsm.seal_with(self.sec)
        self.addCleanup(bpflsm.seal_with, None)
        self.addCleanup(bpflsm._sealer["sealed"].clear)
        self.addCleanup(bpflsm._sealer["loaded"].clear)
        self.sec.a.clear()                      # sin el pid del gate (lo comprueban las de abajo)
        self.sec.p.clear()
        p = mock.patch.dict(bpflsm._sealer, {"may_seal": None})
        p.start()
        self.addCleanup(p.stop)

    def load(self, errno_=None, log="0: R1 type=ctx expected=fp\nprocessed 4 insns"):
        calls = []

        def fake(*a, **k):
            calls.append([k for (k, _a, _i) in self.sec.p])        # lo apuntado mientras carga
            if errno_ is not None:
                err = bpflsm.BpfError(errno_, "rechazado")
                err.verifier_log = log                              # lo que escribió el verificador
                raise err
            return 33, ""
        with mock.patch.object(bpflsm, "_prog_load", fake):
            return bpflsm.prog_load(b"\x95" + b"\0" * 7, 7, b"arx_self_cgf"), calls

    def test_it_is_marked_while_it_loads_and_unmarked_after(self):
        (fd, _log), calls = self.load()
        self.assertEqual(fd, 33)
        self.assertEqual(calls, [[bpflsm.ANCHOR_PROG_LOADING]])
        self.assertEqual(self.sec.p, {})

    def test_one_the_verifier_rejects_is_sealed_and_not_loaded_again(self):
        with self.assertRaises(bpflsm.BpfError):
            self.load(22)
        self.assertEqual([k for (k, _a, _i) in self.sec.p], [bpflsm.ANCHOR_PROG_SEALED])
        with self.assertRaises(bpflsm.BpfError) as cm:
            self.load()
        self.assertIn("sealed", str(cm.exception))
        self.assertEqual(list(bpflsm.sealed_now().values()), ["arx_self_cgf"])

    def starts(self, refused, attempts, name=b"arx_kc_agent"):
        """Un arranque del gate: carga `attempts` (variantes) por orden hasta que una entra. (la que entró, las que
        llegaron al núcleo)."""
        asked = []

        def fake(insns, *a, **k):
            asked.append(insns)
            if insns in refused:
                err = bpflsm.BpfError(22, "rechazado")
                err.verifier_log = "0: R1 type=ctx expected=fp"
                raise err
            return 33, ""
        bpflsm._sealer["sealed"].clear()                 # otro proceso: solo queda lo que dice el conjunto
        bpflsm._sealer["loaded"].clear()
        with mock.patch.object(bpflsm, "_prog_load", fake):
            for v in attempts:
                try:
                    bpflsm.prog_load(v, 7, name, variant=v)
                    return v, asked
                except bpflsm.BpfError:
                    continue
        return None, asked

    def test_each_variant_has_its_own_seal(self):
        self.assertEqual(self.starts({b""}, [b"", b"nolu"]), (b"nolu", [b"", b"nolu"]))
        self.assertEqual(bpflsm.sealed_now(), {})                   # cargado, en su otra forma
        for _ in range(2):                                          # y los arranques siguientes, igual, sin repetir
            self.assertEqual(self.starts({b""}, [b"", b"nolu"]), (b"nolu", [b"nolu"]))
            self.assertEqual(bpflsm.sealed_now(), {})

    def test_with_no_variant_loaded_it_is_named_once_also_after_a_restart(self):
        both = {b"", b"nolu"}
        self.assertEqual(self.starts(both, [b"", b"nolu"])[0], None)
        self.assertEqual(list(bpflsm.sealed_now().values()), ["arx_kc_agent"])
        self.assertEqual(self.starts(both, [b"", b"nolu"]), (None, []))
        self.assertEqual(list(bpflsm.sealed_now().values()), ["arx_kc_agent"])

    def test_what_is_loaded_only_to_compare_does_not_seal_the_one_in_use(self):
        self.starts({bpflsm.TO_COMPARE + b"0"}, [bpflsm.TO_COMPARE + b"0"])
        self.assertEqual((bpflsm.sealed_now(), self.sec.p), ({}, {}))
        self.assertEqual(self.starts(set(), [b""]), (b"", [b""]))
        self.starts({b""}, [b"", bpflsm.TO_COMPARE + b"1"], b"arx_sec_open")   # la de comparar no cubre nada
        self.assertEqual(list(bpflsm.sealed_now().values()), ["arx_sec_open"])

    def test_the_key_of_the_whole_program_is_the_one_of_always(self):
        self.assertEqual(bpflsm.prog_key(b"x", None, None, 7, 0), bpflsm.prog_key(b"x", None, None, 7, 0, b""))
        self.assertNotEqual(bpflsm.prog_key(b"x", None, None, 7, 0), bpflsm.prog_key(b"x", None, None, 7, 0, b"nolu"))

    def test_every_second_try_names_its_variant(self):
        """Quien vuelve a cargar un programa con el mismo nombre tras un rechazo dice qué forma es."""
        import re
        src = Path(bpflsm.__file__).parent
        for name, n in (("kguard", 2), ("kshield", 1), ("modguard", 6), ("bpflsm", 4), ("rushguard", 1)):
            text = (src / f"{name}.py").read_text(encoding="utf-8")
            self.assertGreaterEqual(len(re.findall(r"variant=(?!variant)", text)), n, name)

    def test_with_its_map_full_nothing_more_is_marked_and_the_stop_still_fits(self):
        aux = bpflsm.seal_aux()
        for i in range(bpflsm.PROG_ANCHORS_MAX):
            self.sec.p[(bpflsm.ANCHOR_PROG_SEALED, aux, 1000 + i)] = (1.0, b"s" * 32)
        before = dict(self.sec.p)
        with self.assertRaises(bpflsm.BpfError):
            self.load(22)
        self.assertEqual(self.sec.p, before)                    # ni «cargando» ni otro sellado
        self.assertTrue(self.sec.anchor_put(bpflsm.ANCHOR_STOP_SHUTDOWN, 0, 1, 1.0, b"x" * 32))
        self.sec.p.pop((bpflsm.ANCHOR_PROG_SEALED, aux, 1000))
        with self.assertRaises(bpflsm.BpfError):
            self.load(22)
        self.assertEqual(len(self.sec.p), bpflsm.PROG_ANCHORS_MAX)   # con un sitio, sí

    def test_a_passing_failure_is_not_sealed(self):
        with self.assertRaises(bpflsm.BpfError):
            self.load(12)                                           # ENOMEM: otra vez puede ir
        self.assertEqual(self.sec.p, {})

    def test_another_version_of_arx_or_of_the_kernel_tries_again(self):
        with self.assertRaises(bpflsm.BpfError):
            self.load(22)
        with mock.patch.object(bpflsm, "seal_aux", lambda: 12345):
            (fd, _l), _c = self.load()
        self.assertEqual(fd, 33)

    def comes_back(self, killed=None, failed="oops"):
        k = selfprotect.Keeper({})
        k.sec = self.sec
        if killed is not False:
            self.sec.killed_by = lambda pid: killed
        with mock.patch.object(selfprotect, "_load_failed_the_kernel", lambda at: failed):
            k._seal_programs()
        return [e for e in k.events if e["action"] == "self_program_sealed"]

    def test_deaths_with_nothing_against_the_program_do_not_seal_it_soon(self):
        """El gate paró dos veces cargando el mismo, y nada dice que fuera por él: se sigue cargando. Tras varias seguidas,
        sellado; si carga bien entre medias, se empieza a contar otra vez."""
        aux = bpflsm.seal_aux()
        loading, sealed = (bpflsm.ANCHOR_PROG_LOADING, aux, 77), (bpflsm.ANCHOR_PROG_SEALED, aux, 77)
        for n in range(1, selfprotect.SEAL_DEATHS_BLIND):
            self.sec.p[loading] = (100.0 * n, b"k" * 32)
            self.assertEqual(self.comes_back(failed=""), [])
            self.assertEqual(self.sec.p, {(bpflsm.ANCHOR_PROG_DIED, aux, 77): (float(n), b"k" * 32)})
        self.sec.p[loading] = (900.0, b"k" * 32)
        (ev,) = self.comes_back(failed="")
        self.assertEqual(ev["why"], "deaths")
        self.assertEqual(self.sec.p, {sealed: (900.0, b"k" * 32)})
        self.assertNotIn("grep -i bpf", selfprotect.findings([ev])[0]["why"])

    def test_what_says_that_it_was_the_program(self):
        """El núcleo falló en este arranque, o seguía cargándolo pasado lo que se espera a un paso del núcleo."""
        import builtins
        import io
        from arx.modules import arxprog
        from arx.modules import gate
        real, tick = builtins.open, os.sysconf("SC_CLK_TCK") or 100

        def said(tainted, at, started=1000.0):
            def fake(path, *a, **k):
                if path != "/proc/sys/kernel/tainted":
                    return real(path, *a, **k)
                if tainted is None:
                    raise OSError(13, "no")
                return io.BytesIO(b"%d\n" % tainted)
            with mock.patch.object(builtins, "open", fake), \
                    mock.patch.object(arxprog, "stat_fields", lambda p: [b"R"] * 19 + [b"%d" % int(started * tick)]):
                return selfprotect._load_failed_the_kernel(at)
        self.assertEqual(said(0, 995.0), "")
        self.assertEqual(said(4097, 995.0), "")                  # módulos de fuera, propietarios: no es un fallo
        self.assertEqual(said(128, 995.0), "oops")
        self.assertEqual(said(None, 995.0), "oops")
        self.assertEqual(said(0, 1000.0 - gate.KERNEL_STEP_MAX_S), "hung")

    def test_what_is_sealed_is_told_with_its_name(self):
        k = selfprotect.Keeper({})
        with mock.patch.object(bpflsm, "sealed_now", lambda: {1: "?"}):
            k._sealed_say(now=10.0)
        self.assertEqual(k.events, [])
        with mock.patch.object(bpflsm, "sealed_now", lambda: {1: "?", 2: "arx_burst_unlin"}):
            k._sealed_say(now=11.0)                              # sabido, en el acto
        self.assertEqual([e["names"] for e in k.events], [["arx_burst_unlin"]])

    def test_one_death_loading_it_is_not_enough_two_in_a_row_are(self):
        aux = bpflsm.seal_aux()
        self.sec.p[(bpflsm.ANCHOR_PROG_LOADING, aux, 77)] = (1.0, b"k" * 32)
        self.sec.p[(bpflsm.ANCHOR_PROG_SEALED, aux + 1, 78)] = (1.0, b"v" * 32)   # de otra versión: fuera
        self.assertEqual(self.comes_back(), [])
        kinds = {k for (k, _a, _i) in self.sec.p}
        self.assertIn(bpflsm.ANCHOR_PROG_DIED, kinds)
        self.assertNotIn(bpflsm.ANCHOR_PROG_SEALED, kinds)
        self.sec.p[(bpflsm.ANCHOR_PROG_LOADING, aux, 77)] = (2.0, b"k" * 32)       # muere otra vez con el mismo
        ev = self.comes_back()
        self.assertEqual(len(ev), 1)
        self.assertIn((bpflsm.ANCHOR_PROG_SEALED, aux, 77), self.sec.p)
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "high")
        self.assertIs(bpflsm._sealer["sec"], self.sec)

    def test_a_good_load_in_between_starts_the_count_again(self):
        aux = bpflsm.seal_aux()
        key = bpflsm.prog_key(b"arx_self_cgf", None, None, 7, 0)
        aid = bpflsm._prog_id(key)
        self.sec.p[(bpflsm.ANCHOR_PROG_DIED, aux, aid)] = (1.0, key)
        self.load()                                                   # cargó bien
        self.assertNotIn((bpflsm.ANCHOR_PROG_DIED, aux, aid), self.sec.p)

    def test_a_death_by_a_known_signal_does_not_count(self):
        aux = bpflsm.seal_aux()
        self.sec.a[(bpflsm.ANCHOR_GATE_PID, 0, 4242)] = (1.0, bytes(32))
        for _ in range(3):
            self.sec.p[(bpflsm.ANCHOR_PROG_LOADING, aux, 77)] = (2.0, b"k" * 32)
            self.assertEqual(self.comes_back(killed={"sig": 9, "sender": 6660, "uid": 0, "comm": "bash"}), [])
        self.assertNotIn(bpflsm.ANCHOR_PROG_DIED, {k for (k, _a, _i) in self.sec.p})
        # el vigía de systemd (PID 1 con SIGKILL): una carga colgada, cuenta
        for _ in range(2):
            self.sec.p[(bpflsm.ANCHOR_PROG_LOADING, aux, 77)] = (3.0, b"k" * 32)
            self.sec.a[(bpflsm.ANCHOR_GATE_PID, 0, 4242)] = (1.0, bytes(32))
            ev = self.comes_back(killed={"sig": 9, "sender": 1, "uid": 0, "comm": "systemd"})
        self.assertEqual(len(ev), 1)

    def test_the_gate_pid_is_noted_for_the_next_one(self):
        self.assertEqual([i for (k, _a, i) in self.sec.a if k == bpflsm.ANCHOR_GATE_PID], [])
        bpflsm.seal_with(self.sec)
        self.assertEqual([i for (k, _a, i) in self.sec.a if k == bpflsm.ANCHOR_GATE_PID], [os.getpid()])

    def test_a_rejection_after_the_environment_changed_is_not_sealed_and_is_said(self):
        from arx.modules import gate
        events = []
        with mock.patch.object(gate, "env_changed", lambda keeper=None: ["net/core/bpf_jit_harden"]), \
                mock.patch.object(gate, "_append_events", lambda items: events.extend(items)), \
                mock.patch.dict(gate._env_said, {"last": None}), \
                mock.patch.dict(bpflsm._sealer, {"may_seal": gate.may_seal}):
            with self.assertRaises(bpflsm.BpfError):
                self.load(22)
        self.assertNotIn(bpflsm.ANCHOR_PROG_SEALED, {k for (k, _a, _i) in self.sec.p})
        (ev,) = events
        self.assertEqual(ev["changed"], ["net/core/bpf_jit_harden"])
        self.assertIn("no se sella", selfprotect.findings([ev])[0]["detail"])
        with mock.patch.object(gate, "env_changed", lambda keeper=None: None), \
                mock.patch.dict(bpflsm._sealer, {"may_seal": gate.may_seal}):
            with self.assertRaises(bpflsm.BpfError):
                self.load(22)                                         # sin arranque bueno con que comparar, tampoco
        self.assertNotIn(bpflsm.ANCHOR_PROG_SEALED, {k for (k, _a, _i) in self.sec.p})

    def test_the_environment_is_compared_with_the_last_good_start(self):
        from arx.modules import gate
        import tempfile, shutil
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = {"net/core/bpf_jit_enable": "1", "lockdown": "none"}
        now = dict(env)
        with mock.patch.dict(os.environ, {"ARX_RUN_DIR": d}), mock.patch.object(gate, "bpf_env", lambda: dict(now)):
            keeper = SimpleNamespace(sec=self.sec)
            self.assertIsNone(gate.env_changed(keeper))
            gate._anchor_ready(keeper)
            self.assertEqual(gate.env_changed(keeper), [])
            now["net/core/bpf_jit_enable"] = "0"
            self.assertEqual(gate.env_changed(keeper), ["net/core/bpf_jit_enable"])

    def test_while_sealed_it_is_said_again_and_doctor_fails(self):
        from arx.modules import doctor
        with self.assertRaises(bpflsm.BpfError):
            self.load(22)
        k = selfprotect.Keeper({})
        k._sealed_say(now=10_000.0)
        k._sealed_say(now=10_001.0)
        k._sealed_say(now=10_000.0 + k.SEALED_SAY_S + 1)
        ev = [e for e in k.events if e["action"] == "self_programs_sealed"]
        self.assertEqual(len(ev), 2)
        f = selfprotect.findings(ev[:1])[0]
        self.assertEqual(f["sev"], "high")
        self.assertIn("arx_self_cgf", f["detail"])
        self.assertIn("congelar, matar o limitar a Arx por sus cgroups", f["detail"])
        st = {"backend": {"kernel": True}, "programs_sealed": ["arx_self_cgf"]}
        with mock.patch.object(doctor.config, "read_json", lambda *a, **kw: st):
            got = doctor.check_gate_pin({})
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("arx_self_cgf", got["detail"])

    def test_without_the_gates_set_nothing_is_sealed(self):
        bpflsm.seal_with(None)
        calls = []
        with mock.patch.object(bpflsm, "_prog_load", lambda *a, **k: calls.append(1) or (5, "")):
            self.assertEqual(bpflsm.prog_load(b"\x95" + b"\0" * 7, 7, b"x")[0], 5)
        self.assertEqual(calls, [1])


class OnlyTheVerifierSeals(unittest.TestCase):
    """Un programa se sella solo con el registro del verificador en la mano. Lo negado antes de él (EACCES, EPERM con el
    registro vacío) lo decide un módulo de seguridad o la política: se reintenta, y se dice qué módulos hay cargados."""

    def setUp(self):
        self.sec = FakeSet()
        bpflsm.seal_with(self.sec)
        self.addCleanup(bpflsm.seal_with, None)
        self.addCleanup(bpflsm._sealer["sealed"].clear)
        self.addCleanup(bpflsm._sealer["loaded"].clear)
        p = mock.patch.dict(bpflsm._sealer, {"may_seal": None})
        p.start()
        self.addCleanup(p.stop)

    def raw(self, results):
        """_sys de mentira: cada llamada a BPF_PROG_LOAD toma el siguiente resultado (un fd o un errno) y apunta si
        pidió el registro; con registro, escribe `log` en él."""
        import ctypes
        import struct as st
        asked = []

        def fake_sys(cmd, attr):
            level, size, ptr = st.unpack_from("<IIQ", attr, 24)
            asked.append(level)
            got, log = results.pop(0)
            if level and log:
                ctypes.memmove(ptr, log.encode()[:size - 1] + b"\0", min(size, len(log) + 1))
            if isinstance(got, int) and got < 0:
                raise bpflsm.BpfError(-got, os.strerror(-got))
            return got
        return fake_sys, asked

    def test_it_asks_for_the_log_only_when_the_first_load_fails(self):
        fake, asked = self.raw([(40, "")])
        with mock.patch.object(bpflsm, "_sys", fake):
            self.assertEqual(bpflsm._prog_load(b"\x95" + b"\0" * 7, 7, b"arx_x"), (40, ""))
        self.assertEqual(asked, [0])
        fake, asked = self.raw([(-13, ""), (-13, "R1 invalid mem access 'scalar'")])
        with mock.patch.object(bpflsm, "_sys", fake), self.assertRaises(bpflsm.BpfError) as cm:
            bpflsm._prog_load(b"\x95" + b"\0" * 7, 7, b"arx_x")
        self.assertEqual(asked, [0, 1])
        self.assertEqual(cm.exception.errno, 13)
        self.assertIn("invalid mem access", cm.exception.verifier_log)

    def test_a_log_that_did_not_fit_still_says_why(self):
        """Un núcleo que se queda con el principio del registro no dice en él por qué no: se le pide sin el paso a paso."""
        trace, why = "0: (bf) r6 = r1\n" * 8, "BPF program is too large. Processed 1000001 insn"
        with mock.patch.object(bpflsm, "LOG_SIZE", 65):
            fake, asked = self.raw([(-7, ""), (-7, trace), (-7, why)])
            with mock.patch.object(bpflsm, "_sys", fake), self.assertRaises(bpflsm.BpfError) as cm:
                bpflsm._prog_load(b"\x95" + b"\0" * 7, 7, b"arx_x")
            self.assertEqual((asked, cm.exception.errno), ([0, 1, bpflsm.BPF_LOG_STATS], 7))
            self.assertIn(": BPF program is too large. Processed 1000001 insn · 0: (bf) r6 = r1", str(cm.exception))
            fake, asked = self.raw([(-11, ""), (-28, trace), (40, "")])      # solo no cabía el registro
            with mock.patch.object(bpflsm, "_sys", fake):
                self.assertEqual(bpflsm._prog_load(b"\x95" + b"\0" * 7, 7, b"arx_x"), (40, ""))
            self.assertEqual(asked, [0, 1, bpflsm.BPF_LOG_STATS])

    def test_eacces_with_the_verifiers_log_seals(self):
        fake, _ = self.raw([(-13, ""), (-13, "R1 invalid mem access 'scalar'")])
        with mock.patch.object(bpflsm, "_sys", fake), self.assertRaises(bpflsm.BpfError):
            bpflsm.prog_load(b"\x95" + b"\0" * 7, 7, b"arx_self_cgf")
        self.assertEqual([k for (k, _a, _i) in self.sec.p], [bpflsm.ANCHOR_PROG_SEALED])

    def test_eacces_or_eperm_with_an_empty_log_does_not_seal(self):
        for n in (13, 1, 22):
            fake, _ = self.raw([(-n, ""), (-n, "")])
            with mock.patch.object(bpflsm, "_sys", fake), self.assertRaises(bpflsm.BpfError) as cm:
                bpflsm.prog_load(b"\x95" + b"\0" * 7, 7, b"arx_self_cgf")
            self.assertEqual(self.sec.p, {}, n)
            self.assertEqual(bpflsm.load_failure(cm.exception), "denied" if n in (1, 13) else "error")

    def test_what_kind_of_failure_it_is(self):
        def err(n, log=""):
            e = bpflsm.BpfError(n, "x")
            e.verifier_log = log
            return e
        self.assertEqual(bpflsm.load_failure(err(524)), "no_attach")
        self.assertEqual(bpflsm.load_failure(err(95)), "no_attach")
        self.assertEqual(bpflsm.load_failure(err(125)), "sealed")
        self.assertEqual(bpflsm.load_failure(err(13, "R0 !read_ok")), "error")
        self.assertEqual(bpflsm.load_failure(bpflsm.BpfError(1, "x")), "denied")

    def test_the_security_modules_loaded_are_named(self):
        import tempfile
        import shutil
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "lsm"), "w") as f:
            f.write("lockdown,capability,landlock,yama,selinux,bpf")
        with open(os.path.join(d, "lockdown"), "w") as f:
            f.write("none integrity [confidentiality]\n")
        got = bpflsm.foreign_lsms(os.path.join(d, "lsm"), os.path.join(d, "lockdown"), progs=["vendor_bpf"])
        self.assertEqual(got, ["lockdown (confidentiality)", "landlock", "yama", "selinux", "bpf (vendor_bpf)"])
        self.assertEqual(bpflsm.foreign_lsms(os.path.join(d, "lsm"), os.path.join(d, "nada"), progs=[])[-1], "bpf")


class WhatDoesNotLoadIsTriedAgainLater(unittest.TestCase):
    """Lo que no cargó se reintenta a 1, 2, 4… s (hasta 60) y se dice una vez; un núcleo que no engancha programas LSM
    (524, ENOTSUPP) se mira una vez por arranque, y protect status y doctor dicen qué sigue en vigor."""

    def keeper(self):
        k = selfprotect.Keeper({})
        k._sg_wait, k._sg_next, k._sg_said = 0.0, 0.0, None
        return k

    def err(self, n, log=""):
        e = bpflsm.BpfError(n, os.strerror(n) if n != 524 else "Unknown error 524")
        e.verifier_log = log
        return e

    def test_the_wait_grows_up_to_a_minute_and_it_is_said_once(self):
        import io
        from contextlib import redirect_stdout
        k = self.keeper()
        out = io.StringIO()
        waits = []
        with redirect_stdout(out), mock.patch.object(bpflsm, "foreign_lsms", lambda: ["selinux"]):
            for i in range(9):
                k._sg_failed(self.err(13), now=100.0)
                waits.append(k._sg_next - 100.0)
        self.assertEqual(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60])
        self.assertEqual(out.getvalue().count("⚠"), 1)
        self.assertIn("selinux", out.getvalue())
        self.assertEqual(k.why_code, "denied")
        with redirect_stdout(out), mock.patch.object(bpflsm, "foreign_lsms", lambda: ["selinux", "bpf (otro)"]):
            k._sg_failed(self.err(13), now=200.0)
        self.assertEqual(out.getvalue().count("⚠"), 2)              # otro porqué: se dice

    def test_sync_does_not_try_again_before_its_time(self):
        import io
        from contextlib import redirect_stdout
        k = self.keeper()
        made = []

        def refused(ring=None):
            made.append(1)
            raise self.err(13)
        with mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": True}), \
                mock.patch.object(bpflsm, "available", lambda: (True, "bpf")), \
                mock.patch.object(bpflsm, "foreign_lsms", lambda: []), \
                mock.patch.object(bpflsm, "SelfGuard", refused), redirect_stdout(io.StringIO()):
            for _ in range(3):
                k.sg = None
                k.sync({})
            self.assertEqual(made, [1])                          # la primera, y luego a esperar
            k._sg_next = time.monotonic() - 1
            k.sync({})
            self.assertEqual(made, [1, 1])
            self.assertEqual(k._sg_wait, 2.0)

    def test_a_kernel_that_does_not_attach_lsm_programs_is_looked_at_once(self):
        import io
        from contextlib import redirect_stdout
        k = self.keeper()
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.dict(bpflsm._attached, {"arx_cgmv": 26}, clear=True):
            k._sg_failed(self.err(524))
            k._sg_failed(self.err(524))
            st = k._sg_status()
        self.assertEqual(k._sg_next, float("inf"))
        self.assertEqual(k.why_code, "no_attach")
        self.assertEqual(out.getvalue().count("⚠"), 1)
        self.assertIn("las señales que matarían o pararían a Arx", st["self_missing"])
        self.assertIn("los procesos de Arx que alguien saque de su cgroup", st["self_kept"])
        self.assertNotIn("self_retry_s", st)

    def test_protect_status_and_doctor_say_what_stays(self):
        import io
        from contextlib import redirect_stdout
        from arx.modules import doctor
        k = self.keeper()
        with redirect_stdout(io.StringIO()), mock.patch.dict(bpflsm._attached, {}, clear=True):
            k._sg_failed(self.err(524))
            gst = {"ok": True, "loaded": False, "why": k.why, "why_code": k.why_code, **k._sg_status()}
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **kw: gst), \
                mock.patch.object(bpflsm, "available", lambda: (True, "bpf")):
            st = selfprotect.status({})
            with mock.patch.object(doctor.config, "read_json", lambda *a, **kw: {}):
                got = doctor.check_gate_pin({})
        self.assertEqual(st["kernel_code"], "no_attach")
        self.assertTrue(st["missing"] and st["kept"])
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("systemd vuelve a arrancar los servicios de Arx si mueren", got["detail"])
        self.assertIn("trazar a Arx", got["detail"])

    def test_doctor_says_when_nothing_stays_with_the_gate_out(self):
        from arx.modules import doctor
        for kept, warns in (({"on": False, "why": "BpfError: [Errno 7]"}, True),
                            ({"on": False, "why": "starting"}, False), ({"on": True, "why": ""}, False)):
            gst = {"ok": True, "loaded": True, "kept": kept}
            with self.subTest(kept=kept), mock.patch.object(selfprotect, "ask_gate", lambda *a, **kw: gst), \
                    mock.patch.object(doctor, "_gate_pin", lambda *a, **kw: {"status": doctor.OK, "detail": "x"}):
                got = doctor.check_gate_pin({})
            self.assertEqual(got["status"], doctor.WARN if warns else doctor.OK)

    def test_a_sealed_program_does_not_keep_the_others_out(self):
        import tempfile
        loaded, n = [], iter(range(10, 1000))

        def fake_load(insns, btf_id, name=b"", *a, **kw):
            if name == b"arx_self_trace":
                raise bpflsm.BpfError(125, "arx_self_trace: sealed in this boot")
            loaded.append(name)
            return next(n), ""
        with tempfile.NamedTemporaryFile() as btf, \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "self_offsets", lambda b: {"kill": 1, "ptrace": 2, "open": 3}), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **kw: next(n)), \
                mock.patch.object(bpflsm, "seed_tries", lambda fd: None), \
                mock.patch.object(bpflsm, "prog_load", fake_load), \
                mock.patch.object(bpflsm, "attach", lambda fd: next(n)), \
                mock.patch.object(bpflsm, "close_all", lambda fds: None, create=True), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            for name in ("kill_program", "ptrace_program", "cgfile_program", "arxfile_program"):
                stack = mock.patch.object(bpflsm, name, lambda *a: b"")
                stack.start()
                self.addCleanup(stack.stop)
            try:
                sg = bpflsm.SelfGuard(btf.name)
            except (KeyError, TypeError, bpflsm.BpfError) as e:      # lo de después del núcleo, sin sus offsets
                self.skipTest(f"SelfGuard needs more offsets here: {e}")
        self.assertEqual(loaded[:3], [b"arx_self_kill", b"arx_self_cgf", b"arx_self_own"])
        self.assertEqual(sg.not_loaded, ["arx_self_trace"])


class RestartingTheGateWithTheWindowSaysNothingFalse(unittest.TestCase):
    """Reiniciar el gate con la ventana abierta: las llaves que firman se callan antes de que el gate deje su registro
    (nada suyo vuelve a leer logchain.key sin él), y la última ventana sobrevive en el conjunto (el drop-in que quitó
    no se da por quitado sin la palabra)."""

    def test_the_signer_says_leaving_and_waits_for_what_it_answers(self):
        import threading as th
        from arx.modules import gatesign
        sg = gatesign.Signer(None)
        self.addCleanup(sg.close)
        inside, release, got = th.Event(), th.Event(), []

        def slow(op, req, pid):
            inside.set()
            release.wait(2)
            return {"ok": True}
        with mock.patch.object(sg, "_answer_now", slow):
            t = th.Thread(target=lambda: got.append(sg.answer("lc_seal", {}, 1)))
            t.start()
            inside.wait(1)
            stopper = th.Thread(target=lambda: got.append(sg.stop(wait=2.0)))
            stopper.start()
            time.sleep(0.05)
            self.assertEqual(sg.answer("lc_seal", {}, 1), {"ok": False, "why": "leaving"})
            self.assertTrue(stopper.is_alive())               # espera a la que está contestando
            release.set()
            t.join(2)
            stopper.join(2)
        self.assertEqual(got, [{"ok": True}, True])

    def test_the_gate_quiets_its_signer_before_leaving_its_set(self):
        k = selfprotect.Keeper({})
        order = []
        k.signer = SimpleNamespace(stop=lambda: order.append("signer"))
        k.sec = FakeSet()
        with mock.patch.object(k, "_leave_held", lambda sec, reason: order.append("set")), \
                mock.patch.object(k, "_exit_reason", lambda: "window"):
            k.leave_secrets()
        self.assertEqual(order, ["signer", "set"])

    def test_the_last_window_is_kept_in_the_set_and_read_by_the_next_gate(self):
        p = mock.patch.dict(selfprotect._window_back, {"until": 0.0})
        p.start()
        self.addCleanup(p.stop)
        sec = FakeSet()
        k = selfprotect.Keeper({})
        k.sec = sec
        until = time.time() + 600
        with mock.patch.object(k, "_valuable_windows", lambda: None):
            k._unlock_until(until, None, "word")
        (kind, aux, aid), (at, _d) = next(iter(sec.a.items()))
        self.assertEqual((kind, aux, aid), (bpflsm.ANCHOR_WINDOW, 0, 0))
        self.assertEqual(at, until)
        k2 = selfprotect.Keeper({})
        self.assertFalse(k2.last_window)
        k2.sec = sec
        k2._window_from_set()
        self.assertEqual(k2.last_window, k2.started)         # se acabó con el gate anterior: nunca después de este
        self.assertTrue(k2._window_known())
        self.assertEqual([a[0] for a in sec.a.values()], [k2.started])   # y el siguiente lee ese mismo fin
        k3 = selfprotect.Keeper({})
        k3.started += 60
        k3.sec = sec
        k3._window_from_set()
        self.assertEqual(k3.last_window, k2.started)

    def test_one_that_stops_with_it_open_says_so_to_the_next(self):
        sec = FakeSet()
        k = selfprotect.Keeper({})
        k.sec, k.started = sec, time.time() - 300
        with mock.patch.object(k, "_valuable_windows", lambda: None):
            k._unlock_until(time.time() + 600, None, "word")
        with mock.patch.object(k, "_leave_to_guard", lambda sec: None, create=True):
            k._leave_held(sec, "window")
        k2 = selfprotect.Keeper({})
        self.assertIsNone(k2._window_left_said())            # sin su conjunto aún no lo sabe
        k2.sec = sec
        k2._window_from_set()
        self.assertEqual(k2._window_left_said(), k.started)
        k2._window_from_set()                                # leído una vez: lo de después es suyo
        self.assertEqual(k2._window_left_said(), k.started)
        k3 = selfprotect.Keeper({})
        k3.sec = sec
        k3._window_from_set()                                # el segundo no se paró con ella: no lo dice
        self.assertEqual(k3._window_left_said(), 0.0)

    def test_no_other_way_of_leaving_says_it(self):
        for reason in (None, "package", "soft-reboot"):
            sec = FakeSet()
            k = selfprotect.Keeper({})
            k.sec = sec
            with mock.patch.object(k, "_valuable_windows", lambda: None):
                k._unlock_until(time.time() + 600, None, "word")
            with mock.patch.object(k, "_leave_to_guard", lambda sec: None, create=True):
                k._leave_held(sec, reason)
            k2 = selfprotect.Keeper({})
            k2.sec = sec
            k2._window_from_set()
            self.assertEqual(k2._window_left_said(), 0.0, reason)

    def test_without_a_set_nobody_said_it(self):
        k = selfprotect.Keeper({})
        k.started -= k.WINDOW_KNOWN_S + 1
        self.assertEqual(k._window_left_said(), 0.0)

    def test_one_that_was_already_over_keeps_its_end(self):
        sec = FakeSet()
        sec.anchor_put(bpflsm.ANCHOR_WINDOW, 0, 0, 1234.5, bytes(32))
        with mock.patch.dict(selfprotect._window_back, {"until": 0.0}):
            k = selfprotect.Keeper({})
        k.sec = sec
        k._window_from_set()
        self.assertEqual((k.last_window, [a[0] for a in sec.a.values()]), (1234.5, [1234.5]))

    def test_the_one_it_stopped_with_is_never_in_the_future(self):
        with mock.patch.dict(selfprotect._window_back, {"until": time.time() + 600}):
            k = selfprotect.Keeper({})
        self.assertEqual(k.last_window, k.started)

    def test_without_a_set_the_window_it_stopped_with_is_known(self):
        with mock.patch.object(selfprotect, "window_stop", lambda: {"until": 1234.5, "account": "ana"}), \
                mock.patch.object(selfprotect, "window_stop_due", lambda mark: True), \
                mock.patch.object(selfprotect, "clear_window_stop", lambda: None), \
                mock.patch.dict(selfprotect._window_back, {"until": 0.0}):
            self.assertEqual(selfprotect.window_return_event()["until"], 1234.5)
            self.assertEqual(selfprotect.Keeper({}).last_window, 1234.5)

    def test_a_gate_just_started_without_its_set_does_not_know_yet(self):
        k = selfprotect.Keeper({})
        k.sec = None
        self.assertFalse(k._window_known())
        k.started = time.time() - k.WINDOW_KNOWN_S - 1
        self.assertTrue(k._window_known())

    def dropin(self, statuses, present=False):
        out, writes = [], []
        with mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": True}), \
                mock.patch.object(selfprotect, "_dropins_wanted", lambda: {"/nonexistent/arx-dropin": ""}), \
                mock.patch.object(selfprotect, "write_dropin", lambda: writes.append(1) or True), \
                mock.patch.dict(selfprotect._dropin_doubt, {}, clear=True), \
                mock.patch.dict(selfprotect._seen_window, {"at": 0.0}):
            for st in statuses:
                out.append(selfprotect._keep_dropin({}, st=st))
        return out, writes

    def test_the_dropin_waits_for_the_gate_to_know_the_window(self):
        now = time.time()
        out, writes = self.dropin([{"window_known": False, "last_window": 0},
                                   {"window_known": True, "last_window": now - 30}])
        self.assertEqual(out, [[], []])
        self.assertEqual(len(writes), 2)                   # repuesto ya, sin esperar a saberlo
        out, _ = self.dropin([{"window_known": False}, {"window_known": True, "last_window": 0}])
        self.assertEqual(out[0], [])
        self.assertEqual(out[1][0]["kind"], "self_tamper")  # sin ventana que lo explique: se dice

    def test_the_guard_remembers_a_window_it_saw_open(self):
        now = time.time()
        out, _ = self.dropin([{"unlocked_until": now + 5}, {"last_window": 0}])
        self.assertEqual(out, [[], []])
        # cerrada antes de su fin (arx protect lock): lo quitó igual tu ventana
        out, _ = self.dropin([{"unlocked_until": now + 900}, {"last_window": now}])
        self.assertEqual(out, [[], []])


    def test_a_window_that_does_not_explain_it_is_said(self):
        """Cerrada hace más de una hora, o con un fin que aún no ha llegado (la hora de pared atrás): no lo quitó ella."""
        now = time.time()
        for last in (now - 7200, now + 900):
            with self.subTest(last - now):
                out, writes = self.dropin([{"window_known": True, "last_window": last}])
                self.assertEqual([f["kind"] for f in out[0]], ["self_tamper"])
                self.assertEqual(len(writes), 1)


class ASetFromBeforeGetsItsProgramMap(unittest.TestCase):
    def test_the_registered_gate_makes_the_missing_map(self):
        made = []
        sec = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        sec.fds, sec.path = {}, "/sys/fs/bpf/arx-sec-x"
        with mock.patch.object(bpflsm.SecretGuard, "_new_maps", lambda self, only=None: made.append(only)
                               or self.fds.update({n: 9 for n in only})):
            self.assertTrue(sec.ensure_map("progs"))
            self.assertTrue(sec.ensure_map("progs"))
        self.assertEqual(made, [["progs"]])
        sec2 = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        sec2.fds, sec2.path = {}, None                   # sin fijar: nada que crear
        self.assertFalse(sec2.ensure_map("progs"))

    def test_sealing_asks_for_it_first(self):
        asked = []
        sec = FakeSet()
        sec.ensure_map = lambda name: asked.append(name) or True
        k = selfprotect.Keeper({})
        k.sec = sec
        with mock.patch.object(bpflsm, "seal_with", lambda s: None):
            k._seal_programs()
        self.assertEqual(asked, ["progs"])


class WhatItWritesIsOpenedOnce(unittest.TestCase):
    def setUp(self):
        import tempfile, shutil
        from arx.modules import gate
        self.gate = gate
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "gate_events.jsonl")
        self.addCleanup(self._close)

    def _close(self):
        for fd, _id in list(self.gate._event_fds.values()):
            with __import__("contextlib").suppress(OSError):
                os.close(fd)
        self.gate._event_fds.clear()

    def test_one_open_for_many_writes(self):
        real, opens = os.open, []

        def counting(path, *a, **k):
            if str(path) == self.path:
                opens.append(path)
            return real(path, *a, **k)
        with mock.patch.object(self.gate.os, "open", counting):
            for i in range(5):
                self.assertTrue(self.gate._write_events([{"n": i}], self.path))
        self.assertEqual(len(opens), 1)
        with open(self.path) as f:
            self.assertEqual(len(f.read().splitlines()), 5)

    def test_a_rotated_or_replaced_file_is_opened_again(self):
        self.assertTrue(self.gate._write_events([{"n": 1}], self.path))
        os.replace(self.path, self.path + ".1")
        self.assertTrue(self.gate._write_events([{"n": 2}], self.path))
        with open(self.path) as f:
            self.assertEqual(f.read().count("\n"), 1)                 # el nuevo, solo con lo de después

    def test_not_a_regular_file_is_not_written(self):
        os.mkfifo(self.path)
        self.assertFalse(self.gate._write_events([{"n": 1}], self.path))

    def test_one_deleted_and_made_again_is_opened_again(self):
        self.assertTrue(self.gate._write_events([{"n": 1}], self.path))
        os.unlink(self.path)
        real_stat = os.stat
        fd, ident = self.gate._event_fds[self.path]
        # el nuevo, con el mismo número de inodo (ext4 lo reutiliza): lo abierto ya no está enlazado
        with open(self.path, "w"):
            pass
        with __import__("unittest").mock.patch.object(
                self.gate.os, "stat",
                lambda p, *a, **k: __import__("types").SimpleNamespace(st_dev=ident[0], st_ino=ident[1], st_size=0, st_mode=0o100600)
                if str(p) == self.path else real_stat(p, *a, **k)):
            self.assertTrue(self.gate._write_events([{"n": 2}], self.path))
        with open(self.path) as f:
            self.assertEqual(f.read().count("\n"), 1)


class EveryAnchorHasItsOwnNumber(unittest.TestCase):
    """Guardiana: dos tipos de ancla del núcleo con el mismo número se confundirían (el de uno lo leería el otro)."""

    def test_no_two_anchor_kinds_share_a_number(self):
        import ast
        import pathlib
        src = (pathlib.Path(bpflsm.__file__)).read_text(encoding="utf-8")
        seen: dict[int, list[str]] = {}
        for node in ast.parse(src).body:
            if not isinstance(node, ast.Assign):
                continue
            targets = node.targets[0].elts if isinstance(node.targets[0], ast.Tuple) else node.targets
            values = node.value.elts if isinstance(node.value, ast.Tuple) else [node.value]
            for t, v in zip(targets, values):
                if isinstance(t, ast.Name) and t.id.startswith("ANCHOR_") and isinstance(v, ast.Constant) \
                        and type(v.value) is int:
                    seen.setdefault(v.value, []).append(t.id)
        self.assertEqual({k: v for k, v in seen.items() if len(v) > 1}, {})
        self.assertEqual(bpflsm.ANCHOR_GATE_READY, 9)


if __name__ == "__main__":
    unittest.main()

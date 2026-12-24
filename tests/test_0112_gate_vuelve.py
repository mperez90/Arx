"""0.1.2 · gate-vuelve: cómo vuelve el gate y qué dice.

  · lo que PID 1 intenta con los cgroups de Arx durante un apagado (también uno que se cancela) es el apagado: se dice
    como información, no como un ataque; fuera de un apagado, crítico como siempre.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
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
            return [e for e in keeper.poll() if e["action"] == "self_denied"]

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
        t = self.gate._ready_deadline(0.05, exit_=exits.append)
        t.join(1)
        self.assertEqual(exits, [self.gate.PRE_READY_EXIT])
        self.gate._ready_state["sent"] = True
        exits.clear()
        self.gate._ready_deadline(0.05, exit_=exits.append).join(1)
        self.assertEqual(exits, [])

    def test_the_unit_never_stops_trying(self):
        text = self.gate.unit_text("/usr/bin/arx").splitlines()
        self.assertIn("StartLimitIntervalSec=0", text)
        self.assertIn("RestartSec=500ms", text)
        self.assertIn("TimeoutStartSec=95", text)
        self.assertGreaterEqual(95, self.gate.START_WAIT_MAX_S + self.gate.READY_LIMIT_S)


class FakeSet:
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


class WhatTheKernelFailedWithIsSealed(unittest.TestCase):
    def setUp(self):
        self.sec = FakeSet()
        bpflsm.seal_with(self.sec)
        self.addCleanup(bpflsm.seal_with, None)
        self.addCleanup(bpflsm._sealer["sealed"].clear)
        self.sec.a.clear()                      # sin el pid del gate (lo comprueban las de abajo)
        self.sec.p.clear()
        p = mock.patch.dict(bpflsm._sealer, {"may_seal": None})
        p.start()
        self.addCleanup(p.stop)

    def load(self, errno_=None):
        calls = []

        def fake(*a, **k):
            calls.append([k for (k, _a, _i) in self.sec.p])        # lo apuntado mientras carga
            if errno_ is not None:
                raise bpflsm.BpfError(errno_, "rechazado")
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

    def comes_back(self, killed=None):
        k = selfprotect.Keeper({})
        k.sec = self.sec
        if killed is not False:
            self.sec.killed_by = lambda pid: killed
        k._seal_programs()
        return [e for e in k.events if e["action"] == "self_program_sealed"]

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

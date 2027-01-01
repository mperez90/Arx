"""Arx 0.1.3: the files that decide, with more than one hand on them at a time: two threads of the guard, the guard and an
order that takes minutes, the gate that changes state while the guard runs, a disk that does not answer for a while. And
how many times the gate rewrites its own state for it.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_013_base_firmada as bf  # noqa: E402
from _core_fixture import _undo_service_switches  # noqa: E402
from arx import accounts, config, stateseal  # noqa: E402
from arx.modules import baseline, gate, guard, integrity, response, selfprotect  # noqa: E402

NEW = ("tcp 22 all", "tcp 7 all")


class _Two(bf._Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(accounts._GATE.update, grant=None)
        self.seeded()
        config.flush_overlays()

    def disk(self, path=None):
        return json.loads((path or self.base).read_bytes())

    def ports(self):
        return self.disk()["sets"]["listen_ports"]

    def write(self, *ports):
        config.write_json(self.base, self.a_baseline(ports))

    def with_pass(self):
        self.as_order()
        accounts._GATE["grant"] = bf.PASS

    def guard_again(self):
        config._degrade[0] = True
        self.gate.pid = bf.SERVICE

    def in_the_guard(self, fn):
        """Una vuelta del guardián (otro proceso, con su memoria) mientras una orden trabaja."""
        order, seen = self.gate.pid, dict(stateseal._seen)
        written = dict(config._last_written)
        self.guard_again()
        try:
            fn()
            config.flush_overlays()
        finally:
            config._degrade[0] = False
            self.gate.pid = order
            stateseal._seen.clear()
            stateseal._seen.update(seen)
            config._last_written.clear()
            config._last_written.update(written)


class AnOrderWithoutItsAccount(_Two):
    def test_it_writes_nothing_and_says_so(self):
        self.as_order()
        with self.assertRaises(stateseal.NotSealed) as c:
            self.write(*NEW)
        self.assertEqual(c.exception.why, "grant")
        self.assertEqual(self.ports(), ["tcp 22 all"])
        self.guard_again()
        config.read_json(self.base)
        self.assertEqual(self.crit(), [])

    def test_a_no_is_a_no_whatever_it_lacks(self):
        self.as_order()
        stateseal._cli_mode()
        for no in ({"ok": False, "why": "body"}, {"ok": False}, {"ok": False, "why": "busy"}):
            with mock.patch.object(selfprotect, "ask_gate", lambda req, no=no, **kw: dict(no)):
                self.assertFalse(stateseal._older(no))
                with self.assertRaises(stateseal.NotSealed):
                    self.write(*NEW)
            self.assertEqual(self.ports(), ["tcp 22 all"])
        self.guard_again()
        self.write(*NEW)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: {"ok": False, "why": "body"}):
            config.flush_overlays()
        self.assertEqual(self.ports(), ["tcp 22 all"])                    # y el guardián espera
        config.flush_overlays()
        self.assertEqual(self.ports(), list(NEW))

    def bodies_read(self, op, content):
        read = []
        real = self.gate.k._read_body

        def one(c, n, rest, until):
            read.append(n)
            return real(c, n, rest, until)
        self.gate.k._read_body = one
        out = selfprotect.ask_gate({"op": op, "files": {"notify_mute.json": None}, "base": {"notify_mute.json": None},
                                    "content": content})
        return read, out

    def test_what_comes_without_a_pass_is_read_only_if_small(self):
        self.gate.pid = bf.ORDER
        read, out = self.bodies_read("manifest_begin", {"notify_mute.json": "x" * selfprotect.MANIFEST_BODY_MAX})
        self.assertEqual((read, out["ok"], out["why"]), ([], False, "grant"))
        read, out = self.bodies_read("manifest_begin", {"notify_mute.json": {}})
        self.assertEqual(len(read), 1)

    def test_only_for_the_announcement(self):
        self.gate.pid = bf.ORDER
        for op in sorted(set(selfprotect.BODY_OPS) - {"manifest_begin", "sign_beat", "sign_node", "lc_seal", "lc_check"}):
            with mock.patch.object(self.gate.k, "_answer", lambda c, req, pid: c.sendall(b'{"ok": false}\n'), create=True):
                self.assertEqual(self.bodies_read(op, {"x": 1})[0], [], op)

    def test_a_small_one_does_not_wait_for_the_others(self):
        self.gate.pid = bf.ORDER
        self.assertTrue(self.gate.k.bodies.acquire(blocking=False))
        self.addCleanup(self.gate.k.bodies.release)
        t = time.monotonic()
        read, _out = self.bodies_read("manifest_begin", {"notify_mute.json": {}})
        self.assertEqual(len(read), 1)
        self.assertLess(time.monotonic() - t, 1.0)


class TwoThreadsOfTheGuard(_Two):
    def test_one_reads_right_after_the_other_renames(self):
        """La pausa, justo tras el rename: el que lee ve lo de antes o lo nuevo, y no dice nada."""
        self.write(*NEW)
        real, got = os.replace, []

        def replace(a, b, **kw):
            out = real(a, b, **kw)
            if str(b) == str(self.base):
                t = threading.Thread(target=lambda: got.append(config.read_json(self.base)["sets"]["listen_ports"]))
                t.start()
                t.join(0.5)
            return out
        with mock.patch.object(os, "replace", replace):
            config.flush_overlays()
        until = time.monotonic() + 10
        while not got and time.monotonic() < until:
            time.sleep(0.01)
        self.assertEqual(got, [list(NEW)])
        self.assertEqual((self.ports(), self.crit()), (list(NEW), []))

    def test_two_read_while_it_writes_many_times(self):
        stop, wrong = threading.Event(), []

        def look():
            while not stop.is_set():
                try:
                    if config.read_json(self.base) is None:
                        wrong.append("nada")
                except Exception as e:  # noqa: BLE001 - se cuenta
                    wrong.append(repr(e))
        ts = [threading.Thread(target=look) for _ in range(2)]
        for t in ts:
            t.start()
        try:
            for i in range(150):
                self.write("tcp 22 all", f"tcp {i} all")
                config.flush_overlays()
                self.assertEqual(self.ports()[1], f"tcp {i} all")
        finally:
            stop.set()
            for t in ts:
                t.join(20)
        self.assertEqual((wrong, stateseal.findings()), ([], []))

    def test_it_changes_at_every_look(self):
        """Otro lo cambia entre cada mirada y la siguiente: la última se hace con el cerrojo y vale lo que hay."""
        with mock.patch.object(stateseal, "_judge", lambda *a, **k: stateseal._AGAIN), \
                mock.patch.object(stateseal, "_good", lambda *a, **k: None):
            held, real = [], stateseal._holds

            def holds(name, d):
                held.append((stateseal.config.state_dir().__str__(), stateseal.LOCK) in config._held_locks())
                return real(name, d) if held[-1] else False
            with mock.patch.object(stateseal, "_holds", holds), mock.patch.object(stateseal, "_adopt", lambda *a: False):
                got = stateseal._from_disk("baseline.json", self.base)
        self.assertEqual(json.loads(got), self.a_baseline())
        self.assertEqual((held[-1], any(held[:-1])), (True, False))

    def test_the_good_copy_is_replaced_while_it_is_read(self):
        name, real = "baseline.json", stateseal._good
        want = stateseal._mem[name]["sha"]
        asked = []

        def good(n, sha):
            asked.append(sha)
            if len(asked) == 1:          # otro hilo guarda otra entre leer cuál es la buena y abrir la copia
                stateseal._mem[name] = {**stateseal._mem[name], "sha": want}
                return None
            return real(n, sha)
        stateseal._mem[name] = {**stateseal._mem[name], "sha": "0" * 64}
        with mock.patch.object(stateseal, "_good", good):
            got = stateseal._last_good(name)
        self.assertEqual((asked, stateseal._sha(got)), (["0" * 64, want], want))

    def test_both_start_at_once(self):
        """El segundo espera a que el primero acabe de comparar: una sola pregunta, y con lo que el gate dice ahora."""
        self.restart_guard()
        self.gate.calls.clear()
        real, got = self.gate.ask, []

        def slow(req, **kw):
            time.sleep(0.05)
            return real(req, **kw)
        with mock.patch.object(selfprotect, "ask_gate", slow):
            ts = [threading.Thread(target=lambda: got.append(config.read_json(self.base))) for _ in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(20)
        self.assertEqual(got, [self.a_baseline()] * 4)
        self.assertEqual((self.gate.calls, stateseal.findings()), (["manifest"], []))


class TheGateChangesWhileTheGuardRuns(_Two):
    def test_it_cannot_read_the_accounts_for_a_while(self):
        accts, self.gate.k.accts = self.gate.k.accts, {}
        self.gate.k.accts_unknown = "no se pudo leer"
        held = json.dumps(self.gate.k.manifest, sort_keys=True)
        self.write(*NEW)
        config.flush_overlays()
        self.assertEqual(self.ports(), ["tcp 22 all"])
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], list(NEW))
        self.assertEqual(selfprotect.ask_gate({"op": "manifest"})["state"], "wait")
        self.assertEqual(json.dumps(self.gate.k.manifest, sort_keys=True), held)      # lo que tenía, sigue
        self.gate.k.accts, self.gate.k.accts_unknown = accts, None
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual((self.ports(), stateseal.findings()), (list(NEW), []))

    def test_there_are_no_accounts_any_more(self):
        for final in (False, True):
            self.write(*NEW)
            self.gate.k.accts = {}
            stateseal.flush(final=final)
            self.assertEqual((self.ports(), stateseal.mode()), (list(NEW), "off"))
            self.write("tcp 80 all")                                        # y desde aquí, como siempre
            self.assertEqual(self.ports(), ["tcp 80 all"])
            self.assertEqual(stateseal.findings(stateseal.time.monotonic() + 3600), [])
            self.gate.k = bf._keeper(gate=self.gate)
            self.restart_guard()
            self.seeded()

    def test_an_order_writes_before_the_guard_knows(self):
        """Ya no hay cuentas y el guardián aún no lo ha preguntado: lo que lee es lo que hay."""
        self.gate.k.accts = {}
        self.as_order()
        self.write(*NEW)
        self.guard_again()
        self.assertEqual(stateseal.mode(), "on")
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], list(NEW))
        self.assertEqual((stateseal.findings(), self.ports(), stateseal.mode()), ([], list(NEW), "off"))

    def test_an_order_that_creates_the_accounts(self):
        self.gate.k = bf._keeper(False, self.gate)
        self.with_pass()
        self.write("tcp 1 all")
        self.gate.k = bf._keeper(gate=self.gate)                            # ya hay cuentas, y el guardián sella
        order = {k: stateseal._st[k] for k in ("cli", "grant", "spent")}    # la orden es otro proceso: no olvida
        self.in_the_guard(lambda: (self.restart_guard(), config.read_json(self.base)))
        stateseal._st.update(order)
        config.read_json(self.base)
        self.write("tcp 2 all")
        self.assertIn("manifest_begin", self.gate.calls)
        self.guard_again()
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], ["tcp 2 all"])
        self.assertEqual(self.crit(), [])


class TheDiskDoesNotAnswer(_Two):
    def failing(self, err, times=10 ** 9):
        """Abrir la base falla con ese error, tantas veces."""
        real, n = os.open, [0]

        def fake(p, *a, **kw):
            if str(p) == str(self.base):
                n[0] += 1
                if n[0] <= times:
                    raise OSError(err, os.strerror(err), str(p))
            return real(p, *a, **kw)
        return mock.patch.object(os, "open", fake)

    def test_it_goes_on_with_the_last_good_one(self):
        before = self.base.read_bytes()
        for err in (errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.EINTR, errno.EIO):
            with self.failing(err):
                self.assertEqual(config.read_json(self.base), self.a_baseline(), err)
            self.assertEqual((stateseal.findings(), self.base.read_bytes()), ([], before), err)
        with self.failing(errno.EMFILE, times=1):
            self.assertEqual(config.read_json(self.base), self.a_baseline())      # con el descriptor guardado

    def test_after_a_quarter_of_an_hour_it_is_said_once(self):
        later = time.monotonic() + stateseal.UNREAD_ALARM_S + 5
        with self.failing(errno.EIO):
            config.read_json(self.base)
            self.assertEqual(stateseal.findings(), [])
            f = stateseal.findings(later)
        self.assertEqual([(x["kind"], x["sev"], x["item"]) for x in f], [("self_state_unread", "high", "baseline.json")])
        self.assertIn("sin poder leer", f[0]["detail"])
        config.read_json(self.base)
        self.assertEqual(stateseal.findings(later), [])

    def test_at_the_start(self):
        self.restart_guard()
        with self.failing(errno.EMFILE):
            self.assertEqual(config.read_json(self.base), self.a_baseline())
            self.assertEqual(stateseal.findings(), [])
        self.assertEqual(config.read_json(self.base), self.a_baseline())
        self.write(*NEW)
        config.flush_overlays()
        self.assertEqual((self.ports(), stateseal.findings()), (list(NEW), []))

    def test_the_directory_does_not_sync_after_the_rename(self):
        self.write(*NEW)
        real, hit = config._fsync_dir, []

        def fail(d, *a, **kw):
            if str(d) == str(self.base.parent):
                hit.append(self.ports())
                if len(hit) == 2:                       # la primera es la de la copia .bak; esta, tras el rename
                    raise OSError(errno.EIO, "x")
            return real(d, *a, **kw)
        with mock.patch.object(config, "_fsync_dir", fail):
            config.flush_overlays()
            self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], list(NEW))
        self.assertEqual((hit[:2], stateseal.findings()), ([["tcp 22 all"], list(NEW)], []))
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual((self.ports(), stateseal.findings()), (list(NEW), []))
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.restart_guard()
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], list(NEW))
        self.assertEqual(stateseal.findings(), [])


    def test_one_after_another_are_one_notice(self):
        names = ("baseline.json", "decisions.json", "webapps.json")
        real, off = os.open, set()

        def fake(p, *a, **kw):
            if os.path.basename(str(p)) in off and os.path.dirname(str(p)) == str(self.base.parent):
                raise OSError(errno.EIO, "x", str(p))
            return real(p, *a, **kw)
        for n in names[1:]:
            config.write_json(self.base.parent / n, {"n": n})
        config.flush_overlays()
        later, seen = time.monotonic() + stateseal.UNREAD_ALARM_S + 5, []
        with mock.patch.object(os, "open", fake):
            for n in names:
                off.add(n)
                config.read_json(self.base.parent / n)
                seen += stateseal.findings(later)
        self.assertEqual([len(f["item"].split("|")) for f in seen], [1, 2, 3])
        self.assertEqual(len({response.fingerprint(f) for f in seen}), 1)


class TheGuardStartsWithoutBeingAbleToRead(_Two):
    """Ni la base ni su copia se dejan leer al arrancar."""

    class Watching(Exception):
        pass

    def setUp(self):
        super().setUp()
        self.new_baseline = baseline.new_baseline
        self.waits, self.beats, self.said, self.sent = [], [], [], threading.Event()
        self.blocked, self.until = {"baseline.json"}, 10 ** 9
        real_open, real_sleep = os.open, time.sleep
        state = str(self.base.parent)

        def fake_open(p, *a, **kw):
            if len(self.waits) < self.until and str(p).startswith(state) and \
                    any(n in str(p)[len(state):] for n in self.blocked):
                raise OSError(errno.EIO, "x", str(p))
            return real_open(p, *a, **kw)

        def fake_sleep(s):
            if s < 1:
                return real_sleep(s)
            self.waits.append(s)
            if len(self.waits) > 50:
                raise AssertionError("no deja de esperar")
        self.learned(sealed=True)
        for p in (mock.patch.object(os, "open", fake_open), mock.patch.object(guard.time, "sleep", fake_sleep),
                  mock.patch.object(gate, "_sd_notify", self.beats.append),
                  mock.patch.object(response, "handle", lambda f, *a, **kw: self.said.append(f)),
                  mock.patch.object(guard.notify, "send", lambda *a, **kw: self.sent.set()),
                  mock.patch.object(baseline, "sample", mock.Mock(side_effect=AssertionError("una muestra"))),
                  mock.patch.object(baseline, "new_baseline", mock.Mock(side_effect=AssertionError("otra base")))):
            p.start()
            self.addCleanup(p.stop)

    def learned(self, **meta):
        """Una base como las de verdad, escrita y confirmada, y el guardián que vuelve a arrancar."""
        b = baseline.new_baseline()
        b["meta"].update(meta)
        b["sets"]["listen_ports"] = {"tcp 22 all": 1}
        config.write_json(self.base, b)
        config.write_json(baseline._auto_path(), {"started_at": "2026-01-01T00:00:00+00:00", "days": 9})
        config.flush_overlays()
        config.flush_overlays()
        self.restart_guard()

    def first(self, once=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            got = guard._first_base({}, once)
        return got, out.getvalue()

    def test_it_waits_and_goes_on_with_its_own(self):
        self.until = 8
        before = self.base.read_bytes()
        got, out = self.first()
        self.assertEqual(got[0]["sets"]["listen_ports"], {"tcp 22 all": 1})
        self.assertEqual(self.waits, [1, 2, 5, 10, 30, 30, 30, 30])
        self.assertEqual(self.beats, ["WATCHDOG=1"] * 8)
        self.assertEqual([(f["kind"], f["sev"], f["fp_key"]) for f in self.said],
                         [("self_state_unread", "high", stateseal.UNREAD_KEY)])
        self.assertTrue(self.sent.wait(10))
        self.assertEqual((out.count("no puede leer lo que aprendió"), out.count("se deja leer otra vez")), (1, 1))
        self.assertEqual((self.base.read_bytes(), baseline.sample.called, baseline.new_baseline.called),
                         (before, False, False))
        self.assertEqual(self.crit(), [])

    def test_a_moment_is_not_said(self):
        self.until = 1
        got, out = self.first()
        self.assertEqual((got[0]["sets"]["listen_ports"], self.said, out), ({"tcp 22 all": 1}, [], ""))

    def test_since_when_it_learns_waits_too(self):
        self.until = 0
        with mock.patch.object(baseline, "new_baseline", self.new_baseline):
            self.learned(sealed=False, samples=3)
        self.blocked, self.until = {"learn-auto.json"}, 3
        got, _out = self.first()
        self.assertEqual((got[1], got[0]["meta"]["samples"], len(self.waits), len(self.said)), (True, 3, 3, 1))
        self.assertEqual(baseline.auto_state()["days"], 9)

    def test_a_single_sweep_does_not_wait_for_ever(self):
        got, out = self.first(once=True)
        self.assertEqual((got, self.waits, self.beats, self.said), (None, [1, 2], [], []))
        self.assertEqual(out.count("no se ha hecho ningún barrido"), 1)

    def test_the_guard_does_not_end(self):
        """guard.run, hasta que se pone a vigilar."""
        self.until = 3
        _undo_service_switches(self)
        with mock.patch.object(guard.telegram, "effective_enforce", mock.Mock(side_effect=self.Watching())), \
                mock.patch.object(guard.lic, "validate", lambda *a, **kw: None), \
                mock.patch.object(guard.config, "load_config", lambda: {"lang": "es"}), \
                mock.patch.object(accounts, "gate_rules", lambda *a, **kw: False), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(self.Watching):
                guard.run(once=False)
            self.assertEqual((self.waits, len(self.said)), ([1, 2, 5], 1))
            self.until, self.waits[:] = 10 ** 9, []
            self.restart_guard()
            self.assertEqual(guard.run(once=True), 1)


class WhatEachOneAddedToAList(_Two):
    def test_nothing_is_lost(self):
        p = config.state_dir() / "deferred-alerts.json"
        config.write_json(p, [{"n": 1}, {"n": 2}])
        config.flush_overlays()
        config.flush_overlays()
        config.write_json(p, [{"n": 1}, {"n": 2}, {"n": 3}])               # el guardián, en memoria
        order = stateseal._staged[str(p)]
        self.with_pass()
        stateseal._seen.clear()
        config.write_json(p, [{"n": 2}, {"n": 4}])                         # una orden: quita una y añade otra
        self.assertIs(stateseal._staged[str(p)], order)
        self.guard_again()
        self.assertEqual(config.read_json(p), [{"n": 2}, {"n": 4}, {"n": 3}])
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual(self.disk(p), [{"n": 2}, {"n": 4}, {"n": 3}])
        self.assertEqual(stateseal.findings(), [])


class AnOrderThatTakesMinutes(_Two):
    """arx learn con varias muestras, con el guardián escribiendo la base entre una y otra."""

    def setUp(self):
        super().setUp()
        b = baseline.new_baseline()
        b["sets"]["listen_ports"] = {"tcp 22 all": 1}
        config.write_json(self.base, b)
        config.flush_overlays()
        config.flush_overlays()
        self.n, self.scans = 0, []
        self.between = lambda i: None
        self.watched = self.base.parent / "watched"
        self.watched.write_text("uno")
        for p in (mock.patch.object(baseline, "snapshot", self.snapshot),
                  mock.patch("arx.modules.sensors.accepted_logins", lambda *a, **k: set()),
                  mock.patch.object(baseline, "clean_sample", lambda s: (s, [])),
                  mock.patch.object(baseline, "summary", lambda b: None),
                  mock.patch.object(baseline, "integrity_paths", lambda: {"passwd": [str(self.watched)]}),
                  mock.patch.object(baseline, "suid_fingerprint", self.scan),
                  mock.patch.object(integrity, "groups", lambda: {"passwd": [str(self.watched)]}),
                  mock.patch.object(baseline.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)

    def scan(self):
        self.lock_is_free(self.scans)

    def snapshot(self):
        self.n += 1
        self.between(self.n)
        s = {k: [] for k in (*baseline.new_baseline()["sets"], "login_users")}
        s["listen_ports"] = [f"tcp {8000 + self.n} all"]
        return {"sets": s, "gauges": {}}

    def guard_learns(self, port):
        def fn():
            b = config.read_json(self.base)
            b["sets"]["listen_ports"] = {**b["sets"]["listen_ports"], port: 1}
            config.write_json(self.base, b)
        self.in_the_guard(fn)

    def learn(self, samples=3):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                rc = baseline.run(samples=samples, interval=1)
            except stateseal.NotSealed as e:
                rc = e
        return rc, out.getvalue()

    def all_of(self, *ports):
        self.assertEqual(set(self.ports()), {"tcp 22 all", *(f"tcp {p} all" for p in ports)})
        self.guard_again()
        self.assertEqual(set(config.read_json(self.base)["sets"]["listen_ports"]), set(self.ports()))
        self.assertEqual(stateseal.findings(), [])

    def test_both_are_kept(self):
        self.between = lambda i: self.guard_learns(f"tcp {i} all")
        self.with_pass()
        rc, _said = self.learn()
        self.assertEqual(rc, 0)
        self.assertEqual(self.disk()["meta"]["samples"], 3)
        self.all_of(1, 2, 3, 8001, 8002, 8003)

    def test_a_watched_file_that_changes_between_samples_is_noted(self):
        """Lo que había al tomar cada muestra, no lo que hay al guardarlas todas; y el recorrido del disco, sin el
        cerrojo de la base."""
        self.with_pass()
        self.between = lambda i: self.watched.write_text({1: "uno", 2: "otro", 3: "uno"}[i])
        self.assertEqual(self.learn()[0], 0)
        b = self.disk()
        self.assertEqual([(a["changed"], a["paths"]) for a in b["integrity_alerts"]], [(["passwd"], [str(self.watched)])])
        self.assertEqual(len(b["meta"]["sample_log"]), 3)
        self.assertEqual(self.scans, [True] * 3)

    def test_the_guard_takes_its_sample_while_an_order_writes(self):
        def order():
            self.with_pass()
            b = config.read_json(self.base)
            b["sets"]["listen_ports"]["tcp 5 all"] = 1
            config.write_json(self.base, b)
            self.guard_again()
        self.between = lambda i: order()
        baseline.sample()
        config.flush_overlays()
        self.all_of(5, 8001)

    def test_what_was_sealed_meanwhile_stays_sealed(self):
        def order():
            self.with_pass()
            b = config.read_json(self.base)
            b["meta"]["sealed"] = True
            config.write_json(self.base, b)
            self.guard_again()
        self.between = lambda i: order()
        self.assertTrue(baseline.sample()["meta"]["sealed"])
        config.flush_overlays()
        self.assertTrue(self.disk()["meta"]["sealed"])
        self.all_of()

    def test_the_guard_writes_just_before_it_saves(self):
        self.with_pass()
        real, hits = baseline.fold, []

        def fold(b, snap, **kw):
            if not hits:
                hits.append(1)
                self.guard_learns("tcp 1 all")
            return real(b, snap, **kw)
        with mock.patch.object(baseline, "fold", fold):
            rc, said = self.learn()
        self.assertEqual((rc, "⛔" in said), (0, False))
        self.all_of(1, 8001, 8002, 8003)

    def test_it_never_stops_writing(self):
        self.with_pass()
        real, n = baseline.fold, [0]

        def fold(b, snap, **kw):
            n[0] += 1
            self.guard_learns(f"tcp {n[0]} all")
            return real(b, snap, **kw)
        with mock.patch.object(baseline, "fold", fold):
            rc, said = self.learn(samples=1)
        self.assertEqual((rc.why, n[0], said.count("⛔")), ("raced", 3, 1))
        self.assertIn("el propio Arx", said)
        self.assertNotIn("fuera de Arx", said)

    def test_the_pass_ran_out(self):
        self.with_pass()
        real, asked = self.gate.k._grant, []
        dead, free = set(), []
        self.gate.k._grant = lambda tok, pid, use=None: None if tok in dead else real(
            bf.PASS if tok == "otro" else tok, pid, use)
        self.between = lambda i: dead.add(bf.PASS) if i == 2 else None

        def sign(action):
            asked.append(action)
            self.lock_is_free(free)
            stateseal._st["grant"] = "otro"
            return True
        with mock.patch.object(stateseal, "_interactive", lambda: True), mock.patch.object(stateseal, "_sign", sign):
            rc, _said = self.learn()
        self.assertEqual((rc, len(asked), free), (0, 1, [True]))
        self.all_of(8001, 8002, 8003)

    @staticmethod
    def lock_is_free(out):
        """Desde otro hilo: el de aquí ya podría tenerlo."""
        def one():
            try:
                with config.locked(stateseal.LOCK, timeout=0.2), config.locked("baseline", timeout=0.2):
                    out.append(True)
            except config.LockTimeout:
                out.append(False)
        t = threading.Thread(target=one)
        t.start()
        t.join(10)

    def test_the_pass_ran_out_with_nobody_there(self):
        self.with_pass()
        before = self.base.read_bytes()
        self.between = lambda i: setattr(self.gate.k, "_grant", lambda *a, **k: None)
        with mock.patch.object(stateseal, "_interactive", lambda: False):
            rc, said = self.learn()
        self.assertEqual((rc.why, said.count("⛔")), ("grant", 1))
        self.assertEqual(self.base.read_bytes(), before)

    def test_a_single_write_asks_again_too(self):
        self.with_pass()
        accounts._GATE["grant"] = "caducado"

        def sign(action):
            stateseal._st["grant"] = bf.PASS
            return True
        with mock.patch.object(stateseal, "_interactive", lambda: True), mock.patch.object(stateseal, "_sign", sign):
            config.write_json(config.state_dir() / "notify_mute.json", {"until": 9e9})
        self.assertTrue((config.state_dir() / "notify_mute.json").exists())

    def test_changed_outside_is_said_as_such(self):
        self.with_pass()
        self.by_hand(self.base, self.a_baseline(("tcp 4 all",)))
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(stateseal.NotSealed) as c:
            stateseal.again(lambda: self.write(*NEW))
        self.assertEqual((c.exception.why, err.getvalue().count("⛔")), ("changed", 1))
        self.assertIn("fuera de Arx", err.getvalue())


class HowOftenTheGateRewritesItsState(_Two):
    def test_idle_not_once(self):
        config.flush_overlays()
        n = self.gate.writes
        for _ in range(60):
            config.read_json(self.base)
            self.write("tcp 22 all")
            config.flush_overlays()
            stateseal.findings()
        self.assertEqual(self.gate.writes - n, 0)

    def test_once_per_round_with_something_new(self):
        n = self.gate.writes
        for i in range(10):
            self.write(f"tcp {i} all")
            config.write_json(config.state_dir() / "webroots.json", {"roots": [str(i)]})
            config.flush_overlays()
        self.assertEqual(self.gate.writes - n, 10)
        for _ in range(5):
            config.flush_overlays()
        self.assertEqual(self.gate.writes - n, 11)          # la última confirmación, y nada más

    def test_twice_per_file_of_an_order(self):
        self.with_pass()
        n = self.gate.writes
        self.write(*NEW)
        self.assertEqual(self.gate.writes - n, 2)


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · relevo: el conjunto fijado de los secretos nunca se queda solo con titulares muertos.

Lab de gatesign: `arx protect on`, la primera vez, reiniciaba el guardián y enseguida el gate; si el gate se iba antes de
registrar al guardián nuevo, el conjunto quedaba con el gate y el guardián de antes (ya muertos), el gate nuevo lo
esperaba y el guardián nuevo no podía pasárselo («no-set») hasta reiniciar el servidor. Y, con tpm-auth.key en el
conjunto (rev-gatepin14, U2), la salida sin reiniciar (una cuenta rehace su código con sus 12 palabras) dejaba al gate
sin poder sellar nada.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, tpmseal  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402
from test_0112_cuentas_totp_gate import FakeSet, _Held  # noqa: E402

OLD_GATE = (4100, bpflsm.ROLE_GATE, 700)
OLD_GUARD = (4000, bpflsm.ROLE_GUARD, 600)
NEW_GUARD = (5000, bpflsm.ROLE_GUARD, 900)
RELAY = (4200, bpflsm.ROLE_RELAY, 710)


class TheGateLeavesItsSetToTheLiveGuard(_Held):
    """Al irse sin quitar el conjunto, el gate registra al guardián vivo comprobado si aún no está (el que arrancó
    después de su última vuelta)."""

    def _leave(self, reason, guard=NEW_GUARD, ambiguous=False, known=None):
        self.start()
        sec = FakeSet()
        sec.who = {OLD_GATE, OLD_GUARD, RELAY}
        self.k.sec = sec
        self.k._guard_known = known
        amb = {"arx.service": [guard[0], 77]} if ambiguous else {}
        with mock.patch.object(selfprotect, "_main_pid",
                               lambda unit, now=None: guard[0] if unit == "arx.service" and guard else None), \
                mock.patch.object(selfprotect, "_stat",
                                  lambda pid: (1, guard[2]) if guard and pid == guard[0] else None), \
                mock.patch.dict(selfprotect._ambiguous, amb, clear=True):
            self.k.leave_secrets(reason)
        return sec

    def test_a_plain_leave_registers_the_new_guard_and_keeps_the_relay(self):
        sec = self._leave(None)
        self.assertIn(NEW_GUARD, sec.who)
        self.assertNotIn(OLD_GUARD, sec.who, "el guardián muerto, fuera")
        self.assertIn(RELAY, sec.who, "el relevo de una actualización se queda")
        self.assertTrue(sec.closed)

    def test_with_the_window_the_guard_stays_and_the_set_is_not_vacant(self):
        sec = self._leave("window")
        self.assertIn(NEW_GUARD, sec.who)
        self.assertIsNotNone(sec.vacated)
        self.assertTrue(sec.who, "no vacante: lo sujeta el guardián vivo")

    def test_off_and_remove_take_the_set_away_without_registering(self):
        for reason in ("off", "remove"):
            with self.subTest(reason=reason):
                sec = self._leave(reason)
                self.assertTrue(sec.unpinned)
                self.assertNotIn(NEW_GUARD, sec.who)

    def test_the_guard_it_already_knew_is_not_put_back(self):
        """Lab de relevo: con la ventana, el guardián que se va se quita él; el gate que se va después no lo vuelve a
        poner (seguiría registrado ya muerto)."""
        sec = self._leave("window", known=NEW_GUARD)
        self.assertNotIn(NEW_GUARD, sec.who)

    def test_the_round_remembers_the_guard_it_registered(self):
        self.start()
        self.k.sec = FakeSet()
        with mock.patch.object(selfprotect.Keeper, "_live_guard", staticmethod(lambda: NEW_GUARD)), \
                mock.patch.object(self.k, "_establish_secrets", lambda force=False: None), \
                mock.patch.object(self.k, "_kernel_record", lambda: None):
            self.k.totp_wait, self.k.totp_inode = False, None
            self.k._sync_secrets()
        self.assertEqual(self.k._guard_known, NEW_GUARD)
        self.assertIn(NEW_GUARD, self.k.sec.who)

    def test_a_guard_in_doubt_is_not_registered(self):
        sec = self._leave(None, ambiguous=True)
        self.assertNotIn(NEW_GUARD, sec.who)

    def test_without_a_live_guard_nothing_changes(self):
        sec = self._leave(None, guard=None)
        self.assertEqual(sec.who, {OLD_GATE, OLD_GUARD, RELAY})

    def _leave_seen_late(self, state, misses=2):
        self.start()
        sec = FakeSet()
        sec.who = {OLD_GATE, OLD_GUARD}
        self.k.sec = sec
        seen, slept = [None] * misses + [NEW_GUARD], []
        with mock.patch.object(selfprotect.Keeper, "_live_guard", staticmethod(lambda: seen.pop(0) if seen else
                                                                                NEW_GUARD)), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": state}), \
                mock.patch.object(selfprotect, "refresh_soon", lambda: None), \
                mock.patch.object(selfprotect.time, "sleep", lambda t: slept.append(t)):
            self.k.leave_secrets(None)
        return sec, slept

    def test_a_guard_just_started_is_looked_for_again(self):
        """Lab de relevo: la caché de systemd del gate aún no lo veía al irse; con arx.service arrancando, otra vez."""
        sec, slept = self._leave_seen_late("activating")
        self.assertIn(NEW_GUARD, sec.who)
        self.assertEqual(len(slept), 2)

    def test_with_the_guard_unit_stopped_it_does_not_wait(self):
        sec, slept = self._leave_seen_late("inactive")
        self.assertNotIn(NEW_GUARD, sec.who)
        self.assertEqual(slept, [])

    def test_a_guard_just_started_is_resolved_again_not_taken_from_the_cache(self):
        """Mutante r6: la respuesta «sin nadie» que el gate apuntó hace un momento se olvida al buscarlo otra vez."""
        self.start()
        sec = FakeSet()
        sec.who = {OLD_GATE, OLD_GUARD}
        self.k.sec = sec
        with mock.patch.dict(selfprotect._unresolved, {"arx.service": time.monotonic()}, clear=True), \
                mock.patch.dict(selfprotect._ambiguous, {}, clear=True), \
                mock.patch.object(selfprotect, "_main_pid",
                                  lambda unit, now=None: None if unit in selfprotect._unresolved else NEW_GUARD[0]), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, NEW_GUARD[2]) if pid == NEW_GUARD[0] else None), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "activating"}), \
                mock.patch.object(selfprotect, "refresh_soon", lambda: None), \
                mock.patch.object(selfprotect.time, "sleep", lambda t: None):
            self.k.leave_secrets(None)
        self.assertIn(NEW_GUARD, sec.who)

    def test_what_is_in_the_kernel_now_is_what_counts(self):
        """Mutante r8: «who» se relee del núcleo antes de escribirlo: lo que ya no está (un relevo que se fue) no se
        vuelve a poner."""
        self.start()
        from arx.modules import bpflsm as b
        sec = FakeSet()
        sec.who = {OLD_GATE, RELAY}
        sec.fds = {"who": 77}
        self.k.sec = sec
        with mock.patch.object(b, "map_items", lambda fd, ks, vs, n=0: {b.who_key(*OLD_GATE): b"\1\0\0\0"}
                               if fd == 77 else {}), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: NEW_GUARD[0]), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, NEW_GUARD[2]) if pid == NEW_GUARD[0] else None), \
                mock.patch.dict(selfprotect._ambiguous, {}, clear=True):
            self.k.leave_secrets(None)
        self.assertIn(NEW_GUARD, sec.who)
        self.assertNotIn(RELAY, sec.who, "el relevo que ya no estaba no vuelve")

    def test_the_round_registers_the_same_guard(self):
        """_sync_secrets y la salida usan el mismo criterio (_live_guard)."""
        self.start()
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: NEW_GUARD[0]), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, NEW_GUARD[2]) if pid == NEW_GUARD[0] else
                                  (1, 1)), \
                mock.patch.dict(selfprotect._ambiguous, {}, clear=True):
            self.assertEqual(self.k._live_guard(), NEW_GUARD)
            with mock.patch.dict(selfprotect._ambiguous, {"arx.service": [1, 2]}):
                self.assertIsNone(self.k._live_guard())


class TheSetIsLetGoFirstWhenTheGateCloses(_Held):
    """Lab de relevo: «its last writes took too long; leaving without them». Sellar el estado con otra época del
    contador y soltar los programas pueden pasar del tope de la parada: el conjunto va antes que los programas, y el
    guardado (que necesita a este gate aún registrado en él) lo retrasa como mucho EPOCH_WAIT_S."""

    def _close(self, persist):
        self.start()
        order = []
        self.k._auth_nv = 7
        with mock.patch.object(self.k, "leave_secrets", lambda reason=None: order.append("set")), \
                mock.patch.object(self.k, "_persist_auth", lambda now=False: persist(order)), \
                mock.patch.object(tpmseal, "state_commit", lambda obj: None):
            self.k.sg = mock.Mock(close=lambda: order.append("programs"))
            self.k.close()
        return order

    def test_the_state_the_set_and_the_programs(self):
        order = self._close(lambda order: order.append("state") or True)
        self.assertEqual(order, ["state", "set", "programs"])

    def test_a_slow_save_does_not_hold_the_set(self):
        go = threading.Event()
        self.addCleanup(go.set)

        def slow(order):
            order.append("state")
            go.wait(1)
            order.append("saved")
            return True
        real = selfprotect.Keeper.end_epoch
        with mock.patch.object(selfprotect.Keeper, "end_epoch", lambda k, wait_s=0.05: real(k, 0.05)):
            order = self._close(slow)
        go.set()
        self.assertEqual(order[:2], ["state", "set"])
        self.assertEqual(order.count("set"), 1)
        self.assertLess(order.index("set"), order.index("programs"))
        self.assertLessEqual(selfprotect.EPOCH_WAIT_S, 1.0)


class TheSetIsLetGoAlsoWhenTheStopRunsOutOfTime(unittest.TestCase):
    """Lab de relevo-r2 (gate y guardián reiniciados juntos): «stopping took too long» (el bucle no llegó a soltar los
    grupos en su tope) y «its last writes took too long». El vigía salía sin el `finally` del gate y el conjunto se
    quedaba con el registro de este gate, ya muerto, como único titular: el gate siguiente lo esperaba y el guardián
    nuevo no podía pasárselo («no-set») hasta reiniciar el servidor."""

    def setUp(self):
        import signal as _signal
        from arx.modules import fanfd, gate
        self.gate, self.signal = gate, _signal
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="observe")
        self.g.fd = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(lambda: os.close(self.g.fd) if self.g.fd >= 0 else None)
        for name, v in (("STOP_BUDGET_S", 0.2), ("RELEASE_BUDGET_S", 0.2), ("STOP_TOTAL_S", 0.9),
                        ("LEAVE_RESERVE_S", 0.3), ("LEAVE_GRACE_S", 0.2)):
            p = mock.patch.object(gate, name, v)
            p.start()
            self.addCleanup(p.stop)
        self.order = []
        p = mock.patch.object(fanfd, "retire", lambda fd: self.order.append("retire"))
        p.start()
        self.addCleanup(p.stop)

    def _keeper(self, hang=None):
        order = self.order

        class K:
            sec = object()

            def leave_secrets(self):
                if hang is not None:
                    hang.wait(5)
                order.append("left")
                self.sec = None
        self.g.keeper = K()
        return self.g.keeper

    def test_the_watchdog_leaves_the_set_before_it_exits(self):
        self._keeper()
        self.assertFalse(self.gate._watch_stop(self.g, exit_=lambda rc: self.order.append(("exit", rc))))
        self.assertEqual(self.order, ["retire", "left", ("exit", 4)])

    def test_also_when_what_comes_after_the_release_hangs(self):
        self._keeper()
        self.g.stop_signal = self.signal.SIGTERM
        self.g.stop.set()
        self.g.release_begun.set()
        self.g.released.set()
        self.assertFalse(self.gate._watch_stop(self.g, exit_=lambda rc: self.order.append(("exit", rc))))
        self.assertEqual(self.order, ["left", ("exit", 0)])

    def test_a_leave_that_hangs_does_not_hold_the_exit(self):
        import threading
        hang = threading.Event()
        self.addCleanup(hang.set)
        self._keeper(hang)
        t0 = time.monotonic()
        self.assertFalse(self.gate._watch_stop(self.g, exit_=lambda rc: self.order.append(("exit", rc))))
        self.assertLess(time.monotonic() - t0, 0.9 + 0.2 + 0.4, "el tope de la parada y su margen")
        self.assertEqual(self.order, ["retire", ("exit", 4)])

    def test_with_the_set_already_left_it_does_not_wait(self):
        k = self._keeper()
        k.sec = None
        self.assertFalse(self.gate._watch_stop(self.g, exit_=lambda rc: self.order.append(("exit", rc))))
        self.assertEqual(self.order, ["retire", ("exit", 4)])

    def test_the_gate_lets_go_of_the_set_before_its_programs(self):
        with open(self.gate.__file__, encoding="utf-8") as f:
            src = f.read()
        run = src[src.index("def run_service("):src.index("def _leave_if_final(")]
        tail = run[run.index("        g.release()\n        reason = None"):]
        self.assertLess(tail.index("g.release()"), tail.index("g.bpf_exit_pins(reason)"))
        self.assertLess(tail.index("g.bpf_exit_pins(reason)"), tail.index("keeper.leave_secrets()"))
        self.assertLess(tail.index("keeper.leave_secrets()"), tail.index("g.bpf_exit(reason)"))
        # el backend y el freno, después, a la vez que lo del Keeper (close_together)
        self.assertLess(tail.index("_leave_kept(keeper, reason)"), tail.index("keeper.leave_secrets()"))   # aún registrado
        self.assertLess(tail.index("keeper.leave_secrets()"), tail.index('("brake", lambda: brake.close('))
        self.assertLess(tail.index('("brake", lambda: brake.close('), tail.index("target=selfprotect.close_together"))

    def test_the_backend_pins_go_while_the_gate_is_still_registered(self):
        calls = []
        self.g.bpf = mock.Mock(pinned="/sys/fs/bpf/arx-sec-1", unpin=lambda: calls.append("unpin"),
                               close=lambda: calls.append("close"))
        self.g.keeper = mock.Mock(sec=mock.Mock(prune_ids=lambda: calls.append("prune")))

        def unpin():
            calls.append("unpin")
            self.g.bpf.pinned = None
        self.g.bpf.unpin = unpin
        self.g.bpf_exit_pins(None)
        self.assertEqual(calls, [], "sin razón, lo fijado se queda para el gate que vuelve")
        self.g.bpf_exit_pins("off")
        self.assertEqual(calls, ["unpin", "prune"])
        self.g.keeper.sec = None
        self.g.bpf_exit("off")
        self.assertEqual(calls, ["unpin", "prune", "close"], "una vez")


class TheSetIsLeftOnce(_Held):
    def test_the_second_call_finds_nothing_to_leave(self):
        self.start()
        sec = FakeSet()
        sec.who = {OLD_GATE}
        self.k.sec = sec
        with mock.patch.object(self.k, "_leave_to_guard", lambda s: None):
            self.k.leave_secrets(None)
            self.k.leave_secrets(None)
        self.assertIsNone(self.k.sec)
        self.assertTrue(sec.closed)


class ProtectOnWaitsForTheGuardToBeRegistered(unittest.TestCase):
    def test_it_waits_between_the_two_restarts(self):
        order = []
        cfg = {"protect": {"enabled": False}}
        with mock.patch.object(selfprotect.config, "load_config", lambda: cfg), \
                mock.patch.object(selfprotect.config, "save_config", lambda c: None), \
                mock.patch.object(selfprotect.runcmd, "run",
                                  lambda argv, **kw: order.append(" ".join(argv[1:]))), \
                mock.patch.object(selfprotect, "_wait_guard_registered", lambda *a, **k: order.append("wait") or True), \
                mock.patch.object(selfprotect, "_renew_while_off", lambda *a, **k: order.append("renew") or True), \
                mock.patch.object(selfprotect, "_wait_gate_set", lambda *a, **k: order.append("set")), \
                mock.patch.object(selfprotect, "_guard_runs", lambda: True), \
                mock.patch.object(selfprotect, "_started_protected", lambda unit: None), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: order.append("check")), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), \
                mock.patch.object(selfprotect, "stop_refused", lambda *a, **k: (True, [])), \
                mock.patch("sys.stdout"):
            selfprotect.run(mock.Mock(protect_cmd="on"))
        self.assertEqual(order, ["renew", "set", "try-restart arx.service", "wait", "try-restart arx-gate.service", "check"])

    def _set(self, replies, gate=4100, timeout=5.0, lsm=True):
        from arx.modules import bpflsm
        asked = []

        def ask(req, timeout=None):
            asked.append(req["op"])
            return replies(len(asked))
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: gate if unit == "arx-gate.service" else 5000), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(bpflsm, "available", lambda: (lsm, "")):
            got = selfprotect._wait_gate_set(timeout=timeout, sleep=lambda s: None)
        return got, len(asked)

    def test_from_off_it_first_waits_for_the_gate_to_pin_its_set(self):
        """Lab de rpm: sin esperar al conjunto, el gate se reiniciaba con el suyo recién hecho y el guardián nuevo sin
        registrar en él."""
        starting = {"loaded": True, "secrets": "off", "secrets_pinned": False}
        got = self._set(lambda n: {"loaded": True, "secrets": "kernel", "secrets_pinned": True} if n >= 4 else starting)
        self.assertEqual(got, (True, 4))

    def test_nothing_to_wait_for_without_gate_without_lsm_or_without_a_pin(self):
        self.assertEqual(self._set(lambda n: {}, gate=None), (True, 0))
        self.assertEqual(self._set(lambda n: {}, lsm=False), (True, 0))
        self.assertEqual(self._set(lambda n: {"loaded": True, "secrets": "unpinned (OSError: x)"}), (True, 1))

    def test_it_gives_up_waiting_for_the_set_at_its_limit(self):
        got, n = self._set(lambda n: {"loaded": False, "secrets": "off"}, timeout=0.0)
        self.assertFalse(got)
        self.assertEqual(n, 1)

    def _wait(self, registered, gate=4100, guard=5000, timeout=5.0):
        polls = []

        def in_sets(pid, start):
            polls.append(pid)
            return registered(len(polls))
        with mock.patch.object(selfprotect, "_systemd_main",
                               lambda unit: gate if unit == "arx-gate.service" else guard), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 900) if pid == guard else None), \
                mock.patch.object(selfprotect, "_guard_in_sets", in_sets):
            got = selfprotect._wait_guard_registered(timeout=timeout, sleep=lambda s: None)
        return got, polls

    def test_until_the_gate_registers_it(self):
        got, polls = self._wait(lambda n: n >= 3)
        self.assertTrue(got)
        self.assertEqual(len(polls), 3)

    def test_with_no_set_or_no_gate_there_is_nothing_to_wait_for(self):
        self.assertEqual(self._wait(lambda n: None), (True, [5000]))
        got, polls = self._wait(lambda n: False, gate=None)
        self.assertEqual((got, polls), (True, []))

    def test_it_gives_up_at_its_limit(self):
        got, _polls = self._wait(lambda n: False, timeout=0.0)
        self.assertFalse(got)

    def test_it_reads_who_in_each_set(self):
        seen = []

        def lookup(cmd, fd, key, value):
            seen.append((fd, key))
            if fd == 22:
                return value
            raise OSError(2, "no")
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/s/arx-sec-1", "/s/arx-sec-2"]), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 21 if path.endswith("1/who") else 22), \
                mock.patch.object(bpflsm, "_elem", lookup), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            self.assertTrue(selfprotect._guard_in_sets(5000, 900))
        self.assertEqual([fd for fd, _k in seen], [21, 22])
        self.assertTrue(all(k == bpflsm.who_key(5000, bpflsm.ROLE_GUARD, 900) for _fd, k in seen))
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: []):
            self.assertIsNone(selfprotect._guard_in_sets(5000, 900))


class TheWayOutWithTheTwelveWordsAlsoWithTheTpmKey(_Held):
    """Un conjunto sin nadie vivo que guarda el fichero de los secretos y tpm-auth.key: una cuenta rehace su código con
    sus 12 palabras. Lo sellado con el valor de antes se deja aparte como el fichero; el gate sigue con otro."""
    SET = "/sys/fs/bpf/arx-sec-77"

    def _abandon(self, denied=True, key=None):
        self.held_and_scrubbed()
        d = config.state_dir()
        for name in (selfprotect.TOTP_KEY_FILE, tpmseal.AUTH_FILE):
            (d / name).write_bytes(b"old")
        made = []

        def data_key(create=False):
            made.append(create)
            return b"n" * 32
        sets = [self.SET]
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(sets)), \
                mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: denied), \
                mock.patch.object(selfprotect, "totp_data_key", data_key):
            self.k.sec = None
            self.k._totp_key = key
            self.k.totp_wait, self.k.totp_wait_why = True, "kernel"
            self.k._auth_recheck, self.k._auth_handover, self.k.auth_seal = {"x": 1}, True, "unavailable"
            self.k._abandon_locked("mperez")
        return d, made, sets

    def test_the_key_and_the_tpm_value_go_aside_and_new_ones_are_made(self):
        d, made, _sets = self._abandon()
        for name in (selfprotect.TOTP_FILE, selfprotect.TOTP_KEY_FILE, tpmseal.AUTH_FILE):
            self.assertFalse((d / name).exists(), name)
            self.assertTrue((d / f"{name}.locked-arx-sec-77").exists(), name)
        self.assertEqual(made, [True])
        self.assertEqual(self.k._totp_key, b"n" * 32)
        self.assertFalse(self.k._totp_key_retry)
        self.assertEqual((self.k._auth_recheck, self.k._auth_handover, self.k.auth_seal), (None, False, "key_lost"))
        self.assertFalse(self.k.totp_wait)

    def test_a_tpm_value_it_can_read_stays(self):
        d, _made, _sets = self._abandon(denied=False)
        self.assertTrue((d / tpmseal.AUTH_FILE).exists())
        self.assertEqual(self.k.auth_seal, "unavailable")

    def test_a_data_key_it_holds_stays(self):
        d, made, _sets = self._abandon(key=b"h" * 32)
        self.assertTrue((d / selfprotect.TOTP_KEY_FILE).exists())
        self.assertEqual(made, [])
        self.assertEqual(self.k._totp_key, b"h" * 32)

    def test_all_three_are_freed_once_their_set_is_gone(self):
        d, _made, sets = self._abandon()
        aside = [d / f"{n}.locked-arx-sec-77" for n in (selfprotect.TOTP_FILE, selfprotect.TOTP_KEY_FILE,
                                                        tpmseal.AUTH_FILE)]
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(sets)):
            selfprotect._drop_unlocked()
            self.assertTrue(all(p.exists() for p in aside))
            sets.clear()
            selfprotect._drop_unlocked()
        self.assertFalse(any(p.exists() for p in aside))


class WhatIsSetAsideAndWhatDependedOnIt(_Held):
    """rev-gatepin16: lo apartado lleva el nombre del conjunto que lista su inodo (V4), y lo sellado con el tpm-auth.key
    apartado se vuelve a sellar con el nuevo antes de borrarlo (V5)."""

    def test_named_after_the_set_that_lists_it(self):
        self.held_and_scrubbed()
        from arx.modules import bpflsm as b
        d = config.state_dir()
        sets = ["/sys/fs/bpf/arx-sec-1", "/sys/fs/bpf/arx-sec-2"]      # el primero, vacante; el segundo lo lista
        ino = os.stat(d / selfprotect.TOTP_FILE).st_ino
        with mock.patch.object(b, "secret_sets", lambda root=None: list(sets)), \
                mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: False), \
                mock.patch.object(selfprotect, "_path_ident", lambda p: (9, os.stat(p).st_ino)), \
                mock.patch.object(b, "obj_get", lambda path, flags=0: 1 if "arx-sec-1" in path else 2), \
                mock.patch.object(b, "file_listed", lambda fd, kdev, i: fd == 2 and i == ino), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            self.k.sec = None
            self.k._totp_key = b"k" * 32
            self.k.totp_wait, self.k.totp_wait_why = True, "kernel"
            self.k._abandon_locked("mperez")
        self.assertTrue((d / f"{selfprotect.TOTP_FILE}.locked-arx-sec-2").exists())
        self.assertFalse((d / f"{selfprotect.TOTP_FILE}.locked-arx-sec-1").exists())

    def _old_auth(self):
        d = config.state_dir()
        old = d / f"{tpmseal.AUTH_FILE}.locked-arx-sec-9"
        old.write_bytes(b"o" * 32)
        from arx.modules import canaryecho
        ring = canaryecho._keys_path()
        ring.parent.mkdir(parents=True, exist_ok=True)
        ring.write_bytes(tpmseal.HEADER2 + b" tpm2\n{}")
        return old, ring

    def test_what_depended_on_the_old_value_is_sealed_again_before_it_goes(self):
        self.start()
        old, ring = self._old_auth()
        opened = []

        def unseal(name, blob, auth=None):
            opened.append(auth)
            return b"llavero"
        with mock.patch.object(tpmseal, "unseal", unseal), \
                mock.patch.object(tpmseal, "seal", lambda name, data, pcrs=None, require_tpm=False:
                                  tpmseal.HEADER2 + b" tpm2\nnuevo:" + data), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: []):
            selfprotect._drop_unlocked()
        self.assertEqual(opened, [b"o" * 32], "con el valor de antes")
        self.assertTrue(ring.read_bytes().endswith(b"nuevo:llavero"))
        self.assertFalse(old.exists())

    def test_with_the_tpm_not_answering_the_old_value_waits(self):
        self.start()
        old, ring = self._old_auth()
        from arx.modules import bpflsm as b

        def unseal(name, blob, auth=None):
            raise tpmseal.SealUnavailable("ocupado")
        with mock.patch.object(tpmseal, "unseal", unseal), mock.patch.object(b, "secret_sets", lambda root=None: []):
            selfprotect._drop_unlocked()
        self.assertTrue(old.exists(), "otra vez, en otro arranque")


if __name__ == "__main__":
    unittest.main()

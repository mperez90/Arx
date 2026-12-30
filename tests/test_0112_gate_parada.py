"""0.1.2 · la parada del gate con la autoprotección.

  · arx-gate.service lleva su drop-in con RefuseManualStop, como arx.service y arx-dnsearly.service;
  · el SIGTERM del gate lo decide su política (GateStopPolicy): un apagado, una transacción del paquete de Arx que el
    guardián comprobó al irse, o la ventana de una cuenta; sin la autoprotección al arrancar, se va siempre;
  · el gate dice en cada vuelta que sigue vivo: colgado, systemd puede con él (su WatchdogSec lo reinicia);
  · los topes de los cgroups que systemd vuelve a aplicar, con su propio papel (ROLE_LIMITS);
  · la actualización: el gate se para después del guardián y vuelve a arrancar con el código nuevo; needrestart no toca
    las unidades de Arx;
  · con la autoprotección, las unidades de Arx son las que Arx declara: sin drop-ins que no puso, habilitadas y sin
    máscara; el guardián y el gate mantienen los topes y la puntuación para el OOM de su unidad;
  · un gate que encuentra otro de Arx vivo y contestando en su socket no lo sustituye;
  · instalar otra vez la versión que ya está pide el permiso de una cuenta, como volver a una anterior."""
import contextlib
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import bpflsm, gate, selfprotect  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
CLI = 4194304 + 500   # mayor que cualquier pid de Linux: ningún proceso de la máquina puede tenerlo


class _Env(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "c")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        os.makedirs(os.path.join(self.d, "c"))


class TheGatesDropIn(unittest.TestCase):
    def test_it_refuses_a_manual_stop_like_the_others(self):
        self.assertIn(selfprotect.DROPIN_GATE, selfprotect.dropins())
        self.assertIn("RefuseManualStop=yes", selfprotect.DROPIN_GATE_TEXT)
        self.assertTrue(selfprotect.DROPIN_GATE.startswith("/etc/systemd/system/arx-gate.service.d/"))

    def test_wanted_when_the_gate_is_installed(self):
        from arx.modules import dnsearly, gate
        unit = os.path.join(tempfile.mkdtemp(), "arx-gate.service")
        self.addCleanup(shutil.rmtree, os.path.dirname(unit), True)
        with mock.patch.object(dnsearly, "installed", lambda: False), mock.patch.object(gate, "UNIT_PATH", unit):
            self.assertNotIn(selfprotect.DROPIN_GATE, selfprotect._dropins_wanted())
            open(unit, "w").close()
            self.assertIn(selfprotect.DROPIN_GATE, selfprotect._dropins_wanted())

    def test_it_is_arxs_own(self):
        shown = {"DropInPaths": selfprotect.DROPIN_GATE}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: shown):
            self.assertEqual(selfprotect.unit_foreign("arx-gate.service"), ([], []))
        shown = {"DropInPaths": "/etc/systemd/system/arx-gate.service.d/99-otro.conf"}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: shown):
            self.assertEqual(selfprotect.unit_foreign("arx-gate.service")[0],
                             ["/etc/systemd/system/arx-gate.service.d/99-otro.conf"])


def _keeper(**kw):
    base = {"package_stop_until": 0.0, "unlocked_until": 0.0, "_still_stuck": lambda: False}
    base.update(kw)
    return SimpleNamespace(**base)


class TheGatesStopPolicy(_Env):
    """GateStopPolicy.decide: por qué se puede ir el gate («off», «shutdown», «package», «unlocked»)."""

    on = {"protect": {"enabled": True}}

    def decide(self, keeper, cfg=None, down=False, pkg=False):
        pol = selfprotect.GateStopPolicy(keeper, self.on if cfg is None else cfg)
        with mock.patch.object(selfprotect, "shutting_down", lambda run=None: down), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": pkg):
            return pol.decide()

    def test_without_self_protection_it_leaves(self):
        self.assertEqual(self.decide(_keeper(), cfg={}), "off")

    def test_a_shutdown(self):
        self.assertEqual(self.decide(_keeper(), down=True), "shutdown")

    def test_an_arx_package_the_guard_checked(self):
        k = _keeper(package_stop_until=time.monotonic() + 60)
        self.assertEqual(self.decide(k, pkg=True), "package")

    def test_the_window(self):
        self.assertEqual(self.decide(_keeper(unlocked_until=time.time() + 60)), "unlocked")

    def test_it_leaves_through_the_gates_orderly_stop(self):
        left = []
        pol = selfprotect.GateStopPolicy(_keeper(), {}, on_leave=left.append)
        pol.leave("off")
        pol.leave("off")
        self.assertEqual((left, pol.left), (["off"], "off"))


class TheGuardTellsTheGate(_Env):
    """El guardián que se va por una transacción del paquete de Arx se lo dice al gate (package_stop), que solo lo
    acepta del guardián."""

    def test_the_guard_says_it_when_it_leaves_for_the_package(self):
        asked = []
        for probes, said in (([], {}), ([41, 42], {"probes": [41, 42]})):   # con las sondas que hizo, si las hizo
            asked.clear()
            pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
            with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: asked.append(req) or {"ok": True}), \
                    mock.patch.object(selfprotect, "_probe_pids", probes), \
                    mock.patch.object(selfprotect, "exit_now", lambda *a, **k: None), \
                    mock.patch.object(selfprotect, "guardian_leave_secrets", lambda: None):
                pol.leave("package")
            self.assertEqual(asked, [{"op": "package_stop", **said}])

    def handle(self, keeper, req, peer):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall((json.dumps(req) + "\n").encode())
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: peer), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True):
            keeper._handle(b)
        return json.loads(a.recv(4096).decode() or "{}")

    def test_the_gate_takes_it_only_from_the_guard(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        with mock.patch.object(selfprotect, "is_service", lambda pid: pid == CLI):
            self.handle(k, {"op": "package_stop"}, 777)
            self.assertEqual(k.package_stop_until, 0.0)
            self.assertTrue(self.handle(k, {"op": "package_stop"}, CLI).get("ok"))
        self.assertGreater(k.package_stop_until, time.monotonic() + selfprotect.PACKAGE_STOP_S - 5)


class TheGateSaysItIsAlive(unittest.TestCase):
    def test_the_deadline_goes_to_the_kernel_state(self):
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.state_fd, sg.unlock_until_ns, sg.pid1_ok, sg.gate_stale_ns = 7, 0, False, 0
        wrote = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: wrote.append((fd, k, v))):
            sg.gate_alive(1_000)
        self.assertEqual(wrote, [(7, struct.pack("<I", 0), struct.pack("<QQQ", 0, 0, 1_000 + bpflsm.GATE_STALE_NS))])
        self.assertEqual(bpflsm.STATE_VALUE, 24)
        self.assertLess(bpflsm.GATE_STALE_NS, 10 * 10**9)        # antes de que venza el WatchdogSec=10s del gate

    def _sg(self, wrote):
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.state_fd, sg.unlock_until_ns, sg.pid1_ok, sg.gate_stale_ns = 7, 0, False, 0
        p = mock.patch.object(bpflsm, "map_update", lambda fd, k, v: wrote.append(struct.unpack("<QQQ", v)))
        p.start()
        self.addCleanup(p.stop)
        return sg

    def test_once_it_decides_to_leave_its_beat_is_over_at_once(self):
        """Una parada que el gate aceptó: su latido vence ya (pid 1 puede con él si la salida pasa del TimeoutStopSec
        de la unidad) y no vuelve a renovarse."""
        wrote = []
        sg = self._sg(wrote)
        sg.gate_alive(1_000)
        sg.leaving()
        sg.gate_alive(2_000)
        sg.leaving()
        self.assertEqual(wrote, [(0, 0, 1_000 + bpflsm.GATE_STALE_NS), (0, 0, 1)])

    def test_the_beat_is_over_only_once_the_set_is_left(self):
        """Lo que hace el vigía al pasar del tope: primero deja el conjunto (leave_secrets) y después vence el latido;
        un SIGKILL antes lo dejaría sin nadie vivo."""
        from arx.modules import gate
        order, wrote = [], []
        sg = self._sg(wrote)
        real = sg._state
        sg._state = lambda: (order.append("beat"), real())
        keeper = SimpleNamespace(sg=sg, sec=object())
        keeper.leave_secrets = lambda: (order.append("leave"), setattr(keeper, "sec", None))
        g = SimpleNamespace(stop=gate.threading.Event(), keeper=keeper)
        g.stop.at = time.monotonic()
        gate._leave_secrets_before_exit(g)
        gate._leave_secrets_before_exit(g)
        self.assertEqual(order, ["leave", "beat"])
        self.assertEqual(wrote, [(0, 0, 1)])

    def test_the_orderly_exit_leaves_the_set_before_the_beat_is_over(self):
        import inspect
        from arx.modules import gate
        src = inspect.getsource(gate._run_service)
        self.assertLess(src.index("keeper.leave_secrets()"), src.index("_decided_to_leave(g)"))
        self.assertLess(src.index("_decided_to_leave(g)"), src.index("g.bpf_exit(reason)"))

    def test_the_rule_it_relies_on_is_pid_1_on_a_stale_gate(self):
        """La regla del núcleo que lo deja pasar: pid 1, destino con el papel del gate, latido distinto de 0 y vencido."""
        tail = bpflsm._self_tail(3, 4, 5, pid1_rules=True)
        i = tail.index(("jne_imm", 4, bpflsm.ROLE_GATE, "record"))
        self.assertEqual(tail[i + 2], ("jeq_imm", 1, 0, "record"))
        self.assertEqual(tail[i + 4], ("jgt_reg", 2, 1, "allow"))

    def test_the_keeper_says_it_each_round(self):
        calls = []
        k = SimpleNamespace(sg=SimpleNamespace(gate_alive=lambda: calls.append(1)))
        selfprotect.Keeper.alive(k)
        self.assertEqual(calls, [1])
        selfprotect.Keeper.alive(SimpleNamespace(sg=None))


class NothingOfTheGateOpensTheSecretsAsItLeaves(unittest.TestCase):
    """Lab de cgvista2: al parar, el gate viejo abría el fichero de los secretos ya sin registro en su conjunto, el núcleo
    se lo negaba y salía como un intento ajeno. Desde que se va (leave_secrets sin razón), nada suyo lo abre."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}),):
            p.start()
            self.addCleanup(p.stop)
        (selfprotect._totp_path()).write_text("{}")
        self.opened = []
        real = os.open

        def opening(path, flags, *a, **k):
            if str(path) == str(selfprotect._totp_path()):
                self.opened.append(flags)
            return real(path, flags, *a, **k)
        p = mock.patch.object(selfprotect.os, "open", opening)
        p.start()
        self.addCleanup(p.stop)
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec, k.totp_inode, k.totp_wait, k.totp_wait_why = None, (1, 2), True, "kernel"
        k.ops, k.proof_sets = ("relay_proof",), ["/sys/fs/bpf/arx-sec-1"]
        self.k = k

    def test_after_leaving_it_opens_nothing(self):
        self.k.leave_secrets()
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        with mock.patch.object(selfprotect, "set_fd_guarded", lambda p: True):
            self.k._relay_proof(b)
        self.assertEqual(json.loads(a.recv(4096).decode()), {"ok": False, "why": "leaving"})
        self.assertEqual(self.k._totp_guard_key(), (1, 2, 0))
        self.k._load_held()
        self.assertTrue(self.k.totp_wait)
        self.assertFalse(self.k._write_totp({}))
        self.assertEqual(self.opened, [])

    def test_while_it_stays_the_proof_opens_the_file(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        with mock.patch.object(selfprotect, "set_fd_guarded", lambda p: True), \
                mock.patch.object(selfprotect.socket, "send_fds", lambda c, msgs, fds: c.sendall(msgs[0])):
            self.k._relay_proof(b)
        self.assertNotEqual(json.loads(a.recv(4096).decode()).get("why"), "leaving")
        self.assertEqual(len(self.opened), 1)                  # lo intenta (O_NO_ACCESS: solo en Linux)

    def test_turning_the_protection_off_is_not_leaving(self):
        self.k.leave_secrets("off")
        self.assertFalse(getattr(self.k, "_exiting", False))


class WhatThePreviousGateTriedAsItLeftIsItsOwn(unittest.TestCase):
    """Lo que el gate anterior intentara ya sin registro al irse, mientras siga siendo ese proceso (lo anotó él en el
    conjunto, registrado aún: ANCHOR_GATE_LEFT), se cuenta sin avisar; otro proceso con ese pid, uno que ya no vive (el
    pid pudo ser de otro), o pasado GATE_LEFT_S, se dice como siempre."""
    OLD, TICKS = 4242, 777

    def keeper(self, anchors, n=1, sig=bpflsm.SECRET_MARK):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sg = k.mg = k.kc = None
        k.events, k.lock = [], selfprotect.threading.Lock()
        k.sec = SimpleNamespace(
            attempts=lambda: [{"sender": self.OLD, "sig": sig, "n": n, "target": 9, "comm": "python3"}],
            anchors=lambda: anchors)
        return k

    def denied(self, anchors, alive=None, n=1, k=None, sig=bpflsm.SECRET_MARK):
        k = k or self.keeper(anchors, n, sig)
        self.k = k
        with mock.patch.object(selfprotect, "_stat", lambda pid: alive if pid == self.OLD else None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: None), \
                mock.patch.object(selfprotect, "_exe", lambda pid: None), \
                mock.patch.object(selfprotect, "_comm", lambda pid: "python3"):
            got = [e for e in k.poll() if e["action"] == "self_denied"]
        self.counted = getattr(k, "left_gate_tries", 0)
        return got

    def test_the_gate_that_left_is_counted_without_a_notice(self):
        mine = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS): (selfprotect._boot_clock() - 3, bytes(32))}
        self.assertEqual(self.denied(mine, alive=(1, self.TICKS)), [])             # aún se está yendo
        self.assertEqual(self.counted, 1)

    def test_it_says_so_while_still_registered(self):
        order = []
        sec = SimpleNamespace(anchor_put=lambda kind, aux, aid, at, digest, only=False: order.append(("anchor", kind)),
                              vacate=lambda who: order.append(("vacate", who[1])), close=lambda: order.append("close"))
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        with mock.patch.object(selfprotect.Keeper, "_leave_to_guard", lambda self, sec: None), \
                mock.patch.object(selfprotect.Keeper, "_me", lambda self: (4242, 777)):
            k._leave_held(sec, "window")
        self.assertEqual(order, [("anchor", bpflsm.ANCHOR_GATE_LEFT), ("vacate", bpflsm.ROLE_GATE), "close"])

    def test_only_a_few_and_then_the_usual_notice(self):
        """rev-integra2 (G1): ya no abre esos ficheros (lo esperado es cero); hasta GATE_LEFT_QUIET por gate se cuenta,
        por encima se dice con su n."""
        mine = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS): (selfprotect._boot_clock() - 3, bytes(32))}
        alive = (1, self.TICKS)
        many = self.denied(mine, alive=alive, n=selfprotect.GATE_LEFT_QUIET + 1)
        self.assertEqual([e["n"] for e in many], [selfprotect.GATE_LEFT_QUIET + 1])
        k = self.keeper(mine, n=5)
        self.assertEqual(self.denied(mine, alive=alive, k=k), [])
        self.assertEqual([e["n"] for e in self.denied(mine, alive=alive, k=k)], [5])   # 5 + 5 pasa del tope
        self.assertEqual(k.left_gate_tries, 5)

    def test_doctor_shows_it_when_it_is_not_zero(self):
        from arx.modules import doctor
        base = {"secrets": "kernel", "secrets_pinned": True}
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: dict(base)):
            self.assertEqual(doctor.check_gate_secrets({})["status"], doctor.OK)
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {**base, "left_gate_tries": 3}):
            got = doctor.check_gate_secrets({})
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("3", got["detail"])

    def test_a_note_from_the_future_does_not_count(self):
        mine = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS): (selfprotect._boot_clock() + 60, bytes(32))}
        self.assertEqual(len(self.denied(mine, alive=(1, self.TICKS))), 1)          # el mismo proceso, vivo
        self.assertEqual(self.counted, 0)

    def test_an_old_note_does_not_count_even_with_the_same_process_alive(self):
        old = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS):
               (selfprotect._boot_clock() - selfprotect.GATE_LEFT_S - 1, bytes(32))}
        self.assertEqual(len(self.denied(old, alive=(1, self.TICKS))), 1)
        self.assertEqual(self.counted, 0)

    def of_relay(self, now=(), seen=None, stat=None, main=None, n=1, sig=bpflsm.SECRET_MARK, k=None, own=False):
        """Lo que se dice de un intento del pid OLD. `now`: los conjuntos en los que consta como relevo."""
        k = k or self.keeper({}, n, sig)
        if own:         # la guarda del propio gate, sin conjunto
            k.sg, k.sec = SimpleNamespace(attempts=k.sec.attempts, tpm_strict=True), None
        self.k = k
        stat = (1, self.TICKS) if stat is None else stat
        with mock.patch.dict(selfprotect._relays_seen, seen or {}, clear=True), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (stat or None) if pid == self.OLD else None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: None), \
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: self.OLD if main is None else main), \
                mock.patch.object(selfprotect, "_secret_sets_quiet", lambda: ["a", "b"]), \
                mock.patch.object(selfprotect, "_set_shape_why", lambda p: None if p == "a" else "programs"), \
                mock.patch.object(selfprotect, "_is_relay", lambda pid, p: p in now), \
                mock.patch.object(selfprotect, "_tries_full", lambda guard: []), \
                mock.patch.object(selfprotect, "_procguard_extra", lambda sg, a: {}), \
                mock.patch.object(selfprotect, "_exe", lambda pid: None), \
                mock.patch.object(selfprotect, "_comm", lambda pid: "python3"):
            return [e for e in k.poll() if e["action"] == "self_denied"]

    def test_the_relay_of_an_upgrade_is_counted_without_a_notice(self):
        """El relevo es el programa de antes: el gate nuevo pone su guarda antes de recibir el conjunto."""
        for sig in (bpflsm.SECRET_MARK, bpflsm.ARXFILE_MARK, bpflsm.DEV_MARK):
            for own in (False, True):
                with self.subTest(sig=sig, own=own):
                    self.assertEqual(self.of_relay({"a"}, n=4, sig=sig, own=own), [])
                    self.assertEqual(self.k.relay_tries, 4)

    def test_who_is_not_that_relay_is_told(self):
        told = lambda **kw: len(self.of_relay(**kw))  # noqa: E731
        self.assertEqual(told(now=()), 1)                              # no consta en ningún conjunto
        self.assertEqual(told(now={"b"}), 1)                           # uno que no es de Arx
        self.assertEqual(told(now={"a"}, main=99), 1)                  # no es el proceso de su unidad
        self.assertEqual(told(now={"a"}, sig=bpflsm.PTRACE_MARK), 1)   # otra cosa que los ficheros y el TPM
        self.assertEqual(getattr(self.k, "relay_tries", 0), 0)

    def test_the_relay_that_already_left(self):
        t = selfprotect._boot_clock()
        me = (self.OLD, self.TICKS)
        self.assertEqual(self.of_relay(seen={me: t - 3}, stat=()), [])                               # ya no vive
        self.assertEqual(len(self.of_relay(seen={me: t - 3}, stat=(1, self.TICKS + 1), main=1)), 1)  # otro, con su pid
        self.assertEqual(len(self.of_relay(seen={me: t - selfprotect.GATE_LEFT_S - 1}, stat=())), 1)

    def test_a_relay_has_a_limit(self):
        k = self.keeper({}, n=selfprotect.RELAY_QUIET - 1)
        self.assertEqual(self.of_relay({"a"}, k=k), [])
        self.assertEqual([e["n"] for e in self.of_relay({"a"}, k=k)], [selfprotect.RELAY_QUIET - 1])

    def test_only_the_secrets_and_the_tpm_value_are_its_own(self):
        """De las marcas, solo SECRET_MARK y ARXFILE_MARK: lo demás que intente el gate que se fue (ptrace, cgroups, lo
        fijado, los mapas, el TPM) se dice siempre."""
        mine = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS): (selfprotect._boot_clock() - 3, bytes(32))}
        alive = (1, self.TICKS)
        self.assertEqual(self.denied(mine, alive=alive, sig=bpflsm.ARXFILE_MARK), [])
        for mark in (bpflsm.PTRACE_MARK, bpflsm.CG_MARK, bpflsm.PIN_MARK, bpflsm.MAPW_MARK, bpflsm.DEV_MARK):
            self.assertEqual(len(self.denied(mine, alive=alive, sig=mark)), 1, mark)

    def test_anyone_else_still_is(self):
        mine = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS): (selfprotect._boot_clock() - 3, bytes(32))}
        self.assertEqual(len(self.denied({})), 1)
        self.assertEqual(len(self.denied(mine)), 1)                                  # ya no vive: pudo ser otro
        self.assertEqual(self.counted, 0)
        self.assertEqual(len(self.denied(mine, alive=(1, self.TICKS + 1))), 1)     # otro proceso con ese pid
        old = {(bpflsm.ANCHOR_GATE_LEFT, self.OLD, self.TICKS): (selfprotect._boot_clock() - selfprotect.GATE_LEFT_S - 1, bytes(32))}
        self.assertEqual(len(self.denied(old)), 1)
        other = {(bpflsm.ANCHOR_PURGE_HANDOFF, self.OLD, self.TICKS): (selfprotect._boot_clock(), bytes(32))}
        self.assertEqual(len(self.denied(other)), 1)


class TheSelfProtectionGoesLast(unittest.TestCase):
    """rev-integra2 (G3): la autoprotección del núcleo se cierra lo último, tras el hilo del backend y el escritor: el
    proceso que aún sale (con las semillas en memoria) no queda sin la guarda del núcleo."""

    def test_close_can_keep_it_and_close_self_closes_it_once(self):
        closed = []
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sg = SimpleNamespace(close=lambda: closed.append("sg"))
        k.close_self()
        k.close_self()
        self.assertEqual(closed, ["sg"])
        self.assertIsNone(k.sg)

    def test_the_gate_closes_it_after_its_writer(self):
        import inspect
        from arx.modules import gate
        src = inspect.getsource(gate._run_service)
        self.assertIn("keeper.close(clock, keep_self=True)", src)
        self.assertLess(src.index("side.join("), src.index("keeper.close_self(clock)"))
        self.assertLess(src.index("writer.finish()"), src.index("keeper.close_self(clock)"))


class TheLimitsSystemdReapplies(unittest.TestCase):
    """Los topes de las unidades de Arx (ROLE_LIMITS): pid 1 solo cuando puede con Arx (la ventana, un apagado, el
    guardián colgado). Los de los cgroups de encima (ROLE_SLICE_LIMITS): pid 1 siempre."""

    def branch(self):
        tail = bpflsm._self_tail(3, 4, 5, pid1_rules=True)
        i = tail.index(("jne_imm", 9, 1, "record"))
        return tail[i:tail.index("record", i)]

    def test_they_have_their_own_roles(self):
        roles = (bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE, bpflsm.ROLE_WATCH, bpflsm.ROLE_CHILD)
        self.assertNotIn(bpflsm.ROLE_LIMITS, roles)
        self.assertNotIn(bpflsm.ROLE_SLICE_LIMITS, roles + (bpflsm.ROLE_LIMITS,))

    def test_pid_1_writes_the_slices_always_and_arxs_only_when_it_may(self):
        b = self.branch()
        self.assertIn(("jeq_imm", 4, bpflsm.ROLE_SLICE_LIMITS, "allow"), b)
        self.assertNotIn(("jeq_imm", 4, bpflsm.ROLE_LIMITS, "allow"), b)
        allows = [x for x in b if isinstance(x, tuple) and x[-1] == "allow"]
        # lo único que deja pasar ROLE_LIMITS es «systemd puede con Arx» (r3: pid1_ok), y antes, la ventana
        self.assertEqual(allows[-3:], [("jeq_imm", 4, bpflsm.ROLE_SLICE_LIMITS, "allow"), ("jne_imm", 3, 0, "allow"),
                                       ("jgt_reg", 2, 1, "allow")])
        self.assertEqual(b[b.index(("jne_imm", 3, 0, "allow")) + 1], ("jne_imm", 4, bpflsm.ROLE_GATE, "record"))

    def test_what_pid_1_could_not_write_on_the_slice_is_said_low_too(self):
        """Una subida con la autoprotección puesta: el daemon-reload vuelve a poner pids.max en arx.slice (ROLE_LIMITS) y el
        núcleo se lo niega a pid 1; es lo de siempre de systemd, no un intento de limitar a Arx."""
        sl = os.path.join(tempfile.mkdtemp(), "arx.slice")
        self.addCleanup(shutil.rmtree, os.path.dirname(sl), True)
        os.makedirs(sl)
        open(os.path.join(sl, "pids.max"), "w").close()
        ino = os.stat(os.path.join(sl, "pids.max")).st_ino
        with mock.patch.object(selfprotect, "CGROUP", sl):
            self.assertEqual(selfprotect._unit_limit(ino), "arx.slice/pids.max")
            f = selfprotect.findings([{"at": 1_800_000_000.0, "action": "self_denied", "sig": 254, "sender": 1,
                                       "target": ino, "n": 12, "comm": "systemd"}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("info", "self_tamper")])
        self.assertIn("arx.slice/pids.max", f[0]["detail"])

    def test_what_pid_1_could_not_write_is_said_low(self):
        unit = os.path.join(tempfile.mkdtemp(), "arx-gate.service")
        self.addCleanup(shutil.rmtree, os.path.dirname(unit), True)
        os.makedirs(unit)
        open(os.path.join(unit, "memory.high"), "w").close()
        ino = os.stat(os.path.join(unit, "memory.high")).st_ino
        with mock.patch.object(selfprotect, "CGROUP", os.path.dirname(unit)):
            self.assertEqual(selfprotect._unit_limit(ino, os.path.dirname(unit)), "arx-gate.service/memory.high")
            f = selfprotect.findings([{"at": 1_800_000_000.0, "action": "self_denied", "sig": 254, "sender": 1,
                                       "target": ino, "n": 3, "comm": "systemd"}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("info", "self_tamper")])
        self.assertIn("arx protect limits", f[0]["why"])


class TheRefusedStopIsSaid(unittest.TestCase):
    def test_once_an_hour(self):
        at = 1_800_000_000.0
        f = selfprotect.findings([{"at": at, "action": "self_gate_stop_refused"},
                                  {"at": at + 10, "action": "self_gate_stop_refused"}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")] * 2)
        self.assertEqual(len({x["fp_key"] for x in f}), 1)
        self.assertIn("gate de Arx", f[0]["detail"])


class ProtectOn(_Env):
    def run_on(self, cfg):
        config.write_json(config.config_path(), cfg)
        ran = []
        with mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: ran.append(argv) or
                               mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), \
                mock.patch.object(selfprotect, "stop_refused", lambda *a, **k: (True, [])), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: None), mock.patch("sys.stdout"):
            selfprotect.run(SimpleNamespace(protect_cmd="on", minutes=5))
        return ran

    def _in_force(self, replies, lsm=True, accounts_exist=True, guard=True):
        from arx import accounts
        asked = []

        def ask(req, timeout=None):
            asked.append(1)
            return replies(len(asked))
        with mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect, "guard_running", lambda: guard), \
                mock.patch.object(bpflsm, "available", lambda: (lsm, "")), \
                mock.patch.object(accounts, "exist", lambda: accounts_exist), \
                mock.patch.object(accounts, "gate_fix", lambda: "sudo systemctl start arx-gate"):
            return selfprotect._protect_in_force(timeout=0.3, sleep=lambda s: None), len(asked)

    def test_it_is_only_on_once_the_gate_has_it_and_the_accounts(self):
        """Nunca un ✓ sin que el gate diga que la tiene puesta en el núcleo y, con cuentas, que ya tiene sus cuentas y
        los secretos de sus códigos."""
        good = {"loaded": True, "accounts": "x", "totp_wait": False}
        self.assertEqual(self._in_force(lambda n: good if n >= 3 else {**good, "totp_wait": True}), (None, 3))
        self.assertEqual(self._in_force(lambda n: good if n >= 2 else {**good, "loaded": False}), (None, 2))

    def test_what_it_says_when_it_is_not(self):
        why, _ = self._in_force(lambda n: {})
        self.assertIn("no contesta", why)
        why, _ = self._in_force(lambda n: {"loaded": False, "why": "off (arx protect on)", "why_code": "off",
                                           "accounts": "x"})
        self.assertIn("arx protect adopt", why)
        why, _ = self._in_force(lambda n: {"loaded": False, "why": "OSError: no bpf", "accounts": "x"})
        self.assertIn("no la puso en el núcleo", why)
        why, _ = self._in_force(lambda n: {"loaded": True, "accounts": "x", "totp_wait": True, "totp_wait_why": "kernel"})
        self.assertIn("aún está tomando", why)

    def test_it_is_decided_by_the_gates_state_not_by_its_text(self):
        """El texto del gate va en su idioma: «apagada (arx protect on)» en español. Lo decide el campo why_code, en los
        dos idiomas."""
        from arx import i18n
        self.addCleanup(i18n.set_lang, None)
        for lang in ("en", "es"):
            i18n.set_lang(lang)
            off = {"loaded": False, "why": i18n.tr("off (arx protect on)"), "why_code": "off", "accounts": "x"}
            self.assertIsNotNone(self._in_force(lambda n: off, lsm=False)[0], lang)
            self.assertIn("adopt", self._in_force(lambda n: off)[0], lang)

    def test_the_code_wins_over_the_text(self):
        off = {"loaded": False, "why": "something else", "why_code": "off", "accounts": "x"}
        self.assertIsNotNone(self._in_force(lambda n: off, lsm=False)[0])
        on = {"loaded": False, "why": "off (arx protect on)", "why_code": None, "accounts": "x"}
        self.assertIsNone(self._in_force(lambda n: on, lsm=False)[0])

    def test_while_it_waits_it_says_so_once(self):
        out = []
        replies = lambda n: {"loaded": n >= 4, "why": None, "why_code": None, "accounts": "x"}  # noqa: E731
        with mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            self.assertIsNone(self._in_force(replies)[0])
        self.assertEqual([line for line in out if "esperando a que el gate" in line], [
            "  esperando a que el gate de Arx la ponga…"])

    def test_a_gate_that_does_not_give_its_code_yet_is_read_in_either_language(self):
        """Durante una actualización, el gate de antes aún no da why_code: su texto vale en inglés y en español, lo
        escriba en el idioma que lo escriba y lo lea quien lo lea."""
        from arx import i18n
        self.addCleanup(i18n.set_lang, None)
        for written in ("en", "es"):
            i18n.set_lang(written)
            off = {"loaded": False, "why": i18n.tr("off (arx protect on)"), "accounts": "x"}
            for read in ("en", "es"):
                i18n.set_lang(read)
                self.assertIsNotNone(self._in_force(lambda n: off, lsm=False)[0], (written, read))
        self.assertIsNone(self._in_force(lambda n: {"loaded": False, "why": None, "accounts": "x"}, lsm=False)[0])

    def test_without_the_bpf_lsm_the_drop_in_level_is_enough(self):
        self.assertEqual(self._in_force(lambda n: {"loaded": False, "why": None, "accounts": "x"}, lsm=False)[0], None)

    def test_a_failed_check_is_not_a_tick(self):
        config.write_json(config.config_path(), {})
        out = []
        with mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), \
                mock.patch.object(selfprotect, "stop_refused", lambda *a, **k: (True, [])), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: "⚠ no"), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            rc = selfprotect.run(SimpleNamespace(protect_cmd="on", minutes=5))
        self.assertEqual((rc, out[-1]), (1, "⚠ no"))
        self.assertFalse(any(line.startswith("✓") for line in out))

    def test_turning_it_on_restarts_them_before_the_drop_in(self):
        ran = self.run_on({})
        self.assertIn(["systemctl", "try-restart", "arx-gate.service"], ran)

    def test_already_on_nothing_is_restarted(self):
        self.assertEqual(self.run_on({"protect": {"enabled": True}}), [])


class ThePackage(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, "packaging", name), encoding="utf-8") as f:
            return f.read()

    def test_the_gate_stops_after_the_guard_with_its_drop_in_in_place(self):
        for name in ("build-deb.sh", "build-rpm.sh"):
            s = self.read(name)
            i_guard = s.index("guard_left=1")
            i_dropin = s.index("GD=/etc/systemd/system/arx-gate.service.d/50-arx-protect.conf")
            i_stop = s.index("arx_stop_unit arx-gate.service", i_dropin)
            self.assertLess(i_guard, i_dropin, name)
            self.assertLess(i_dropin, i_stop, name)
            self.assertIn("open the window first:  sudo arx protect unlock", s[i_dropin:i_stop])
            self.assertNotIn("arx_dropin_off", s, name)       # el drop-in no se quita para parar
            self.assertIn("arx-gate.service.d/50-arx-protect.conf", s[s.index("arx-gate.service /etc/systemd"):])

    def test_needrestart_leaves_arxs_units_alone(self):
        s = self.read("build-deb.sh")
        self.assertIn("etc/needrestart/conf.d/50-arx.conf", s)
        self.assertIn("$nrconf{override_rc}->{qr(^arx(-[a-z]+)?\\.service$)} = 0;", s)



class ThePackageStopLasts(_Env):
    """Lo que dijo el guardián al irse por el paquete de Arx vale PACKAGE_STOP_S y después ya no."""

    def test_after_its_time_a_transaction_is_not_enough(self):
        pol = selfprotect.GateStopPolicy(_keeper(package_stop_until=time.monotonic() - 1), {"protect": {"enabled": True}})
        with mock.patch.object(selfprotect, "shutting_down", lambda run=None: False), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.assertIsNone(pol.decide())

    def test_the_gate_keeps_it_five_minutes(self):
        self.assertEqual(selfprotect.PACKAGE_STOP_S, 300)
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        with mock.patch.object(selfprotect, "is_service", lambda pid: True):
            TheGuardTellsTheGate.handle(self, k, {"op": "package_stop"}, CLI)
        self.assertLessEqual(k.package_stop_until, time.monotonic() + selfprotect.PACKAGE_STOP_S)


class TheLimitsInsideArxsUnits(unittest.TestCase):
    def test_the_limits_go_with_their_role_and_the_actions_with_the_units(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        roles = {}
        for unit, role in (("arx.service", bpflsm.ROLE_GUARD), ("arx-gate.service", bpflsm.ROLE_GATE)):
            for sub in ("", "inner"):
                path = os.path.join(d, unit, sub)
                os.makedirs(path, exist_ok=True)
                for name in bpflsm.CG_FILES:
                    open(os.path.join(path, name), "w").close()
                    roles[os.path.join(path, name)] = bpflsm.ROLE_LIMITS if name in bpflsm.CG_ATTR_FILES else role
        got = selfprotect._arx_cgfiles(d)
        self.assertEqual({p: got.get(os.stat(p).st_ino) for p in roles}, roles)


class TheGateStartsWithItsStopPolicy(_Env):
    def test_run_service_puts_it_in_place(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import test_0112_tmpleak as tl
        from arx.modules import gate
        seen = []

        def loop_once(g):
            g.stop.set()
        watched = []
        r = tl._serve(loop_once, patches=[mock.patch.object(gate, "_stop_policy",
                                                            lambda g, keeper: seen.append((g, keeper))),
                                          mock.patch.object(gate, "_limits_watch",
                                                            lambda keeper, stop: watched.append(stop))])
        self.assertIsNone(r["err"])
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(seen[0][1])
        self.assertEqual(len(watched), 1)                     # y el hilo de sus topes, con su parada
        self.assertTrue(watched[0].is_set())


class TheUnitsAsArxDeclaresThem(_Env):
    """Con la autoprotección puesta y sin ventana, el guardián deja las unidades de Arx como Arx las declara."""

    on = {"protect": {"enabled": True}}

    def setUp(self):
        super().setUp()
        self.roots = [os.path.join(self.d, r) for r in ("etc-control", "run-control", "etc")]
        own = os.path.join(self.roots[2], "arx-gate.service.d", "50-arx-protect.conf")
        os.makedirs(os.path.dirname(own))
        open(own, "w").close()
        self.own, self.reloads, self.ran = own, [], []
        from arx.modules import gate
        for target, name, value in (
                (selfprotect, "UNIT_DROPIN_ROOTS", tuple(self.roots)), (selfprotect, "DROPIN_GATE", own),
                (selfprotect, "_in_guard_unit", lambda: True), (selfprotect, "_systemd_show", lambda u, p: {}),
                (selfprotect, "_identity_units", lambda: ("arx.service", "arx-gate.service")),
                (selfprotect, "_daemon_reload", lambda: self.reloads.append(1) or True),
                (selfprotect, "_arx_unit_files", lambda: []),
                (selfprotect.runcmd, "run", lambda argv, **k: self.ran.append(argv[1:]) or SimpleNamespace(returncode=0)),
                (gate, "keep_own_limits", lambda *a, **k: [])):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def put(self, root, unit, name, text="[Service]\n"):
        path = os.path.join(root, f"{unit}.d", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_a_drop_in_arx_did_not_put_is_removed_and_said(self):
        a = self.put(self.roots[0], "arx-gate.service", "50-MemoryMax.conf", "[Service]\nMemoryMax=8M\n")
        b = self.put(self.roots[2], "arx.service", "override.conf")
        c = self.put(self.roots[1], "arx-.service", "10-all.conf")        # el prefijo: todas las arx-*.service
        out = selfprotect.keep_units(self.on, {})
        self.assertFalse(any(os.path.exists(p) for p in (a, b, c)))
        self.assertTrue(os.path.exists(self.own))
        self.assertEqual(self.reloads, [1])
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("crit", "self_tamper")])
        self.assertIn("50-MemoryMax.conf", out[0]["detail"])
        self.assertEqual(selfprotect.keep_units(self.on, {}), [])     # ya no queda nada
        self.assertEqual(self.reloads, [1])

    def test_what_systemd_already_read_counts_too(self):
        path = self.put(self.roots[1], "arx-gate.service", "50-TasksMax.conf")
        with mock.patch.object(selfprotect, "_systemd_show", lambda u, p: {"DropInPaths": path}
                               if u == "arx-gate.service" else {}):
            self.assertEqual(selfprotect.foreign_dropins("arx-gate.service"), [path])
        self.assertEqual(selfprotect.foreign_dropins("arx.service"), [])

    def test_only_its_own_conf_files(self):
        self.put(self.roots[2], "arx-gate.service", "notes.txt")
        self.put(self.roots[2], "nginx.service", "50-x.conf")
        self.assertEqual(selfprotect.foreign_dropins("arx-gate.service"), [])
        self.assertIn(os.path.join(self.roots[0], "arx-.service.d"), selfprotect._dropin_dirs("arx-gate.service"))
        self.assertNotIn(os.path.join(self.roots[0], "arx-.service.d"), selfprotect._dropin_dirs("arx.service"))

    def test_with_a_window_without_protection_or_outside_the_guard_nothing_is_touched(self):
        path = self.put(self.roots[0], "arx-gate.service", "50-MemoryHigh.conf")
        self.assertEqual(selfprotect.keep_units(self.on, {"unlocked_until": time.time() + 60}), [])
        self.assertEqual(selfprotect.keep_units({}, {}), [])
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: False):
            self.assertEqual(selfprotect.keep_units(self.on, {}), [])
        self.assertTrue(os.path.exists(path))

    def test_a_masked_or_disabled_unit_is_enabled_again(self):
        states = {"arx.service": {"UnitFileState": "enabled", "LoadState": "loaded"},
                  "arx-gate.service": {"UnitFileState": "masked-runtime", "LoadState": "masked"},
                  "arx-revive.timer": {"UnitFileState": "disabled", "LoadState": "loaded"}}
        with mock.patch.object(selfprotect, "_arx_unit_files", lambda: list(states)), \
                mock.patch.object(selfprotect, "_systemd_show", lambda u, p: states.get(u, {})):
            out = selfprotect.keep_units(self.on, {})
        self.assertEqual(self.ran, [["unmask", "arx-gate.service"], ["unmask", "--runtime", "arx-gate.service"],
                                    ["enable", "arx-gate.service"], ["enable", "arx-revive.timer"]])
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("crit", "self_tamper")])
        self.assertIn("arx-gate.service", out[0]["detail"])
        self.assertIn("arx-revive.timer", out[0]["detail"])

    def test_the_guard_puts_its_own_limits_back(self):
        from arx.modules import gate, service
        with mock.patch.object(gate, "keep_own_limits", lambda limits=None, oom=None, **k:
                               ["pids.max=1"] if (limits, oom) == (service.GUARD_LIMITS, service.GUARD_OOM_SCORE)
                               else []):
            out = selfprotect.keep_units(self.on, {})
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("crit", "self_tamper")])
        self.assertIn("pids.max=1", out[0]["detail"])


class TheInstalledUnits(_Env):
    def test_the_ones_that_are_there(self):
        from arx.modules import dnsearly, gate, service
        units = {n: os.path.join(self.d, n) for n in ("arx.service", "arx-gate.service", "arx-dnsearly.service",
                                                       "arx-revive.timer")}
        with mock.patch.object(service, "UNIT_PATH", units["arx.service"]), \
                mock.patch.object(gate, "UNIT_PATH", units["arx-gate.service"]), \
                mock.patch.object(dnsearly, "UNIT_PATH", units["arx-dnsearly.service"]), \
                mock.patch.object(selfprotect, "REVIVE_TIMER", units["arx-revive.timer"]):
            self.assertEqual(selfprotect._arx_unit_files(), [])
            for path in units.values():
                open(path, "w").close()
            self.assertEqual(selfprotect._arx_unit_files(), list(units))


class TheLimitsItsUnitDeclares(unittest.TestCase):
    def tree(self, files: dict, oom="0"):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cg = os.path.join(d, "cg", "arx.slice", "arx-gate.service")
        os.makedirs(cg)
        os.makedirs(os.path.join(d, "proc"))
        with open(os.path.join(d, "proc", "cgroup"), "w") as f:
            f.write("0::/arx.slice/arx-gate.service\n")
        with open(os.path.join(d, "proc", "oom_score_adj"), "w") as f:
            f.write(oom + "\n")
        for name, text in files.items():
            with open(os.path.join(cg, name), "w") as f:
                f.write(text + "\n")
        return os.path.join(d, "cg"), os.path.join(d, "proc"), cg

    def read(self, path):
        with open(path) as f:
            return f.read().strip()

    def test_what_is_below_is_written_again(self):
        from arx.modules import gate
        root, proc, cg = self.tree({"memory.high": "8388608", "memory.max": "max", "memory.swap.max": "0",
                                    "pids.max": "1"}, oom="500")
        got = gate.keep_own_limits(cgroup_root=root, proc=proc)
        self.assertEqual(sorted(got), ["memory.high=8388608", "memory.swap.max=0", "oom_score_adj=500", "pids.max=1"])
        self.assertEqual({n: self.read(os.path.join(cg, n)) for n in os.listdir(cg)},
                         {"memory.high": "max", "memory.max": "max", "memory.swap.max": "max",
                          "pids.max": str(gate.GATE_TASKS_MAX)})
        self.assertEqual(self.read(os.path.join(proc, "oom_score_adj")), str(gate.GATE_OOM_SCORE))
        self.assertEqual(gate.keep_own_limits(cgroup_root=root, proc=proc), [])

    def test_what_is_at_or_above_stays(self):
        from arx.modules import gate
        root, proc, cg = self.tree({"memory.max": str(1 << 30), "pids.max": "100", "memory.high": "max"},
                                   oom=str(gate.GATE_OOM_SCORE))
        self.assertEqual(gate.keep_own_limits(cgroup_root=root, proc=proc), [])
        self.assertEqual(self.read(os.path.join(cg, "memory.max")), str(1 << 30))

    def test_the_units_say_the_same(self):
        from arx.modules import gate, service, vitals
        g = gate.unit_text("/usr/bin/arx").splitlines()
        for line in (f"MemoryMax={gate.GATE_MEMORY_MAX_TEXT}", f"TasksMax={gate.GATE_TASKS_MAX}",
                     f"OOMScoreAdjust={gate.GATE_OOM_SCORE}", f"RestartPreventExitStatus={gate.GATE_TAKEN_EXIT}",
                     f"SuccessExitStatus={gate.GATE_TAKEN_EXIT}"):
            self.assertIn(line, g)
        # los escribe por su copia del árbol de cgroups: nada montado debajo de /sys/fs/cgroup en su espacio de montajes
        self.assertFalse([x for x in g if x.startswith("ReadWritePaths=") and "/sys/fs/cgroup" in x])
        self.assertIn("CAP_SYS_RESOURCE", [x for x in g if x.startswith("CapabilityBoundingSet=")][0])
        self.assertEqual(gate.GATE_MEMORY_MAX, vitals._size(gate.GATE_MEMORY_MAX_TEXT))
        self.assertFalse([x for x in g if x.startswith(("MemoryHigh=", "MemorySwapMax="))])
        u = service.unit_text("/usr/bin/arx").splitlines()
        self.assertIn(f"OOMScoreAdjust={service.GUARD_OOM_SCORE}", u)
        fac = vitals.factory_caps()
        self.assertEqual((fac["high"], fac["max"], fac["pids_max"], fac["swap_max"]),
                         (service.GUARD_LIMITS["memory.high"], service.GUARD_LIMITS["memory.max"],
                          service.GUARD_LIMITS["pids.max"], service.GUARD_LIMITS["memory.swap.max"]))

    def test_slowed_down_by_the_kernel_is_not_hung(self):
        from arx.modules import gate
        self.assertFalse(gate._stuck(gate.STALL_S - 0.1, None))
        self.assertTrue(gate._stuck(gate.STALL_S + 0.1, None))
        self.assertFalse(gate._stuck(gate.STALL_S + 1.0, 1.0))           # frenado hace 1 s por sus topes de memoria
        self.assertTrue(gate._stuck(gate.STALL_THROTTLED_S + 0.1, 1.0))
        self.assertTrue(gate._stuck(gate.STALL_S + 1.0, gate.STALL_THROTTLED_S + 1))   # de hace rato: como siempre
        self.assertLess(gate.STALL_THROTTLED_S, bpflsm.GATE_STALE_NS / 1e9)

    def test_the_kernels_count_of_memory_throttling(self):
        from arx.modules import gate
        root, proc, cg = self.tree({})
        self.assertIsNone(gate.throttle_mark(root, proc))
        with open(os.path.join(cg, "memory.events"), "w") as f:
            f.write("low 0\nhigh 7\nmax 2\noom 0\noom_kill 0\n")
        self.assertEqual(gate.throttle_mark(root, proc), 9)

    def test_its_own_thread_looks_often_and_stops_with_the_gate(self):
        import threading
        from arx.modules import gate
        calls, stop = [], threading.Event()
        with mock.patch.object(gate, "_keep_limits", lambda keeper, held=None: calls.append((keeper, held)) or []), \
                mock.patch.object(gate, "LIMITS_EVERY_S", 0.01):
            t = gate._limits_watch("k", stop)
            for _ in range(500):
                if len(calls) >= 3:
                    break
                time.sleep(0.01)
            stop.set()
            t.join(5)
        self.assertGreaterEqual(len(calls), 3)
        self.assertIsInstance(calls[0][1], gate.HeldSliceLimits)        # los ficheros de encima, abiertos de antemano
        self.assertFalse(t.is_alive())
        self.assertEqual(t.name, "arx-gate-limits")
        self.assertLessEqual(gate.LIMITS_EVERY_S, 1.0)

    def test_the_gate_does_it_with_protection_and_without_a_window_and_says_it(self):
        import threading
        from arx.modules import gate
        k = SimpleNamespace(cfg={"protect": {"enabled": True}}, unlocked_until=0.0, lock=threading.Lock(), events=[])
        with mock.patch.object(gate, "keep_own_limits", lambda *a, **k: ["pids.max=1"]), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            self.assertEqual(gate._keep_limits(k), ["pids.max=1"])
            self.assertEqual([e["action"] for e in k.events], ["self_limits_restored"])
            k.unlocked_until = time.time() + 60
            self.assertEqual(gate._keep_limits(k), [])
            k.unlocked_until, k.cfg = 0.0, {}
            self.assertEqual(gate._keep_limits(k), [])
        f = selfprotect.findings([{"at": 1_800_000_000.0, "action": "self_limits_restored", "what": ["pids.max=1"]}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("crit", "self_tamper")])
        self.assertIn("pids.max=1", f[0]["detail"])


class ASecondGate(_Env):
    """Un gate que encuentra otro de Arx vivo en el cgroup de su unidad y contestando en el socket no lo sustituye."""

    def listen(self):
        import threading
        d = tempfile.mkdtemp(prefix="g")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "gate.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(4)
        self.addCleanup(srv.close)
        self.asked = []

        def serve():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                with c, contextlib.suppress(OSError):
                    line = c.makefile().readline()
                    if line:
                        self.asked.append(json.loads(line))
                        c.sendall(b'{"ok": true}\n')
        threading.Thread(target=serve, daemon=True).start()
        return d, path

    def gate_behind(self, arx=True, cgroup="/arx.slice/arx-gate.service"):
        return [mock.patch.object(selfprotect, "_peer_pid", lambda c: 4242),
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True),
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: arx),
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cgroup),
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"),
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 100) if pid == 4242 else None),
                mock.patch.object(selfprotect, "registered_gate", lambda pid: pid == 4242)]

    def test_it_does_not_take_the_socket_of_a_gate_that_answers(self):
        d, path = self.listen()
        ps = self.gate_behind() + [mock.patch.object(selfprotect, "SOCK", path),
                                   mock.patch.object(selfprotect, "SOCK_DIR", d)]
        for p in ps:
            p.start()
        try:
            self.assertEqual(selfprotect.other_gate(path), 4242)
            k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
            self.assertFalse(k.serve())
            self.assertEqual(k.taken_by, 4242)
            k.abandon()
            self.assertEqual(selfprotect.other_gate(path), 4242)     # el socket sigue siendo del primero
        finally:
            for p in reversed(ps):
                p.stop()
        self.assertEqual([a.get("from_gate") for a in self.asked], [True, True, True])

    def test_the_previous_gate_is_asked_while_the_next_one_waits(self):
        d, path = self.listen()
        kept = {"pid": 4242}
        ps = self.gate_behind() + [mock.patch.object(selfprotect, "SOCK", path),
                                   mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 5555),
                                   mock.patch.object(selfprotect, "registered_gate", lambda pid: pid == kept["pid"])]
        for p in ps:
            p.start()
        try:
            self.assertEqual(selfprotect.ask_gate({"op": "status"}, path=path), {"ok": True})
            kept["pid"] = 1                       # quien contesta no está registrado en el núcleo: no es el gate
            self.assertIsNone(selfprotect.ask_gate({"op": "status"}, path=path))
        finally:
            for p in reversed(ps):
                p.stop()
        self.assertEqual(len(self.asked), 1)

    def test_the_gate_of_a_unit_that_systemd_gave_for_stopped_still_answers(self):
        d, path = self.listen()
        now = {"cgroup": "/arx.slice/arx-gate.service", "unit": "", "pid": 4242}
        ps = self.gate_behind() + [
            mock.patch.object(selfprotect, "SOCK", path),
            mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None),
            mock.patch.object(selfprotect, "capless_main_pid", lambda unit: None, create=True),
            mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: now["cgroup"]),
            mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: now["unit"]),
            mock.patch.object(selfprotect, "registered_gate", lambda pid: pid == now["pid"])]
        for p in ps:
            p.start()
        try:
            self.assertEqual(selfprotect.ask_gate({"op": "status"}, path=path), {"ok": True})
            for wrong in ({"pid": 1}, {"cgroup": "/system.slice/otro.service"}, {"unit": "/arx.slice/otra"},
                          {"unit": None, "cgroup": "/system.slice/otro.service"}):
                was = dict(now)
                now.update(wrong)
                self.assertIsNone(selfprotect.ask_gate({"op": "status"}, path=path), wrong)
                now.update(was)
        finally:
            for p in reversed(ps):
                p.stop()
        self.assertEqual(len(self.asked), 1)

    def test_anything_else_behind_the_socket_is_not_a_gate(self):
        d, path = self.listen()
        for patches in (self.gate_behind(arx=False), self.gate_behind(cgroup="/system.slice/otro.service")):
            for p in patches:
                p.start()
            try:
                self.assertIsNone(selfprotect.other_gate(path))
            finally:
                for p in reversed(patches):
                    p.stop()
        self.assertIsNone(selfprotect.other_gate(os.path.join(d, "nadie.sock")))
        stale = os.path.join(d, "viejo.sock")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(stale)
        s.close()                                                     # el fichero queda, nadie escucha
        self.assertIsNone(selfprotect.other_gate(stale))

    def test_the_gate_that_has_it_says_so(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        with mock.patch.object(selfprotect, "_second_gate", lambda pid: pid == 4242):
            TheGuardTellsTheGate.handle(self, k, {"op": "status", "from_gate": True}, 4242)
            TheGuardTellsTheGate.handle(self, k, {"op": "status", "from_gate": True}, 777)
            TheGuardTellsTheGate.handle(self, k, {"op": "status"}, 4242)
        self.assertEqual([(e["action"], e["pid"]) for e in k.events if e["action"] == "self_gate_second"],
                         [("self_gate_second", 4242)])
        f = selfprotect.findings([{"at": 1_800_000_000.0, "action": "self_gate_second", "pid": 4242}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])

    def test_run_service_waits_for_the_other_before_opening_anything(self):
        from arx.modules import gate
        out = []
        with mock.patch.object(gate.sys, "platform", "linux"), \
                mock.patch.object(selfprotect, "other_gate", lambda *a, **k: 4242), \
                mock.patch.object(selfprotect, "standby", lambda pid, what, notify: out.append(("standby", pid, what))), \
                mock.patch.object(selfprotect, "gate_places", lambda: out.append("places"), create=True), \
                mock.patch.object(gate.Gate, "open", lambda g: out.append("open")), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            self.assertEqual(gate.run_service({}), gate.GATE_TAKEN_EXIT)   # (standby no vuelve: exec)
        self.assertEqual(out[0], ("standby", 4242, "gate"))
        self.assertNotIn("open", out)
        self.assertNotIn("places", out)


class TheReviveTimer(unittest.TestCase):
    def test_it_starts_again_the_guard_and_the_gate_after_a_failure(self):
        from arx.modules import service
        text = service.revive_unit_text().splitlines()
        cond = [x for x in text if x.startswith("ExecCondition=")]
        self.assertEqual(len(cond), 1)
        self.assertTrue(cond[0].endswith(" service revive-due"))       # en fallo, o la ventana de la parada cerrada
        starts = [x.split("=", 1)[1] for x in text if x.startswith("ExecStart=")]
        self.assertEqual([x.lstrip("-").split()[1:] for x in (starts[0], starts[1], starts[3])],
                         [["reset-failed", "arx-gate.service"], ["reset-failed", "arx.service"],
                          ["start", "arx.service"]])
        self.assertEqual([x.startswith("-") for x in starts], [True, False, True, False, True])
        self.assertTrue(starts[4].endswith(" service revive-dns"), "y el vigía del DNS, si está habilitado y parado")

    def test_the_gate_is_always_started(self):
        """Uno que negó su parada sigue en su cgroup: el segundo sale solo, con éxito (SuccessExitStatus=76)."""
        from arx.modules import gate, service
        starts = [x for x in service.revive_unit_text().splitlines() if x.startswith("ExecStart=")]
        self.assertEqual(starts[2].split("=", 1)[1].lstrip("-").split()[1:], ["start", "arx-gate.service"])
        self.assertIn(f"SuccessExitStatus={gate.GATE_TAKEN_EXIT}", gate.unit_text("/usr/bin/arx"))


class TheSameVersionAgain(_Env):
    """Instalar otra vez la versión que ya está pide lo mismo que volver a una anterior: el permiso de una cuenta."""

    def test_the_guard_asks_for_the_permit(self):
        from arx import __version__
        from arx.modules import upgrade_permit as up
        calls = []
        pol = selfprotect.StopPolicy.__new__(selfprotect.StopPolicy)
        pol.ask = lambda req, **kw: {}
        with mock.patch.object(up, "transaction_packages", lambda strict=True: [("/tmp/arx_same.deb", __version__)]), \
                mock.patch.object(up, "check", lambda what, *a, **k: calls.append(what) or (False, "no")), \
                mock.patch.object(up, "snap_of", lambda p: None):
            self.assertEqual(pol._package_without_permit(), "no")
        self.assertEqual(calls, ["downgrade"])

    def test_the_codes_secrets_stay_with_the_gate(self):
        """Solo por la versión de destino: también cuando la que corre se llama como una anterior."""
        with mock.patch("arx.__version__", "0.1.1.1"):
            self.assertTrue(selfprotect.totp_back_for("0.1.0"))
            self.assertTrue(selfprotect.totp_back_for("0.1.1.1"))
            self.assertFalse(selfprotect.totp_back_for("0.1.2"))
            self.assertFalse(selfprotect.totp_back_for("0.1.3"))
            self.assertFalse(selfprotect.totp_back_for(None))
            self.assertFalse(selfprotect.totp_back_for("rara"))

    def test_the_package_check_treats_it_like_going_back(self):
        from arx import __version__, accounts
        from arx.modules import upgrade_permit as up
        with mock.patch.object(accounts, "governed", lambda: True), \
                mock.patch.object(accounts, "gate_silent", lambda: False), \
                mock.patch.object(up, "permitted", lambda *a, **k: None), \
                mock.patch.object(up, "genuine", lambda *a, **k: self.fail("no es una versión mayor")), \
                mock.patch.object(up, "_record", lambda *a, **k: None), \
                mock.patch.object(up, "_say", lambda *a, **k: None):
            ok, why = up.check("upgrade", __version__)
        self.assertFalse(ok)
        self.assertIn("otra vez", why)
        self.assertIn(f"--to {__version__}", why)



class ThePackageScripts(unittest.TestCase):
    """Los scripts del .deb, ejecutados con un systemctl falso y las rutas en un temporal."""

    SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE/calls"
case "$*" in
  "show -p ActiveState --value arx-gate.service") cat "$FAKE/gate" 2>/dev/null; exit 0 ;;
  "show -p ControlGroup --value "*) exit 0 ;;
  "show -p ActiveState -p MainPID -p ControlGroup arx-gate.service") echo "ActiveState=$(cat "$FAKE/gate")"; echo MainPID=0
    echo ControlGroup=; exit 0 ;;
  "stop arx-gate.service") echo inactive > "$FAKE/gate"; exit 0 ;;
  *arx-gate*) exit 0 ;;
  "show -p ActiveState -p MainPID -p ControlGroup arx.service") echo "ActiveState=$(cat "$FAKE/state")"; echo MainPID=0
    echo ControlGroup=; exit 0 ;;
esac
case "$1" in
  show) cat "$FAKE/state" ;;
  stop) echo inactive > "$FAKE/state" ;;
  start) echo active > "$FAKE/state" ;;
esac
exit 0
"""

    def setUp(self):
        with open(os.path.join(ROOT, "packaging", "build-deb.sh"), encoding="utf-8") as fh:
            self.build = fh.read()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.fake, self.bin = os.path.join(self.d, "fake"), os.path.join(self.d, "bin")
        for sub in ("fake", "bin", "run/systemd/system", "etc/systemd/system/arx-gate.service.d"):
            os.makedirs(os.path.join(self.d, sub))
        open(os.path.join(self.d, "etc/systemd/system/arx.service"), "w").close()
        self.gd = os.path.join(self.d, "etc/systemd/system/arx-gate.service.d/50-arx-protect.conf")
        open(self.gd, "w").close()
        for name, text in (("systemctl", self.SYSTEMCTL), ("arx", '#!/bin/sh\nexit 0\n')):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)

    def put(self, name, value):
        with open(os.path.join(self.fake, name), "w") as f:
            f.write(value + "\n")

    def preinst(self, guard, gate):
        import subprocess
        self.put("state", guard)
        self.put("gate", gate)
        text = self.build.split('cat > "$PKG/DEBIAN/preinst" <<\'EOF\'\n', 1)[1].split("\nEOF", 1)[0]
        from _pkg_scripts import inline
        text = inline(text)   # como build-deb.sh
        for prefix in ("/run/", "/etc/", "/var/lib/", "/sys/fs/cgroup/"):
            text = text.replace(prefix, self.d + prefix)
        path = os.path.join(self.d, "preinst")
        with open(path, "w") as f:
            f.write(text + "\n")
        calls = os.path.join(self.fake, "calls")
        if os.path.exists(calls):
            os.unlink(calls)
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "FAKE": self.fake}
        r = subprocess.run(["/bin/sh", path, "upgrade", "0.1.2~rc1"], env=env, capture_output=True, text=True)
        try:
            with open(calls) as f:
                return r, f.read().splitlines()
        except FileNotFoundError:
            return r, []

    def test_a_protected_gate_without_the_guard_leaving_waits_for_the_window(self):
        r, calls = self.preinst("inactive", "active")
        self.assertEqual(r.returncode, 1)
        self.assertIn("open the window first:  sudo arx protect unlock", r.stderr)
        self.assertTrue(os.path.exists(self.gd))
        self.assertNotIn("stop arx-gate.service", calls)

    def test_with_the_guard_leaving_for_the_package_the_gate_goes_after_it(self):
        r, calls = self.preinst("active", "active")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.gd))                 # el drop-in no se quita nunca
        self.assertLess(calls.index("stop arx.service"), calls.index("stop arx-gate.service"))

    def test_a_gate_that_is_not_running_does_not_hold_it(self):
        r, calls = self.preinst("inactive", "inactive")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.gd))

    def test_needrestart_leaves_arxs_units_alone(self):
        import subprocess
        perl = shutil.which("perl")
        if not perl:
            self.skipTest("sin perl (needrestart lee su configuración con perl)")
        start = self.build.index('mkdir -p "$PKG/etc/needrestart/conf.d"')
        end = self.build.index("\n", self.build.index('chmod 0644 "$PKG/etc/needrestart/conf.d/50-arx.conf"'))
        r = subprocess.run(["/bin/sh", "-c", self.build[start:end]], env={"PKG": self.d, "PATH": "/usr/bin:/bin"},
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        conf = os.path.join(self.d, "etc/needrestart/conf.d/50-arx.conf")
        units = ("arx.service", "arx-gate.service", "arx-dnsearly.service", "nginx.service", "arx-gate.service.old")
        # como needrestart: cada clave de override_rc es una expresión que se compara con el nombre de la unidad
        prog = ('our %nrconf; my $f = shift; do $f; die $@ if $@; for my $u (@ARGV) { my $v = "-"; '
                'for my $re (keys %{$nrconf{override_rc}}) { $v = $nrconf{override_rc}{$re} if $u =~ /$re/ } '
                'print "$u=$v\\n" }')
        r = subprocess.run([perl, "-e", prog, conf, *units], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["arx.service=0", "arx-gate.service=0", "arx-dnsearly.service=0",
                                                 "nginx.service=-", "arx-gate.service.old=-"])



class TheSlicesAbove(_Env):
    """S1: las unidades de Arx en su propio slice de primer nivel (arx.slice): sin topes, y el frenado desde él cuenta."""

    def cg(self):
        root = os.path.join(self.d, "cg")
        sl = os.path.join(root, "arx.slice")
        unit = os.path.join(sl, "arx-gate.service")
        os.makedirs(unit)
        for d in (root, sl, unit):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        os.makedirs(os.path.join(self.d, "proc"))
        with open(os.path.join(self.d, "proc", "cgroup"), "w") as f:
            f.write("0::/arx.slice/arx-gate.service\n")
        from arx import cgroupfs
        r = cgroupfs.Root(root, magic=None)          # la raíz abierta del árbol, cuando la prueba lo hace el de verdad
        self.addCleanup(r.close)
        p = mock.patch.object(selfprotect, "_cg_root", lambda: r)
        p.start()
        self.addCleanup(p.stop)
        return root, sl, unit

    def events(self, d, high, mx=0):
        with open(os.path.join(d, "memory.events"), "w") as f:
            f.write(f"low 0\nhigh {high}\nmax {mx}\noom 0\noom_kill 0\n")

    def test_the_units_hang_from_arxs_own_slice(self):
        from arx.modules import dnsearly, gate, service
        self.assertEqual(selfprotect.CGROUP, "/sys/fs/cgroup/arx.slice")
        for text in (service.unit_text("/usr/bin/arx"), gate.unit_text("/usr/bin/arx"),
                     dnsearly.unit_text("/usr/bin/arx")):
            self.assertIn("\nSlice=arx.slice\n", text)
        sl = service.slice_text()
        self.assertIn("RefuseManualStop=yes", sl)
        for prop in ("MemoryMax", "MemoryHigh", "TasksMax", "CPUQuota", "MemorySwapMax"):
            self.assertNotIn(f"\n{prop}=", sl)                       # sin topes: los de cada unidad bastan
        self.assertIn(service.SLICE_PATH, service._units())
        self.assertIn(service.SLICE_PATH + ".d", service.DROPIN_DIRS)

    def test_throttling_from_above_counts(self):
        from arx.modules import gate
        root, sl, unit = self.cg()
        self.events(unit, 0)
        self.events(sl, 0)
        before = gate.throttle_mark(root, os.path.join(self.d, "proc"))
        self.events(sl, 40, 3)
        self.assertEqual(gate.throttle_mark(root, os.path.join(self.d, "proc")), before + 43)

    def test_a_limit_on_arxs_slice_is_taken_off(self):
        root, sl, unit = self.cg()
        for name, v in (("memory.high", "8388608"), ("memory.max", "max"), ("memory.swap.max", "0"),
                        ("pids.max", "100000")):
            with open(os.path.join(sl, name), "w") as f:
                f.write(v + "\n")
        with mock.patch.object(selfprotect, "CGROUP_ROOT", root):
            restored = selfprotect.keep_slices(sl)
        self.assertEqual(sorted(restored), ["arx.slice/memory.high=8388608", "arx.slice/memory.swap.max=0",
                                            "arx.slice/pids.max=100000"])
        for name in ("memory.high", "memory.max", "memory.swap.max", "pids.max"):
            with open(os.path.join(sl, name)) as f:
                self.assertEqual(f.read().strip(), "max", name)
        with mock.patch.object(selfprotect, "CGROUP_ROOT", root):
            self.assertEqual(selfprotect.keep_slices(sl), [])

    def test_the_gate_keeps_the_files_open_and_takes_them_off(self):
        from arx.modules import gate
        root, sl, unit = self.cg()
        for name, v in (("memory.high", "8388608"), ("memory.max", "max"), ("pids.max", "10")):
            with open(os.path.join(sl, name), "w") as f:
                f.write(v + "\n")
        with mock.patch.object(selfprotect, "CGROUP_ROOT", root):
            held = gate.HeldSliceLimits(sl)
        self.addCleanup(held.close)
        self.assertEqual(sorted(n for _s, n in held.fds), ["memory.high", "memory.max", "pids.max"])
        wrote = []
        real = os.pwrite

        def pwrite(fd, data, off):   # un fichero de cgroup se escribe entero: aquí, como si lo fuera
            wrote.append(data)
            os.ftruncate(fd, 0)
            return real(fd, data, off)
        with mock.patch.object(gate.os, "pwrite", pwrite):
            self.assertEqual(sorted(held.keep()), ["arx.slice/memory.high=8388608", "arx.slice/pids.max=10"])
            self.assertEqual(wrote, [b"max", b"max"])
            with open(os.path.join(sl, "memory.high")) as f:
                self.assertEqual(f.read().strip(), "max")
            self.assertEqual(held.keep(), [])
        held.close()
        self.assertEqual(held.keep(), [])

    def test_it_writes_first_and_does_the_expensive_part_after(self):
        import threading
        from arx.modules import gate
        order = []
        held = gate.HeldSliceLimits("/nonexistent")
        held.in_unit = True
        held.keep = lambda: order.append(("keep",)) or ["arx.slice/memory.high=8388608"]
        held.refresh = lambda: order.append(("refresh",))
        k = SimpleNamespace(cfg={"protect": {"enabled": True}}, unlocked_until=0.0, lock=threading.Lock(), events=[],
                            auth={})
        with mock.patch.object(gate, "keep_own_limits", lambda *a, **kw: order.append(("own",)) or []), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.fail("no abre nada en la vuelta")):
            gate._keep_limits(k, held)
        self.assertEqual([x[0] for x in order], ["keep", "refresh", "own"])
        self.assertEqual([e["action"] for e in k.events], ["self_slice_limits_restored"])

    def test_what_kubelet_writes_in_system_slice_does_not_reach_arx(self):
        root, sl, unit = self.cg()
        with open(os.path.join(sl, "memory.max"), "w") as f:
            f.write("8388608\n")
        with mock.patch.object(selfprotect.vitals, "slice_writer", lambda *a, **k: "kubelet"), \
                mock.patch.object(selfprotect, "CGROUP_ROOT", root):
            self.assertEqual(selfprotect.keep_slices(sl), ["arx.slice/memory.max=8388608"])


class TheLimitsAnAccountAccepts(_Env):
    """arx protect limits: una cuenta con «configure» acepta otros topes para una unidad de Arx."""

    def test_what_is_accepted_and_how_it_is_written(self):
        self.assertIsNone(selfprotect.limits_why({"MemoryMax": "256M", "TasksMax": "infinity"}))
        for bad in ({"MemoryMax": "8M"}, {"TasksMax": "4"}, {"CPUQuota": "10%"}, {"MemoryMax": "lots"},
                    {"TasksMax": "64K"}):
            self.assertTrue(selfprotect.limits_why(bad), bad)
        a = selfprotect.limits_action("arx-gate.service", {"TasksMax": "128", "MemoryMax": "256M"})
        b = selfprotect.limits_action("arx-gate.service", {"TasksMax": "128", "MemoryMax": "257M"})
        from arx import accounts
        self.assertNotEqual(accounts._slug(a), accounts._slug(b))       # la huella va dentro de lo que se firma
        self.assertTrue(accounts._slug(a).startswith(selfprotect.USES["limits"]))
        self.assertEqual(selfprotect.declared_limits({"memory.max": 1, "pids.max": 64}, {"MemoryMax": "256M"}),
                         {"memory.max": 256 << 20, "pids.max": 64})

    def keeper(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.accts = {"accounts": {"ana": {"status": "active"}}}
        return k

    def grant(self, k, action, perm="configure", full=True):
        from arx import accounts
        k.grants["t"] = {"account": "ana", "perm": perm, "op": accounts._slug(action), "full": full, "pid": CLI,
                         "exp": time.time() + 60, "spent": False}

    def test_the_gate_keeps_them_and_opens_a_short_window(self):
        k = self.keeper()
        props = {"MemoryMax": "768M"}
        self.grant(k, selfprotect.limits_action("arx-gate.service", props))
        with mock.patch.object(k, "_persist_auth", lambda now=False: True):
            r = k._unit_limits({"unit": "arx-gate.service", "set": props, "grant": "t"}, CLI)
        self.assertTrue(r.get("ok"))
        self.assertEqual(k.auth["unit_limits"], {"arx-gate.service": props})
        self.assertGreater(k.unlocked_until, time.time())
        self.assertLessEqual(k.unlocked_until, time.time() + selfprotect.LIMITS_WINDOW_S)

    def test_a_grant_for_other_limits_or_other_permission_does_not_count(self):
        k = self.keeper()
        self.grant(k, selfprotect.limits_action("arx-gate.service", {"MemoryMax": "1G"}))
        r = k._unit_limits({"unit": "arx-gate.service", "set": {"MemoryMax": "768M"}, "grant": "t"}, CLI)
        self.assertEqual(r, {"ok": False, "why": "grant"})
        self.grant(k, selfprotect.limits_action("arx.service", {"MemoryMax": "768M"}), perm="maintain")
        r = k._unit_limits({"unit": "arx.service", "set": {"MemoryMax": "768M"}, "grant": "t"}, CLI)
        self.assertEqual(r, {"ok": False, "why": "grant"})
        r = k._unit_limits({"unit": "sshd.service", "set": {"MemoryMax": "768M"}, "grant": "t"}, CLI)
        self.assertEqual(r, {"ok": False, "why": "limits"})
        self.assertFalse(k.auth.get("unit_limits"))

    def test_its_drop_in_is_arxs_only_with_that_content(self):
        accepted = {"arx-gate.service": {"MemoryMax": "256M"}}
        path = os.path.join(self.d, "60-arx-limits.conf")
        with open(path, "w") as f:
            f.write(selfprotect.limits_text(accepted["arx-gate.service"]))
        self.assertTrue(selfprotect.own_limits_dropin("arx-gate.service", accepted, path))
        with open(path, "a") as f:
            f.write("MemoryHigh=8M\n")
        self.assertFalse(selfprotect.own_limits_dropin("arx-gate.service", accepted, path))
        self.assertFalse(selfprotect.own_limits_dropin("arx.service", accepted, path))
        shown = {"DropInPaths": selfprotect.dropin_limits("arx-gate.service")}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: shown), \
                mock.patch.object(selfprotect, "own_limits_dropin", lambda unit, acc, path=None: bool(acc)):
            self.assertEqual(selfprotect.unit_foreign("arx-gate.service", accepted)[0], [])
            self.assertEqual(selfprotect.unit_foreign("arx-gate.service", {})[0],
                             [selfprotect.dropin_limits("arx-gate.service")])

    def test_the_gate_keeps_the_accepted_ones(self):
        import threading
        from arx.modules import gate
        got = []
        k = SimpleNamespace(cfg={"protect": {"enabled": True}}, unlocked_until=0.0, lock=threading.Lock(), events=[],
                            auth={"unit_limits": {"arx-gate.service": {"MemoryMax": "1G"}}})
        with mock.patch.object(gate, "keep_own_limits", lambda limits=None, *a, **kw: got.append(limits) or []), \
                mock.patch.dict(gate._limit_files, {"files": object()}), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **kw: ["arx.slice/memory.high=8388608"]), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            gate._keep_limits(k)
        self.assertEqual(got[0]["memory.max"], 1 << 30)
        self.assertEqual(got[0]["pids.max"], gate.GATE_TASKS_MAX)
        # y los topes puestos al slice de Arx, quitados y dichos en crítico
        self.assertEqual([e["action"] for e in k.events], ["self_slice_limits_restored"])
        f = selfprotect.findings(k.events)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("crit", "self_tamper")])

    def test_it_waits_until_systemd_wrote_them(self):
        self.assertTrue(selfprotect._same_limit("max", None))
        self.assertTrue(selfprotect._same_limit(str((768 << 20) - 4096), 768 << 20))   # en páginas
        self.assertFalse(selfprotect._same_limit(str(512 << 20), 768 << 20))
        self.assertEqual(selfprotect.unit_caps("[Service]\nMemoryMax=512M\nTasksMax=64\n")["memory.max"], 512 << 20)
        unit = os.path.join(self.d, "cg", "arx-gate.service")
        os.makedirs(unit)
        with open(os.path.join(unit, "memory.max"), "w") as f:
            f.write(str(512 << 20))
        want = {"memory.max": 768 << 20, "memory.high": None, "pids.max": 64}
        with mock.patch.object(selfprotect, "CGROUP", os.path.dirname(unit)), \
                mock.patch.object(selfprotect, "expected_limits", lambda u, p: want):
            self.assertFalse(selfprotect._wait_limits("arx-gate.service", {}, timeout=0.3))
            with open(os.path.join(unit, "memory.max"), "w") as f:
                f.write(str(768 << 20))
            self.assertTrue(selfprotect._wait_limits("arx-gate.service", {}, timeout=0.3))

    def test_the_command_says_what_is_wrong_before_asking(self):
        from types import SimpleNamespace as NS
        from arx import accounts
        out = []
        with mock.patch.object(selfprotect, "ask_relaying", lambda req, **k: {}), \
                mock.patch.object(accounts, "authorize_creds", lambda *a, **k: self.fail("no debe pedir la cuenta")), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            self.assertEqual(selfprotect.limits_cmd(NS(unit="arx-gate", limits=["MemoryMax=8M"], default=False)), 1)
            self.assertEqual(selfprotect.limits_cmd(NS(unit="arx-gate", limits=["MemoryMax"], default=False)), 1)
            self.assertEqual(selfprotect.limits_cmd(NS(unit="arx-gate", limits=[], default=False)), 1)
        self.assertEqual(len(out), 3)


class TheGuardWaitsForTheGate(_Env):
    """Sin respuesta de un gate vivo no se sabe si hay una ventana abierta: el guardián espera, como mucho
    GATE_QUIET_SWEEPS barridos. Un gate que no corre no tiene ventana: sigue como sin ella, y lo dice."""

    on = {"protect": {"enabled": True}}

    def setUp(self):
        super().setUp()
        selfprotect._gate_quiet["n"] = 0
        self.addCleanup(selfprotect._gate_quiet.__setitem__, "n", 0)

    def test_an_alive_gate_that_does_not_answer_is_waited_for(self):
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: 4242), \
                mock.patch.object(selfprotect, "write_dropin", lambda: self.fail("no se escribe")), \
                mock.patch.object(selfprotect, "foreign_dropins", lambda *a, **k: self.fail("no se mira")), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: False):
            self.assertTrue(selfprotect._window_unknown(None))
            self.assertEqual(selfprotect.keep_units(self.on, None, wait=True), [])
            self.assertEqual(selfprotect._keep_dropin(self.on, None, wait=True), [])
        selfprotect._gate_quiet["n"] = 0
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: 4242):
            self.assertTrue(selfprotect._window_unknown(None))
            self.assertFalse(selfprotect._window_unknown(None))        # dos barridos callado: ya no se espera
            self.assertFalse(selfprotect._window_unknown({"ok": True}))
            self.assertEqual(selfprotect._gate_quiet["n"], 0)

    def test_with_no_gate_it_goes_on_and_says_it(self):
        from arx.modules import gate
        removed = []
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit: None), \
                mock.patch.object(selfprotect, "_identity_units", lambda: ("arx-gate.service",)), \
                mock.patch.object(selfprotect, "foreign_dropins",
                                  lambda unit, acc, proxy=None: ["/x/50-MemoryHigh.conf"] if unit == "arx-gate.service" else []), \
                mock.patch.object(selfprotect.os, "unlink", lambda p: removed.append(p)), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_keep_unit_files", lambda: ([], [])), \
                mock.patch.object(gate, "keep_own_limits", lambda *a, **k: ["pids.max=1"]):
            self.assertFalse(selfprotect._window_unknown(None))
            out = selfprotect.keep_units(self.on, None, wait=False)
        self.assertEqual(removed, ["/x/50-MemoryHigh.conf"])
        self.assertEqual(len(out), 2)                                   # sus topes y los drop-ins, repuestos
        self.assertTrue(all("sin respuesta del gate" in f["detail"] for f in out))

    def test_the_set_property_folders_are_looked_at(self):
        self.assertIn("/etc/systemd/system.control", selfprotect.UNIT_DROPIN_ROOTS)
        self.assertIn("/run/systemd/system.control", selfprotect.UNIT_DROPIN_ROOTS)
        self.assertIn("/etc/systemd/system.control/arx.slice.d", selfprotect._dropin_dirs("arx.slice"))


class TheGateIsWhoIsRegistered(_Env):
    """«Otro gate vivo» es uno registrado como gate en un conjunto fijado: los argumentos y el cgroup no bastan."""

    def test_arguments_and_cgroup_are_not_enough(self):
        d = tempfile.mkdtemp(prefix="g")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "gate.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(4)
        self.addCleanup(srv.close)
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 4242), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 100)), \
                mock.patch.object(selfprotect, "registered_gate", lambda pid: False):
            self.assertIsNone(selfprotect.other_gate(path, timeout=0.2))

    def test_registered_means_in_who_of_a_set(self):
        from arx.modules import bpflsm

        def elem(cmd, fd, key, val):
            if key == bpflsm.who_key(4242, bpflsm.ROLE_GATE, 100):
                return b"\x01\0\0\0"
            raise OSError(2, "no")
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 100)), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/s/arx-sec-1"]), \
                mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: os.open(os.devnull, os.O_RDONLY)), \
                mock.patch.object(bpflsm, "_elem", elem):
            self.assertTrue(selfprotect.registered_gate(4242))
            self.assertFalse(selfprotect.registered_gate(5555))
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: []):
            self.assertFalse(selfprotect.registered_gate(4242))     # sin conjunto: ninguno queda vivo al arrancar


class TheGateOfBefore(_Env):
    """Con la autoprotección apagada, el gate que negó una parada deja su sitio al siguiente, que es ya el de la unidad."""

    def setUp(self):
        super().setUp()
        self.k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        self.k.give_way = mock.Mock()
        self.k._start_units = mock.Mock(return_value=True)
        self.sh = {"MainPID": str(os.getpid()), "ActiveState": "active"}
        self.cg, self.t = "/arx.slice/arx-gate.service", 1000.0
        for name, value in {"_systemd_show": lambda u, props: dict(self.sh), "_proc_cgroup": lambda pid: self.cg,
                            "_unit_cgroup": lambda u, *a: f"/arx.slice/{u}", "refresh_soon": lambda *a: None,
                            "_stat": lambda pid: (1, 77)}.items():
            p = mock.patch.object(selfprotect, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(selfprotect.time, "monotonic", lambda: self.t)
        p.start()
        self.addCleanup(p.stop)

    def test_the_one_of_its_unit_stays(self):
        self.assertIsNone(self.k._pass_on())
        self.sh = {}                                    # systemd no contesta: no se sabe, no se va
        self.assertIsNone(self.k._pass_on())
        self.sh, self.cg = {"MainPID": "5555", "ActiveState": "active"}, "/user.slice/x"      # lanzado a mano
        self.assertIsNone(self.k._pass_on())
        self.sh, self.cg, self.k.give_way = {"MainPID": "5555", "ActiveState": "active"}, "/arx.slice/arx-gate.service", None
        self.assertIsNone(self.k._pass_on())

    def test_it_leaves_only_with_the_next_one_waiting(self):
        self.sh = {"MainPID": "5555", "ActiveState": "activating"}
        self.assertEqual(self.k._pass_on(), "wait")
        self.k.next_gate = (5555, 76)                   # otro proceso que tuvo ese número
        self.assertEqual(self.k._pass_on(), "wait")
        self.k.next_gate = (5555, 77)
        self.assertEqual(self.k._pass_on(), "leave")
        self.k._start_units.assert_not_called()

    def test_a_stopped_unit_is_started_once_and_the_wait_has_an_end(self):
        self.sh = {"MainPID": "0", "ActiveState": "failed"}
        self.assertEqual([self.k._pass_on(), self.k._pass_on()], ["wait", "wait"])
        self.k._start_units.assert_called_once_with(["arx-gate.service"], "replace")
        self.t += selfprotect.PASS_ON_S + 1
        self.assertIsNone(self.k._pass_on())

    def test_the_set_stays_until_it_leaves(self):
        way = ["wait", "leave", None]
        did = []
        self.k.give_way = lambda why: did.append("way")
        with mock.patch.object(self.k, "_pass_on", lambda: way.pop(0)), \
                mock.patch.object(self.k, "leave_secrets", lambda why: did.append("set")), \
                mock.patch.object(selfprotect, "settings", lambda *a, **k: {"enabled": False}):
            self.k.sync({"protect": {"enabled": False}})
            self.assertEqual(did, [])
            self.k.sync({"protect": {"enabled": False}})
            self.assertEqual(did, ["set", "way"])
            self.k.sync({"protect": {"enabled": False}})
            self.assertEqual(did, ["set", "way", "set"])

    def test_protect_off_waits_for_the_gate_of_the_unit(self):
        d = tempfile.mkdtemp(prefix="g")
        self.addCleanup(shutil.rmtree, d, True)
        here = os.path.join(d, "x")
        Path(here).touch()
        there = [False, False, True]
        slept = []
        with mock.patch.object(gate, "UNIT_PATH", here), mock.patch.object(selfprotect, "SOCK", here), \
                mock.patch.object(selfprotect, "_gate_in_place", lambda: there.pop(0)):
            self.assertTrue(selfprotect._wait_gate_in_place(sleep=slept.append))
            self.assertEqual(len(slept), 2)
            there[:] = [False] * 9
            self.assertFalse(selfprotect._wait_gate_in_place(2.0, sleep=lambda s: setattr(self, "t", self.t + 1)))
        with mock.patch.object(gate, "UNIT_PATH", here + "no"):
            self.assertTrue(selfprotect._wait_gate_in_place())


class AGateThatDoesNotAnswer(_Env):
    def test_alive_in_its_cgroup_it_keeps_its_socket(self):
        d = tempfile.mkdtemp(prefix="g")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "gate.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(4)                                     # escucha, pero no contesta
        self.addCleanup(srv.close)
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 4242), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 100)), \
                mock.patch.object(selfprotect, "registered_gate", lambda pid: True):
            self.assertEqual(selfprotect.other_gate(path, timeout=0.2), 4242)
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: 4242), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_looks_like_arx", lambda pid, unit: True), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
                mock.patch.object(selfprotect, "_stat", lambda pid: None):
            self.assertIsNone(selfprotect.other_gate(path, timeout=0.2))   # ya no existe


class TheLoopSaysItIsAlive(_Env):
    def test_each_ping_also_goes_to_the_kernel(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import test_0112_tmpleak as tl
        from arx.modules import gate
        beats = []

        class K:
            extra_fds = None

            def __init__(self, *a, **k):
                pass

            def serve(self, *a, **k):
                return None

            start_follow = sync = close = loose = check_runs = serve

            def poll(self, *a, **k):
                return []

            def accept_ok(self):
                return True

            def alive(self):
                beats.append(1)

        def loop_once(g):
            g.stop.set()
        r = tl._serve(loop_once, patches=[mock.patch.object(selfprotect, "Keeper", K),
                                          mock.patch.object(gate, "WATCHDOG_PING_S", 0),
                                          mock.patch.dict(gate._vigil, {"thread": mock.Mock(is_alive=lambda: True)}),
                                          mock.patch.object(gate, "_stop_policy", lambda g, keeper: None),
                                          mock.patch.object(gate, "_limits_watch", lambda keeper, stop: None)])
        self.assertIsNone(r["err"])
        self.assertIn("WATCHDOG=1", r["calls"])
        self.assertTrue(beats)



class TheStopSaysWhatItTook(_Env):
    """La parada del gate dice al diario lo que tardó cada tramo (o, si sale por el tope, hasta dónde llegó)."""

    def test_the_clock(self):
        from arx.modules import gate
        ticks = iter([0.0, 0.0, 0.5, 0.5, 2.0])
        c = gate.StopClock(now=lambda: next(ticks))
        with c.part("backend"):
            self.assertEqual(c.current, "backend")
        with c.part("cover"):
            pass
        self.assertIsNone(c.current)
        self.assertEqual(c.text(), "backend 0.50 s, cover 1.50 s")

    def test_the_keeper_times_each_thing_it_closes(self):
        from arx.modules import gate
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        closed = []
        for attr in ("kc", "lin", "maps", "bt", "mg", "da", "sg"):
            setattr(k, attr, SimpleNamespace(close=lambda a=attr: closed.append(a)))
        clock = gate.StopClock()
        with mock.patch.object(k, "leave_secrets", lambda: None):
            k.close(clock)
        self.assertEqual(sorted(closed[:-1]), ["bt", "da", "kc", "lin", "maps", "mg"])   # a la vez
        self.assertEqual(closed[-1], "sg")                                        # la autoprotección, la última
        names = [n for n, _d in clock.parts]
        self.assertEqual(names[:3], ["state", "secrets", "state"])     # el guardado, con tope; el conjunto; lo que quede de él
        self.assertEqual(sorted(names[3:9]), ["bind", "cover", "dnsasked", "lineage", "maps", "modules"])
        self.assertEqual(names[9:], ["programs", "self"])
        self.assertIsNone(k.sg)

    def test_closing_together_overlaps_the_waits(self):
        import threading
        import time as _time
        started, release = [], threading.Event()

        def slow(name):
            def close():
                started.append(name)
                release.wait(2)
            return close
        t = threading.Thread(target=selfprotect.close_together, args=([(n, slow(n)) for n in "abc"],))
        t.start()
        for _ in range(200):
            if len(started) == 3:
                break
            _time.sleep(0.01)
        self.assertEqual(sorted(started), ["a", "b", "c"])     # los tres empezaron sin esperar al anterior
        release.set()
        t.join(5)
        self.assertFalse(t.is_alive())

    def test_run_service_says_it_when_it_leaves(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import test_0112_tmpleak as tl

        def loop_once(g):
            g.stop.set()
        r = tl._serve(loop_once)
        self.assertIsNone(r["err"])
        self.assertIn("▸ gate: parado en", r["out"])
        self.assertIn("fanotify", r["out"])

    def test_leaving_by_the_deadline_it_says_where_it_was(self):
        from arx.modules import gate
        out = []
        g = SimpleNamespace(stop_clock=gate.StopClock())
        with g.stop_clock.part("backend"):
            pass
        g.stop_clock.current = "cover"
        with mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            gate._say_where(g)
        self.assertEqual(len(out), 1)
        self.assertIn("backend", out[0])
        self.assertIn("cover", out[0])


class TheLimitsHaveAFloorPerUnit(_Env):
    """Cada unidad tiene su suelo: el gate, lo que necesita para comprobar una credencial (scrypt 2^17); el guardián,
    su MemoryHigh de fábrica como suelo de MemoryMax. Nunca por debajo de lo que la unidad ocupa ahora. Unos topes
    guardados por debajo del suelo (escritos a mano) no se toman, y se dice."""

    def test_the_gate_keeps_room_for_one_check(self):
        need = (selfprotect.BASE_MIB + selfprotect.BODY_MIB + selfprotect.WATCH_MIB + selfprotect.SCRYPT_MIB) << 20
        self.assertGreaterEqual(selfprotect.GATE_MEMORY_MIN, need)
        self.assertTrue(selfprotect.limits_why({"MemoryMax": "64M"}, "arx-gate.service"))
        self.assertTrue(selfprotect.limits_why({"MemoryMax": "320M"}, "arx-gate.service"))
        self.assertIsNone(selfprotect.limits_why({"MemoryMax": "768M"}, "arx-gate.service"))
        self.assertTrue(selfprotect.limits_why({"MemoryMax": "256M"}, "arx.service"))
        self.assertIsNone(selfprotect.limits_why({"MemoryMax": "512M", "TasksMax": "256"}, "arx.service"))
        self.assertTrue(selfprotect.limits_why({"CPUWeight": "100"}, "arx.service"))     # solo los cuatro
        self.assertTrue(selfprotect.limits_why({"TasksMax": "8"}, "arx-gate.service"))

    def test_never_below_what_it_uses_now(self):
        unit = os.path.join(self.d, "cg", "arx-gate.service")
        os.makedirs(unit)
        with open(os.path.join(unit, "memory.current"), "w") as f:
            f.write(str(700 << 20))
        with open(os.path.join(unit, "pids.current"), "w") as f:
            f.write("50")
        root = os.path.dirname(unit)
        self.assertTrue(selfprotect.limits_in_use_why("arx-gate.service", {"MemoryMax": "768M"}, root))
        self.assertIsNone(selfprotect.limits_in_use_why("arx-gate.service", {"MemoryMax": "1G"}, root))
        self.assertTrue(selfprotect.limits_in_use_why("arx-gate.service", {"TasksMax": "60"}, root))

    def test_kept_ones_below_the_floor_are_not_taken(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.auth = {}
        k._take_unit_limits({"arx-gate.service": {"MemoryMax": "64M"}, "arx.service": {"MemoryMax": "1G"}})
        self.assertEqual(k.auth["unit_limits"], {"arx.service": {"MemoryMax": "1G"}})
        ev = [e for e in k.events if e["action"] == "self_unit_limits_ignored"]
        self.assertEqual(ev[0]["units"], ["arx-gate.service"])
        f = selfprotect.findings(ev)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])

    def test_from_a_state_that_does_not_check_out_none_are_taken(self):
        from arx import accounts, tpmseal
        config.write_json(config.state_dir() / accounts.GATE_STATE, {"x": 1})
        d = {"unit_limits": {"arx.service": {"MemoryMax": "1G"}}}
        for verdict, taken in (("forged", False), ("ok", True)):
            with mock.patch.object(tpmseal, "state_open", lambda name, raw, v=verdict: (v, dict(d))):
                k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
            self.assertEqual(bool((k.auth.get("unit_limits") or {}).get("arx.service")), taken, verdict)

    def test_a_state_checked_late_keeps_them(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.auth = {}
        k._auth_recheck, k._auth_recheck_at = {"x": 1}, 0.0
        good = {"unit_limits": {"arx.service": {"MemoryMax": "1G"}}}
        from arx import tpmseal
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("ok", dict(good))), \
                mock.patch.object(k, "_persist_auth", lambda now=False: True):
            with contextlib.suppress(Exception):
                k._recheck_auth(now=1e12)
        self.assertEqual(k.auth.get("unit_limits"), {"arx.service": {"MemoryMax": "1G"}})


class TheLimitsWindow(_Env):
    """La ventana para que systemd aplique los topes: corta, solo si no había otra (esa ni se alarga ni se acorta) y la
    orden la cierra siempre."""

    def keeper(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.accts = {"accounts": {"ana": {"status": "active"}}}
        return k

    def grant(self, k, action, full=True):
        from arx import accounts
        k.grants["t"] = {"account": "ana", "perm": "configure", "op": accounts._slug(action), "full": full, "pid": CLI,
                         "exp": time.time() + 60, "spent": False}

    def test_an_open_window_is_left_as_it_was(self):
        k = self.keeper()
        until = time.time() + 600
        k.unlocked_until = until
        props = {"MemoryMax": "768M"}
        self.grant(k, selfprotect.limits_action("arx-gate.service", props))
        with mock.patch.object(k, "_persist_auth", lambda now=False: True):
            r = k._unit_limits({"unit": "arx-gate.service", "set": props, "grant": "t"}, CLI)
        self.assertEqual((r["ok"], r["opened"]), (True, False))
        self.assertAlmostEqual(k.unlocked_until, until, delta=1.0)   # la misma (su hora de pared, calculada ahora)

    def test_a_grant_without_the_key_does_not_count(self):
        k = self.keeper()
        props = {"MemoryMax": "768M"}
        self.grant(k, selfprotect.limits_action("arx-gate.service", props), full=False)
        r = k._unit_limits({"unit": "arx-gate.service", "set": props, "grant": "t"}, CLI)
        self.assertEqual(r, {"ok": False, "why": "grant"})

    def test_what_is_accepted_is_written_down_at_once(self):
        k = self.keeper()
        props = {"MemoryMax": "768M"}
        self.grant(k, selfprotect.limits_action("arx-gate.service", props))
        saved = []
        with mock.patch.object(k, "_persist_auth", lambda now=False: saved.append(now) or True):
            self.assertTrue(k._unit_limits({"unit": "arx-gate.service", "set": props, "grant": "t"}, CLI)["ok"])
        self.assertEqual(saved, [True])
        self.assertLessEqual(k.unlocked_until, time.time() + selfprotect.LIMITS_WINDOW_S)
        self.assertLessEqual(selfprotect.LIMITS_WINDOW_S, 30)

    def run_cmd(self, gate_reply, write_ok=True, applied=True):
        from types import SimpleNamespace as NS
        from arx import accounts
        asked = []

        def ask(req, **k):
            asked.append(req.get("op"))
            return gate_reply if req.get("op") == "unit_limits" else {"ok": True}
        with mock.patch.object(selfprotect, "ask_relaying", ask), \
                mock.patch.object(accounts, "governed", lambda: True), \
                mock.patch.object(accounts, "authorize_creds", lambda *a, **k: NS(gate={"grant": "t"})), \
                mock.patch.object(selfprotect, "limits_in_use_why", lambda unit, props, root=None: None), \
                mock.patch.object(selfprotect, "dropin_limits", lambda unit: os.path.join(self.d, "60.conf")), \
                mock.patch("arx.modules.safepath.replace_file", lambda p, b, m: "ok" if write_ok else "no"), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(selfprotect, "_wait_limits", lambda unit, props: applied), \
                mock.patch("builtins.print"):
            rc = selfprotect.limits_cmd(NS(unit="arx-gate", limits=["MemoryMax=768M"], default=False))
        return rc, asked

    def test_the_command_closes_the_window_it_opened_also_when_it_fails(self):
        self.assertEqual(self.run_cmd({"ok": True, "opened": True}), (0, ["status", "unit_limits", "lock"]))
        rc, asked = self.run_cmd({"ok": True, "opened": True}, write_ok=False)
        self.assertEqual((rc, asked[-1]), (1, "lock"))
        self.assertEqual(self.run_cmd({"ok": True, "opened": False})[1], ["status", "unit_limits"])

    def test_it_waits_for_systemd_to_apply_them(self):
        out = []
        from types import SimpleNamespace as NS
        from arx import accounts
        with mock.patch.object(selfprotect, "ask_relaying", lambda req, **k: {"ok": True, "opened": True}), \
                mock.patch.object(accounts, "governed", lambda: True), \
                mock.patch.object(accounts, "authorize_creds", lambda *a, **k: NS(gate={"grant": "t"})), \
                mock.patch.object(selfprotect, "limits_in_use_why", lambda unit, props, root=None: None), \
                mock.patch.object(selfprotect, "dropin_limits", lambda unit: os.path.join(self.d, "60.conf")), \
                mock.patch("arx.modules.safepath.replace_file", lambda p, b, m: "ok"), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(selfprotect, "_wait_limits", lambda unit, props: False), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            selfprotect.limits_cmd(NS(unit="arx-gate", limits=["MemoryMax=768M"], default=False))
        self.assertTrue(any("no los aplicó" in x for x in out))


class TheAcceptedLimitsCount(_Env):
    """Lo aceptado con una cuenta cuenta en todas partes: su drop-in es de Arx (solo con ese contenido), el guardián lo
    deja, la comprobación de sí mismo no lo da por ajeno y el hilo del gate no mira nada si no está en su unidad."""

    def test_its_drop_in_with_other_content_is_foreign(self):
        accepted = {"arx-gate.service": {"MemoryMax": "768M"}}
        path = selfprotect.dropin_limits("arx-gate.service")
        with mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None, **kw: ([path], [])), \
                mock.patch.object(selfprotect, "_dropin_dirs", lambda unit: []), \
                mock.patch.object(selfprotect, "own_limits_dropin", lambda unit, acc, p=None: False):
            self.assertEqual(selfprotect.foreign_dropins("arx-gate.service", accepted), [path])
        with mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None, **kw: ([path], [])), \
                mock.patch.object(selfprotect, "_dropin_dirs", lambda unit: []), \
                mock.patch.object(selfprotect, "own_limits_dropin", lambda unit, acc, p=None: True):
            self.assertEqual(selfprotect.foreign_dropins("arx-gate.service", accepted), [])

    def test_the_guard_passes_what_was_accepted(self):
        from arx.modules import gate
        seen = []
        st = {"unit_limits": {"arx-gate.service": {"MemoryMax": "768M"}}}
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "_identity_units", lambda: ("arx-gate.service",)), \
                mock.patch.object(selfprotect, "foreign_dropins", lambda unit, acc, proxy=None: seen.append(acc) or []), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_keep_unit_files", lambda: ([], [])), \
                mock.patch.object(gate, "keep_own_limits", lambda *a, **k: []):
            selfprotect.keep_units({"protect": {"enabled": True}}, st)
        self.assertEqual(seen, [st["unit_limits"]] * 2)                 # el gate y el slice de Arx

    def test_the_self_check_takes_it_as_arxs(self):
        from arx.modules import service
        path = os.path.join(self.d, "arx-gate.service.d", selfprotect.LIMITS_DROPIN_NAME)
        os.makedirs(os.path.dirname(path))
        with open(path, "w") as f:
            f.write(selfprotect.limits_text({"MemoryMax": "768M"}))
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k:
                               {"unit_limits": {"arx-gate.service": {"MemoryMax": "768M"}}}):
            self.assertTrue(service._own_dropin(path))
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"unit_limits": {}}):
            self.assertFalse(service._own_dropin(path))

    def test_the_gates_thread_outside_its_unit_does_nothing(self):
        import threading
        from arx.modules import gate
        held = gate.HeldSliceLimits("/nonexistent")
        held.in_unit = False
        held.refresh = lambda: None
        k = SimpleNamespace(cfg={"protect": {"enabled": True}}, unlocked_until=0.0, lock=threading.Lock(), events=[],
                            auth={})
        with mock.patch.object(gate, "keep_own_limits", lambda *a, **kw: self.fail("fuera de su unidad, nada")):
            self.assertEqual(gate._keep_limits(k, held), [])

    def test_whether_it_is_in_its_unit_is_asked_once(self):
        from arx.modules import gate
        held = gate.HeldSliceLimits("/nonexistent")
        calls = []
        with mock.patch.object(selfprotect, "_proc_cgroup",
                               lambda pid: calls.append(pid) or "/arx.slice/arx-gate.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            held.refresh()
            held.refresh()
        self.assertEqual(len(calls), 1)
        self.assertTrue(held.in_unit)

if __name__ == "__main__":
    unittest.main()

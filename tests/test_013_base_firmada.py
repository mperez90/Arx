"""Arx 0.1.3: what Arx learned and accepted (statefile, decides="seal") only counts with the fingerprint Arx's gate holds
in its manifest. The guard keeps the manifest in memory and compares every read with it; what it writes goes out once
per round, announced to the gate before the renames; an order announces before its rename (with its account's pass,
or only what tightens) and confirms after. A cut at any point leaves one of the two accepted versions on the disk.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config, obstime, stateseal, statefile  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

SERVICE, ORDER = 4242, 5151
PASS = "pase-de-ana"


class _Killed(BaseException):
    """Un kill -9 en ese punto: nada de lo que viene después se ejecuta."""


def _keeper(accounts_on: bool = True, gate=None):
    k = selfprotect.Keeper.__new__(selfprotect.Keeper)
    k.accts = {"accounts": {"ana": {"status": "active"}}} if accounts_on else {}
    k.manifest, k.sealed, k._auth_recheck, k.auth_seal = None, {}, None, "ok"
    k.state_lock, k.lock, k.events = threading.RLock(), threading.Lock(), []
    k.bodies = threading.BoundedSemaphore(1)
    k._grant = lambda tok, pid, use=None: ({"account": "ana", "perm": "decide", "full": True}
                                           if tok == PASS and pid == ORDER else None)
    k._relay_redirect, k._from_relay, k._relay_grant = (lambda: False), (lambda pid: False), (lambda tok, pid: None)
    k._persist_if_changed = lambda: gate is None or gate.persist(k)
    return k


class _Gate:
    """El gate de verdad por un socket de verdad: lo que manda ask_gate (exchange) y lo que lee _handle_request."""

    def __init__(self, accounts_on: bool = True):
        self.k = _keeper(accounts_on, self)
        self.calls: list[str] = []
        self.asked: list[dict] = []
        self.saved = None
        self.writes = 0          # cuántas veces reescribió su estado
        self.pid = SERVICE
        self.down = False
        self.old = False

    def persist(self, k) -> bool:
        now = json.loads(json.dumps(k.manifest))
        if now != self.saved:
            self.saved, self.writes = now, self.writes + 1      # lo guarda antes de contestar
        return True

    def ask(self, req, timeout=3.0, limit=8192, **_kw):
        self.calls.append(req.get("op"))
        if self.down:
            return None
        if self.old:   # un gate de antes: a lo que no conoce contesta con su estado
            return {"ok": True, "loaded": True}
        self.asked.append(json.loads(json.dumps(req)))
        a, b = socket.socketpair()
        pid, k = self.pid, self.k

        def serve():
            with b:
                k._handle_request(b, pid)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        with a:
            a.settimeout(10)
            out = selfprotect.exchange(a, req, limit)
        t.join(10)
        return out

    def restart(self):
        """El gate se reinicia: lo que tenía guardado, leído otra vez."""
        sealed = json.loads(json.dumps(self.saved))
        self.k = _keeper(bool(self.k.accts), self)
        self.k.manifest = selfprotect._manifest_of(sealed)


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "c")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        os.makedirs(os.environ["ARX_CONFIG_DIR"])
        self.gate = _Gate()
        for p in (mock.patch.object(selfprotect, "ask_gate", self.gate.ask),
                  mock.patch.object(selfprotect, "is_service", lambda pid: pid == SERVICE),
                  mock.patch.object(selfprotect, "is_service_now", lambda pid, wait=0: pid == SERVICE),
                  mock.patch.object(accounts, "governs_mark", lambda: False),
                  mock.patch.object(accounts, "gate_was_ruling", lambda: False)):
            p.start()
            self.addCleanup(p.stop)
        stateseal._reset_for_tests()
        self.addCleanup(stateseal._reset_for_tests)
        self.addCleanup(config._last_written.clear)
        self.addCleanup(config._overlay.clear)
        self.base = config.state_dir() / "baseline.json"

    def as_guard(self):
        p = mock.patch.object(config, "_degrade", [True])
        p.start()
        self.addCleanup(p.stop)
        self.gate.pid = SERVICE

    def as_order(self):
        config._degrade[0] = False
        self.gate.pid = ORDER

    def restart_guard(self):
        """El guardián vuelve a arrancar: sin nada de su memoria."""
        stateseal._reset_for_tests()
        config._last_written.clear()
        config._overlay.clear()

    def by_hand(self, path, data):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f)

    def a_baseline(self, ports=("tcp 22 all",)):
        return {"meta": {"sealed": True}, "sets": {"listen_ports": list(ports)}}

    def crit(self):
        return [f for f in stateseal.findings() if f.get("sev") == "crit"]

    def seeded(self):
        """Lo de ahora, sellado por el guardián en su primer barrido."""
        self.as_guard()
        config.write_json(self.base, self.a_baseline())
        config.flush_overlays()
        config.flush_overlays()        # y confirmado
        stateseal.findings()


class TheFirstSealIsWhatIsThere(_Base):
    def test_it_is_taken_as_it_is_and_said_once(self):
        self.by_hand(self.base, self.a_baseline())
        self.as_guard()
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], ["tcp 22 all"])
        f = stateseal.findings()
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("self_state_signed", "info")])
        self.assertIn("baseline.json", self.gate.k.manifest["files"])
        self.restart_guard()
        config.read_json(self.base)
        self.assertEqual(stateseal.findings(), [])

    def test_without_a_gate_with_accounts_it_is_as_always(self):
        self.gate.k = _keeper(False, self.gate)
        self.as_guard()
        config.write_json(self.base, self.a_baseline())
        self.assertTrue(self.base.exists())                        # escrito ya, sin esperar a ningún barrido
        self.by_hand(self.base, self.a_baseline(("tcp 4444 all",)))
        self.assertIn("tcp 4444 all", config.read_json(self.base)["sets"]["listen_ports"])
        self.assertEqual(self.gate.k.manifest, None)

    def test_a_gate_from_before_changes_nothing(self):
        self.gate.old = True
        self.as_guard()
        config.write_json(self.base, self.a_baseline())
        self.assertTrue(self.base.exists())
        self.as_order()
        config.write_json(self.base, self.a_baseline(("tcp 80 all",)))
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 80 all"])


class WhatTheGuardWritesGoesOutOncePerRound(_Base):
    def test_in_memory_until_the_round_and_one_request(self):
        self.seeded()
        self.gate.calls.clear()
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 8080 all")))
        config.write_json(config.state_dir() / "webroots.json", {"roots": ["/srv/www"]})
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 22 all"])
        self.assertIn("tcp 8080 all", config.read_json(self.base)["sets"]["listen_ports"])
        self.assertEqual(config.read_json(config.state_dir() / "webroots.json"), {"roots": ["/srv/www"]})
        self.assertEqual(self.gate.calls, [])
        config.flush_overlays()
        self.assertEqual(self.gate.calls, ["manifest_begin"])
        self.assertIn("tcp 8080 all", json.loads(self.base.read_bytes())["sets"]["listen_ports"])
        config.flush_overlays()
        self.assertEqual(self.gate.calls, ["manifest_begin", "manifest_commit"])   # lo de antes, confirmado
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.assertEqual(self.crit(), [])

    def test_nothing_changed_nothing_asked_nothing_synced(self):
        self.seeded()
        config.flush_overlays()
        self.gate.calls.clear()
        synced = []
        with mock.patch.object(os, "fsync", lambda fd: synced.append(fd)):
            for _ in range(3):
                config.write_json(self.base, self.a_baseline())
                config.read_json(self.base)
                config.flush_overlays()
        self.assertEqual((self.gate.calls, synced), ([], []))

    def test_what_an_order_wrote_meanwhile_wins(self):
        self.seeded()
        config.flush_overlays()
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 1 all")))   # el guardián, en memoria
        self.as_order()
        accounts._GATE["grant"] = PASS
        self.addCleanup(accounts._GATE.update, grant=None)
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 2 all")))   # una orden con cuenta
        self.as_guard()
        config.flush_overlays()
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 22 all", "tcp 2 all"])
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], ["tcp 22 all", "tcp 2 all"])
        self.assertEqual(self.crit(), [])

    def test_with_the_gate_silent_it_waits_in_memory(self):
        self.seeded()
        config.flush_overlays()
        self.gate.down = True
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 9 all")))
        config.flush_overlays()
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 22 all"])
        self.assertIn("tcp 9 all", config.read_json(self.base)["sets"]["listen_ports"])
        self.gate.down = False
        config.flush_overlays()
        self.assertIn("tcp 9 all", json.loads(self.base.read_bytes())["sets"]["listen_ports"])
        self.assertEqual(self.crit(), [])

    def test_waiting_too_long_is_said(self):
        self.seeded()
        self.gate.down = True
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 9 all")))
        import time
        late = [f for f in stateseal.findings(now=time.monotonic() + stateseal.UNTAKEN_ALARM_S + 1)]
        self.assertEqual([(f["kind"], f["sev"]) for f in late], [("self_writes_untaken", "high")])


class ACutAtAnyPoint(_Base):
    """Un kill -9 o un corte de luz en cualquier punto: ni un aviso falso ni perder lo último bueno."""

    def new(self):
        return self.a_baseline(("tcp 22 all", "tcp 7 all"))

    def check_after(self, want_one_of):
        self.restart_guard()
        got = config.read_json(self.base)["sets"]["listen_ports"]
        self.assertIn(got, want_one_of)
        self.assertEqual(self.crit(), [])
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], got)
        config.flush_overlays()
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.assertEqual(self.gate.k.manifest["files"]["baseline.json"]["sha"],
                         stateseal._sha(self.base.read_bytes()))

    def test_after_the_announcement_before_the_rename(self):
        self.seeded()
        config.flush_overlays()
        config.write_json(self.base, self.new())
        real = os.replace

        def cut(a, b):
            if str(b) == str(self.base):
                raise _Killed()
            return real(a, b)
        with mock.patch.object(os, "replace", cut), self.assertRaises(_Killed):
            config.flush_overlays()
        self.check_after([["tcp 22 all"]])

    def test_after_the_rename_before_the_confirmation(self):
        self.seeded()
        config.flush_overlays()
        config.write_json(self.base, self.new())
        config.flush_overlays()                      # anunciado y escrito; la confirmación iba en la vuelta siguiente
        self.check_after([["tcp 22 all", "tcp 7 all"]])

    def test_the_gate_restarts_between_the_two(self):
        self.seeded()
        config.flush_overlays()
        config.write_json(self.base, self.new())
        config.flush_overlays()
        self.gate.restart()
        config.flush_overlays()
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.assertEqual(self.crit(), [])
        self.check_after([["tcp 22 all", "tcp 7 all"]])

    def test_the_gate_restarts_and_then_the_guard(self):
        self.seeded()
        config.flush_overlays()
        config.write_json(self.base, self.new())
        config.flush_overlays()
        self.gate.restart()
        self.check_after([["tcp 22 all", "tcp 7 all"]])

    def test_a_good_copy_left_half_written(self):
        self.seeded()
        config.flush_overlays()
        good = config.state_dir() / stateseal.GOOD_DIR / "baseline.json"
        good.write_bytes(good.read_bytes()[:5])
        self.restart_guard()
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], ["tcp 22 all"])
        self.assertEqual(self.crit(), [])
        self.assertEqual(good.read_bytes(), self.base.read_bytes())     # rehecha con lo bueno

    def test_at_the_stop_it_goes_out(self):
        self.seeded()
        config.write_json(self.base, self.new())
        stateseal.flush(final=True)
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.check_after([["tcp 22 all", "tcp 7 all"]])


class TheGateIsNotRegisteredYet(_Base):
    """El gate que acaba de relevar a otro aún no puede guardar su estado: no toma lo que se le anuncia, no cambia nada de
    lo suyo, y quien preguntó lo repite."""

    def setUp(self):
        super().setUp()
        self.shut = True
        p = mock.patch.object(selfprotect.Keeper, "_trees_shut", lambda _k: self.shut)
        p.start()
        self.addCleanup(p.stop)

    def held(self):
        return json.loads(json.dumps(self.gate.k.manifest))

    def test_the_first_seal_waits(self):
        self.as_guard()
        config.write_json(self.base, self.a_baseline())
        config.flush_overlays()
        self.assertIsNone(self.gate.k.manifest)
        self.shut = False
        stateseal._st["at"] = float("-inf")      # sin manifiesto aún, pregunta cada SYNC_EVERY_S
        config.flush_overlays()
        config.flush_overlays()
        self.assertIn("baseline.json", self.gate.k.manifest["files"])
        self.assertEqual(self.crit(), [])

    def test_what_the_guard_writes_waits_in_memory(self):
        self.shut = False
        self.seeded()
        self.shut, was, writes, disk = True, self.held(), self.gate.writes, self.base.read_bytes()
        config.write_json(self.base, self.a_baseline(("tcp 7 all",)))
        config.flush_overlays()
        self.assertEqual((self.held(), self.gate.writes, self.base.read_bytes()), (was, writes, disk))
        self.assertEqual(config.read_json(self.base)["sets"]["listen_ports"], ["tcp 7 all"])
        self.shut = False
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 7 all"])
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.assertEqual(self.crit(), [])

    def test_a_confirmation_is_said_again(self):
        self.shut = False
        self.seeded()
        config.write_json(self.base, self.a_baseline(("tcp 7 all",)))
        config.flush_overlays()
        self.shut, was = True, self.held()
        self.assertTrue(was["pending"])
        config.flush_overlays()
        self.assertEqual(self.held(), was)
        self.shut = False
        config.flush_overlays()
        self.assertEqual(self.gate.k.manifest["pending"], {})

    def announced_and_never_written(self):
        self.shut = False
        self.seeded()
        self.gate.k.manifest["seq"] += 1
        self.gate.k.manifest["pending"]["baseline.json"] = [
            {"sha": "a" * 64, "by": "service", "seq": self.gate.k.manifest["seq"]}]
        self.shut, was = True, self.held()
        self.restart_guard()
        self.as_guard()
        config.read_json(self.base)
        stateseal.findings()
        self.assertEqual(self.held(), was)

    def test_what_never_reached_the_disk_is_forgotten_later(self):
        self.announced_and_never_written()
        config.flush_overlays()                  # todavía no
        self.assertTrue(self.gate.k.manifest["pending"])
        self.shut = False
        config.flush_overlays()
        self.assertEqual(self.gate.k.manifest["pending"], {})
        calls = len(self.gate.calls)
        config.flush_overlays()
        self.assertEqual(len(self.gate.calls), calls)
        self.assertEqual(self.crit(), [])

    def test_what_changed_since_is_not_forgotten_by_its_old_print(self):
        self.announced_and_never_written()
        self.by_hand(self.base, {"meta": {}})
        self.shut = False
        asked = len(self.gate.asked)
        stateseal.flush()
        self.assertFalse([r for r in self.gate.asked[asked:] if r.get("settle")])

    def test_an_order_asks_again_until_it_is_taken(self):
        self.shut = False
        self.seeded()
        mute = config.state_dir() / "notify_mute.json"
        config.write_json(mute, {"until": 1})
        config.flush_overlays()
        config.flush_overlays()
        self.shut = True
        self.as_order()
        config._overlay.clear()
        waits = []

        def sleep(s):
            waits.append(s)
            self.shut = len(waits) < 3
        with mock.patch.object(stateseal.time, "sleep", sleep):
            config.write_json(mute, {})
        self.assertEqual(json.loads(mute.read_bytes()), {})
        self.assertEqual(len(waits), 3)


class EveryPlaceACutCanFall(_Base):
    """El proceso se corta justo antes o justo después de cada cosa que hace al guardar (cada petición al gate, cada rename,
    cada borrado y cada sincronización). Al volver: ningún aviso y uno de los dos contenidos, entero."""

    OLD, NEW = ["tcp 22 all"], ["tcp 22 all", "tcp 7 all"]

    def cut_at(self, n: int, after: bool, fn) -> bool:
        """Ejecuta `fn` y lo corta en la cosa número `n`. True si llegó a cortarse."""
        seen = [0]

        def wrap(real):
            def step(*a, **kw):
                seen[0] += 1
                if seen[0] > n:
                    raise _Killed()
                if seen[0] == n:
                    if after:
                        real(*a, **kw)
                    raise _Killed()
                return real(*a, **kw)
            return step
        ps = [mock.patch.object(os, f, wrap(getattr(os, f))) for f in ("replace", "unlink", "fsync")]
        ps.append(mock.patch.object(selfprotect, "ask_gate", wrap(self.gate.ask)))
        for p in ps:
            p.start()
        try:
            fn()
        except _Killed:
            return True
        finally:
            for p in ps:
                p.stop()
        return seen[0] >= n

    def fresh(self):
        for f in os.listdir(os.environ["ARX_STATE_DIR"]):
            p = os.path.join(os.environ["ARX_STATE_DIR"], f)
            shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
        self.gate.k, self.gate.saved = _keeper(gate=self.gate), None
        accounts._GATE["grant"] = None
        self.restart_guard()
        self.gate.pid = SERVICE
        config._degrade[0] = True
        config.write_json(self.base, self.a_baseline(self.OLD))
        config.write_json(self.mute, {"until": 9e9})
        config.flush_overlays()
        config.flush_overlays()
        stateseal.findings()

    def settled(self, where):
        self.restart_guard()
        config._degrade[0] = True
        self.gate.pid = SERVICE
        got = config.read_json(self.base)["sets"]["listen_ports"]
        self.assertIn(got, (self.OLD, self.NEW), where)
        self.assertIn(config.read_json(self.mute, {}), ({}, {"until": 9e9}), where)
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual([f["detail"] for f in stateseal.findings()], [], where)
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], got, where)
        self.assertEqual(self.gate.k.manifest["pending"], {}, where)
        self.assertEqual(self.gate.k.manifest["files"]["baseline.json"]["sha"], stateseal._sha(self.base.read_bytes()),
                         where)
        config.write_json(self.base, self.a_baseline(self.NEW + ["tcp 9 all"]))      # y se sigue guardando
        config.flush_overlays()
        self.assertIn("tcp 9 all", json.loads(self.base.read_bytes())["sets"]["listen_ports"], where)

    def every(self, fn, least: int):
        self.addCleanup(accounts._GATE.update, grant=None)
        self.as_guard()
        self.mute = config.state_dir() / "notify_mute.json"
        for gate_too in (False, True):
            for after in (False, True):
                n = 0
                while True:
                    n += 1
                    self.fresh()
                    if not self.cut_at(n, after, fn):
                        break
                    if gate_too:
                        self.gate.restart()
                    self.settled((n, after, gate_too))
                self.assertGreater(n, least)

    def test_the_guard(self):
        def round_():
            config.write_json(self.base, self.a_baseline(self.NEW))
            config.remove_state(self.mute)
            config.flush_overlays()
            stateseal.flush(final=True)
        self.every(round_, 6)

    def test_an_order(self):
        def order():
            self.restart_guard()
            config._degrade[0] = False
            self.gate.pid = ORDER
            accounts._GATE["grant"] = PASS
            config.write_json(self.base, self.a_baseline(self.NEW))
            config.remove_state(self.mute)
        self.every(order, 6)

    def test_the_gate_answers_nobody_heard(self):
        """El gate lo guardó y se reinició antes de contestar."""
        self.as_guard()
        self.mute = config.state_dir() / "notify_mute.json"
        for op in ("manifest_begin", "manifest_commit"):
            self.fresh()
            real, hit = self.gate.ask, []

            def ask(req, *a, **kw):
                out = real(req, *a, **kw)
                if req.get("op") == op and not hit:
                    hit.append(1)
                    self.gate.restart()
                    return None
                return out
            with mock.patch.object(selfprotect, "ask_gate", ask):
                config.write_json(self.base, self.a_baseline(self.NEW))
                config.flush_overlays()
                config.flush_overlays()
                config.flush_overlays()
            self.assertEqual(hit, [1], op)
            self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], self.NEW)
            self.settled(op)


class TheCost(_Base):
    def syncs(self, fn) -> int:
        n = []
        real = os.fsync
        with mock.patch.object(os, "fsync", lambda fd: (n.append(1), real(fd))[1]):
            fn()
        return len(n)

    def round_(self, k: int):
        for i, name in enumerate(("baseline.json", "webroots.json", "egress.json", "dns_seen.json")):
            config.write_json(config.state_dir() / name, {"n": i, "k": k})
        config.flush_overlays()

    def test_as_many_syncs_as_without_a_gate(self):
        self.as_guard()
        self.gate.k = _keeper(False, self.gate)
        self.round_(0)
        without = self.syncs(lambda: self.round_(1))
        self.restart_guard()
        self.gate.k = _keeper(gate=self.gate)
        self.round_(2)
        config.flush_overlays()
        self.gate.calls.clear()
        self.assertEqual(self.syncs(lambda: self.round_(3)), without)
        self.assertEqual(self.gate.calls, ["manifest_begin"])            # cuatro ficheros, una petición
        self.gate.calls.clear()
        self.assertEqual(self.syncs(lambda: [self.round_(3) for _ in range(5)]), 0)
        self.assertEqual(self.gate.calls, ["manifest_commit"])           # lo de la vuelta anterior, y nada más


class ComingFromAnotherVersion(_Base):
    def test_what_an_older_one_wrote_is_read_as_it_is(self):
        """Con sangría, sin orden, con un fin de línea: vale por sus bytes, y se deja como está."""
        raw = json.dumps(self.a_baseline(), indent=2).encode() + b"\n"
        self.base.write_bytes(raw)
        self.as_guard()
        self.assertEqual(config.read_json(self.base), self.a_baseline())
        config.flush_overlays()
        self.assertEqual([f["sev"] for f in stateseal.findings()], ["info"])
        self.assertEqual(self.base.read_bytes(), raw)
        self.restart_guard()
        self.gate.restart()
        self.assertEqual(config.read_json(self.base), self.a_baseline())
        self.assertEqual(stateseal.findings(), [])
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 80 all")))
        config.flush_overlays()
        self.assertEqual(len(json.loads(self.base.read_bytes())["sets"]["listen_ports"]), 2)
        self.assertEqual(stateseal.findings(), [])

    def test_a_file_this_version_adds_is_taken_without_a_word(self):
        self.seeded()
        new = config.state_dir() / "webroots.json"
        new.write_text('{"roots": ["/srv"]}')
        for m in (self.gate.k.manifest, self.gate.saved):       # el manifiesto de una versión que no lo firmaba
            m["files"].pop("webroots.json", None)
        self.restart_guard()
        self.gate.restart()
        self.assertEqual(config.read_json(new), {"roots": ["/srv"]})
        self.assertEqual(stateseal.findings(), [])
        self.assertIn("webroots.json", self.gate.k.manifest["files"])

    def test_the_older_one_reads_what_this_one_leaves(self):
        """El fichero es el JSON de siempre, sin nada alrededor."""
        self.seeded()
        self.assertEqual(json.loads(self.base.read_text()), self.a_baseline())

    def test_without_accounts_for_a_while(self):
        """Se quitan las cuentas, Arx sigue aprendiendo, vuelven las cuentas: lo de ahora, sin avisos."""
        self.seeded()
        self.gate.k.accts = {}
        self.restart_guard()
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 25 all")))
        self.assertEqual(self.gate.k.manifest, None)
        self.gate.k.accts = {"accounts": {"ana": {"status": "active"}}}
        self.restart_guard()
        self.assertIn("tcp 25 all", config.read_json(self.base)["sets"]["listen_ports"])
        self.assertEqual([f["sev"] for f in stateseal.findings()], ["info"])

    def test_restoring_a_copy_of_the_state(self):
        """Una copia de seguridad puesta con Arx parado: se dice con qué orden sellarla."""
        self.seeded()
        copy_ = self.base.read_bytes()
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 80 all")))
        stateseal.flush(final=True)
        self.gate.restart()
        self.base.write_bytes(copy_)
        self.restart_guard()
        self.assertIn("tcp 80 all", config.read_json(self.base)["sets"]["listen_ports"])
        f = stateseal.findings()
        self.assertEqual(len(f), 1)
        self.assertIn("learn --seal", f[0]["why"])


class ComingBackFromAPermittedDowngrade(_Base):
    """Lo que escribió la versión anterior, instalada con permiso: se repone lo de antes y se dice una vez, junto."""

    def setUp(self):
        super().setUp()
        self.seeded()
        self.other = config.state_dir() / "exfil.json"
        config.write_json(self.other, {"hosts": {"a": 1}})
        config.flush_overlays()
        stateseal.findings()
        self.left = {"what": "downgrade", "to": "0.1.1.1", "by": "ana"}
        self.kept = {p: p.read_bytes() for p in (self.base, self.other)}
        self.by_hand(self.base, self.a_baseline(("tcp 22 all", "tcp 80 all")))
        self.by_hand(self.other, {"hosts": {}})

    def back(self, ret=True):
        self.restart_guard()
        self.gate.restart()
        k = self.gate.k
        k._return_left = lambda: self.left if ret else {}
        k._return_for = lambda pid: {"to": "0.1.1.1", "by": "ana"} if ret else None
        config.read_json(self.base)
        config.read_json(self.other)
        config.flush_overlays()

    def as_before(self):
        return {p: json.loads(p.read_bytes()) for p in self.kept} == {p: json.loads(b) for p, b in self.kept.items()}

    def test_it_is_said_once_with_the_files_and_what_was_there_is_back(self):
        self.back()
        (f,) = stateseal.findings()
        self.assertEqual((f["kind"], f["sev"], f["item"]), ("self_state_signed", "info", "returned"))
        for word in ("0.1.1.1", "ana", "baseline.json", "exfil.json"):
            self.assertIn(word, f["detail"])
        self.assertTrue(self.as_before())
        self.assertTrue(stateseal.came_back())
        self.assertEqual(stateseal.findings(), [])

    def test_without_the_permit_each_one_is_critical(self):
        self.back(ret=False)
        self.assertEqual([(f["kind"], f["sev"]) for f in stateseal.findings()], [("self_tamper", "crit")] * 2)
        self.assertTrue(self.as_before())
        self.assertFalse(stateseal.came_back())

    def test_what_changes_afterwards_is_critical(self):
        self.back()
        stateseal.findings()
        self.by_hand(self.base, self.a_baseline(("tcp 4444 all",)))
        config.read_json(self.base)
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual([f["kind"] for f in self.crit()], ["self_tamper"])
        self.assertTrue(self.as_before())

    def test_nothing_written_by_it_nothing_said(self):
        for path, raw in self.kept.items():
            path.write_bytes(raw)
        self.back()
        self.assertEqual(stateseal.findings(), [])


class WhatIsWorkedOutAgain(_Base):
    """Lo que Arx guarda para no calcularlo dos veces: si no casa, fuera y a calcularlo; nada se repone."""

    def setUp(self):
        super().setUp()
        self.cache = config.state_dir() / "trust.json"
        self.as_guard()
        config.write_json(self.cache, {"a": 1})
        config.flush_overlays()
        config.flush_overlays()
        stateseal.findings()

    def test_it_has_no_second_copy(self):
        self.assertFalse((config.state_dir() / stateseal.GOOD_DIR / "trust.json").exists())

    def test_one_that_does_not_match(self):
        self.cache.write_text('{"a": 2}')
        self.assertEqual(config.read_json(self.cache, {}), {})
        self.assertFalse(self.cache.exists())
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in stateseal.findings()],
                         [("self_cache_dropped", "med", "trust.json")])
        config.flush_overlays()
        config.flush_overlays()
        self.assertEqual(self.gate.k.manifest["files"]["trust.json"]["sha"], None)
        config.write_json(self.cache, {"a": 3})
        config.flush_overlays()
        self.assertEqual(json.loads(self.cache.read_bytes()), {"a": 3})
        self.assertEqual(stateseal.findings(), [])

    def test_one_that_is_gone_is_not_said(self):
        os.unlink(self.cache)
        self.assertEqual(config.read_json(self.cache, {}), {})
        self.assertEqual(stateseal.findings(), [])


class WhatTheGateReads(_Base):
    def test_only_what_it_holds(self):
        self.seeded()
        config._degrade[0] = False
        stateseal.hold(self.gate.k.manifest_holds)
        self.assertEqual(config.read_json(self.base), self.a_baseline())
        self.base.write_text("{}")
        self.assertEqual(config.read_json(self.base), self.a_baseline())          # la copia buena
        self.assertEqual(self.base.read_text(), "{}")                              # la repone el guardián
        config.write_json(self.base, {"x": 1})
        self.assertEqual(self.base.read_text(), "{}")                              # el gate no escribe lo del guardián

    def test_without_a_manifest_as_always(self):
        self.gate.k = _keeper(False, self.gate)
        stateseal.hold(self.gate.k.manifest_holds)
        config.write_json(self.base, {"x": 1})
        self.assertEqual(config.read_json(self.base), {"x": 1})


class AnOrder(_Base):
    def setUp(self):
        super().setUp()
        self.seeded()
        config.flush_overlays()
        self.addCleanup(accounts._GATE.update, grant=None)

    def test_with_its_accounts_pass(self):
        self.as_order()
        accounts._GATE["grant"] = PASS
        config.read_json(self.base)
        config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 3 all")))
        self.assertEqual(self.gate.k.manifest["pending"], {})
        self.as_guard()
        self.assertIn("tcp 3 all", config.read_json(self.base)["sets"]["listen_ports"])
        self.assertEqual(self.crit(), [])

    def test_without_a_pass_what_tightens_is_written_and_announced(self):
        from arx import notify
        self.as_guard()
        config.write_json(config.state_dir() / "notify_mute.json", {"until": 9e9})   # un silencio con cuenta
        config.flush_overlays()
        self.as_order()
        with mock.patch.object(selfprotect, "_comm", lambda pid: "arx"):
            notify.mute(0)                                                               # volver a avisar
        self.assertFalse((config.state_dir() / "notify_mute.json").exists())
        self.assertEqual(self.gate.k.manifest["files"]["notify_mute.json"]["sha"], None)
        said = selfprotect.findings(self.gate.k.events)                                  # y queda dicho quién
        self.assertEqual([(f["kind"], f["item"]) for f in said], [("silence_ended", "notify_mute.json")])
        self.assertIn(str(ORDER), said[0]["detail"])
        with self.assertRaises(stateseal.NotSealed):                                     # un plazo «corto», no
            config.write_json(config.state_dir() / "notify_mute.json", {"at": 1.0, "until": 2.0})
        self.as_guard()
        self.assertFalse(notify.muted())
        self.assertEqual(self.crit(), [])

    def test_between_its_announcement_and_its_confirmation_the_guard_takes_it(self):
        self.as_order()
        accounts._GATE["grant"] = PASS
        with mock.patch.object(stateseal._Order, "__exit__", lambda me, *a: me._cm.__exit__(*a)):
            config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 6 all")))
        self.assertTrue(self.gate.k.manifest["pending"])
        self.as_guard()
        self.assertIn("tcp 6 all", config.read_json(self.base)["sets"]["listen_ports"])
        self.assertEqual(self.crit(), [])
        config.flush_overlays()
        self.assertEqual(self.gate.k.manifest["pending"], {})

    def test_with_the_gate_silent_it_writes_nothing(self):
        self.as_order()
        accounts._GATE["grant"] = PASS
        self.gate.down = True
        with mock.patch.object(accounts, "governs_mark", lambda: True), self.assertRaises(stateseal.NotSealed):
            config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 3 all")))
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 22 all"])

    def test_what_it_would_note_in_passing_is_left_to_the_guard(self):
        self.as_order()
        p = config.state_dir() / "egress.json"
        config.write_json(p, {"a": 1})                              # sin cuenta: ni se escribe ni se dice
        self.assertFalse(p.exists())
        self.gate.down = True
        with mock.patch.object(accounts, "governs_mark", lambda: True):
            config.write_json(p, {"a": 1})
        self.assertFalse(p.exists())

    def test_the_same_content_again_needs_nothing(self):
        self.as_order()
        config.write_json(self.base, self.a_baseline())
        self.assertNotIn("manifest_begin", self.gate.calls[-1:])

    def test_before_doing_what_it_will_have_to_note(self):
        self.as_order()
        with self.assertRaises(stateseal.NotSealed):
            stateseal.ensure("canaries.json")
        accounts._GATE["grant"] = PASS
        self.assertIsNone(stateseal.ensure("canaries.json"))

    def test_the_package_notes_the_files_it_puts(self):
        self.as_order()
        own = config.state_dir() / "own-artifacts.json"
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: None), \
                mock.patch.object(selfprotect, "_package_order", lambda pid: True):
            config.write_json(own, {"/etc/x": "a" * 64})
        self.assertEqual(self.gate.k.manifest["files"]["own-artifacts.json"]["sha"], stateseal._sha(own.read_bytes()))

    def _removal(self, permit=True, argv=("service", "uninstall"), arx=None):
        """El gate, con (o sin) el permiso de retirada de una cuenta, ante esta orden."""
        self.gate.k.permits = {"remove": {"what": "remove", "by": "mperez", "until": time.time() + 600,
                                          "plazo": obstime.stamp(600, persist=False)}} if permit else {}
        for name, value in (("_is_arx_order", lambda k, pid: arx), ("_package_order", lambda pid: False),
                            ("_exe_argv", lambda pid: ("/usr/bin/python3", ["/usr/bin/python3", selfprotect.arxprog.PACKAGED, *argv]))):
            p = mock.patch.object(selfprotect, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_removal_an_account_permitted_forgets_what_it_removes(self):
        self.as_order()
        own = config.state_dir() / "own-artifacts.json"
        self._removal()
        with self.assertRaises(stateseal.NotSealed):          # fuera de la desinstalación, como siempre
            config.write_json(own, {"/etc/x": "a" * 64})
        with stateseal.removing():
            config.write_json(own, {"/etc/x": "a" * 64})
        self.assertFalse(stateseal._st["removing"])
        self.assertEqual(self.gate.k.manifest["files"]["own-artifacts.json"]["sha"], stateseal._sha(own.read_bytes()))
        self.as_guard()
        self.assertEqual(self.crit(), [])

    def test_a_removal_the_gate_does_not_take_is_not_left_halfway(self):
        self.as_order()
        own = config.state_dir() / "own-artifacts.json"
        for kw in ({"permit": False}, {"argv": ("status",)}, {"arx": "no es Arx"}):
            with self.subTest(**kw):
                self._removal(**kw)
                with stateseal.removing():
                    config.write_json(own, {"/etc/x": "a" * 64})      # ni se escribe ni se para
                self.assertFalse(own.exists())
                self.assertNotIn("own-artifacts.json", self.gate.k.manifest["pending"])

    def test_the_removal_permit_is_only_for_what_the_removal_forgets(self):
        self.as_order()
        self._removal()
        before = self.base.read_bytes()
        with stateseal.removing():
            config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 3 all")))
        r = self.gate.k._manifest_op("manifest_begin", {"files": {"baseline.json": "a" * 64}, "removal": True}, ORDER)
        self.assertEqual((r["ok"], r["why"]), (False, "grant"))
        self.assertEqual(self.base.read_bytes(), before)

    def test_a_removal_with_the_gate_gone(self):
        self.as_order()
        self._removal()
        self.gate.down = True
        own = config.state_dir() / "own-artifacts.json"
        with mock.patch.object(accounts, "governs_mark", lambda: True), stateseal.removing():
            config.write_json(own, {"/etc/x": "a" * 64})
        self.assertFalse(own.exists())

    def test_while_the_gate_checks_which_program_asks(self):
        self.as_order()
        own = config.state_dir() / "own-artifacts.json"
        said = [selfprotect.arxprog.PENDING, None]
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: said.pop(0)), \
                mock.patch.object(selfprotect, "_package_order", lambda pid: True):
            config.write_json(own, {"/etc/x": "a" * 64})
        self.assertTrue(own.exists())

    def test_a_gate_that_cannot_save(self):
        self.as_order()
        accounts._GATE["grant"] = PASS
        real = self.gate.ask

        def ask(req, *a, **kw):
            if req.get("op") == "manifest_begin":
                return {"ok": False, "manifest": True, "why": "unsaved", "files": {}}
            return real(req, *a, **kw)
        with mock.patch.object(selfprotect, "ask_gate", ask), self.assertRaises(stateseal.NotSealed) as c:
            config.write_json(self.base, self.a_baseline(("tcp 22 all", "tcp 3 all")))
        self.assertIn("disco", str(c.exception))
        self.assertEqual(json.loads(self.base.read_bytes())["sets"]["listen_ports"], ["tcp 22 all"])


class TheGateSide(_Base):
    def test_only_the_guard_seeds(self):
        self.gate.pid = ORDER
        r = self.gate.ask({"op": "manifest_seed", "files": {"baseline.json": None}})
        self.assertEqual(r["why"], "grant")

    def test_nothing_but_what_decides_and_real_fingerprints(self):
        self.gate.pid = SERVICE
        r = self.gate.ask({"op": "manifest_seed", "files": {"accounts.json": "0" * 64, "baseline.json": "zz",
                                                             "webroots.json": "a" * 64}})
        self.assertEqual(sorted(self.gate.k.manifest["files"]), ["webroots.json"])
        self.assertTrue(r["ok"])

    def test_a_sealed_manifest_that_is_not_its_shape_is_not_taken(self):
        m = selfprotect._manifest_of({"files": {"baseline.json": {"sha": "x", "v": 1}, "accounts.json":
                                                {"sha": "a" * 64, "v": 1}}, "pending": {"baseline.json": [{"sha": 1}]}})
        self.assertEqual(m, {"files": {}, "pending": {}, "seq": 0})

    def test_announced_versions_are_bounded(self):
        self.gate.pid = SERVICE
        self.gate.ask({"op": "manifest_seed", "files": {"webroots.json": None}})
        for i in range(selfprotect.MANIFEST_PENDING_MAX + 5):
            self.gate.ask({"op": "manifest_begin", "files": {"webroots.json": f"{i:064x}"},
                           "base": {"webroots.json": None}})
        self.assertEqual(len(self.gate.k.manifest["pending"]["webroots.json"]), selfprotect.MANIFEST_PENDING_MAX)

    def test_without_accounts_or_while_checking_its_state(self):
        self.assertEqual(_Gate(accounts_on=False).ask({"op": "manifest"})["state"], "off")
        g = _Gate()
        g.k._auth_recheck = {}
        self.assertEqual(g.ask({"op": "manifest_begin", "files": {"webroots.json": "a" * 64}})["why"], "wait")

    def test_it_is_sealed_with_the_rest(self):
        k = _keeper()
        k.manifest = {"files": {"webroots.json": {"sha": "a" * 64, "v": 3}}, "pending": {}, "seq": 3}
        k._seal_ready = True
        k.files = {}
        self.assertEqual(k._sealed_memory()["manifest"], k.manifest)
        self.assertIn("manifest", selfprotect.SEALED_PARTS)


class TheRegistrySaysWhatDecides(unittest.TestCase):
    def test_every_entry_says_it(self):
        for e in statefile._ENTRIES:
            self.assertIn(e.decides, statefile.DECIDES, e.name)
        with self.assertRaises(ValueError):
            statefile.StateFile("x.json", "x")

    def test_one_list(self):
        self.assertEqual(statefile.sealed_names(), config.SEALED_NAMES)
        self.assertEqual(statefile.cache_names(), config.CACHE_NAMES)
        self.assertLess(config.CACHE_NAMES, config.SEALED_NAMES)
        self.assertLessEqual(stateseal.BY_HAND, config.SEALED_NAMES - config.CACHE_NAMES)
        self.assertLessEqual(set(stateseal.HARDENS), stateseal.BY_HAND)
        self.assertFalse(config.SEALED_NAMES & config.RUN_OVERLAY_NAMES)
        self.assertTrue(statefile.covers(stateseal.GOOD_DIR))


if __name__ == "__main__":
    unittest.main()

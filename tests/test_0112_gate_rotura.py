"""0.1.2 · cuando algo general rompe varios servicios a la vez, el gate mira a esos servicios durante una hora en vez de
pararlos, y sigue igual con todo lo demás. Quién cuenta, qué unidades son de su paquete y cómo acaba.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from collections import Counter, deque  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from test_0112_gatepin import OFF, VM, kernel, reachable  # noqa: E402

from arx import config, obstime  # noqa: E402
from arx.modules import (bpflsm, gate, gate_cli, gatebreak, guard, pkgtx, provenance, response, selfprotect,  # noqa: E402
                         unitpath)

UNITS = [f"s{i}.service" for i in range(8)]
CLEAN, OWN, TOUCHED = {"clean": True, "touched": False}, {"clean": False, "touched": False}, {"clean": False, "touched": True}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d + "/s", "ARX_CONFIG_DIR": self.d + "/c"})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(self.d + "/s"), os.makedirs(self.d + "/c")
        self.t = time.monotonic() - 10

    def patch(self, obj, name, value, **kw):
        p = mock.patch.object(obj, name, value, **kw)
        p.start()
        self.addCleanup(p.stop)

    def broken(self, b, units=UNITS[:4], uid=0, owner=0, at=0.0):
        for u in units:
            self.assertTrue(b.note(self.t + at, "system.slice/" + u, uid, owner), u)

    def opened(self, **said):
        """Cuatro servicios rotos y contestado: ya se miran."""
        b = gatebreak.Breaks()
        self.broken(b)
        self.assertEqual(b.settle(self.t)[0]["action"], "break_ask")
        b.told({**{u: CLEAN for u in UNITS[:4]}, **said}, ["nginx"])
        return b, b.settle(self.t + 1)


class WhoCounts(unittest.TestCase):
    def test_root_by_its_service_and_a_system_account_once(self):
        g = gatebreak.group_of
        self.assertEqual(g("system.slice/a.service", 0, 0), "unit:a.service")
        self.assertEqual(g("system.slice/system-x.slice/x@7.service", 0, 0), "unit:x@.service")
        self.assertEqual(g("system.slice/run-u8.service", 0, 0), g("system.slice/run-u9.service", 0, 0))
        self.assertEqual({g(f"system.slice/{u}", 33, 33) for u in UNITS}, {"uid:33"})
        self.assertEqual(g("a.service", 33, 0), "uid:33")

    def test_what_never_counts(self):
        g = gatebreak.group_of
        for unit, uid, owner in (("a.service", 1000, 1000), ("a.service", 65534, 0), ("a.service", 61200, 61200),
                                 ("a.service", 0, 33), ("a.service", 33, 34), ("a.service", 33, 1001), ("a.service", None, 0),
                                 ("a.service", 0, None), (None, 0, 0), ("?", 0, 0), ("user-1001.slice", 0, 0),
                                 ("lxc.payload.web/system.slice/a.service", 0, 0),
                                 ("user.slice/user-1001.slice/user@1001.service/app.slice/a.service", 0, 0)):
            self.assertIsNone(g(unit, uid, owner), (unit, uid, owner))


class TheRule(Base):
    def test_it_asks_only_with_enough_services(self):
        b = gatebreak.Breaks()
        self.broken(b, UNITS[:3])
        for i in range(30):                              # insistir no suma
            self.broken(b, UNITS[:1])
        self.assertEqual(b.settle(self.t), [])
        self.broken(b, UNITS[:3], uid=33, owner=33)      # una cuenta del sistema es una, lleve los servicios que lleve
        (ask,) = b.settle(self.t)
        self.assertEqual((ask["action"], set(ask["units"])), ("break_ask", set(UNITS[:3])))
        self.assertEqual(b.settle(self.t + 1), [])       # sin respuesta, no pregunta en cada vuelta
        self.assertEqual(b.settle(self.t + gatebreak.ASK_AGAIN_S + 1)[0]["action"], "break_ask")   # +1: el redondeo

    def test_what_happened_long_ago_does_not_add_up(self):
        b = gatebreak.Breaks()
        self.broken(b, UNITS[:3])
        self.broken(b, UNITS[3:4], at=gatebreak.WINDOW_S + 1)
        self.assertEqual(b.settle(self.t + gatebreak.WINDOW_S + 1), [])
        self.assertEqual(len(b.seen), 1)
        b.note(self.t + 300, "a.service", 33, 33, 5)                     # ni los servicios de una cuenta que sigue rompiéndose
        b.note(self.t + 900, "b.service", 33, 33)
        self.broken(b, UNITS[:3], at=900)
        (ask,) = b.settle(self.t + 901)
        self.assertEqual(set(ask["units"]), {"b.service", *UNITS[:4]})
        self.assertEqual(b.seen["uid:33"]["n"], 6)

    def test_those_services_are_watched_for_an_hour_and_nobody_else(self):
        b, (e,) = self.opened()
        self.assertEqual((e["action"], e["units"], e["packages"], e["touched"]), ("break_open", UNITS[:4], ["nginx"], []))
        self.assertAlmostEqual(e["until"], time.time() + gatebreak.EASE_S, delta=5)
        self.assertEqual((e["clean"], e["count"]), (4, 4))
        self.assertEqual(b.units(), set(UNITS[:4]))
        self.assertTrue(b.lets("system.slice/s0.service", 0, 0))
        self.assertTrue(b.lets("system.slice/s0.service", 33, 33))
        for unit, uid, owner in (("system.slice/s5.service", 0, 0), ("system.slice/s0.service", 1001, 1001),
                                 ("system.slice/s0.service", 0, 1001), ("system.slice/s0.service", None, 0), (None, 0, 0)):
            self.assertFalse(b.lets(unit, uid, owner), (unit, uid, owner))

    def test_three_have_to_be_as_their_package_left_them(self):
        for said, opens in (({"s0.service": OWN}, True), ({"s0.service": OWN, "s1.service": OWN}, False)):
            b, got = self.opened(**said)
            self.assertEqual(bool(got), opens, said)
            self.assertEqual(b.units(), set(UNITS[:4]) if opens else set())        # y el cuarto, del administrador, también

    def test_without_an_answer_for_each_it_stays_stopped(self):
        b = gatebreak.Breaks()
        self.broken(b)
        b.settle(self.t)
        for said in ({u: CLEAN for u in UNITS[:3]}, {}, None, {u: None for u in UNITS[:4]}, {u: {} for u in UNITS[:4]}):
            b.told(said)
            self.assertEqual(b.settle(self.t + 1), [], said)
            self.assertEqual(b.units(), frozenset())
        b.note(self.t, "a.service", 33, 33), b.note(self.t, "b.service", 33, 33)
        b.told({**{u: CLEAN for u in UNITS[:3]}, "a.service": CLEAN})              # de una cuenta, todos sus servicios
        self.assertEqual(b.settle(self.t + 1), [])
        b.told({**{u: CLEAN for u in UNITS[:3]}, UNITS[3]: {"clean": False}})      # lo que no dice si alguien lo cambió
        (e,) = b.settle(self.t + 1)
        self.assertEqual((e["held"], e["touched"]), ([UNITS[3]], [UNITS[3]]))

    def test_an_account_with_a_service_of_its_own_is_not_of_a_package(self):
        b = gatebreak.Breaks()
        self.broken(b, UNITS[:3])
        self.broken(b, UNITS[3:5], uid=33, owner=33)
        b.settle(self.t)
        b.told({**{u: CLEAN for u in UNITS[:5]}, "s0.service": OWN, "s4.service": OWN})
        self.assertEqual(b.settle(self.t + 1), [])       # s1, s2: dos de paquete; la cuenta lleva uno que no lo es

    def test_a_service_someone_changed_stays_stopped_and_it_is_critical(self):
        b, (e,) = self.opened(**{"s3.service": TOUCHED})
        self.assertEqual((e["units"], e["held"], e["touched"]), (UNITS[:3], ["s3.service"], ["s3.service"]))
        self.assertFalse(b.lets("s3.service", 0, 0))
        f = gatebreak.finding(e)
        self.assertEqual(f["sev"], "crit")
        self.assertIn("s3.service", f["detail"])
        self.assertIn("no por su paquete", f["detail"])

    def test_the_ones_that_need_it_later_join_only_if_they_are_of_a_package(self):
        b, _ = self.opened()
        self.broken(b, ["s5.service", "s6.service"], at=100)
        (ask,) = b.settle(self.t + 100)
        self.assertEqual(set(ask["units"]), {"s5.service", "s6.service"})          # por los que ya se miran no pregunta
        b.told({"s5.service": CLEAN, "s6.service": OWN})
        (e,) = b.settle(self.t + 101)
        self.assertEqual((e["action"], e["units"], e["held"]), ("break_join", ["s5.service"], ["s6.service"]))
        self.assertAlmostEqual(e["until"], time.time() + gatebreak.EASE_S - 100, delta=5)     # la hora es la misma para todos
        self.assertEqual(b.units(), {*UNITS[:4], "s5.service"})
        self.broken(b, ["s6.service"], at=200)
        b.settle(self.t + 200)
        b.told({"s6.service": OWN})
        self.assertEqual(b.settle(self.t + 201), [])

    def test_it_ends_by_itself_and_says_what_will_be_stopped_again(self):
        b, _ = self.opened()
        b.note_ran("system.slice/s0.service", "/tmp/x")
        b.note_ran("system.slice/s0.service", "/tmp/x")
        with mock.patch.object(gatebreak.time, "monotonic", lambda: self.t + 2 + gatebreak.EASE_S):
            self.assertEqual(b.units(), frozenset())
            self.assertFalse(b.lets("s0.service", 0, 0))
            (e,) = b.settle()
            self.assertEqual((e["action"], e["units"], e["ran"]), ("break_over", UNITS[:4], [["s0.service", "/tmp/x", 2]]))
            self.assertEqual((b.settle(), b.dump(), b.seen), ([], {}, {}))         # lo de antes no cuenta para otra
        self.assertEqual(gatebreak.finding(e)["sev"], "high")
        self.assertIn("s0.service → /tmp/x", gatebreak.finding(e)["detail"])
        self.assertEqual(gatebreak.finding({**e, "ran": []})["sev"], "low")

    def test_a_person_can_end_it(self):
        b, _ = self.opened()
        b.close(b.at - 1)                                # lo pidió antes de que empezara
        self.assertTrue(b.units())
        b.close(b.at + 1)
        self.assertEqual(b.units(), frozenset())
        (e,) = b.settle()
        self.assertEqual((e["action"], e["asked"]), ("break_over", True))
        self.assertIn("lo pediste tú", gatebreak.finding(e)["detail"])
        self.assertNotIn("lo pediste tú", gatebreak.finding({**e, "asked": False})["detail"])

    def closed(self):
        """La mirada, acabada por una persona."""
        b, _ = self.opened()
        b.close(b.at + 1)
        self.assertEqual([e["action"] for e in b.settle()], ["break_over"])
        self.t = time.monotonic()
        return b

    def refused(self, b, at, units=UNITS[:4]):
        """A quién se le niega entonces, ¿cuenta?; y qué hace el gate."""
        got = {b.note(self.t + at, "system.slice/" + u, 0, 0) for u in units}
        return got, [e["action"] for e in b.settle(self.t + at)]

    def test_what_a_person_ended_is_not_watched_again_by_itself(self):
        b = self.closed()
        week = int(gatebreak.SHUT_S)
        for at in (10, 60, week - 10, 2 * week - 20):                      # mientras les siga haciendo falta
            self.assertEqual(self.refused(b, at), ({False}, []), at)
        self.assertEqual(self.refused(b, 2 * week, UNITS[4:7]), ({True}, []))       # ni suman para otros
        self.assertEqual(self.refused(b, 2 * week, UNITS[7:]), ({True}, ["break_ask"]))
        b.told({u: CLEAN for u in UNITS[4:]})
        self.assertEqual(b.settle(self.t + 2 * week + 1)[0]["units"], UNITS[4:])
        self.assertEqual(b.units() & set(UNITS[:4]), set())
        (over,) = b.settle(self.t + 2 * week + 2 + gatebreak.EASE_S)            # esta acaba sola: no la cerró nadie
        self.assertEqual((over["action"], over.get("asked")), ("break_over", None))
        self.assertEqual(self.refused(b, 3 * week, UNITS[:4])[0], {True})      # una semana entera sin nada

    def test_what_ended_by_itself_counts_again(self):
        b, _ = self.opened()
        # un segundo de más: (t + 1 + EASE_S) - (t + 1) da a veces un poco menos que EASE_S, según el reloj de la máquina
        self.assertEqual(b.settle(self.t + 2 + gatebreak.EASE_S)[0].get("asked"), None)
        self.assertEqual(self.refused(b, gatebreak.EASE_S + 10), ({True}, ["break_ask"]))

    def test_a_restart_does_not_forget_what_a_person_ended(self):
        b = self.closed()
        kept = config.json.loads(config.json.dumps(b.dump()))
        self.assertEqual((set(kept), [r[0] for r in kept["shut"]]), ({"shut"}, UNITS[:4]))
        new = gatebreak.Breaks(kept)
        self.t = time.monotonic()
        self.assertEqual(self.refused(new, 0), ({False}, []))
        self.assertEqual(self.refused(new, gatebreak.SHUT_S - 10), ({False}, []))
        for done, mark, counts in ((gatebreak.SHUT_S + 1, None, True), (0, gatebreak.SHUT_S + 1, True), (0, 60.0, False),
                                   (None, None, False), (True, None, False), (-5, None, False)):
            with mock.patch.object(obstime, "elapsed", lambda m: mark):
                new = gatebreak.Breaks({"shut": [["s0.service", done, {}]]})
            self.assertEqual(new.note(self.t, "system.slice/s0.service", 0, 0), counts, (done, mark))
        for bad in (None, "x", [None, ["a"], 3], {"a": 1}):
            self.assertEqual(gatebreak.Breaks({"shut": bad}).dump(), {})
        many = gatebreak.Breaks({"shut": [[f"u{i}.service", 0, None] for i in range(2 * gatebreak.SHUT_MAX)]})
        self.assertEqual(len(many.dump()["shut"]), gatebreak.SHUT_MAX)
        b, _ = self.opened()
        b._shut = many._shut                             # y lo de otras veces, mientras hay una mirada abierta
        self.assertEqual(len(b.dump()["shut"]), gatebreak.SHUT_MAX)
        b.close(b.at + 1)
        b.settle()
        self.assertEqual([r[0] for r in b.dump()["shut"]][-5:], [f"u{gatebreak.SHUT_MAX - 1}.service", *UNITS[:4]])
        self.assertEqual(len(b.dump()["shut"]), gatebreak.SHUT_MAX)          # el último, siempre

    def test_what_does_not_say_when_is_still_what_a_person_decided(self):
        new = gatebreak.Breaks({"shut": [["s0.service", None, None], ["s1.service", "x", None]]})
        self.assertEqual({new.note(time.monotonic() + 60, u, 0, 0) for u in UNITS[:2]}, {False})
        self.assertEqual([r[1] for r in gatebreak.Breaks({"shut": [["s0.service", None, None]]}).dump()["shut"]], [0])

    def test_it_is_saved_when_it_changes_and_at_most_once_a_day_after(self):
        b, _ = self.opened()
        b.close(b.at + 1)
        before = b.stamp()
        b.settle()
        first = b.stamp()
        self.assertNotEqual(before[4:], first[4:])
        self.t = time.monotonic()
        day = self.t // gatebreak.DAY_S * gatebreak.DAY_S - self.t     # donde empieza ese día
        b.note(self.t + day + gatebreak.DAY_S - 1, "s0.service", 0, 0)
        self.assertEqual(b.stamp(), first)
        b.note(self.t + day + gatebreak.DAY_S, "s0.service", 0, 0)
        self.assertNotEqual(b.stamp(), first)

    def test_a_restart_knows_where_it_was(self):
        """Lo que guarda y lo que toma el siguiente, que pregunta otra vez antes de mirar a nadie (test_0112_gate_sellado)."""
        b, _ = self.opened()
        b.note_ran("s0.service", "/tmp/x")
        kept = config.json.loads(config.json.dumps(b.dump()))

        def goes_on(st, asked=None):
            new = gatebreak.Breaks(st, asked=asked)
            self.assertEqual(new.units(), frozenset())
            got = new.settle()
            return [e["action"] for e in got], sorted(got[0]["units"]) if got else []
        self.assertEqual(goes_on(kept), (["break_ask"], UNITS[:4]))
        self.assertEqual(gatebreak.Breaks(kept).ran, b.ran)
        self.assertEqual(gatebreak.Breaks(kept).dump()["units"], UNITS[:4])
        self.assertEqual(goes_on(kept, asked=b.at + 1), (["break_over"], UNITS[:4]))    # una persona pidió impedir entretanto
        self.assertEqual(goes_on(kept, asked=b.at - 1), (["break_ask"], UNITS[:4]))
        over = (["break_over"], UNITS[:4])
        self.assertEqual(goes_on({**kept, "done": gatebreak.EASE_S + 1}), over)
        with mock.patch.object(obstime, "elapsed", lambda m: gatebreak.EASE_S + 5.0):     # el tiempo parado también cuenta
            self.assertEqual(goes_on(kept), over)
        with mock.patch.object(obstime, "elapsed", lambda m: None):
            self.assertEqual(goes_on({**kept, "done": None}), over)
        for bad in (None, [], {}, {"units": "x"}, {"units": []}):
            self.assertEqual(goes_on(bad), ([], []))

    def test_what_it_remembers_has_a_bound(self):
        b = gatebreak.Breaks()
        for i in range(gatebreak.GROUPS_MAX + 20):
            b.note(self.t, f"u{i}.service", 0, 0)
        self.assertEqual(len(b.seen), gatebreak.GROUPS_MAX)
        for i in range(gatebreak.EACH_MAX + 20):
            b.note(self.t, f"w{i}.service", 33, 33)
            b.note_ran("w.service", f"/tmp/{i}")
        self.assertEqual(len(b.seen["uid:33"]["units"]), gatebreak.EACH_MAX)
        self.assertLessEqual(len(b.settle(self.t)[0]["units"]), gatebreak.ASK_MAX)
        for i in range(gatebreak.RAN_MAX + 20):
            b.note_ran("w.service", f"/tmp/{i}")
        self.assertEqual(len(b.ran), gatebreak.RAN_MAX)


class TheGate(Base):
    def gate(self, breaks=None):
        g = gate.Gate.__new__(gate.Gate)
        g.mode, g.denies, g.breaks, g.cfg, g.root = "prevent", deque(), breaks or gatebreak.Breaks(), {}, ""
        g.queue, g.written, g.storm, g.counts, g.zones, g.tops = deque(), mock.Mock(), None, Counter(), {}, []
        g.policy, g.bpf, g.bpf_denied, g.bpf_polled, g.bpf_beat_why, g.bpf_why = gate.Policy({}, admins=set()), None, 0, -9.0, None, None
        g.apart = types.SimpleNamespace(lets=lambda w: False, asking=lambda: False, held=lambda *a: set())
        g.fd = -1
        return g

    def exec_as(self, g, unit, uid, owner, rule=None):
        f = open(self.d + "/f", "w")
        self.addCleanup(f.close)
        w = {"kind": "service", "unit": unit, "cgroup": f"system.slice/{unit}", **({"rule": rule} if rule else {})}
        said, real = [], os.fstat
        with mock.patch.object(gate, "_fd_path", lambda efd: "/tmp/x"), mock.patch.object(gate, "_uid", lambda pid: uid), \
                mock.patch.object(gate.actorkey, "loginuid", lambda pid: None), \
                mock.patch.object(gate, "decide", lambda *a, **k: (True, "x", dict(w))), \
                mock.patch.object(gate.Gate, "_respond", lambda s, efd, allow: said.append(allow)), \
                mock.patch.object(gate.os, "fstat", lambda fd: types.SimpleNamespace(
                    **{k: getattr(real(fd), k) for k in ("st_dev", "st_ino", "st_mode")}, st_uid=owner)):
            g.handle(f.fileno(), 7)
        return said[0]

    def test_a_general_breakage_from_end_to_end(self):
        g = self.gate()
        for u in UNITS[:4]:
            self.assertFalse(self.exec_as(g, u, 0, 0))
        g.break_poll()
        ask = g.queue[-1]
        self.assertEqual(ask["action"], "break_ask")
        self.patch(gatebreak, "judge", lambda units: {u: CLEAN for u in units})
        self.patch(gatebreak, "recent_packages", lambda now=None: ["libc6"])
        self.patch(selfprotect, "ask_gate", lambda req, timeout=0: g.breaks.told(req["units"], req["packages"]) or {"ok": True})
        self.assertTrue(gatebreak.answer([ask]))
        g.break_poll()
        self.assertEqual((g.mode, g.queue[-1]["action"], g.queue[-1]["packages"]), ("prevent", "break_open", ["libc6"]))
        self.assertTrue(self.exec_as(g, UNITS[0], 0, 0))                       # corre, mirado
        self.assertEqual((g.queue[-1]["action"], g.queue[-1]["watched"]), ("would_deny", True))
        self.assertIn("lo mira por ahora", gate.findings([g.queue[-1]])[0]["detail"])
        self.assertFalse(self.exec_as(g, UNITS[5], 0, 0))                      # lo demás, igual
        self.assertFalse(self.exec_as(g, UNITS[0], 1001, 1001))
        self.assertFalse(self.exec_as(g, UNITS[0], 0, 1001))
        self.assertFalse(self.exec_as(g, UNITS[0], 0, 0, rule="hash"))
        self.assertEqual(g.breaks.ran, {("s0.service", "/tmp/x"): 1})
        g.breaks.close(g.breaks.at + 1)                                        # `arx gate prevent`
        g.break_poll()
        self.assertEqual((g.queue[-1]["action"], g.queue[-1]["asked"]), ("break_over", True))
        for u in UNITS[:4] * 3:
            self.assertFalse(self.exec_as(g, u, 0, 0))
        n = len(g.queue)
        g.break_poll()
        self.assertEqual((len(g.queue), g.breaks.units()), (n, frozenset()))   # ni pregunta ni vuelve a mirarlos

    def test_the_kernel_and_fanotify_read_the_same_list(self):
        """Para cada servicio y momento: el mapa del núcleo no lo lleva si y solo si fanotify lo deja correr."""
        b, _ = self.opened(**{"s3.service": TOUCHED})
        g = self.gate(b)
        g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm"}}
        got = {}
        g.bpf = types.SimpleNamespace(set_zones=lambda z: None, protect=lambda cgs: got.update(now=set(cgs.values())), protected={},
                                      pinned=None)
        g._bpf_pin = lambda: None
        g._kernel_users = lambda: set()
        self.patch(gate, "kernel_zone_devs", lambda z: [])
        self.patch(unitpath, "running", lambda root, levels=(): [(f"system.slice/{u}", u) for u in UNITS])
        self.patch(selfprotect, "_cg_stat", lambda p, ns=True: types.SimpleNamespace(st_ino=hash(p)))
        for later in (0, 10, gatebreak.EASE_S - 2, gatebreak.EASE_S + 2):
            with mock.patch.object(gatebreak.time, "monotonic", lambda: self.t + 1 + later):
                g.bpf_sync()
                watched = {u for u in UNITS if b.lets(f"system.slice/{u}", 0, 0)}
                self.assertEqual(set(UNITS) - got["now"], watched, later)
                self.assertEqual(len(watched), 3 if later < gatebreak.EASE_S else 0)

    def test_the_kernel_map_changes_when_the_list_does(self):
        g = self.gate()
        g.bpf, synced = object(), []
        g.bpf_sync = lambda: synced.append(g.breaks.units())
        self.broken(g.breaks)
        g.break_poll()
        self.assertEqual(synced, [])
        g.breaks.told({u: CLEAN for u in UNITS[:4]})
        g.break_poll()
        g.break_poll()
        self.assertEqual(synced, [frozenset(UNITS[:4])])

    def test_what_the_kernel_denies_counts_with_its_account(self):
        g = self.gate()
        rows = [{"unit": u, "uid": 0, "owner": 0, "n": 2, "ino": 5} for u in UNITS[:4]] + \
               [{"unit": "s5.service", "uid": None, "owner": None, "n": 1, "ino": 5},
                {"unit": "s6.service", "uid": 1001, "owner": 1001, "n": 1, "ino": 5},
                {"unit": None, "uid": 0, "owner": 0, "n": 1, "ino": 5},
                {"unit": "user-1002.slice", "uid": 0, "owner": 0, "n": 1, "ino": 5}]
        g.bpf = types.SimpleNamespace(beat=lambda: None, denials=lambda: rows)
        g.bpf_poll()
        self.assertEqual(set(g.breaks.seen), {f"unit:{u}" for u in UNITS[:4]})
        self.assertEqual({k[0] for _, k in g.denies}, {*(("unit", u) for u in UNITS[:4]), ("?", None), ("user", 1001),
                                                       ("unit", "?"), ("user", 1002)})
        self.assertEqual(g.queue[0]["who"]["uid"], 0)
        self.assertNotIn("uid", g.queue[4]["who"])

    def test_a_person_ends_it_with_the_command(self):
        """`arx gate prevent` cuando ya impide: acaba en el acto, sin repasar lo que se observó."""
        st = {"watching": self.opened()[0].shown(), "avalanche": {"at": 1}, "otra": 1}
        config.write_json(gate._state_path(), st)
        gate._append_events([{"at": time.time(), "path": "/tmp/x", "who": {"kind": "service", "unit": "s0.service"},
                              "action": "would_deny", "watched": True}])
        said = io.StringIO()
        for name, value in (("_hardening_free", lambda: True), ("_restart_gate", lambda: None), ("_set", lambda **kw: None)):
            self.patch(gate_cli, name, value)
        self.patch(guard, "mode_seen", lambda: True)
        self.patch(gate, "effective_mode", lambda *a: "prevent")
        self.patch(config, "load_config", lambda: {"gate": {"mode": "prevent"}})
        with contextlib.redirect_stdout(said):
            gate_cli.run(types.SimpleNamespace(gate_cmd=None))
            self.assertIn("s0.service, s1.service", said.getvalue())
            self.assertEqual(gate_cli.run(types.SimpleNamespace(gate_cmd="prevent", force=False)), 0)
        got = config.read_json(gate._state_path(), {})
        self.assertEqual((set(got), got["otra"]), ({"otra", "prevent_asked"}, 1))
        self.assertAlmostEqual(got["prevent_asked"], time.time(), delta=5)

    def test_only_the_guard_answers(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        told = []
        k.units_told, k.accts = lambda units, packages: told.append((units, packages)), {}
        req = {"units": {"a.service": CLEAN}, "packages": ["x"]}
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), self.assertRaises(AttributeError):
            k._dispatch("units_told", req, 5)            # va a la respuesta de quien solo pregunta el estado, que este no tiene
        self.assertEqual(told, [])
        with mock.patch.object(selfprotect, "is_service", lambda pid: True):
            self.assertEqual(k._dispatch("units_told", req, 5), {"ok": True})
        self.assertEqual(told, [({"a.service": CLEAN}, ["x"])])

    def test_the_guard_answers_in_its_sweep_and_wakes_up_for_it(self):
        gate._append_events([{"at": 1, "action": "break_ask", "units": ["a.service"]}])
        asked = []
        self.patch(gatebreak, "judge", lambda units: {u: OWN for u in units})
        self.patch(gatebreak, "recent_packages", mock.Mock(side_effect=OSError))
        self.patch(selfprotect, "ask_gate", lambda req, timeout=0: asked.append(req))
        self.patch(gate, "health_findings", lambda: [])
        self.assertEqual(guard._gate_findings(), [])
        self.assertEqual(asked, [{"op": "units_told", "units": {"a.service": OWN}, "packages": []}])
        self.assertEqual(guard._gate_findings(), [])
        self.assertEqual(len(asked), 1)
        self.assertFalse(gatebreak.answer([{"action": "denied"}]))
        for action in ("break_ask", "break_open"):
            self.assertIn(f'"action": "{action}"'.encode(), gate.WAKE_ACTIONS)


class TheFindings(Base):
    def test_what_each_one_says(self):
        e = {"action": "break_open", "units": UNITS[:4], "until": 0, "packages": ["libc6", "nginx"], "touched": [], "held": []}
        f = gatebreak.finding(e)
        self.assertEqual((f["kind"], f["sev"]), ("gate_avalanche", "high"))
        self.assertIn("después de un cambio de paquetes: libc6, nginx", f["detail"])
        self.assertIn("s0.service", f["detail"])
        self.assertEqual(response.classify(f)["tier"], 0)
        j = gatebreak.finding({**e, "action": "break_join", "units": ["s5.service"]})
        self.assertEqual((j["sev"], "libc6" in j["detail"]), ("high", False))
        self.assertEqual(gatebreak.finding({**e, "action": "break_join", "touched": ["s5.service"]})["sev"], "crit")
        self.assertEqual(len({x["fp_key"] for x in (f, j, gatebreak.finding({**e, "action": "break_over"}))}), 3)
        many = gatebreak.finding({**e, "units": [f"u{i}.service" for i in range(30)]})
        self.assertIn("y 24 más", many["detail"])


class OfWhichPackage(Base):
    """Lo que el guardián dice de cada unidad."""

    def host(self, unit, drops=(), owners=None, altered=(), at=None):
        frag = self.d + "/" + unit
        for p in (frag, *drops):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "a"):
                pass
        owners = {frag: "nginx"} if owners is None else owners
        checker = types.SimpleNamespace(owner=owners.get)
        self.patch(provenance, "_unit_files", lambda u: (frag, list(drops)) if u == unit else ("", []))
        self.patch(provenance, "intact", lambda p, pkg: p not in altered)
        self.patch(pkgtx, "Checker", lambda: checker)
        self.patch(pkgtx, "transaction", lambda pkg, ts: {"t0": ts} if at else None)
        return gatebreak.judge([unit], time.time() + 10).get(unit)

    def test_the_file_of_its_package_and_nothing_else(self):
        self.assertEqual(self.host("a.service", at=True), CLEAN)                       # recién actualizado por su paquete
        self.assertEqual(self.host("a.service"), {"clean": True, "touched": True})     # cambió, y no fue su paquete
        self.assertEqual(self.host("a.service", altered=(self.d + "/a.service",), at=True), TOUCHED)
        self.assertEqual(self.host("a.service", owners={}, at=True), TOUCHED)
        with mock.patch.object(gatebreak, "TOUCHED_S", 5):
            self.assertEqual(self.host("a.service", owners={}), OWN)                   # lleva ahí tiempo
        self.assertEqual(gatebreak.judge(["otra.service"]), {})                        # sin fichero que mirar, no se dice nada

    def test_what_someone_added_to_it(self):
        drop = self.d + "/a.service.d/x.conf"
        both = {self.d + "/a.service": "nginx", drop: "nginx-extra"}
        self.assertEqual(self.host("a.service", (drop,), both, at=True), CLEAN)        # también de un paquete
        self.assertEqual(self.host("a.service", (drop,), at=True), TOUCHED)
        with mock.patch.object(gatebreak, "TOUCHED_S", 5):
            self.assertEqual(self.host("a.service", (drop,)), OWN)
        with mock.patch.object(provenance, "_is_arx_dropin", lambda p, text: p == drop):
            self.assertEqual(self.host("a.service", (drop,), at=True), CLEAN)          # de Arx
        control = self.d + "/system.control/a.service.d/50-CPUQuota.conf"
        self.assertEqual(self.host("a.service", (control,), at=True), CLEAN)

    def test_a_failure_says_nothing_of_that_one(self):
        self.patch(provenance, "_unit_files", mock.Mock(side_effect=OSError))
        self.assertEqual(gatebreak.judge(["a.service", "no es una unidad"]), {})

    def test_what_the_package_manager_did_lately(self):
        now = 10_000.0
        self.patch(pkgtx, "windows", lambda: {"a": [{"t0": 1.0, "t1": 2.0}], "b": [{"t0": 9000.0, "t1": 9001.0}],
                                              "c": [{"t0": 9990.0, "t1": None}], "d": [{"t0": 1, "t1": 2}, {"t0": 9500, "t1": 9600}]})
        self.assertEqual(gatebreak.recent_packages(now), ["c", "d", "b"])


class InTheKernel(unittest.TestCase):
    """El programa del gate, en un intérprete: a quién apunta lo que niega."""
    NOW = 10_000 * 10 ** 9

    class Vm(VM):
        uid = 33

        def helper(self, n, r):
            if n == bpflsm.HELPER_UID_GID:
                return 1005 << 32 | self.uid
            if n not in (bpflsm.HELPER_MAP_LOOKUP, bpflsm.HELPER_MAP_UPDATE) or r[1][1] != 7:
                return super().helper(n, r)
            m, key = self.maps[7], tuple(self.mem.get(r[2] + i) for i in (0, 8, 12))
            if n == bpflsm.HELPER_MAP_LOOKUP:
                return m["d"].get(key, 0)
            a = self.alloc(24)
            for i in (0, 8, 16):
                self.mem[a + i] = self.mem[r[3] + i]
            m["d"][key] = a
            return 0

    def run_as(self, *whos, beat=True):
        vm, ctx = kernel(self.NOW, self.NOW - 1 if beat else 1)
        vm.__class__ = self.Vm
        vm.maps[7] = {"vs": 24, "d": {}}
        off = {**OFF, "i_uid": 4}
        for uid, owner, ino in whos:
            vm.uid = uid
            vm.mem[0x4000 + 4], vm.mem[0x4000 + 64] = owner, ino
            self.assertEqual(vm.run(bpflsm.program(off, 3, 4, 5, 6, by_fd=7), ctx), -bpflsm.EPERM if beat else 0)
        read = {k: tuple(vm.mem[a + i] for i in (0, 8, 16)) for k, a in vm.maps[7]["d"].items()}
        total = {k: vm.mem[a] for k, a in vm.maps[4]["d"].items()}
        return read, total

    def test_each_account_apart_with_the_owner_of_the_file(self):
        by, total = self.run_as((33, 0, 1), (33, 33, 2), (0, 0, 3))
        self.assertEqual(by, {(77, 33, 0): (2, 2, 33), (77, 0, 0): (1, 3, 0)})
        self.assertEqual(total, {77: 3})                       # y el total de siempre
        self.assertEqual(self.run_as((33, 0, 1), beat=False), ({}, {}))

    def test_every_instruction_is_reached(self):
        self.assertTrue(reachable(bpflsm.program({**OFF, "i_uid": 4}, 3, 4, 5, 6, by_fd=7)))
        self.assertLess(len(bpflsm.program({**OFF, "i_uid": 4}, 3, 4, 5, 6, by_fd=7)) // 8, 120)

    def test_both_maps_together(self):
        cg = struct.pack("<Q", 7)

        def rows(denied, by, owed=None):
            return bpflsm._denial_rows([(cg, struct.pack("<QQ", n, i)) for n, i in denied],
                                       [(struct.pack("<QII", 7, u, 0), struct.pack("<QQQ", n, i, o)) for u, n, i, o in by], owed)
        a, b = {"cgroup": 7, "n": 2, "ino": 9, "uid": 33, "owner": 0}, {"cgroup": 7, "n": 1, "ino": 5, "uid": None, "owner": None}
        self.assertEqual(rows([(2, 9)], [(33, 2, 9, 0)]), [a])
        self.assertEqual(rows([(3, 5)], [(33, 2, 9, 0)]), [a, b])                  # una sin cuenta: se dice que no se sabe
        self.assertEqual(rows([(1, 5)], []), [b])
        self.assertEqual(rows([], [(33, 2, 9, 0)]), [a])
        owed = {}                                                                  # leyendo en marcha
        self.assertEqual(rows([(1, 9)], [], owed), [])                             # el programa aún no apuntó el segundo
        self.assertEqual(rows([], [(33, 1, 9, 0)], owed), [{**a, "n": 1}])
        self.assertEqual((rows([], [(33, 1, 9, 0)], owed), rows([(1, 9)], [], owed), owed), ([{**a, "n": 1}], [], {}))
        self.assertEqual((rows([(1, 5)], [], owed), rows([], [], owed), rows([], [], owed), owed), ([], [b], [], {}))

    def test_a_set_of_before_has_no_accounts(self):
        closed = []
        maps = {3: {struct.pack("<Q", 7): struct.pack("<QQ", 4, 9)}, 4: {struct.pack("<QII", 7, 0, 0): struct.pack("<QQQ", 4, 9, 0)}}
        with mock.patch.object(bpflsm, "_gate_denied_fd", lambda p: 3), mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 1}), \
                mock.patch.object(bpflsm, "map_items", lambda fd, *a: maps[fd]), \
                mock.patch.object(bpflsm.os, "close", closed.append):
            for by, uid in ((None, None), (4, 0)):
                with mock.patch.object(bpflsm, "gate_map_fd", lambda p, name: by):
                    ((row,), _mid) = bpflsm.stale_denials("/p")
                self.assertEqual((row["n"], row["uid"]), (4, uid))
        self.assertEqual(closed, [3, 3, 4])


if __name__ == "__main__":
    unittest.main()

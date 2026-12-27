"""0.1.3 · the life key: each process of Arx has a key that only exists in its memory, the witness knows it by it, and what
ends in order says so. The same stories for the relay (tools/network-worker) and for `arx witness serve`.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, consensus, ed25519  # noqa: E402
from arx.modules import doctor, extanchor, gatesign, life, response, selfprotect, witness  # noqa: E402
from arx.modules import setup as wizard  # noqa: E402
from arx.modules import witness_cli as wcli  # noqa: E402
import life_vectors  # noqa: E402
from _nohost import no_installed_arx  # noqa: E402
import test_0112_gatesign as gs  # noqa: E402
import test_030_witness as w030  # noqa: E402

BOOTS = ["a1" * 16, "b2" * 16, "c3" * 16]


def quiet_out(fn, *a, **kw):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        r = fn(*a, **kw)
    return r, out.getvalue()


def groups(case, kills):
    """Los grupos de memoria de Arx, de mentira: lo que cuenta el suyo y lo que cuenta el del mantenimiento."""
    n = [kills, 0]

    def read(path):
        got = n[1] if "arx-maintenance.slice" in path else n[0]
        return None if got is None else f"low 0\noom 9\noom_kill {got}\noom_group_kill 0\n"
    p = mock.patch("arx.modules.vitals._cg_read", read)
    p.start()
    case.addCleanup(p.stop)
    return n


class Process:
    """El guardián sin gate: arranca, acaba en orden o de golpe, y puede volver con otro arranque del sistema."""

    def boot(self, i: int) -> None:
        self._boot[0] = BOOTS[i]

    def process(self) -> None:
        """Este proceso hace de guardián, y lo que cambie se devuelve al acabar."""
        self._boot = [BOOTS[0]]
        held = (life._LOCAL[0], life._GUARD[0], life.LEAVING[0], list(life._told), dict(extanchor._pulse))

        def back():
            life._LOCAL[0], life._GUARD[0], life.LEAVING[0] = held[:3]
            life._told[:] = held[3]
            extanchor._pulse.clear()
            extanchor._pulse.update(held[4])
        self.addCleanup(back)
        p = mock.patch.object(life, "boot_print", lambda: self._boot[0])
        p.start()
        self.addCleanup(p.stop)
        self.start_arx()
        life._told.clear()

    def start_arx(self) -> None:
        life._LOCAL[0] = None
        life.LEAVING[0] = None
        life.guard_here()
        witness.set_source("service")
        extanchor._pulse.update(next=0.0, last=None, hot=None, fails=0, skew=0, off=False)

    def copy(self) -> dict:
        s = config.state_dir()
        return {p: p.read_bytes() for p in s.rglob("*") if p.is_file()}

    def restore(self, was: dict) -> None:
        for p in config.state_dir().rglob("*"):
            if p.is_file() and p not in was:
                p.unlink()
        for p, raw in was.items():
            p.write_bytes(raw)


class Rules(unittest.TestCase):
    def test_the_file_the_relay_reads_is_what_these_rules_say(self):
        self.assertEqual(life_vectors.FILE.read_text(encoding="utf-8"), life_vectors.text(),
                         "python3 tests/life_vectors.py")

    def test_silence_alone_is_never_critical(self):
        rec = {"seen": 0, "quiet": 0}
        self.assertIsNone(life.quiet(dict(rec), 900 + 899, 900, 0, True))
        self.assertEqual(life.quiet(dict(rec), 900 + 900, 900, 0, True)["sev"], "med")
        self.assertEqual(life.quiet(dict(rec), 10 ** 8, 900, 0, False)["sev"], "med")
        self.assertEqual(life.quiet(dict(rec), 10 ** 8, 900, 0, True)["sev"], "high")
        self.assertIsNone(life.quiet(dict(rec), 10 ** 8, 900, 10 ** 8, True))     # el que escucha acaba de volver

    def test_every_event_has_words_and_advice_in_both_languages(self):
        from arx import i18n
        evs = [{"t": t, "sev": "med", "at": 7200, "from": 60, "why": "reboot", "who": w, "others": True, "was": 1}
               for t in ("first", "bye", *life.KINDS, "quiet") for w in ("gate", "guard")]
        said = {}
        for lang in ("en", "es"):
            with mock.patch.object(i18n, "lang", lambda code=lang: code):
                said[lang] = [life.said(e) for e in evs]
        self.assertTrue(all(said["en"]) and all(said["es"]))


class OwnDir(Process, unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(d / "s"), "ARX_CONFIG_DIR": str(d / "c")})
        p.start()
        self.addCleanup(p.stop)
        for x in "sc":
            (d / x).mkdir()
        no_installed_arx(self)
        self.process()


class OnDisk(OwnDir):
    ASK = {"to": "relay", "nonce": "", "since": 0}

    def test_the_key_is_never_written(self):
        me = life.local()
        me.mark(self.ASK)
        me.farewell("package")
        raw = b"".join(self.copy().values())
        for form in (me._seed, me._seed.hex().encode()):
            self.assertNotIn(form, raw)
        self.assertIn(me.pub.encode(), raw)
        self.assertNotIn(me._seed.hex(), repr(me.__dict__.get("pub")) + repr(me))

    def test_the_last_one_is_written_with_the_disk_at_rest(self):
        me = life.local()
        config.disk_rest(True)
        self.addCleanup(config.disk_rest, False)
        self.assertFalse(me.save())
        self.assertEqual(me.why_not, "EROFS")
        self.assertTrue(me.farewell("reboot"))
        self.assertEqual([b["bye"]["why"] for b in life.read()["byes"]], ["reboot"])
        self.assertIsNone(life.unsaid())

    def test_with_its_directory_gone_it_is_noted_and_the_next_one_counts_it(self):
        me = life.local()
        with mock.patch.object(me, "_here", lambda: False):
            said = quiet_out(me.farewell, "reboot")
        self.assertFalse(said[0])
        self.assertIn("ENOENT", said[1])
        self.assertEqual(life.read()["byes"], [])
        got = life.unsaid()
        self.assertEqual((got["count"], got["why"], got["e"]), (1, "reboot", "ENOENT"))
        self.start_arx()
        nxt = life.local()
        self.assertEqual((nxt.unsaid["n"], nxt.unsaid["count"]), (me.n, 1))
        self.assertEqual(life._read_note(), {})                   # ya está en el disco
        self.assertEqual(life.unsaid()["count"], 1)
        with mock.patch.object(config, "write_json", side_effect=OSError(28, "x")):
            quiet_out(nxt.farewell, "package")
        self.start_arx()
        self.assertEqual(life.local().unsaid["count"], 1)         # sin poder dejar ni la nota no se cuenta

    def test_the_ones_that_could_not_be_saved_add_up_and_expire(self):
        for _ in range(2):
            me = life.local()
            with mock.patch.object(me, "_here", lambda: False):
                quiet_out(me.farewell, "reboot")
            self.start_arx()
        life.local()
        self.assertEqual(life.unsaid()["count"], 2)
        self.assertIsNone(life.unsaid(time.time() + life.UNSAID_S + 60))

    def test_a_goodbye_that_gets_there_later_takes_the_note_away(self):
        me = life.local()
        with mock.patch.object(me, "_here", lambda: False):
            quiet_out(me.farewell, "reboot")
        self.assertEqual(life.unsaid()["e"], "ENOENT")
        self.assertTrue(me.farewell("reboot"))
        self.assertIsNone(life.unsaid())

    def test_the_one_before_that_left_nothing_is_told(self):
        self.assertIsNone(life.unsaid())
        life.local()
        self.assertIsNone(life.unsaid())                          # la primera no tiene otra antes
        self.start_arx()
        life.local().farewell("package")
        got = life.unsaid()
        self.assertEqual((got["n"], got["e"]), (1, ""))
        self.start_arx()
        life.local()
        self.assertIsNone(life.unsaid())

    def test_what_the_disk_says_of_them_is_read_with_care(self):
        for raw in (None, [], {"n": "1"}, {"n": -1, "count": True}, {"n": 1, "e": "a b\n", "why": "raro"}):
            got = life._unsaid(raw)
            self.assertEqual((got["count"], got["e"], got["why"]), (0, "", ""))

    def test_each_process_has_its_number_and_its_key(self):
        a = life.local()
        self.start_arx()
        b = life.local()
        self.assertEqual(b.n, a.n + 1)
        self.assertNotEqual(a.pub, b.pub)

    def test_a_goodbye_goes_with_the_next_process(self):
        life.local().farewell("package")
        self.start_arx()
        m = life.local().mark(self.ASK)
        self.assertEqual([b["bye"]["why"] for b in m["life"]["byes"]], ["package"])
        self.assertIsNotNone(life.open_mark(m["life"], m["lsig"], "relay"))

    def test_the_mark_of_the_one_that_leaves_carries_its_own_goodbye(self):
        me = life.local()
        self.assertEqual(me.mark({**self.ASK, "since": me.n})["life"]["byes"], [])
        got = life.dress({"ask": {**self.ASK, "since": me.n}}, "package")["life"]
        self.assertEqual(([b["bye"]["n"] for b in got["byes"]], got["away"]["why"]), ([me.n], "package"))

    def test_a_goodbye_that_reached_the_disk_after_the_next_process_started_still_counts(self):
        old = life.local()
        self.start_arx()
        new = life.local()
        old.farewell("reboot")
        self.assertEqual([b["bye"]["n"] for b in new.mark(self.ASK)["life"]["byes"]], [old.n])
        self.assertEqual(life.read()["n"], new.n)                 # el número del que está no retrocede

    def test_a_goodbye_with_another_seal_is_not_presented(self):
        life.local().farewell("package")
        d = life.read()
        d["byes"][0]["seal"] = "0" * 128
        config.write_json(config.state_dir() / life.STATE, d)
        self.start_arx()
        self.assertEqual(life.local().mark(self.ASK)["life"]["byes"], [])

    def test_the_end_of_the_guardian_in_order_leaves_its_goodbye_once(self):
        me = life.local()
        life.ended()
        life.ended()
        self.assertEqual([b["bye"]["why"] for b in me.byes], ["restart"])

    def test_a_mark_is_only_for_who_asked(self):
        m = life.local().mark({**self.ASK, "to": "ab" * 16})
        self.assertIsNone(life.open_mark(m["life"], m["lsig"], "relay"))
        self.assertIsNone(life.open_mark({**m["life"], "seq": 9}, m["lsig"], "ab" * 16))
        for bad in (None, "", "../x", "A" * 40):
            with self.assertRaises(ValueError):
                life.local().mark({"to": bad})

    def test_a_disk_that_does_not_take_it_does_not_stop_the_beat(self):
        with mock.patch.object(config, "write_json", side_effect=OSError(28, "full")):
            m = life.local().mark(self.ASK)
        self.assertEqual(m["life"]["n"], 1)
        life.local().mark(self.ASK)
        self.assertEqual(life.read()["n"], 1)                     # en cuanto cabe, se guarda

    def test_out_of_memory_is_what_the_group_of_arx_counts(self):
        kills = groups(self, 2)
        life.local()
        self.start_arx()
        self.assertFalse(life.local().oom)                        # las de antes no explican esta
        kills[0] = 3
        self.start_arx()
        self.assertTrue(life.local().oom)
        kills[0], kills[1] = 4, 1                                 # la del mantenimiento, con su propio tope
        self.start_arx()
        self.assertFalse(life.local().oom)
        kills[0] = 5
        life.local().mark(self.ASK)                               # la de un proceso auxiliar: ya contada
        self.start_arx()
        self.assertFalse(life.local().oom)
        kills[0] = 6
        self.boot(1)
        self.start_arx()
        self.assertFalse(life.local().oom)                        # otro arranque del sistema, otra cuenta
        kills[0] = None
        self.start_arx()
        self.assertFalse(life.local().oom)

    def test_out_of_memory_said_in_order_is_not_said_again(self):
        kills = groups(self, 0)
        life.local().farewell("memory")
        kills[0] = 1
        self.start_arx()
        self.assertFalse(life.local().oom)

    def test_taking_arx_away_is_not_a_stop_like_any_other(self):
        run = config.state_dir()
        marks = {"PLANNED_STOP": run / "planned", "UPGRADE_ACTIVE": run / "upgrade"}
        for name, path in marks.items():
            p = mock.patch.object(selfprotect, name, str(path))
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(life.say("off")["why"], "off")
        marks["PLANNED_STOP"].write_text("", newline="\n")
        self.assertEqual(life.say("off"), {"why": "remove", "until": None})
        self.assertEqual(life.say("unlocked")["why"], "remove")
        self.assertEqual(life.say("memory")["why"], "memory")
        marks["UPGRADE_ACTIVE"].write_text("", newline="\n")
        self.assertEqual(life.say("package")["why"], "package")
        self.assertEqual(len(life.local().byes), 1)


class Relay:
    """El relevo, con las reglas de life.py y las respuestas de tools/network-worker."""

    def __init__(self, now):
        self.now, self.rec, self.i, self.down, self.drop, self.bodies, self.alerts = now, None, 0, False, 0, [], True

    def post(self, url, body, timeout=0):
        self.bodies.append(body)
        if self.down:
            raise OSError("no route")
        obj = consensus.unseal(body, body["node"])
        t = int(self.now())
        if abs(obj["at"] - t) > 300:
            return 401, {"error": "stale", "server_time": t}
        m = life.open_mark(obj["life"], obj["lsig"], life.RELAY)
        if m is None:
            return 400, {"error": "life"}
        self.i += 1
        rec, evs, how = life.judge(self.rec, m, t, f"{self.i:032x}")
        life.note(rec, evs)
        self.rec = rec
        if self.drop:
            self.drop -= 1
            raise OSError("the answer was lost")
        return 200, {"ok": True, "again": how == "again", "nonce": rec["nonce"], "n": rec["n"], "every": 900,
                     "alerts": self.alerts, "last": rec["evn"],
                     "saw": [e for e in rec["ev"] if e["i"] > obj["ack"] and e["t"] != "first"]}


class ToTheRelay(OwnDir):
    def setUp(self):
        super().setUp()
        self.clock = [float(int(time.time()))]
        self.mono = [1000.0]
        self.relay = Relay(lambda: self.clock[0])
        self.said = []
        for p in (mock.patch.object(extanchor, "_mono", lambda: self.mono[0]),
                  mock.patch.object(extanchor, "_post", self.relay.post),
                  mock.patch.object(life.time, "time", lambda: self.clock[0] + self.off[0])):
            p.start()
            self.addCleanup(p.stop)
        response.record({"kind": "incident", "sev": "low", "detail": "algo"})

    off = [0.0]

    def pulse(self, **kw):
        return extanchor.pulse({}, tell=lambda evs, who: self.said.extend(f"{e['t']}:{e['sev']}" for e in evs), **kw)

    def after(self, s):
        self.clock[0] += s
        self.mono[0] += s

    def test_beats_go_every_quarter_of_an_hour_and_only_then(self):
        self.assertTrue(extanchor.pulse_due({}))
        self.assertTrue(self.pulse()["ok"])
        self.assertFalse(extanchor.pulse_due({}))
        self.after(800)
        self.assertFalse(extanchor.pulse_due({}))
        self.after(150)
        self.assertTrue(extanchor.pulse_due({}))
        self.assertTrue(self.pulse()["ok"])
        self.assertEqual(self.said, [])
        self.assertTrue(extanchor.status({})["life"]["alerts"])

    def test_the_body_has_no_address_name_or_content(self):
        import socket
        self.pulse()
        raw = json.dumps(self.relay.bodies)
        self.assertNotIn("algo", raw)
        self.assertNotIn(f'"{socket.gethostname()}"', raw)
        self.assertNotIn(extanchor.load()["life"]["key"], raw)   # la clave de consulta, solo su resumen

    def test_something_grave_brings_the_beat_forward(self):
        self.pulse()
        with mock.patch.object(extanchor, "_hot_seq", lambda: 77):
            self.after(60)
            self.assertFalse(extanchor.pulse_due({}))
            self.after(300)
            self.assertTrue(extanchor.pulse_due({}))
            self.pulse()
            self.after(400)
            self.assertFalse(extanchor.pulse_due({}))

    def test_off_with_the_same_option(self):
        cfg = {"log": {"public_anchor": False}}
        self.assertFalse(extanchor.pulse_due(cfg))
        self.assertEqual(extanchor.pulse(cfg)["why"], "disabled")
        self.assertEqual(self.relay.bodies, [])

    OFF = {"log": {"public_anchor": False}}

    def last_away(self):
        return consensus.unseal(self.relay.bodies[-1], self.relay.bodies[-1]["node"])["life"].get("away")

    def test_turned_off_says_once_that_it_was_the_last_call(self):
        self.pulse()
        self.after(60)
        self.assertTrue(extanchor.pulse_due(self.OFF))
        self.assertTrue(extanchor.pulse(self.OFF)["ok"])
        self.assertEqual(self.last_away(), {"why": "optout", "until": 0})
        self.assertIsNone(life.quiet(self.relay.rec, int(self.clock[0]) + 5 * 86400, 900, 0, True))
        for _ in range(2):                                        # ni en el acto ni con el proceso siguiente
            self.after(86400)
            self.assertFalse(extanchor.pulse_due(self.OFF))
            self.assertEqual(extanchor.pulse(self.OFF)["why"], "disabled")
            self.start_arx()
        self.assertEqual(life.local().byes, [])                   # no es la despedida del proceso
        self.assertTrue(extanchor.pulse_due({}))                  # encendida otra vez, llama
        self.pulse()
        self.assertEqual(self.said, ["bye:info"])
        self.assertTrue(extanchor.pulse_due(self.OFF))

    def test_turned_off_without_network_is_said_when_there_is(self):
        self.pulse()
        self.relay.down = True
        self.assertFalse(extanchor.pulse(self.OFF)["ok"])
        self.assertFalse(extanchor.pulse_due(self.OFF))
        self.relay.down = False
        self.after(900)
        self.assertTrue(extanchor.pulse_due(self.OFF))
        self.assertTrue(extanchor.pulse(self.OFF)["ok"])
        self.assertFalse(extanchor.pulse_due(self.OFF))

    def test_turned_off_only_calls_with_the_reason_in_the_mark(self):
        self.pulse()
        n, was = len(self.relay.bodies), life.dress
        with mock.patch.object(life, "dress", lambda o, why: was(o)):        # quien sella aún no lo tiene por apagado
            self.assertFalse(extanchor.pulse(self.OFF)["ok"])
        self.assertEqual(len(self.relay.bodies), n)
        self.after(900)
        self.assertTrue(extanchor.pulse(self.OFF)["ok"])

    def test_turned_off_and_leaving_makes_no_call(self):
        self.pulse()
        n = len(self.relay.bodies)
        self.assertEqual(extanchor.pulse(self.OFF, leaving="package")["why"], "disabled")
        self.assertEqual(len(self.relay.bodies), n)

    def test_a_full_relay_is_asked_later_and_later(self):
        waits = []
        for _ in range(8):
            self.assertFalse(self.pulse(post=lambda u, b: (429, {"error": "limit"}))["ok"])
            waits.append(extanchor._pulse["next"] - self.mono[0])
            self.after(waits[-1])
        self.assertGreaterEqual(min(waits), 0.48 * 1800)
        self.assertGreater(min(waits[-3:]), 2.5 * 3600)
        self.assertLessEqual(max(waits), 6.2 * 3600)
        self.assertEqual(len(set(waits)), 8)                      # con azar: no todos los servidores a la vez

    def test_a_server_the_relay_knows_is_not_put_off_for_hours(self):
        self.pulse()
        for _ in range(8):
            self.assertFalse(self.pulse(post=lambda u, b: (429, {"error": "limit"}))["ok"])
            self.assertLessEqual(extanchor._pulse["next"] - self.mono[0], 1.04 * 900)
            self.after(900)

    def test_an_hour_without_network_is_the_same_life(self):
        self.pulse()
        self.relay.down = True
        n = 0
        for _ in range(120):
            self.after(30)
            if extanchor.pulse_due({}):
                n += 1
                self.assertFalse(self.pulse()["ok"])
        self.assertLess(n, 10)                                    # sin red, cada vez más espaciado
        self.assertTrue(extanchor.status({})["life"]["error"])
        self.relay.down = False
        self.after(900)
        self.assertTrue(self.pulse()["ok"])
        self.assertEqual(self.said, [])
        self.assertIsNone(extanchor.status({})["life"].get("error"))

    def test_a_lost_answer_does_not_count_as_another_process(self):
        self.pulse()
        self.after(900)
        self.relay.drop = 1
        self.assertFalse(self.pulse()["ok"])
        self.after(60)
        self.assertTrue(self.pulse()["ok"])
        self.assertEqual(self.said, [])

    def test_a_clock_that_jumped_uses_the_hour_of_the_relay(self):
        self.pulse()
        self.after(900)
        with mock.patch.object(ToTheRelay, "off", [86400.0 * 40]):
            self.assertTrue(self.pulse()["ok"])
            self.after(900)
            before = len(self.relay.bodies)
            self.assertTrue(self.pulse()["ok"])
            self.assertEqual(len(self.relay.bodies), before + 1)  # la segunda vez ya sabe la hora
        self.assertEqual(self.said, [])

    def test_an_order_about_the_channel_goes_with_the_hour_of_the_relay(self):
        ats = []

        def post(url, body, timeout=0):
            at = consensus.unseal(body, body["node"])["at"]
            ats.append(at)
            now = int(self.clock[0]) + 5000
            return (200, {"ok": True}) if at == now else (401, {"error": "stale", "server_time": now})
        self.assertEqual(extanchor.alerts("test", post)[0], 200)
        self.assertEqual(len(ats), 2)
        self.assertEqual(extanchor.alerts("test", lambda u, b: (401, {"error": "x"}))[0], 401)

    def test_an_older_relay_is_asked_seldom(self):
        self.assertFalse(self.pulse(post=lambda u, b: (404, {"error": "not found"}))["ok"])
        self.after(3600)
        self.assertFalse(extanchor.pulse_due({}))
        self.after(5 * 3600 + 900)
        self.assertTrue(extanchor.pulse_due({}))

    def test_two_at_once_do_not_wait_for_each_other(self):
        self.assertTrue(extanchor._plock.acquire(timeout=0))
        try:
            self.assertEqual(self.pulse()["why"], "busy")
        finally:
            extanchor._plock.release()

    def test_a_restart_that_was_said_is_only_noted(self):
        self.pulse()
        self.after(300)
        extanchor.leave("package")
        self.start_arx()
        self.after(20)
        self.pulse()
        self.assertEqual(self.said, ["bye:info"])
        self.after(900)
        self.pulse()
        self.assertEqual(self.said, ["bye:info"])                 # dicho una vez

    def test_a_restart_with_no_network_at_the_exit_is_only_noted(self):
        self.pulse()
        self.relay.down = True
        extanchor.leave("shutdown")
        self.relay.down = False
        self.boot(1)
        self.start_arx()
        self.after(200)
        self.pulse()
        self.assertEqual(self.said, ["bye:info"])

    def test_a_process_that_never_reached_the_relay_leaves_without_a_call(self):
        extanchor.leave("package")
        self.assertEqual(self.relay.bodies, [])
        self.assertEqual([b["bye"]["why"] for b in life.local().byes], ["package"])   # lo cuenta el siguiente

    def test_the_reason_is_said_with_a_beat_waiting_for_the_network(self):
        self.pulse()
        self.assertTrue(extanchor._plock.acquire(timeout=0))
        try:
            with mock.patch.object(extanchor, "LEAVE_LOCK_S", 0):
                extanchor.leave("package")
        finally:
            extanchor._plock.release()
        self.start_arx()
        self.after(20)
        self.pulse()
        self.assertEqual(self.said, ["bye:info"])

    def test_the_reason_is_said_here_before_calling_anyone(self):
        self.pulse()
        order = []
        with mock.patch.object(gatesign, "say_leaving", lambda why: order.append(f"gate {why}")), \
                mock.patch.object(extanchor, "_post", lambda *a, **k: order.append("network") or (0, {})):
            extanchor.leave("package")
        self.assertEqual(order[:2], ["gate package", "network"])
        with mock.patch.object(gatesign, "say_leaving", side_effect=gatesign.Unavailable("silent")):
            n = len(self.relay.bodies)
            extanchor.leave("package")                            # sin respuesta del gate, la llamada sale igual
        self.assertGreater(len(self.relay.bodies), n)

    def test_a_mark_without_its_hour_is_not_one(self):
        m = life.local().mark({"to": life.RELAY, "nonce": "", "since": -1})["life"]
        self.assertIsNotNone(life.clean_mark(m, life.RELAY))
        self.assertIsNone(life.clean_mark({**m, "at": "x"}, life.RELAY))

    def test_a_power_cut_is_medium_and_a_new_process_without_a_goodbye_high(self):
        self.pulse()
        self.after(1200)
        self.boot(1)
        self.start_arx()
        self.pulse()
        self.assertEqual(self.said, ["cut:med"])
        self.after(900)
        self.start_arx()
        self.pulse()
        self.assertEqual(self.said, ["cut:med", "killed:high"])

    def test_a_restored_snapshot_is_said_once(self):
        self.pulse()
        was = self.copy()
        for i in range(3):
            response.record({"kind": "incident", "sev": "low", "detail": str(i)})
            self.after(900)
            self.pulse()
        self.restore(was)
        self.boot(1)
        self.start_arx()
        self.pulse()
        self.assertEqual(self.said, ["back:crit"])
        self.after(900)
        self.pulse()
        self.assertEqual(self.said, ["back:crit"])

    def test_a_copy_of_the_machine_is_seen_while_both_answer(self):
        self.pulse()
        was, mine = self.copy(), life._LOCAL[0]
        self.boot(1)
        self.start_arx()                                          # la copia, en otra máquina
        self.after(900)
        self.pulse()
        theirs = self.copy()
        self.restore(was)
        life._LOCAL[0] = mine
        self.boot(0)
        self.after(60)
        self.pulse()
        self.assertEqual(self.said[0], "cut:med")
        self.assertIn("twin:high", self.said)
        n = self.said.count("twin:high")
        self.assertTrue(theirs)
        self.after(900)
        self.pulse()
        self.assertEqual(self.said.count("twin:high"), n)         # uno al día

    def test_newly_installed(self):
        self.pulse()
        self.assertEqual((self.said, self.relay.rec["ev"][0]["t"]), ([], "first"))


class Told(OwnDir):
    """Lo que el testigo vio, en el registro y en los avisos."""

    def test_what_a_witness_saw_becomes_a_finding(self):
        sent, rec = [], []
        evs = [{"i": 1, "t": "killed", "sev": "high", "at": 13920, "from": 11400, "who": "gate"},
               {"i": 2, "t": "back", "sev": "crit", "at": 20000, "from": 19000},
               {"i": 3, "t": "net", "sev": "info", "at": 30000, "from": 25000}]
        with mock.patch("arx.modules.service._notify_and_record", lambda k, text, send=None: sent.append((k, text))):
            self.assertEqual(life.tell(evs, "el relevo", record=rec.append), 3)
            self.assertEqual(life.tell(evs, "tu testigo", record=rec.append), 0)       # lo mismo, contado por otro
        self.assertEqual([(r["kind"], r["sev"]) for r in rec],
                         [("self_life_gap", "high"), ("self_life_back", "crit"), ("self_life_quiet", "info")])
        self.assertIn("03:10", rec[0]["detail"])
        self.assertIn("03:52", rec[0]["detail"])
        self.assertEqual([k for k, _t in sent], ["self_life_gap", "self_life_back"])

    def test_what_is_not_an_event_is_not_recorded(self):
        rec = []
        bad = [{"t": "killed", "sev": "x", "at": 1, "from": 1}, {"t": "zz", "sev": "high", "at": 1, "from": 1},
               {"t": "killed", "sev": "high", "at": "1", "from": 1}, {"t": "bye", "sev": "info", "at": 1, "from": 1}]
        self.assertEqual(life.tell(bad, "x", record=rec.append), 0)
        self.assertEqual(rec, [])


class OwnWitness(Process, w030.Base):
    """`arx witness serve` con las mismas historias."""

    def setUp(self):
        super().setUp()
        self.process()
        self.aid = self.pair()
        self.w.up = self.clock() - 86400
        self.beats(3)
        self.assertEqual(self.sevs(), [])

    def beats(self, n=1, step=60):
        for _ in range(n):
            self.clock.t += step
            witness.beat_once()

    @property
    def a(self):
        return self.w.agents[self.aid]

    def sevs(self):
        """Los avisos que se le dieron a la persona desde el alta."""
        return self.alerts[self.base:] if hasattr(self, "base") else self._mark()

    def _mark(self):
        self.base = len(self.alerts)
        return []

    def lives(self):
        return [f"{e['t']}:{e['sev']}" for e in self.a["life"]["rec"]["ev"] if e["t"] != "first"]

    def test_the_guardian_answers_with_its_life_key(self):
        self.assertEqual(self.a["life"]["rec"]["pub"], life.local().pub)
        self.assertEqual(self.lives(), [])

    def test_an_hour_without_network(self):
        self.clock.t += 3600
        self.w.check_silence()
        self.assertEqual(len(self.sevs()), 1)
        self.w.check_silence()
        self.assertEqual(len(self.sevs()), 1)
        self.beats()
        self.assertEqual(self.lives()[-1], "net:info")
        self.assertNotIn("killed", " ".join(self.lives()))

    def test_a_reboot_that_was_announced(self):
        with mock.patch.object(life, "shutdown_kind", lambda: "reboot"):
            life.LEAVING[0] = "shutdown"
            got = witness.final("shutdown")
        self.assertNotIn("error", got)
        self.boot(1)
        self.start_arx()
        self.beats()
        self.assertEqual(self.lives(), ["bye:info"])
        self.assertFalse([x for x in self.sevs() if "✗" in x], self.sevs())

    def test_a_power_cut(self):
        self.boot(1)
        self.start_arx()
        self.beats()
        self.assertEqual(self.lives(), ["cut:med"])

    def test_a_new_process_without_a_goodbye(self):
        self.start_arx()
        self.beats()
        self.assertEqual(self.lives(), ["killed:high"])

    def test_a_restored_snapshot_goes_on_being_heard(self):
        was = self.copy()
        for i in range(4):
            self.record(str(i))
            self.beats()
        self.restore(was)
        self.boot(1)
        self.start_arx()
        self.beats(2)
        self.assertIn("back:crit", self.lives())
        self.assertEqual(self.lives().count("back:crit"), 1)
        self.assertEqual(self.a["last_rx"], self.clock.t)
        self.assertNotIn("replay", self.texts())

    def test_a_witness_that_was_not_running_does_not_count_that_silence(self):
        self.clock.t += 7200
        self.w.up = self.clock() - 60
        self.w.check_silence()
        self.assertEqual(self.sevs(), [])

    def test_silence_with_others_of_the_same_network_answering(self):
        self.a["net"] = "192.0.0.0/16"
        self.w.agents["other"] = {**self.a, "id": "other", "host": "other", "status": "ok"}
        self.clock.t += 1800
        self.w.agents["other"]["last_rx"] = self.clock.t
        self.w.check_silence()
        first = len(self.sevs())
        self.clock.t += 7200
        self.w.agents["other"]["last_rx"] = self.clock.t
        self.w.check_silence()
        self.assertEqual((first, len(self.sevs())), (1, 2), self.sevs())
        self.assertNotIn("CRIT", self.sevs()[-1].upper().split("\n")[0])

    def test_an_arx_without_the_life_key_is_judged_as_before(self):
        self.a.pop("life")
        life._GUARD[0] = 0                                        # no trae marca, como una versión anterior
        self.beats(40)
        self.assertEqual(self.sevs(), [])
        self.assertIsNone(self.a["life"].get("rec"))

    def test_a_beat_that_stops_carrying_the_life_key_is_said(self):
        life._GUARD[0] = 0
        self.beats(40)
        self.assertEqual(len(self.sevs()), 1, self.sevs())


class TheGate(gs._Signed):
    """Con gate, la llave de vida es suya: firma lo que él mismo lee."""

    ASK = {"to": "ab" * 16, "nonce": "", "since": -1, "ack": 0}

    def node(self, obj, pid):
        self.pid = pid
        return self.ask({"op": "sign_node", "data": {"obj": obj}, **gatesign._AUTH})

    def obj(self, ctx="arx-life-v1", **more):
        return {"ctx": ctx, "net": "arx-1", "node": self.k.signer.pub(gatesign.NODE), "at": int(time.time()), **more}

    def test_the_beat_of_the_guardian_carries_the_life_of_the_gate(self):
        r = self.sign(self.beat(life_ask=self.ASK))
        self.assertTrue(r["ok"], r)
        m = life.open_mark(r["add"]["life"], r["add"]["lsig"], self.ASK["to"])
        self.assertEqual(m["pub"], self.k.signer.life().pub)
        self.assertEqual(m["g"]["x"], 0)

    def test_only_the_guardian_gets_a_mark(self):
        r = self.sign(self.beat(pid=gs.STOP, source="stop", state="stopped", life_ask=self.ASK), pid=gs.STOP)
        self.assertNotIn("life", r.get("add") or {})
        self.pid = gs.CLI
        self.grant("configure", "witness-alerts")
        self.assertFalse(self.node(self.obj(ask={**self.ASK, "to": "relay"}), gs.CLI)["ok"])

    def test_the_mark_of_the_relay_is_signed_with_the_whole_message(self):
        o = self.obj(ask={**self.ASK, "to": "relay"})
        r = self.node(o, gs.GUARD)
        self.assertTrue(r["ok"], r)
        self.assertIsNotNone(life.open_mark(r["add"]["life"], r["add"]["lsig"], "relay"))
        self.assertTrue(ed25519.verify(bytes.fromhex(o["node"]), consensus.canonical({**o, **r["add"]}),
                                       bytes.fromhex(r["sig"])))
        self.assertFalse(self.node({**o, "life": {}}, gs.GUARD)["ok"])

    def test_the_channel_is_set_with_the_permission_of_its_own_command(self):
        o = self.obj("arx-alerts-v1", op="off")
        self.assertFalse(self.node(o, gs.GUARD)["ok"])
        self.pid = gs.CLI
        self.grant("configure", "witness-alerts")
        r = self.node(o, gs.CLI)
        self.assertTrue(r["ok"], r)

    def test_an_order_about_the_channel_may_carry_the_hour_of_the_relay(self):
        self.pid = gs.CLI
        self.grant("configure", "witness-alerts")
        far = int(time.time()) + 40 * 86400
        self.assertTrue(self.node({**self.obj("arx-alerts-v1", op="off"), "at": far}, gs.CLI)["ok"])
        self.assertEqual(self.node({**self.obj("arx-alerts-v1", op="off"), "at": "x"}, gs.CLI)["why"], "at")

    def leaving(self, why=None, only=False, pid=gs.GUARD):
        ask = {**self.ASK, "to": "relay", **({"leaving": why} if why else {}), **({"only": True} if only else {})}
        r = self.node(self.obj(ask=ask), pid)
        self.assertTrue(r["ok"], r)
        return ((r.get("add") or {}).get("life") or {}).get("away")

    def exits(self, reason):
        for p in (mock.patch.object(self.k, "_exit_reason", lambda: reason),
                  mock.patch.object(self.k.signer, "_upgrade_stop", lambda k: reason == "package")):
            p.start()
            self.addCleanup(p.stop)

    def marks(self, planned, upgrade):
        """Las marcas de una parada prevista y de una actualización del paquete."""
        for name, there in (("PLANNED_STOP", planned), ("UPGRADE_ACTIVE", upgrade)):
            p = mock.patch.object(selfprotect, name, __file__ if there else __file__ + ".none")
            p.start()
            self.addCleanup(p.stop)

    def test_the_reason_said_to_the_gate_stays_with_the_next_beats_of_that_guardian(self):
        self.marks(False, False)
        self.exits("package")
        self.assertIsNone(self.leaving("package", only=True))     # solo se apunta: sin marca
        me = self.k.signer.life()
        self.assertEqual(me.k, {})
        self.assertEqual(self.leaving()["why"], "package")        # un latido que estaba en camino
        self.assertEqual(self.leaving()["why"], "package")
        me.guard["id"] = self.k.signer._left["id"] = "0" * 16     # el que pide ahora ya es el siguiente
        self.assertIsNone(self.leaving())
        self.assertEqual((me.guard["x"], me.guard["why"]), (0, "package"))
        self.assertIsNone(self.k.signer._left)

    def test_a_reason_of_a_guardian_that_stays_expires(self):
        self.marks(False, False)
        self.exits("package")
        self.leaving("package", only=True)
        self.k.signer._left["at"] -= gatesign.LEFT_S + 1
        self.assertIsNone(self.leaving())
        self.k.signer.life().guard["id"] = "0" * 16
        self.leaving()
        self.assertEqual(self.k.signer.life().guard["x"], 1)

    def test_the_guardian_tells_the_gate_through_its_socket(self):
        self.marks(False, False)
        self.exits("package")
        self.pid = gs.GUARD
        with mock.patch.object(consensus, "_gate_holds", lambda: True), \
                mock.patch.object(consensus, "node_public", lambda: self.k.signer.pub(gatesign.NODE)), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: self.ask(req)):
            self.assertTrue(gatesign.say_leaving("package"))
        self.assertEqual(self.k.signer._left["why"], "package")

    def test_taking_arx_away_is_its_own_reason(self):
        s = self.k.signer
        for reason, planned, upgrade, want in (("remove", False, False, "remove"), ("off", True, False, "remove"),
                                               ("off", False, False, "off"), ("package", True, True, "package"),
                                               ("remove", True, True, None)):
            with self.subTest(reason=reason, planned=planned, upgrade=upgrade):
                self.marks(planned, upgrade)
                self.exits(reason)
                with mock.patch.object(s, "_free", lambda k: planned), mock.patch.object(s, "removed", lambda: None), \
                        mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": reason != "off"}):
                    got = [(s._leaving_why(said) or (None,))[0] for said in ("package", "off")]
                self.assertEqual(next((g for g in got if g), None), want)
        self.marks(False, False)
        self.exits("remove")
        me = s.life()
        s._farewell()
        self.assertEqual([(b["bye"]["why"], b["bye"]["until"]) for b in me.byes], [("remove", 0)])

    def test_the_end_of_the_calls_is_what_the_configuration_of_the_gate_says(self):
        self.k.cfg = {**(self.k.cfg or {}), "log": {"public_anchor": True}}
        self.assertIsNone(self.leaving("optout"))
        self.k.cfg = {**self.k.cfg, "log": {"public_anchor": False}}
        self.assertEqual(self.leaving("optout"), {"why": "optout", "until": 0})
        self.assertIsNone(self.k.signer._left)                    # el guardián sigue

    def test_a_guardian_out_of_memory_is_said_as_such(self):
        kills = groups(self, 1)
        self.leaving()
        me = self.k.signer.life()
        kills[0] = 2
        me.guard["id"] = "0" * 16
        self.leaving()
        self.assertEqual((me.guard["x"], me.guard["oom"]), (1, True))
        me.guard["id"] = "1" * 16                                 # otro después, sin más muertes por memoria
        self.leaving()
        self.assertEqual((me.guard["x"], me.guard["oom"]), (2, False))

    def test_another_guardian_that_nobody_announced_is_counted(self):
        me = self.k.signer.life()
        me.note_guard(100, 1.0, None)
        me.note_guard(100, 1.0, None)
        self.assertEqual(me.guard["x"], 0)
        me.note_guard(101, 2.0, "package")
        self.assertEqual(me.guard["x"], 0)
        me.note_guard(102, 3.0, None)
        self.assertEqual(me.guard["x"], 1)

    def test_a_reason_is_only_what_the_gate_checks(self):
        s = self.k.signer
        with mock.patch.object(selfprotect, "shutting_down", lambda *a, **k: False):
            self.assertIsNone(s._leaving_why("shutdown"))
        self.assertIsNone(s._leaving_why("whatever"))
        self.k.unlocked_until = float(int(time.time()) + 300)
        why, until = s._leaving_why("unlocked")
        self.assertEqual(why, "window")
        self.assertAlmostEqual(until, self.k.unlocked_until, delta=1)

    def test_the_goodbye_of_the_gate_goes_with_the_next_one(self):
        me = self.k.signer.life()
        with mock.patch.object(self.k.signer, "vouched", lambda b, add: True), \
                mock.patch.object(life, "shutdown_kind", lambda: "reboot"):
            self.k.signer._farewell()
        nxt = gatesign.Signer(self.k)
        self.addCleanup(nxt.close)
        got = nxt.life()
        self.assertEqual(got.n, me.n + 1)
        self.assertEqual([b["bye"]["why"] for b in got.byes], ["reboot"])

    def protect(self, on):
        """La autoprotección de la configuración que rige."""
        p = mock.patch.object(self.k, "protected_now", lambda: on)
        p.start()
        self.addCleanup(p.stop)

    def whys(self):
        return [b["bye"]["why"] for b in life.read()["byes"]]

    def test_the_goodbye_is_on_the_disk_before_the_gate_leaves_its_set(self):
        """Con lo que hay en un reinicio: el disco en reposo, y los árboles de Arx cerrados al gate en cuanto deja su
        registro."""
        self.k.signer.life()
        self.k.signer.seed(gatesign.NODE)
        self.k.sec = mock.Mock()
        config.hold_writes(lambda: self.k.sec is None)
        self.addCleanup(config.hold_writes, None)
        config.disk_rest(True)
        self.addCleanup(config.disk_rest, False)
        seen = []
        with mock.patch.object(self.k, "_leave_held", lambda sec, why: seen.append(self.whys())), \
                mock.patch.object(self.k.signer, "vouched", lambda b, add: b.get("why") == "shutdown"), \
                mock.patch.object(life, "shutdown_kind", lambda: "reboot"):
            self.k.leave_secrets()
            self.assertRaises(config.NotYet, config.write_json, config.state_dir() / life.STATE, {}, despite_rest=True)
        self.assertEqual(seen, [["reboot"]])

    def test_a_gate_still_without_its_place_notes_it(self):
        self.k.signer.life()
        config.hold_writes(lambda: True)
        self.addCleanup(config.hold_writes, None)
        self.exits("package")
        quiet_out(self.k.signer.stop, 0)
        self.assertEqual(self.whys(), [])
        self.assertEqual((life.unsaid()["why"], life.unsaid()["e"]), ("package", "NotYet"))

    def test_the_restart_of_protect_on(self):
        s = self.k.signer
        self.marks(False, False)
        self.exits(None)
        self.protect(False)
        s.note_held()
        s.life()
        self.assertIsNone(s._leaving_why("off"))
        self.protect(True)
        self.assertEqual(s._leaving_why("off"), ("restart", None))    # el guardián
        s.stop(0)
        self.assertEqual(self.whys(), ["restart"])                    # y el gate

    def test_only_the_gate_that_saw_it_go_on_and_for_a_while(self):
        s = self.k.signer
        self.marks(False, False)
        self.exits(None)
        self.protect(True)
        s.note_held()                                                 # arrancó con ella
        self.assertIsNone(s._leaving_why("off"))
        self.protect(False)
        s.note_held()
        self.protect(True)
        s.see_protection()
        s._on_at -= gatesign.ON_RESTART_S + 1
        self.assertIsNone(s._leaving_why("off"))
        s.life()
        s.stop(0)
        self.assertEqual(self.whys(), [])

    def test_the_restart_of_service_install(self):
        """arx service install, service restart y update reinician con la protección apagada o con una ventana."""
        for why in ("off", "window"):
            with self.subTest(why):
                self.k.unlocked_until = float(int(time.time()) + 300) if why == "window" else 0.0
                s = gatesign.Signer(self.k)
                self.addCleanup(s.close)
                s.life()
                with mock.patch.object(self.k, "protected_now", lambda: why == "window"):
                    s.stop(0)
                self.assertEqual(self.whys()[-1], why)

    def test_the_restart_of_an_upgrade(self):
        s = self.k.signer
        s.life()
        with mock.patch.object(self.k, "_exit_reason", lambda: None), \
                mock.patch.object(selfprotect, "package_transaction", lambda *a, **k: None):
            self.k.package_stop_until = time.monotonic() + 60         # anunciada, y la transacción ya acabó
            s.stop(0)
        self.assertEqual(self.whys(), ["package"])

    def test_the_restart_of_the_guardian_for_its_memory(self):
        self.marks(False, False)
        s = self.k.signer
        with mock.patch.object(s, "vouched", lambda b, add: b.get("why") == "memory"):
            self.assertEqual(s._leaving_why("memory"), ("memory", None))
        with mock.patch.object(s, "vouched", lambda b, add: False):
            self.assertIsNone(s._leaving_why("memory"))

    def test_the_restart_of_the_gate_for_its_configuration(self):
        for accounts, want in (({}, []), ({"mperez": {}}, ["restart"])):
            s = gatesign.Signer(self.k)
            self.addCleanup(s.close)
            s.life()
            with mock.patch.object(self.k, "_exit_reason", lambda: None), \
                    mock.patch.object(s, "_upgrade_stop", lambda k: False), \
                    mock.patch.object(s, "vouched", lambda b, add: False), \
                    mock.patch.object(self.k, "accts", {"accounts": accounts}):
                s.stop(0, own=True)
                self.assertEqual(self.whys(), want)
                s.stop(0)                                             # ya dicho: no se repite
                self.assertEqual(self.whys(), want)

    def test_a_gate_that_ends_without_an_accepted_reason_leaves_no_goodbye(self):
        me = self.k.signer.life()
        with mock.patch.object(self.k.signer, "vouched", lambda b, add: False), \
                mock.patch.object(self.k, "_exit_reason", lambda: None):
            self.k.signer._farewell()
        self.assertEqual(me.byes, [])


class ForThePerson(OwnDir):
    """arx witness alerts · arx witness life · arx setup · arx doctor."""

    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(wcli, "_word", lambda *a, **k: True),
                  mock.patch.object(extanchor, "offers", lambda get=None: {"alerts": True, "telegram": True})):
            p.start()
            self.addCleanup(p.stop)

    def heard(self, **more):
        extanchor._save({"life": {"node": "ab" * 32, "key": "cd" * 32, "at": time.time() - 60, **more}})

    def test_alerts_shows_what_there_is_and_what_can_be_used(self):
        self.heard()
        r, out = quiet_out(wcli.relay_alerts, None)
        self.assertEqual(r, 0)
        self.assertIn("telegram", out)

    def test_alerts_sends_the_url_the_language_and_the_name_the_owner_gives(self):
        self.heard()
        sent = []
        with mock.patch.object(extanchor, "alerts", lambda op, **f: sent.append((op, f)) or (200, {"ok": True})):
            r, _ = quiet_out(wcli.relay_alerts, "https://ntfy.sh/x", "ntfy")
        self.assertEqual(r, 0)
        self.assertEqual((sent[0][0], sent[0][1]["url"], sent[0][1]["type"], sent[0][1]["lang"]),
                         ("url", "https://ntfy.sh/x", "ntfy", "es"))

    def test_alerts_says_why_not(self):
        self.heard()
        self.assertEqual(quiet_out(wcli.relay_alerts, "http://x")[0], 1)
        for err in ("alerts off", "telegram off", "no life yet", "no channel", "channel", "url", "quota", "raro"):
            with mock.patch.object(extanchor, "alerts", lambda op, **f: (400, {"error": err})):
                r, out = quiet_out(wcli.relay_alerts, "test")
            self.assertEqual(r, 1)
            self.assertIn("✗", out)

    def test_telegram_gives_a_link_of_one_use(self):
        self.heard()
        with mock.patch.object(extanchor, "alerts", lambda op, **f: (200, {"ok": True, "link": "https://t.me/b?start=1"})):
            self.assertIn("https://t.me/b?start=1", quiet_out(wcli.relay_alerts, "telegram")[1])

    def test_life_shows_what_the_relay_saw(self):
        self.heard()
        seen = {"ok": True, "seen": int(time.time()) - 90, "every": 900, "alerts": True, "quiet": 0,
                "events": [{"i": 2, "t": "cut", "sev": "med", "at": 7200, "from": 3600}]}
        with mock.patch.object(extanchor, "view", lambda which=None: (200, seen)):
            r, out = quiet_out(wcli._life, None)
        self.assertEqual(r, 0)
        self.assertIn("ab" * 32 + "." + "cd" * 32, out)
        self.assertIn("⚠", out)
        self.assertEqual(extanchor.view("no es un enlace")[1]["error"], "link")

    def test_setup_tells_it_and_asks_for_the_channel(self):
        for said, want in (("https://ntfy.sh/x", "https://ntfy.sh/x"), ("telegram", "telegram"), ("", ""), ("ftp://x", "")):
            with mock.patch.object(wizard, "_ask", lambda *a, **k: said):
                self.assertEqual(quiet_out(wizard._ask_life, {})[0], want)
        off = {"log": {"public_anchor": False}}
        self.assertEqual(quiet_out(wizard._ask_life, off), ("", ""))

    def test_setup_without_a_person_prints_the_command(self):
        with mock.patch.object(wizard, "_ANSWERS", {}):
            out = quiet_out(wizard._set_life, "https://ntfy.sh/x")[1]
        self.assertIn("arx witness alerts https://ntfy.sh/x", out)

    def test_doctor_says_how_it_is(self):
        def check(cfg=None):
            with mock.patch.object(extanchor.config, "load_config", lambda: cfg or {}):
                return doctor.check_life({})["status"]
        self.assertEqual(check(), doctor.WARN)                    # aún no lo ha oído
        self.heard()
        self.assertEqual(check(), doctor.WARN)                    # sin canal
        self.heard(alerts=True)
        self.assertEqual(check(), doctor.OK)
        me = life.local()
        with mock.patch.object(me, "_here", lambda: False):
            quiet_out(me.farewell, "reboot")
        self.assertEqual(check(), doctor.WARN)                    # un adiós que no llegó al disco
        self.assertIn("ENOENT", doctor.check_life({})["detail"])
        me.farewell("reboot")
        self.assertEqual(check(), doctor.OK)
        self.heard(alerts=True, at=time.time() - 9000)
        self.assertEqual(check(), doctor.WARN)
        self.assertEqual(check({"log": {"public_anchor": False}}), doctor.WARN)


class Offers(OwnDir):
    def test_what_the_relay_offers(self):
        seen = []

        def get(url, timeout):
            seen.append(url)
            return json.dumps({"ok": True, "alerts": True, "telegram": "yes"})
        self.assertEqual(extanchor.offers(get), {"alerts": True, "telegram": False})
        self.assertTrue(seen[0].endswith("/network/v1/life"))
        self.assertIsNone(extanchor.offers(lambda url, timeout: "{"))


if __name__ == "__main__":
    unittest.main()

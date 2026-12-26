"""0.1.2 · lo que el gate mira sin parar va en su estado sellado.

  · la semana de los servicios de otros slices y lo que rompió varios a la vez (gatebreak) siguen tras reiniciarse el gate solo
    si su estado se comprueba; si no, el gate empieza impidiendo;
  · cada unidad que se miraba sigue mirada cuando el guardián vuelve a contestar por ella;
  · gate_state.json es para enseñar: nada de él deja correr nada."""
import ast
import contextlib
import inspect
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import _tpm2fake  # noqa: E402
import test_0112_lim_confianza_tpm  # noqa: E402
import test_0112_tmpleak  # noqa: E402

from arx import accounts, config, obstime, tpmseal  # noqa: E402
from arx.modules import filewatch, gate, gatebreak, gatesign, guard, selfprotect  # noqa: E402

DAY, HOUR = 86400, 3600
UNITS = [f"s{i}.service" for i in range(5)]
CLEAN, OWN, TOUCHED = {"clean": True, "touched": False}, {"clean": False, "touched": False}, {"clean": False, "touched": True}
WEB, TOOL, DROP = "web.slice/app.service", "/srv/app/bin/tool", "/tmp/app/helper"


class Base(unittest.TestCase):
    TPM = False

    def setUp(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d + "/s", "ARX_CONFIG_DIR": d + "/c"})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(d + "/s"), os.makedirs(d + "/c")
        self.patch(selfprotect, "_boot_id", lambda: "arranque-1")
        self.ahead = 0.0
        real, mono = obstime._readings, time.monotonic
        # el arranque es fijo: sin /proc se deduce de dos relojes y puede cambiar entre dos lecturas
        self.patch(obstime, "_readings", lambda: (lambda r: (r[0] + self.ahead, r[1] + self.ahead, "arranque-1"))(real()))
        for m in (gate, gatebreak):
            self.patch(m, "time", mock.Mock(wraps=time, monotonic=lambda: mono() + self.ahead))
        for box in (tpmseal._keys, tpmseal._fresh):
            p = mock.patch.dict(box, {}, clear=True)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(obstime.reset_cache)
        self.server()

    def server(self):
        """Un servidor donde Arx no ha corrido nunca; con TPM, el suyo."""
        shutil.rmtree(config.state_dir())
        os.makedirs(config.state_dir(), exist_ok=True)
        obstime.reset_cache()
        for box in (tpmseal._keys, tpmseal._fresh):
            box.clear()
        if self.TPM:
            tpm = test_0112_lim_confianza_tpm.FakeTPM()          # su contador lo crea Arx, como en un servidor
            self.patch(tpmseal.NVCounter, "_xfer", lambda counter, cmd: tpm.xfer(cmd))
            p = mock.patch.dict(tpmseal._nv, {"counter": None, "why": None, "at": 0.0})
            p.start()
            self.addCleanup(p.stop)
            _tpm2fake.patch_tpm(self)

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    @property
    def path(self):
        return Path(config.state_dir() / accounts.GATE_STATE)

    def start(self):
        """Un gate que arranca: su autoprotección y lo que toma de ella."""
        tpmseal._keys.clear()
        self.k = selfprotect.Keeper({})
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="prevent")
        g.take_loose(self.k)
        g.keep_loose()
        return g

    def tell(self, **req):
        with mock.patch.object(selfprotect, "is_service", lambda pid: True):
            return self.k._dispatch("guard_says", req, 5)

    def opened(self, g, last=OWN):
        b, now = g.breaks, gatebreak.time.monotonic()
        for u in UNITS[:4]:
            b.note(now, "system.slice/" + u, 0, 0)
        self.assertEqual(b.settle(now)[0]["action"], "break_ask")
        b.told({u: CLEAN for u in UNITS[:3]} | {UNITS[3]: last})
        self.assertEqual(b.settle(now)[0]["action"], "break_open")
        self.assertTrue(g.keep_loose())
        return g

    def edit(self, change):
        d = json.loads(self.path.read_text())
        change(d)
        self.path.write_text(json.dumps(d))

    def closed(self, g):
        self.assertFalse(g.apart.learning())
        self.assertEqual((g.apart.habits, g.policy.learned, g.breaks.units(), g.breaks.settle()), (set(), set(), frozenset(), []))


class TheSealedState(Base):
    def test_the_week_goes_on_after_a_restart_and_starts_once(self):
        g = self.start()
        self.assertTrue(g.apart.learning())
        self.ahead = 3 * DAY
        g.apart.habits.add((WEB, TOOL))
        self.assertTrue(g.keep_loose())
        self.ahead += HOUR                                      # con el gate parado también pasa
        self.patch(selfprotect, "_boot_id", lambda: "arranque-2")   # y con el servidor reiniciado
        g = self.start()
        self.assertAlmostEqual(g.apart.elapsed(), 3 * DAY + HOUR, delta=30)
        self.assertEqual((g.apart.habits, g.policy.learned), ({(WEB, TOOL)}, {(WEB, TOOL)}))
        self.ahead = 7 * DAY + 60
        g = self.start()
        self.assertEqual((g.apart.learning(), g.apart.habits), (False, {(WEB, TOOL)}))
        self.assertFalse(self.start().apart.learning())

    def test_a_gate_that_ends_before_it_starts_the_week_starts_it_later(self):
        with mock.patch.object(selfprotect.Keeper, "keep_loose", lambda s, parts: False):
            self.assertTrue(self.start().apart.begins)
            self.k._persist_auth()
            self.assertTrue(self.start().apart.begins)
        self.assertFalse(self.start().apart.begins or self.start().apart.begins)

    def test_the_clock_of_the_gate_counts_without_the_one_of_the_guard(self):
        self.start()
        self.ahead = 2 * DAY
        with contextlib.suppress(FileNotFoundError):
            os.unlink(obstime._path())
        obstime.reset_cache()
        self.assertAlmostEqual(self.start().apart.elapsed(), 2 * DAY, delta=30)

    def test_what_cannot_be_checked_is_not_taken(self):
        def kept():
            g = self.start()
            g.apart.habits.add((WEB, TOOL))
            return self.opened(g)
        changes = {"otra cosa": lambda d: d["loose"]["apart"]["habits"].append([WEB, DROP]), "sin sello": lambda d: d.pop("tpm"),
                   "sin firma": lambda d: d["tpm"].pop("mac"), "otra hora": lambda d: d["loose"]["at"].update(o=1e9)}
        for name, change in changes.items():
            with self.subTest(name):
                self.server()
                kept()
                self.edit(change)
                self.closed(self.start())
                self.closed(self.start())                       # ni el siguiente la vuelve a empezar

    def test_a_state_that_is_gone_does_not_start_the_week_again(self):
        self.opened(self.start())
        self.path.unlink()
        self.closed(self.start())
        self.closed(self.start())
        self.server()
        with mock.patch.object(selfprotect.Keeper, "_sealed_before", lambda s: True):   # nada queda, pero ya selló aquí
            self.closed(self.start())

    def test_what_was_not_taken_stays_closed_whoever_saves_first(self):
        self.opened(self.start())
        self.edit(lambda d: d["loose"]["apart"]["habits"].append([WEB, DROP]))
        with mock.patch.object(selfprotect.Keeper, "keep_loose", lambda s, parts: False):
            self.closed(self.start())
            self.assertTrue(self.k._persist_auth())
        self.closed(self.start())

    def test_only_its_own_seal_counts(self):
        self.start()
        d = json.loads(self.path.read_text())
        self.assertTrue(tpmseal.state_signed(selfprotect.GATE_SEAL, d))
        self.assertFalse(tpmseal.state_signed(selfprotect.GATE_SEAL, {**d, "tpm": {**d["tpm"], "mac": "0" * 64}}))
        self.assertFalse(tpmseal.state_signed(selfprotect.GATE_SEAL, {k: v for k, v in d.items() if k != "tpm"}))

    def test_without_knowing_how_long_it_was_stopped_the_time_is_up(self):
        """Otra época del reloj del gate: no se sabe cuánto ha pasado."""
        g = self.start()
        g.apart.habits.add((WEB, TOOL))
        self.opened(g)
        real = selfprotect.Keeper._seen_now
        with mock.patch.object(selfprotect.Keeper, "_seen_now", lambda s: ("otra", real(s)[1])):
            g = self.start()
            self.assertEqual((g.apart.learning(), g.apart.habits), (False, {(WEB, TOOL)}))
            self.assertEqual([(e["action"], e["units"]) for e in g.breaks.settle()], [("break_over", UNITS[:4])])

    def test_it_waits_for_a_state_that_cannot_be_checked_yet(self):
        g = self.start()
        g.apart.habits.add((WEB, TOOL))
        g.keep_loose()
        before = self.path.read_text()
        real = tpmseal.state_open
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", {k: v for k, v in d.items() if k != "tpm"})):
            g = self.start()
            self.assertIsNone(g.loose_from)
            self.closed(g)
            self.assertFalse(g.keep_loose())
            with mock.patch.object(self.k, "_persist_auth") as saves:
                self.assertFalse(self.k.keep_loose({"apart": {}}))
            saves.assert_not_called()
            self.assertEqual(self.path.read_text(), before)
        self.k.sec, self.k._auth_recheck_at = None, 0.0
        self.assertIs(tpmseal.state_open, real)
        self.k._recheck_auth()
        g.take_loose(self.k)
        self.assertEqual((g.apart.habits, g.policy.learned), ({(WEB, TOOL)}, {(WEB, TOOL)}))
        self.assertEqual(self.k.units_told, g.breaks.told)
        self.assertTrue(g.keep_loose())

    def test_losing_it_is_not_an_unsaved_account_state(self):
        g = self.start()
        g.apart.habits.add((WEB, TOOL))
        with mock.patch.object(config, "write_json", side_effect=OSError(28, "lleno")), \
                mock.patch.object(self.k, "_auth_unsaved") as told:
            self.assertFalse(g.keep_loose())
            told.assert_not_called()
            self.k._persist_auth()
            told.assert_called_once()
        self.assertTrue(g.keep_loose())                         # y lo reintenta
        digest = self.k._auth_digest()
        self.k.auth["loose"] = {}
        self.assertEqual(self.k._auth_digest(), digest)
        self.tell(enforce=True, admins=[1000])
        self.assertEqual(self.k._auth_digest(), digest)

    def test_the_gate_looks_after_it_without_accounts_too(self):
        g = self.start()
        good = json.loads(self.path.read_text())["loose"]
        self.k.events.clear()
        self.k.watch_auth_file()
        self.assertEqual(self.k.events, [])
        self.edit(lambda d: d["loose"]["apart"]["habits"].append([WEB, DROP]))
        self.k.watch_auth_file()
        self.assertEqual([(e["action"], e["file"]) for e in self.k.events], [("self_state_tampered", "gate-auth.json")])
        self.assertEqual(json.loads(self.path.read_text())["loose"], good)
        self.assertEqual(g.apart.habits, set())


class WithATPM(TheSealedState):
    TPM = True

    def test_an_older_state_with_its_seal_is_not_taken(self):
        g = self.start()
        g.apart.habits.add((WEB, TOOL))
        g.keep_loose()
        older = self.path.read_text()
        self.start()                                            # otro arranque: el contador del TPM ya va por delante
        self.path.write_text(older)
        self.closed(self.start())
        self.assertEqual(self.k.auth_seal, "rolled_back")
        self.closed(self.start())

    def test_a_tpm_that_already_had_a_counter_is_not_a_first_time(self):
        g = self.start()
        self.assertTrue(g.apart.learning())
        with mock.patch.object(tpmseal, "_nv_seen", lambda: self.k._auth_nv + 5):
            self.k._first_counter([])
        self.assertEqual(self.k.loose(), selfprotect.LOOSE_OVER)


class AfterARestart(Base):
    def ask(self, g):
        (e,) = g.breaks.settle()
        self.assertEqual(e["action"], "break_ask")
        return e["units"]

    def lets(self, g, unit):
        return g.breaks.lets("system.slice/" + unit, 0, 0)

    def test_each_unit_waits_for_the_answer_of_the_guard(self):
        g = self.opened(self.start())
        g.breaks.note_ran("s0.service", "/tmp/x")
        g.keep_loose()
        self.ahead = 600
        g = self.start()
        self.assertEqual((g.breaks.units(), self.lets(g, UNITS[0])), (frozenset(), False))
        self.assertEqual(sorted(self.ask(g)), UNITS[:4])
        self.assertEqual(g.breaks.settle(), [])                 # pregunta una vez, y espera
        g.breaks.told({"s0.service": CLEAN, "s1.service": OWN, "s2.service": TOUCHED, "s3.service": None, "s4.service": CLEAN})
        (e,) = g.breaks.settle()
        self.assertEqual((e["action"], e["units"], e["held"], e["touched"]),
                         ("break_back", UNITS[:2], UNITS[2:4], ["s2.service"]))
        self.assertAlmostEqual(e["until"], time.time() + HOUR - 600, delta=30)          # la hora es la misma
        self.assertEqual([self.lets(g, u) for u in UNITS], [True, True, False, False, False])
        self.assertEqual(g.breaks.ran, {("s0.service", "/tmp/x"): 1})
        self.ahead = 700
        self.assertEqual(g.breaks.settle(), [])                 # por las que ya se contestó no pregunta más
        self.ahead = HOUR + 1
        (e,) = g.breaks.settle()
        self.assertEqual((e["action"], e["units"], e["ran"]), ("break_over", UNITS[:2], [["s0.service", "/tmp/x", 1]]))

    def test_without_an_answer_it_prevents_and_asks_again(self):
        self.opened(self.start())
        g = self.start()
        self.ask(g)
        self.ahead = gatebreak.ASK_AGAIN_S + 1
        self.assertEqual(sorted(self.ask(g)), UNITS[:4])
        self.assertEqual(g.breaks.units(), frozenset())
        g.breaks.told({"otro.service": CLEAN})
        self.assertEqual(g.breaks.settle(), [])
        self.assertTrue(g.keep_loose())
        self.assertEqual(sorted(self.ask(self.start())), UNITS[:4])                     # y otro gate lo sigue sabiendo

    def test_the_hour_ends_too_for_the_ones_that_wait(self):
        self.opened(self.start())
        g = self.start()
        g.breaks.told({UNITS[0]: CLEAN})
        self.assertEqual([e["action"] for e in g.breaks.settle()], ["break_back", "break_ask"])
        self.ahead = HOUR + 1
        self.assertEqual([(e["action"], e["units"]) for e in g.breaks.settle()], [("break_over", UNITS[:4])])
        self.ahead += gatebreak.ASK_AGAIN_S + 1
        self.assertEqual((g.breaks.settle(), g.breaks.shown()), ([], {}))
        g.breaks.told({u: CLEAN for u in UNITS})
        self.assertEqual(g.breaks.units(), frozenset())

    def test_what_changes_in_who_it_watches_is_saved(self):
        self.opened(self.start())
        g = self.start()
        seen = [g.breaks.stamp()]
        for told in ({UNITS[0]: CLEAN}, {UNITS[1]: TOUCHED}):
            g.breaks.told(told)
            g.breaks.settle()
            seen.append(g.breaks.stamp())
            self.assertTrue(g.keep_loose())
            self.assertEqual(json.loads(self.path.read_text())["loose"]["breaks"]["units"], g.breaks.dump()["units"])
        self.assertEqual(len(set(seen)), 3)

    def test_more_than_fit_in_a_question(self):
        many = [f"u{i:02}.service" for i in range(gatebreak.ASK_MAX + 3)]
        b = gatebreak.Breaks({"units": many, "at": time.time(), "done": 5})
        first = b.settle()[0]["units"]
        self.assertEqual(len(first), gatebreak.ASK_MAX)
        b.told({u: CLEAN for u in first})
        back, ask = b.settle()
        self.assertEqual((back["units"], ask["units"]), (first, many[-3:]))

    def test_what_is_denied_meanwhile_is_asked_too(self):
        self.opened(self.start())
        g = self.start()
        g.breaks.note(gatebreak.time.monotonic(), "system.slice/s4.service", 0, 0)
        g.breaks.note(gatebreak.time.monotonic(), "system.slice/s0.service", 0, 0)
        self.assertEqual(self.ask(g), [*UNITS[:4], "s4.service"])
        g.breaks.told({u: CLEAN for u in UNITS})
        self.assertEqual([(e["action"], e["units"]) for e in g.breaks.settle()],
                         [("break_back", UNITS[:4]), ("break_join", ["s4.service"])])

    def test_another_boot_or_an_hour_later_it_is_over_and_says_so(self):
        def later():
            self.ahead += HOUR + 1
        for name, first, change in (("otro arranque", "arranque-1", lambda: self.patch(selfprotect, "_boot_id", lambda: "arranque-2")),
                                    ("sin saber cuál", "arranque-1", lambda: self.patch(selfprotect, "_boot_id", lambda: None)),
                                    ("sin saber ninguno", None, lambda: None), ("una hora", "arranque-1", later)):
            with self.subTest(name):
                self.patch(selfprotect, "_boot_id", lambda first=first: first)
                self.opened(self.start())
                change()
                g = self.start()
                (e,) = g.breaks.settle()
                self.assertEqual((e["action"], e["units"]), ("break_over", UNITS[:4]))
                self.assertEqual(g.breaks.units(), frozenset())
                self.assertTrue(g.keep_loose())
                self.assertEqual(self.start().breaks.settle(), [])                      # dicho una vez

    def test_a_person_who_asked_to_prevent_meanwhile(self):
        self.opened(self.start())
        for asked, then in ((time.time() - HOUR, "break_ask"), (time.time() + 5, "break_over")):
            config.write_json(gate._state_path(), {"prevent_asked": asked})
            g = self.start()
            self.assertEqual(g.breaks.settle()[0]["action"], then)
        self.assertTrue(g.keep_loose())
        g = self.start()                             # y el siguiente tampoco los vuelve a mirar solo
        for u in UNITS[:4]:
            self.assertFalse(g.breaks.note(gatebreak.time.monotonic(), "system.slice/" + u, 0, 0))
        self.assertEqual(g.breaks.settle(), [])

    def test_what_it_says(self):
        e = {"action": "break_back", "units": UNITS[:2], "held": [], "touched": [], "until": 0}
        f = gatebreak.finding(e)
        self.assertEqual((f["kind"], f["sev"]), ("gate_avalanche", "high"))
        self.assertIn("sigue mirando s0.service, s1.service", f["detail"])
        self.assertEqual(gate.findings([{"at": time.time(), **e}])[0]["fp_key"], f["fp_key"])
        f = gatebreak.finding({**e, "units": [], "held": ["s2.service"], "touched": ["s2.service"]})
        self.assertEqual(f["sev"], "crit")
        self.assertIn("vuelve a impedir lo que estaba mirando", f["detail"])
        self.assertIn("siguen parados: s2.service", f["detail"])


class TheStateFile(Base):
    """gate_state.json es para enseñar."""

    def everything(self):
        rows = {"habits": [[WEB, TOOL], [WEB, DROP]], "pending": [[WEB, DROP]]}
        week = {"week": obstime.mark(), "done": 0, "until": time.time() + 7 * DAY, **rows}
        hour = {"units": UNITS, "at": time.time(), "done": 0, "mark": obstime.mark(), "until": time.time() + HOUR, "ran": []}
        return {"apart": week, "learning": week, "breaks": hour, "watching": hour, "loose": {"apart": week, "breaks": hour},
                "avalanche": {"at": time.time()}, "mode": "observe", "zones": [], "dir_marks": 0, "files": {"mode": "off"},
                "unavailable": {"at": time.time(), "why": "x"}, "backend": {"kernel": False}, "brake": {"on": False}, "ran": False,
                "prevent_asked": 0, "allow": [{"path": "/tmp"}], "counts": {}, "failed": ["/tmp"]}

    def decisions(self, g):
        out = []
        for cg in (WEB, "system.slice/s0.service", "system.slice/nginx.service"):
            for path in (TOOL, DROP):
                w = {"kind": "service", "cgroup": cg, "unit": cg.rsplit("/", 1)[-1]}
                out.append((g.mode, g.apart.lets(w), g.breaks.lets(cg, 0, 0), g.policy.allowed(path, cg, None)))
        return out, g.apart.held([(WEB, "app.service")], ["/tmp"]), g.breaks.units()

    def test_nothing_in_it_lets_anything_run(self):
        self.start()
        self.ahead = 8 * DAY
        without = self.decisions(self.start())
        self.assertTrue(all(not any(row[1:]) for row in without[0]))
        config.write_json(gate._state_path(), self.everything())
        g = self.start()
        self.assertEqual(self.decisions(g), without)
        self.assertEqual(g.breaks.settle(), [])

    def test_the_mode_and_who_administers_come_from_the_guard(self):
        """Lo que dejan en el disco para enseñarlo (guard_mode.json, gate_admins.json) no cambia lo que dijo por el socket."""
        cfg = {"gate": {"mode": "prevent"}}
        self.start()
        self.tell(enforce=True, admins=[1000])
        for enforce in (False, None):
            config.write_json(guard._mode_seen_path(), {"enforce": enforce})
            gate.write_admins([1000, 1001])
            g = self.start()
            self.assertEqual((gate.effective_mode(cfg, g.said), g.policy.admins), ("prevent", {1000}))
        self.assertEqual(gate.effective_mode(cfg), "observe")
        self.tell(admins=[])                                    # ninguna cuenta administra: tampoco las del fichero
        self.assertEqual(self.start().policy.admins, set())

    def test_whether_the_gate_holds_the_opens_is_what_it_answers(self):
        """El guardián se lo pregunta por su socket; lo que ponga el fichero no quita su propia vigilancia."""
        self.start()
        said = []

        def ask(req, timeout=0):
            said.append(req)
            return self.k._dispatch("status", {"op": "status"}, 5)
        self.patch(selfprotect, "ask_gate", ask)
        config.write_json(gate._state_path(), {"files": {"mode": "full"}, "pid": os.getpid(), "start": None, "ran": True})

        def word(opens):
            self.k.opens = opens
            filewatch._gate_word["at"] = None
            return filewatch.gate_word(), filewatch.gate_active()
        g = gate.Gate.__new__(gate.Gate)
        for marks, failed, want in (([], [], ("off", False)), (["/etc/shadow"], [], ("full", True)),
                                    (["/etc/shadow"], ["/root/.ssh"], ("partial", True))):
            g.file_marks, g.file_failed = marks, failed
            self.assertEqual(word(g.opens), want)
        self.assertEqual(word(lambda: {"mode": "unavailable"}), ("unavailable", False))
        self.assertEqual(word(None), ("", False))               # contesta sin decirlo
        n = len(said)
        filewatch.gate_active()
        self.assertEqual(len(said), n)                          # en el mismo barrido, una sola pregunta
        self.ahead = filewatch.GATE_WORD_S
        self.patch(filewatch, "time", gate.time)
        self.assertEqual(filewatch.gate_word(), "")
        self.assertEqual(len(said), n + 1)
        self.patch(selfprotect, "ask_gate", lambda req, timeout=0: None)
        self.assertEqual(word(g.opens), (None, False))

    def test_every_gate_says_it_however_it_starts(self):
        """El de siempre, el de un servidor donde no se pueden retener aperturas y el que tiene lo demás apagado."""
        made = []

        class Enough(BaseException):   # no una interrupción: esa es de quien pasa las pruebas
            pass

        class K:
            extra_fds = taken_by = None

            def __init__(self, *a, **k):
                made.append(self)

            def serve(self, *a, **k):
                return True

            start_follow = close = accept_ok = check_runs = serve

            def loose(self):
                return None

            def poll(self):
                return []

            def sync(self, *a, **k):
                if len(made) > 1:
                    raise Enough      # sin nada que mirar, basta con el arranque
        off = {"gate": {"mode": "off", "files": False}, "self_protection": {"enabled": False}}
        for more in ([], [mock.patch.object(gate.Gate, "open", side_effect=OSError(1, "no"))],
                     [mock.patch.object(config, "config_after_places", lambda **k: off), mock.patch.object(gate, "effective_mode", lambda *a: "off")]):
            r = test_0112_tmpleak._serve(lambda g: g.stop.set(), status=lambda g: None, writes=lambda *a, **k: None, patches=[
                mock.patch.object(selfprotect, "Keeper", K), mock.patch.object(gatesign, "Signer"), *more])
            self.assertIsInstance(r["err"], Enough if len(made) > 1 else type(None))
        self.assertEqual([k.opens()["mode"] for k in made], ["off", "unavailable", "off"])
        self.assertIsInstance(made[0].opens.__self__, gate.Gate)

    def test_what_was_not_known_at_the_start_is_applied_when_it_is(self):
        """El estado sellado que no se podía abrir al arrancar: en cuanto se abre, el gate lo toma y repasa su modo."""
        seen, laps = [], []

        class K:
            extra_fds = None

            def __init__(self, *a, **k):
                seen.append(self)

            def serve(self, *a, **k):
                return True

            start_follow = close = accept_ok = sync = keep_loose = check_runs = serve

            def loose(self):
                return {"apart": {}, "breaks": None} if len(laps) > 1 else None

            def guard_said(self):
                return {"enforce": True, "admins": [1000]}

            def poll(self):
                return []

        def loop_once(g):
            laps.append((g.loose_from, getattr(seen[0], "cfg_refresh", None), g.said))
            if len(laps) > 2:
                g.stop.set()
        r = test_0112_tmpleak._serve(loop_once, status=lambda g: None, writes=lambda *a, **k: None,
                                     patches=[mock.patch.object(selfprotect, "Keeper", K), mock.patch.object(gatesign, "Signer")])
        self.assertIsNone(r["err"])
        self.assertEqual(laps, [(None, None, {})] * 2 + [(seen[0], True, {"enforce": True, "admins": [1000]})])

    def test_a_long_answer_of_the_gate_arrives_whole(self):
        """Con muchas cuentas su estado pasa de 8 KiB."""
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        long = {"ok": True, "accounts_body": {f"cuenta-{i}": "x" * 40 for i in range(500)}}
        t = threading.Thread(target=lambda: (b.recv(4096), b.sendall((json.dumps(long) + "\n").encode())), daemon=True)
        t.start()
        self.assertEqual(selfprotect.exchange(a, {"op": "status"}), long)
        t.join(5)

    def test_who_reads_it_and_what(self):
        """En el gate, `prevent_asked` (que solo puede acabar antes) y cuándo se reinició por un hilo suyo; el guardián, si llegó a correr (que solo puede añadir un
        aviso)."""
        tree = ast.parse(Path(gate.__file__).read_text(encoding="utf-8"))
        readers = {}
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and "read_json(_state_path()" in ast.unparse(fn):
                readers[fn.name] = {n.args[0].value for n in ast.walk(fn) if isinstance(n, ast.Call) and
                                    isinstance(n.func, ast.Attribute) and n.func.attr == "get" and
                                    "_state_path()" in ast.unparse(n.func.value)}
        self.assertEqual(readers, {"_update_state": set(), "take_loose": {"prevent_asked"}, "_run_service": {"prevent_asked"},
                                   "_look_threads": {"gave_up"},
                                   "health_findings": {"ran"}, "status": set()})
        here = Path(gate.__file__).parents[1]
        self.assertEqual({str(p.relative_to(here)) for p in here.rglob("*.py") if '"gate_state.json"' in p.read_text(encoding="utf-8")},
                         {"cli.py", "statefile.py", "modules/gate.py", "modules/doctor.py"})     # cli y doctor, para enseñarlo
        for name in ("Apart", "Breaks"):                        # y a ninguno de los dos le llega de ahí
            calls = [ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Call) and
                     ast.unparse(n.func).rsplit(".", 1)[-1] == name]
            self.assertTrue(calls)
            self.assertFalse([c for c in calls if "_state_path" in c or "read_json" in c], calls)

    def test_it_shows_what_the_gate_watches(self):
        g = self.opened(self.start())
        config.write_json(gate._state_path(), {"apart": {}, "breaks": {}, "avalanche": {}, "prevent_asked": 3})
        gate._save_status(g)
        st = config.read_json(gate._state_path(), {})
        self.assertEqual((st["watching"]["units"], st["prevent_asked"]), (UNITS[:4], 3))
        self.assertAlmostEqual(st["watching"]["until"], time.time() + HOUR, delta=30)
        self.assertFalse({"apart", "breaks", "avalanche"} & set(st))
        self.assertEqual((st["cover"]["kernel"], st["cover"]["tops"]), (False, g.tops))       # y cómo cubre las carpetas de la raíz
        self.ahead = HOUR + 1
        self.assertEqual(g.breaks.shown(), {})


class WhatTheGuardSays(Base):
    CFG = {"gate": {"mode": "prevent"}}

    def test_the_gate_only_observes_if_the_guard_said_so(self):
        for said, seen, want in (({}, None, "prevent"), ({}, False, "prevent"), ({}, True, "prevent"), ({"enforce": True}, False, "prevent"),
                                 ({"enforce": False}, False, "observe"), ({"enforce": False}, None, "observe"),
                                 ({"enforce": False}, True, "prevent")):
            with mock.patch.object(guard, "mode_seen", lambda seen=seen: seen):
                self.assertEqual(gate.effective_mode(self.CFG, said), want, (said, seen))
                self.assertEqual(gate.effective_mode({"gate": {"mode": "observe"}}, said), "observe")

    def test_it_is_kept_in_the_sealed_state(self):
        self.start()
        self.assertEqual(self.k.guard_said(), {})
        self.k.cfg_refresh = False
        self.assertEqual(self.tell(enforce=False, admins=[1001, 1000, 1000]), {"ok": True})
        self.assertTrue(self.k.cfg_refresh)                     # el gate lo aplica en su repaso siguiente
        self.assertEqual(self.k.guard_said(), {"enforce": False, "admins": [1000, 1001]})
        self.tell(admins=[1000])                                # cada cosa por su lado
        with mock.patch.object(self.k, "_persist_auth", side_effect=AssertionError("lo mismo")):
            self.tell(enforce=False, admins=[1000])
            self.tell(enforce="no", admins=["x"])
            self.tell(admins=[True])
            self.tell(admins=[-1])
        g = self.start()
        self.assertEqual((g.said, g.policy.admins), ({"enforce": False, "admins": [1000]}, {1000}))
        self.edit(lambda d: d["guard"]["admins"].append(1001))
        self.assertEqual(self.start().said, {})

    def test_what_it_said_meanwhile_wins(self):
        self.start()
        self.tell(enforce=False, admins=[1000])
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", {k: v for k, v in d.items() if k != "tpm"})):
            g = self.start()
            self.assertEqual((g.said, self.k.guard_said()), ({}, {}))
            self.tell(enforce=True)
        self.k.sec, self.k._auth_recheck_at = None, 0.0
        self.k._recheck_auth()
        g.take_loose(self.k)
        self.assertEqual((g.said, g.policy.admins), ({"enforce": True, "admins": [1000]}, {1000}))

    def test_nobody_else_says_it(self):
        self.start()
        with mock.patch.object(selfprotect, "is_service", lambda pid: False):
            self.k._dispatch("guard_says", {"enforce": False}, 5)
        self.assertEqual(self.k.guard_said(), {})

    def test_the_guard_says_it_in_every_sweep_and_when_it_changes(self):
        asked = []
        self.patch(selfprotect, "ask_gate", lambda req, timeout=0: asked.append(req))
        for name, value in (("_gate_admins_state", {"at": -1e9, "sig": None, "base": set(), "seen": {}}),):
            self.patch(guard, name, value)
        guard._say_mode(True, once=False)
        self.assertEqual((asked.pop(), guard.mode_seen()), ({"op": "guard_says", "enforce": True}, True))
        guard._say_mode(False, once=True)                       # `arx guard --once` no es el servicio
        self.assertEqual((asked, guard.mode_seen()), ([], False))
        self.patch(guard.response, "_admin_accounts", lambda: ["root"])
        self.patch(guard, "_is_admin_uid", lambda uid: False)    # quien tenga una sesión abierta en esta máquina
        guard._gate_admins_compute()
        guard._gate_admins_compute()
        self.assertEqual(asked, [{"op": "guard_says", "admins": [0]}])
        guard._say_mode(True, once=False)
        self.assertEqual(asked[1:], [{"op": "guard_says", "enforce": True, "admins": [0]}])
        self.patch(config, "write_json", mock.Mock(side_effect=OSError(28, "lleno")))
        guard._say_mode(False, once=False)                      # sin sitio en el disco, se lo dice igual
        self.assertEqual(asked[2]["enforce"], False)

    def test_the_service_uses_it_before_the_marks(self):
        src = inspect.getsource(gate._run_service)
        self.assertLess(src.index("g.take_loose(keeper)"), src.index("g.mode = effective_mode(cfg, g.said)"))
        self.assertLess(src.index("g.mode = effective_mode(cfg, g.said)"), src.index("g.rounds.start("))
        self.assertLess(src.index("g.said = keeper.guard_said()"), src.index("effective_mode(cfg_now, g.said)"))
        self.assertLess(src.index("effective_mode(cfg_now, g.said)"), src.index("g.load_policy()"))


class TheGuard(Base):
    def test_it_says_of_which_it_does_not_know(self):
        asked = []
        self.patch(gatebreak, "judge", lambda units: {"a.service": CLEAN})
        self.patch(gatebreak, "recent_packages", lambda: [])
        self.patch(selfprotect, "ask_gate", lambda req, timeout=0: asked.append(req["units"]))
        gatebreak.answer([{"action": "break_ask", "units": ["a.service", "b.service"]}])
        self.assertEqual(asked, [{"a.service": CLEAN, "b.service": None}])


if __name__ == "__main__":
    unittest.main()

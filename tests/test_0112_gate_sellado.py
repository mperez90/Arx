"""0.1.2 · lo que el gate mira sin parar va en su estado sellado.

  · la semana de los servicios de otros slices y lo que rompió varios a la vez (gatebreak) siguen tras reiniciarse el gate solo
    si su estado se comprueba; si no, el gate empieza impidiendo;
  · cada unidad que se miraba sigue mirada cuando el guardián vuelve a contestar por ella;
  · gate_state.json es para enseñar: nada de él deja correr nada."""
import ast
import contextlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import _tpm2fake  # noqa: E402
import test_0112_lim_confianza_tpm  # noqa: E402

from arx import accounts, config, obstime, tpmseal  # noqa: E402
from arx.modules import gate, gatebreak, selfprotect  # noqa: E402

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
        self.patch(obstime, "_readings", lambda: (lambda r: (r[0] + self.ahead, r[1] + self.ahead, r[2]))(real()))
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
        for asked, still in ((time.time() - HOUR, True), (time.time() + 5, False)):
            config.write_json(gate._state_path(), {"prevent_asked": asked})
            self.assertEqual(bool(self.start().breaks.settle()), still)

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

    def test_who_reads_it_and_what(self):
        """En el gate, `prevent_asked` (que solo puede acabar antes) y nada más."""
        tree = ast.parse(Path(gate.__file__).read_text(encoding="utf-8"))
        readers = {}
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and "read_json(_state_path()" in ast.unparse(fn):
                readers[fn.name] = {n.args[0].value for n in ast.walk(fn) if isinstance(n, ast.Call) and
                                    isinstance(n.func, ast.Attribute) and n.func.attr == "get" and
                                    "_state_path()" in ast.unparse(n.func.value)}
        self.assertEqual(readers, {"_update_state": set(), "take_loose": {"prevent_asked"}, "run_service": {"prevent_asked"},
                                   "health_findings": set(), "status": set()})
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
        self.ahead = HOUR + 1
        self.assertEqual(g.breaks.shown(), {})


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

"""rc4 · cambios seguidos de un mismo fichero de integridad: UN incidente (módulo `burst`).

Piloto B, escenario f5-lenta: /etc/sudoers.d/zz-f5-lenta se escribe letra a letra, una cada 4 s; cada estado intermedio abría su
propio crit (~28 en 2 min por host). Ahora: el primer estado avisa al instante, los siguientes actualizan el mismo incidente
(estado final, recuento y lista de cambios) sin aviso nuevo salvo que suba la gravedad, y al vencer la ventana se avisa una vez
con el estado final si cambió desde lo último avisado.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import contextlib
import json
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

T0 = 1_000_000.0
_LINE = "nobody ALL=(ALL) NOPASSWD:ALL\n"


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
    os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
    return d


def state(path, sha, sev="crit", summary=None):
    """El hallazgo que `integrity.drift` da para un estado de un fichero."""
    from arx.modules import integrity
    return integrity._finding(sev, "sudoers_d", path, {"sha": sha}, f"{path}: {summary or sha}",
                              "critical file altered → possible tampering or persistence")


class Clocked(unittest.TestCase):
    """El reloj de las ráfagas, en la mano de la prueba."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import burst
        self.burst = burst
        burst.reset()
        self.addCleanup(burst.reset)
        self.t = [T0]
        patch = mock.patch.object(burst, "_now", lambda: self.t[0])
        patch.start()
        self.addCleanup(patch.stop)

    def at(self, seconds):
        self.t[0] = T0 + seconds
        return self.t[0]

    def co(self, seconds, *findings):
        """Un barrido a los `seconds` s con estos hallazgos (se devuelven los mismos, reescritos)."""
        self.at(seconds)
        return self.burst.coalesce(list(findings))


# ── la máquina de estados ────────────────────────────────────────────────────
class TheStateMachine(Clocked):
    P = "/etc/sudoers.d/zz-f5-lenta"

    def test_the_first_state_goes_out_as_it_is(self):
        (f,) = self.co(0, state(self.P, "a"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|a")
        self.assertNotIn("burst", f)

    def test_a_new_state_inside_the_window_is_the_same_incident(self):
        self.co(0, state(self.P, "a"))
        (f,) = self.co(4, state(self.P, "b"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|a")          # la huella del primero
        self.assertEqual((f["burst"]["n"], f["burst"]["phase"]), (2, "update"))

    def test_the_count_and_the_list_of_changes_travel_with_the_update(self):
        self.co(0, state(self.P, "a", summary="n"))
        self.co(4, state(self.P, "b", summary="no"))
        (f,) = self.co(8, state(self.P, "c", summary="nob"))
        b = f["burst"]
        self.assertEqual((b["n"], b["window_s"], b["omitted"]), (3, 8, 0))
        self.assertEqual([c["what"].rsplit(": ", 1)[1] for c in b["changes"]], ["n", "no", "nob"])
        self.assertTrue(all({"at", "sev", "what"} <= set(c) for c in b["changes"]))

    def test_the_same_state_again_is_not_a_change(self):
        self.co(0, state(self.P, "a"))
        self.co(4, state(self.P, "b"))
        (f,) = self.co(8, state(self.P, "b"))
        self.assertNotIn("burst", f)                                       # nada que registrar ni avisar
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|a")

    def test_a_rise_in_severity_is_flagged_at_that_moment(self):
        self.co(0, state(self.P, "a", sev="high"))
        (f,) = self.co(4, state(self.P, "b", sev="high"))
        self.assertEqual(f["burst"]["phase"], "update")
        (f,) = self.co(8, state(self.P, "c", sev="crit"))
        self.assertEqual(f["burst"]["phase"], "escalated")

    def test_the_same_or_a_lower_severity_is_not_a_rise(self):
        self.co(0, state(self.P, "a", sev="crit"))
        for i, sev in enumerate(("crit", "high", "med"), 1):
            (f,) = self.co(4 * i, state(self.P, f"s{i}", sev=sev))
            self.assertEqual(f["burst"]["phase"], "update", sev)

    def test_what_was_alerted_is_the_bar_a_later_rise_has_to_clear(self):
        """Tras avisar de un `crit`, subir a `high` no es subir; tras avisar de `high`, subir a `crit` sí."""
        self.co(0, state(self.P, "a", sev="high"))
        (f,) = self.co(4, state(self.P, "b", sev="crit"))
        self.assertEqual(f["burst"]["phase"], "escalated")
        (f,) = self.co(8, state(self.P, "c", sev="high"))
        self.assertEqual(f["burst"]["phase"], "update")
        (f,) = self.co(12, state(self.P, "d", sev="crit"))
        self.assertEqual(f["burst"]["phase"], "update")                   # ya se avisó de un crit

    def test_the_window_closes_once_with_the_final_state(self):
        self.co(0, state(self.P, "a"))
        self.co(40, state(self.P, "b"))
        (f,) = self.co(60, state(self.P, "b"))
        self.assertEqual((f["burst"]["phase"], f["burst"]["n"]), ("closing", 2))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|a")
        (f,) = self.co(64, state(self.P, "b"))
        self.assertNotIn("burst", f)                                       # y no se repite

    def test_the_window_is_measured_from_the_first_change_not_from_the_last(self):
        self.co(0, state(self.P, "a"))
        for i in range(1, 15):
            (f,) = self.co(4 * i, state(self.P, f"s{i}"))
            self.assertEqual(f["burst"]["phase"], "update")
        (f,) = self.co(60, state(self.P, "s14"))
        self.assertEqual(f["burst"]["phase"], "closing")

    def test_no_closing_alert_if_nothing_changed_since_the_first_alert(self):
        self.co(0, state(self.P, "a"))
        (f,) = self.co(60, state(self.P, "a"))
        self.assertNotIn("burst", f)

    def test_no_closing_alert_if_the_last_state_is_the_one_already_alerted(self):
        self.co(0, state(self.P, "a", sev="high"))
        self.co(4, state(self.P, "b", sev="crit"))                         # avisó la subida con este estado
        (f,) = self.co(60, state(self.P, "b", sev="crit"))
        self.assertNotIn("burst", f)

    def test_the_closing_goes_out_even_if_the_final_state_is_milder(self):
        self.co(0, state(self.P, "a", sev="crit"))
        self.co(4, state(self.P, "b", sev="med"))
        (f,) = self.co(60, state(self.P, "b", sev="med"))
        self.assertEqual((f["burst"]["phase"], f["sev"]), ("closing", "med"))

    def test_a_state_after_the_window_is_another_incident(self):
        self.co(0, state(self.P, "a"))
        self.co(4, state(self.P, "b"))
        (f,) = self.co(70, state(self.P, "c"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|c")             # huella propia
        self.assertNotIn("burst", f)                                       # primer estado: aviso al instante

    def test_the_final_state_stays_the_same_incident_for_as_long_as_the_file_stays_so(self):
        """Sin esto cada barrido volvería a dar por nuevo un fichero desviado que nadie ha aceptado."""
        self.co(0, state(self.P, "a"))
        self.co(4, state(self.P, "b"))
        self.co(60, state(self.P, "b"))
        for t in (90, 600, 86_400):
            (f,) = self.co(t, state(self.P, "b"))
            self.assertEqual(f["fp_key"], f"integrity|{self.P}|a", t)
            self.assertNotIn("burst", f)

    def test_two_files_are_two_incidents(self):
        q = "/etc/sudoers.d/otro"
        self.co(0, state(self.P, "a"), state(q, "x"))
        fa, fq = self.co(4, state(self.P, "b"), state(q, "y"))
        self.assertEqual((fa["fp_key"], fq["fp_key"]), (f"integrity|{self.P}|a", f"integrity|{q}|x"))
        self.assertEqual((fa["burst"]["n"], fq["burst"]["n"]), (2, 2))

    def test_each_file_has_its_own_window(self):
        q = "/etc/sudoers.d/otro"
        self.co(0, state(self.P, "a"))
        self.co(50, state(self.P, "b"), state(q, "x"))
        fa, fq = self.co(70, state(self.P, "b"), state(q, "y"))
        self.assertEqual(fa["burst"]["phase"], "closing")                  # la suya venció
        self.assertEqual((fq["fp_key"], fq["burst"]["phase"]), (f"integrity|{q}|x", "update"))   # la de q sigue abierta

    def test_permissions_are_their_own_change(self):
        perm = state(self.P, "m1")
        perm["fp_key"] = f"integrity|{self.P}|perm:abc:644:0:0"
        self.co(0, state(self.P, "a"), perm)
        fa, fp = self.co(4, state(self.P, "b"), dict(perm))
        self.assertEqual(fa["burst"]["n"], 2)
        self.assertNotIn("burst", fp)                                      # el mismo estado de permisos: sin cambio

    def test_what_is_not_a_change_of_a_file_is_left_alone(self):
        other = {"kind": "listen_ports", "sev": "high", "detail": "x", "fp_key": "listen|1", "target": {"path": self.P}}
        nopath = {"kind": "integrity", "sev": "high", "detail": "y", "fp_key": "integrity|sudoers", "target": {"file": "g"}}
        odd = {"kind": "integrity", "sev": "high", "detail": "z", "fp_key": "otra cosa", "target": {"path": self.P}}
        before = [dict(other), dict(nopath), dict(odd)]
        self.assertEqual(self.co(0, other, nopath, odd), before)
        self.assertEqual(self.co(4, other, nopath, odd), before)

    def test_a_change_to_arx_itself_is_never_folded_into_a_burst(self):
        """`self_tamper` lleva la misma huella `integrity|ruta|sha`, pero que alguien toque a Arx se avisa cada vez."""
        a = state(self.P, "a")
        a["kind"] = "self_tamper"
        b = state(self.P, "b")
        b["kind"] = "self_tamper"
        self.assertEqual(self.co(0, a)[0]["fp_key"], f"integrity|{self.P}|a")
        (fb,) = self.co(4, b)
        self.assertEqual(fb["fp_key"], f"integrity|{self.P}|b")
        self.assertNotIn("burst", fb)

    def test_a_clean_instant_in_the_middle_of_a_write_does_not_split_the_burst(self):
        self.co(0, state(self.P, "a"))
        self.co(4)                                                         # un estado «sin cambio de significado»
        (f,) = self.co(8, state(self.P, "b"))
        self.assertEqual((f["fp_key"], f["burst"]["n"]), (f"integrity|{self.P}|a", 2))

    def test_a_file_that_goes_back_to_normal_closes_without_a_word(self):
        self.co(0, state(self.P, "a"))
        self.co(4, state(self.P, "b"))
        self.co(30)                                                        # ya no está desviado
        self.assertFalse(self.burst.due())
        self.co(61)
        self.assertFalse(self.burst.due())                                 # venció sin hallazgo: se cierra, sin aviso
        (f,) = self.co(70, state(self.P, "b"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|a")             # y el mismo estado sigue siendo el mismo incidente
        self.assertNotIn("burst", f)

    def test_the_clock_going_backwards_does_not_hold_a_window_open(self):
        self.co(0, state(self.P, "a"))
        (f,) = self.co(-500, state(self.P, "b"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|b")             # tratada como vencida: otro incidente

    def test_every_change_is_counted_but_only_the_first_and_the_last_travel(self):
        self.co(0, state(self.P, "s0", summary="0"))
        for i in range(1, 60):
            (f,) = self.co(i * 0.5, state(self.P, f"s{i}", summary=str(i)))
        b = f["burst"]
        self.assertEqual(b["n"], 60)                                       # el recuento es exacto
        self.assertEqual(len(b["changes"]), self.burst.MAX_STATES)
        self.assertEqual(b["omitted"], 60 - self.burst.MAX_STATES)
        self.assertTrue(b["changes"][0]["what"].endswith(": 0"))           # el primero se conserva
        self.assertTrue(b["changes"][-1]["what"].endswith(": 59"))         # y el último

    def test_a_secret_in_a_change_is_not_kept(self):
        self.co(0, state(self.P, "a", summary="export TOKEN=sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        (f,) = self.co(4, state(self.P, "b"))
        self.assertNotIn("sk-ant-api03-AAAA", json.dumps(f["burst"]))
        with open(self.burst._file()) as f:
            self.assertNotIn("sk-ant-api03-AAAA", f.read())


class DueAndDeadline(Clocked):
    P = "/etc/a"

    def test_nothing_is_due_without_bursts(self):
        self.assertFalse(self.burst.due())
        self.assertIsNone(self.burst.next_deadline())

    def test_an_open_window_is_not_due_until_it_expires(self):
        self.co(0, state(self.P, "a"))
        self.at(30)
        self.assertFalse(self.burst.due())
        self.assertEqual(self.burst.next_deadline(), self.burst.WINDOW_S - 30)
        self.at(self.burst.WINDOW_S)
        self.assertTrue(self.burst.due())
        self.assertEqual(self.burst.next_deadline(), 0.0)

    def test_it_is_not_due_any_more_once_closed(self):
        self.co(0, state(self.P, "a"))
        self.co(70, state(self.P, "a"))
        self.assertFalse(self.burst.due())
        self.assertIsNone(self.burst.next_deadline())

    def test_the_soonest_window_is_the_one_that_counts(self):
        self.co(0, state("/etc/a", "a"))
        self.co(20, state("/etc/a", "a"), state("/etc/b", "b"))
        self.at(25)
        self.assertEqual(self.burst.next_deadline(), self.burst.WINDOW_S - 25)


class Persistence(Clocked):
    P = "/etc/sudoers.d/zz-f5-lenta"

    def test_a_restart_in_the_middle_keeps_the_incident(self):
        self.co(0, state(self.P, "a"))
        self.co(4, state(self.P, "b"))
        self.burst.reset()                                                 # el servicio se reinicia
        (f,) = self.co(8, state(self.P, "c"))
        self.assertEqual((f["fp_key"], f["burst"]["n"]), (f"integrity|{self.P}|a", 3))

    def test_a_restart_after_the_close_does_not_turn_the_final_state_into_a_new_finding(self):
        self.co(0, state(self.P, "a"))
        self.co(4, state(self.P, "b"))
        self.co(60, state(self.P, "b"))
        self.burst.reset()
        (f,) = self.co(120, state(self.P, "b"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|a")
        self.assertNotIn("burst", f)

    def test_the_registry_is_private(self):
        self.co(0, state(self.P, "a"))
        self.assertEqual(os.stat(self.burst._file()).st_mode & 0o777, 0o600)

    def test_a_damaged_registry_is_ignored(self):
        for junk in ("no es json", "[]", '{"/etc/a": 5}', '{"/etc/a": {"root": 1}}'):
            with open(self.burst._file(), "w") as f:
                f.write(junk)
            self.burst.reset()
            (f,) = self.co(0, state("/etc/a", "a"))
            self.assertEqual(f["fp_key"], "integrity|/etc/a|a", junk)

    def test_a_state_directory_per_registry(self):
        self.co(0, state(self.P, "a"))
        _isolate(self)                                                         # otro directorio de estado: otro registro
        (f,) = self.co(4, state(self.P, "b"))
        self.assertEqual(f["fp_key"], f"integrity|{self.P}|b")

    def test_without_disk_the_burst_still_works_in_memory(self):
        with mock.patch.object(self.burst.config, "write_json", side_effect=OSError("disco lleno")):
            self.co(0, state(self.P, "a"))
            (f,) = self.co(4, state(self.P, "b"))
        self.assertEqual(f["burst"]["n"], 2)

    def test_the_registry_is_bounded_and_never_forgets_an_open_burst_for_room(self):
        with mock.patch.object(self.burst, "MAX_BURSTS", 5):
            for i in range(8):
                self.co(i * 100, state(f"/etc/f{i}", "x"))                 # cada una vence antes de la siguiente
            reg = self.burst._registry()
            self.assertLessEqual(len(reg), 5)
            self.assertIn("/etc/f7", reg)                                  # la más reciente se queda


# ── la cadena entera: hallazgo → incidente → aviso ───────────────────────────
class Chain(Clocked):
    """`guard._integrity_drift` con ficheros de verdad → `response.handle` → `SlowLayer` → el canal."""

    SUDOERS = "sudoers_d"

    def setUp(self):
        super().setUp()
        from arx import i18n
        from arx.modules import baseline, guard, integrity, response
        self.g, self.i, self.r, self.b = guard, integrity, response, baseline
        i18n.set_lang("es")
        self.layout = {}
        self.sent = []
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        for target, name, value in ((integrity, "groups", lambda: self.layout),
                                    (baseline, "adopt_integrity_files", lambda *a, **k: None),
                                    (baseline, "mark_integrity_pending", lambda g: None),
                                    (guard.notify, "channels", lambda cfg=None: ["telegram"]),
                                    (guard.notify, "passes_min_sev", lambda *a, **k: True),
                                    (guard.notify, "in_quiet_hours", lambda *a, **k: False),
                                    (guard.notify, "muted", lambda *a, **k: False),
                                    (guard.notify, "send", lambda text, cfg=None, **k: self.sent.append(text))):
            self.stack.enter_context(mock.patch.object(target, name, value))
        eng = self.stack.enter_context(mock.patch.object(guard.engine, "Engine"))
        eng.return_value.providers_in_order.return_value = []             # sin modelo: el aviso sale en el barrido
        self.slow = guard.SlowLayer({}, {"meta": {}, "sets": {}}, enforce=False)
        self.base = None

    def file(self, name, text, group=None):
        path = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        group = group or self.SUDOERS
        if path not in self.layout.setdefault(group, []):
            self.layout[group].append(path)
        return path

    def seal(self):
        files = self.i.snapshot()[0]
        self.r.backup_critical({g: [p for p in ps if os.path.isfile(p)] for g, ps in self.layout.items()})
        self.base = {"integrity": {"x": "y"}, "integrity_files": files,
                     "meta": {"integrity_groups": list(self.i.GROUP_NAMES)}}

    def tick(self, seconds, **writes):
        """Un barrido a los `seconds` s, tras escribir lo que toque: lo que hace el bucle del guardián."""
        self.at(seconds)
        for name, text in writes.items():
            self.file(name, text)
        found = self.g._integrity_drift(self.base, False)
        outs = [self.r.handle(f, enforce=False, cfg={}) for f in found]
        self.slow.feed(found, outs)
        return found, outs

    def incidents(self):
        path = self.r._incidents_path()
        return [json.loads(ln) for ln in path.read_text().splitlines()] if path.exists() else []


class SlowWrite(Chain):
    """El escenario f5-lenta del piloto B."""

    LINE = _LINE
    FILE = "sudoers.d/zz-f5-lenta"
    # 15 estados, uno cada 4 s, de t=0 a t=56: «no», «nobo»… hasta la línea entera
    STATES = [_LINE[:i] for i in range(2, 30, 2)] + [_LINE]

    def setUp(self):
        super().setUp()
        self.file(self.FILE, "")
        self.seal()
        os.unlink(os.path.join(self.d, self.FILE))

    def write(self, first=0, last=None):
        for k, text in enumerate(self.STATES[:last], 0):
            if k >= first:
                self.tick(4 * k, **{self.FILE: text})

    def test_one_immediate_alert_and_one_at_the_close(self):
        self.write(last=1)
        self.assertEqual(len(self.sent), 1)                                # el primero, al instante
        self.assertIn("concede algo nuevo: no", self.sent[0])
        self.assertNotIn("seguidos", self.sent[0])
        self.write(first=1)
        self.assertEqual(len(self.sent), 1, self.sent[1:])                 # 14 cambios más, ningún aviso nuevo
        self.tick(60)                                                      # vence la ventana
        self.assertEqual(len(self.sent), 2)
        self.assertIn("Estado final tras 15 cambios seguidos en 56 s", self.sent[1])
        self.assertIn("nobody ALL=(ALL) NOPASSWD:ALL", self.sent[1])
        for t in (64, 90, 400, 3600):
            self.tick(t)
        self.assertEqual(len(self.sent), 2)                                # y no se repite

    def test_it_is_one_incident_with_the_final_state_the_count_and_every_change(self):
        self.write()
        self.tick(60)
        rows = [e for e in self.incidents() if e.get("kind") == "incident"]
        self.assertEqual(len({e["fp"] for e in rows}), 1, [e["detail"][-40:] for e in rows])   # UN incidente
        last = rows[-1]
        ev = last["evidence"]
        self.assertEqual(ev["count"], 15)
        self.assertEqual(len(ev["changes"]), 15)                           # ningún estado intermedio se pierde
        self.assertIn("concede algo nuevo: no", ev["changes"][0]["what"])
        self.assertIn("NOPASSWD:ALL", ev["changes"][-1]["what"])
        self.assertIn("+nobody ALL=(ALL) NOPASSWD:ALL", ev["diff"])        # el diff es el del estado final
        self.assertIn("NOPASSWD:ALL", last["detail"])
        self.assertEqual(last["revision"], 15)
        self.assertNotIn("revision", rows[0])                              # el primero, tal cual
        self.assertEqual(len(self.r.list_pending()), 1)                    # y un solo pendiente Tier 2
        self.assertIn("NOPASSWD:ALL", self.r.list_pending()[0]["detail"])  # con el último estado
        self.assertEqual(len(self.r.load_findings()), 1)
        self.assertEqual(self.r.load_findings()[last["fp"]]["detail"], last["detail"])

    def test_arx_explain_shows_the_final_state_and_every_change(self):
        from arx.modules import explain
        self.write()
        fp = self.incidents()[0]["fp"]
        inc, why = explain.find(self.incidents(), fp[:6])
        self.assertIsNone(why)
        text = explain.render(inc, self.incidents())
        self.assertIn("15 cambios seguidos", text)
        self.assertIn("concede algo nuevo: no", text)
        self.assertIn("NOPASSWD:ALL", text)
        self.assertEqual(inc["revision"], 15)
        self.assertEqual(len(explain.history(self.incidents(), inc)), 1)   # el historial no son las 15 vueltas
        self.assertFalse([r for r in explain.related(self.incidents(), inc) if r.get("revision")])

    def test_a_write_that_outlasts_the_window_is_two_incidents_and_four_alerts_not_thirty(self):
        """~2 minutos de escritura (30 estados): dos ventanas. El barrido de cierre va a su hora, antes de la siguiente escritura."""
        for k in range(30):
            self.at(4 * k)
            if self.burst.due():
                self.tick(4 * k)                                           # lo que el bucle hace al vencer la ventana
            self.tick(4 * k, **{self.FILE: ("x" * (k + 1)) if k < 29 else self.LINE})
        self.tick(4 * 29 + 10)
        self.tick(4 * 29 + 20)                                             # venció la segunda ventana
        rows = [e for e in self.incidents() if e.get("kind") == "incident"]
        self.assertEqual(len({e["fp"] for e in rows}), 2)
        self.assertEqual(len(self.sent), 4, [s.splitlines()[0][-60:] for s in self.sent])

    def test_a_change_after_the_window_alerts_at_once(self):
        self.tick(0, **{self.FILE: "n"})
        self.tick(100, **{self.FILE: "nobody ALL=(ALL) NOPASSWD:ALL\n"})
        self.assertEqual(len(self.sent), 2)
        self.assertIn("NOPASSWD:ALL", self.sent[1])
        self.assertNotIn("cambios seguidos", self.sent[1])

    def test_a_single_change_has_one_alert_and_no_closing(self):
        self.tick(0, **{self.FILE: self.LINE})
        for t in (30, 60, 61, 120):
            self.tick(t)
        self.assertEqual(len(self.sent), 1)

    def test_the_outcome_says_what_to_tell(self):
        _, o0 = self.tick(0, **{self.FILE: "n"})
        _, o1 = self.tick(4, **{self.FILE: "no"})
        _, o2 = self.tick(60)
        self.assertTrue(o0[0]["new"])
        self.assertEqual((o1[0]["new"], o1[0].get("renotify"), o1[0]["revision"]), (False, None, 2))
        self.assertEqual((o2[0]["new"], o2[0].get("renotify")), (False, "closing"))
        self.assertEqual(o0[0]["fp"], o1[0]["fp"])
        self.assertEqual(o0[0]["fp"], o2[0]["fp"])


class TwoFiles(Chain):

    def test_two_different_files_are_two_incidents_each_with_its_own_alert_and_close(self):
        self.file("sudoers.d/a", "")
        self.file("sudoers.d/b", "")
        self.seal()
        os.unlink(os.path.join(self.d, "sudoers.d/a"))
        os.unlink(os.path.join(self.d, "sudoers.d/b"))
        self.tick(0, **{"sudoers.d/a": "alice ALL=(ALL) ALL\n", "sudoers.d/b": "bob ALL=(ALL) ALL\n"})
        n0 = len(self.sent)                                                # M2 puede juntarlos en un mensaje
        self.assertGreaterEqual(n0, 1)
        self.tick(4, **{"sudoers.d/a": "alice ALL=(ALL) NOPASSWD:ALL\n", "sudoers.d/b": "bob ALL=(ALL) NOPASSWD:ALL\n"})
        self.assertEqual(len(self.sent), n0)                               # sin aviso nuevo
        self.tick(60)
        self.assertEqual(len(self.sent), n0 + 1)
        closing = self.sent[-1]
        self.assertIn("sudoers.d/a", closing)
        self.assertIn("sudoers.d/b", closing)
        rows = [e for e in self.incidents() if e.get("kind") == "incident"]
        self.assertEqual(len({e["fp"] for e in rows}), 2)
        self.assertEqual(len(self.r.list_pending()), 2)


class Severity(Chain):
    """Con hallazgos sintéticos: la gravedad la fija la prueba."""

    P = "/etc/sudoers.d/x"

    def step(self, seconds, sha, sev, summary=None):
        self.at(seconds)
        found = self.burst.coalesce([state(self.P, sha, sev, summary)])
        outs = [self.r.handle(f, enforce=False, cfg={}) for f in found]
        self.slow.feed(found, outs)
        return found, outs

    def test_a_rise_in_severity_alerts_at_that_moment_and_the_close_does_not_repeat_it(self):
        self.step(0, "a", "high")
        self.assertEqual(len(self.sent), 1)
        self.step(4, "b", "high")
        self.assertEqual(len(self.sent), 1)
        self.step(8, "c", "crit")
        self.assertEqual(len(self.sent), 2)                                # en el momento de subir
        self.assertIn("La gravedad subió tras 3 cambios seguidos", self.sent[1])
        self.assertIn("[crit]", self.sent[1])
        self.step(60, "c", "crit")
        self.assertEqual(len(self.sent), 2)                                # el estado final es el que ya se avisó

    def test_a_milder_final_state_is_still_told_at_the_close(self):
        self.step(0, "a", "crit")
        self.step(4, "b", "med")
        self.assertEqual(len(self.sent), 1)
        self.step(60, "b", "med")
        self.assertEqual(len(self.sent), 2)
        self.assertIn("Estado final tras 2 cambios seguidos", self.sent[1])

    def test_a_closing_alert_for_a_non_critical_file_is_not_swallowed_as_already_alerted(self):
        """M2 deja un grupo abierto 5 min y avisa lo siguiente en una línea; el cierre trae el estado final: sale completo."""
        self.step(0, "a", "high")
        self.step(4, "b", "high")
        self.step(60, "b", "high")
        self.assertEqual(len(self.sent), 2)
        self.assertIn("Estado final tras 2 cambios seguidos", self.sent[1])
        self.assertNotIn("ya avisado", self.sent[1])

    def test_an_update_never_goes_to_the_model_or_the_channel(self):
        self.step(0, "a", "high")
        queued = len(self.slow.queue)
        _, outs = self.step(4, "b", "high")
        self.assertNotIn("renotify", outs[0])
        self.assertEqual(len(self.slow.queue), queued)

    def test_a_closing_does_not_wait_for_the_models_window(self):
        """Con modelo y su ventana sin cumplir, lo nuevo que no es crit espera; el cierre de una ráfaga (o su subida) no."""
        self.slow.last_llm = self.g.time.monotonic()
        with mock.patch.object(self.g.engine.Engine.return_value, "providers_in_order", return_value=["p"]), \
                mock.patch.object(self.slow, "_ask_model", lambda batch: (None, [], [])):
            self.step(0, "a", "high")
            self.assertEqual(len(self.sent), 0)                            # lo nuevo (high) espera su ventana
            self.slow.feed([], [], flush=True)
            self.assertEqual(len(self.sent), 1)
            self.step(4, "b", "high")
            self.step(60, "b", "high")
            self.assertEqual(len(self.sent), 2)                            # el cierre sale en el barrido, sin esperar

    def test_quiet_hours_still_defer_a_non_critical_closing(self):
        self.step(0, "a", "high")
        self.step(4, "b", "high")
        with mock.patch.object(self.g.notify, "in_quiet_hours", lambda *a, **k: True), \
                mock.patch.object(self.g.notify, "defer_findings") as defer:
            self.step(60, "b", "high")
        defer.assert_called_once()
        self.assertEqual(len(self.sent), 1)


# ── el bucle del guardián ────────────────────────────────────────────────────
class GuardLoop(Clocked):
    P = "/etc/sudoers.d/x"

    def setUp(self):
        super().setUp()
        from arx.modules import guard
        self.g = guard
        # 0.1.2 (04-M4/B9): lo aplazado por otras pruebas (un autor que se espera) no adelanta esta espera
        guard._deferred.clear()
        with guard._woken_lock:
            guard._woken.clear()

    def full(self):
        with mock.patch.object(self.g.events, "check", lambda handle: (True, [])):
            return self.g._needs_full([], self.g.time.monotonic())

    def test_a_window_that_expires_asks_for_a_full_sweep(self):
        self.assertFalse(self.full())
        self.co(0, state(self.P, "a"))
        self.at(10)
        self.assertFalse(self.full())
        self.at(61)
        self.assertTrue(self.full())                                       # el aviso de cierre no espera al barrido de respaldo
        self.co(61, state(self.P, "a"))
        self.assertFalse(self.full())

    def test_the_wait_wakes_up_when_the_window_closes(self):
        waited = []
        self.co(0, state(self.P, "a"))
        self.at(45)
        with mock.patch.object(self.g._wake, "wait", lambda timeout=None: waited.append(timeout)), \
                mock.patch.object(self.g.time, "sleep", lambda s: None):
            self.g._wait(30, self.g.time.monotonic())
            self.assertEqual(waited[-1], 15.0)                             # faltan 15 s: no los 30 del intervalo
            self.at(10)
            self.g._wait(30, self.g.time.monotonic())
            self.assertEqual(waited[-1], 30)                               # lejos: el intervalo de siempre

    def test_without_open_windows_the_wait_is_the_interval(self):
        waited = []
        with mock.patch.object(self.g._wake, "wait", lambda timeout=None: waited.append(timeout)), \
                mock.patch.object(self.g.time, "sleep", lambda s: None):
            self.g._wait(30, self.g.time.monotonic())
        self.assertEqual(waited, [30])


# ── la evidencia y el texto ──────────────────────────────────────────────────
class EvidenceAndText(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import explain
        self.e = explain

    def finding(self, n=3, phase="update", sev="crit"):
        return {"kind": "integrity", "sev": sev, "detail": "/etc/x: concede algo nuevo: c", "why": "porque sí",
                "fp_key": "integrity|/etc/x|a", "target": {"path": "/etc/x", "file": "sudoers_d"}, "diff": "+c",
                "burst": {"n": n, "window_s": 8, "phase": phase, "omitted": 0,
                          "changes": [{"at": "2026-11-28T10:00:0%dZ" % i, "sev": sev, "what": "paso %d" % i} for i in range(n)]}}

    def incident(self, **kw):
        f = self.finding(**kw)
        return {"detail": f["detail"], "sev": f["sev"], "why": f["why"], "finding_kind": "integrity", "target": f["target"],
                "fp": "abcdef0123", "evidence": self.e.evidence_of(f)}

    def test_the_evidence_carries_the_count_and_the_changes(self):
        ev = self.e.evidence_of(self.finding(n=3))
        self.assertEqual((ev["count"], ev["window_s"], ev["phase"]), (3, 8, "update"))
        self.assertEqual([c["what"] for c in ev["changes"]], ["paso 0", "paso 1", "paso 2"])
        self.assertEqual(ev["diff"], "+c")

    def test_one_change_is_just_one_change(self):
        f = self.finding(n=1)
        self.assertNotIn("count", self.e.evidence_of(f))
        f.pop("burst")
        self.assertNotIn("changes", self.e.evidence_of(f))

    def test_the_alert_says_which_moment_it_is(self):
        for phase, want in (("closing", "Estado final tras 3 cambios seguidos en 8 s"),
                            ("escalated", "La gravedad subió tras 3 cambios seguidos en 8 s"),
                            ("update", "3 cambios seguidos en 8 s hasta ahora")):
            self.assertIn(want, self.e.alert_text(self.incident(phase=phase)), phase)

    def test_a_single_change_has_the_alert_of_always(self):
        self.assertNotIn("seguidos", self.e.alert_text(self.incident(n=1)))

    def test_the_list_of_changes_is_text_an_attacker_wrote_and_is_sanitized(self):
        f = self.finding(n=2)
        f["burst"]["changes"][0]["what"] = "\x1b[31mrojo\x1b[0m"
        text = self.e.render({**self.incident(n=2), "evidence": self.e.evidence_of(f)}, [])
        self.assertNotIn("\x1b", text)

    def test_arx_explain_lists_every_change_with_its_time_and_severity(self):
        text = self.e.render(self.incident(n=3), [])
        self.assertIn("3 cambios seguidos en 8 s", text)
        for i in range(3):
            self.assertIn(f"2026-11-28T10:00:0{i}Z  [crit] paso {i}", text)

    def test_arx_explain_says_how_many_it_does_not_show(self):
        f = self.finding(n=30)
        f["burst"]["omitted"] = 10
        text = self.e.render({**self.incident(n=30), "evidence": self.e.evidence_of(f)}, [])
        self.assertIn("y 20 cambios más entre medias", text)               # 10 sin guardar + 10 que no caben en la pantalla

    def test_a_huge_incident_keeps_the_count_and_a_few_changes(self):
        f = self.finding(n=40)
        f["burst"]["changes"] = [{"at": "t", "sev": "crit", "what": "x" * 200 + str(i)} for i in range(40)]
        f["diff"] = "+" + "y" * 400
        inc = {"kind": "incident", "fp": "abcdef0123", "detail": f["detail"], "sev": "crit", "evidence": self.e.evidence_of(f)}
        with mock.patch.object(self.e, "MAX_INCIDENT_BYTES", 3000):
            out = self.e.cap_incident(inc)
        self.assertLessEqual(self.e._size(out), 3000)
        self.assertEqual(out["evidence"]["count"], 40)
        self.assertEqual(len(out["evidence"]["changes"]), 6)
        self.assertEqual(out["evidence"]["omitted"], 34)

    def test_the_updates_of_an_incident_are_not_other_incidents(self):
        first = {"kind": "incident", "fp": "f1", "at": "2026-11-28T10:00:00+00:00", "target": {"path": "/etc/x"}}
        rev = {"kind": "incident", "fp": "f1", "at": "2026-11-28T10:00:04+00:00", "target": {"path": "/etc/x"}, "revision": 2}
        last = {"kind": "incident", "fp": "f1", "at": "2026-11-28T10:00:08+00:00", "target": {"path": "/etc/x"}, "revision": 3}
        other = {"kind": "incident", "fp": "f2", "at": "2026-11-28T10:00:09+00:00", "target": {"path": "/etc/x"}}
        log = [first, rev, last, other]
        self.assertEqual(self.e.related(log, last), [first, other])
        self.assertEqual(self.e.history(log, last), [first])


class PendingFollowsTheIncident(unittest.TestCase):

    def test_the_pending_action_shows_the_latest_state(self):
        _isolate(self)
        from arx.modules import response
        first = state("/etc/sudoers.d/x", "a", "high", "n")
        response.handle(first, enforce=False, cfg={})
        later = state("/etc/sudoers.d/x", "b", "crit", "no")
        later["burst"] = {"n": 2, "window_s": 4, "phase": "update", "changes": [], "omitted": 0}
        later["fp_key"] = first["fp_key"]
        response.handle(later, enforce=False, cfg={})
        (p,) = response.list_pending()
        self.assertEqual((p["sev"], p["detail"].rsplit(": ", 1)[1]), ("crit", "no"))
        self.assertEqual(p["id"], response.fingerprint(first)[:6])


if __name__ == "__main__":
    unittest.main()

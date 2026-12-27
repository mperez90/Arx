"""0.1.2 · robustez · tercera ronda: lo que encontraron las verificaciones de la pista (R-N# registro/estado,
G-N# guardián/sensores). Cada prueba reproduce el fallo que describe la verificación.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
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

from _fulldisk import FullDisk  # noqa: E402

from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import logchain, response, vitals, witness  # noqa: E402
from arx.modules import witness_cli as wcli  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

T0 = 1_780_000_000.0
URL = "https://testigo.example:8445"
PIN = "ab" * 32



# 0.1.2 · lim-confianza (L3-7): estas pruebas son de la retención por BORRADO (lo de antes de 0.1.2, que sigue con
# log_keep_compact_mb 0); la compactación, que es lo que hace Arx por defecto, tiene las suyas en
# test_0112_lim_confianza_retencion.
_by_deletion = mock.patch.object(logchain, "COMPACT_KEEP_BYTES", 0)


def setUpModule():
    _by_deletion.start()


def tearDownModule():
    _by_deletion.stop()

class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.log = response._incidents_path()
        logchain._queue.clear()
        logchain._qindex.clear()
        logchain._queue_dropped[0] = 0
        logchain._rot_backoff.update(fails=0, until=0.0)
        logchain._early_removals.clear()
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
        config._unwritable_paths.clear()
        config._overlay.clear()
        config.degrade_when_unwritable(False)
        self.addCleanup(config.degrade_when_unwritable, False)
        vitals.reset()
        self.addCleanup(vitals.reset)

    def add(self, detail, now):
        return logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": detail}, now=now)

    def rows(self, f=None):
        with open(f or self.log, "rb") as fh:
            return [json.loads(x) for x in fh.read().splitlines()]

    def all_rows(self):
        return [r for f in [*logchain.rotated_files(self.log), self.log] for r in self.rows(f)]

    def small_files(self, keep=3):
        p = mock.patch.multiple(logchain, ROTATE_BYTES=1500, ROTATE_MIN_BYTES=600, ROTATE_KEEP=keep)
        p.start()
        self.addCleanup(p.stop)


# ── R-N1: un ancla que no se puede aplicar no es ✓, y lo que falta se dice siempre ─────────────────────────
class AnchorAndMissing(Base):
    def test_rn1_verify_always_says_which_lines_are_no_longer_here(self):
        """Sin ancla y con la retención normal, verify dice ✓ y además qué rango de seq ya no está en el servidor."""
        self.small_files()
        for i in range(60):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        rep = logchain.verify(self.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"][:2])
        F = logchain.FIELD
        first = min(r[F]["seq"] for r in self.all_rows() if isinstance(r.get(F), dict)
                    and isinstance(r[F].get("seq"), int))
        self.assertGreater(first, 0)
        self.assertEqual((rep["missing"]["from"], rep["missing"]["to"]), (0, first - 1))
        self.assertIn("solo el testigo", rep["missing"]["note"])

    @mock.patch.object(logchain, "KD2", False)   # cadena v1 (pasos de llave): lo de antes de R3
    def test_rn1_the_cli_exits_non_zero_when_the_anchor_cannot_be_applied(self):
        self.small_files()
        self.add("a", T0)
        a = logchain.anchor()
        with mock.patch.object(logchain, "_key_steps_of", return_value=[]):
            for i in range(60):
                self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wcli.run_log(argparse.Namespace(log_cmd="verify", anchor=logchain.format_anchor(a), file=None))
        self.assertEqual(code, 1)
        self.assertIn("el ancla no se pudo aplicar", out.getvalue())
        self.assertIn("ⓘ", out.getvalue())

    def test_rn1_the_retention_record_carries_the_removed_range_and_its_sha256(self):
        self.small_files()
        seen: dict[str, bytes] = {}
        for i in range(40):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
            for p in logchain.rotated_files(self.log):
                seen[p.name] = p.read_bytes()
        recs = [r for r in self.all_rows() if r.get("kind") == "log_rotated"]
        self.assertTrue(recs)
        for r in recs:
            lo, hi = r["removed_seq"]
            F = logchain.FIELD
            raw = [ln for n in r["removed"] for ln in seen[n].splitlines()
                   if (logchain.parse(ln) or {}).get(F, {}).get("seq") is not None
                   and lo <= logchain.parse(ln)[F]["seq"] <= hi]
            self.assertEqual(r["removed_lines"], len(raw))
            self.assertEqual(r["removed_sha256"], hashlib.sha256(b"".join(x + b"\n" for x in raw)).hexdigest())
            self.assertEqual(r["removed_chain"], logchain.head()["id"])

    def test_rn2_the_key_steps_live_in_their_own_file_and_the_retention_line_stays_small(self):
        """R-N2 (poc16): los pasos se acumulaban en cada `log_rotated` hasta no caber en el latido."""
        self.small_files()
        self.add("a", T0)
        anchor = logchain.anchor()
        for i in range(120):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        recs = [r for r in self.all_rows() if r.get("kind") == "log_rotated"]
        self.assertTrue(recs)
        self.assertTrue(all("key_steps" not in r for r in recs))
        biggest = max(len(json.dumps(r)) for r in recs)
        self.assertLess(biggest, 2048)
        # revisión de L3 (R3): con la derivación v2 (sin la cabeza) ya no hacen falta pasos de llave
        steps = json.loads((self.d / "s" / "logchain-keysteps.json").read_text())["steps"]
        self.assertEqual(steps, [])
        rep = logchain.verify(self.log, anchor_key=(anchor["id"], anchor["ep"], bytes.fromhex(anchor["key"])),
                              history=True)
        self.assertTrue(rep["ok"], (rep.get("anchor_note"), rep["problems"][:2]))
        self.assertTrue(rep["anchored"])

    @mock.patch.object(logchain, "KD2", False)   # cadena v1 (pasos de llave): lo de antes de R3
    def test_rn2_a_key_steps_file_changed_by_hand_is_not_used_and_says_why(self):
        self.small_files()
        self.add("a", T0)
        anchor = logchain.anchor()
        for i in range(60):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        p = self.d / "s" / "logchain-keysteps.json"
        obj = json.loads(p.read_text())
        obj["steps"] = obj["steps"][1:]
        p.write_text(json.dumps(obj))
        rep = logchain.verify(self.log, anchor_key=(anchor["id"], anchor["ep"], bytes.fromhex(anchor["key"])),
                              history=True)
        self.assertFalse(rep["ok"])
        self.assertIn("el ancla no se pudo aplicar", rep["anchor_note"])
        self.assertFalse([x for x in rep["problems"] if "falsific" in x["what"]])


# ── verificación final, punto 2: ninguna línea del registro fuerza un salto en el testigo ───────────────────
class LineSizeCap(Base):
    def test_a_huge_entry_is_trimmed_with_its_original_size_and_sha256(self):
        big = {"kind": "incident", "sev": "high", "detail": "x" * (2 << 20), "fp_key": "k",
               "evidence": {"lines": ["y" * 5000] * 400}, "cmd": "z" * 300000}
        logchain.append(self.log, big, now=T0)
        with open(self.log, "rb") as fh:
            raw = fh.read().splitlines()[-1]
        self.assertLessEqual(len(raw), logchain.ENTRY_MAX_BYTES + 1024)   # + el sello
        row = json.loads(raw)
        self.assertEqual((row["kind"], row["sev"], row["fp_key"]), ("incident", "high", "k"))
        self.assertTrue(row["detail"].startswith("xxx"))
        self.assertGreater(row["truncated"]["bytes"], 2 << 20)
        self.assertEqual(len(row["truncated"]["sha256"]), 64)
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_a_normal_entry_is_untouched(self):
        e = {"kind": "incident", "sev": "low", "detail": "normal", "evidence": {"a": [1, 2, 3]}}
        logchain.append(self.log, e, now=T0)
        with open(self.log, "rb") as fh:
            row = json.loads(fh.read().splitlines()[-1])
        self.assertNotIn("truncated", row)
        self.assertEqual(row["evidence"], {"a": [1, 2, 3]})

    def test_many_small_fields_are_capped_too(self):
        e = {"kind": "incident", "sev": "low", "detail": "d", **{f"k{i}": "v" * 200 for i in range(2000)}}
        logchain.append(self.log, e, now=T0)
        with open(self.log, "rb") as fh:
            raw = fh.read().splitlines()[-1]
        self.assertLessEqual(len(raw), logchain.ENTRY_MAX_BYTES + 1024)
        self.assertIn("truncated", json.loads(raw))


# ── R-N4 / R-N5: un corte entre borrar y anotar; ficheros ajenos con el patrón ──────────────────────────────
class CutsAndForeign(Base):
    def test_rn4_a_power_cut_between_deleting_and_noting_is_not_a_tamper(self):
        """poc21: el estado de después del borrado no llegaba al disco y el repaso del minuto decía «desapareció sin
        la retención de Arx» de un fichero que la retención había borrado con su `log_rotated` sellado."""
        self.small_files(keep=2)
        for i in range(12):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        real_save = logchain._save_quietly
        armed = [False]

        def cut(st):   # lo que se guarda tras el borrado no llega al disco
            if armed[0] and "removing" not in st:
                armed[0] = False
                return None
            return real_save(st)
        real_unlink = os.unlink

        def unlink_then_cut(p, *a, **kw):
            r = real_unlink(p, *a, **kw)
            if "incidents-0" in os.fspath(p):
                armed[0] = True
            return r
        with mock.patch.object(logchain, "_save_quietly", cut), mock.patch.object(os, "unlink", unlink_then_cut):
            for i in range(12, 20):
                self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        logchain.tick(now=T0 + 1200 * 30, path=self.log)
        self.assertEqual([r for r in self.all_rows() if r.get("kind") == "log_tamper"], [])
        self.assertNotIn("removing", logchain._load_state())   # la intención se limpia una vez repasada

    def test_rn4_a_file_deleted_by_someone_else_is_still_a_tamper(self):
        self.small_files(keep=4)
        for i in range(30):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        os.unlink(logchain.rotated_files(self.log)[0])
        logchain.tick(now=T0 + 1200 * 40, path=self.log)
        self.assertEqual(len([r for r in self.all_rows() if r.get("kind") == "log_tamper"]), 1)

    def test_rn5_a_foreign_copy_is_not_verified_not_deleted_and_is_warned_once(self):
        """poc20: una copia del administrador con el patrón entraba en la verificación (falso) y la borraba la
        retención."""
        self.small_files()
        for i in range(30):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        copy = self.log.with_name("incidents-copia-admin.jsonl")
        shutil.copy(self.log, copy)
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])
        for i in range(30, 45):
            self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        self.assertTrue(copy.exists())
        self.assertNotIn(copy.name, [n for r in self.all_rows() if r.get("kind") == "log_rotated"
                                     for n in r["removed"]])
        vitals.check_state()
        got = [f for f in vitals.take_findings() if f["kind"] == "log_foreign_file"]
        self.assertEqual(len(got), 1)
        self.assertIn("no lo escribió Arx", got[0]["detail"])
        vitals.check_state()
        self.assertEqual([f for f in vitals.take_findings() if f["kind"] == "log_foreign_file"], [])


# ── R-N1 en el testigo y R-N2 en el latido ────────────────────────────────────────────────────────────────
class WitnessBase(Base):
    def setUp(self):
        super().setUp()
        os.environ["ARX_WITNESS_DIR"] = str(self.d / "w")
        self.addCleanup(os.environ.pop, "ARX_WITNESS_DIR", None)
        (self.d / "c").mkdir(exist_ok=True)
        self.alerts = []
        self.clock = [time.time()]
        self.w = ws.Witness(self.d / "w", notify_fn=self.alerts.append, now_fn=lambda: self.clock[0], quiet=True)
        self.posted = []
        patcher = mock.patch.object(witness, "post", self.route)
        patcher.start()
        self.addCleanup(patcher.stop)
        witness._guard.update(last_sweep=time.time(), sweeps=1, interval=30, enforce=True)

    def route(self, url, pin, path, obj, timeout=10):
        body = json.dumps(obj, ensure_ascii=True).encode()
        self.posted.append(len(body))
        if len(body) > getattr(self, "limit", ws.MAX_BODY):
            return {"ok": False, "error": "body", "_status": 413}
        obj = json.loads(body)
        status, out = (self.w.pair(obj, "192.0.2.1") if path == "/v1/pair" else self.w.beat(obj))
        return {**out, "_status": status, "ok": out.get("ok", status == 200)}

    def pair(self):
        response.record({"kind": "incident", "sev": "low", "detail": "antes del testigo"})
        r = witness.pair(URL, PIN, ws.new_code(self.d / "w"), name="casa")
        self.assertTrue(r["ok"], r)
        return r["agent"]

    def events(self):
        p = self.d / "w" / "events.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


class WitnessRemoved(WitnessBase):
    def _run(self, tamper=False, old=False):
        aid = self.pair()
        if old:
            self.clock[0] += 60 * 86400   # para el testigo, lo que se borra tiene dos meses
        self.small_files(keep=3)
        base = time.time()
        tampered = None
        self.tampers = {}
        for i in range(60):
            self.add(f"cosa {i:03d}", base + 60 * i)
            witness.beat_once()
            for r in self.all_rows():   # lo que la retención selló, antes de que una retención posterior se lo lleve
                if r.get("kind") == "log_tamper":
                    self.tampers[r[logchain.FIELD]["seq"]] = r
            rot = logchain.rotated_files(self.log)
            if tamper and tampered is None and i >= 30 and len(rot) == 3:
                # alguien con root cambia una línea ya enviada de un apartado que la retención va a borrar
                p = rot[0]
                data = p.read_bytes()
                i0 = data.find(b"cosa 0")
                if i0 >= 0:
                    p.write_bytes(data[:i0] + b"COSA" + data[i0 + 4:])
                    tampered = p.name
        witness.beat_once()
        return aid, tampered

    def test_rn1_a_normal_retention_matches_the_witness_copy(self):
        aid, _ = self._run(old=True)
        self.assertTrue([r for r in self.all_rows() if r.get("kind") == "log_rotated"])
        ev = self.events()
        self.assertFalse([e for e in ev if str(e.get("key") or "").startswith("removed")], ev[-3:])
        self.assertEqual(self.w.agents[aid]["chain"]["seq"], logchain.head()["seq"])

    def test_rn1_history_changed_before_the_retention_removed_it_is_critical_at_the_witness(self):
        _aid, tampered = self._run(tamper=True, old=True)
        self.assertIsNotNone(tampered)
        crit = [e for e in self.events() if str(e.get("key") or "").startswith("removed:") and e["sev"] == "crit"]
        self.assertEqual(len(crit), 1, self.events()[-5:])
        self.assertIn("NO es la que recibió el testigo", crit[0]["text"])
        # y el propio servidor lo selló antes de borrarlo (la cadena de lo borrado ya no encadenaba)
        said = list(self.tampers.values())
        self.assertTrue(any("antes de que lo borrara la retención" in r["detail"] for r in said), said)
        self.assertTrue([e for e in self.events() if str(e.get("key") or "").startswith("tamper:")])

    def test_rn1_a_change_in_lines_the_witness_never_received_is_still_sealed_by_the_retention(self):
        """Cobertura parcial (lo de antes del emparejado): el testigo no puede cotejar el sha256, pero la línea
        cambiada rompe la cadena y la retención lo sella antes de borrar."""
        self.small_files(keep=3)
        for i in range(12):
            self.add(f"cosa {i:03d}", T0 + 60 * i)
        rot = logchain.rotated_files(self.log)
        data = rot[0].read_bytes()
        i0 = data.find(b"cosa 0")
        rot[0].write_bytes(data[:i0] + b"COSA" + data[i0 + 4:])
        i = 12
        while rot[0].exists() and i < 200:
            self.add(f"cosa {i:03d}", T0 + 60 * i)
            i += 1
        self.assertFalse(rot[0].exists())
        said = [r for r in self.all_rows() if r.get("kind") == "log_tamper"]
        self.assertEqual(len(said), 1, said)
        self.assertIn(rot[0].name, said[0]["detail"])
        rec = [r for r in self.all_rows() if r.get("kind") == "log_rotated" and not r.get("removed_linked", True)]
        self.assertTrue(rec)

    def test_rn1_removing_young_lines_is_a_medium_warning_once_an_hour(self):
        self._run()
        young = [e for e in self.events() if e.get("key") == "removed-young"]
        self.assertEqual(len(young), 1)
        self.assertEqual(young[0]["sev"], "med")


class WitnessBodySize(WitnessBase):
    def test_rn2_a_batch_that_does_not_fit_is_split_and_everything_arrives(self):
        aid = self.pair()
        witness.beat_once()
        for i in range(30):
            response.record({"kind": "incident", "sev": "low", "detail": f"{i:03d} " + "x" * 3000})
        with mock.patch.object(witness, "SEND_MAX_BODY", 40 * 1024):
            witness.beat_once()
            witness.beat_once()
        self.assertTrue(all(n <= 40 * 1024 for n in self.posted[1:]), self.posted)
        self.assertEqual(self.w.agents[aid]["chain"]["seq"], logchain.head()["seq"])
        self.assertTrue(self.w.verify_copy(aid)["ok"])
        self.assertFalse([r for r in self.all_rows() if r.get("kind") == "witness_line_skipped"])

    def test_rn2_a_single_line_that_never_fits_is_skipped_with_its_gap_noted_on_both_sides(self):
        aid = self.pair()
        witness.beat_once()
        response.record({"kind": "incident", "sev": "low", "detail": "antes"})
        response.record({"kind": "incident", "sev": "low", "detail": "y" * 12000})
        response.record({"kind": "incident", "sev": "low", "detail": "después"})
        with mock.patch.object(witness, "SEND_MAX_BODY", 12 * 1024):
            witness.beat_once()
            witness.beat_once()
        skipped = [r for r in self.all_rows() if r.get("kind") == "witness_line_skipped"]
        self.assertEqual(len(skipped), 1)
        self.assertGreater(skipped[0]["bytes"], 12000)
        self.assertEqual(len(skipped[0]["sha256"]), 64)
        a = self.w.agents[aid]
        self.assertEqual(a["chain"]["seq"], logchain.head()["seq"])   # lo de después sí llegó
        # el testigo no se atasca y anota el hueco (un salto en la cadena: lo que no tiene, lo dice)
        gap = [e for e in self.events() if str(e.get("key") or "").startswith("gap:")]   # N1: el hueco, con su rango
        self.assertEqual(len(gap), 1, self.events())
        self.assertEqual([e for e in self.events() if str(e.get("key") or "").startswith("chain:")], [])
        self.assertIsNone(witness.status()["targets"][0].get("last_error"))

    def test_rn2_a_witness_with_a_smaller_limit_answers_413_and_the_batch_is_split(self):
        aid = self.pair()
        witness.beat_once()
        for i in range(20):
            response.record({"kind": "incident", "sev": "low", "detail": f"{i:03d} " + "z" * 2000})
        self.limit = 20 * 1024
        witness.beat_once()
        witness.beat_once()
        self.assertEqual(self.w.agents[aid]["chain"]["seq"], logchain.head()["seq"])
        self.assertIsNone(witness.status()["targets"][0].get("last_error"))


# ── verificación final N1: un hueco que cruza un paso de llave no deja al testigo con la llave equivocada ──────
class GapResync(WitnessBase):
    def seal_alerts(self, since=0):
        return [e for e in self.events()[since:] if e["sev"] == "crit" and str(e.get("key") or "").startswith("chain:")]

    def test_n1_a_skipped_line_that_was_the_last_of_its_epoch(self):
        """r3/test_skip_epoch.py: tras saltar la última línea de una época (la llave avanzó con su cabeza), el testigo
        derivaba otra llave y daba «el sello no coincide» en crítico en cada línea siguiente, para siempre."""
        aid = self.pair()
        witness.beat_once()
        t = time.time()
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "antes"}, now=t)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "y" * 12000}, now=t + 1)
        for h in range(1, 4):
            logchain.tick(now=t + h * 3600 + 5, path=self.log)
        for i in range(5):
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"después {i}"}, now=t + 4 * 3600 + i)
        with mock.patch.object(witness, "SEND_MAX_BODY", 12 * 1024):
            witness.beat_once()
            witness.beat_once()
        gaps = [e for e in self.events() if str(e.get("key") or "").startswith("gap:")]
        self.assertEqual(len(gaps), 1, self.events()[-4:])          # el hueco se dice, una vez
        self.assertEqual(self.seal_alerts(), [], self.seal_alerts())  # y los sellos siguientes cuadran
        n = len(self.events())
        for i in range(3):
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"más tarde {i}"}, now=t + 6 * 3600 + i)
        logchain.tick(now=t + 7 * 3600 + 5, path=self.log)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "mucho después"}, now=t + 8 * 3600)
        witness.beat_once()
        self.assertEqual([e for e in self.events()[n:] if e["sev"] == "crit"], [])
        self.assertEqual(self.w.agents[aid]["chain"]["seq"], logchain.head()["seq"])
        self.assertTrue(self.w.verify_copy(aid)["mac_ok"] > 0)

    def test_n1_a_retention_gap_across_several_epochs(self):
        """El testigo apagado mientras la retención borraba lo que aún no tenía (cur.gap), con la llave avanzando."""
        aid = self.pair()
        witness.beat_once()
        self.small_files(keep=2)
        t = time.time()
        for i in range(40):   # una línea por hora: cada una en su época
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"cosa {i:03d}"}, now=t + 3600 * i)
        witness.beat_once()
        witness.beat_once()
        self.assertEqual(self.seal_alerts(), [], self.seal_alerts()[:2])
        self.assertTrue([e for e in self.events() if str(e.get("key") or "").startswith("gap:")])
        self.assertEqual(self.w.agents[aid]["chain"]["seq"], logchain.head()["seq"])
        n = len(self.events())
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "luego"}, now=t + 3600 * 50)
        witness.beat_once()
        self.assertEqual([e for e in self.events()[n:] if e["sev"] == "crit"], [])

    def test_n1_a_false_head_in_the_resync_is_caught_by_the_next_seals(self):
        aid = self.pair()
        witness.beat_once()
        t = time.time()
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "y" * 12000}, now=t)
        logchain.tick(now=t + 3605, path=self.log)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "después"}, now=t + 3700)
        real = witness._resync

        def lying(*a, **k):
            r = real(*a, **k)
            if r:
                r["steps"] = [[x[0], x[1], "0" * 64] for x in r.get("steps") or []] or [[0, 10 ** 6, "0" * 64]]
            return r
        with mock.patch.object(witness, "SEND_MAX_BODY", 12 * 1024), mock.patch.object(witness, "_resync", lying):
            witness.beat_once()
            witness.beat_once()
        # revisión de L3 (R3): con la derivación v2 la llave no depende de las cabezas: mentir en los pasos no cambia la
        # llave que deriva el testigo, y los sellos siguen verificando (antes, una cabeza falsa se veía en los sellos)
        self.assertEqual(self.seal_alerts(), [])
        self.assertTrue(aid)


# ── R-N3: el volcado de la capa no pisa una escritura más nueva ──────────────────────────────────────────
class OverlayFlush(Base):
    def setUp(self):
        super().setUp()
        config.degrade_when_unwritable(True)
        self.p = response._blocks_path()
        config.write_json(self.p, [{"fp": "a"}], soft=True)
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            self.assertFalse(config.write_json(self.p, [{"fp": "a"}, {"fp": "b"}], soft=True))
        self.assertEqual([b["fp"] for b in config.read_json(self.p)], ["a", "b"])

    def test_rn3_a_write_between_reading_the_overlay_and_flushing_it_is_not_lost(self):
        """poc17: lo escrito entre la lectura de la capa y el volcado (el bloqueo «c») desaparecía."""
        real_parse = config._parse
        fired = []

        def parse_and_interleave(raw):
            if not fired:
                fired.append(1)
                with config.locked():
                    blocks = config.read_json(self.p, [])
                    config.write_json(self.p, blocks + [{"fp": "c"}], soft=True)
            return real_parse(raw)
        with mock.patch.object(config, "_parse", parse_and_interleave):
            config.flush_overlays()
        self.assertEqual([b["fp"] for b in config.read_json(self.p)], ["a", "b", "c"])
        self.assertFalse(config.has_overlay(self.p))

    def test_rn3_another_thread_waits_for_the_flush_and_writes_after_it(self):
        import threading
        real_parse = config._parse
        started, done = threading.Event(), threading.Event()

        def writer():
            started.set()
            config.write_json(self.p, [{"fp": "a"}, {"fp": "b"}, {"fp": "c"}], soft=True)
            done.set()

        def parse_slow(raw):
            t = threading.Thread(target=writer)
            t.start()
            started.wait(2)
            self.assertFalse(done.wait(0.3))   # espera al cerrojo de ese fichero
            self.threads.append(t)
            return real_parse(raw)
        self.threads = []
        with mock.patch.object(config, "_parse", parse_slow):
            self.assertEqual(config.flush_overlays(), 1)
        for t in self.threads:
            t.join(5)
        self.assertEqual([b["fp"] for b in config.read_json(self.p)], ["a", "b", "c"])


# ── R-N6: la capa en memoria sobrevive a la muerte del servicio y la CLI la ve; la cuenta, antes en disco ──────
class OverlayInRun(Base):
    def setUp(self):
        super().setUp()
        os.environ["ARX_RUN_DIR"] = str(self.d / "run")
        self.addCleanup(os.environ.pop, "ARX_RUN_DIR", None)
        self.p = response._blocks_path()
        config.write_json(self.p, [{"fp": "a"}])
        config.degrade_when_unwritable(True)
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            self.assertFalse(config.write_json(self.p, [{"fp": "a"}, {"fp": "hold"}], soft=True))

    def crash(self):
        """El servicio muere: su memoria se va; /run (tmpfs) se queda."""
        config._overlay.clear()
        config.degrade_when_unwritable(False)

    def test_rn6_the_cli_sees_what_the_service_could_not_write(self):
        self.assertEqual(len(list((self.d / "run" / "overlay").iterdir())), 1)
        self.crash()   # o, sin morir, la CLI es otro proceso: no tiene la memoria del servicio
        self.assertEqual([b["fp"] for b in config.read_json(self.p)], ["a", "hold"])

    def test_rn6_a_restarted_service_takes_it_back_and_writes_it_when_there_is_room(self):
        self.crash()
        config.degrade_when_unwritable(True)
        self.assertTrue(config.has_overlay(self.p))
        self.assertEqual([b["fp"] for b in config.read_json(self.p)], ["a", "hold"])
        self.assertEqual(config.flush_overlays(), 1)
        with open(self.p) as fh:
            self.assertEqual([b["fp"] for b in json.load(fh)], ["a", "hold"])
        self.assertEqual(list((self.d / "run" / "overlay").iterdir()), [])

    def test_rn6_a_copy_older_than_the_disk_is_ignored_and_dropped(self):
        self.crash()
        before = os.stat(self.p)
        with open(self.p, "w") as fh:   # alguien escribió después (ya había sitio): manda el disco
            json.dump([{"fp": "z"}], fh)
        # «después» de verdad: mismo inodo y mismo tamaño, y dentro del mismo tic del reloj grueso del kernel (unos ms
        # en una VM o un runner rápidos) la firma no cambiaba y se leía la copia de /run (intermitente)
        os.utime(self.p, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
        self.assertEqual([b["fp"] for b in config.read_json(self.p)], ["z"])
        config.degrade_when_unwritable(True)
        self.assertFalse(config.has_overlay(self.p))
        self.assertEqual(list((self.d / "run" / "overlay").iterdir()), [])


class RunOverlayWhitelist(Base):
    """Verificación final N2 (poc24): una copia plantada en /run/arx/overlay para un fichero estricto (accounts.json)
    la leía la CLI, la adoptaba el servicio y el propio Arx la escribía en el disco."""
    def setUp(self):
        super().setUp()
        os.environ["ARX_RUN_DIR"] = str(self.d / "run")
        self.addCleanup(os.environ.pop, "ARX_RUN_DIR", None)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        config._run_seen.clear()
        config.take_run_rejected()
        self.addCleanup(config.take_run_rejected)   # lo descartado aquí no es de otras pruebas

    def plant(self, path, data):
        f = config._run_file(str(path))
        f.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sig = config._file_sig(path)
        f.write_bytes(json.dumps({"path": str(path), "sig": list(sig) if sig else None}).encode() + b"\n"
                      + json.dumps(data).encode())
        config._run_seen.clear()
        return f

    def test_n2_a_planted_copy_of_a_strict_file_is_never_read_adopted_nor_written(self):
        p = config.config_dir() / "accounts.json"
        config.write_json(p, {"accounts": {"ana": {"role": "superadmin", "pw": "h", "status": "active"}}})
        f = self.plant(p, {"accounts": {"ana": {"role": "superadmin"}, "mallory": {"role": "superadmin"}}})
        self.assertEqual(sorted(config.read_json(p)["accounts"]), ["ana"])      # la CLI no la lee
        config.degrade_when_unwritable(True)                                      # arranca el servicio
        self.assertEqual(sorted(config.read_json(p)["accounts"]), ["ana"])
        config.flush_overlays()
        with open(p) as fh:
            self.assertEqual(sorted(json.load(fh)["accounts"]), ["ana"])        # ni la escribe
        self.assertFalse(f.exists())                                              # se descarta
        got = [e for e in config.take_run_rejected() if e["path"] == str(p)]
        self.assertEqual(len(got), 1)                                             # y se avisa
        vitals.reset()
        config._run_rejected.append(got[0])
        vitals.check_state()
        kinds = [x["kind"] for x in vitals.take_findings()]
        self.assertIn("run_overlay_refused", kinds)

    def test_n2_logchain_state_or_an_unknown_state_file_is_refused_too(self):
        for name in ("logchain-state.json", "baseline.json", "upgrade-permit.json"):
            p = config.state_dir() / name
            config.write_json(p, {"x": 1})
            self.plant(p, {"x": 2})
        config.degrade_when_unwritable(True)
        for name in ("logchain-state.json", "baseline.json", "upgrade-permit.json"):
            self.assertEqual(config.read_json(config.state_dir() / name), {"x": 1})

    def test_n2_a_soft_state_file_still_comes_back(self):
        p = config.state_dir() / "findings.json"
        config.write_json(p, {"a": 1})
        self.plant(p, {"a": 2})
        config.degrade_when_unwritable(True)
        self.assertEqual(config.read_json(p), {"a": 2})


class AccountLockIntent(Base):
    def setUp(self):
        super().setUp()
        import types
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(list(argv))
            return R()
        for obj, name, value in ((response.subprocess, "run", fake_run), (response, "_shadow_state", lambda u: (False, "")),
                                 (response, "_leaves_no_admin", lambda u: False),
                                 (runcmd, "tool", lambda c: f"/usr/sbin/{c}"),
                                 (response, "_samba_disable", lambda u: False)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_name=u, pw_uid=1001, pw_shell="/bin/bash",
                                                                       pw_dir=str(self.d)))
        p.start()
        self.addCleanup(p.stop)
        config.degrade_when_unwritable(True)

    def usermods(self):
        return [c for c in self.calls if c and c[0] == "usermod"]

    def test_n3_with_the_disk_full_the_account_is_locked_and_its_record_waits_in_run(self):
        """Verificación final N3 (decisión del integrador): llenar el disco no desactiva la contención. El registro va
        a /run/arx (estricto ahí) y al disco en cuanto cabe."""
        os.environ["ARX_RUN_DIR"] = str(self.d / "run")
        self.addCleanup(os.environ.pop, "ARX_RUN_DIR", None)
        for name in ("state", "own-writes"):   # en un servidor los ficheros de cerrojo ya existen antes de llenarse
            with config.locked(name):
                pass
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            ok, msg = response._lock_account("ana", {"kind": "login_users", "detail": "x"})
            self.assertTrue(ok, msg)
            self.assertEqual(len(self.usermods()), 1)
            self.assertTrue(config._run_file(str(response._blocks_path())).exists())   # el registro, en /run
        self.assertEqual([b["revert"]["user"] for b in response._load_blocks()], ["ana"])
        config._overlay.clear()          # el servicio muere y vuelve (con sitio ya): lo recupera de /run
        config.degrade_when_unwritable(False)
        config.degrade_when_unwritable(True)
        self.assertGreaterEqual(config.flush_overlays(), 1)   # el bloqueo (y lo demás que esperaba)
        with open(response._blocks_path()) as fh:
            self.assertEqual([b["revert"]["user"] for b in json.load(fh)], ["ana"])

    def test_n3_if_not_even_run_takes_it_the_account_is_not_locked(self):
        os.environ["ARX_RUN_DIR"] = str(self.d / "run-ro")
        self.addCleanup(os.environ.pop, "ARX_RUN_DIR", None)
        (self.d / "run-ro").write_text("no es un directorio")   # /run/arx no admite nada
        for name in ("state", "own-writes"):
            with config.locked(name):
                pass
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            ok, msg = response._lock_account("ana", {"kind": "login_users", "detail": "x"})
        self.assertFalse(ok)
        self.assertIn("NO se bloqueó", msg)
        self.assertEqual(self.usermods(), [])

    def test_n3_at_start_a_lock_without_its_record_is_said(self):
        shadow = self.d / "shadow"
        shadow.write_text("root:$6$r:19000:0:99999:7:::\n"
                          "ana:!$6$salt$hash:19000:0:99999:7::1:\n"        # como la deja `usermod -L -e 1`
                          "bob:$6$salt$hash:19000:0:99999:7:::\n"
                          "daemon:*:19000:0:99999:7:::\n"
                          "eva:!$6$salt$hash:19000:0:99999:7::1:\n")
        config.write_json(response._blocks_path(), [{"fp": "x", "revert": {"tool": "usermod", "user": "eva"}}])
        with mock.patch.object(response, "SHADOW_PATH", str(shadow)):
            got = response.orphan_account_locks()
        self.assertEqual([f["target"]["user"] for f in got], ["ana"])
        self.assertEqual(got[0]["kind"], "account_lock_orphan")
        self.assertIn("usermod -U ana", got[0]["detail"])

    def test_rn6_the_record_is_on_disk_before_usermod_runs_and_is_replaced_after(self):
        seen = []
        real = response.subprocess.run

        def check_then_run(argv, **kw):
            if argv and argv[0] == "usermod":
                # 0.1.2 · estado (revisión E/F): la intención es un fichero suelto; la de una cuenta, también en disco
                disk = config.state_dir() / "intents"
                seen.append([json.loads(f.read_text()).get("intent") for f in sorted(disk.glob("*.json"))])
            return real(argv, **kw)
        with mock.patch.object(response.subprocess, "run", check_then_run):
            ok, msg = response._lock_account("ana", {"kind": "login_users", "detail": "x"})
        self.assertTrue(ok, msg)
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0][0])   # la intención ya estaba en disco
        self.assertEqual(response._load_intents(), [])   # y se fue al quedar registrado
        blocks = response._load_blocks()
        self.assertEqual(len(blocks), 1)
        self.assertNotIn("intent", blocks[0])
        self.assertEqual(blocks[0]["revert"]["user"], "ana")

    def test_rn6_a_failed_usermod_leaves_no_record(self):
        class Bad:
            returncode, stderr, stdout = 1, "usermod: fallo", ""
        with mock.patch.object(response.subprocess, "run", lambda argv, **kw: Bad()):
            ok, _msg = response._lock_account("ana", {"kind": "login_users", "detail": "x"})
        self.assertFalse(ok)
        self.assertEqual(response._load_blocks(), [])


# ── accounts.json: copia desde la primera escritura y un aviso de recuperación que dice qué trae la copia ──────
class AccountsBackup(Base):
    def setUp(self):
        super().setUp()
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        self.p = config.config_dir() / "accounts.json"
        config.take_corrupt_events()
        config.take_corrupt_markers()

    def test_right_after_account_init_there_is_already_a_copy(self):
        """Verificación (poc15): justo después de `account init` no había .bak; solo quedaba empezar de cero."""
        config.write_json(self.p, {"accounts": {"ana": {"role": "superadmin", "pw": "h-ana", "status": "active"}}})
        bak = Path(str(self.p) + ".bak")
        self.assertTrue(bak.exists())
        self.assertFalse(os.path.samefile(self.p, bak))   # una copia: editar el fichero en su sitio no daña las dos
        self.assertEqual(json.loads(bak.read_text()), json.loads(self.p.read_text()))

    def test_the_recovery_notice_says_what_the_copy_would_bring_back(self):
        """Verificación: el .bak es la versión anterior a la última escritura; si esa fue una revocación, la revive. El
        aviso decía «si la copia es correcta» sin ayudar a comprobarlo."""
        config.write_json(self.p, {"accounts": {
            "ana": {"role": "superadmin", "pw": "h-ana", "status": "active"},
            "bob": {"role": "admin", "pw": "h-bob", "status": "active"}}})
        config.write_json(self.p, {"accounts": {   # se borra a bob y ana cambia su clave
            "ana": {"role": "superadmin", "pw": "h-ana-2", "status": "active"},
            "eva": {"role": "subadmin", "pw": "h-eva", "status": "invited", "perms": ["read"]}}})
        config.save_config({"accounts_since": "2026-12-01T00:00:00Z"})
        self.p.write_bytes(b'{"accounts": {"ana"')
        from arx import accounts
        self.assertTrue(accounts.lost())   # falla cerrado, como antes
        vitals.check_state()
        got = [f for f in vitals.take_findings() if f["kind"] == "state_corrupt"]
        self.assertEqual(len(got), 1)
        d = got[0]["detail"]
        self.assertIn("La copia es del", d)
        self.assertIn("trae de vuelta cuentas borradas después: bob", d)
        self.assertIn("tiene una clave anterior para: ana", d)
        self.assertIn("le faltan cuentas creadas después: eva", d)
        self.assertNotIn("h-ana", d)   # ni la clave ni su hash

    def test_a_copy_that_matches_says_so(self):
        config.write_json(self.p, {"accounts": {"ana": {"role": "superadmin", "pw": "h", "status": "active"}}})
        config.write_json(self.p, {"accounts": {"ana": {"role": "superadmin", "pw": "h", "status": "active"}},
                                   "channels": {}})
        self.p.write_bytes(b"{roto")
        config.read_json(self.p, {})
        vitals.check_state()
        got = [f for f in vitals.take_findings() if f["kind"] == "state_corrupt"]
        self.assertIn("coincide con las cuentas", got[0]["detail"])


# ── G-N1: ENOBUFS mientras se espera el ACK de NFLOG; un vigía que no arrancó se reintenta y doctor lo dice ────
class FakeNetlink:
    """Lo que contestaría el kernel a los mensajes de configuración de NFLOG: un NLMSG_ERROR por cada uno con ACK. Con
    `drops`, los primeros recv con ACK pendiente dan ENOBUFS (los mensajes de una ráfaga llenaron el buffer)."""
    def __init__(self, drops=0, code=0):
        self.drops, self.code, self.pending, self.sent, self.t = drops, code, [], [], None

    def send(self, data):
        import struct
        _l, mtype, flags, seq, _pid = struct.unpack_from("=IHHII", data)
        self.sent.append((mtype, flags))
        if flags & 4:
            self.pending.append(seq)
        return len(data)

    def recv(self, n):
        import struct
        if self.pending and self.drops:
            self.drops -= 1
            self.pending.clear()   # el ACK fue uno de los tirados
            raise OSError(105, "No buffer space available")
        if not self.pending:
            raise TimeoutError()
        seq = self.pending.pop(0)
        return struct.pack("=IHHII", 36, 2, 0, seq, 0) + struct.pack("=i", -self.code) + b"\0" * 16

    def gettimeout(self):
        return self.t

    def settimeout(self, t):
        self.t = t


class NflogAck(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import dnswatch
        self.dw = dnswatch

    def test_gn1_enobufs_while_waiting_for_the_bind_ack_is_verified_with_the_mode(self):
        """Antes: un ENOBUFS durante la espera del ACK hacía fallar la suscripción (1 de 60 con lotes normales, 42 de
        60 con un mensaje por paquete) y el vigía quedaba apagado hasta reiniciar Arx."""
        sock = FakeNetlink(drops=1)
        self.dw.bind_and_mode(sock, self.dw.GROUP, b"\0" * 6)   # no lanza
        acks = [f for _m, f in sock.sent if f & 4]
        self.assertEqual(len(acks), 2)   # enlace+modo en un mensaje (su ACK se perdió) y el modo, que lo verifica

    def test_gn1_bind_and_mode_go_in_one_message_when_nothing_is_lost(self):
        sock = FakeNetlink()
        self.dw.bind_and_mode(sock, self.dw.GROUP, b"\0" * 6)
        self.assertEqual(len(sock.sent), 1)

    def test_gn1_answers_lost_every_time_is_a_timeout_not_a_silent_success(self):
        sock = FakeNetlink(drops=100)
        with self.assertRaises(OSError) as cm:
            self.dw.bind_and_mode(sock, self.dw.GROUP, b"\0" * 6)
        self.assertEqual(cm.exception.errno, __import__("errno").ETIMEDOUT)

    def test_gn1_a_group_held_by_another_program_still_fails_loudly(self):
        with self.assertRaises(OSError) as cm:
            self.dw.bind_and_mode(FakeNetlink(code=1), self.dw.GROUP, b"\0" * 6)   # EPERM: ulogd lo tiene
        self.assertEqual(cm.exception.errno, 1)


class SubscribeBudget(Base):
    def test_a_subscription_whose_answers_are_lost_gives_up_within_its_budget(self):
        """Verificación final, punto 5: con los ACK perdidos, _resubscribe retenía _sub_lock unos 12 s (2 s + 5×2 s) y el
        relanzado de vitals esperaba todo ese tiempo. Ahora hay un presupuesto total (a escala en la prueba)."""
        from arx.modules import dnswatch

        class Slow(FakeNetlink):
            def recv(self, n):
                if self.pending:
                    self.pending.clear()
                    raise OSError(105, "No buffer space available")
                time.sleep(self.t or 0)
                raise TimeoutError()
        with mock.patch.object(dnswatch, "ACK_WAIT_S", 0.2), mock.patch.object(dnswatch, "SUBSCRIBE_BUDGET_S", 0.5):
            t0 = time.monotonic()
            with self.assertRaises(OSError):
                dnswatch.bind_and_mode(Slow(), dnswatch.GROUP, b"\0" * 6)
            self.assertLess(time.monotonic() - t0, 0.8)


class SensorBase(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import dnswatch, netnew
        self.dw, self.nn = dnswatch, netnew
        self._saved = (dict(dnswatch._state), dict(netnew._state), dnswatch._thread[0], netnew._thread[0])
        self.addCleanup(self._restore)
        dnswatch._state.update(running=False, wanted=False, deaf=False, error=None)
        netnew._state.update(mode="off", deaf=False, error=None)
        dnswatch._thread[0] = netnew._thread[0] = None

    def _restore(self):
        self.dw._gen[0] += 1
        self.nn._gen[0] += 1
        self.dw._state.clear()
        self.dw._state.update(self._saved[0])
        self.nn._state.clear()
        self.nn._state.update(self._saved[1])
        self.dw._thread[0], self.nn._thread[0] = self._saved[2], self._saved[3]


class SensorThatDidNotStart(SensorBase):
    def test_gn1_a_dns_watch_that_failed_to_subscribe_is_retried_by_vitals(self):
        from arx.modules import guard
        enobufs = OSError(105, "No buffer space available")
        with mock.patch.object(self.dw, "_subscribe", side_effect=enobufs), \
                mock.patch.object(self.dw, "_is_root", return_value=True):
            self.assertFalse(self.dw.start())
        self.assertTrue(self.dw._state["wanted"])
        with mock.patch.object(guard.execwatch, "status", return_value={}), \
                mock.patch.object(guard.portwatch, "status", return_value={}), \
                mock.patch.object(guard.sensors, "follow_status", return_value={}):
            guard._register_sensors(lambda *a: None)
        self.assertIn("dns", vitals.sensors_status())
        tries = []

        class Quiet:
            def recv(self, n):
                import time as _t
                _t.sleep(0.05)
                raise TimeoutError()

            def settimeout(self, t):
                pass

            def close(self):
                pass
        with mock.patch.object(self.dw, "_subscribe", lambda: tries.append(1) or Quiet()):
            vitals.check_sensors()
        self.assertEqual(tries, [1])
        self.assertTrue(self.dw.status()["on"])

    def test_gn1_new_connections_that_failed_to_subscribe_are_retried_too(self):
        from arx.modules import guard
        with mock.patch.object(self.nn, "install", return_value=True), \
                mock.patch.object(self.nn, "_subscribe", side_effect=OSError(110, "NFLOG: no answer")), \
                mock.patch.object(self.nn.dnswatch, "_is_root", return_value=True):
            self.assertFalse(self.nn.start(None))
        self.assertEqual(self.nn.status()["mode"], "failed")
        self.assertFalse(self.nn.health()["alive"])
        with mock.patch.object(guard.execwatch, "status", return_value={}), \
                mock.patch.object(guard.portwatch, "status", return_value={}), \
                mock.patch.object(guard.sensors, "follow_status", return_value={}):
            guard._register_sensors(lambda *a: None)
        self.assertIn("conn", vitals.sensors_status())

    def test_gn1_without_root_or_netlink_it_is_not_wanted(self):
        with mock.patch.object(self.dw, "_subscribe", side_effect=AttributeError("AF_NETLINK")):
            self.assertFalse(self.dw.start())
        self.assertFalse(self.dw._state["wanted"])

    def test_gn1_doctor_says_when_dns_or_new_connections_are_not_listening(self):
        from arx.modules import doctor, guard
        base = {"vitals": {"sensors": {}}, "conn_watch": {"mode": "on"}}
        config.write_json(guard._watch_path(), {**base, "dns_watch": {"on": False, "wanted": True, "group": 7,
                                                                      "error": "OSError: [Errno 1] EPERM"}})
        got = doctor.check_vitals({})
        self.assertEqual(got["status"], "fail")
        self.assertIn("el vigía de DNS no escucha", got["detail"])
        self.assertIn("ulogd", got["fix"])
        config.write_json(guard._watch_path(), {**base, "dns_watch": {"on": True, "wanted": True}})
        self.assertEqual(doctor.check_vitals({})["status"], "ok")
        config.write_json(guard._watch_path(), {**base, "dns_watch": {"on": True}, "conn_watch": {"mode": "failed",
                                                                                                    "error": "x"}})
        got = doctor.check_vitals({})
        self.assertEqual(got["status"], "fail")
        self.assertIn("conexiones nuevas no escucha", got["detail"])


# ── G-N8: el hilo que se vuelve a suscribir y el relanzado de vitals no dejan sockets huérfanos ───────────────
class ResubscribeRace(SensorBase):
    def _race(self, mod, restart):
        import threading
        made = []
        gate, inside = threading.Event(), threading.Event()

        class Sock:
            def __init__(self):
                self.closed = False
                made.append(self)

            def recv(self, n):
                import time as _t
                _t.sleep(0.02)
                raise TimeoutError()

            def settimeout(self, t):
                pass

            def close(self):
                self.closed = True

        def subscribe():
            s_ = Sock()
            if len(made) == 2:   # la del hilo: se queda dentro hasta que vitals intenta relanzar
                inside.set()
                gate.wait(2)
            return s_
        old = Sock()
        mod._sock[0] = old
        gen = mod._gen[0]
        with mock.patch.object(mod, "_subscribe", subscribe), \
                mock.patch.object(mod, "install", return_value=True, create=True), \
                mock.patch.object(mod, "seed_from_kernel", return_value=None, create=True):
            import inspect
            extra = [gen] if "gen" in inspect.signature(mod._resubscribe).parameters else []
            t = threading.Thread(target=lambda: mod._resubscribe(old, *extra))
            t.start()
            inside.wait(2)
            r = threading.Thread(target=restart)
            r.start()
            r.join(0.3)
            gate.set()
            t.join(2)
            r.join(2)
        live = [x for x in made if not x.closed]
        self.assertEqual(live, [mod._sock[0]], [(i, x.closed) for i, x in enumerate(made)])

    def test_gn8_dns(self):
        self._race(self.dw, self.dw.restart)

    def test_gn8_new_connections(self):
        self._race(self.nn, lambda: self.nn.restart(None))


# ── G-N2: lo urgente que llega durante la pausa larga no espera la pausa entera ───────────────────────────────
class LongPause(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import guard
        self.g = guard
        for d in (guard._deferred, guard._wake_last, guard._sweep_costs):
            d.clear()
        with guard._woken_lock:
            guard._woken.clear()
        self.addCleanup(guard._sweep_costs.clear)
        self.addCleanup(guard._deferred.clear)

    def test_gn2_ransomware_during_the_long_pause_sweeps_at_once(self):
        """g5_race: un `ransomware` llegado a los 0,5 s de la pausa larga barría a los 10,0 s."""
        import threading
        self.g._note_sweep_cost(self.g.WAKE_CPU_BUDGET_S + 2, ["port"])
        self.g._wakeup("port")   # un adelanto degradable pendiente, con el presupuesto gastado: pausa larga
        out = {}

        def w():
            t0 = time.monotonic()
            out["why"] = self.g._wait(30, t0)
            out["s"] = time.monotonic() - t0
        with mock.patch.object(self.g, "MIN_GAP_S", 0.2), mock.patch.object(self.g, "MIN_GAP_BUSY_S", 3.0), \
                mock.patch.object(self.g.burst, "next_deadline", return_value=None):
            th = threading.Thread(target=w)
            th.start()
            time.sleep(0.5)
            self.g._wakeup("ransomware")
            th.join(5)
        self.assertIn("ransomware", out["why"])
        self.assertLess(out["s"], 1.2, out)   # antes: los 3 s enteros (10 s en producción)


# ── G-N3: un detector que falla a vueltas alternas también avisa, y doctor lo marca mientras dure ──────────────
class AlternatingDetector(Base):
    def _run(self, pattern, rounds=40):
        from arx.modules import guard
        state = {"i": 0}

        def flaky():
            i = state["i"]
            state["i"] += 1
            if pattern[i % len(pattern)]:
                raise ValueError("a veces")
            return ["ok"]
        notes, docs = [], []
        for _ in range(rounds):
            vitals.cycle_begin()
            guard._quietly(flaky, [])
            vitals.cycle_end()
            notes += [f for f in vitals.take_findings() if f["kind"] == "detector_failed"]
            bad, _warn = vitals.problems({"detectors": vitals.detectors_status()})
            docs.append(bool(bad))
        return notes, docs

    def test_gn3_failing_every_other_sweep_is_said(self):
        """flap2: un detector que falla el 50 % daba 0 avisos en 40 vueltas y doctor nunca marcaba ✗."""
        notes, docs = self._run([True, False])
        self.assertEqual(len(notes), 1)
        self.assertIn("de sus últimas", notes[0]["detail"])
        first = docs.index(True)
        self.assertTrue(all(docs[first:]), docs)   # ✗ mientras el episodio siga abierto, también tras una vuelta buena

    def test_gn3_two_failures_in_three_is_said_too(self):
        notes, _docs = self._run([True, True, False])
        self.assertEqual(len(notes), 1)

    def test_gn3_a_rare_failure_is_not_an_alert(self):
        notes, docs = self._run([True, False, False, False, False, False, False, False])
        self.assertEqual(notes, [])
        self.assertFalse(any(docs))


# ── G-N4: «disco lleno» que se cierra y uno nuevo tras un «recuperado» que avisa otra vez ──────────────────────
class DiskEpisodes(Base):
    def setUp(self):
        super().setUp()
        config.degrade_when_unwritable(True)
        self.state = os.environ["ARX_STATE_DIR"]
        self.f = config.state_dir() / "a.json"
        p = mock.patch.object(vitals, "DISK_STALE_PATH_S", 10 ** 9)   # el reloj de la prueba va por delante del real
        p.start()
        self.addCleanup(p.stop)

    def fill(self, t):
        with FullDisk(self.state, free=0):
            config.write_json(self.f, {"x": t}, soft=True)
        vitals.check_disk(self.state, now=t)

    def free(self, t):
        config.write_json(self.f, {"x": -t}, soft=True)
        vitals.check_disk(self.state, now=t)

    def test_gn4_full_again_after_it_said_recovered_is_alerted_again(self):
        """disk_regroup: lleno otra vez a menos de 1 h de un `disk_recovered` no avisaba (se agrupaba en silencio)."""
        t = time.time()
        self.fill(t)
        self.free(t + 30)
        vitals.check_disk(self.state, now=t + 30 + vitals.DISK_CLOSE_S)
        self.assertEqual([r["kind"] for r in vitals.take_records()], ["disk_recovered"])
        self.fill(t + 30 + vitals.DISK_CLOSE_S + 600)   # 15 min después
        kinds = [f["kind"] for f in vitals.take_findings()]
        self.assertEqual(kinds, ["disk_full", "disk_full"])

    def test_gn4_a_disk_that_flaps_faster_than_the_close_window_is_one_alert(self):
        t = time.time()
        for i in range(10):
            self.fill(t + 60 * i)
            self.free(t + 60 * i + 30)
        self.assertEqual([f["kind"] for f in vitals.take_findings()], ["disk_full"])
        self.assertEqual(vitals.take_records(), [])


# ── G-N5: el seguidor del journal relanzado por su cuenta tampoco duplica líneas ─────────────────────────────
class FollowerDrain(Base):
    def setUp(self):
        super().setUp()
        import threading
        from arx.modules import sensors
        self.s = sensors
        saved = dict(sensors._follow)
        self.addCleanup(lambda: (sensors._follow.clear(), sensors._follow.update(saved)))
        (self.d / "s" / "journal-sshd.cursor").write_text("s=1;i=0")
        sensors._follow.update(lock=threading.Lock(), on=True, started=time.monotonic() - 999, thread=None, lost=0,
                               lines=[{"MESSAGE": "Failed password for root from 203.0.113.9 port 1 ssh2"}] * 3,
                               cursor="s=1;i=3")

    class Dead:
        stdout = iter(())

        def poll(self):
            return 1

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 1

    def test_gn5_the_drain_restarting_a_dead_journalctl_drops_the_old_queue(self):
        """g6_drain: con journalctl muerto, el relanzado de _follow_drain dejaba 3 de 3 líneas viejas en la cola y el
        nuevo las releía desde el cursor del disco."""
        self.s._follow["proc"] = self.Dead()
        with mock.patch.object(runcmd, "tool", return_value="/bin/journalctl"), \
                mock.patch.object(self.s.os.path, "exists", return_value=True), \
                mock.patch.object(self.s.subprocess, "Popen", return_value=self.Dead()):
            self.assertIsNone(self.s._follow_drain())
        self.assertEqual(self.s._follow["lines"], [])
        self.assertIsNone(self.s._follow["cursor"])

    def test_gn5_an_old_reader_adds_nothing_after_it_was_replaced(self):
        import io
        old_proc = type("P", (), {"stdout": io.StringIO(json.dumps({"MESSAGE": "Failed password for x from 1.2.3.4",
                                                                      "__CURSOR": "s=viejo"}) + "\n")})()
        self.s._follow["proc"] = object()   # ya hay otro journalctl
        self.s._follow["lines"] = []
        self.s._follow_reader(old_proc)
        self.assertEqual(self.s._follow["lines"], [])
        self.assertEqual(self.s._follow["cursor"], "s=1;i=3")   # ni su cursor


# ── G-N6: arrancar sin reglas de audit se dice ─────────────────────────────────────────────────────────────────
class AuditRulesNotLoaded(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import sensors
        self.s = sensors
        saved = dict(sensors._audit_watch)
        self.addCleanup(lambda: (sensors._audit_watch.clear(), sensors._audit_watch.update(saved)))
        sensors._audit_watch.clear()
        sensors._audit_watch.update(ident=None, checked=None, down_n=0, down_since=None, seen=False, disabled=False,
                                    kernel_at=None)
        self.hang = True
        self.calls = []

        def run(args, timeout=None):
            self.calls.append(args)
            return None if self.hang else "No rules"
        for obj, name, value in ((sensors, "_is_root", lambda: True),
                                 (sensors, "_auditd_identity", lambda **k: (700, 1)),
                                 (runcmd, "tool", lambda n: f"/sbin/{n}"),
                                 (sensors.recon, "_run", run),
                                 (sensors, "_wanted_rules", lambda c=None: [["-w", "/etc/passwd", "-p", "wa", "-k",
                                                                              "arx_ident"]]),
                                 (sensors, "persist_audit_rules", lambda *a, **k: None),
                                 (sensors, "audit_enabled_findings", lambda: []),
                                 (sensors, "auditd_space_findings", lambda: [])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

        class Ok:
            returncode, stderr = 0, ""
        p = mock.patch.object(sensors.subprocess, "run", lambda *a, **k: Ok())
        p.start()
        self.addCleanup(p.stop)

    def test_gn6_a_hung_auditctl_at_start_is_said_and_not_tried_rule_by_rule(self):
        """Antes: si ensure_audit_rules fallaba y auditctl seguía colgado, las vueltas de entre medias contaban como
        buenas y detector_failed no saltaba nunca."""
        with self.assertRaises(OSError):
            self.s.ensure_audit_rules([])                 # al arrancar: auditctl -l no contesta
        got = self.s.audit_rules_check(now=0)             # primer barrido: lo intenta otra vez, sigue colgado
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("audit_rules_missing", "high")])
        self.assertIn("no se pudieron cargar las reglas de audit", got[0]["detail"])
        self.assertEqual(self.s.audit_rules_check(now=30), [])   # una vez por episodio
        self.hang = False
        self.assertEqual(self.s.audit_rules_check(now=301), [])  # carga en el sondeo siguiente
        self.assertNotIn("load_failed", self.s._audit_watch)

    def test_gn6_a_failure_only_at_start_is_repaired_in_silence(self):
        with self.assertRaises(OSError):
            self.s.ensure_audit_rules([])
        self.hang = False
        self.assertEqual(self.s.audit_rules_check(now=0), [])   # lo repone el primer barrido, sin aviso
        self.assertNotIn("load_failed", self.s._audit_watch)


if __name__ == "__main__":
    unittest.main()

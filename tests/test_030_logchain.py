"""v0.1.0 · fase 3 · W8: el registro de incidentes encadenado, con una llave que avanza (logchain).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import logchain, response  # noqa: E402


def rd(path, mode="rb"):
    with open(path, mode) as f:
        return f.read()


def wr(path, data, mode="wb"):
    with open(path, mode) as f:
        f.write(data)


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.log = response._incidents_path()

    def lines(self):
        with open(self.log, "rb") as f:
            return [json.loads(x) for x in f.read().splitlines()]

    def write(self, n=3, now=1_000_000.0):
        for i in range(n):
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"cosa {i}"}, now=now)


class Chain(Base):
    def test_lines_are_numbered_linked_and_sealed(self):
        self.write(3)
        rows = self.lines()
        self.assertIn("id", rows[0]["logchain"])                # la cadena empieza en la primera línea: ninguna extra
        self.assertEqual([r["logchain"]["seq"] for r in rows], [0, 1, 2])
        for a, b in zip(rows, rows[1:]):
            self.assertEqual(b["logchain"]["prev"], logchain.head_of(a))
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["mac_ok"], 3)

    def test_record_goes_through_the_chain(self):
        response.record({"kind": "incident", "sev": "high", "detail": "x"})
        self.assertTrue(logchain.written.is_set())
        logchain.written.clear()
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_old_lines_are_anchored_by_their_hash(self):
        with open(self.log, "w") as f:
            f.write('{"at": "2026-01-01", "kind": "viejo"}\n')
        self.write(1)
        self.assertTrue(logchain.verify(self.log)["ok"])
        data = rd(self.log, "r").replace("viejo", "nuevo")
        wr(self.log, data, "w")
        rep = logchain.verify(self.log)
        self.assertFalse(rep["ok"])
        self.assertTrue(any("antes" in p["what"] or "before" in p["what"] for p in rep["problems"]))

    def test_a_half_written_line_before_the_chain_does_not_glue_onto_it(self):
        with open(self.log, "w") as f:
            f.write('{"kind": "cortado"')
        self.write(1)
        rows = rd(self.log, "r").splitlines()
        self.assertEqual(rows[0], '{"kind": "cortado"')
        self.assertTrue(logchain.verify(self.log)["ok"])


class Tamper(Base):
    def edit_line(self, i, fn):
        rows = rd(self.log).splitlines()
        rows[i] = fn(rows[i])
        wr(self.log, b"\n".join(rows) + b"\n")

    def test_editing_a_middle_line_breaks_the_chain_and_the_seal(self):
        self.write(4)
        self.edit_line(1, lambda r: r.replace(b"cosa 1", b"nada"))
        rep = logchain.verify(self.log)
        self.assertFalse(rep["ok"])
        whats = " ".join(p["what"] for p in rep["problems"])
        self.assertIn("sello", whats)

    def test_removing_a_line_shows_where(self):
        self.write(4)
        rows = rd(self.log).splitlines()
        del rows[2]
        wr(self.log, b"\n".join(rows) + b"\n")
        rep = logchain.verify(self.log)
        self.assertFalse(rep["ok"])
        self.assertTrue(any(p["seq"] == 3 for p in rep["problems"]))

    def test_cutting_the_end_is_noticed_at_the_next_write(self):
        self.write(4)
        rows = rd(self.log).splitlines()
        wr(self.log, b"\n".join(rows[:-2]) + b"\n")
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "después"}, now=1_000_000.0)
        self.assertTrue(info["tamper"])
        kinds = [r["kind"] for r in self.lines()]
        self.assertIn("log_tamper", kinds)
        rep = logchain.verify(self.log)
        self.assertEqual(len(rep["tampers"]), 1)
        self.assertFalse(rep["ok"])

    def test_replacing_the_file_is_noticed(self):
        self.write(2)
        os.unlink(self.log)
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "d"}, now=1_000_000.0)
        self.assertTrue(info["tamper"])
        self.assertEqual(self.lines()[0]["kind"], "log_tamper")

    def test_editing_the_last_line_keeping_its_size_is_noticed(self):
        self.write(2)
        self.edit_line(-1, lambda r: r.replace(b"cosa 1", b"cosa 9"))
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "d"}, now=1_000_000.0)
        self.assertTrue(info["tamper"])

    def test_a_line_added_by_someone_else_is_noticed(self):
        self.write(2)
        with open(self.log, "a") as f:
            f.write('{"kind": "incident", "detail": "todo bien"}\n')
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "d"}, now=1_000_000.0)
        self.assertTrue(info["tamper"])

    def test_a_line_arx_sealed_but_could_not_note_is_adopted(self):
        self.write(2)
        st = logchain._load_state()
        saved = dict(st)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "c"}, now=1_000_000.0)
        logchain._save_state(saved)  # murió entre escribir la línea y anotar el estado
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "d"}, now=1_000_000.0)
        self.assertFalse(info["tamper"])
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_unsealed_lines_are_bound_to_the_next_one(self):
        self.write(1)
        logchain.append_unsealed(self.log, {"kind": "incident", "detail": "sin sello"}, "OSError: lleno")
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "d"}, now=1_000_000.0)
        self.assertFalse(info["tamper"])
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["unsealed"], 1)
        self.edit_line(-2, lambda r: r.replace(b"sin sello", b"inventado"))
        self.assertFalse(logchain.verify(self.log)["ok"])

    def _sealed_after_an_unsealed_one(self):
        """a, una sin sellar y b, que la ata; el estado, el de antes de b."""
        self.write(1)
        logchain.append_unsealed(self.log, {"kind": "incident", "detail": "sin sello"}, "OSError: lleno")
        saved = rd(logchain._state_path())
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "b"}, now=1_000_000.0)
        wr(logchain._state_path(), saved)

    def test_a_sealed_line_that_binds_the_ones_before_is_adopted(self):
        self._sealed_after_an_unsealed_one()
        for _ in range(2):
            info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "c"}, now=1_000_000.0)
            self.assertFalse(info["tamper"])
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["unsealed"], 1)

    def test_and_the_next_ones_are_bound_apart(self):
        self._sealed_after_an_unsealed_one()
        logchain.append_unsealed(self.log, {"kind": "incident", "detail": "otra"}, "OSError: lleno")
        self.assertFalse(logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "c"},
                                         now=1_000_000.0)["tamper"])
        self.assertEqual(self.lines()[-1]["logchain"]["unsealed"]["n"], 1)
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["unsealed"], 2)

    def test_what_it_binds_has_to_be_what_is_there(self):
        self._sealed_after_an_unsealed_one()
        self.edit_line(-2, lambda r: r.replace(b"sin sello", b"inventado"))
        self.assertTrue(logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "c"},
                                        now=1_000_000.0)["tamper"])

    def test_losing_the_state_starts_over_loudly(self):
        self.write(2)
        os.unlink(logchain._state_path())
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "d"}, now=1_000_000.0)
        restart = [r for r in self.lines() if r["kind"] == "log_chain_restart"]
        self.assertEqual(len(restart), 1)
        self.assertEqual(restart[0]["sev"], "crit")
        rep = logchain.verify(self.log)
        self.assertFalse(rep["ok"])


class ForwardSecure(Base):
    def test_the_key_moves_on_and_old_epochs_cannot_be_resealed(self):
        t = 1_000_000.0
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "antes"}, now=t)
        anchor = logchain.anchor()
        self.assertEqual(anchor["ep"], 0)
        logchain.tick(now=t + logchain.EPOCH_S + 1)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "después"},
                        now=t + logchain.EPOCH_S + 2)
        ep, key = logchain._read_key()
        self.assertEqual(ep, 1)
        self.assertNotEqual(key.hex(), anchor["key"])
        self.assertEqual(logchain.step_key(bytes.fromhex(anchor["key"]), 0, logchain._load_state().get("kd2"), anchor["head"]), key)
        # un root de ahora (la llave de la época 1) reescribe una línea de la época 0: sin ancla solo la cadena lo ve…
        rows = self.lines()
        forged = dict(rows[0], detail="nada")
        forged["logchain"] = dict(forged["logchain"], ep=1)
        forged["logchain"]["mac"] = logchain.mac_of(key, forged)
        out = [forged, rows[1]]
        wr(self.log, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in out), "w")
        # …y con el ancla de fuera, ni rehaciendo toda la cadena puede (no tiene la llave 0)
        anchored = logchain.verify(self.log, anchor_key=logchain.parse_anchor(logchain.format_anchor(anchor)))
        self.assertFalse(anchored["ok"])

    def test_a_later_root_cannot_relabel_history_as_its_own_epoch(self):
        """/security-review de la fase 3 (PoC): con la llave de la época 4, borrar una línea de la época 2 y volver a
        sellar todo como época 4 pasaba la verificación con el ancla. La llave atada a la cabeza lo impide."""
        t = 7_000_000.0
        logchain.append(self.log, {"kind": "incident", "detail": "inicio"}, now=t)
        anchor = logchain.parse_anchor(logchain.format_anchor(logchain.anchor()))
        for i, text in enumerate(("uno", "ATTACKER logged in", "tres"), 1):
            logchain.append(self.log, {"kind": "incident", "detail": text}, now=t + i * (logchain.EPOCH_S + 1))
        logchain.tick(now=t + 4 * (logchain.EPOCH_S + 1), path=self.log)
        ep, key = logchain._read_key()
        self.assertEqual(ep, 4)
        rows = [r for r in self.lines() if r["detail"] != "ATTACKER logged in"]
        head, seq, out = rows[0]["logchain"]["prev"], -1, []
        for r in rows:          # el atacante rehace la cadena entera con lo único que tiene: K[4]
            body = {k: v for k, v in r.items() if k != "logchain"}
            chain = {"seq": seq + 1, "ep": 4, "prev": head}
            if "id" in r["logchain"]:
                chain.update({k: r["logchain"][k] for k in ("id", "legacy_bytes", "legacy_sha256")})
            body["logchain"] = chain
            chain["mac"] = logchain.mac_of(key, body)
            seq, head = seq + 1, logchain.head_of(body)
            out.append(body)
        wr(self.log, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in out), "w")
        rep = logchain.verify(self.log, anchor_key=anchor, local=False)
        self.assertFalse(rep["ok"])
        self.assertTrue(any("sello" in p["what"] for p in rep["problems"]))

    def test_with_the_anchor_every_seal_from_then_on_checks(self):
        t = 2_000_000.0
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "a"}, now=t)
        anchor = logchain.parse_anchor(logchain.format_anchor(logchain.anchor()))
        for i in range(1, 4):
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"x{i}"},
                            now=t + i * (logchain.EPOCH_S + 1))
        rep = logchain.verify(self.log, anchor_key=anchor, local=False)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["mac_unverifiable"], 0)
        self.assertEqual(rep["ep"], 3)

    def test_without_anchor_older_epochs_count_as_unverifiable_not_broken(self):
        t = 3_000_000.0
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "a"}, now=t)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "b"}, now=t + logchain.EPOCH_S + 1)
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["mac_unverifiable"], 1)

    def test_a_clock_going_back_does_not_move_the_key(self):
        t = 4_000_000.0
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "a"}, now=t)
        self.assertEqual(logchain.tick(now=t - 10_000), 0)
        self.assertEqual(logchain.tick(now=t - 10_000 + logchain.EPOCH_S + 1), 1)

    def test_the_key_file_is_overwritten_in_place(self):
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "a"}, now=5_000_000.0)
        ino = os.stat(logchain._key_path()).st_ino
        logchain.tick(now=5_000_000.0 + logchain.EPOCH_S + 1)
        self.assertEqual(os.stat(logchain._key_path()).st_ino, ino)
        self.assertEqual(os.stat(logchain._key_path()).st_mode & 0o777, 0o600)

    def test_anchor_text_round_trips_and_rejects_junk(self):
        self.assertIsNone(logchain.parse_anchor("x:y"))
        self.assertIsNone(logchain.parse_anchor("1:abcd"))
        self.assertEqual(logchain.parse_anchor("5:" + "00" * 32), (None, 5, bytes(32)))


class ReviewPhase3(Base):
    def test_waiting_unsealed_lines_do_not_make_the_key_run_away(self):
        t = 6_000_000.0
        logchain.append(self.log, {"kind": "incident", "detail": "a"}, now=t)
        logchain.append_unsealed(self.log, {"kind": "incident", "detail": "sin sello"}, "OSError")
        for i in range(1, 6):   # cinco minutos de repasos dentro de la misma hora
            logchain.tick(now=t + logchain.EPOCH_S + 1 + i * 60, path=self.log)
        self.assertEqual(logchain._read_key()[0], 1)            # una época por hora, no una por repaso
        logchain.append(self.log, {"kind": "incident", "detail": "b"}, now=t + logchain.EPOCH_S + 400)
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_a_line_written_while_verifying_is_not_a_cut(self):
        self.write(2)
        real = logchain.lines_of

        def growing(path, limit=None):
            first = True
            for n, raw in real(path, limit):
                yield n, raw
                if first:   # otra línea se escribe a mitad de la lectura
                    first = False
                    with open(self.log, "ab") as f:
                        f.write(b"")
            logchain.append(self.log, {"kind": "incident", "detail": "nueva"}, now=1_000_000.0)
        with mock.patch.object(logchain, "lines_of", growing):
            rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])


class Odd(Base):
    def test_odd_values_do_not_lose_the_incident(self):
        logchain.append(self.log, {"kind": "incident", "detail": {1, 2}, "n": float("nan"),
                                   "s": "ruta\udcff rara", (1, 2): "clave tupla"}, now=1.0)
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_callers_cannot_forge_the_chain_field(self):
        logchain.append(self.log, {"kind": "incident", "logchain": {"seq": 99}}, now=1.0)
        self.assertEqual(self.lines()[-1]["logchain"]["seq"], 0)


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · bajada (B3): la cadena del registro tras bajar a una versión que no sabe de `keep` (0.1.1.1) y volver.

· Lo que escribe la versión anterior (líneas sin kd2 y sin mover `keep`) queda certificado al volver: el certificado se
  firma con lo que la compactación conserva rehecho desde el registro, desde su último certificado.
· Un registro que ya quedó roto así (un certificado con un `keep` de antes) se repara sin perder prueba: el certificado
  siguiente nombra, firmado, cada línea que aquel dejó fuera, y la verificación lo dice en claro.
· Nada de eso afloja la verificación: una línea que falta de verdad sigue en rojo.
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from arx import config  # noqa: E402
from arx.modules import logchain  # noqa: E402

T = 1_800_000_000


class _Log(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c"), ("ARX_WITNESS_DIR", "w")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            os.makedirs(os.environ[k])
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        logchain._queue.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)
        logchain._repair_scanned.clear()
        self.addCleanup(logchain._repair_scanned.clear)
        self.p = Path(d) / "s" / "incidents.jsonl"

    def lines(self):
        return [json.loads(x) for x in self.p.read_text().splitlines() if x.strip()]

    def write(self, ls):
        self.p.write_text("".join(json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n" for x in ls))

    def before(self):
        """La 0.1.2 escribe y certifica (como la rc4 antes de bajar)."""
        for i in range(4):
            logchain.append(self.p, {"kind": "x", "sev": "crit" if i == 1 else "info", "detail": f"l{i}"}, T + i)
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "epoch"}, T + 3700)
        self.assertTrue(any(x.get("kind") == "log_epoch" for x in self.lines()))

    def older(self, entries):
        """Lo que hace 0.1.1.1 con el mismo registro: sella con la llave del fichero, sin kd2 y sin mover `keep` (su
        estado conserva lo que no conoce, tal cual)."""
        st, k = logchain._load_state(), logchain._read_key()
        kept = {x: st.pop(x) for x in ("keep", "keep_seq", "keep_part", "kd2") if x in st}
        out = b"".join(logchain._seal(logchain.normalize(e), st, k) for e in entries)
        with open(self.p, "ab") as f:
            f.write(out)
        fst = os.stat(self.p)
        st.update(size=fst.st_size, ino=fst.st_ino, dev=fst.st_dev, **kept)
        logchain._save_state(st)

    def back(self, at):
        """De vuelta en la 0.1.2: el guardián sigue escribiendo y cierra la época siguiente."""
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "back"}, at)
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "next epoch"}, at + 3700)

    def public(self):
        a = logchain.public_anchor()
        return logchain.verify_public(self.p, pk0=a["pk0"], chain_id=a["id"])

    def downgrade_lines(self):
        return [{"kind": "own_artifact_adopted", "sev": "info", "detail": "adopted"},
                {"kind": "x", "sev": "crit", "detail": "the kernel stopped systemd (pid 1, uid 0)"},
                {"kind": "x", "sev": "crit", "detail": "the kernel stopped python3 (pid 2048, uid 0)"},
                {"kind": "x", "sev": "crit", "detail": "someone added drop-ins to Arx's unit"},
                {"kind": "account_authorized", "sev": "info", "detail": "labadmin"}]

    def broken(self):
        """El registro como lo dejó la rc4 al volver: su certificado firmó el `keep` guardado de antes de bajar."""
        self.before()
        self.older(self.downgrade_lines())
        with mock.patch.object(logchain, "_refresh_keep", lambda fd, size, path, st: (True, None)):
            self.back(T + 8000)
        rep = self.public()
        self.assertFalse(rep["ok"])
        self.assertTrue(any(p.get("repairable") for p in rep["problems"]), rep["problems"])

    def crit_seqs(self):
        return [x["logchain"]["seq"] for x in self.lines() if x.get("sev") == "crit"
                and any(w in str(x.get("detail")) for w in ("kernel stopped", "drop-ins"))]


class WhatAnOlderVersionWroteIsCertifiedOnReturn(_Log):
    def test_the_certificate_after_returning_covers_the_older_lines(self):
        self.before()
        self.older(self.downgrade_lines())
        self.back(T + 8000)
        rep = self.public()
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertTrue(logchain.verify(self.p)["ok"])
        self.assertEqual(rep.get("repaired"), [])

    def test_control_signing_the_saved_keep_breaks_it_forever(self):
        self.broken()
        with mock.patch.object(logchain, "_refresh_keep", lambda fd, size, path, st: (True, None)):
            logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "later"}, T + 20000)
            logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "later"}, T + 30000)
        self.assertFalse(self.public()["ok"])

    def test_with_its_state_lost_it_is_rebuilt_from_the_log_too(self):
        self.before()
        self.older(self.downgrade_lines())
        st = logchain._load_state()
        st.pop("keep", None)                     # una versión que no conserva lo que no conoce
        st.pop("keep_seq", None)
        logchain._save_state(st)
        self.back(T + 8000)
        self.assertTrue(self.public()["ok"])


class ABrokenLogIsRepairedWithoutLosingProof(_Log):
    def repaired(self):
        logchain._repair_scanned.clear()        # el guardián de la versión con el arreglo, al arrancar
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "fixed"}, T + 20000)
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "epoch"}, T + 30000)

    def test_the_next_certificate_names_what_was_left_out(self):
        self.broken()
        self.repaired()
        rep = self.public()
        self.assertTrue(rep["ok"], rep["problems"])
        (r,) = rep["repaired"]
        self.assertTrue(set(self.crit_seqs()) <= set(r["omitted"]), (self.crit_seqs(), r))
        said = [x for x in self.lines() if x.get("fp_key") == "log_epoch_repair"]
        self.assertEqual(len(said), 1)
        self.assertEqual(said[0]["sev"], "med")
        self.assertTrue(logchain.verify(self.p)["ok"])

    def test_it_is_repaired_once(self):
        self.broken()
        self.repaired()
        for i in range(3):
            logchain._repair_scanned.clear()    # otro arranque
            logchain.append(self.p, {"kind": "x", "sev": "info", "detail": f"e{i}"}, T + 40000 + 3700 * i)
        self.assertEqual(len([x for x in self.lines() if x.get("fp_key") == "log_epoch_repair"]), 1)
        self.assertTrue(self.public()["ok"])

    def test_a_line_really_missing_stays_red(self):
        self.broken()
        ls = self.lines()
        idx = next(i for i, x in enumerate(ls) if "python3" in str(x.get("detail")))
        del ls[idx]                              # alguien quita una de las líneas que el certificado dejó fuera
        self.write(ls)
        st = logchain._load_state()
        fst = os.stat(self.p)
        st.update(size=fst.st_size, ino=fst.st_ino, dev=fst.st_dev)
        logchain._save_state(st)
        self.repaired()
        self.assertFalse(self.public()["ok"])

    def test_a_forged_repair_does_not_clear_it(self):
        self.broken()
        self.repaired()
        ls = self.lines()
        rep_line = next(x for x in ls if x.get("fp_key") == "log_epoch_repair")
        rep_line["cert"]["repair"][0]["omitted"] = rep_line["cert"]["repair"][0]["omitted"][:-1]
        self.write(ls)
        self.assertFalse(self.public()["ok"])


class ALineThatIsGoneFromTheLogIsStillInTheCopy(_Log):
    """Lo que se certifica tras faltar una línea es lo que Arx escribió: la copia de un testigo, que la tiene, verifica
    entera; el registro del servidor, no."""

    def copy_and_log(self, sev, older=False):
        self.before()
        if older:
            self.older(self.downgrade_lines())
        logchain.append(self.p, {"kind": "x", "sev": sev, "detail": "the one that goes"}, T + 3800)
        copy = self.lines()
        self.write(copy[:-1])
        for i, at in enumerate((3900, 8000, 12000, 16000)):
            logchain.append(self.p, {"kind": "x", "sev": "info", "detail": f"after {i}"}, T + at)
        at = copy[-1]["logchain"]["seq"]
        now = self.lines()
        copy += [x for x in now if x["logchain"]["seq"] > at]
        self.assertGreaterEqual(sum(x.get("kind") == "log_epoch" for x in now), 3)
        return copy, now

    def verified(self, ls):
        v = logchain.Verifier({})
        for n, x in enumerate(ls, 1):
            v.feed(json.dumps(x, sort_keys=True, separators=(",", ":")).encode(), n)
        v.finish()
        return v.report()

    def test_the_copy_verifies_and_the_log_does_not(self):
        copy, now = self.copy_and_log("crit")
        rep = self.verified(copy)
        self.assertEqual(rep["problems"], [])
        self.assertGreaterEqual(rep["public"]["certs_ok"], 1)
        self.assertTrue(rep["tampers"], "y está anotado que faltó")
        self.assertGreaterEqual(len(self.verified(now)["problems"]), 2, "falta, y era de las que se conservan")

    def test_one_that_is_not_kept_is_only_a_gap(self):
        copy, now = self.copy_and_log("info")
        self.assertEqual(self.verified(copy)["problems"], [])
        self.assertTrue(self.verified(now)["problems"])

    def test_after_an_older_version_it_is_what_the_log_has(self):
        """Lo guardado no tiene las líneas de la versión anterior: no se firma nunca."""
        _copy, _now = self.copy_and_log("crit", older=True)
        bad = [p for p in self.public()["problems"] if p.get("repairable")]
        self.assertEqual(bad, [])
        self.assertNotIn("keep_part", logchain._load_state())


class AFileJustRotatedWithoutACertificate(_Log):
    """El fichero vivo aún no tiene certificado: lo que se firma se rehace desde su primera línea."""

    def rotate(self, at):
        with mock.patch.object(logchain, "ROTATE_BYTES", 1):
            info = logchain.append(self.p, {"kind": "x", "sev": "crit", "detail": "first of the new file"}, at)
        self.assertIn("rotated", info)
        self.assertFalse(any(x.get("kind") == "log_epoch" for x in self.lines()))

    def test_what_the_older_version_wrote_is_in_the_first_certificate(self):
        self.before()
        self.rotate(T + 3701)
        self.older(self.downgrade_lines())
        self.back(T + 8000)
        self.assertTrue(any(x.get("kind") == "log_epoch" for x in self.lines()), "y se vuelve a certificar")
        rep = self.public()
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep.get("repaired"), [])
        self.assertNotIn("keep_part", logchain._load_state())

    def test_the_file_is_set_aside_with_its_chain_complete(self):
        self.before()
        self.older(self.downgrade_lines())
        self.rotate(T + 3702)
        self.back(T + 8000)
        rep = self.public()
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep.get("repaired"), [])

    def test_a_first_file_without_a_certificate_too(self):
        logchain.append(self.p, {"kind": "x", "sev": "crit", "detail": "genesis"}, T)
        self.older(self.downgrade_lines())
        self.back(T + 8000)
        rep = self.public()
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep.get("repaired"), [])

    def test_a_cut_while_rotating_keeps_the_starting_point(self):
        self.before()
        with mock.patch.object(logchain, "_save_quietly", lambda st: None):   # sin el estado definitivo
            self.rotate(T + 3701)
        self.assertIn("rotating", logchain._load_state())
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "after"}, T + 3702)
        self.assertNotIn("keep_part", logchain._load_state())
        self.older(self.downgrade_lines())
        self.back(T + 8000)
        self.assertTrue(self.public()["ok"])

    def test_a_file_the_older_version_set_aside_is_settled_by_the_next_certificate(self):
        self.before()
        self.rotate(T + 3701)
        st = logchain._load_state()
        st["keep_start"]["seq"] -= 1             # no es el principio de este fichero
        logchain._save_state(st)
        self.older(self.downgrade_lines())
        self.back(T + 8000)
        logchain._repair_scanned.clear()
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "later"}, T + 20000)
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "later"}, T + 30000)
        self.assertGreaterEqual(sum(x.get("kind") == "log_epoch" for x in self.lines()), 2)
        self.assertTrue(logchain.verify(self.p)["ok"])

    def test_a_line_missing_from_it_is_still_said(self):
        self.before()
        self.rotate(T + 3701)
        self.older(self.downgrade_lines())
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "back"}, T + 3702)
        ls = self.lines()
        del ls[3]
        self.write(ls)
        st = logchain._load_state()
        fst = os.stat(self.p)
        st.update(size=fst.st_size, ino=fst.st_ino, dev=fst.st_dev)
        logchain._save_state(st)
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "next epoch"}, T + 8000)
        self.assertTrue(any(x.get("kind") == "log_tamper" for x in self.lines()))
        self.assertFalse(logchain.verify(self.p)["ok"])


class AnEarlierVersionCountsTheSameLines(_Log):
    """After going down with a permit, the version that comes back checks the log with the kinds it knows: the lines of
    a newer kind say on themselves that they are kept, and its count is the certificate's."""
    FIRST = {"log_chain_restart", "log_tamper", "log_epoch", "log_rotated", "log_compacted", "witness_paired",
             "upgrade_permit", "upgrade_permit_used", "upgrade_refused", "pkg_manifest_sealed", "self_tamper",
             "gate_restart", "trusttime_mark"}

    def newer(self):
        return sorted(logchain.COMPACT_KEEP_KINDS - self.FIRST)

    def written(self):
        for i, kind in enumerate(self.newer()):
            more = {"rule": logchain.keep_rule()} if kind == "log_keep_rule" else {}   # esa línea siempre lleva la suya
            logchain.append(self.p, {"kind": kind, "sev": "info", "detail": kind, "at": "2026-01-01T00:00:00+00:00",
                                     **more}, T + i)
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "epoch"}, T + 3700)
        self.assertTrue(any(x.get("kind") == "log_epoch" for x in self.lines()))

    def earlier(self):
        with mock.patch.object(logchain, "COMPACT_KEEP_KINDS", frozenset(self.FIRST)):
            return self.public()

    def test_the_newer_kinds_are_counted_by_both(self):
        self.assertIn("log_rekey", self.newer())
        self.written()
        rep = self.earlier()
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertTrue(self.public()["ok"])
        self.assertTrue(logchain.verify(self.p)["ok"])

    def test_the_list_that_earlier_versions_know_does_not_change(self):
        self.assertEqual(set(logchain.COMPACT_KEEP_KINDS_FIRST), self.FIRST)

    def test_a_missing_one_is_said_by_both(self):
        self.written()
        self.write([x for x in self.lines() if x.get("kind") != self.newer()[-1]])
        self.assertFalse(self.earlier()["ok"])
        self.assertFalse(self.public()["ok"])

    def test_unsealed_lines_before_one_are_still_bound(self):
        logchain.append(self.p, {"kind": "x", "sev": "info", "detail": "first"}, T)
        with open(self.p, "a") as f:
            f.write(json.dumps({"kind": "y", "sev": "info", "logchain": {"error": "Unavailable: who"}}) + "\n")
        with mock.patch.object(logchain, "_own_of", lambda path: []):
            logchain.append(self.p, {"kind": self.newer()[0], "sev": "info", "detail": "next"}, T + 1)
        self.assertEqual(self.lines()[-1]["logchain"]["unsealed"]["n"], 1)
        self.assertTrue(logchain.verify(self.p)["ok"])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · lim-confianza, L3-7: inundar el registro de incidentes leves ya no empuja fuera lo grave.

Antes: la retención guardaba ROTATE_KEEP ficheros apartados y BORRABA el más viejo; quien generase ~400 MB de
incidentes empujaba fuera del disco lo más viejo, incidentes graves incluidos. Ahora la retención COMPACTA primero: del
fichero apartado se quedan lo grave y lo del propio registro, lo demás sale y queda dicho (`log_compacted`, sellado,
con el sha256 del original y del resultado). Lo que queda se sigue verificando (sellos, cadena y sello público); solo
cuando lo compactado pasa de su presupuesto se borra lo más viejo, como antes.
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

from arx import config  # noqa: E402
from arx.modules import logchain, response  # noqa: E402

T0 = 1_780_000_000.0


class Compaction(unittest.TestCase):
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
        logchain._queue.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)
        config.degrade_when_unwritable(False)
        # el estado de «disco lleno» de config es del proceso: otra prueba de la suite puede dejarlo puesto, y con él la
        # llave no avanza (04-A1) ni se cierran épocas
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)
        p = mock.patch.multiple(logchain, ROTATE_BYTES=4000, ROTATE_MIN_BYTES=1000, ROTATE_KEEP=2,
                                COMPACT_KEEP_BYTES=1 << 20)
        p.start()
        self.addCleanup(p.stop)

    def add(self, i, sev="low", now=None):
        return logchain.append(self.log, {"kind": "incident", "sev": sev, "detail": f"cosa {i:04d}"},
                               now=T0 + i if now is None else now)

    def all_rows(self):
        out = []
        for f in [*logchain.rotated_files(self.log), self.log]:
            with open(f, "rb") as fh:
                out += [json.loads(x) for x in fh.read().splitlines()]
        return out

    def flood(self, n=400, every=37):
        for i in range(n):
            self.add(i, "high" if i % every == 0 else "low")

    def test_a_flood_of_minor_incidents_does_not_push_out_the_serious_ones(self):
        """Antes (retención por borrado) la mayoría de los graves se habrían ido con sus ficheros."""
        self.flood()
        rows = self.all_rows()
        highs = {r["detail"] for r in rows if r.get("kind") == "incident" and r.get("sev") == "high"}
        self.assertEqual(highs, {f"cosa {i:04d}" for i in range(0, 400, 37)})
        self.assertTrue(any(r.get("kind") == "log_compacted" for r in rows))
        rep = logchain.verify(self.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"][:3])
        self.assertGreater(rep["compacted_out"], 0)
        pub = logchain.verify_public(self.log, logchain.public_anchor().get("pk0"))
        self.assertTrue(pub["ok"], pub)

    def test_the_old_behaviour_would_lose_them(self):
        with mock.patch.object(logchain, "COMPACT_KEEP_BYTES", 0):
            self.flood()
        highs = {r["detail"] for r in self.all_rows() if r.get("kind") == "incident" and r.get("sev") == "high"}
        self.assertLess(len(highs), len(range(0, 400, 37)))   # lo que esta pista corrige

    def test_over_its_budget_the_oldest_compacted_file_goes_and_it_is_said(self):
        with mock.patch.object(logchain, "COMPACT_KEEP_BYTES", 2500):
            self.flood(400, every=5)
        rows = self.all_rows()
        self.assertTrue(any(r.get("kind") == "log_rotated" for r in rows))
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])

    def test_a_compacted_file_edited_afterwards_is_seen(self):
        self.flood()
        st = logchain._load_state()
        name = next(iter(st["compacted"]))
        p = os.path.join(os.environ["ARX_STATE_DIR"], name)
        data = open(p, "rb").read()
        with open(p, "wb") as f:
            f.write(data.replace(b"cosa 0000", b"nada 0000", 1))
        rep = logchain.verify(self.log, history=True)
        self.assertFalse(rep["ok"])

    def test_removing_a_kept_line_from_a_compacted_file_is_seen(self):
        self.flood()
        st = logchain._load_state()
        name = next(k for k, v in st["compacted"].items() if v["kept_lines"] >= 2 and v["dropped"])
        p = os.path.join(os.environ["ARX_STATE_DIR"], name)
        lines = open(p, "rb").read().splitlines(keepends=True)
        with open(p, "wb") as f:
            f.write(b"".join(lines[:-1]))   # un grave que se quedó, borrado después a mano
        self.assertFalse(logchain.verify(self.log, history=True)["ok"])

    def test_a_cut_between_replacing_and_noting_is_not_a_tamper(self):
        real = logchain._save_quietly
        armed = [True]

        def cut(st):
            if armed[0] and "compacting" not in st and st.get("compacted"):
                armed[0] = False
                return None   # el estado de después de compactar no llega al disco
            return real(st)
        with mock.patch.object(logchain, "_save_quietly", cut):
            self.flood(200)
        logchain.tick(T0 + 10_000, self.log)
        self.assertEqual([r for r in self.all_rows() if r.get("kind") == "log_tamper"], [])

    def test_with_nothing_minor_nothing_is_rewritten(self):
        for i in range(120):
            self.add(i, "high")
        st = logchain._load_state()
        self.assertTrue(all(c["dropped"] == 0 for c in st.get("compacted", {}).values()))
        self.assertFalse(any(r.get("kind") == "log_compacted" for r in self.all_rows()))


if __name__ == "__main__":
    unittest.main()

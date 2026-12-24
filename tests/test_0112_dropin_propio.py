"""0.1.2 · lo que Arx escribe en las unidades de systemd no se le pide aceptar a nadie: un drop-in de Arx (también el de
arx-gate, sellado aparte) es de Arx porque dice exactamente lo que Arx escribe, no por cómo se llama. Con otra cosa
dentro, es de otro y se avisa. Cuando Arx lo quita, la base no lo echa en falta, y una restauración nunca lo toca.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import gate, guard, integrity, selfprotect, service  # noqa: E402
from arx.modules.response import tier2  # noqa: E402


class _Units(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.arx_d = os.path.join(self.d, "arx.service.d")
        self.gate_unit = os.path.join(self.d, "arx-gate.service")
        self.gate_d = self.gate_unit + ".d"
        os.makedirs(self.arx_d)
        os.makedirs(self.gate_d)
        self.gate_dropin = os.path.join(self.gate_d, "50-arx-protect.conf")
        self.arx_dropin = os.path.join(self.arx_d, "50-arx-protect.conf")
        for p in (mock.patch.object(service, "DROPIN_DIRS", (self.arx_d,)),
                  mock.patch.object(gate, "UNIT_PATH", self.gate_unit),
                  mock.patch.object(selfprotect, "DROPIN", self.arx_dropin),
                  mock.patch.object(selfprotect, "DROPIN_GATE", self.gate_dropin),
                  mock.patch.object(selfprotect, "DROPIN_DNS", os.path.join(self.d, "nada.d", "50-arx-protect.conf"))):
            p.start()
            self.addCleanup(p.stop)

    def write(self, path, text):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return hashlib.sha256(text.encode()).hexdigest()


class ArxsOwnByWhatTheySay(_Units):
    def test_the_gate_dropin_written_by_arx_is_arxs(self):
        sha = self.write(self.gate_dropin, selfprotect.DROPIN_GATE_TEXT)
        self.assertEqual(service.own_dropins_now(), {self.gate_dropin: sha})

    def test_with_anything_else_inside_it_is_not(self):
        self.write(self.gate_dropin, selfprotect.DROPIN_GATE_TEXT + "ExecStartPre=/tmp/x\n")
        self.assertEqual(service.own_dropins_now(), {})

    def test_the_name_alone_does_not_count(self):
        self.write(os.path.join(self.gate_d, "60-otro.conf"), selfprotect.DROPIN_GATE_TEXT)
        self.write(self.gate_dropin, selfprotect.DROPIN_TEXT)            # el texto de otra unidad, en esta
        self.assertEqual(service.own_dropins_now(), {})

    def test_the_guardian_unit_too(self):
        sha = self.write(self.arx_dropin, selfprotect.DROPIN_TEXT)
        self.assertEqual(service.own_dropins_now(), {self.arx_dropin: sha})

    def test_the_guard_counts_them_as_arxs(self):
        sha = self.write(self.gate_dropin, selfprotect.DROPIN_GATE_TEXT)
        with mock.patch.object(integrity, "own_artifacts", lambda: {}), \
                mock.patch("arx.config.read_json", lambda *a, **k: {}):
            own, _skip = guard._own_artifacts()
        self.assertEqual(own.get(self.gate_dropin), sha)


class TheBaselineAdoptsItWithoutAsking(_Units):
    def _drift(self, text):
        self.write(self.gate_dropin, text)
        now = {self.gate_dropin: {"g": "systemd_units", "sha": hashlib.sha256(text.encode()).hexdigest(),
                                  "mode": 0o644, "uid": 0, "gid": 0, "size": len(text)}}
        return integrity.drift({}, now, own=service.own_dropins_now())

    def test_arxs_is_adopted_and_nothing_is_pending(self):
        found, adopt = self._drift(selfprotect.DROPIN_GATE_TEXT)
        self.assertEqual(found, [])
        self.assertIn(self.gate_dropin, adopt)

    def test_another_one_is_said(self):
        found, adopt = self._drift(selfprotect.DROPIN_GATE_TEXT + "ExecStartPre=/tmp/x\n")
        self.assertNotIn(self.gate_dropin, adopt)
        self.assertTrue(found)


class WhenArxRemovesIt(_Units):
    def test_it_leaves_the_baseline_first(self):
        self.write(self.gate_dropin, selfprotect.DROPIN_GATE_TEXT)
        retired = []
        with mock.patch.object(integrity, "retire_own", lambda p: retired.append(p)), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True):
            self.assertTrue(selfprotect.remove_dropin())
        self.assertEqual(retired, [self.gate_dropin])
        self.assertFalse(os.path.exists(self.gate_dropin))

    def test_a_restore_never_touches_it(self):
        self.write(self.gate_dropin, selfprotect.DROPIN_GATE_TEXT)
        with mock.patch.object(integrity, "own_artifacts", lambda: {}), \
                mock.patch("arx.config.read_json", lambda *a, **k: {}):
            self.assertIn(self.gate_dropin, tier2._arx_own_paths())


if __name__ == "__main__":
    unittest.main()

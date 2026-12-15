"""0.1.2 · refactors (05-B, P3): las etiquetas de gravedad del informe de reconocimiento, en el idioma de la salida.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import recon  # noqa: E402

FINDINGS = [{"sev": s, "area": "ssh", "detail": f"d-{s}", "why": "w"} for s in ("crit", "high", "med", "low", "info")]


class SeverityLabels(unittest.TestCase):
    def setUp(self):
        self.addCleanup(i18n.set_lang, "es")

    def _report(self) -> str:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            recon.render_console({}, FINDINGS, [])
        return buf.getvalue()

    def test_english(self):
        i18n.set_lang("en")
        self.assertEqual([recon.sev_label(f["sev"]) for f in FINDINGS], ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        out = self._report()
        for label, sev in (("CRITICAL", "crit"), ("HIGH", "high"), ("MEDIUM", "med"), ("LOW", "low")):
            self.assertIn(f"{label.ljust(8)} [ssh] d-{sev}", out)
        for word in ("ALTO", "MEDIO", "BAJO", "CRÍTICO"):
            self.assertNotIn(word, out)

    def test_spanish(self):
        i18n.set_lang("es")
        self.assertEqual([recon.sev_label(f["sev"]) for f in FINDINGS], ["CRÍTICO", "ALTO", "MEDIO", "BAJO", "INFO"])
        self.assertIn("ALTO     [ssh] d-high", self._report())

    def test_the_language_is_the_one_in_use_when_writing(self):
        i18n.set_lang("es")
        self.assertEqual(recon.sev_label("crit"), "CRÍTICO")
        i18n.set_lang("en")
        self.assertEqual(recon.sev_label("crit"), "CRITICAL")

    def test_an_unknown_severity_is_shown_as_it_is(self):
        self.assertEqual(recon.sev_label("odd"), "odd")


if __name__ == "__main__":
    unittest.main()

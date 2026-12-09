"""P0-3 (plan definitivo de 0.1.0): la sombra del operador IA es solo para lo ambiguo. Lo evidente (señales claras de
daño, o una historia de cuenta sobre su umbral) no espera; la sombra se levanta sola cuando la precisión medida lo
justifica, avisando, con un botón para volver (y si vuelves, ya no sale sola)."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.ai import autonomy, corpus  # noqa: E402

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
THREAT = {"verdict": "threat", "action": "contain"}
CERT = {"value": 90, "trusted_cited": True}


class Autonomy(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)

    def decide(self, ctx=None, cfg=None):
        return autonomy.decide(THREAT, CERT, "executables", "high", ctx or {}, cfg or {}, now=NOW)

    def test_ambiguous_waits_in_the_shadow_evident_does_not(self):
        d = self.decide()
        self.assertEqual((d["would_execute"], d["execute"], d["shadow"]), (True, False, True))
        d = self.decide({"evident": True})
        self.assertEqual((d["execute"], d["shadow"], d["evident"]), (True, False, True))
        d = self.decide({"evident": True, "protected": "root"})   # lo protegido, ni así
        self.assertFalse(d["execute"])

    def label_cases(self, n_tp, n_fp, prefix="i", days_ago=1):
        for i in range(n_tp + n_fp):
            corpus.record({"id": f"{prefix}{i}", "verdict": "threat", "decided": "contain", "model": "kimi-k3.1-pro"},
                          now=NOW - timedelta(days=days_ago))
            corpus.label(f"{prefix}{i}", "tp" if i < n_tp else "fp", by="user")

    def test_it_leaves_with_95_percent_in_30_labeled_cases(self):
        self.label_cases(28, 1)
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))       # 29 casos: aún no hay bastantes
        self.label_cases(1, 0, prefix="j")
        self.assertEqual(autonomy.shadow_exit_due(NOW, {}), "97 % de aciertos en 30 casos que etiquetaste")

    def test_precision_below_95_keeps_the_shadow(self):
        self.label_cases(28, 3)
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))

    def test_14_days_without_disagreement_and_enough_decisions(self):
        autonomy.shadow_exit_due(NOW - timedelta(days=15), {})     # empieza a contar
        for i in range(5):
            corpus.record({"id": f"d{i}", "verdict": "threat", "decided": "contain"}, now=NOW - timedelta(days=2))
        self.assertIn("14 días", autonomy.shadow_exit_due(NOW, {}))

    def test_leaving_and_coming_back(self):
        self.assertTrue(autonomy.settings({})["shadow"])
        autonomy.leave_shadow("prueba", now=NOW)
        self.assertFalse(autonomy.settings({})["shadow"])
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))       # ya salió
        autonomy.back_to_shadow("telegram", now=NOW)
        self.assertTrue(autonomy.settings({})["shadow"])
        self.label_cases(40, 0)
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))       # volviste tú: ya no sale sola

    def test_a_fixed_shadow_never_leaves(self):
        self.label_cases(40, 0)
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {"ai": {"shadow_auto": False}}))

    def test_the_button(self):
        from arx.modules import actions
        offer = actions.shadow_offer("x")
        self.assertFalse(actions.needs_code(offer))                 # volver a la sombra endurece: sin código
        autonomy.leave_shadow("prueba", now=NOW)
        token = actions.issue(offer)
        ok, _msg = actions.execute(token, "telegram")
        self.assertTrue(ok)
        self.assertTrue(autonomy.settings({})["shadow"])


if __name__ == "__main__":
    unittest.main()

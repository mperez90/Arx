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

    def test_14_days_without_disagreement_needs_labeled_agreement(self):
        autonomy.shadow_exit_due(NOW - timedelta(days=15), {})     # empieza a contar
        for i in range(5):
            corpus.record({"id": f"d{i}", "verdict": "threat", "decided": "contain"}, now=NOW - timedelta(days=2))
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))       # 14 días en silencio no prueban nada
        self.label_cases(9, 0, days_ago=2)
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))       # 9 acuerdos: aún no
        self.label_cases(1, 0, prefix="j", days_ago=2)
        self.assertIn("14 días", autonomy.shadow_exit_due(NOW, {}))

    def test_it_goes_back_on_its_own_after_two_disagreements(self):
        autonomy.leave_shadow("prueba", now=NOW - timedelta(days=3))
        self.label_cases(0, 3, prefix="old", days_ago=5)          # lo de antes de salir no cuenta
        self.assertIsNone(autonomy.shadow_return_due(NOW))
        self.label_cases(1, 1, prefix="a", days_ago=1)
        self.assertIsNone(autonomy.shadow_return_due(NOW))         # un desacuerdo en 2: aún no
        self.label_cases(0, 1, prefix="b", days_ago=1)
        why = autonomy.shadow_return_due(NOW)
        self.assertIn("2 desacuerdos", why)
        autonomy.return_to_shadow(why, now=NOW)
        self.assertTrue(autonomy.settings({})["shadow"])
        self.assertIsNone(autonomy.shadow_return_due(NOW))
        st = autonomy.shadow_state()
        self.assertEqual((st["auto_returns"], st.get("returned_at")), (1, None))
        self.label_cases(40, 0, prefix="c", days_ago=1)            # lo de antes de la vuelta no cuenta
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))
        self.label_cases(30, 0, prefix="n", days_ago=-1)           # lo de después, sí: puede salir otra vez
        self.assertIsNotNone(autonomy.shadow_exit_due(NOW + timedelta(days=2), {}))

    def test_a_low_precision_out_of_the_shadow_also_brings_it_back(self):
        autonomy.leave_shadow("prueba", now=NOW - timedelta(days=3))
        self.label_cases(4, 1, days_ago=1)
        self.assertIn("1 desacuerdos en 5", autonomy.shadow_return_due(NOW))   # 80 % con 5 casos: vuelve

    def test_ninety_percent_out_of_the_shadow_stays_out(self):
        autonomy.leave_shadow("prueba", now=NOW - timedelta(days=3))
        self.label_cases(9, 1, days_ago=1)
        self.assertIsNone(autonomy.shadow_return_due(NOW))

    def test_the_guard_brings_it_back_and_says_so(self):
        from arx.modules import guard
        autonomy.leave_shadow("prueba", now=datetime.now(timezone.utc) - timedelta(days=3))
        self.label_cases(0, 2, days_ago=0)
        for i in range(2):
            corpus.record({"id": f"x{i}", "verdict": "threat", "decided": "contain"})
            corpus.label(f"x{i}", "fp", by="user")
        sent = []
        with mock.patch.object(guard.engine.Engine, "providers_in_order", return_value=["kimi"]), \
                mock.patch.object(guard.notify, "channels", return_value=["telegram"]), \
                mock.patch.object(guard.notify, "send", side_effect=lambda t, c, **k: sent.append(t)), \
                mock.patch.object(guard.response, "record") as rec:
            text = guard._ai_shadow_check({}, now_mono=guard._shadow_checked[0] + guard.SHADOW_CHECK_EVERY_S + 1)
        self.assertIn("vuelve solo a la sombra", text)
        self.assertEqual(sent, [text])
        self.assertEqual(rec.call_args[0][0]["kind"], "ai_shadow_returned")
        self.assertTrue(autonomy.settings({})["shadow"])

    def test_a_shadow_you_came_back_to_never_auto_returns(self):
        autonomy.leave_shadow("prueba", now=NOW - timedelta(days=3))
        autonomy.back_to_shadow("cli", now=NOW - timedelta(days=2))
        self.label_cases(0, 5, days_ago=1)
        self.assertIsNone(autonomy.shadow_return_due(NOW))         # ya estás en ella: nada que devolver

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

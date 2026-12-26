"""v0.1.0 · fase 5 · W1 E9: deliberación entre dos modelos (opcional, solo alto y crítico). Si no coinciden: solo lo
reversible sigue solo; lo demás te pregunta.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.ai import operator  # noqa: E402
from _operator_fake import FakeEng, _Op, final  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

FACTS = ["F1"]


class Roles:
    """Un motor por papel: el primero (decision/triage) y el segundo (second)."""

    def __init__(self, first, second):
        self.engines = {"second": FakeEng(second)}
        self.first = FakeEng(first)
        self.roles = []

    def __call__(self, role):
        self.roles.append(role)
        return self.engines.get(role, self.first)


@_fakeproc.isolated
class Deliberation(_Op):
    CFG = {"ai": {"deliberation": True, "levels": {"crit": 3, "high": 3}, "shadow": False}}

    def judge2(self, first, second, cfg=None, **kw):
        eng = Roles(first, second)
        j = operator.judge(self.incident(**kw), {"sets": {}}, cfg or self.CFG, eng_factory=eng)
        return j, eng

    def test_agreement_keeps_the_decision(self):
        j, eng = self.judge2([final(action="contain")], [final(action="contain")])
        self.assertEqual(eng.roles, ["critical", "second"])   # lo crítico, con el papel más fuerte (0.1.0)
        self.assertTrue(j["deliberation"]["agree"])
        self.assertEqual(j["proposed"], "contain")

    def test_disagreement_on_a_reversible_action_still_goes_ahead(self):
        j, _ = self.judge2([final(action="contain")], [final(verdict="suspicion", action="escalate")])
        self.assertFalse(j["deliberation"]["agree"])
        self.assertEqual(j["deliberation"]["verdict"], "suspicion")
        self.assertIn("segundo modelo", j["why_not"] or "")
        self.assertIn(j["decided"], ("contain", "escalate"))     # contener es reversible: no se le quita por discrepar
        self.assertEqual(j["proposed"], "contain")

    def test_disagreement_on_an_irreversible_action_asks_you(self):
        dec = {"action": "end_process", "tier": 3, "execute": True, "would_execute": True, "why_not": None}
        out, info = operator.deliberate(dec, {"verdict": "threat", "action": "end_process"},
                                        {"verdict": "threat", "action": "contain", "summary": "x", "model": "b/m"})
        self.assertEqual(out["action"], "escalate")
        self.assertFalse(out["execute"])
        self.assertIn("preguntándote", out["why_not"])
        self.assertFalse(info["agree"])
        same, info = operator.deliberate(dec, {"verdict": "threat", "action": "end_process"},
                                         {"verdict": "threat", "action": "end_process"})
        self.assertEqual(same["action"], "end_process")
        self.assertTrue(info["agree"])
        self.assertEqual(operator.deliberate(dec, {"verdict": "x", "action": "y"}, None), (dec, None))

    def test_only_high_and_critical_and_only_when_on(self):
        j, eng = self.judge2([final(action="none", verdict="benign")] * 2, [final()], sev="med",
                             cfg={"ai": {"deliberation": True}})
        self.assertNotIn("second", eng.roles)
        j, eng = self.judge2([final()], [final()], cfg={"ai": {}})
        self.assertNotIn("second", eng.roles)
        self.assertNotIn("deliberation", j)

    def test_a_silent_second_model_changes_nothing(self):
        j, eng = self.judge2([final(action="contain")], [{"garbage": True}])
        self.assertNotIn("deliberation", j)
        self.assertEqual(j["proposed"], "contain")

    def test_second_prefers_another_provider(self):
        seen = {}

        class Eng(FakeEng):
            def providers_in_order(self):
                return ["openai"]

        def factory_capture(role):
            return Eng([final()]) if role == "second" else FakeEng([final()])
        cfg = {"ai": {"deliberation": True}, "providers": {"anthropic": "a", "openai": "o"},
               "fallback_order": ["anthropic", "openai"]}
        import arx.engine as engine_mod
        real = engine_mod.Engine

        def capture(c, role=None, **k):
            seen[role] = list(c.get("fallback_order") or [])
            return real(c, role=role, **k)
        engine_mod.Engine = capture
        try:
            operator._second_opinion(operator.dossier.Dossier(), cfg, "anthropic", operator.priv.Anonymizer(False))
        except Exception:  # noqa: BLE001 - sin red ni clave: solo interesa el orden con que se pidió
            pass
        finally:
            engine_mod.Engine = real
        self.assertEqual(seen.get("second"), ["openai", "anthropic"])


if __name__ == "__main__":
    unittest.main()

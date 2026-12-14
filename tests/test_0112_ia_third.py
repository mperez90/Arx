"""0.1.2 · pista «ia» · tercera ronda: lo que vieron los tres revisores al verificar la segunda vuelta
(DevelopDocs/coord/revisiones/0.1.2-ia-verificacion-{correccion,seguridad,operacion}.md).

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

from arx import config, engine, redact  # noqa: E402
from arx.ai import chat, dossier, hunter, operator, pendings, privacy, tools, usage  # noqa: E402
from arx.ai import verdict as ver  # noqa: E402
from arx.modules import guard, intrusion, response  # noqa: E402


def final(verdict="threat", confidence=100, action="contain", evidence=(), summary="pasa algo", reason="porque",
          next_step="nada"):
    return {"next": "final", "tool": "none", "args": {k: None for k in tools.ARGS_SCHEMA["required"]},
            "verdict": verdict, "confidence": confidence, "action": action, "evidence_used": list(evidence),
            "summary": summary, "reason": reason, "next_step": next_step}


class FakeEng:
    def __init__(self, script):
        self.script, self.calls, self.last = list(script), [], {}

    def providers_in_order(self):
        return ["anthropic"]

    def ask_json(self, messages, system, schema, name="result", max_tokens=None):
        self.calls.append(messages)
        self.last = {"provider": "anthropic", "model": "fake-1"}
        step = self.script.pop(0) if self.script else final()
        return (step(messages) if callable(step) else step), "anthropic", "native"


class _State(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        usage._mem.update(day=None, calls=0, tokens=0, usd=0.0, inflight=0)
        for reset in (operator._steps.clear, operator._crit_seen.clear):
            reset()
            self.addCleanup(reset)
        for p in (mock.patch.object(response, "protected_reason", lambda f, cfg=None: None),
                  mock.patch.object(operator, "_evident", lambda lead: False)):
            p.start()
            self.addCleanup(p.stop)

    def shell(self, n, uid=1000, ip="198.51.100.66"):
        f = {"kind": "reverse_shell", "sev": "crit", "detail": f"shell {n} → {ip}", "fp_key": f"reverse_shell|{n}",
             "target": {"exe": f"/usr/bin/sh{n}", "ip": ip, "port": 4000 + n, "pids": [4000 + n], "uid": uid,
                        "rule": "shell"}}
        o = {"fp": f"{n:010x}", "tier": 1, "status": "canal cortado", "new": True}
        return {"lead": (f, o), "members": [(f, o)], "title": f["detail"], "sev": "crit"}


# ── 1 · un veredicto crítico nunca se aplica a otro incidente ──────────────────
class CriticalReuse(_State):
    """C-N1 (ALTA), S-N2, O-A: con la clave (tipo, cuenta), el segundo incidente crítico tomaba el veredicto y la certeza
    del primero, sin preguntar, y se ejecutaba sobre su propio objetivo (otro proceso, otra IP)."""

    def test_another_incident_of_the_same_kind_and_account_is_judged_on_its_own(self):
        cfg = {"ai": {"shadow": False}}
        eng = FakeEng([final(action="end_process", evidence=[f"F{i}" for i in range(1, 15)]),
                       final("unknown", 0, "none")])
        j1 = operator.judge(self.shell(1), {"sets": {}}, cfg, eng_factory=lambda r: eng)
        j2 = operator.judge(self.shell(2, ip="203.0.113.10"), {"sets": {}}, cfg, eng_factory=lambda r: eng)
        self.assertTrue(j1["execute"])
        self.assertEqual(len(eng.calls), 2, "el segundo incidente se juzga con su propio expediente")
        self.assertFalse(j2["reused"])
        self.assertEqual((j2["verdict"], j2["execute"]), ("unknown", False))

    def test_a_decoy_unknown_does_not_silence_the_real_attack(self):
        eng = FakeEng([final("unknown", 0, "none"), final(evidence=[f"F{i}" for i in range(1, 15)])])
        operator.judge(self.shell(1), {"sets": {}}, {"ai": {}}, eng_factory=lambda r: eng)
        real = operator.judge(self.shell(2, ip="203.0.113.10"), {"sets": {}}, {"ai": {}}, eng_factory=lambda r: eng)
        self.assertEqual(real["verdict"], "threat")

    def test_past_the_hourly_cap_it_is_escalated_with_the_original_and_never_inherits(self):
        cfg = {"ai": {"shadow": False}}
        eng = FakeEng([final(action="end_process", evidence=[f"F{i}" for i in range(1, 15)])] * 10)
        for n in range(operator.CRIT_PER_KEY_HOUR):
            operator.judge(self.shell(n), {"sets": {}}, cfg, eng_factory=lambda r: eng)
        asked = len(eng.calls)
        j = operator.judge(self.shell(99, ip="203.0.113.99"), {"sets": {}}, cfg, eng_factory=lambda r: eng)
        self.assertEqual(len(eng.calls), asked, "sin consulta")
        self.assertEqual((j["verdict"], j["certainty"], j["decided"], j["execute"]), ("unknown", 0, "escalate", False))
        self.assertEqual(j["related"], f"{operator.CRIT_PER_KEY_HOUR - 1:010x}")
        self.assertIn(j["related"][:10], operator.lines(j, "", "canal cortado"))

    def test_the_same_behavior_is_still_reused_and_the_alert_says_so(self):
        eng = FakeEng([final(evidence=[f"F{i}" for i in range(1, 15)])])
        operator.judge(self.shell(1), {"sets": {}}, {"ai": {}}, eng_factory=lambda r: eng)
        j = operator.judge(self.shell(1), {"sets": {}}, {"ai": {}}, eng_factory=lambda r: eng)
        self.assertTrue(j["reused"])
        self.assertEqual(len(eng.calls), 1)
        self.assertIn("reutilizado", operator.lines(j, "", "x"))


if __name__ == "__main__":
    unittest.main()

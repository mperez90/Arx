"""Ayuda de las pruebas del operador IA: un modelo falso y guionizado (FakeEng), el veredicto final de un paso
(final) y un Base (_Op) que aísla el estado y juzga un incidente con ese modelo. Sin pruebas propias."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.ai import fingerprint, operator, tools  # noqa: E402
from arx.modules import response  # noqa: E402


def final(verdict="threat", confidence=90, action="contain", evidence=(), summary="pasa algo", reason="porque",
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
        step = self.script.pop(0)
        return (step(messages) if callable(step) else step), "anthropic", "native"


class _Op(unittest.TestCase):
    CFG = {"ai": {}}

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        for p in (mock.patch.object(fingerprint, "content_hash", lambda path=None, pids=(): "h1"),
                  mock.patch.object(response, "protected_reason", lambda f, cfg=None: None),
                  mock.patch.object(response, "has_live_session", lambda u, o="": False)):
            p.start()
            self.addCleanup(p.stop)
        operator._steps.clear()   # los pasos de la hora son del proceso: los de otra prueba no gastan la parte de esta
        self.addCleanup(operator._steps.clear)

    def incident(self, kind="reverse_shell", sev="crit", detail="shell → 203.0.113.5:4444", **target):
        t = target or {"exe": "/usr/bin/python3", "ip": "203.0.113.5", "port": 4444, "pids": [4242]}
        f = {"kind": kind, "sev": sev, "detail": detail, "target": t, "fp_key": f"{kind}|x"}
        o = {"fp": "f" * 40, "tier": 1, "status": "canal cortado", "new": True}
        return {"lead": (f, o), "members": [(f, o)], "title": detail, "sev": sev}

    def judge(self, script, cfg=None, **kw):
        eng = FakeEng(script)
        j = operator.judge(self.incident(**kw), {"sets": {}}, cfg or self.CFG, eng_factory=lambda role: eng)
        return j, eng

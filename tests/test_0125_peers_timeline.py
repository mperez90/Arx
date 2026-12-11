"""rc11 · lab de punta a punta (2026-12-11): la línea de tiempo de un informe sale de TODA la historia de la intrusión.

Al contener, `intrusion` pasa la historia a `history` y `signals` vuelve a empezar. El informe leía solo `signals`: en
el lab, la intrusión del atacante (acceso con contraseña, un ejecutable en /var/tmp, un cron) salió como `persist ×3`
(lo que se vio DESPUÉS de contener), la IA del host la vio débil y lo retuvo. Así, ninguna intrusión contenida
llegaba a la red."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import intrusion, peers  # noqa: E402

NOW = 1_797_020_000.0
ATTACKER = "195.201.218.179"


def _sig(cls, kind, fp, at, sev=2):
    return {"cls": cls, "sev": sev, "kind": kind, "fp": fp, "at": at, "detail": f"{kind} {fp}"}


# la forma del estado del nodo 1 del lab tras contener (intrusion.json de arx-u24)
SHELL = [_sig("persist", "integrity", f"sh{i}", "2026-12-11T20:00:25+00:00") for i in range(3)]
STORY = SHELL + [_sig("access", "login_users", "acc", "2026-12-11T20:11:33+00:00", 3),
                 _sig("exec", "executables", "exe", "2026-12-11T20:11:35+00:00", 3),
                 _sig("persist", "integrity", "cron", "2026-12-11T20:11:35+00:00", 2)]
AFTER = [{**s, "at": "2026-12-11T20:11:40+00:00"} for s in SHELL]   # lo mismo, visto otra vez tras contener
BLOCK = {"kind": "auth_bruteforce", "group": "intrusion:test", "origin_of": "test",
         "revert": {"tool": "nft_ip", "ip": ATTACKER}}


class TimelineOfAContainedIntrusion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp, "ARX_CONFIG_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)

    def timeline(self, actor):
        with mock.patch.object(intrusion, "load", lambda: {"actors": {"test": actor}}):
            return peers._timeline(BLOCK, "origin", ATTACKER, NOW)

    def test_the_contained_story_is_in_the_report(self):
        tl, tactics, confirmed = self.timeline({"signals": AFTER, "history": STORY, "ips": [ATTACKER],
                                                "contained_at": "2026-12-11T20:11:35+00:00"})
        codes = {e["code"]: e for e in tl}
        self.assertTrue(confirmed)
        self.assertEqual(set(codes), {"access", "exec", "persist"})
        self.assertEqual(codes["persist"]["n"], 4)          # las 3 del shell (una vez cada una) y el cron
        self.assertEqual(codes["access"]["dt"], 668)         # desde la primera señal de la historia
        self.assertLessEqual(codes["access"]["dt"], codes["exec"]["dt"])
        self.assertIn("TA0001", tactics)                     # acceso inicial: lo trae la historia

    def test_an_open_story_still_reads_its_signals(self):
        tl, _t, _c = self.timeline({"signals": STORY, "ips": [ATTACKER]})
        self.assertEqual({e["code"] for e in tl}, {"access", "exec", "persist"})

    def test_a_signal_seen_twice_counts_once(self):
        tl, _t, _c = self.timeline({"signals": STORY, "history": STORY, "ips": [ATTACKER]})
        self.assertEqual({e["code"]: e["n"] for e in tl}, {"persist": 4, "access": 1, "exec": 1})


if __name__ == "__main__":
    unittest.main()

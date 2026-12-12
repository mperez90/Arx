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
        self.assertEqual([e["code"] for e in tl], ["access", "exec", "persist"])   # en su orden
        self.assertEqual(codes["persist"]["n"], 1)          # el cron; lo del shell es de ANTES del acceso
        self.assertEqual(codes["access"]["dt"], 0)           # la historia empieza en el acceso
        self.assertEqual(codes["exec"]["dt"], 2)
        self.assertIn("TA0001", tactics)                     # acceso inicial: lo trae la historia

    def test_an_open_story_still_reads_its_signals(self):
        tl, _t, _c = self.timeline({"signals": STORY, "ips": [ATTACKER]})
        self.assertEqual({e["code"] for e in tl}, {"access", "exec", "persist"})

    def test_a_signal_seen_twice_counts_once(self):
        tl, _t, _c = self.timeline({"signals": STORY + AFTER, "history": STORY, "ips": [ATTACKER]})
        self.assertEqual({e["code"]: e["n"] for e in tl}, {"persist": 1, "access": 1, "exec": 1})

    def test_without_an_access_the_whole_story_counts(self):
        """Sin un acceso en la historia (una web, una caza retroactiva sin el login), nada se recorta."""
        story = [s for s in STORY if s["cls"] != "access"]
        tl, _t, _c = self.timeline({"signals": story, "ips": [ATTACKER]})
        self.assertEqual({e["code"]: e["n"] for e in tl}, {"persist": 4, "exec": 1})
        self.assertEqual(tl[0]["dt"], 0)

    def test_a_malformed_fingerprint_is_skipped_not_fatal(self):
        """RV de la pista Q: un fp que no es texto (estado dañado) lanzaba TypeError al meterlo en el conjunto y el
        informe entero se caía. Esa señal se descarta; las demás cuentan."""
        bad = [_sig("exec", "executables", ["x"], "2026-12-11T20:11:36+00:00", 3),
               _sig("exec", "executables", {"x": 1}, "2026-12-11T20:11:36+00:00", 3)]
        tl, _t, _c = self.timeline({"signals": STORY + bad, "ips": [ATTACKER]})
        self.assertEqual({e["code"]: e["n"] for e in tl}, {"persist": 1, "access": 1, "exec": 1})


if __name__ == "__main__":
    unittest.main()

"""rc14 · la pausa de mantenimiento con plazo: mira, contiene lo inequívoco, no actúa sobre lo nuevo y vuelve sola.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import pause, remote, telegram  # noqa: E402


class Pause(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.records, self.sent = [], []
        for p in (mock.patch.object(pause, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(pause, "_notify", lambda text: self.sent.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def test_durations(self):
        self.assertEqual(pause.parse("2h"), 7200)
        self.assertEqual(pause.parse("90m"), 5400)
        self.assertEqual(pause.parse("45"), 2700)
        self.assertEqual(pause.parse("4h"), pause.MAX_S)
        for bad in ("5h", "241m", "2m", "", "2d", "-1h", "1.5h", "2h;rm"):
            self.assertIsNone(pause.parse(bad), bad)

    def test_it_observes_while_it_lasts_and_comes_back_on_its_own(self):
        now = time.time()
        self.assertTrue(telegram.effective_enforce(True))
        ok, _ = pause.start(3600, "actualizar nginx", "mperez", now)
        self.assertTrue(ok)
        self.assertEqual(self.records, ["arx_paused"])
        self.assertIn("actualizar nginx", self.sent[0])
        self.assertFalse(telegram.effective_enforce(True), "en la pausa, solo lo inequívoco")
        self.assertIn("mperez", pause.status_line(now + 60))
        from arx import obstime
        later = obstime.now()
        # vence por el tiempo que Arx ha visto pasar (obstime), no por la pared (C2-2)
        with mock.patch("time.time", return_value=now + 3601), \
                mock.patch.object(obstime, "now", lambda *a, **k: (later[0], later[1] + 3601)):
            self.assertTrue(telegram.effective_enforce(True), "vencida, vuelve sola")
        self.assertEqual(self.records, ["arx_paused", "arx_resumed"])
        self.assertIsNone(pause.active(now + 3700))
        self.assertEqual(self.records.count("arx_resumed"), 1, "se cierra una vez")

    def test_never_longer_than_four_hours(self):
        self.assertFalse(pause.start(pause.MAX_S + 1, "", "x")[0])
        self.assertIsNone(pause.active())

    def test_ending_early_hardens_and_asks_nothing(self):
        pause.start(3600, "", "mperez")
        ok, _ = pause.end("cli")
        self.assertTrue(ok)
        self.assertIsNone(pause.active())
        self.assertFalse(pause.end("cli")[0])

    def test_the_ai_does_not_decide_pending_items_during_a_pause(self):
        from arx.modules import guard
        with mock.patch("arx.ai.pendings.due", return_value=True):
            self.assertTrue(guard._pending_due({}))
            pause.start(3600, "", "mperez")
            self.assertFalse(guard._pending_due({}))

    def test_remotely_starting_it_is_sensitive_and_ending_it_is_not(self):
        self.assertEqual(remote.classify(["pause", "2h"]), (remote.SENSITIVE, "pause"))
        self.assertEqual(remote.classify(["pause", "2h", "--reason", "nginx"]), (remote.SENSITIVE, "pause"))
        self.assertEqual(remote.perm_for(remote.SENSITIVE, "pause"), "maintain")
        self.assertEqual(remote.classify(["resume"]), (remote.OPERATE, "resume"))
        self.assertEqual(remote.classify(["pause"]), (remote.READ, "pause"))

    def test_telegram_pause_needs_the_code_and_resume_does_not(self):
        with mock.patch.object(telegram, "_check_code", return_value="código equivocado"):
            self.assertEqual(telegram.handle_text("/pausa 2h 123456", {}), "código equivocado")
        self.assertIsNone(pause.active())
        with mock.patch.object(telegram, "_check_code", return_value=None) as cc:
            telegram.handle_text("/pause 2h 123456", {})
            self.assertEqual(cc.call_args.args[2], "maintain")
        self.assertIsNotNone(pause.active())
        self.assertIn("/pausa", telegram.handle_text("/pause 9h 123456", {}))
        telegram.handle_text("/reanudar", {})
        self.assertIsNone(pause.active())


if __name__ == "__main__":
    unittest.main()

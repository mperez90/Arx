"""0.1.2 · Telegram: otro programa lee los mensajes del bot con su token. Se avisa alto por todos los canales, con cómo
renovarlo, y `arx doctor` lo dice hasta que el token cambia.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import http.server  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, notify  # noqa: E402
from arx.modules import attack, doctor, guard, response, telegram  # noqa: E402

DAY = 86400


class Stop(BaseException):
    """Corta el bucle de la prueba."""


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = d + "/s", d + "/c"
        self.token("uno")
        telegram._read_by_other.update(at=[], clean=[], webhook=False, started=None, ok=False, token=None)
        self.seen = 0.0                              # el tiempo observado: solo lo mueve la prueba
        clock = mock.patch.object(telegram.obstime, "now", lambda *a, **k: ("e", self.seen))
        clock.start()
        self.addCleanup(clock.stop)

    def token(self, t):
        config.save_secrets({"telegram_bot_token": t})


class WhenItIsClear(Base):
    def test_three_in_ten_minutes(self):
        self.assertFalse(telegram.note_poll("ok", 0))
        self.assertEqual([telegram.note_poll("conflict", t) for t in (10, 70, 130)], [False, False, True])

    def test_loose_ones_far_apart_are_the_previous_connection(self):
        telegram.note_poll("error", 0)
        got = [telegram.note_poll("conflict", 1000 + i * 3600) for i in range(6)]    # tras un corte de red
        self.assertFalse(any(got))

    def test_a_slow_reader_within_a_day(self):
        telegram.note_poll("ok", 0)
        got = []
        for i in range(3):
            telegram.note_poll("ok", 1000 + i * 7200)
            got.append(telegram.note_poll("conflict", 1050 + i * 7200))
        self.assertEqual(got, [False, False, True])

    def test_one_now_and_then_within_a_week_even_across_restarts(self):
        got = []
        for i in range(4):
            self.seen = 1050 + i * 3 * DAY
            telegram._read_by_other.update(at=[], clean=[], started=None, ok=False, token=None)      # otro arranque
            telegram.note_poll("ok", 0, wall=1e9 + i * 3 * DAY)
            telegram.note_poll("ok", 1000, wall=1e9 + i * 3 * DAY + 1000)
            got.append(telegram.note_poll("conflict", 1050, wall=1e9 + i * 3 * DAY + 1050))
        self.assertEqual(got, [False, False, True, True])
        self.assertLessEqual(len(telegram._load()["polls_cut"]["at"]), telegram.CONFLICTS + 1)
        self.token("dos")
        telegram.note_poll("ok", 0)
        self.assertEqual(telegram._read_by_other["clean"], [])

    def test_what_is_older_than_a_week_does_not_count_and_the_wall_clock_moves_nothing(self):
        telegram.note_poll("ok", 0, wall=1e9)
        got = []
        for i, seen in enumerate((0, 8 * DAY, 8 * DAY + 60, 8 * DAY + 120)):
            self.seen, wall = seen, 1e9 + (-1) ** i * 400 * DAY
            telegram.note_poll("ok", 1000 * (i + 1), wall=wall)
            got.append(telegram.note_poll("conflict", 1000 * (i + 1) + 1, wall=wall))
        self.assertEqual(got, [False, False, False, True])

    def test_without_the_mark_of_this_epoch_the_wall_clock_and_never_from_the_future(self):
        clock = mock.patch.object(telegram.obstime, "now", lambda *a, **k: None)
        clock.start()
        self.addCleanup(clock.stop)
        telegram.note_poll("ok", 0, wall=1e9)
        got = []
        for i, wall in enumerate((1e9 - 8 * DAY, 1e9 + 30 * DAY, 1e9, 1e9 + 60, 1e9 + 120)):
            telegram.note_poll("ok", 1000 * (i + 1), wall=wall)
            got.append(telegram.note_poll("conflict", 1000 * (i + 1) + 1, wall=wall))
        self.assertEqual(got, [False, False, False, False, True])

    def test_without_disk_it_still_counts(self):
        with mock.patch.object(telegram, "_save", side_effect=OSError):
            telegram.note_poll("ok", 0)
            got = []
            for i in range(3):
                telegram.note_poll("ok", 1000 + i * 7200)
                got.append(telegram.note_poll("conflict", 1050 + i * 7200))
        self.assertEqual(got, [False, False, True])

    def test_the_first_minutes_and_a_new_token_start_from_zero(self):
        telegram.note_poll("ok", 0)
        telegram.note_poll("conflict", 10)
        telegram.note_poll("conflict", 20)
        self.token("dos")
        self.assertFalse(telegram.note_poll("conflict", 30))
        self.assertEqual(telegram._read_by_other["clean"], [])

    def test_those_of_the_first_minutes_do_not_count_later(self):
        telegram.note_poll("ok", 0)
        got = [telegram.note_poll("conflict", 10)]           # la conexión de antes de reiniciar
        for t in (5000, 10000):
            telegram.note_poll("ok", t)
            got.append(telegram.note_poll("conflict", t + 50))
        self.assertEqual(got, [False, False, False])

    def test_a_webhook_at_once(self):
        self.assertTrue(telegram.note_poll("conflict", 10, webhook=True))


class WhatIsSaid(Base):
    def test_a_high_finding_a_day_with_what_to_do_until_the_token_changes(self):
        self.assertEqual(telegram.findings(), [])
        telegram._note_shared(False, 1000.0)
        (f,) = telegram.findings(1100.0)
        self.assertEqual((f["kind"], f["sev"]), ("bot_token_shared", "high"))
        self.assertIn("@BotFather", f["why"])
        self.assertIn("/revoke", f["why"])
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertNotIn("uno", json.dumps([f, telegram._load()]))
        self.assertEqual(telegram.findings(1200.0)[0]["fp_key"], f["fp_key"])
        self.seen = DAY
        telegram._note_shared(True, 1000.0 + DAY)
        (g,) = telegram.findings(1100.0 + DAY)
        self.assertNotEqual(g["fp_key"], f["fp_key"])
        self.assertNotEqual(g["detail"], f["detail"])
        self.assertEqual(telegram.shared_token(1100.0 + DAY)["since"], 1000.0)
        self.assertTrue(telegram.findings(1100.0 + 30 * DAY))                # la pared sola no lo da por acabado
        self.seen = 2 * DAY + 1
        self.assertEqual(telegram.findings(1100.0 + DAY), [])                # ya no pasa
        self.assertIsNotNone(telegram.shared_token(1100.0 - 30 * DAY))
        self.seen = 9 * DAY
        self.assertIsNone(telegram.shared_token(1100.0 + DAY))
        self.seen = DAY
        self.token("dos")
        self.assertIsNone(telegram.shared_token(1100.0 + DAY))

    def test_it_counts_while_learning_and_has_its_technique(self):
        self.assertIn("bot_token_shared", guard.LEARNING_KINDS)
        self.assertIn("bot_token_shared", attack.BY_KIND)
        with mock.patch.object(telegram, "findings", lambda: [{"kind": "bot_token_shared"}]):
            import inspect
            self.assertIn("telegram.findings", inspect.getsource(guard._detectors_010))

    def test_the_doctor_says_it(self):
        c = {"cfg": {"notify": {"telegram_chat_id": 1}}, "now": doctor.datetime.now(doctor.timezone.utc), "opts": {}}
        with mock.patch.object(notify, "last_results", lambda: {}):
            self.assertEqual(doctor.check_alerts(c)["status"], doctor.OK)
            telegram._note_shared(False)
            got = doctor.check_alerts(c)
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("/revoke", got["fix"])


class TheLoop(Base):
    """El bucle de verdad contra un servidor que contesta como Telegram."""

    def serve(self, body):
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(409)
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error_code": 409, "description": body}).encode())

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return {"notify": {"telegram_api": f"http://127.0.0.1:{srv.server_port}", "telegram_chat_id": 1}}

    def turns(self, cfg, n):
        waits = []

        def sleep(s):
            waits.append(s)
            if len(waits) >= n:
                raise Stop
        with mock.patch.object(telegram.time, "sleep", sleep), mock.patch("builtins.print"):
            with self.assertRaises(Stop):
                telegram.loop(cfg)

    def test_another_reader(self):
        cfg = self.serve("Conflict: terminated by other getUpdates request; make sure that only one bot instance is running")
        self.turns(cfg, 2)
        self.assertEqual(telegram.findings(), [])
        self.turns(cfg, 1)
        (f,) = telegram.findings()
        self.assertFalse(f["target"]["webhook"])

    def test_messages_redirected_to_a_webhook(self):
        cfg = self.serve("Conflict: can't use getUpdates method while webhook is active; use deleteWebhook")
        self.turns(cfg, 1)
        (f,) = telegram.findings()
        self.assertTrue(f["target"]["webhook"])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · robustez · lo que encontraron las dos revisiones independientes de la pista (R# registro/estado,
G# guardián/sensores). Cada prueba reproduce el fallo que describe la revisión.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import logchain, response  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.state = os.environ["ARX_STATE_DIR"]
        self.log = response._incidents_path()
        logchain._queue.clear()
        logchain._qindex.clear()
        logchain._queue_dropped[0] = 0
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        config.degrade_when_unwritable(False)
        self.addCleanup(config.degrade_when_unwritable, False)
        self.addCleanup(logchain._queue.clear)
        self.addCleanup(logchain._qindex.clear)


# ── bloque 1 · R1: lo que protege nunca degrada en silencio ──────────────────
class StrictByDefault(Base):
    def test_r1_telegram_does_not_answer_a_message_whose_offset_it_could_not_save(self):
        """Revisión R1 (poc11): con el disco lleno el offset «antes de actuar» no se guardaba; la ronda siguiente
        recibía el mismo mensaje y se volvía a atender: 5 rondas, 5 veces la misma orden."""
        from arx.modules import telegram
        config.degrade_when_unwritable(True)   # el servicio
        config.save_secrets({"telegram_bot_token": "123:abc"})
        cfg = {"notify": {"telegram_chat_id": "42"}}
        telegram._save({"offset": 0})
        answered = []

        def post(url, payload, timeout=15):
            if url.endswith("/getUpdates"):
                return {"result": [{"update_id": 7, "message": {"chat": {"id": 42}, "text": "/status"}}]}
            answered.append(payload)
            return {"ok": True}
        with mock.patch.object(telegram, "handle_text", side_effect=lambda *a, **k: answered.append("orden") or "ok"):
            with FullDisk(self.state, free=0):
                for _ in range(5):
                    with self.assertRaises(OSError):
                        telegram.poll_once(cfg, post=post, timeout=0)
            self.assertEqual(answered, [])                          # nada atendido sin apuntarlo antes
            self.assertEqual(telegram.poll_once(cfg, post=post, timeout=0), 1)   # con sitio, una vez
        self.assertEqual(telegram._load()["offset"], 8)

    def test_r1_the_telegram_loop_waits_longer_each_time(self):
        from arx.modules import telegram
        sleeps = []

        class Stop(Exception):
            pass

        def sleep(s):
            sleeps.append(s)
            if len(sleeps) >= 6:
                raise Stop
        with mock.patch.object(telegram, "poll_once", side_effect=OSError(28, "lleno")), \
                mock.patch.object(telegram.time, "sleep", sleep):
            with self.assertRaises(Stop):
                telegram.loop({})
        self.assertEqual(sleeps, [15, 30, 60, 120, 240, 300])

    def test_an_unclassified_write_raises_in_the_service_too(self):
        config.degrade_when_unwritable(True)
        with FullDisk(self.state, free=0):
            with self.assertRaises(OSError):
                config.write_json(config.state_dir() / "upgrade_permit.json", {"used": True})

    def test_the_classified_soft_calls_are_the_documented_ones(self):
        """Toda llamada `soft=True` está en la tabla de las notas (las demás, estrictas). Una nueva obliga a pensarla."""
        import ast
        import glob
        src = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
        soft = set()
        for path in glob.glob(os.path.join(src, "**", "*.py"), recursive=True):
            tree = ast.parse(open(path, encoding="utf-8").read())
            for fn in ast.walk(tree):
                if not isinstance(fn, ast.FunctionDef):
                    continue
                for c in ast.walk(fn):
                    if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "write_json" \
                            and any(k.arg == "soft" for k in c.keywords):
                        soft.add(f"{os.path.relpath(path, src)}:{fn.name}")
        self.assertEqual(soft, SOFT_CALLS)


SOFT_CALLS = {
    "modules/response.py:_save_findings", "modules/response.py:flush_seen", "modules/response.py:_save_blocks",
    "modules/response.py:_strike", "modules/response.py:_net_offender", "modules/response.py:_note_action",
    "modules/response.py:remind_decisions", "modules/response.py:_never_block_ips",
    "modules/response.py:note_own_write", "modules/response.py:_save_pending",
    "modules/guard.py:_spend_budget", "modules/guard.py:persist_watch_status", "modules/guard.py:_ai_notices",
    "modules/guard.py:_ai_health_notices", "modules/guard.py:_daily_report", "modules/guard.py:run",
    "modules/guard.py:_start_learning",
    "modules/sensors.py:_tail_new", "modules/sensors.py:_writers_save", "modules/sensors.py:_win_write",
    "modules/sensors.py:_log_vanished", "modules/sensors.py:_audit_save",
    "modules/intel.py:_failed", "modules/intel.py:_ok", "modules/intel.py:check", "modules/intel.py:report",
    "modules/intel.py:_unmark",
    "modules/authsvc.py:scan", "modules/burst.py:_save", "modules/canaries.py:_save", "modules/crowdsec.py:_persist",
    "modules/exfil.py:sweep", "modules/filewatch.py:_gate_events", "modules/metrics.py:count_verdicts",
    "modules/pkgtx.py:save_deferred", "modules/pkgtx.py:note_rpm_ops", "modules/profile.py:_save",
    "modules/ransomware.py:flush_touched", "modules/rootcheck.py:_kcore_mark", "modules/selfprofile.py:_run",
    "modules/tamper.py:journald_storage", "modules/trust.py:assess", "modules/trust.py:note_concerns",
    "modules/webroots.py:scan", "modules/witness.py:_update_target", "modules/witness.py:beat_once",
    "notify.py:defer_findings", "notify.py:_record_results", "notify.py:take_deferred",
    "telemetry.py:due", "telemetry.py:send", "export/prom.py:deliver", "export/runner.py:update_state",
    "modules/baseline.py:_maturation_hwm", "modules/baseline.py:auto_start",
}


if __name__ == "__main__":
    unittest.main()

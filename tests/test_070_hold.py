"""En pruebas, 8 de diciembre (ataque real): un bot entró con una contraseña débil, dejó su programa en
/var/tmp/.update-logs y persistencia en cron. Arx lo suspendió a los 38 s; la suspensión caducó a los 60 min, Arx escaló
a «decide tú» y, sin nadie que decidiera, el bot siguió. Lo suspendido con señales claras de daño queda retenido."""
import os

os.environ["ARX_LANG"] = "es"

import shutil
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arx.i18n import tr  # noqa: E402
from arx.modules import execwatch, response  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


@_fakeproc.isolated
class Hold(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        for t in (mock.patch.object(response, "record", lambda e: self.records.append(e)),
                  mock.patch.object(response, "_is_linux_root", lambda: True),
                  mock.patch.object(response, "_apply_revert", lambda r: "SIGCONT")):
            t.start()
            self.addCleanup(t.stop)
        self.now = response._now()

    def bot(self, harm=None):
        return {"kind": "executables", "sev": "high", "fp_key": "executables|/var/tmp/.update-logs/Update",
                "detail": "nuevo en executables: /var/tmp/.update-logs/Update · sandbox: sospechoso",
                "harm": harm if harm is not None else [tr("runs from a temporary directory"), tr("hidden path"),
                                                        tr("static analysis flagged it")],
                "target": {"exe": "/var/tmp/.update-logs/Update"}}

    def suspend(self, finding):
        revert = {"tool": "sigstop", "exe": finding["target"]["exe"], "pids": [44232], "births": {"44232": 777}}
        response.register_block(finding, revert, now=self.now)
        return revert

    def expire(self, alive=True, stopped=True):
        later = self.now + timedelta(minutes=61)
        with mock.patch.object(execwatch, "_stat", lambda pid: (1, 777) if alive else None), \
                mock.patch.object(response, "_proc_state", lambda pid: "T" if stopped else "S"):
            return response.expire_blocks(now=later)

    def test_the_decoy_bot_stays_suspended_and_a_decision_is_pending(self):
        self.suspend(self.bot())
        self.assertEqual(self.expire(), [])                              # no se reanuda
        b = response._load_blocks()[0]
        self.assertIsNone(b["expires_at"])
        self.assertTrue(b["held_at"])
        self.assertEqual(response._until(b), tr("until you decide"))
        pend = response._load_pending()
        self.assertEqual([p["kind"] for p in pend], ["processes"])          # «terminarlo» con arx authorize
        self.assertEqual(pend[0]["target"]["exe"], "/var/tmp/.update-logs/Update")
        self.assertTrue(any(r.get("kind") == "block_held" for r in self.records))
        self.assertEqual(self.expire(), [])                              # y no vuelve a caducar
        self.assertTrue(any(u["id"] for u in response.undoable()))        # arx undo lo suelta

    def test_without_strong_signals_it_expires_as_always(self):
        self.suspend(self.bot(harm=[tr("runs from a temporary directory")]))
        self.assertEqual(len(self.expire()), 1)
        self.assertEqual(response._load_blocks(), [])

    def test_a_process_that_is_gone_or_was_resumed_is_not_held(self):
        self.suspend(self.bot())
        self.assertEqual(len(self.expire(alive=False)), 1)
        self.suspend(self.bot())
        self.assertEqual(len(self.expire(stopped=False)), 1)             # alguien lo reanudó: no se finge

    def test_which_kinds_are_held(self):
        rev = {"tool": "sigstop"}
        for kind, sev in (("fileless_exec", "crit"), ("cryptominer", "crit"), ("ptrace_attach", "high"),
                          ("reverse_shell", "crit")):
            self.assertTrue(response._hold_worthy({"kind": kind, "sev": sev, "target": {}}, rev), kind)
        self.assertFalse(response._hold_worthy({"kind": "cryptominer", "sev": "med", "target": {"heuristic": True}},
                                               rev))
        self.assertFalse(response._hold_worthy({"kind": "port_scan", "sev": "high"}, {"tool": "nft"}))
        self.assertFalse(response._hold_worthy({"kind": "fileless_exec", "sev": "crit"}, {"tool": "ctr_freeze"}))


if __name__ == "__main__":
    unittest.main()


@_fakeproc.isolated
class Rehold(Hold):
    """Lo que ya se escapó (con una versión anterior, o antes de esta regla) y sigue ahí con señales claras se vuelve a
    suspender y queda retenido; si lo soltaste tú (arx undo), no."""

    def known_escaped(self, finding):
        fp = response.fingerprint(finding)
        response._save_findings({fp: {"first_seen": "x", "seen": 3, "kind": finding["kind"], "blocked_before": True,
                                      "status": "reappeared"}})
        return fp

    def run_handle(self, finding):
        def tier1(f, cfg=None):
            revert = {"tool": "sigstop", "exe": f["target"]["exe"], "pids": [44232], "births": {"44232": 777}}
            response.register_block(f, revert, now=self.now)
            return "proceso suspendido (1 pid)", revert
        with mock.patch.object(response, "_execute_tier1", tier1), \
                mock.patch.object(response, "_reverted_by_you", lambda f: None), \
                mock.patch.object(response, "_learned_exception", lambda f: None), \
                mock.patch.object(response, "breaker_tripped", lambda *a, **k: False):
            return response.handle(finding, enforce=True, now=self.now)

    def test_the_escaped_bot_is_suspended_again_and_held(self):
        f = self.bot()
        self.known_escaped(f)
        out = self.run_handle(f)
        self.assertEqual(out["revert"]["tool"], "sigstop")
        self.assertTrue(out.get("pending_id"))
        b = response._load_blocks()[0]
        self.assertIsNone(b["expires_at"])                      # retenido desde ya
        self.assertIn(out["pending_id"], [p["id"] for p in response._load_pending()])

    def test_without_clear_harm_it_is_still_only_escalated(self):
        f = self.bot(harm=[tr("runs from a temporary directory")])
        self.known_escaped(f)
        out = self.run_handle(f)
        self.assertNotIn("revert", out)
        self.assertEqual(out["tier"], 2)

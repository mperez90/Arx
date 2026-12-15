"""0.1.2 · refactors (05-B, P2): la herramienta de una reversión que no es un nombre (texto) cuenta como desconocida.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402

ODD_TOOLS = (["nft_ip"], {"nft_ip": 1}, ("ufw",), 7, None, b"nft_ip", 1.5)


class Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))


class OddToolIsUnknown(Isolated):
    def test_tool_of(self):
        self.assertEqual(response._tool_of({"tool": "nft_ip"}), "nft_ip")
        for tool in ODD_TOOLS:
            with self.subTest(tool=tool):
                self.assertIsNone(response._tool_of({"tool": tool}))
        for rv in (None, [], "nft_ip", 3):
            self.assertIsNone(response._tool_of(rv))

    def test_every_lookup_by_tool_answers_as_for_an_unknown_name(self):
        unknown = {"tool": "no_such_tool", "ip": "203.0.113.7"}
        for tool in ODD_TOOLS:
            rv = {"tool": tool, "ip": "203.0.113.7", "port": 22, "proto": "tcp"}
            with self.subTest(tool=tool):
                self.assertIsNone(response._revert_argv(rv))
                self.assertIsNone(response._apply_revert(rv))
                self.assertFalse(response._self_expiring(rv))
                self.assertEqual(response._intent_dirs(rv), response._intent_dirs(unknown))
                with self.assertRaises(ValueError):
                    response._element_of(rv)
                self.assertEqual(response._intent_applied({"revert": rv}),
                                 (response._intent_applied({"revert": unknown})[0], rv))
                rec = response._block_record({"kind": "port_scan", "detail": "x"}, rv, None,
                                             datetime.now(timezone.utc), None, None)
                self.assertNotIn("native_until", rec)


class ExpiryGoesOn(Isolated):
    """Un bloqueo vencido con una herramienta que no es texto no impide deshacer los que vienen detrás."""

    def test_the_blocks_after_it_are_undone_and_recorded(self):
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        blocks = [
            {"fp": "a" * 16, "detail": "odd", "revert": {"tool": ["nft_ip"], "ip": "203.0.113.7"},
             "applied_at": past, "expires_at": past},
            {"fp": "b" * 16, "detail": "port", "revert": {"tool": "ufw", "port": 2222, "proto": "tcp"},
             "applied_at": past, "expires_at": past},
        ]
        config.write_json(response._blocks_path(), blocks)
        calls, records = [], []

        class Done:
            returncode, stdout, stderr = 0, "", ""

        def fake_run(argv, **kw):
            calls.append(list(argv))
            return Done()

        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response.subprocess, "run", fake_run), \
                mock.patch.object(response, "record", lambda e: records.append(e)):
            expired = response.expire_blocks()
        self.assertEqual([b["fp"] for b in expired], ["a" * 16, "b" * 16])
        self.assertEqual(response._load_blocks(), [])
        self.assertIn(["ufw", "delete", "deny", "2222/tcp"], calls)
        done = [r for r in records if r.get("kind") == "block_expired"]
        self.assertEqual([r.get("detail") for r in done], ["odd", "port"])
        self.assertIsNone(done[0]["reverted"])                 # nada que deshacer: no se sabe qué era
        self.assertEqual(done[1]["reverted"], "ufw delete deny 2222/tcp")


if __name__ == "__main__":
    unittest.main()

"""B103 (0.1.0, señuelo): `arx log` a secas rompía con AttributeError porque, sin el subcomando `verify`, argparse no
define --anchor ni --file. `arx log` debe comportarse como `arx log verify`."""
import argparse
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import witness_cli  # noqa: E402


class LogWithoutSubcommandTests(unittest.TestCase):
    def _run(self, args: argparse.Namespace) -> tuple[int, dict]:
        seen: dict = {}

        def fake_verify(path, anchor_key=None, local=True, history=False):
            seen.update(path=Path(path), anchor_key=anchor_key, local=local, history=history)
            return {"ok": True, "lines": 0, "epochs": 0, "anchored": False}

        with patch("arx.modules.logchain.verify", side_effect=fake_verify), \
                patch("arx.modules.response._incidents_path", return_value=Path("/nonexistent/incidents.jsonl")), \
                patch.object(witness_cli, "_print_verify", return_value=0) as pv:
            rc = witness_cli.run_log(args)
        seen["printed"] = pv.called
        return rc, seen

    def test_bare_log_is_verify(self):
        # Como lo deja argparse para `arx log`: ni log_cmd, ni anchor, ni file.
        rc, seen = self._run(argparse.Namespace())
        self.assertEqual(rc, 0)
        self.assertTrue(seen["printed"])
        self.assertEqual(seen["path"], Path("/nonexistent/incidents.jsonl"))
        self.assertIsNone(seen["anchor_key"])
        self.assertTrue(seen["local"])
        self.assertTrue(seen["history"])        # 0.1.2 (04-M9): con los ficheros apartados por la rotación

    def test_verify_with_file_is_not_local(self):
        rc, seen = self._run(argparse.Namespace(log_cmd="verify", anchor=None, file="/tmp/copia.jsonl"))
        self.assertEqual(rc, 0)
        self.assertEqual(seen["path"], Path("/tmp/copia.jsonl"))
        self.assertFalse(seen["local"])
        self.assertFalse(seen["history"])       # una copia suelta: solo ese fichero

    def test_bad_anchor_is_refused(self):
        with patch("arx.modules.logchain.parse_anchor", return_value=None), \
                patch("arx.modules.logchain.verify") as v:
            rc = witness_cli.run_log(argparse.Namespace(log_cmd="verify", anchor="basura", file=None))
        self.assertEqual(rc, 1)
        v.assert_not_called()


if __name__ == "__main__":
    unittest.main()

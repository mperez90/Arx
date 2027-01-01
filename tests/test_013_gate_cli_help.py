"""`arx gate`: la ayuda no enseña marcas internas y `observe` con el gate apagado dice cómo encenderlo."""
from __future__ import annotations

import argparse
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import cli  # noqa: E402
from arx.modules import gate, gate_cli  # noqa: E402


class TheHelp(unittest.TestCase):
    def test_no_command_shows_the_mark_argparse_writes_for_a_hidden_one(self):
        def walk(parser, name):
            self.assertNotIn("==SUPPRESS==", parser.format_help(), name)
            for a in parser._actions:
                if isinstance(a, argparse._SubParsersAction):
                    for sub, p in a.choices.items():
                        walk(p, f"{name} {sub}")
        walk(cli.build_parser(), "arx")


class ObserveWithTheGateOff(unittest.TestCase):
    def test_it_says_how_to_turn_it_on(self):
        out = io.StringIO()
        with mock.patch.object(gate, "settings", return_value={"mode": "off"}), \
                mock.patch.object(gate_cli.config, "load_config", return_value={}), \
                mock.patch.object(gate_cli, "_word", side_effect=AssertionError("no pide nada")), \
                contextlib.redirect_stdout(out):
            rc = gate_cli.run(argparse.Namespace(gate_cmd="observe"))
        self.assertEqual(rc, 1)
        self.assertIn("arx gate on", out.getvalue())


if __name__ == "__main__":
    unittest.main()

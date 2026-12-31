"""Every Arx command that the documentation, the messages and the comments name exists, with its options."""
from __future__ import annotations

import argparse
import glob
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import cli  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
NAMED = re.compile(r"(`|sudo )arx ((?:[a-z][a-z-]*|--[a-z][a-z-]*)(?: +(?:[a-z][a-z-]*|--[a-z][a-z-]*|[A-Z][A-Z_]*))*)")
# Handled before the parser is built: the package's own scripts run it.
OUTSIDE = {"migrate-state"}


def _orders(parser: argparse.ArgumentParser) -> dict:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


def _options(parser: argparse.ArgumentParser) -> set[str]:
    return {o for a in parser._actions for o in a.option_strings}


def wrong(text: str, parser: argparse.ArgumentParser) -> list[str]:
    """The commands in `text` that the parser does not know."""
    out = []
    for found in NAMED.finditer(text):
        at, path, known, naming = parser, [], _options(parser), True
        for word in found.group(2).split():
            if word.startswith("--"):
                if word not in known:
                    out.append(" ".join(["arx", *path, word]))
                    break
                continue
            orders = _orders(at) if naming else {}
            if word in orders:
                at = orders[word]
                path.append(word)
                known |= _options(at)
                continue
            # Outside backquotes a sentence may go on after the first word («sudo arx users on that server»).
            if orders and word.islower() and word not in OUTSIDE and (not path or found.group(1) == "`"):
                out.append(" ".join(["arx", *path, word]))
                break
            naming = False
    return out


class NamedCommands(unittest.TestCase):
    def test_every_command_named_exists(self):
        files = [os.path.join(ROOT, n) for n in ("README.md", "SECURITY.md")]
        files += [f for f in glob.glob(os.path.join(ROOT, "docs", "*.md"))
                  if not os.path.basename(f).startswith("release-")]
        files += glob.glob(os.path.join(ROOT, "src", "arx", "**", "*.py"), recursive=True)
        files += glob.glob(os.path.join(ROOT, "src", "arx", "console", "static", "*"))
        files += [f for f in glob.glob(os.path.join(ROOT, "packaging", "*")) if os.path.isfile(f)]
        parser, bad = cli.build_parser(), []
        for path in files:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read()
            if path.endswith(".md"):   # a command may be cut by the end of a line
                text = re.sub(r"\s+", " ", text)
            bad += [f"{os.path.relpath(path, ROOT)}: {w}" for w in wrong(text, parser)]
        self.assertEqual(sorted(set(bad)), [])

    def test_what_it_tells_apart(self):
        parser = cli.build_parser()
        self.assertEqual(wrong("run `arx ai key test` or sudo arx log", parser), [])
        self.assertEqual(wrong("sudo arx users on that server", parser), [])
        self.assertEqual(wrong("run `arx ai test`", parser), ["arx ai test"])
        self.assertEqual(wrong("they are in  sudo arx history)", parser), ["arx history"])
        self.assertEqual(wrong("`arx status --no-such-option`", parser), ["arx status --no-such-option"])


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · lo que decide el código no depende del idioma: una decisión por el principio de un mensaje pasa por
i18n.starts (inglés y español a la vez), cada plantilla que empieza así se traduce empezando igual (y ninguna otra), y
la guardiana falla si aparece una comparación con un texto traducido.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.i18n import tr  # noqa: E402
from arx.locale_es import ES  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")


def _trees():
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            yield os.path.relpath(path, SRC), ast.parse(f.read())


def _is_tr(node) -> bool:
    return isinstance(node, ast.Call) and getattr(node.func, "id", "") == "tr"


def _head(template: str) -> str:
    return template.split("{", 1)[0]


class WhatDecidesDoesNotDependOnTheLanguage(unittest.TestCase):
    def setUp(self):
        self.addCleanup(i18n.set_lang, None)

    def test_no_decision_compares_against_a_translated_text(self):
        bad = []
        for rel, tree in _trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("startswith", "endswith") \
                        and node.args and (_is_tr(node.args[0]) or (isinstance(node.args[0], ast.Tuple)
                                                                    and any(map(_is_tr, node.args[0].elts)))):
                    bad.append(f"{rel}:{node.lineno}")
                if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops) \
                        and any(map(_is_tr, [node.left, *node.comparators])):
                    bad.append(f"{rel}:{node.lineno}")
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("split", "partition") \
                        and _is_tr(node.func.value):
                    bad.append(f"{rel}:{node.lineno}")
        self.assertEqual(bad, [], "decide con i18n.starts o con un campo que no se traduzca")

    def _starts_templates(self) -> dict:
        out: dict = {}
        for rel, tree in _trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) == "starts" \
                        and len(node.args) == 2:
                    self.assertIsInstance(node.args[1], ast.Constant, f"{rel}:{node.lineno}")
                    out.setdefault(node.args[1].value, []).append(f"{rel}:{node.lineno}")
        return out

    def test_every_prefix_means_the_same_in_both_languages(self):
        found = self._starts_templates()
        self.assertGreaterEqual(set(found), {"could not", "restored"})
        for template in found:
            en, es = _head(template), _head(ES.get(template, ""))
            self.assertTrue(en and es, template)
            wrong = [k for k, v in ES.items() if k.startswith(en) != v.startswith(es)]
            self.assertEqual(wrong, [], template)

    def test_the_decisions_give_the_same_in_english_and_in_spanish(self):
        from arx.modules import response
        cases = [(response.revert_failed, "could not lock the account ({v})", {"v": "x"}, True),
                 (response.revert_failed, "could not be written: not restored", {}, True),
                 (response.revert_failed, "no copy could be kept", {}, False),
                 (response.revert_failed, "account '{user}' unlocked by human decision", {"user": "ana"}, False),
                 (response.restore_done, "restored to {dest}", {"dest": "/etc/x"}, True),
                 (response.restore_done, "{dest} already exists: not overwritten. Move it first if you want this one "
                                         "back", {"dest": "/etc/x"}, False)]
        for fn, template, values, want in cases:
            for written in ("en", "es"):
                i18n.set_lang(written)
                text = tr(template, **values)
                for read in ("en", "es"):
                    i18n.set_lang(read)
                    self.assertIs(fn(text), want, (template, written, read))


if __name__ == "__main__":
    unittest.main()

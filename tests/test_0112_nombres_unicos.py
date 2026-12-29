"""Guardiana: ningún módulo de Arx define dos veces el mismo nombre de primer nivel (una función o clase; la segunda
taparía a la primera para todo el módulo)."""
import ast
import collections
import os
import pathlib
import unittest

os.environ["ARX_LANG"] = "es"

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "arx"


class OneNameOneThing(unittest.TestCase):
    def test_no_module_defines_a_top_level_name_twice(self):
        bad = []
        for path in sorted(SRC.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = collections.Counter(n.name for n in tree.body
                                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
            bad += [f"{path.relative_to(SRC)}: {name}" for name, n in names.items() if n > 1]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()

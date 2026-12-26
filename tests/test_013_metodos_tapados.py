"""Ningún objeto de Arx guarda un dato con el nombre de un método de su clase: desde entonces, llamar al método es llamar al dato.
Corre con:  python3 scripts/run_tests.py
"""
import ast
import os
import unittest
from pathlib import Path

os.environ["ARX_LANG"] = "es"

SRC = Path(__file__).resolve().parent.parent / "src" / "arx"


def _own_dict(n) -> bool:
    return isinstance(n, ast.Attribute) and n.attr == "__dict__" and isinstance(n.value, ast.Name) and n.value.id == "self"


def _kept(n) -> str | None:
    """El nombre con que ese nodo guarda algo en `self`: por asignación, por su __dict__ o con setattr."""
    if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store) and isinstance(n.value, ast.Name) and n.value.id == "self":
        return n.attr
    name = None
    if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and _own_dict(n.value):
        name = n.slice
    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "setdefault" and _own_dict(n.func.value):
        name = n.args[0]
    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "setattr" and len(n.args) == 3 and \
            isinstance(n.args[0], ast.Name) and n.args[0].id == "self":
        name = n.args[1]
    return name.value if isinstance(name, ast.Constant) and isinstance(name.value, str) else None


def hidden(sources: dict[str, str]) -> list[tuple[str, str, str]]:
    """[(fichero, clase, nombre)]: los métodos (también los heredados de otra clase de `sources`) tapados por un dato."""
    classes = [(rel, c) for rel, text in sources.items() for c in ast.walk(ast.parse(text)) if isinstance(c, ast.ClassDef)]
    methods, bases = {}, {}
    for _rel, c in classes:
        methods.setdefault(c.name, set()).update(f.name for f in c.body if isinstance(f, ast.FunctionDef) and not any(
            "property" in ast.unparse(d) or ast.unparse(d).endswith(".setter") for d in f.decorator_list))
        bases.setdefault(c.name, set()).update(ast.unparse(b).split(".")[-1] for b in c.bases)
    out = set()
    for rel, c in classes:
        names, todo, seen = set(), [c.name], set()
        while todo:
            if (one := todo.pop()) not in seen:
                seen.add(one)
                names |= methods.get(one, set())
                todo += bases.get(one, ())
        out |= {(rel, c.name, k) for n in ast.walk(c) if (k := _kept(n)) in names}
    return sorted(out)


class Methods(unittest.TestCase):
    def test_none_is_hidden_by_what_the_object_keeps(self):
        got = hidden({str(p.relative_to(SRC)): p.read_text(encoding="utf-8") for p in sorted(SRC.rglob("*.py"))})
        self.assertEqual(got, [], "un dato con el nombre de un método: ponle otro")

    def test_each_way_of_keeping_it_counts(self):
        for how in ("self.x = 1", "self.a, self.x = 1, 2", "self.__dict__['x'] = 1", "self.__dict__.setdefault('x', 1)",
                    "setattr(self, 'x', 1)"):
            text = f"class A:\n    def x(self): pass\nclass B(A):\n    def y(self):\n        {how}\n"
            self.assertEqual(hidden({"m.py": text}), [("m.py", "B", "x")], how)
        for fine in ("self.z = 1", "self.x()", "self.__dict__.get('x')", "other.x = 1"):
            self.assertEqual(hidden({"m.py": f"class A:\n    def x(self): pass\n    def y(self):\n        {fine}\n"}), [], fine)


if __name__ == "__main__":
    unittest.main()

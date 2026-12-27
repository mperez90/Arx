"""Ningún objeto de Arx guarda un dato con el nombre de un método de su clase, ni un módulo con el de una función suya: desde
entonces, llamar al método o a la función es llamar al dato.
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


def twice(text: str) -> list[str]:
    """Los nombres de una función o una clase de un módulo que otra línea de su primer nivel vuelve a poner."""
    out, kept = set(), {}
    for n in ast.parse(text).body:
        code = isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        names = [n.name] if code else [x.id for t in getattr(n, "targets", None) or [getattr(n, "target", None)] if t is not None
                                       for x in ast.walk(t) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)]
        out |= {k for k in names if k in kept and (code or kept[k])}
        kept.update(dict.fromkeys(names, code))
    return sorted(out)


class Functions(unittest.TestCase):
    def test_none_is_hidden_by_what_the_module_keeps(self):
        got = {str(p.relative_to(SRC)): names for p in sorted(SRC.rglob("*.py")) if (names := twice(p.read_text(encoding="utf-8")))}
        self.assertEqual(got, {}, "un nombre puesto dos veces en el módulo: ponle otro")

    def test_each_way_of_keeping_it_counts(self):
        for how in ("x = 1", "x: list = [None]", "a, x = 1, 2", "def x(): pass", "class x: pass"):
            self.assertEqual(twice(f"def x(): pass\n{how}\n"), ["x"], how)
        self.assertEqual(twice("x = 1\ndef x(): pass\n"), ["x"])
        for fine in ("y = 1\ny = 2", "y = x", "def y():\n    x = 1", "o.x = 1", "z[x] = 1"):
            self.assertEqual(twice(f"def x(): pass\n{fine}\n"), [], fine)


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

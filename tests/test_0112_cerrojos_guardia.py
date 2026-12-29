"""0.1.2 · guardiana: todo `config.write_json(X)` precedido, en la misma función, de una lectura de X va bajo el cerrojo
de X (`with config.locked(…)` o `@statelock.serialized(…)`), y con el mismo nombre en todos los sitios que escriben ese
fichero: el de su entrada en `statefile.REGISTRY.values()` (`lock=`) si la tiene. Las excepciones, en la lista de abajo, cada
una con su porqué (un solo escritor).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import functools  # noqa: E402
import glob  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import statefile  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
# «módulo:función»: por qué basta un solo escritor
SINGLE_WRITER: dict = {
    # la marca entera de este arranque, con el mismo valor la escriba quien la escriba: de lo leído no se guarda nada
    "modules.service:_say_log_unread": "la marca se escribe entera y no depende de lo leído",
}


def _is(node, attr) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == attr \
        and isinstance(node.func.value, ast.Name) and node.func.value.id in ("config", "_config")


def _lock_of(call) -> str | None:
    """El nombre del cerrojo de un `with`/decorador, o None si no es uno."""
    if not isinstance(call, ast.Call):
        return None
    f = call.func
    name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
    if name in ("locked", "serialized", "write_lock_or"):
        if call.args and isinstance(call.args[0], ast.Constant):
            return str(call.args[0].value)
        if call.args and isinstance(call.args[0], ast.Name):
            return call.args[0].id            # una constante del módulo (STATE_LOCK, LOCK)
        return "state"
    if name in ("_locked", "_update_state"):
        return name
    return None


def _helpers(tree) -> dict:
    """{función sin argumentos: el nombre de fichero que devuelve}"""
    out = {}
    for fn in tree.body:
        if isinstance(fn, ast.FunctionDef) and not fn.args.args:
            names = [n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                     and n.value.endswith((".json", ".jsonl"))]
            if len(names) == 1:
                out[fn.name] = names[0]
    return out


def _consts(tree) -> dict:
    out = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = n.value.value
    return out


def _file_of(expr, helpers, consts, assigns, all_helpers) -> str | None:
    for n in ast.walk(expr):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.endswith((".json", ".jsonl")):
            return n.value
        if isinstance(n, ast.Name) and n.id in consts and consts[n.id].endswith((".json", ".jsonl")):
            return consts[n.id]
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name) and f.id in helpers:
                return helpers[f.id]
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and \
                    f.attr in all_helpers.get(f.value.id, {}):
                return all_helpers[f.value.id][f.attr]
        if isinstance(n, ast.Name) and n.id in assigns:
            return _file_of(assigns[n.id], helpers, consts, {}, all_helpers)
    return None


@functools.lru_cache(maxsize=1)
def sites():
    """[(módulo, función, fichero o None, expresión, cerrojos que la cubren)] de cada lectura-y-escritura."""
    trees = {}
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            trees[os.path.relpath(path, SRC)[:-3].replace(os.sep, ".")] = ast.parse(f.read())
    all_helpers = {m.rsplit(".", 1)[-1]: _helpers(t) for m, t in trees.items()}
    out = []
    for mod, tree in trees.items():
        helpers, consts = _helpers(tree), _consts(tree)
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef):
                continue
            outer = [x for x in (_lock_of(d) for d in fn.decorator_list) if x]
            if fn.name == "_update_state":
                outer.append("STATE_LOCK")
            reads, writes, assigns = {}, [], {}

            def visit(n, locks):
                for ch in ast.iter_child_nodes(n):
                    if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                        continue
                    here = locks
                    if isinstance(ch, ast.With):
                        here = locks + [x for x in (_lock_of(i.context_expr) for i in ch.items) if x]
                    if isinstance(ch, ast.Assign) and len(ch.targets) == 1 and isinstance(ch.targets[0], ast.Name):
                        assigns[ch.targets[0].id] = ch.value
                    if _is(ch, "read_json") and ch.args:
                        reads.setdefault(ast.unparse(ch.args[0]), ch.lineno)
                    if _is(ch, "write_json") and ch.args:
                        writes.append((ch.args[0], ch.lineno, here))
                    visit(ch, here)
            visit(fn, list(outer))
            for expr, line, locks in writes:
                key = ast.unparse(expr)
                if key in reads and reads[key] < line:
                    out.append((mod, fn.name, _file_of(expr, helpers, consts, assigns, all_helpers), key, locks))
    return out


class EveryReadModifyWriteIsUnderItsLock(unittest.TestCase):
    def test_none_without_a_lock_outside_the_reviewed_list(self):
        bare = sorted({f"{m}:{fn}" for m, fn, _f, _k, locks in sites() if not locks} - set(SINGLE_WRITER))
        self.assertEqual(bare, [], "ponlo bajo el cerrojo de su fichero, o razona aquí por qué tiene un solo escritor")

    def test_the_reviewed_list_has_no_leftovers(self):
        seen = {f"{m}:{fn}" for m, fn, _f, _k, _l in sites()}
        self.assertEqual(sorted(set(SINGLE_WRITER) - seen), [])

    def test_one_file_one_lock_name_everywhere(self):
        by_file: dict = {}
        for m, fn, f, _k, locks in sites():
            if f and locks:
                by_file.setdefault(f, set()).add(locks[-1] if locks[-1] not in ("_locked",) else f"{m}._locked")
        mixed = {f: sorted(n) for f, n in by_file.items() if len(n) > 1}
        self.assertEqual(mixed, {})

    def test_the_registry_names_the_lock_of_each_file_written_under_one(self):
        reg = {e.name: e for e in statefile.REGISTRY.values()}
        wrong = []
        for m, fn, f, _k, locks in sites():
            e = reg.get(f)
            if e is None or not locks or locks[-1] in ("_locked", "STATE_LOCK", "LOCK"):
                continue
            if getattr(e, "lock", None) != locks[-1]:
                wrong.append((f, f"{m}:{fn}", locks[-1], getattr(e, "lock", None)))
        self.assertEqual(wrong, [])

    def test_files_with_more_than_one_writer_module_have_their_lock_in_the_registry(self):
        missing = [e.name for e in statefile.REGISTRY.values() if e.also and e.shape == "json" and not e.locked
                   and not getattr(e, "lock", None) and not e.family]
        self.assertEqual(missing, [])


class WhatReportsAWriteLooksAtItsResult(unittest.TestCase):
    def test_no_call_to_update_the_gate_state_throws_away_its_answer(self):
        """`gate._update_state` contesta False si no consiguió el cerrojo: quien lo llama lo mira (no dice ✓, lo
        reintenta o lo dice)."""
        bare = []
        for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and \
                        getattr(n.value.func, "attr", getattr(n.value.func, "id", "")) == "_update_state":
                    bare.append(f"{os.path.relpath(path, SRC)}:{n.lineno}")
        self.assertEqual(bare, [])


if __name__ == "__main__":
    unittest.main()

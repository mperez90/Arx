"""Arx 0.1.3: what decides (config.SEALED_NAMES) is only read and changed through config (read_json, write_json,
remove_state), which checks it against the gate's manifest. A guardian over the code's AST: no module opens, reads,
deletes or moves one of those files by another way.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

HERE = os.path.dirname(__file__)
SRC = os.path.join(HERE, "..", "src")
sys.path.insert(0, SRC)

from arx import config  # noqa: E402

EXEMPT = {"arx/statefile.py", "arx/config.py", "arx/stateseal.py", "arx/locale_es.py"}
DENY_FUNCS = {"open", "textread", "fdopen"}
DENY_OS = {"open", "unlink", "remove", "replace", "rename", "link", "symlink", "truncate"}
DENY_SHUTIL = {"copy", "copy2", "copyfile", "move", "rmtree"}
DENY_METHODS = {"read_bytes", "read_text", "write_bytes", "write_text", "unlink", "open", "rename", "replace", "touch",
                "symlink_to", "hardlink_to"}


def _own_nodes(f):
    """Los nodos de `f` sin entrar en las funciones (ni clases) de dentro: cada una con sus variables."""
    out, stack = [], list(ast.iter_child_nodes(f))
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        out.append(n)
        stack.extend(ast.iter_child_nodes(n))
    return out


def scan(sources: dict, sealed=None) -> list[str]:
    """Las llamadas que abren, leen, quitan o mueven un fichero que decide sin pasar por config. Un fichero que decide
    es su nombre, una constante del módulo que lo vale, una función que devuelve su ruta o una variable con ella."""
    sealed = set(config.SEALED_NAMES if sealed is None else sealed)
    trees = {rel: ast.parse(src) for rel, src in sources.items() if rel not in EXEMPT}
    byname = {rel[:-3].replace("/", ".").removesuffix(".__init__"): rel for rel in trees}
    aliases = {}
    for rel, t in trees.items():
        out = {}
        for n in ast.walk(t):
            if isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
                for a in n.names:
                    if f"{n.module}.{a.name}" in byname:
                        out[a.asname or a.name] = byname[f"{n.module}.{a.name}"]
            elif isinstance(n, ast.Import):
                for a in n.names:
                    if a.name in byname:
                        out[a.asname or a.name.split(".")[-1]] = byname[a.name]
        aliases[rel] = out
    memo: dict = {}

    def atoms(node, rel):
        """Lo que podría llevar a un fichero que decide en una expresión: un nombre literal, un nombre suelto, un
        módulo.nombre (calculado una vez)."""
        got = memo.get(id(node))
        if got is None:
            lit, names, attrs = False, set(), set()
            for x in ast.walk(node):
                if isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value in sealed:
                    lit = True
                elif isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load):
                    names.add(x.id)
                elif isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id in aliases[rel]:
                    attrs.add((aliases[rel][x.value.id], x.attr))
            got = memo[id(node)] = (lit, names, attrs)
        return got
    refs: set = set()

    def has_ref(node, rel, local) -> bool:
        lit, names, attrs = atoms(node, rel)
        return lit or bool(names & local) or any((rel, n) in refs for n in names) or bool(attrs & refs)

    own = {}
    for rel, t in trees.items():
        for f in [t, *(n for n in ast.walk(t) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))]:
            own[(rel, id(f))] = (f, _own_nodes(f))

    def locals_of(key, rel) -> set:
        local: set = set()
        for x in own[key][1]:
            if isinstance(x, ast.Assign) and has_ref(x.value, rel, local):
                local |= {tg.id for tg in x.targets if isinstance(tg, ast.Name)}
        return local
    changed = True
    while changed:
        changed = False
        for (rel, fid), (f, nodes) in own.items():
            if isinstance(f, ast.Module):
                for n in f.body:
                    if isinstance(n, ast.Assign) and has_ref(n.value, rel, set()):
                        for tg in n.targets:
                            if isinstance(tg, ast.Name) and (rel, tg.id) not in refs:
                                refs.add((rel, tg.id))
                                changed = True
                continue
            if (rel, f.name) in refs:
                continue
            local = locals_of((rel, fid), rel)
            if any(isinstance(x, ast.Return) and x.value is not None and has_ref(x.value, rel, local)
                   and not (isinstance(x.value, ast.Call) and getattr(x.value.func, "attr", None) == "read_json")
                   for x in nodes):
                refs.add((rel, f.name))
                changed = True
    bad = []
    for (rel, fid), (f, nodes) in own.items():
        local = locals_of((rel, fid), rel)
        for x in nodes:
            if not isinstance(x, ast.Call):
                continue
            fn, target = x.func, None
            if isinstance(fn, ast.Name) and fn.id in DENY_FUNCS:
                target = x.args[:1]
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "os":
                target = x.args[:2] if fn.attr in DENY_OS else None
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "shutil":
                target = x.args[:2] if fn.attr in DENY_SHUTIL else None
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "json":
                target = x.args[:1] if fn.attr == "load" else None
            elif isinstance(fn, ast.Attribute) and fn.attr in DENY_METHODS:
                target = [fn.value]
            if target and any(has_ref(a, rel, local) for a in target):
                bad.append((rel, x.lineno))
    return [f"{rel}:{n}" for rel, n in sorted(set(bad))]


def _sources() -> dict:
    out = {}
    for dp, _, fs in os.walk(os.path.join(SRC, "arx")):
        for f in fs:
            if f.endswith(".py"):
                p = os.path.join(dp, f)
                with open(p, encoding="utf-8", newline="\n") as fh:
                    out[os.path.relpath(p, SRC).replace(os.sep, "/")] = fh.read()
    return out


class NothingReadsThemAnotherWay(unittest.TestCase):
    def test_the_code(self):
        self.assertEqual(scan(_sources()), [])

    def test_the_guardian_sees_each_way(self):
        mod = {"arx/modules/m.py": '''
from arx import config
NAME = "baseline.json"
def _p():
    return config.state_dir() / NAME
def a():
    return open(_p(), "rb").read()
def b():
    p = config.state_dir() / "notify_mute.json"
    return p.read_bytes()
def c():
    import os
    os.unlink(config.state_dir() / "egress.json")
def d():
    import json
    return json.load(open(_p()))
def ok():
    return config.read_json(_p(), {}), config.write_json(_p(), {}), config.remove_state(_p())
''', "arx/modules/n.py": '''
from arx.modules import m
def e():
    return m._p().read_text()
'''}
        self.assertEqual(scan(mod), ["arx/modules/m.py:7", "arx/modules/m.py:10", "arx/modules/m.py:13",
                                     "arx/modules/m.py:16", "arx/modules/n.py:4"])


if __name__ == "__main__":
    unittest.main()

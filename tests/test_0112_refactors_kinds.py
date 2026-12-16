"""0.1.2 · refactors (05-B, R3): un solo catálogo de tipos (`kind`) del que response deriva sus tablas, y que obliga a
catalogar todo tipo nuevo y a que las tablas por tipo de otros módulos nombren tipos que existen.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from types import MappingProxyType  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import kinds  # noqa: E402
from arx.modules import response  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
RECORDERS = ("record", "_record", "_note", "_queue")


def _trees():
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            yield os.path.relpath(path, SRC), ast.parse(f.read())


def _response_tree() -> ast.Module:
    """Todos los ficheros del paquete response en un solo árbol (05-B R4)."""
    body = []
    for path in sorted(glob.glob(os.path.join(SRC, "modules", "response", "*.py"))):
        with open(path, encoding="utf-8") as f:
            body += ast.parse(f.read()).body
    assert body
    return ast.Module(body=body, type_ignores=[])


class Catalog(unittest.TestCase):
    def test_it_cannot_be_changed_at_run_time(self):
        self.assertIsInstance(kinds.FINDING_KINDS, MappingProxyType)
        self.assertIsInstance(kinds.EVENT_KINDS, frozenset)

    def test_response_tables_are_derived_from_it(self):
        plans = {k: s.plan for k, s in kinds.FINDING_KINDS.items() if s.plan}
        self.assertEqual(response._PLAN, plans)
        self.assertEqual(response.BRAKE_CLASS, {k: s.brake for k, s in kinds.FINDING_KINDS.items() if s.brake})
        for name, tag in (("NET_ORIGIN_KINDS", "net_origin"), ("ESCALATE_KINDS", "escalate"),
                          ("UNEQUIVOCAL_KINDS", "unequivocal"), ("KERNEL_COVER_CONTAIN", "kernel_cover"),
                          ("_HOLD_KINDS", "hold")):
            self.assertEqual(set(getattr(response, name)), set(kinds.tagged(tag)), name)
        for p in plans.values():
            self.assertIn(p.tier, (0, 1, 2))
            self.assertIsInstance(p.reversible, bool)

    def test_state_scope_comes_from_it(self):
        self.assertEqual(response.state_scope({"kind": "listen_ports"}), "ports")
        self.assertEqual(response.state_scope({"kind": "integrity"}), "files")
        self.assertEqual(response.state_scope({"kind": "integrity", "item": "suid_set"}), "suid")
        self.assertIsNone(response.state_scope({"kind": "reverse_shell"}))
        self.assertIsNone(response.state_scope({"kind": ["listen_ports"]}))

    def test_an_unknown_kind_still_gets_the_default_plan(self):
        self.assertFalse(kinds.known("no_such_kind"))
        self.assertEqual(response.classify({"kind": "no_such_kind", "sev": "high", "detail": "x"})["tier"], 0)


class EveryKindIsCatalogued(unittest.TestCase):
    """Añadir una detección es catalogar su tipo: lo que el código escribe como hallazgo o como línea del registro."""

    def test_written_kinds(self):
        missing, seen = [], 0
        for name, tree in _trees():
            recs = {id(a) for c in ast.walk(tree) if isinstance(c, ast.Call)
                    and getattr(c.func, "attr", getattr(c.func, "id", "")) in RECORDERS for a in c.args}
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict):
                    continue
                keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
                v = keys.get("kind")
                if not (isinstance(v, ast.Constant) and isinstance(v.value, str)):
                    continue
                if id(node) in recs or "sev" in keys:
                    seen += 1
                    if not kinds.known(v.value):
                        missing.append(f"{name}:{node.lineno} {v.value}")
        self.assertGreater(seen, 250)
        self.assertEqual(missing, [])

    def test_kinds_compared_in_the_response_engine(self):
        """En response, `kind` es el de un hallazgo (salvo el de lo que se puede deshacer: UNDO_KINDS)."""
        tree = _response_tree()
        bad = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Compare) and len(node.ops) == 1):
                continue
            left = node.left
            is_kind = (isinstance(left, ast.Name) and left.id == "kind") or (
                isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) and left.func.attr == "get"
                and left.args and isinstance(left.args[0], ast.Constant) and left.args[0].value == "kind")
            if not is_kind:
                continue
            comp = node.comparators[0]
            vals = [comp.value] if isinstance(comp, ast.Constant) else \
                [e.value for e in getattr(comp, "elts", []) if isinstance(e, ast.Constant)]
            bad += [f"{node.lineno} {x}" for x in vals if isinstance(x, str) and not kinds.known(x)
                    and x not in response.UNDO_KINDS]
        self.assertEqual(bad, [])

    def test_tables_by_kind_elsewhere_name_kinds_that_exist(self):
        from arx.ai import decisions, verdict
        from arx.modules import actions, attack, guard, intrusion
        tables = {"attack.BY_KIND": attack.BY_KIND, "guard.LEARNING_KINDS": guard.LEARNING_KINDS,
                  "decisions.NEVER_LEARN": decisions.NEVER_LEARN, "actions.AUTHORIZE_HARDENS": actions.AUTHORIZE_HARDENS,
                  "actions.BLOCKABLE": actions.BLOCKABLE, "verdict.KIND_PRIOR": verdict.KIND_PRIOR,
                  "verdict.KIND_ACTIONS": verdict.KIND_ACTIONS,
                  "intrusion._COB_RED": intrusion._COB_RED, "intrusion._CANARY_KINDS": intrusion._CANARY_KINDS,
                  "intrusion._EVASION_KINDS": intrusion._EVASION_KINDS,
                  "intrusion.KERNEL_COVER_KINDS": intrusion.KERNEL_COVER_KINDS,
                  "intrusion._KERNEL_COVER_CLASS": intrusion._KERNEL_COVER_CLASS,
                  "intrusion._KERNEL_SEEN_KINDS": intrusion._KERNEL_SEEN_KINDS,
                  "intrusion.C2_EVIDENCE_KINDS": intrusion.C2_EVIDENCE_KINDS}
        for name, table in tables.items():
            self.assertTrue(table, name)
            self.assertEqual(sorted(k for k in table if not kinds.known(k)), [], name)

    def test_every_automatic_kind_has_its_executor(self):
        """Todo tipo de tier 1 tiene su rama en _execute_tier1."""
        tree = _response_tree()
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_execute_tier1")
        branched = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "kind":
                for c in node.comparators:
                    if isinstance(c, ast.Constant):
                        branched.add(c.value)
                    elif isinstance(c, (ast.Tuple, ast.Set, ast.List)):
                        branched |= {e.value for e in c.elts if isinstance(e, ast.Constant)}
                    elif isinstance(c, (ast.Name, ast.Attribute)):   # KERNEL_COVER_CONTAIN o policy.KERNEL_COVER_CONTAIN
                        branched |= set(getattr(response, c.id if isinstance(c, ast.Name) else c.attr))
        tier1 = {k for k, s in kinds.FINDING_KINDS.items() if s.plan and s.plan.tier == 1}
        self.assertEqual(tier1 - branched, set())


if __name__ == "__main__":
    unittest.main()

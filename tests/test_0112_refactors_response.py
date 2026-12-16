"""0.1.2 · refactors (05-B, R4): response es un paquete y `arx.modules.response` su fachada, con los nombres de
siempre; lo que se asigna en la fachada llega al submódulo que lo usa.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import importlib  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
PKG = os.path.join(SRC, "modules", "response")


def _parts():
    return [m for m in response._PARTS]


class Facade(unittest.TestCase):
    def test_every_name_of_every_part_is_in_the_facade_and_is_the_same_object(self):
        own = {"_PARTS", "_HOLDERS", "_Facade", "importlib", "sys", "types"} | \
            {m.__name__.rsplit(".", 1)[-1] for m in _parts()}   # el sistema de importación anota cada submódulo
        names = set()
        for m in _parts():
            for n, v in vars(m).items():
                if n.startswith("__") and n.endswith("__") or n == "annotations":
                    continue
                names.add(n)
                self.assertIs(getattr(response, n), v, f"{m.__name__}.{n}")
        self.assertGreater(len(names), 500)
        extra = {n for n in vars(response) if not (n.startswith("__") and n.endswith("__"))} - names - own
        self.assertEqual(extra, set())

    def test_a_name_defined_twice_would_be_ambiguous(self):
        defined = {}
        for m in _parts():
            tree = ast.parse(open(m.__file__, encoding="utf-8").read())
            for node in tree.body:
                for n in ([node.name] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                          else [t.id for t in getattr(node, "targets", []) if isinstance(t, ast.Name)]):
                    self.assertNotIn(n, defined, f"{n} en {defined.get(n)} y en {m.__name__}")
                    defined[n] = m.__name__

    def test_patching_the_facade_reaches_the_code_that_calls_it(self):
        owner = next(m for m in _parts() if "_is_linux_root" in vars(m))
        with mock.patch.object(response, "_is_linux_root", lambda: "sustituido"):
            self.assertEqual(owner._is_linux_root(), "sustituido")
            with mock.patch.object(response, "_is_linux_root", lambda: "dentro"):
                self.assertEqual(owner._is_linux_root(), "dentro")
            self.assertEqual(owner._is_linux_root(), "sustituido")
        self.assertIsNot(owner._is_linux_root, None)
        self.assertNotEqual(owner._is_linux_root(), "sustituido")
        with mock.patch("arx.modules.response.CGROUP_FS", "/nowhere"):
            self.assertEqual(next(m for m in _parts() if "CGROUP_FS" in vars(m)).CGROUP_FS, "/nowhere")

    def test_reload_reloads_the_parts(self):
        before = [id(vars(m)["_findings_cache"]) for m in _parts() if "_findings_cache" in vars(m)]
        importlib.reload(response)
        after = [id(vars(m)["_findings_cache"]) for m in _parts() if "_findings_cache" in vars(m)]
        self.assertEqual(len(before), 1)
        self.assertNotEqual(before, after)        # el estado en memoria vuelve a empezar, como antes con un módulo
        self.assertIsInstance(response, types.ModuleType)
        self.assertEqual(type(response).__name__, "_Facade")

    def test_the_whole_package_loads_with_the_facade(self):
        files = {os.path.basename(p)[:-3] for p in glob.glob(os.path.join(PKG, "*.py"))} - {"__init__"}
        self.assertEqual({m.__name__.rsplit(".", 1)[-1] for m in _parts()}, files)


class ThePackageNeverAssignsFacadeNames(unittest.TestCase):
    """Entre submódulos se nombran por su módulo (`nft.x`), nunca `from … import x`; y nadie en src asigna atributos
    a la fachada (solo lo hacen las pruebas, para sustituir algo)."""

    def test_no_from_import_of_names_between_parts(self):
        bad = []
        for path in sorted(glob.glob(os.path.join(PKG, "*.py"))):
            tree = ast.parse(open(path, encoding="utf-8").read())
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("arx.modules.response."):
                    bad.append(f"{os.path.basename(path)}:{node.lineno}")
        self.assertEqual(bad, [])

    def test_nothing_in_src_assigns_to_the_facade(self):
        bad = []
        for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
            tree = ast.parse(open(path, encoding="utf-8").read())
            for node in ast.walk(tree):
                targets = getattr(node, "targets", None) or ([node.target] if isinstance(node, (ast.AugAssign,
                                                                                               ast.AnnAssign)) else [])
                for t in targets:
                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "response":
                        bad.append(f"{os.path.relpath(path, SRC)}:{node.lineno}")
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "setattr" and node.args \
                        and isinstance(node.args[0], ast.Name) and node.args[0].id == "response":
                    bad.append(f"{os.path.relpath(path, SRC)}:{node.lineno}")
        self.assertEqual(bad, [])


class DetectorNames(unittest.TestCase):
    def test_a_response_detector_keeps_its_name(self):
        from arx.modules import guard
        self.assertEqual(guard._detector_name(response.expire_blocks), "response.expire_blocks")
        self.assertEqual(guard._detector_name(response.reconcile_intents), "response.reconcile_intents")


if __name__ == "__main__":
    unittest.main()

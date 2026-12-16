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

    def test_a_name_held_by_several_parts_is_the_same_object_in_all(self):
        """En ejecución, no por su forma: definiciones, anotaciones, importaciones y tuplas. Un nombre con dos objetos
        distintos sería ambiguo en la fachada (y al sustituirlo, uno de los dos acabaría con el del otro)."""
        shared = 0
        for n, holders in response._HOLDERS.items():
            ids = {id(vars(m)[n]) for m in holders}
            self.assertEqual(len(ids), 1, f"{n}: objetos distintos en {[m.__name__ for m in holders]}")
            shared += len(holders) > 1
        self.assertGreater(shared, 10)   # config, tr, los submódulos que se importan entre sí…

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


class ThePackageNeverReassignsItsOwnNames(unittest.TestCase):
    """La fachada copia los nombres al importar: sigue siendo correcta mientras ningún submódulo vuelva a asignar un
    nombre propio o de otro. Ni `global`, ni `globals()`, ni `parte.x = …`, `del parte.x`, `setattr`/`delattr`."""

    PARTS = {os.path.basename(p)[:-3] for p in glob.glob(os.path.join(PKG, "*.py"))} - {"__init__"}

    def _bad(self, source: str) -> list[str]:
        tree = ast.parse(source)
        bad = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                bad.append(f"{node.lineno} global")
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "globals":
                bad.append(f"{node.lineno} globals()")
            targets = getattr(node, "targets", None) or ([node.target] if isinstance(node, (ast.AugAssign,
                                                                                           ast.AnnAssign)) else [])
            for tg in targets:
                for el in (tg.elts if isinstance(tg, (ast.Tuple, ast.List)) else [tg]):
                    if isinstance(el, ast.Attribute) and isinstance(el.value, ast.Name) and el.value.id in self.PARTS:
                        bad.append(f"{node.lineno} {el.value.id}.{el.attr} = …")
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("setattr", "delattr") and node.args \
                    and isinstance(node.args[0], ast.Name) and node.args[0].id in self.PARTS:
                bad.append(f"{node.lineno} {node.func.id}({node.args[0].id}, …)")
        return bad

    def test_nowhere_in_the_package(self):
        bad = []
        for path in sorted(glob.glob(os.path.join(PKG, "*.py"))):
            if os.path.basename(path) == "__init__.py":
                continue   # la fachada misma: es la que copia los nombres
            bad += [f"{os.path.basename(path)}:{b}" for b in self._bad(open(path, encoding="utf-8").read())]
        self.assertEqual(bad, [])

    def test_it_sees_each_form(self):
        src = ("def f():\n    global _c\n    _c = {}\n"
               "def g():\n    nft._cache = {}\n    del policy.x\n    a, vault.y = 1, 2\n"
               "def h():\n    setattr(nft, 'x', 1)\n    delattr(tier1, 'x')\n    globals()['x'] = 1\n")
        self.assertEqual(len(self._bad(src)), 7, self._bad(src))


class NoLocalHidesAPart(unittest.TestCase):
    """`parte.x` dentro de una función en la que `parte` es un nombre local (un parámetro, una asignación, un bucle, un
    `with … as`, una importación) no es el submódulo: sería un AttributeError en una ruta de contención."""

    PARTS = ThePackageNeverReassignsItsOwnNames.PARTS

    @staticmethod
    def _locals(fn) -> set:
        names = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
        names |= {a.arg for a in (fn.args.vararg, fn.args.kwarg) if a is not None}
        for node in ast.walk(fn):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                names |= {(a.asname or a.name).split(".")[0] for a in node.names}
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not fn:
                names.add(node.name)
        return names

    def _bad(self, source: str) -> list[str]:
        bad = []
        for fn in ast.walk(ast.parse(source)):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            hidden = self._locals(fn) & self.PARTS
            for node in ast.walk(fn):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in hidden:
                    bad.append(f"{node.lineno} {fn.name}: {node.value.id}.{node.attr}")
        return bad

    def test_nowhere_in_the_package(self):
        bad = []
        for path in sorted(glob.glob(os.path.join(PKG, "*.py"))):
            bad += [f"{os.path.basename(path)}:{b}" for b in self._bad(open(path, encoding="utf-8").read())]
        self.assertEqual(bad, [])

    def test_it_sees_a_local_that_hides_a_part(self):
        src = ("def f(identity):\n    return identity.attack_since(1)\n"
               "def g():\n    nft = 'x'\n    return nft._strict_ip(1)\n"
               "def h():\n    return nft._strict_ip(1)\n")
        self.assertEqual([b.split(":")[0] for b in self._bad(src)], ["2 f", "5 g"])


class DetectorNames(unittest.TestCase):
    def test_a_response_detector_keeps_its_name(self):
        from arx.modules import guard
        self.assertEqual(guard._detector_name(response.expire_blocks), "response.expire_blocks")
        self.assertEqual(guard._detector_name(response.reconcile_intents), "response.reconcile_intents")


if __name__ == "__main__":
    unittest.main()

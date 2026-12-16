"""0.1.2 · refactors (05-B, P1): una sola comprobación de «cgroup congelado» y ningún nombre definido dos veces.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")


class OneDefinitionPerName(unittest.TestCase):
    """Con dos funciones o clases del mismo nombre en un módulo vale la última que se carga y la otra queda sin uso;
    al repartir un módulo en varios, cada parte usaría la suya."""

    def test_no_module_defines_a_function_or_class_twice(self):
        dup, modules = [], 0
        for dirpath, _dirs, files in os.walk(SRC):
            for name in sorted(files):
                if not name.endswith(".py"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8") as f:
                    tree = ast.parse(f.read())
                modules += 1
                seen: dict[str, int] = {}
                for node in tree.body:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        if node.name in seen:
                            dup.append(f"{os.path.relpath(path, SRC)}:{node.name} ({seen[node.name]} y {node.lineno})")
                        seen[node.name] = node.lineno
        self.assertGreater(modules, 100)   # la prueba mira de verdad el código, no un directorio vacío
        self.assertEqual(dup, [])


class CgroupFrozen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fs = os.path.join(self.tmp, "cgroup")
        os.makedirs(self.fs)
        p = mock.patch.object(response, "CGROUP_FS", self.fs)
        p.start()
        self.addCleanup(p.stop)

    def _cgroup(self, rel: str, freeze: str | None, base: str | None = None) -> None:
        d = os.path.join(base or self.fs, rel)
        os.makedirs(d, exist_ok=True)
        if freeze is not None:
            with open(os.path.join(d, "cgroup.freeze"), "w", encoding="ascii") as f:
                f.write(freeze + "\n")

    def test_reads_the_freeze_file_of_the_cgroup(self):
        self._cgroup("arxconfine.slice/arxhold-1.scope", "1")
        self._cgroup("system.slice/docker-0123abcd.scope", "0")
        self.assertIs(response._cgroup_frozen("arxconfine.slice/arxhold-1.scope"), True)
        self.assertIs(response._cgroup_frozen("system.slice/docker-0123abcd.scope"), False)
        self.assertIs(response._cgroup_frozen("system.slice/missing.scope"), False)

    def test_only_paths_inside_the_cgroup_tree(self):
        self._cgroup("outside", "1", base=self.tmp)   # un cgroup.freeze fuera del árbol, que diría «1»
        for path in ("../outside", "system.slice/../../outside", "", "a b/c", None, ["x"], 7):
            with self.subTest(path=path):
                self.assertIs(response._cgroup_frozen(path), False)

    def test_the_intent_check_uses_the_same_function(self):
        self._cgroup("system.slice/docker-0123abcd.scope", "1")
        rv = {"tool": "ctr_freeze", "cgroup": "system.slice/docker-0123abcd.scope", "cid": "0123abcd"}
        self.assertEqual(response._intent_applied({"revert": rv}), (True, rv))
        self._cgroup("outside", "1", base=self.tmp)
        bad = {"tool": "ctr_freeze", "cgroup": "../outside"}
        self.assertEqual(response._intent_applied({"revert": bad}), (False, bad))   # nunca pudo aplicarse

    def test_a_held_process_is_judged_by_its_cell(self):
        # _pid_held: dentro de su celda de Arx y congelada → retenido; la misma celda sin congelar → no
        self._cgroup("arxconfine.slice/arxhold-7.scope", "1")
        with mock.patch.object(response, "_live_tasks", lambda pid: [pid]), \
                mock.patch.object(response, "_task_field", lambda pid, tid, f: "7 (x) S 1"), \
                mock.patch.object(response, "_task_cgroup", lambda pid, tid: "arxconfine.slice/arxhold-7.scope"):
            self.assertTrue(response._pid_held(4242, {"frozen": ["arxconfine.slice/arxhold-7.scope"]}))
            self._cgroup("arxconfine.slice/arxhold-7.scope", "0")
            self.assertFalse(response._pid_held(4242, {"frozen": ["arxconfine.slice/arxhold-7.scope"]}))


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · refactors (05-B, R2a): el registro de los ficheros de estado y de configuración, y su versión.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import dataclasses  # noqa: E402
import glob  # noqa: E402
import importlib.util  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import MappingProxyType  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, statefile  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
DIRS = {"state_dir": "state", "config_dir": "config"}


def _written_names():
    """(dónde, nombre o muestra de una familia, sitio) de cada `state_dir() / …` y `config_dir() / …` del código:
    literales, constantes de módulo, f-strings (lo variable, «x») y las dos ramas de un `a if c else b`."""
    out = []
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        rel = os.path.relpath(path, SRC)
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        consts = {n.targets[0].id: n.value.value for n in tree.body if isinstance(n, ast.Assign)
                  and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                  and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}
        for node in ast.walk(tree):
            if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and isinstance(node.left, ast.Call)):
                continue
            where = DIRS.get(getattr(node.left.func, "attr", getattr(node.left.func, "id", "")))
            if where is None:
                continue
            right = node.right
            for r in (right.body, right.orelse) if isinstance(right, ast.IfExp) else (right,):
                if isinstance(r, ast.Constant) and isinstance(r.value, str):
                    out.append((where, r.value, f"{rel}:{node.lineno}"))
                elif isinstance(r, ast.Name) and r.id in consts:
                    out.append((where, consts[r.id], f"{rel}:{node.lineno}"))
                elif isinstance(r, ast.JoinedStr):
                    fixed = [v.value for v in r.values if isinstance(v, ast.Constant)]
                    sample = "".join(v.value if isinstance(v, ast.Constant) else "x" for v in r.values)
                    if fixed == [".json"]:
                        continue   # «{clave}.json»: un resolvedor de nombres que ya están registrados
                    out.append((where, sample, f"{rel}:{node.lineno}"))
    return out


class EveryFileIsRegistered(unittest.TestCase):
    def test_what_the_code_saves_is_in_the_registry(self):
        found = _written_names()
        self.assertGreater(len(found), 150)
        missing = sorted({f"{w}:{n} ({where})" for w, n, where in found if statefile.lookup(n, w) is None})
        self.assertEqual(missing, [])

    def test_it_cannot_be_changed_at_run_time(self):
        self.assertIsInstance(statefile.REGISTRY, MappingProxyType)
        e = next(iter(statefile.REGISTRY.values()))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            e.locked = True

    def test_entries_are_well_formed(self):
        for key, e in statefile.REGISTRY.items():
            self.assertEqual(key, f"{e.where}:{e.name}")
            self.assertIn(e.shape, statefile.SHAPES, key)
            self.assertIn(e.where, ("state", "config"), key)
            self.assertGreaterEqual(e.version, 1, key)
            self.assertEqual(len(e.migrations), e.version - 1, key)
            mod = next((m for m in (f"arx.modules.{e.owner}", f"arx.{e.owner}") if self._exists(m)), None)
            self.assertIsNotNone(mod, f"{key}: dueño {e.owner}")


    @staticmethod
    def _exists(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except ModuleNotFoundError:
            return False


class TheMarksSayWhatConfigDoes(unittest.TestCase):
    def test_backup_overlay_and_restore(self):
        reg = statefile.REGISTRY.values()
        self.assertEqual({e.name for e in reg if e.backup}, set(config.BACKUP_NAMES))
        self.assertEqual({e.name for e in reg if e.run_overlay and not e.family}, set(config.RUN_OVERLAY_NAMES))
        self.assertEqual({e.name.split("{}")[0] for e in reg if e.run_overlay and e.family},
                         set(config.RUN_OVERLAY_PREFIXES))
        self.assertEqual({e.name for e in reg if not e.auto_restore}, set(config.NO_AUTO_RESTORE))

    def test_locked_are_the_files_of_the_state_lock(self):
        from arx.modules import response
        sys.path.insert(0, os.path.dirname(__file__))
        import test_0112_estado_locks as locks
        expected = {getattr(response, fn)().name for fn in locks.PATHS if fn != "_actions_path"}
        expected |= {response._actions_path().name, "tier1_actions-{}.json"}
        self.assertEqual({e.name for e in statefile.REGISTRY.values() if e.locked}, expected)


class ReadAndWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))

    def test_version_one_is_config_read_and_write(self):
        e = statefile.lookup("net_strikes.json")
        self.assertEqual(e.read({}), {})
        self.assertTrue(e.write({"203.0.113.7": [1, 2]}))
        self.assertEqual(config.read_json(config.state_dir() / "net_strikes.json"), {"203.0.113.7": [1, 2]})
        self.assertEqual(e.read({}), {"203.0.113.7": [1, 2]})
        self.assertEqual(stat.S_IMODE(os.stat(e.path()).st_mode), 0o600)
        self.assertFalse((config.state_dir() / statefile.VERSIONS).exists())   # la 1 no escribe nada más

    def test_a_family_needs_its_part(self):
        e = statefile.lookup("sensor-window-sshd.json")
        self.assertEqual(e.path("sshd").name, "sensor-window-sshd.json")
        with self.assertRaises(ValueError):
            e.path()

    def test_migrations_run_once_and_again_after_an_older_writer(self):
        calls = []

        def to2(d):
            calls.append(2)
            return {"items": d} if isinstance(d, list) else d

        def to3(d):
            calls.append(3)
            return {**d, "v3": True}
        e = statefile.StateFile("demo-migrate.json", "statefile", version=3, migrations=(to2, to3))
        config.write_json(e.path(), [1, 2])                       # lo que dejó una versión sin versiones
        self.assertEqual(e.read([]), {"items": [1, 2], "v3": True})
        self.assertEqual(calls, [2, 3])
        self.assertTrue(e.write({"items": [1, 2], "v3": True}))
        side = config.state_dir() / statefile.VERSIONS
        self.assertEqual(stat.S_IMODE(os.stat(side).st_mode), 0o600)
        self.assertEqual(json.loads(side.read_text())[str(e.path())]["v"], 3)
        calls.clear()
        self.assertEqual(e.read(), {"items": [1, 2], "v3": True})
        self.assertEqual(calls, [])                               # ya está en la 3: nada que migrar
        config.write_json(e.path(), [7])                          # una versión anterior lo vuelve a escribir
        self.assertEqual(e.read([]), {"items": [7], "v3": True})
        self.assertEqual(calls, [2, 3])


if __name__ == "__main__":
    unittest.main()

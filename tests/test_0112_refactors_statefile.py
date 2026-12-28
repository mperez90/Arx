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
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
import unittest.mock  # noqa: E402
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
            for owner in (e.owner, *e.also):
                mod = next((m for m in (f"arx.modules.{owner}", f"arx.{owner}") if self._exists(m)), None)
                self.assertIsNotNone(mod, f"{key}: dueño {owner}")


    @staticmethod
    def _exists(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except ModuleNotFoundError:
            return False


# las pruebas que se corren con el gancho de auditoría: las del núcleo (respuesta, guardián, estado, canales, CLI,
# autoprotección…), las del estado y sus cerrojos, el registro encadenado, el perfilado y el vigía del DNS. (Las que
# ponen dentro del directorio de estado rutas que en un servidor están en otro sitio, como /run/arx o un directorio
# de unidades, no sirven aquí: lo que escriben ahí no es estado.)
# (Solo las que están: con la suite pública sola, las que viven en el repositorio de pruebas privadas no.)
_HERE = os.path.dirname(os.path.abspath(__file__))
AUDITED = sorted(m for m in {os.path.basename(p)[:-3] for pat in ("test_core_*.py", "test_0112_estado_*.py")
                             for p in glob.glob(os.path.join(_HERE, pat))}
                 | {"test_0112_robustez_logchain", "test_030_logchain", "test_0091_selfprofile", "test_0112_dnsearly"}
                 if os.path.exists(os.path.join(_HERE, m + ".py")))


class WhatArxWritesIsRegistered(unittest.TestCase):
    """Con las pruebas en marcha, todo lo que el código de Arx escribe bajo estado o configuración lo cubre el registro
    (tests/_statefile_audit.py), y el dueño de cada entrada escrita (o uno de los que también la escriben, `also`)
    está entre quienes la escriben."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        out = os.path.join(cls.tmp, "seen.json")
        env = {**os.environ, "ARX_LANG": "es", "TMPDIR": cls.tmp,
               "ARX_STATE_DIR": os.path.join(cls.tmp, "state"), "ARX_CONFIG_DIR": os.path.join(cls.tmp, "cfg")}
        helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_statefile_audit.py")
        cls.run_ = subprocess.run([sys.executable, helper, out, *AUDITED], capture_output=True, text=True,
                                  timeout=1800, env=env, cwd=os.path.dirname(helper))
        try:
            with open(out, encoding="utf-8") as f:
                cls.seen = json.load(f)
        except (OSError, ValueError):
            cls.seen = {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_the_audited_tests_pass(self):
        self.assertEqual(self.run_.returncode, 0, self.run_.stderr[-3000:])
        self.assertGreater(len(self.seen), 60)

    def test_everything_written_is_covered(self):
        loose = []
        for key, mods in self.seen.items():
            wheres, name = key.split(":", 1)
            if not any(statefile.covers(name, w) for w in wheres.split("+")):
                loose.append(f"{key}  ← {', '.join(mods)}")
        self.assertEqual(sorted(loose), [])

    def test_the_owner_is_among_the_writers(self):
        writers: dict = {}
        for key, mods in self.seen.items():
            wheres, name = key.split(":", 1)
            for w in wheres.split("+"):
                e = statefile.lookup(name, w)
                if e is not None:
                    writers.setdefault(e, set()).update(mods)
        # .run no cuenta: es la capa en /run de config, donde escribe cualquiera por su cuenta con el disco lleno (o
        # la reserva y los cerrojos sin /run); los demás directorios, sí
        wrong = sorted(f"{e.where}:{e.name}: dueño {e.owner}, lo escriben {', '.join(sorted(mods))}"
                       for e, mods in writers.items() if e.name != ".run" and not {e.owner, *e.also} & mods)
        self.assertEqual(wrong, [])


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


class ResponseFilesGoThroughTheRegistry(unittest.TestCase):
    """05-B R2b: los ficheros de respuesta se leen y se escriben por su entrada del registro."""
    HANDLES = {"BLOCKS_FILE": "active_blocks.json", "PERMANENT_FILE": "blocks-permanent.json",
               "ACTIONS_FILE": "tier1_actions.json", "ACTIONS_OF_FILE": "tier1_actions-{}.json",
               "FINDINGS_FILE": "findings.json", "PENDING_FILE": "pending_tier2.json",
               "STRIKES_FILE": "net_strikes.json", "NETMEM_FILE": "netmemory.json",
               "LLM_LOCKS_FILE": "llm_locks.json", "CLEARED_FILE": "human_cleared.json",
               "OWN_WRITES_FILE": "own-identity-writes.json", "DECIDED_FILE": "decided_marks.json"}
    PATH_FUNCS = ("_blocks_path", "_permanent_path", "_actions_path", "_findings_path", "_pending_path",
                  "_strikes_path", "_net_memory_path", "_llm_locks_path", "_cleared_path")

    def test_each_handle_is_its_registry_entry(self):
        from arx.modules import response
        for handle, name in self.HANDLES.items():
            self.assertIs(getattr(response, handle), statefile.REGISTRY[f"state:{name}"], handle)
            self.assertEqual(getattr(response, handle).owner, "response", handle)

    def test_no_direct_json_access_to_those_files_is_left(self):
        pkg = os.path.join(SRC, "modules", "response")
        left = []
        for path in sorted(glob.glob(os.path.join(pkg, "*.py"))):
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("read_json", "write_json") \
                        and node.args:
                    arg = node.args[0]
                    name = getattr(arg.func, "attr", getattr(arg.func, "id", "")) if isinstance(arg, ast.Call) else ""
                    handle = name == "path" and isinstance(arg.func, ast.Attribute) and \
                        getattr(arg.func.value, "attr", getattr(arg.func.value, "id", "")) in self.HANDLES
                    if name in self.PATH_FUNCS or handle or \
                            (isinstance(arg, ast.BinOp) and "OWN_WRITES" in ast.unparse(arg)):
                        left.append(f"{os.path.basename(path)}:{node.lineno}")
        self.assertEqual(left, [])

    def test_same_files_as_before(self):
        from unittest import mock

        from arx.modules import response
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        written = []
        real = statefile.StateFile.write

        def spy(sf, data, soft=False, part=None):
            written.append(sf.name)
            return real(sf, data, soft=soft, part=part)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(tmp, "state"),
                                          "ARX_CONFIG_DIR": os.path.join(tmp, "cfg")}), \
                mock.patch.object(statefile.StateFile, "write", spy):
            response._save_blocks([{"fp": "x", "revert": {"tool": "nft_ip", "ip": "203.0.113.7"}}])
            response._save_pending([])
            response._save_findings({"a": {"kind": "listen_ports"}})
            self.assertEqual(config.read_json(response._blocks_path(), None)[0]["fp"], "x")
            self.assertEqual(response._load_blocks(), config.read_json(response._blocks_path(), None))
            self.assertEqual(stat.S_IMODE(os.stat(response._blocks_path()).st_mode), 0o600)
            self.assertEqual(response._actions_path(""), config.state_dir() / "tier1_actions.json")
            self.assertEqual(response._actions_path("proc"), config.state_dir() / "tier1_actions-proc.json")
            self.assertFalse((config.state_dir() / statefile.VERSIONS).exists())   # todo es la versión 1
        self.assertEqual(written, ["active_blocks.json", "pending_tier2.json", "findings.json"])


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

    def test_the_version_is_recorded_inside_its_lock(self):
        e = statefile.StateFile("demo-lock.json", "statefile", version=2, migrations=(lambda d: d,), decides="no")
        held = []
        real = config.locked

        def spy(name="state", timeout=None):
            held.append(name)
            return real(name, timeout)
        with unittest.mock.patch.object(config, "locked", spy):
            self.assertTrue(e.write({"a": 1}))
        self.assertEqual(held, [statefile.VERSIONS_LOCK])
        self.assertEqual(statefile.recorded_version(e, e.path()), 2)
        self.assertTrue(statefile.covers(f".{statefile.VERSIONS_LOCK}.lock"))

    def test_what_config_leaves_beside_a_file_is_covered_by_its_shape(self):
        self.assertTrue(statefile.covers("findings.json.bak"))                  # findings.json tiene backup
        self.assertFalse(statefile.covers("net_strikes.json.bak"))              # net_strikes.json no
        self.assertTrue(statefile.covers(".findings.json.123.abcd1234.tmp"))
        self.assertTrue(statefile.covers("profiles.json.corrupt-20261216T010203Z"))
        self.assertTrue(statefile.covers("accounts.json.corrupt-20261216T010203Z", "config"))
        self.assertFalse(statefile.covers("otra-cosa.json"))
        for pat, why in statefile.OUTSIDE:
            self.assertIn("{}", pat)
            self.assertTrue(why)

    def test_migrations_run_once_and_again_after_an_older_writer(self):
        calls = []

        def to2(d):
            calls.append(2)
            return {"items": d} if isinstance(d, list) else d

        def to3(d):
            calls.append(3)
            return {**d, "v3": True}
        e = statefile.StateFile("demo-migrate.json", "statefile", version=3, migrations=(to2, to3), decides="no")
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

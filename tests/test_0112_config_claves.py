"""0.1.2 · las claves de config.json que escribe una orden oficial, cada una clasificada: cuáles endurecen sin cuenta y
cuáles la piden (selfprotect._free_change). La prueba guardiana falla cuando una orden empieza a escribir una clave que
nadie ha clasificado. Y las de gate.* (arx gate …), una a una.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprotect  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")


def _written_keys() -> dict:
    """{clave: [dónde]} de lo que se escribe en el objeto que luego va a config.save_config, y las claves de gate.* que
    escribe arx gate (gate_cli._set)."""
    found: dict = {}
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        rel = os.path.relpath(path, SRC)
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            names = {c.args[0].id for c in ast.walk(fn) if isinstance(c, ast.Call)
                     and getattr(c.func, "attr", getattr(c.func, "id", "")) == "save_config"
                     and c.args and isinstance(c.args[0], ast.Name)}
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and rel.endswith("gate_cli.py") and getattr(node.func, "id", "") == "_set":
                    for kw in node.keywords:
                        found.setdefault(f"gate.{kw.arg}", []).append(f"{rel}:{fn.name}")
                if not isinstance(node, ast.Assign):
                    continue
                for t in node.targets:
                    if not (isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                            and isinstance(t.slice.value, str)):
                        continue
                    base = t.value
                    if isinstance(base, ast.Call) and getattr(base.func, "attr", "") == "setdefault" \
                            and isinstance(base.func.value, ast.Name) and base.func.value.id in names \
                            and base.args and isinstance(base.args[0], ast.Constant):
                        found.setdefault(f"{base.args[0].value}.{t.slice.value}", []).append(f"{rel}:{fn.name}")
                    elif isinstance(base, ast.Name) and base.id in names:
                        found.setdefault(t.slice.value, []).append(f"{rel}:{fn.name}")
    return found


class EveryKeyAnOfficialCommandWritesIsClassified(unittest.TestCase):
    def test_none_is_left_without_a_class(self):
        from arx.modules import config_cli
        schema = config_cli._schema()
        found = _written_keys()
        self.assertGreater(len(found), 10)
        self.assertIn("gate.mode", found)
        self.assertIn("gate.since", found)
        loose = {k: v for k, v in found.items() if k not in selfprotect.CONFIG_KEYS and k not in schema}
        self.assertEqual(loose, {}, "clasifícalas en selfprotect.CONFIG_KEYS (y, si endurecen, en _free_change)")

    def test_the_classes_are_known(self):
        self.assertLessEqual(set(selfprotect.CONFIG_KEYS.values()), {"rule", "account"})


def free(key, old, new, present=True):
    return selfprotect._free_change(key, old, new, present, {})


def iso(dt):
    return dt.isoformat(timespec="seconds")


class TheKeysOfTheGate(unittest.TestCase):
    def test_mode_up_is_free_and_down_asks_for_an_account(self):
        for old, new in (("off", "observe"), ("observe", "prevent"), ("off", "prevent"), (None, "observe")):
            self.assertTrue(free("gate.mode", old, new), (old, new))
        for old, new in (("prevent", "observe"), ("observe", "off"), ("prevent", "off")):
            self.assertFalse(free("gate.mode", old, new), (old, new))
        self.assertFalse(free("gate.mode", "observe", "strict"))           # lo que no se conoce: como aflojar
        self.assertFalse(free("gate.mode", "observe", None, present=False))

    def test_since_forward_is_free_and_back_asks_for_an_account(self):
        now = datetime.now(timezone.utc)
        self.assertTrue(free("gate.since", iso(now - timedelta(days=3)), iso(now)))
        self.assertFalse(free("gate.since", iso(now), iso(now - timedelta(days=30))))   # acortaría la observación
        self.assertTrue(free("gate.since", None, iso(now)))                             # arx gate on, ahora
        self.assertFalse(free("gate.since", None, "2000-01-01T00:00:00+00:00"))         # puesta en el pasado
        self.assertFalse(free("gate.since", iso(now), "ayer"))
        self.assertTrue(free("gate.since", iso(now), None, present=False))              # quitarla la alarga

    def test_allow_narrower_is_free_and_wider_asks_for_an_account(self):
        a, b = {"path": "/tmp/a"}, {"path": "/tmp/b"}
        self.assertTrue(free("gate.allow", [a, b], [a]))
        self.assertTrue(free("gate.allow", [a], [], present=False))
        self.assertFalse(free("gate.allow", [a], [a, b]))
        self.assertFalse(free("gate.allow", [a], [{"path": "/tmp/*"}]))
        self.assertFalse(free("gate.allow", [a], "nada"))

    def test_what_denies_or_watches_more_is_free(self):
        for key in ("gate.immutable", "gate.deny_sha256", "gate.dirs"):
            self.assertTrue(free(key, ["x"], ["x", "y"]), key)
            self.assertFalse(free(key, ["x", "y"], ["x"]), key)
            self.assertFalse(free(key, ["x"], [], present=False), key)

    def test_files_and_backend(self):
        self.assertTrue(free("gate.files", False, True))
        self.assertFalse(free("gate.files", True, False))
        self.assertFalse(free("gate.backend", "fanotify", "bpf-lsm"))
        self.assertFalse(free("gate.backend", "bpf-lsm", "fanotify"))
        self.assertFalse(free("gate.otra", None, 1))

    def test_suspicious_sees_the_same(self):
        old = {"gate": {"mode": "observe", "since": iso(datetime.now(timezone.utc) - timedelta(days=8)),
                        "allow": [{"path": "/tmp/a"}]}}
        self.assertEqual(selfprotect.config_suspicious(old, {"gate": {**old["gate"], "mode": "prevent"}}), [])
        self.assertEqual(selfprotect.config_suspicious(old, {"gate": {**old["gate"], "allow": []}}), [])
        self.assertEqual(selfprotect.config_suspicious(old, {"gate": {**old["gate"], "mode": "off"}}), ["gate.mode"])


if __name__ == "__main__":
    unittest.main()

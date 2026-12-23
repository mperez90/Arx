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


sys.path.insert(0, os.path.dirname(__file__))
from _cuentas_fake import _Gate  # noqa: E402


class WhatTheGateCommandsLeaveWithTheGateStopped(_Gate):
    """arx gate on|prevent escritos con el gate parado: al arrancar los toma (endurecen), sin aviso de estado tocado y
    sin volver al modo de antes. Lo que afloja escrito a mano con él parado, no, y el aviso dice la orden para hacerlo
    bien."""

    def _stopped_then(self, change):
        from arx import config
        self.start()
        self.k.close()
        cfg = config.load_config() or {}
        change(cfg.setdefault("gate", {}))
        config.write_json(config.config_path(), cfg)          # a mano, con el gate parado
        self.start()
        tampered = [e for e in self.k.events if e["action"] == "self_state_tampered"]
        return (self.k.config_in_force(config.load_config()).get("gate") or {}), tampered

    def test_gate_on_and_prevent_are_taken(self):
        now = datetime.now(timezone.utc)
        got, tampered = self._stopped_then(lambda g: g.update(mode="observe", since=iso(now)))
        self.assertEqual((got.get("mode"), tampered), ("observe", []))
        got, tampered = self._stopped_then(lambda g: g.update(mode="prevent"))
        self.assertEqual((got.get("mode"), tampered), ("prevent", []))

    def test_going_down_by_hand_keeps_prevent_and_says_the_command(self):
        now = datetime.now(timezone.utc)
        self._stopped_then(lambda g: g.update(mode="prevent", since=iso(now)))
        got, tampered = self._stopped_then(lambda g: g.update(mode="observe"))
        self.assertEqual(got.get("mode"), "prevent")
        found = selfprotect.findings(tampered)
        self.assertTrue(found)
        self.assertIn("sudo arx gate on|observe|prevent|off", found[0]["why"])

    def test_what_widens_the_allowed_is_not_taken(self):
        now = datetime.now(timezone.utc)
        self._stopped_then(lambda g: g.update(mode="prevent", since=iso(now)))
        got, tampered = self._stopped_then(lambda g: g.update(allow=[{"path": "/tmp/*"}]))
        self.assertEqual(got.get("allow") or [], [])
        self.assertTrue(tampered)


class WithoutAccountsEverRootDecides(unittest.TestCase):
    """Un servidor en el que nunca ha habido cuentas ni palabra: arx gate observe|off|allow no piden a nadie (lo decide
    root, como con la configuración del disco). Uno que tuvo cuentas o un Arx anterior en su TPM, sí."""

    def setUp(self):
        import shutil
        import tempfile
        from unittest import mock
        from arx import accounts
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            os.makedirs(os.path.join(d, sub))
            p = mock.patch.dict(os.environ, {k: os.path.join(d, sub)})
            p.start()
            self.addCleanup(p.stop)
        accounts._forget_gate()
        self.addCleanup(accounts._forget_gate)

    def word(self):
        from unittest import mock
        from arx.modules import gate_cli
        with mock.patch("builtins.print"):
            return gate_cli._word({})

    def test_never_governed_root_decides(self):
        from unittest import mock
        from arx import accounts, tpmseal
        with mock.patch.object(tpmseal, "available", lambda: False), \
                mock.patch.object(accounts, "authorize", lambda *a, **k: None):
            self.assertTrue(self.word())

    def test_once_governed_or_with_an_earlier_arx_in_the_tpm_it_asks(self):
        from unittest import mock
        from arx import accounts, config, tpmseal
        with mock.patch.object(accounts, "authorize", lambda *a, **k: None):
            with mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "_nv_seen", lambda: 3):
                self.assertFalse(self.word())
            with mock.patch.object(tpmseal, "available", lambda: False):
                config.write_json(config.state_dir() / accounts.GATE_STATE, {"governs": True})
                self.assertFalse(self.word())
                (config.state_dir() / accounts.GATE_STATE).unlink()
                config.save_config({"accounts_since": "2026-01-01T00:00:00Z"})
                self.assertFalse(self.word())


if __name__ == "__main__":
    unittest.main()

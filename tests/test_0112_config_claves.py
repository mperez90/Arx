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
        self.assertFalse(free("gate.mode", "strict", "prevent"))           # tampoco desde un modo que no se conoce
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

    def test_a_key_written_with_a_dot_never_covers_the_nested_one(self):
        """{"gate": {"mode": "off"}, "gate.mode": "prevent"}: la anidada es la que leen todos; la del punto no la tapa y
        siempre pide cuenta."""
        good = {"gate": {"mode": "prevent"}, "protect": {"enabled": True}}
        bad = {"gate": {"mode": "off"}, "protect": {"enabled": False}, "gate.mode": "prevent", "protect.enabled": True}
        sus = selfprotect.config_suspicious(good, bad)
        self.assertIn("gate.mode", sus)
        self.assertIn("protect.enabled", sus)
        self.assertTrue(any(selfprotect.DOTTED in k for k in sus))
        self.assertTrue(selfprotect.config_suspicious(good, {**good, "gate": {"mode": "prevent", "x.y": 1}}))
        self.assertIs(selfprotect.without_loosening(bad)["protect"]["enabled"], True)

    def test_two_different_keys_never_get_the_same_flat_name(self):
        d = selfprotect.DOTTED
        written = {"gate.mode": 1, f"gate{d}1mode": 2, f"gate{d}{d}mode": 3, f"gate{d}mode": 4}
        self.assertEqual(len(selfprotect._flat(written)), 4)
        self.assertEqual(len(selfprotect.config_suspicious({}, written)), 4)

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


class WithoutAnyAccountOnlyWhatHardens(unittest.TestCase):
    """Sin ninguna cuenta (ni palabra): arx gate on y subir a prevent no piden a nadie (solo endurecen); lo que afloja no
    se hace y dice qué falta y con qué orden. Y nadie queda encerrado: arx setup crea la primera cuenta también con el
    gate en prevent y la protección puesta."""

    def setUp(self):
        import shutil
        import tempfile
        from unittest import mock
        from arx import accounts
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            os.makedirs(os.path.join(d, sub))
            p = mock.patch.dict(os.environ, {k: os.path.join(d, sub)})
            p.start()
            self.addCleanup(p.stop)
        accounts._forget_gate()
        self.addCleanup(accounts._forget_gate)
        from arx.modules import gate_cli, guard
        for p in (mock.patch.object(gate_cli, "_restart_gate", lambda: None),
                  mock.patch.object(guard, "mode_seen", lambda: True),
                  mock.patch.object(accounts, "gate_state", lambda: "none")):
            p.start()
            self.addCleanup(p.stop)

    def gate(self, cmd, **kw):
        import argparse
        import contextlib
        import io
        from arx.modules import gate_cli
        out = io.StringIO()
        args = argparse.Namespace(**{"gate_cmd": cmd, "force": True, "learned": False, "pattern": None, "sha256": None,
                                     "unit": None, "user": None, **kw})
        with contextlib.redirect_stdout(out):
            rc = gate_cli.run(args)
        return rc, out.getvalue()

    def mode(self):
        from arx.modules import gate
        return gate.settings()["mode"]

    def test_on_and_prevent_are_free_and_what_loosens_says_how(self):
        self.assertEqual(self.gate("on")[0], 0)
        self.assertEqual(self.mode(), "observe")
        self.assertEqual(self.gate("prevent")[0], 0)
        self.assertEqual(self.mode(), "prevent")
        for cmd, kw in (("observe", {}), ("off", {}), ("allow", {"pattern": "/tmp/x"})):
            rc, text = self.gate(cmd, **kw)
            self.assertEqual(rc, 1, cmd)
            self.assertIn("créala antes:  sudo arx setup", text, cmd)
            self.assertNotIn("palabra de autorización", text, cmd)
        self.assertEqual(self.mode(), "prevent")                                # nada aflojado

    def test_setup_still_creates_the_first_account(self):
        import contextlib
        import io
        import json
        from unittest import mock
        from arx import accounts, config
        from arx.modules import setup
        config.save_config({"gate": {"mode": "prevent"}, "protect": {"enabled": True}})
        path = os.path.join(self.d, "respuestas.json")
        with open(path, "w") as f:
            json.dump({"lang": "es", "admin_name": "mperez", "admin_key": "una frase larga de verdad",
                       "telemetry": False, "require_key": False}, f)
        os.chmod(path, 0o600)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stdin", io.StringIO("")):
            rc = setup.run(answers=path)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("mperez", accounts.load()["accounts"])
        self.assertEqual(self.mode(), "prevent")

if __name__ == "__main__":
    unittest.main()

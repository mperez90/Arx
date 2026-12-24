"""0.1.2 · las claves de config.json que escribe una orden oficial, cada una clasificada: cuáles endurecen sin cuenta y
cuáles la piden (selfprotect._free_change). La prueba guardiana falla cuando una orden empieza a escribir una clave que
nadie ha clasificado. Y las de gate.* (arx gate …), una a una.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import itertools  # noqa: E402
import tempfile  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import selfprotect  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")


def _const_values(node, fn, consts, depth=0):
    if depth > 6:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        a, b = _const_values(node.body, fn, consts, depth + 1), _const_values(node.orelse, fn, consts, depth + 1)
        return a + b if a is not None and b is not None else None
    if isinstance(node, ast.Name):
        if node.id in consts:
            return [consts[node.id]]
        vals = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets):
                got = _const_values(n.value, fn, consts, depth + 1)
                if got is None:
                    return None
                vals += got
            elif isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name) \
                    and n.target.id == node.id:
                if not isinstance(n.iter, (ast.Tuple, ast.List)):
                    return None
                for e in n.iter.elts:
                    got = _const_values(e, fn, consts, depth + 1)
                    if got is None:
                        return None
                    vals += got
        return vals or None
    return None


def _chain(node, fn, consts):
    """(nombre base, [[valores posibles de cada clave]]) de `c["a"]["b"]`, `c.setdefault("a", {})`, `c.get("a")`…"""
    keys = []
    while True:
        if isinstance(node, ast.Subscript):
            vals = _const_values(node.slice, fn, consts)
            keys.insert(0, vals if vals is not None else ["?"])
            node = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("setdefault", "get") and node.args:
            vals = _const_values(node.args[0], fn, consts)
            keys.insert(0, vals if vals is not None else ["?"])
            node = node.func.value
        elif isinstance(node, ast.BoolOp) and node.values:   # c.get("a") or {}
            node = node.values[0]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict" and node.args:
            node = node.args[0]   # dict(c.get("a") or {})
        elif isinstance(node, ast.Name):
            return node.id, keys
        else:
            return None, keys


def _join(prefix, keys):
    if not keys:
        return [prefix] if prefix else []
    return [".".join(([prefix] if prefix else []) + list(p)) for p in itertools.product(*keys)]


def written_keys(src_root):
    found = {}
    for path in sorted(glob.glob(os.path.join(src_root, "**", "*.py"), recursive=True)):
        rel = os.path.relpath(path, src_root)
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        consts = {n.targets[0].id: n.value.value for n in tree.body if isinstance(n, ast.Assign)
                  and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                  and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            where = f"{rel}:{fn.name}"
            roots = {}

            def add(key, where=where):
                found.setdefault(key, []).append(where)

            def literal(d, prefix, roots=roots, fn=fn, consts=consts, add=add):
                for k, v in zip(d.keys, d.values):
                    if k is None:
                        base, keys = _chain(v, fn, consts)
                        if base:
                            for p in _join(prefix, keys) or [prefix]:
                                roots.setdefault(base, p)
                        continue
                    for kv in _const_values(k, fn, consts) or ["?"]:
                        key = f"{prefix}.{kv}" if prefix else kv
                        add(key)
                        if isinstance(v, ast.Dict):
                            literal(v, key)
                        else:
                            base, keys = _chain(v, fn, consts)
                            if base and not keys:
                                roots.setdefault(base, key)
            for c in ast.walk(fn):
                if isinstance(c, ast.Call) and getattr(c.func, "attr", getattr(c.func, "id", "")) == "save_config" \
                        and c.args:
                    a0 = c.args[0]
                    if isinstance(a0, ast.Name):
                        roots.setdefault(a0.id, "")
                    elif isinstance(a0, ast.Dict):
                        literal(a0, "")
            changed = True
            while changed:
                changed = False
                for n in ast.walk(fn):
                    if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                        base, keys = _chain(n.value, fn, consts)
                        name = n.targets[0].id
                        if base in roots and keys and name not in roots:
                            roots[name] = _join(roots[base], keys)[0]
                            changed = True
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and rel.endswith("gate_cli.py") and getattr(node.func, "id", "") == "_set":
                    for kw in node.keywords:
                        add(f"gate.{kw.arg}")
                targets = []
                if isinstance(node, (ast.Assign, ast.Delete)):
                    targets = node.targets
                elif isinstance(node, ast.AugAssign):
                    targets = [node.target]
                for t in targets:
                    if rel.endswith("gate_cli.py") and fn.name == "_set":
                        continue   # sus claves son las de cada llamada a _set (arriba)
                    if isinstance(t, ast.Subscript):
                        base, keys = _chain(t, fn, consts)
                        if base in roots:
                            for k in _join(roots[base], keys):
                                add(k)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and not (rel.endswith("gate_cli.py") and fn.name == "_set"):
                    meth = node.func.attr
                    base, keys = _chain(node.func.value, fn, consts)
                    if base not in roots or meth not in ("update", "pop", "setdefault", "clear", "popitem"):
                        continue
                    pre = _join(roots[base], keys)
                    for prefix in pre or [roots[base]]:
                        if meth == "update":
                            for a in node.args:
                                if isinstance(a, ast.Dict):
                                    literal(a, prefix)
                                else:
                                    add(f"{prefix}.?" if prefix else "?")
                            for kw in node.keywords:
                                if kw.arg:
                                    add(f"{prefix}.{kw.arg}" if prefix else kw.arg)
                        elif meth == "setdefault" and node.args and (len(node.args) < 2 or isinstance(
                                node.args[1], (ast.Dict, ast.List, ast.Tuple, ast.Set))):
                            continue   # crear el contenedor no cambia nada; lo que se escriba dentro, sí, y se ve
                        elif meth in ("pop", "setdefault") and node.args:
                            for kv in _const_values(node.args[0], fn, consts) or ["?"]:
                                add(f"{prefix}.{kv}" if prefix else kv)
                        elif meth in ("clear", "popitem"):
                            add(f"{prefix}.?" if prefix else "?")
    return found


def _written_keys(src_root: str = SRC) -> dict:
    """{clave: [dónde]} de lo que una función escribe en el objeto que luego va a config.save_config: subíndices (también
    anidados y con la clave en una variable que se resuelve por constantes), `{**c, "k": v}`, update, pop, setdefault de
    un valor y del; y las claves de gate.* que escribe arx gate (gate_cli._set). «?»: una clave que no se resuelve."""
    return written_keys(src_root)


def _classified(key: str, schema: dict) -> bool:
    """Una clave (o una de las que la contienen: «intel» clasifica «intel.abuseipdb.report») con su clase."""
    parts = key.split(".")
    return any(".".join(parts[:i]) in selfprotect.CONFIG_KEYS or ".".join(parts[:i]) in schema
               for i in range(1, len(parts) + 1))


class EveryKeyAnOfficialCommandWritesIsClassified(unittest.TestCase):
    def test_none_is_left_without_a_class(self):
        from arx.modules import config_cli
        schema = config_cli._schema()
        found = _written_keys()
        self.assertGreater(len(found), 10)
        self.assertIn("gate.mode", found)
        self.assertIn("gate.since", found)
        loose = {k: sorted(set(v)) for k, v in found.items() if not _classified(k, schema)}
        self.assertEqual(loose, {}, "clasifícalas en selfprotect.CONFIG_KEYS (y, si endurecen, en _free_change)")

    def test_the_guardian_sees_each_way_of_writing(self):
        """La guardiana ve `{**c, …}`, los subíndices anidados, las claves en variable, update, pop, del y lo que se
        escribe en un alias (`a = c.setdefault("x", {})`)."""
        src = """
from arx import config
KEY = "konst"
def f(cfg, flag):
    config.save_config({**cfg, "lit": 1, "nest": {"inner": 2}})
def g():
    cfg = config.load_config_disk()
    cfg["a"]["b"] = 1
    k = "uno" if flag else "dos"
    cfg["var"][k] = 2
    cfg[KEY] = 3
    cfg.update({"upd": 4}, )
    cfg.update(kw=5)
    cfg.pop("gone", None)
    del cfg["deleted"]
    box = cfg.setdefault("alias", {})
    box["inside"] = 6
    cfg.setdefault("made", [])
    cfg["dyn"][unknown()] = 7
    config.save_config(cfg)
"""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "m.py"), "w", encoding="utf-8") as f:
                f.write(src)
            got = set(_written_keys(d))
        for key in ("lit", "nest", "nest.inner", "a.b", "var.uno", "var.dos", "konst", "upd", "kw", "gone",
                    "deleted", "alias.inside", "dyn.?"):
            self.assertIn(key, got)
        self.assertNotIn("made", got)    # crear el contenedor no cambia nada
        self.assertNotIn("alias", got)

    def test_every_key_a_real_setup_writes_is_classified(self):
        """La guardiana parte de lo que escribe un `arx setup` de verdad (desatendido, en un directorio aparte), y del
        config.json que escribió el de 0.1.1.1 (tests/data): ninguna clave sin su clase."""
        import json
        from unittest import mock
        from _core_fixture import _isolate
        from arx import config
        from arx.modules import config_cli, setup
        _isolate(self)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "respuestas.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"lang": "es", "admin_name": "ana", "admin_key": "una frase larga para la prueba",
                       "openai_key": "sk-" + "x" * 40, "webhook_url": "https://hook.example/x"}, f)
        os.chmod(path, 0o600)
        with mock.patch("sys.stdin"), mock.patch("builtins.print"):
            self.assertEqual(setup.run(answers=path), 0)
        schema = config_cli._schema()
        with open(os.path.join(os.path.dirname(__file__), "data", "config-0.1.1.1-setup.json"), encoding="utf-8") as f:
            old = json.load(f)
        for name, cfg in (("setup", config.load_config_disk()), ("setup 0.1.1.1", old)):
            keys = selfprotect._flat(cfg)
            self.assertGreater(len(keys), 10, name)
            loose = sorted(k for k in keys if not _classified(k, schema))
            self.assertEqual(loose, [], f"{name}: clasifícalas en selfprotect.CONFIG_KEYS")

    def test_the_classes_are_known(self):
        self.assertLessEqual(set(selfprotect.CONFIG_KEYS.values()), {"rule", "account"})


def free(key, old, new, present=True):
    return selfprotect._free_change(key, old, new, present, {})


def iso(dt):
    return dt.isoformat(timespec="seconds")


class TheBudgetOfAValuableTree(unittest.TestCase):
    """kernel.valuable.trees: sin cuenta solo se baja el presupuesto propio de un árbol que ya lo tenía."""

    def sus(self, old, new):
        def cfg(trees):
            return {"kernel": {"valuable": {"trees": trees}}} if trees is not None else {}
        return selfprotect.config_suspicious(cfg(old), cfg(new))

    def test_only_a_lower_budget_is_free(self):
        a, b = {"path": "/srv/a", "budget": 500}, "/srv/b"
        self.assertEqual(self.sus([a, b], [{**a, "budget": 100}, b]), [])
        self.assertEqual(self.sus([a, b], [a, b]), [])
        for new in ([{**a, "budget": 501}, b], ["/srv/a", b], [a, {"path": "/srv/b", "budget": 9}], [a], [b, a],
                    [a, b, "/srv/c"], [{**a, "budget": 0}, b], [{**a, "budget": True}, b], [{**a, "budget": "100"}, b],
                    [{"path": "/srv/x", "budget": 100}, b], [{**a, "budget": 100, "otra": 1}, b], None, "/srv/a"):
            self.assertEqual(self.sus([a, b], new), ["kernel.valuable.trees"], new)
        self.assertEqual(self.sus(None, [a]), ["kernel.valuable.trees"])

    def test_the_command_names_the_key_of_its_change(self):
        from arx import accounts
        op = accounts._slug("config set kernel.valuable.trees[/srv/a].budget 900")
        old = {"kernel": {"valuable": {"trees": [{"path": "/srv/a", "budget": 500}]}}, "channels": {"loosen": "key"}}
        new = {"kernel": {"valuable": {"trees": [{"path": "/srv/a", "budget": 900}]}}, "channels": {"loosen": "key"}}
        change = {"lists": accounts.list_changes(old, new)}               # lo que anuncia la orden (una lista)
        self.assertEqual(selfprotect.config_outside_op(op, old, new, change), [])
        self.assertEqual(selfprotect.config_outside_op(op, old, new), ["kernel.valuable.trees"])   # sin decirlo, no
        new["channels"]["loosen"] = "code"
        self.assertEqual(selfprotect.config_outside_op(op, old, new, change), ["channels.loosen"])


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
        cfg = config.load_config_disk() or {}
        change(cfg.setdefault("gate", {}))
        config.write_json(config.config_path(), cfg)          # a mano, con el gate parado
        self.start()
        tampered = [e for e in self.k.events if e["action"] == "self_state_tampered"]
        return (self.k.config_in_force(config.load_config_disk()).get("gate") or {}), tampered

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

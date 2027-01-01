"""0.1.2 · una sola lectura de la configuración: con cuentas y el gate, lo que manda en cada proceso es lo que el gate
tiene avalado más lo que endurece config.json. Un cambio a mano que pide cuenta (ip_response, el webhook de los avisos)
no manda en el guardián ni en las órdenes; uno oficial, sí, en la vuelta siguiente. Si el gate no contesta: lo último
avalado; si no se tuvo nunca, el disco sin lo que afloja. Sin gate instalado o sin cuentas, el disco.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
# quien lee config.json tal cual (load_config_disk), y por qué
DISK_READERS = {
    "config:load_config": "la propia lectura en vigor parte del disco",
    "config:config_after_places": "lo último leído del disco, para un directorio retenido; lo en vigor va encima",
    "accounts:init_superadmin": "edita: el alta del superadmin escribe accounts_since y require_key",
    "accounts:reclaim": "edita: la vuelta del superadmin escribe accounts_since",
    "console.cli:_actions": "edita config.json",
    "export.cli:_add": "edita config.json", "export.cli:_rm": "edita config.json",
    "modules.canaryecho:known_reader": "edita config.json", "modules.canaryecho:trust": "edita config.json",
    "modules.config_cli:change": "arx config: edita config.json",
    "modules.config_cli:tree_budget": "arx config tree-budget: edita config.json",
    "modules.config_cli:official_save": "el fichero de antes, que se vuelve a poner si el gate no toma el cambio",
    "modules.gate:accept_habit": "edita config.json", "modules.gate_cli:_set": "arx gate: edita config.json",
    "modules.gate_cli:_off_waits": "arx gate off: repone el fichero si el gate pide antes dos firmas",
    "modules.intel_cli:_set": "edita config.json", "modules.intel_cli:_crowdsec": "edita config.json",
    "modules.ownecho:save_zone": "arx canaries own-zone: edita config.json",
    "modules.peers:cli": "edita config.json", "modules.ransomcanary:set_enabled": "edita config.json",
    "modules.selfprotect:run": "arx protect: edita config.json (y su estado enseña lo que no está avalado)",
    "modules.setup:_run": "setup enseña lo que hay en el fichero y lo escribe entero con su pase",
    "i18n:set_from_disk": "only the language of the messages, before there is a gate to ask",
    "modules.vulns:run_cli": "edita config.json",
    "modules.selfprotect:_off_on_disk_only": "sin nada avalado: solo si el aviso de un drop-in que falta espera al gate",
    "modules.service:_down_cfg": "sin nada avalado: solo los destinos del fichero, para el aviso fijo de la caída",
    "modules.guard:_held_notice": "sin nada avalado: solo los destinos del fichero, para un aviso fijo sin datos", "ai.cli:run": "les pasa el fichero a los editores (level, shadow, key)", "modules.witness:pair": "edita config.json",
    "modules.witness:remove": "edita config.json", "modules.witness_cli:run": "edita config.json",
    "telemetry:set_consent": "edita config.json",
}


class _Installed(_Gate):
    """Con el gate instalado (su unidad), cuentas y el gate en marcha."""

    def setUp(self):
        super().setUp()
        unit = tempfile.NamedTemporaryFile(delete=False)
        unit.close()
        self.addCleanup(os.unlink, unit.name)
        for p in (mock.patch.object(gate, "UNIT_PATH", unit.name),
                  mock.patch.dict(selfprotect._in_force_cache, {"cfg": None, "gen": None, "sig": None, "checked": 0.0,
                                                                "retry": 0.0, "wait": 0.0, "told": False})):
            p.start()
            self.addCleanup(p.stop)
        config.save_config({**config.load_config_disk(), "ip_response": "block",
                            "notify": {"webhook_url": "https://avisos.example/de-siempre"}})
        self.start()

    def by_hand(self, **change):
        config.save_config({**config.load_config_disk(), **change})


class WhatRulesInEveryProcess(_Installed):
    def test_a_hand_change_that_needs_an_account_does_not_rule(self):
        self.by_hand(ip_response="off", notify={"webhook_url": "https://otro.example/x"})
        self.assertEqual(config.load_config_disk()["ip_response"], "off")
        got = config.load_config()
        self.assertEqual(got["ip_response"], "block")
        self.assertEqual(got["notify"]["webhook_url"], "https://avisos.example/de-siempre")   # avisa al de siempre

    def test_what_hardens_on_disk_rules_at_once(self):
        self.by_hand(protect={"enabled": True, "tpm_strict": True})
        self.assertIs(config.load_config()["protect"]["tpm_strict"], True)

    def test_an_official_change_rules_on_the_next_read(self):
        config.load_config()
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="config set ip_response"))
        self.by_hand(ip_response="tarpit")
        self.assertEqual(config.load_config()["ip_response"], "tarpit")

    def test_the_gate_is_asked_briefly_and_not_on_every_read(self):
        asked = []
        real = selfprotect.ask_gate
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0, **k: asked.append(
                (req["op"], timeout)) or real(req, timeout, **k)):
            for _ in range(20):
                config.load_config()
        self.assertTrue(asked)
        self.assertLessEqual(len(asked), 2)
        self.assertTrue(all(t <= selfprotect.CONFIG_FIRST_S for _op, t in asked))
        self.assertTrue(all(t <= selfprotect.CONFIG_ASK_S for _op, t in asked[1:]))


class WhenTheGateDoesNotAnswer(_Installed):
    def test_the_last_vouched_one_and_what_hardens(self):
        config.load_config()
        self.k = None                                                # el gate, colgado o parado
        self.by_hand(ip_response="off", protect={"enabled": True, "tpm_strict": True})
        got = config.load_config()
        self.assertEqual(got["ip_response"], "block")
        self.assertIs(got["protect"]["tpm_strict"], True)

    def test_never_had_it_the_disk_without_what_loosens_and_it_is_said(self):
        self.k = None                                                # su socket está, pero no contesta
        self.by_hand(protect={"enabled": False})
        sock = tempfile.NamedTemporaryFile(delete=False)
        sock.close()
        self.addCleanup(os.unlink, sock.name)
        with mock.patch.object(selfprotect, "SOCK", sock.name), mock.patch("sys.stderr") as err:
            got = config.load_config()
            config.load_config()
        self.assertIs(got["protect"]["enabled"], True)               # lo más estricto
        self.assertEqual(sum("gate" in str(c) for c in err.write.call_args_list), 1)


class WithoutTheGateOrWithoutAccounts(_Gate):
    def test_without_the_gate_installed_the_disk(self):
        with mock.patch.object(gate, "UNIT_PATH", "/no/esta/la/unidad"):
            config.save_config({**config.load_config_disk(), "ip_response": "off"})
            self.assertEqual(config.load_config()["ip_response"], "off")


class OnlyTheGateAnswersAndOnlyToRoot(_Gate):
    def test_the_gate_side_view(self):
        self.start()
        config.save_config({**config.load_config_disk(), "ip_response": "off"})
        self.assertEqual(self.k.in_force_here(config.load_config_disk()).get("ip_response"),
                         (self.k.files["config"] or {}).get("ip_response"))

    def test_a_process_that_is_not_root_is_not_answered(self):
        self.start()
        with mock.patch.object(selfprotect.os, "geteuid", return_value=0), \
                mock.patch.object(selfprotect, "_peer_is_root", return_value=False):
            self.assertEqual(self.ask({"op": "config"}), {"ok": False, "why": "root"})


class WhatIsInForceIsNeverWritten(_Installed):
    def test_no_copy_of_what_is_in_force_can_be_saved(self):
        import copy
        got = config.load_config()
        for made in (got, dict(got), {**got, "ip_response": "off"}, copy.copy(got), copy.deepcopy(got),
                     got | {"ip_response": "off"}):
            with self.assertRaises(config.InForceNotSavable):
                config.save_config(made)
            with self.assertRaises(config.InForceNotSavable):
                config.write_json(config.config_path(), made)
        self.assertNotIn(config.IN_FORCE_MARK, config.load_config_disk())

    def test_an_official_change_not_taken_yet_survives_editing_another_key(self):
        self.k = None                                                # el gate parado: lo oficial no llega a tomarse
        config.save_config({**config.load_config_disk(), "min_sev": "crit"})   # la primera orden
        config.save_config({**config.load_config_disk(), "tier": "core"})      # la segunda, otra clave
        disk = config.load_config_disk()
        self.assertEqual((disk.get("min_sev"), disk.get("tier")), ("crit", "core"))

    def test_the_ai_commands_edit_the_disk(self):
        from types import SimpleNamespace
        from arx.ai import cli as ai_cli
        self.by_hand(ip_response="off")                              # a mano, sin avalar
        self.k = None                                                # y el gate callado
        with mock.patch("builtins.print"):
            ai_cli.run(SimpleNamespace(ai_cmd="shadow", state="on"))
        disk = config.load_config_disk()
        self.assertEqual(disk.get("ip_response"), "off")             # lo del disco, tal cual
        self.assertEqual(disk.get("notify", {}).get("webhook_url"), "https://avisos.example/de-siempre")
        self.assertNotIn("require_key", disk.get("accounts") or {})


class TheMarkNeitherShowsNorChangesAnything(_Installed):
    def test_comparisons_views_and_the_guardian(self):
        import json
        from types import SimpleNamespace
        from arx.modules import config_cli, guard
        self.assertEqual(selfprotect.config_suspicious(config.load_config(), config.load_config_disk()), [])
        out = []
        with mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            config_cli.run(SimpleNamespace(config_cmd="show", json=True, all=True))
        self.assertNotIn(config.IN_FORCE_MARK, "".join(out))
        rows = json.loads("".join(out))
        self.assertTrue(rows)
        layer = guard.SlowLayer(config.load_config(), {})            # el guardián, con lo de su arranque
        self.assertEqual(layer.cfg.get("ip_response"), "block")
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="config set ip_response"))
        self.by_hand(ip_response="tarpit")                           # oficial: lo de ahora, no lo del arranque
        self.assertEqual(layer.cfg.get("ip_response"), "tarpit")
        self.assertEqual(guard.SlowLayer({"x": 1}, {}).cfg, {"x": 1})   # una dada a mano, tal cual

    def test_the_engine_too(self):
        """El motor de IA vive tanto como el guardián: con lo en vigor de su arranque, ve lo que se avala después."""
        from arx import engine
        eng = engine.Engine(config.load_config())
        self.assertEqual(eng.cfg.get("ip_response"), "block")
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="config set ip_response"))
        self.by_hand(ip_response="tarpit")
        self.assertEqual(eng.cfg.get("ip_response"), "tarpit")
        self.assertNotIn(config.IN_FORCE_MARK, engine.Engine({"x": 1}).cfg)      # una dada a mano, tal cual
        self.assertEqual(engine.Engine({"x": 1}).cfg, {"x": 1})
        eng.cfg = {"y": 2}                                                        # y una puesta después, también
        self.assertEqual(eng.cfg, {"y": 2})

    def test_a_refused_save_is_said_plainly_and_the_file_is_intact(self):
        from arx import cli
        before = config.config_path().read_bytes()
        with mock.patch.object(cli, "cmd_status", lambda args: config.save_config(config.load_config())), \
                mock.patch("sys.stderr") as err:
            rc = cli.main(["status"])
        said = "".join(str(c.args[0]) for c in err.write.call_args_list if c.args)
        self.assertEqual(rc, 1)
        self.assertIn("config.json", said)
        self.assertNotIn("Traceback", said)
        self.assertEqual(config.config_path().read_bytes(), before)

    def test_a_mark_written_by_hand_is_ignored_and_said(self):
        raw = __import__("json").loads(config.config_path().read_text())
        raw[config.IN_FORCE_MARK] = True
        config.config_path().write_text(__import__("json").dumps(raw))
        with mock.patch("sys.stderr") as err, mock.patch.dict(config._in_force, {"told_mark": False}):
            disk = config.load_config_disk()
            config.load_config_disk()
        self.assertNotIn(config.IN_FORCE_MARK, disk)
        self.assertEqual(sum(config.IN_FORCE_MARK in str(c) for c in err.write.call_args_list), 1)
        config.save_config({**disk, "tier": "core"})                  # guardar no se bloquea
        self.assertNotIn(config.IN_FORCE_MARK, __import__("json").loads(config.config_path().read_text()))

    def test_a_provisional_photo_is_not_given_as_vouched(self):
        self.k._strict_files = {"config": self.k.files["config"]}
        self.assertEqual(self.ask({"op": "config"}), {"ok": True, "unknown": True})

    def test_before_the_gate_starts_nothing_is_said(self):
        self.k = None
        with mock.patch.object(selfprotect, "SOCK", "/no/esta/el/socket"), mock.patch("sys.stderr") as err:
            config.load_config()
        self.assertFalse(any("gate" in str(c) for c in err.write.call_args_list))


class EachPieceOnItsOwn(_Installed):
    """Cada pieza de la lectura en vigor, con su prueba (mutaciones de la revisión)."""

    def test_the_gate_side_with_an_unknown_photo_is_the_disk_without_what_loosens(self):     # M16
        self.k.files["config"] = selfprotect.UNKNOWN
        self.by_hand(protect={"enabled": False})
        self.assertIs(self.k.in_force_here(config.load_config_disk())["protect"]["enabled"], True)

    def test_the_gate_side_without_accounts_is_the_disk(self):                               # M15
        self.k.accts = {"accounts": {}, "secrets": {}}
        self.by_hand(ip_response="off")
        self.assertEqual(self.k.in_force_here(config.load_config_disk())["ip_response"], "off")

    def test_a_new_generation_with_the_same_file_is_asked_again(self):                       # M9 y M17
        self.assertEqual(config.load_config()["ip_response"], "block")
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="config set ip_response"))
        self.by_hand(ip_response="tarpit")
        held = dict(self.k.files["config"])
        self.k.files["config"] = {**held, "ip_response": "block"}    # el gate aún no lo tiene
        self.assertEqual(config.load_config()["ip_response"], "block")
        self.k.files["config"] = held                                # lo adopta después, sin tocar el fichero
        with mock.patch.object(selfprotect, "CONFIG_GEN_RECHECK_S", 0.0):
            self.assertEqual(config.load_config()["ip_response"], "tarpit")
        r1 = self.ask({"op": "config_gen"})
        self.k.files["config"] = {**held, "x": 1}
        self.assertNotEqual(r1["gen"], self.ask({"op": "config_gen"})["gen"])

    def test_without_accounts_the_gate_says_so_and_the_disk_rules(self):                    # M14 y M19
        self.k.accts = {"accounts": {}, "secrets": {}}
        self.assertEqual(self.ask({"op": "config"}), {"ok": True, "none": True})
        self.by_hand(ip_response="off")
        self.assertEqual(config.load_config()["ip_response"], "off")

    def test_in_the_gate_process_it_does_not_ask_itself(self):                               # M18
        config.set_in_force(self.k.in_force_here)
        self.addCleanup(config.set_in_force, None)
        with mock.patch.object(selfprotect, "ask_gate", side_effect=AssertionError("se pregunta a sí mismo")):
            config.load_config()

    def test_without_accounts_file_nothing_is_asked(self):                                   # M12
        os.unlink(accounts._path())
        with mock.patch.object(selfprotect, "ask_gate", side_effect=AssertionError("sin cuentas no se pregunta")):
            config.load_config()

    def test_a_silent_gate_is_asked_less_and_less(self):                                     # M8 y M11
        config.load_config()                                         # ya tenido
        asked = []
        clock = [1000.0]
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, **k: asked.append(timeout)), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            selfprotect._in_force_cache["sig"] = None                # el fichero cambió: hay que preguntar
            for _ in range(40):
                config.load_config()
                clock[0] += 0.5
        self.assertTrue(asked)
        self.assertLess(len(asked), 10)                              # 20 s de lecturas: la espera crece
        self.assertTrue(all(t <= selfprotect.CONFIG_ASK_S for t in asked))   # ya tenido: nunca la del primer arranque

    def test_a_read_inside_the_hook_does_not_loop(self):                                     # M6
        calls = []

        def hook(raw):
            calls.append(1)
            config.load_config()                                     # el gancho lee también
            return raw
        config.set_in_force(hook)
        self.addCleanup(config.set_in_force, None)
        config.load_config()
        self.assertEqual(len(calls), 1)

    def test_a_closed_gate_stops_answering_for_its_process(self):                            # M7
        with mock.patch.object(self.k, "_follow_stop", create=True), contextlib_quiet():
            try:
                self.k.close()
            except Exception:  # noqa: BLE001 - lo que cierre aquí no importa: solo la marca
                pass
        self.assertIsNone(self.k.in_force_here({"a": 1}))


def contextlib_quiet():
    import contextlib
    import io
    return contextlib.redirect_stdout(io.StringIO())


# quien guarda una configuración que le llega por parámetro, y por qué es la del disco
PARAM_SAVERS = {
    "modules.config_cli:_taken": "repone la copia de load_config_disk() que tomaron `change` y `official_save`",
    "modules.config_cli:official_save": "sus llamadores parten de load_config_disk() (setup, de lo que enseñó de él)",
    "modules.selfprotect:modules_cmd": "selfprotect.run le pasa load_config_disk()",
}


class OneReadingGuard(unittest.TestCase):
    def is_in_force(self, value) -> bool:
        """¿Es lo de load_config(), también con «or {}», condicional o copiado (dict, copy, deepcopy)?"""
        if isinstance(value, ast.BoolOp):
            return any(self.is_in_force(v) for v in value.values)
        if isinstance(value, ast.IfExp):
            return self.is_in_force(value.body) or self.is_in_force(value.orelse)
        if isinstance(value, ast.Dict):
            return any(k is None and self.is_in_force(v) for k, v in zip(value.keys, value.values))
        if isinstance(value, ast.Call):
            name = ast.unparse(value.func)
            return name.endswith(".load_config") or name == "load_config" or \
                (name.split(".")[-1] in ("dict", "copy", "deepcopy") and any(self.is_in_force(a) for a in value.args))
        return False

    def test_each_way_of_holding_what_is_in_force_is_seen(self):
        for src in ("config.load_config()", "config.load_config() or {}", "dict(config.load_config() or {})",
                    "copy.deepcopy(config.load_config())", "{**config.load_config(), 'a': 1}",
                    "config.load_config() if x else {}"):
            self.assertTrue(self.is_in_force(ast.parse(src, mode="eval").body), src)
        for src in ("config.load_config_disk() or {}", "(config.load_config() or {}).get('lang')", "{}"):
            self.assertFalse(self.is_in_force(ast.parse(src, mode="eval").body), src)

    def test_who_reads_the_file_as_it_is(self):
        seen = set()
        for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
            mod = os.path.relpath(path, SRC)[:-3].replace(os.sep, ".")
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for fn in ast.walk(tree):
                if not isinstance(fn, ast.FunctionDef):
                    continue
                calls = [ast.unparse(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call)]
                if any(c.endswith("load_config_disk") for c in calls):
                    seen.add(f"{mod}:{fn.name}")
                # lo que se guarda no puede venir de lo en vigor: ni la llamada misma ni un nombre que la recibió
                in_force = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign) and self.is_in_force(n.value)
                            for t in n.targets if isinstance(t, ast.Name)}
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("save_config") and n.args:
                        used = [x for x in ast.walk(n.args[0])
                                if (isinstance(x, ast.Name) and x.id in in_force)
                                or (isinstance(x, ast.Call) and ast.unparse(x.func).endswith(".load_config"))]
                        if used:
                            seen.add(f"EDITA CON LO EN VIGOR {mod}:{fn.name}")
        self.assertEqual(sorted(seen - set(DISK_READERS)), [], "lo que decide, con load_config (lo en vigor)")
        self.assertEqual(sorted(set(DISK_READERS) - seen), [])

    def test_who_saves_a_configuration_received_as_a_parameter(self):
        seen = set()
        for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
            mod = os.path.relpath(path, SRC)[:-3].replace(os.sep, ".")
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for fn in ast.walk(tree):
                if not isinstance(fn, ast.FunctionDef):
                    continue
                params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("save_config") and n.args and \
                            {x.id for x in ast.walk(n.args[0]) if isinstance(x, ast.Name)} & params:
                        seen.add(f"{mod}:{fn.name}")
        self.assertEqual(sorted(seen - set(PARAM_SAVERS)), [], "que le pasen load_config_disk(), y anótalo aquí")
        self.assertEqual(sorted(set(PARAM_SAVERS) - seen), [])


class WithNothingVouchedOneFixedNotice(unittest.TestCase):
    """Mientras el gate no puede avalar la configuración (un TPM que tarda), lo en vigor no tiene destinos de avisos:
    por los del fichero sale un aviso fijo sin datos, y otro al recuperarse; lo demás espera y sale entonces."""

    def setUp(self):
        import shutil
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": self.d, "ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(selfprotect._in_force_cache.update, held_since=None)
        selfprotect._in_force_cache["held_since"] = None

    def _in_force(self, vouched):
        with mock.patch.object(selfprotect.os.path, "exists", lambda p: True), \
                mock.patch.object(selfprotect, "_vouched_now", lambda: vouched), \
                mock.patch("sys.stderr"):
            return selfprotect.client_in_force({"notify": {"webhook_url": "https://x.example/h"}})

    def test_held_back_is_what_the_last_reading_had(self):
        self._in_force(None)
        self.assertTrue(selfprotect.held_back())
        self._in_force({"notify": {}})
        self.assertFalse(selfprotect.held_back())
        self._in_force(None)
        self._in_force("none")
        self.assertFalse(selfprotect.held_back())

    def test_the_gate_that_starts_does_not_say_it_misses_a_gate(self):
        for starts, said in ((False, 1), (True, 0)):
            with self.subTest(starts=starts), mock.patch.dict(selfprotect._in_force_cache, {"told": False}), \
                    mock.patch("builtins.print") as out:
                if starts:
                    selfprotect.own_gate_starts()
                self._in_force(None)
                self._in_force(None)
                self.assertEqual(out.call_count, said)
                self.assertTrue(selfprotect.held_back(), "lo que se puede usar no cambia")

    def test_the_dpkg_hook_does_not_say_it_while_arx_is_being_upgraded(self):
        real = selfprotect.os.path.exists
        for hook, upgrading, said in ((True, True, 0), (True, False, 1), (False, True, 1)):
            with self.subTest(hook=hook, upgrading=upgrading), \
                    mock.patch.dict(selfprotect._in_force_cache, {"told": False}), \
                    mock.patch.dict(os.environ, {"DPKG_HOOK_ACTION": "configure"} if hook else {}), \
                    mock.patch.object(selfprotect, "_vouched_now", lambda: None), \
                    mock.patch.object(selfprotect.os.path, "exists",
                                      lambda p, u=upgrading: u if p == selfprotect.UPGRADE_ACTIVE else True), \
                    mock.patch("builtins.print") as out:
                selfprotect.client_in_force({})
                self.assertEqual(out.call_count, said)
        self.assertIs(selfprotect.os.path.exists, real)

    def test_only_the_destinations_of_the_file(self):
        got = selfprotect.held_notice_cfg({"notify": {"telegram_chat_id": 5, "webhook_url": "https://x.example/h",
                                                      "telegram_api": "https://otro.example", "min_sev": "low"}})
        self.assertEqual(got, {"notify": {"telegram_chat_id": 5, "webhook_url": "https://x.example/h"}})
        self.assertEqual(selfprotect.held_notice_cfg({}), {"notify": {}})

    def _layer(self, held, disk=None):
        from arx.modules import guard
        if disk is not None:
            config.write_json(config.config_path(), disk)
        layer = guard.SlowLayer({}, {})
        sent, printed = [], []
        self.held = held
        p = [mock.patch.object(selfprotect, "held_back", lambda: self.held),
             mock.patch.object(guard.notify, "send", lambda text, cfg, **k: sent.append((text, cfg)) or {"webhook": "ok"}),
             mock.patch("builtins.print", lambda *a, **k: printed.append(" ".join(map(str, a))))]
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        return layer, sent, printed

    def test_one_fixed_notice_by_the_file_and_one_when_it_is_back(self):
        layer, sent, printed = self._layer(True, {"notify": {"webhook_url": "https://x.example/h",
                                                             "telegram_api": "https://otro.example"}})
        layer._held_notice(now=100.0)
        layer._held_notice(now=200.0)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], "⚠ Arx no puede comprobar su configuración: mira  sudo arx doctor")
        self.assertEqual(sent[0][1], {"notify": {"webhook_url": "https://x.example/h"}})
        self.assertEqual(len(printed), 1)
        layer._held_notice(now=100.0 + layer.HELD_NOTICE_EVERY_S + 1)   # si sigue, otra vez cada tanto
        self.assertEqual(len(sent), 2)
        self.held = False
        layer.cfg = {"notify": {"webhook_url": "https://avalado.example/h"}}
        layer._held_notice(now=300.0)
        self.assertEqual(sent[-1], ("✓ Arx vuelve a poder comprobar su configuración",
                                    {"notify": {"webhook_url": "https://avalado.example/h"}}))
        self.assertIn("vuelve a poder", printed[-1])
        layer._held_notice(now=400.0)
        self.assertEqual(len(sent), 3)

    def test_without_destinations_in_the_file_nothing_goes_out(self):
        layer, sent, printed = self._layer(True, {})
        layer._held_notice(now=1.0)
        self.assertEqual(sent, [])
        self.assertEqual(len(printed), 1)                                   # el journal, sí
        self.held = False
        layer._held_notice(now=2.0)
        self.assertEqual(sent, [])                                          # nada que recuperar por ningún canal

    def _deliver(self, held):
        from arx.modules import guard
        layer, sent, _printed = self._layer(held)
        deferred = []
        f = {"sev": "crit", "detail": "algo", "kind": "x"}
        with mock.patch.object(guard.notify, "defer_findings", lambda items: deferred.extend(items)):
            layer._deliver([(f, {"fp": "a", "new": True})], None, [], [])
        return deferred, sent

    def test_what_had_to_be_said_waits(self):
        deferred, sent = self._deliver(True)
        self.assertEqual([f["detail"] for f, _o in deferred], ["algo"])
        self.assertEqual(sent, [])

    def test_with_something_vouched_nothing_changes(self):
        deferred, _sent = self._deliver(False)
        self.assertEqual(deferred, [])

    def test_doctor_says_it(self):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "held_back", lambda: True):
            got = doctor.check_alerts({"cfg": {}, "now": None, "opts": {}})
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("aún no puede avalar", got["detail"])


if __name__ == "__main__":
    unittest.main()

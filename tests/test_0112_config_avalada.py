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

from arx import config  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
# quien lee config.json tal cual (load_config_disk), y por qué
DISK_READERS = {
    "config:load_config": "la propia lectura en vigor parte del disco",
    "accounts:init_superadmin": "edita: el alta del superadmin escribe accounts_since y require_key",
    "console.cli:_actions": "edita config.json",
    "export.cli:_add": "edita config.json", "export.cli:_rm": "edita config.json",
    "modules.canaryecho:known_reader": "edita config.json", "modules.canaryecho:trust": "edita config.json",
    "modules.config_cli:change": "arx config: edita config.json",
    "modules.gate:accept_habit": "edita config.json", "modules.gate_cli:_set": "arx gate: edita config.json",
    "modules.intel_cli:_set": "edita config.json", "modules.intel_cli:_crowdsec": "edita config.json",
    "modules.peers:cli": "edita config.json", "modules.ransomcanary:set_enabled": "edita config.json",
    "modules.selfprotect:run": "arx protect: edita config.json (y su estado enseña lo que no está avalado)",
    "modules.setup:_run": "setup enseña lo que hay en el fichero y lo escribe entero con su pase",
    "modules.vulns:run_cli": "edita config.json", "modules.witness:pair": "edita config.json",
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
        self.k = None
        self.by_hand(protect={"enabled": False})
        with mock.patch("sys.stderr") as err:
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


class OneReadingGuard(unittest.TestCase):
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
                if any(c.endswith(".load_config") for c in calls) and any(c.endswith("save_config") for c in calls):
                    seen.add(f"EDITA CON LO EN VIGOR {mod}:{fn.name}")
        self.assertEqual(sorted(seen - set(DISK_READERS)), [], "lo que decide, con load_config (lo en vigor)")
        self.assertEqual(sorted(set(DISK_READERS) - seen), [])


if __name__ == "__main__":
    unittest.main()

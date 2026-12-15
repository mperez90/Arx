"""0.1.2 · pista «cuentas» · revisión, bloque 3: reiniciar el gate, StopPolicy y quitar Arx con el gate parado
(S3, S4, O13 y la comprobación de StopPolicy que `None in {None}` dejaba sin efecto).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_gate import KEY, LKEY, _Gate, code_at  # noqa: E402


class _Restart(_Gate):
    def setUp(self):
        super().setUp()
        selfprotect._gate_seen.clear()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.clear)

    def restart_gate(self):
        """systemctl restart arx-gate: foto nueva, la del disco de ahora."""
        before = self.k.started if self.k else time.time()
        self.start()
        self.k.started = before + 5
        return self.ask({"op": "status"})

    def sweep(self):
        return selfprotect.gate_restart_findings(self.ask({"op": "status"}))


class S3_TheFingerprintCoversTheWholePhoto(_Restart):
    def forge_and_restart(self, change):
        self.start()
        self.sweep()
        self.by_hand(change)
        self.restart_gate()
        return self.sweep()

    def test_a_forged_seed(self):
        mine = accounts.seed_entropy(" ".join(accounts.new_seed("es")))
        f = self.forge_and_restart(lambda d: d["accounts"]["mperez"].update(seed=accounts._seed_hash(mine)))
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("crit", "self_tamper"))

    def test_the_superadmin_set_back_to_invited(self):
        f = self.forge_and_restart(lambda d: d["accounts"]["mperez"].update(
            status="invited", invite=accounts.hash_pw("ABCDEF123456"), invite_until=self.now + 3600))
        self.assertTrue(f)

    def test_a_totp_secret(self):
        self.start()
        self.sweep()
        sec = config.load_secrets()
        sec["accounts_totp"]["mperez"] = totp.new_secret()
        config.save_secrets(sec)
        self.restart_gate()
        self.assertTrue(self.sweep())


class S3_StopPolicyFollowsTheGateTheGuardianSaw(_Restart):
    def decide(self, policy):
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: False):
            return policy.decide()

    def test_a_window_opened_by_roots_own_accounts_after_a_restart_does_not_stop_arx(self):
        """La PoC: root borra las cuentas, crea su superadmin, reinicia el gate y abre la ventana con él. Hasta ahora
        decide() decía «unlocked» (además, `None in {None}` dejaba sin efecto la comprobación de la huella)."""
        self.start()
        policy = selfprotect.StopPolicy(config.load_config())
        self.sweep()
        os.unlink(config.config_dir() / "accounts.json")
        sec = config.load_secrets()
        sec["accounts_totp"] = {}
        config.save_secrets(sec)
        accounts._forget_gate()
        ok, why, self.secrets["root-boss"], _ = accounts.init_superadmin("root-boss", "x", "otra frase larga de verdad")
        self.assertTrue(ok, why)
        self.restart_gate()
        creds = self.login("root-boss", "otra frase larga de verdad", "maintain", "protect unlock", creds=True)
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertIsNone(self.decide(policy))
        self.assertTrue(self.sweep(), "y el barrido avisa en crítico")
        self.assertIsNone(self.decide(policy), "después del aviso tampoco: hasta que el guardián vuelva a arrancar")

    def test_the_owners_window_does_stop_it_also_after_a_clean_restart(self):
        self.start()
        policy = selfprotect.StopPolicy(config.load_config())
        self.sweep()
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertEqual(self.decide(policy), "unlocked")
        self.restart_gate()
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertEqual(self.decide(policy), "unlocked")


class S3_TheGuardianRemembersAcrossRestarts(_Restart):
    def test_the_last_fingerprint_is_kept_on_disk_and_compared_when_the_guardian_starts(self):
        self.start()
        self.sweep()
        selfprotect._gate_seen.update(started=None, accounts=None)       # el guardián se reinicia (actualización)
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["mperez"], "name": "intruso"}))
        self.restart_gate()
        f = self.sweep()
        self.assertEqual(f[0]["sev"], "crit")

    def test_the_first_time_it_says_which_accounts_it_took(self):
        self.start()
        f = self.sweep()
        self.assertEqual(f[0]["sev"], "high")
        self.assertIn("mperez", f[0]["detail"])
        self.assertEqual(self.sweep(), [])

    def test_the_witness_gets_it_in_every_beat_and_sees_a_restart_with_other_accounts(self):
        from arx.modules import witness_server as ws
        self.start()
        self.sweep()
        g1 = selfprotect.gate_beat()
        self.assertEqual(set(g1), {"started", "accounts", "files", "auth"})
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["mperez"], "name": "intruso"}))
        self.restart_gate()
        self.sweep()
        g2 = selfprotect.gate_beat()
        alerts = []
        w = ws.Witness.__new__(ws.Witness)
        w.alert = lambda a, sev, key, text, throttle=None: alerts.append((sev, text))
        w._gate_transition({"last": {"gate": g1}}, {"gate": g2})
        self.assertEqual(alerts[0][0], "crit")
        alerts.clear()
        w._gate_transition({"last": {"gate": g1}}, {"gate": {**g1, "accounts": "otra"}})   # misma vida: legítimo
        self.assertEqual(alerts, [])


class ON3_ATaintedGate(_Restart):
    """Verificación O-N3: tras un reinicio del gate con otras cuentas (también el camino documentado: recrear las cuentas
    perdidas y reiniciarlo), el guardián no acepta sus ventanas hasta reiniciarse, y con el bpf eso es un reinicio del
    servidor. Mientras, `protect unlock` decía «✓ Open… you can stop or restart Arx now»."""

    def taint(self):
        self.start()
        self.sweep()
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["luis"], "name": "intruso"}))
        self.restart_gate()
        self.assertTrue(self.sweep())
        self.assertTrue(selfprotect._gate_seen["tainted"])

    def decide(self, policy):
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: False):
            return policy.decide()

    def test_the_cli_says_so(self):
        self.taint()
        self.assertTrue(selfprotect.gate_tainted())
        self.assertIn("arx protect trust", selfprotect.tainted_text())

    def test_an_account_with_the_accounts_permission_trusts_it_again(self):
        self.taint()
        policy = selfprotect.StopPolicy(config.load_config())
        creds = self.login("mperez", KEY, "accounts", "protect trust", creds=True)
        self.assertTrue(self.ask({"op": "trust", **creds.gate})["ok"])
        f = self.sweep()
        self.assertEqual([x["sev"] for x in f], ["high"])
        self.assertIn("mperez", f[0]["detail"])
        self.assertFalse(selfprotect._gate_seen["tainted"])
        self.assertFalse(selfprotect.gate_tainted())
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
        self.assertEqual(self.decide(policy), "unlocked")

    def test_not_with_a_pass_for_something_else(self):
        self.taint()
        creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
        self.assertFalse(self.ask({"op": "trust", **creds.gate})["ok"])
        creds = self.login("mperez", KEY, "accounts", "account passwd", creds=True)
        self.assertFalse(self.ask({"op": "trust", **creds.gate})["ok"])
        self.sweep()
        self.assertTrue(selfprotect._gate_seen["tainted"])


class N5_TheWitnessKeepsWhatItSaw(_Restart):
    """Verificación S-N5 y S-N9/O-N8: root escribe cuentas suyas y su huella en gate-seen.json y lanza un reinstall
    (reinicia guardián y gate): el guardián no ve nada, y el testigo tampoco (el latido «starting» iba sin gate y
    sobrescribía el último con None). Igual con config/mode/pause o gate-auth.json escritos con el gate parado."""

    def witness(self):
        from arx.modules import witness_server as ws
        alerts = []
        w = ws.Witness.__new__(ws.Witness)
        w.alert = lambda a, sev, key, text, throttle=None: alerts.append((sev, text))
        return w, alerts

    def test_a_beat_without_gate_does_not_erase_the_last_one(self):
        from arx.modules import witness_server as ws
        a = {"last": {"gate": {"started": 1.0, "accounts": "aaaa"}}}
        p = {"state": "starting"}
        ws.Witness._keep_gate(a, p, {k: p.get(k) for k in ("state",)})
        last = ws.Witness._keep_gate(a, p, {"state": "starting", "gate": None})
        self.assertEqual(last["gate"], {"started": 1.0, "accounts": "aaaa"})

    def test_the_starting_beat_asks_the_gate(self):
        self.start()
        selfprotect._gate_seen.update(started=None, accounts=None)       # el guardián acaba de arrancar
        g = selfprotect.gate_beat(ask=True)
        self.assertEqual(g["started"], self.k.started)
        self.assertTrue(g["accounts"])

    def test_a_reinstall_with_roots_accounts_is_seen_by_the_witness(self):
        self.start()
        self.sweep()
        g1 = selfprotect.gate_beat()
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["luis"], "name": "intruso"}))
        self.restart_gate()
        selfprotect._gate_seen.update(started=None, accounts=None)       # reinstall: el guardián también se reinició
        g2 = selfprotect.gate_beat(ask=True)
        w, alerts = self.witness()
        w._gate_transition({"last": {"gate": g1}}, {"gate": g2})
        self.assertEqual(alerts[0][0], "crit")

    def test_config_written_while_the_gate_was_stopped(self):
        self.start()
        self.sweep()
        g1 = selfprotect.gate_beat(ask=True)
        cfg = config.load_config()
        cfg.setdefault("channels", {})["loosen"] = "code"
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.save_config(cfg)
        self.restart_gate()
        g2 = selfprotect.gate_beat(ask=True)
        w, alerts = self.witness()
        w._gate_transition({"last": {"gate": g1}}, {"gate": g2})
        self.assertTrue(alerts and alerts[0][0] in ("high", "crit"))

    def test_gate_auth_counters_set_back_while_it_was_stopped(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")              # un código usado: su contador sube
        g1 = selfprotect.gate_beat(ask=True)
        d = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        d["counters"] = {}
        d["governs"] = False
        config.write_json(config.state_dir() / accounts.GATE_STATE, d)
        self.restart_gate()
        g2 = selfprotect.gate_beat(ask=True)
        w, alerts = self.witness()
        w._gate_transition({"last": {"gate": g1}}, {"gate": g2})
        self.assertTrue(alerts and alerts[0][0] == "crit")

    def test_a_clean_restart_says_nothing(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")
        g1 = selfprotect.gate_beat(ask=True)
        self.restart_gate()
        g2 = selfprotect.gate_beat(ask=True)
        w, alerts = self.witness()
        w._gate_transition({"last": {"gate": g1}}, {"gate": g2})
        self.assertEqual(alerts, [])

    def test_the_gate_notices_a_foreign_write_to_its_state(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")
        d = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        d["counters"] = {}
        config.write_json(config.state_dir() / accounts.GATE_STATE, d)
        self.k.watch_auth_file()
        self.assertTrue(any(e["action"] == "self_state_tampered" and e.get("file") == "gate-auth.json"
                            for e in self.k.events))
        self.assertTrue(config.read_json(config.state_dir() / accounts.GATE_STATE, {}).get("counters"),
                        "y lo vuelve a escribir con lo que tiene")


class N1_EveryUnexplainedRestartOfTheGateIsTold(_Restart):
    """Verificación S-N1: reiniciar el gate es el primer paso para hacerse pasar por el guardián (sin gate no hay bpf).
    Con las mismas cuentas no avisaba nada. Un reinicio que no explica un arranque del guardián (el servidor, una
    actualización del paquete) se avisa."""

    def test_a_restart_while_the_guardian_runs(self):
        self.start()
        self.sweep()
        self.restart_gate()
        f = self.sweep()
        self.assertEqual([x["sev"] for x in f], ["high"])
        self.assertEqual(self.sweep(), [])

    def test_not_one_the_guardian_was_also_restarted_for(self):
        self.start()
        self.sweep()
        selfprotect._gate_seen.update(started=None, accounts=None)       # arranque del servidor o actualización
        self.restart_gate()
        self.assertEqual(self.sweep(), [])


class S3_TheVerifierStateSurvivesARestart(_Restart):
    def test_a_used_code_stays_used_and_a_wait_stays(self):
        self.start()
        self.now += 60
        code = code_at(self.secrets["mperez"], self.now)
        self.assertTrue(self.ask({"op": "authorize", "account": "mperez", "key": KEY, "code": code,
                                  "perm": "decide"})["ok"])
        for _ in range(5):
            self.ask({"op": "authorize", "account": "luis", "key": "no es la clave", "code": "000000",
                      "perm": "decide"})
        self.restart_gate()
        r = self.ask({"op": "authorize", "account": "mperez", "key": KEY, "code": code, "perm": "decide"})
        self.assertEqual(r["why"], "used")
        r = self.ask({"op": "authorize", "account": "luis", "key": LKEY, "code": "000000", "perm": "decide"})
        self.assertEqual(r["why"], "locked")

    def test_a_new_secret_starts_clean(self):
        """O13: tras recuperar la cuenta (secreto nuevo), los contadores y la espera de antes no se arrastran."""
        self.start()
        self.now += 60
        self.assertTrue(self.ask({"op": "authorize", "account": "mperez", "key": KEY,
                                  "code": code_at(self.secrets["mperez"], self.now), "perm": "decide"})["ok"])
        ok, why, secret, _ = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertTrue(ok, why)
        r = self.ask({"op": "authorize", "account": "mperez", "key": "otra clave bien larga",
                      "code": code_at(secret, self.now), "perm": "decide"})
        self.assertTrue(r["ok"], r)


class S4_RemovingArxWithTheGateStopped(_Restart):
    def quiet(self):
        from arx.modules import upgrade_permit as up
        return mock.patch.multiple(up, _record=lambda *a, **k: None, _notify=lambda *a: None)

    def test_in_the_guardian_that_saw_it_rule(self):
        from arx.modules import upgrade_permit as up
        self.start()
        self.assertTrue(accounts.gate_rules())
        self.k = None                                         # systemctl stop arx-gate
        os.unlink(config.config_dir() / "accounts.json")
        cfg = config.load_config()
        cfg.pop("accounts_since", None)
        config.save_config(cfg)
        with self.quiet():
            ok, why = up.check("remove")
        self.assertFalse(ok)
        self.assertIn("arx-gate", why)

    def test_in_a_new_process_the_mark_on_disk_says_it(self):
        from arx.modules import upgrade_permit as up
        self.start()
        self.k = None
        accounts._forget_gate()                               # el prerm: otro proceso, que nunca vio al gate
        os.unlink(config.config_dir() / "accounts.json")
        with self.quiet():
            self.assertFalse(up.check("remove")[0])

    def test_the_guardian_says_when_the_gate_goes_silent(self):
        self.start()
        self.sweep()
        self.k = None
        f = self.sweep()
        self.assertEqual(f[0]["sev"], "high")
        self.assertIn("arx-gate", f[0]["why"])
        self.assertEqual(self.sweep(), [], "una vez por caída")


if __name__ == "__main__":
    unittest.main()

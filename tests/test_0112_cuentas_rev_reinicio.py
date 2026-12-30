"""0.1.2 · pista «cuentas» · revisión, bloque 3: reiniciar el gate, StopPolicy y quitar Arx con el gate parado
(S3, S4, O13 y la comprobación de StopPolicy que `None in {None}` dejaba sin efecto).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import pathlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from test_0112_cuentas_gate import KEY, LKEY, _Gate, code_at  # noqa: E402
from test_0112_gate_vuelve import FakeSet  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class _Restart(_Gate):
    def setUp(self):
        super().setUp()
        selfprotect._gate_seen.clear()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.clear)

    def restart_gate(self, without_its_state: bool = False):
        """systemctl restart arx-gate: foto nueva, la del disco de ahora. `without_its_state`: con el estado del gate de
        antes también borrado (sin él, el gate no tiene con qué comparar el disco al arrancar: lo que sigue es lo que
        vigila el guardián)."""
        before = self.k.started if self.k else time.time()
        if without_its_state:   # y su llave: como un primer arranque (lo que sigue es lo que vigila el guardián)
            for name in (accounts.GATE_STATE, selfprotect.GATE_SEAL + ".tpmkey"):
                try:
                    os.unlink(config.state_dir() / name)
                except FileNotFoundError:
                    pass
        self.start()
        self.k.started = before + 5
        return self.ask({"op": "status"})

    def sweep(self):
        return selfprotect.gate_restart_findings(self.ask({"op": "status"}))


_ASK_GATE = selfprotect.ask_gate         # el cliente de verdad (_Gate lo cambia por el suyo)


class TheGateComesBackInTheMiddleOfAWindow(_Restart):
    """Un gate que atiende en su socket, su dueño abre la ventana, y systemctl restart arx-gate antes de que se cierre: el
    drop-in que quitó esa ventana se repone sin aviso, lo viera abierta el guardián o no."""

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(prefix="arx", dir="/tmp")          # corta: un socket admite 104 caracteres
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sock = os.path.join(self.d, "g.sock")
        for p in (mock.patch.object(selfprotect, "SOCK_DIR", self.d),
                  mock.patch.object(config, "run_dir", lambda: pathlib.Path(self.d)),
                  mock.patch.object(selfprotect, "_main_pid", lambda unit: self.pid),
                  mock.patch.object(selfprotect, "_peer_pid", lambda c: self.pid),
                  mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True),
                  mock.patch.object(selfprotect, "ask_gate", self.ask),
                  mock.patch.object(selfprotect, "_dropins_wanted", lambda: {os.path.join(self.d, "sin-drop-in"): ""}),
                  mock.patch.object(selfprotect, "write_dropin", lambda: True),
                  mock.patch.dict(selfprotect._dropin_doubt, {}, clear=True),
                  mock.patch.dict(selfprotect._seen_window, {"at": 0.0}),
                  mock.patch.dict(selfprotect._window_back, {"until": 0.0})):
            p.start()
            self.addCleanup(p.stop)

    def ask(self, req, timeout=None, path=None, limit=None):
        return _ASK_GATE(req, path=self.sock, timeout=10.0) if self.k is not None else None

    def gate(self, sec):
        """El gate arranca: lo que apuntó el que se paró, su foto, el conjunto que encuentra y su socket."""
        selfprotect.window_return_event()
        k = self.start()
        self.addCleanup(self.stop, k)
        k.sec = sec
        k._window_from_set()
        with mock.patch.object(selfprotect, "SOCK", self.sock), mock.patch.object(selfprotect, "other_gate", lambda p: None):
            self.assertTrue(k.serve(), k.why)
        return k

    @staticmethod
    def stop(k):
        s, k._server = k._server, None
        if s is not None:
            s.close()

    def dropin(self):
        return selfprotect._keep_dropin({"protect": {"enabled": True}})

    def test_its_dropin_comes_back_without_a_word(self):
        for kept in (True, False):                # con el conjunto que dejó el anterior, y con uno nuevo
            for seen in (True, False):
                with self.subTest(kept=kept, seen=seen):
                    selfprotect._seen_window["at"] = 0.0
                    selfprotect._window_back["until"] = 0.0
                    sec = FakeSet()
                    old = self.gate(sec)
                    creds = self.login("mperez", KEY, "maintain", "protect unlock", creds=True)
                    self.assertTrue(self.ask({"op": "unlock", **creds.gate})["ok"])
                    self.assertGreater(self.ask({"op": "status"})["unlocked_until"], time.time() + 60)
                    if seen:
                        self.assertEqual(self.dropin(), [])
                    if not kept:
                        selfprotect.window_stop_event(old)       # sin conjunto, lo dice la marca de la parada
                    self.stop(old)
                    new = self.gate(sec if kept else FakeSet())
                    st = self.ask({"op": "status"})
                    self.assertEqual((bool(st.get("unlocked_until")), st["window_known"]), (False, True))
                    self.assertEqual(st["last_window"], new.started)
                    self.assertEqual(self.dropin(), [])
                    self.stop(new)

    def test_without_a_window_it_is_said(self):
        self.stop(self.gate(FakeSet()))
        self.gate(FakeSet())
        self.assertEqual([f["kind"] for f in self.dropin()], ["self_tamper"])


class S3_TheFingerprintCoversTheWholePhoto(_Restart):
    def forge_and_restart(self, change):
        self.start()
        self.sweep()
        self.by_hand(change)
        self.restart_gate(without_its_state=True)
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
        self.restart_gate(without_its_state=True)
        self.assertTrue(self.sweep())


@_fakeproc.isolated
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
        with mock.patch.object(accounts, "governed_traces", lambda *a, **k: []):   # root sin la orden oficial (alta12: ella ya no crea otra primera cuenta)
            ok, why, self.secrets["root-boss"], _ = accounts.init_superadmin("root-boss", "x", "otra frase larga de verdad")
        self.assertTrue(ok, why)
        self.restart_gate(without_its_state=True)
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
        self.restart_gate(without_its_state=True)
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
        self.assertEqual(set(g1), {"started", "accounts", "files", "auth", "runs"})
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["mperez"], "name": "intruso"}))
        self.restart_gate(without_its_state=True)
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


class _Tainted(_Restart):
    """Ayudantes: un gate del que el guardián dejó de fiarse."""

    def taint(self):
        self.start()
        self.sweep()
        self.by_hand(lambda d: d["accounts"].__setitem__("intruso", {**d["accounts"]["luis"], "name": "intruso"}))
        self.restart_gate(without_its_state=True)
        self.assertTrue(self.sweep())
        self.assertTrue(selfprotect._gate_seen["tainted"])

    def decide(self, policy):
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: False):
            return policy.decide()


@_fakeproc.isolated
class ON3_ATaintedGate(_Tainted):
    """Verificación O-N3: tras un reinicio del gate con otras cuentas (también el camino documentado: recrear las cuentas
    perdidas y reiniciarlo), el guardián no acepta sus ventanas hasta reiniciarse, y con el bpf eso es un reinicio del
    servidor. Mientras, `protect unlock` decía «✓ Open… you can stop or restart Arx now»."""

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



ROOTPW = "otra frase larga que sabe root"


class _RootsGate(_Tainted):
    """Ayudantes: root se hace un gate con sus propias cuentas."""

    def roots_gate(self):
        self.start()
        with self.as_guardian():
            self.sweep()
        os.unlink(config.config_dir() / "accounts.json")
        sec = config.load_secrets()
        sec["accounts_totp"] = {}
        config.save_secrets(sec)
        with mock.patch.dict(accounts._GATE, {"seen": False, "grant": None}), \
                mock.patch.object(accounts, "gate_rules", lambda: False), mock.patch.object(accounts, "governed_traces", lambda *a, **k: []):
            ok, why, secret, _seed = accounts.init_superadmin("intruso", "x", ROOTPW)
        self.assertTrue(ok, why)
        self.secrets["intruso"] = secret
        self.restart_gate(without_its_state=True)

    def unlocked(self):
        creds = self.login("intruso", ROOTPW, "maintain", "protect unlock", creds=True)
        self.ask({"op": "unlock", **creds.gate})
        return self.decide(selfprotect.StopPolicy(config.load_config())) == "unlocked"


@_fakeproc.isolated
class VF_N2_OnlyAnAccountFromBeforeVouches(_RootsGate):
    """Verificación final N2 (poc_trust.py): root borra las cuentas, crea un superadmin suyo, reinicia el gate (el
    guardián lo marca «tainted»), responde de él con SU cuenta (`arx protect trust`) y abre la ventana: StopPolicy decía
    «unlocked». Solo puede responder una cuenta que el guardián vio en el gate de antes, con una credencial de entonces."""

    def test_roots_own_account_cannot_vouch(self):
        self.roots_gate()
        with self.as_guardian():
            self.assertTrue(any(x["sev"] == "crit" for x in self.sweep()))     # tainted, y se lo dice al gate
        self.assertTrue(self.ask({"op": "status"})["distrusted"])
        creds = self.login("intruso", ROOTPW, "accounts", "protect trust", creds=True)
        self.assertEqual(self.ask({"op": "trust", **creds.gate}), {"ok": False, "why": "unknown"})
        with self.as_guardian():
            self.sweep()
        self.assertTrue(selfprotect._gate_seen["tainted"])
        self.assertFalse(self.unlocked())

    def test_the_guardian_refuses_it_too_if_the_gate_was_not_told(self):
        """Defensa en profundidad: el gate sin la lista (el guardián no llegó a decírsela) da el pase, y el guardián, que
        recuerda de quién se fiaba, no lo acepta."""
        self.roots_gate()
        self.sweep()                                   # como la CLI: «distrust» solo lo acepta del guardián
        self.assertFalse(self.ask({"op": "status"})["distrusted"])
        creds = self.login("intruso", ROOTPW, "accounts", "protect trust", creds=True)
        self.assertTrue(self.ask({"op": "trust", **creds.gate})["ok"])
        f = self.sweep()
        self.assertEqual([x["sev"] for x in f], ["crit"])
        self.assertIn("intruso", f[0]["detail"])
        self.assertTrue(selfprotect._gate_seen["tainted"])
        self.assertFalse(self.unlocked())

    def test_an_account_from_before_still_can(self):
        self.taint()
        with self.as_guardian():
            self.sweep()
        creds = self.login("mperez", KEY, "accounts", "protect trust", creds=True)
        self.assertTrue(self.ask({"op": "trust", **creds.gate})["ok"])
        self.assertTrue(self.ask({"op": "status"})["trusted"]["checked"])
        self.assertEqual([x["sev"] for x in self.sweep()], ["high"])
        self.assertFalse(selfprotect._gate_seen["tainted"])

    def test_a_subadmin_cannot(self):
        self.taint()
        creds = self.login("luis", LKEY, "accounts", "protect trust", creds=True)
        self.assertEqual(self.ask({"op": "trust", **creds.gate}), {"ok": False, "why": "account"})

    def test_restarting_the_guardian_does_not_clear_it(self):
        """Un reinicio del guardián no lo borra: lo que el guardián dejó dicho vive en la memoria del gate, y el fichero
        de estado no basta para fiarse."""
        self.roots_gate()
        with self.as_guardian():
            self.sweep()
        selfprotect._gate_seen.clear()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        config.write_json(config.state_dir() / selfprotect.GATE_SEEN, {"started": 1, "accounts": "x", "tainted": False})
        with self.as_guardian():
            self.sweep()
        self.assertTrue(selfprotect._gate_seen["tainted"])
        creds = self.login("intruso", ROOTPW, "accounts", "protect trust", creds=True)
        self.assertFalse(self.ask({"op": "trust", **creds.gate})["ok"])

    def test_restarting_the_gate_again_does_not_clear_it(self):
        self.roots_gate()
        with self.as_guardian():
            self.sweep()
        self.restart_gate()                            # sin la lista en memoria
        with self.as_guardian():
            self.sweep()
        self.assertTrue(self.ask({"op": "status"})["distrusted"])          # el guardián se la vuelve a decir
        creds = self.login("intruso", ROOTPW, "accounts", "protect trust", creds=True)
        self.assertEqual(self.ask({"op": "trust", **creds.gate})["why"], "unknown")


@_fakeproc.isolated
class VF2_TaintSurvivesBothRestarting(_RootsGate):
    """Verificación de 7db36d6 (test_probe_n2.py): el guardián se reinicia (el núcleo lo mata por memoria) y, mientras
    systemd espera RestartSec, root reinicia el gate otra vez: el gate pierde lo que el guardián le dijo, el fichero
    gate-seen.json dice otro arranque del gate, y el guardián nuevo volvía a fiarse sin un aviso. Lo mismo con una
    actualización normal del paquete (reinicia los dos)."""

    def guardian_restarts(self):
        selfprotect._gate_seen.clear()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)

    def test_both_restarting_in_the_same_boot_stays_tainted(self):
        self.roots_gate()
        with self.as_guardian():
            self.sweep()
        self.guardian_restarts()
        self.restart_gate()
        with self.as_guardian():
            self.sweep()
        self.assertTrue(selfprotect._gate_seen["tainted"])
        self.assertTrue(self.ask({"op": "status"})["distrusted"])
        creds = self.login("intruso", ROOTPW, "accounts", "protect trust", creds=True)
        self.assertEqual(self.ask({"op": "trust", **creds.gate}).get("why"), "unknown")
        self.assertFalse(self.unlocked())

    def test_an_edited_gate_seen_is_noticed_and_changes_nothing(self):
        self.roots_gate()
        with self.as_guardian():
            self.sweep()
        self.guardian_restarts()
        self.restart_gate()
        config.write_json(config.state_dir() / selfprotect.GATE_SEEN, {"started": 1, "accounts": "x", "tainted": False})
        with self.as_guardian():
            f = self.sweep()
        self.assertTrue(any(x["sev"] == "crit" and "gate-seen.json" in x["detail"] for x in f))
        self.assertTrue(selfprotect._gate_seen["tainted"])

    def test_a_restart_of_the_server_is_the_way_out(self):
        self.roots_gate()
        with self.as_guardian():
            self.sweep()
        self.guardian_restarts()
        self.restart_gate()
        with mock.patch.object(selfprotect, "_boot_id", lambda: "otro-arranque"), self.as_guardian():
            f = self.sweep()
        self.assertFalse(selfprotect._gate_seen["tainted"])
        self.assertFalse(any("gate-seen.json" in x["detail"] for x in f))

    def unwritable(self):
        real = config.write_json

        def write(path, *a, **k):
            if str(path).endswith(selfprotect.GATE_SEEN):
                raise config.NotYet(1, "leaving", str(path))
            return real(path, *a, **k)
        return mock.patch.object(config, "write_json", write)

    def test_what_could_not_be_written_is_not_sealed_as_written(self):
        with self.as_guardian():
            self.sweep()
        self.restart_gate()
        with self.as_guardian():
            self.sweep()
        self.restart_gate()
        with self.unwritable(), self.as_guardian():
            self.sweep()
        self.assertTrue(selfprotect._gate_seen["unsaved"])
        self.guardian_restarts()
        with self.as_guardian():
            f = self.sweep()
        self.assertFalse(any("gate-seen.json" in x["detail"] for x in f), f)

    def test_and_it_is_written_in_the_next_round(self):
        with self.as_guardian():
            self.sweep()
        self.restart_gate()
        with self.unwritable(), self.as_guardian():
            self.sweep()
        with self.as_guardian():
            self.sweep()
        self.assertFalse(selfprotect._gate_seen["unsaved"])
        saved = config.read_json(config.state_dir() / selfprotect.GATE_SEEN, {})
        self.assertEqual(saved["started"], selfprotect._gate_seen["started"])
        self.assertEqual(selfprotect._last_seen_record()["seal"], selfprotect._seen_seal(saved))

    def test_no_longer_trusting_the_gate_is_sealed_even_if_not_written(self):
        with self.as_guardian():
            self.sweep()
        self.restart_gate()
        with self.as_guardian():
            self.sweep()
        before = selfprotect._last_seen_record()["seal"]
        with self.unwritable(), self.as_guardian():
            selfprotect._gate_seen["tainted"] = True
            selfprotect._save_seen()
            selfprotect._save_seen()
        rec = selfprotect._last_seen_record()
        self.assertEqual((rec["seal"], rec["tainted"]), (before, True))
        self.guardian_restarts()
        with self.as_guardian():
            f = self.sweep()
        self.assertTrue(selfprotect._gate_seen["tainted"])
        self.assertFalse(any("gate-seen.json" in x["detail"] for x in f), f)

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
        self.restart_gate(without_its_state=True)
        selfprotect._gate_seen.update(started=None, accounts=None)       # reinstall: el guardián también se reinició
        g2 = selfprotect.gate_beat(ask=True)
        w, alerts = self.witness()
        w._gate_transition({"last": {"gate": g1}}, {"gate": g2})
        self.assertEqual(alerts[0][0], "crit")

    def test_config_written_while_the_gate_was_stopped(self):
        self.start()
        self.sweep()
        g1 = selfprotect.gate_beat(ask=True)
        cfg = config.load_config_disk()
        cfg.setdefault("channels", {})["loosen"] = "code"
        with mock.patch.dict(accounts._GATE, {"seen": False}):
            config.save_config(cfg)
        self.restart_gate(without_its_state=True)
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
    """Verificación S-N1: con las mismas cuentas, un reinicio del gate no avisaba nada. Un reinicio que no explica un
    arranque del guardián (el servidor, una actualización del paquete) se avisa."""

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


class TheFirstLookAtItsAccounts(_Restart):
    """La primera vez que el guardián mira un gate con cuentas: las recién creadas por Arx se dicen de información; las
    que estaban de antes, o de las que no consta quién las creó, alto."""

    ALL = ("ana", "luis", "mperez")

    def created(self, *names, ago: float = 5.0):
        at = datetime.fromtimestamp(time.time() - ago, timezone.utc).isoformat()
        return [{"kind": "account_created", "account": n, "at": at} for n in names]

    def first(self, recs):
        from arx.modules import logchain
        self.start()
        real = logchain.records

        def records(path, kinds, *a, **k):
            if "account_created" not in kinds:
                return real(path, kinds, *a, **k)
            if isinstance(recs, Exception):
                raise recs
            return recs
        with mock.patch.object(selfprotect, "ask_gate", self.ask), mock.patch.object(logchain, "records", records):
            return [f for f in self.sweep() if f["kind"] == "self_accounts"]

    def test_just_created_is_information(self):
        out = self.first(self.created(*self.ALL))
        self.assertEqual([f["sev"] for f in out], ["info"])
        self.assertIn("ana, luis, mperez", out[0]["detail"])
        self.assertIn("arx account remove", out[0]["why"])

    def test_told_once(self):
        self.assertEqual(len(self.first(self.created(*self.ALL))), 1)
        with mock.patch.object(selfprotect, "ask_gate", self.ask):
            self.assertEqual(self.sweep(), [])

    def test_what_is_not_known_to_be_new_stays_high(self):
        for name, recs in (("sin registro", []), ("falta una", self.created("mperez", "luis")),
                           ("de antes", self.created(*self.ALL, ago=2 * 3600)),
                           ("del futuro", self.created(*self.ALL, ago=-600)),
                           ("sin hora", [{"account": n} for n in self.ALL]),
                           ("ilegible", OSError(5, "registro"))):
            with self.subTest(name):
                self.assertFalse(selfprotect._just_created([]))
                selfprotect._gate_seen.clear()
                selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
                with mock.patch.object(selfprotect, "_load_seen", lambda: None), \
                        mock.patch.object(selfprotect, "_last_seen_record", lambda: None):
                    self.assertEqual([f["sev"] for f in self.first(recs)], ["high"])

    def test_with_a_sealed_record_from_before_it_stays_high(self):
        with mock.patch.object(selfprotect, "_last_seen_record", lambda: {"seal": "x"}):
            self.assertEqual([f["sev"] for f in self.first(self.created(*self.ALL))], ["high"])

    def test_the_record_that_arx_writes_is_the_one_it_looks_for(self):
        from arx.modules import response
        self.assertFalse(selfprotect._just_created(["nueva"]))
        response.record({"kind": "account_created", "sev": "info", "detail": "nueva", "account": "nueva"})
        self.assertTrue(selfprotect._just_created(["nueva"]))
        self.assertFalse(selfprotect._just_created(["nueva", "otra"]))
        self.assertFalse(selfprotect._just_created(["nueva"], now=time.time() + 2 * 3600))


class TheAccountsItStartedWith(_Restart):
    """Un cambio de cuentas hecho a través del gate, entre dos barridos, no es haber vuelto con otras."""

    def add_one(self):
        """Otra cuenta, tomada por el gate con quien puede."""
        self.by_hand(lambda d: d["accounts"].update(nueva=dict(d["accounts"]["luis"])))
        self.k.accts = accounts.snapshot(held=self.k.accts["secrets"])
        self.k._persist_auth()

    def new_guard(self):
        selfprotect._gate_seen.update(started=None, accounts=None)

    def test_changed_after_both_restarted_and_before_the_first_sweep(self):
        self.start()
        self.sweep()
        self.new_guard()
        self.restart_gate()
        self.add_one()
        self.assertEqual(self.sweep(), [])
        self.assertEqual(selfprotect._load_seen()["accounts"], self.ask({"op": "status"})["accounts"])

    def test_with_the_guard_running_it_is_only_a_restart(self):
        self.start()
        self.sweep()
        self.restart_gate()
        self.add_one()
        st = self.ask({"op": "status"})
        self.assertTrue(selfprotect.gate_trusted(st), "sus órdenes valen también antes del barrido")
        self.assertEqual([f["sev"] for f in self.sweep()], ["high"])
        self.assertFalse(selfprotect._gate_seen["tainted"])

    def test_changed_and_restarted_at_once_with_the_guard_told_of_the_change(self):
        self.start()
        self.sweep()
        self.add_one()
        with mock.patch.object(selfprotect, "ask_gate", self.ask):
            selfprotect.follow_accounts()
        self.new_guard()
        self.restart_gate()
        self.assertEqual(self.sweep(), [])

    def test_a_gate_that_leaves_waits_until_the_guard_has_noted_the_change(self):
        guard = {"pid": 4242}
        with mock.patch.object(selfprotect, "ask_gate", self.ask), \
                mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "is_service", lambda pid: True), \
                mock.patch.object(selfprotect, "known_main", lambda unit: guard["pid"]):
            self.start()
            self.assertTrue(self.k.wait_followed(0.0), "nada ha cambiado desde que arrancó")
            self.sweep()
            self.assertEqual(self.k._accounts_followed, self.ask({"op": "status"})["accounts"])
            self.add_one()
            self.assertFalse(self.k.wait_followed(0.0), "el guardián aún no lo sabe")
            self.k.events = []
            self.assertFalse(self.k.wait_followed(0.12))
            self.assertEqual([e["action"] for e in self.k.events], ["self_accounts_follow"], "se lo pide, una vez")
            self.assertIn(b'"action": "self_accounts_follow"', gate.ACCOUNT_ACTIONS)
            with mock.patch.object(selfprotect, "shutting_down", lambda: True):
                began = time.monotonic()
                self.assertFalse(self.k.wait_followed(20.0), "en un apagado no se espera")
                self.assertLess(time.monotonic() - began, 10.0)
            t = threading.Timer(0.2, selfprotect.follow_accounts)
            t.start()
            try:
                self.assertTrue(self.k.wait_followed(20.0))
            finally:
                t.join()
            self.by_hand(lambda d: d["accounts"].update(otra=dict(d["accounts"]["luis"])))
            self.k.accts = accounts.snapshot(held=self.k.accts["secrets"])
            guard["pid"] = None
            began = time.monotonic()
            self.assertFalse(self.k.wait_followed(20.0), "sin guardián no hay a quién esperar")
            self.assertLess(time.monotonic() - began, 10.0)

    def test_the_guard_says_it_once_for_each_change(self):
        said = []

        def ask(req, **kw):
            if req.get("op") == "accounts_followed":
                said.append(req["accounts"])
            return self.ask(req)
        with mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect, "is_service", lambda pid: True):
            self.start()
            self.sweep()
            self.sweep()
            self.assertEqual(len(said), 1)
            self.add_one()
            self.sweep()
            self.sweep()
            self.assertEqual(len(said), 2)
            st = {k: v for k, v in self.ask({"op": "status"}).items() if k != "accounts_followed"}
            selfprotect.gate_restart_findings(st)          # un gate de antes, que no lo pregunta
        self.assertEqual(len(said), 2)

    def test_what_that_thread_finds_is_for_the_sweep(self):
        self.addCleanup(selfprotect._seen_early.clear)
        self.start()
        self.sweep()
        self.restart_gate()
        with mock.patch.object(selfprotect, "ask_gate", self.ask):
            selfprotect.follow_accounts()
            self.assertEqual([f["sev"] for f in selfprotect._seen_early], ["high"])
            self.assertEqual([f["fp_key"].split("|")[1] for f in selfprotect.keep_dropin(None)
                              if f["kind"] == "self_tamper"], ["gate_restart"])
        self.assertEqual(selfprotect._seen_early, [])

    def test_changed_with_the_gate_stopped_it_is_still_critical(self):
        for how in ("sweep", "thread"):
            with self.subTest(how=how):
                self.start()
                self.sweep()
                self.by_hand(lambda d: d["accounts"]["mperez"].update(
                    seed=accounts._seed_hash(accounts.seed_entropy(" ".join(accounts.new_seed("es"))))))
                self.restart_gate(without_its_state=True)
                self.assertFalse(selfprotect.gate_trusted(self.ask({"op": "status"})))
                if how == "thread":
                    with mock.patch.object(selfprotect, "ask_gate", self.ask):
                        selfprotect.follow_accounts()
                    found, selfprotect._seen_early[:] = list(selfprotect._seen_early), []
                else:
                    found = self.sweep()
                self.assertEqual([(f["sev"], f["kind"]) for f in found], [("crit", "self_tamper")])
                self.assertTrue(selfprotect._gate_seen["tainted"])
                selfprotect._gate_seen.update(started=None, accounts=None, tainted=False)
                (config.state_dir() / selfprotect.GATE_SEEN).unlink()

    def _first_code(self, name="mperez", key=KEY):
        """La cuenta pendiente da su primer código bueno: el gate la activa y quien lo pidió la apunta en disco."""
        self.now += 60
        r = self.ask({"op": "authorize", "account": name, "key": key, "code": code_at(self.secrets[name], self.now),
                      "perm": "decide"})
        self.assertTrue(r["ok"], r)
        self.by_hand(lambda d: d["accounts"][name].update(status="active"))

    def _pending(self, *names):
        self.by_hand(lambda d: [d["accounts"][n].update(status="pending") for n in names])
        self.start()
        self.sweep()

    def _judged(self, **k):
        """(lo que dice el barrido, si se fía, si el gate vio cambiado su estado) tras un reinicio del gate con el
        guardián en las cuentas de antes."""
        self.restart_gate(**k)
        trusted = selfprotect.gate_trusted(self.ask({"op": "status"}))
        return ({f["fp_key"].split("|")[1] for f in self.sweep() if f["kind"] == "self_tamper"}, trusted,
                "self_state_tampered" in [e["action"] for e in self.k.events])

    def test_a_first_good_code_just_before_the_restart_is_the_same_accounts(self):
        self._pending("mperez")
        self._first_code()
        self.assertNotIn("accounts_first", self.ask({"op": "status"}))
        self.assertEqual(self._judged(), ({"gate_restart"}, True, False))
        self.assertFalse(selfprotect._gate_seen["tainted"])

    def test_two_first_codes_in_a_row_too(self):
        self._pending("mperez", "luis")
        self._first_code()
        self._first_code("luis", LKEY)
        self.assertEqual(self._judged(), ({"gate_restart"}, True, False))

    def test_anything_else_with_it_is_other_accounts(self):
        for what in ("no state", "back to pending", "another field"):
            with self.subTest(what=what):
                self._pending("mperez")
                self._first_code()
                if what == "back to pending":
                    self.by_hand(lambda d: d["accounts"]["mperez"].update(status="pending"))
                    selfprotect._gate_seen.update(accounts=selfprotect._accounts_print(self.k.accts))
                elif what == "another field":
                    self.by_hand(lambda d: d["accounts"]["mperez"].update(
                        seed=accounts._seed_hash(accounts.seed_entropy(" ".join(accounts.new_seed("es"))))))
                said, trusted, tampered = self._judged(without_its_state=what == "no state")
                self.assertFalse(trusted)
                self.assertTrue(tampered or "gate_accounts" in said, (said, tampered))
                selfprotect._gate_seen.update(started=None, accounts=None, tainted=False)
                (config.state_dir() / selfprotect.GATE_SEEN).unlink(missing_ok=True)

    def test_a_first_code_that_could_not_be_sealed_leaves_no_step(self):
        self._pending("mperez")
        self.now += 60
        with mock.patch.object(self.k, "_persist_auth", lambda **k: False):
            self.ask({"op": "authorize", "account": "mperez", "key": KEY,
                      "code": code_at(self.secrets["mperez"], self.now), "perm": "decide"})
        self.assertNotIn("activated", self.k.auth)

    def test_the_start_is_said_once_its_secrets_are_there(self):
        self.start()
        first = self.ask({"op": "status"})
        self.assertEqual(first["accounts_start"], first["accounts"])
        k = self.k
        del k._accounts_start
        k.totp_wait = True
        k._note_start_accounts()
        self.assertNotIn("accounts_start", self.ask({"op": "status"}))
        k.totp_wait = False
        k._note_start_accounts()
        self.assertEqual(self.ask({"op": "status"})["accounts_start"], first["accounts"])


@_fakeproc.isolated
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
        cfg = config.load_config_disk()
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
        self.assertEqual(self.sweep(), [], "B111a: un reinicio normal no es una caída")
        selfprotect._gate_seen["silent_since"] = time.monotonic() - selfprotect.GATE_SILENT_GRACE_S - 1
        f = self.sweep()
        self.assertEqual(f[0]["sev"], "high")
        self.assertIn("arx-gate", f[0]["why"])
        self.assertEqual(self.sweep(), [], "una vez por caída")


if __name__ == "__main__":
    unittest.main()


class V0c8_TheSealIsFoundInTheWholeLog(unittest.TestCase):
    """Verificación de 0c8abc4, punto 4: el sello de gate-seen.json se buscaba en los últimos 2 MiB del registro."""

    def setUp(self):
        import shutil
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "incidents.jsonl")
        p = mock.patch("arx.modules.response._incidents_path", lambda: self.path)
        p.start()
        self.addCleanup(p.stop)

    def test_behind_many_megabytes_of_other_records(self):
        import json
        with open(self.path, "w") as f:
            f.write(json.dumps({"kind": "self_gate_seen", "seal": "viejo", "tainted": False}) + "\n")
            f.write(json.dumps({"kind": "self_gate_seen", "seal": "este", "tainted": True}) + "\n")
            filler = json.dumps({"kind": "other", "detail": "x" * 900}) + "\n"
            for _ in range(5000):                       # ~4,5 MiB después del sello
                f.write(filler)
        with mock.patch.object(selfprotect, "SEEN_SCAN_CHUNK", 65536):
            rec = selfprotect._last_seen_record()
        self.assertEqual(rec["seal"], "este")

    def test_a_line_across_two_chunks(self):
        import json
        line = json.dumps({"kind": "self_gate_seen", "seal": "partido", "pad": "y" * 3000})
        with open(self.path, "w") as f:
            f.write("z" * 1000 + "\n" + line + "\n" + "w" * 500 + "\n")
        with mock.patch.object(selfprotect, "SEEN_SCAN_CHUNK", 1024):
            self.assertEqual(selfprotect._last_seen_record()["seal"], "partido")

    def test_none_without_a_seal(self):
        with open(self.path, "w") as f:
            f.write('{"kind": "other"}\n')
        self.assertIsNone(selfprotect._last_seen_record())

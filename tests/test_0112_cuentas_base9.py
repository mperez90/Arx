"""0.1.2 · la base de lo que una orden escribe, novena revisión (W1-W4, el caso estrecho y el testigo): con o sin TPM,
el gate se queda con lo que avaló; el secreto del código es el suyo; tras bajar o quitar con permiso se toma el disco;
el gate arranca y sigue con la configuración avalada; la migración pide la instalación de verdad; un anuncio que no
llegó a un gate que se reiniciaba lo reenvía el guardián; el testigo sabe de lo sellado; y sin el estado del gate (W5),
un aviso crítico y nada que afloje.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, state_migrate, tpmseal  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
from test_0112_cuentas_base7 import as_tpm  # noqa: E402

START = selfprotect.START_GRACE_S + 1


class _Restart(_Gate):
    def _tpm(self, tpm):
        return as_tpm() if tpm else mock.patch.object(tpmseal, "state_open", tpmseal.state_open)

    def restart(self, tpm=False):
        with self._tpm(tpm):
            self.k = selfprotect.Keeper(selfprotect.gate_config())
        accounts._forget_gate()
        return self.k

    def sealed_once(self, tpm=False):
        with self._tpm(tpm):
            self.start()
            self.k._persist_auth()

    def stopped(self):
        return [e for e in self.k.events if e.get("action") == "self_state_tampered" and e.get("while_stopped")]


class W1TheCodeSecretIsTheGatesOwn(_Restart):
    def test_with_the_accounts_changed_while_stopped_the_secret_held_by_the_gate_wins(self):
        for tpm in (False, True):
            with self.subTest(tpm=tpm):
                self.sealed_once(tpm=tpm)
                mine = dict(self.k.accts["secrets"])
                sec = config.load_secrets()
                sec["accounts_totp"] = {"mperez": "JBSWY3DPEHPK3PXP" * 2}          # otro, puesto en secrets.json
                config.save_secrets(sec)
                p = accounts._path()
                d = json.loads(p.read_text())
                d["accounts"]["luis"]["perms"] = ["read"]                         # y las cuentas, tocadas
                p.write_text(json.dumps(d))
                with self._tpm(tpm):
                    self.k = selfprotect.Keeper(selfprotect.gate_config())
                    self.k._held_start = dict(mine)                               # lo que guarda el gate en su sitio
                    self.k.accts = {"accounts": {}, "secrets": {}, "doc": {}}
                    self.k._accounts_against_seal()
                self.assertEqual(self.k.accts["secrets"]["mperez"], mine["mperez"])


class W2AfterGoingBackOrRemovingWithAPermit(_Restart):
    def _permit_used(self, what="downgrade"):
        self.k.permits[what] = {"what": what, "to": "0.1.1.1" if what == "downgrade" else None, "by": "mperez",
                                "until": __import__("time").time() + 600, "used_at": None, "gate": True}
        self.assertTrue(self.ask({"op": "permit_check", "what": what, "to": "0.1.1.1"})["permit"])

    def test_the_next_start_takes_the_disk_and_seals_it_again(self):
        for tpm in (False, True):
            with self.subTest(tpm=tpm):
                self.sealed_once(tpm=tpm)
                with self._tpm(tpm):
                    self._permit_used()
                d = json.loads(accounts._path().read_text())
                d["accounts"]["mperez"]["pw"] = accounts.hash_pw("una frase nueva tras el incidente")
                accounts._path().write_text(json.dumps(d))                       # lo cambiado en la otra versión
                self.restart(tpm=tpm)
                self.assertEqual(self.stopped(), [])
                self.watch()
                self.watch(after=START)
                self.assertEqual(self.stopped(), [])
                self.now += 60
                self.assertEqual(self.login("mperez", "una frase nueva tras el incidente", "accounts",
                                            "account passwd"), "mperez")
                self.restart(tpm=tpm)                                             # y la marca se gastó
                self.assertNotIn("reseal", json.loads((config.state_dir() / accounts.GATE_STATE).read_text()))
                d = json.loads(accounts._path().read_text())
                d["accounts"]["luis"]["perms"] = ["read", "decide", "configure"]
                accounts._path().write_text(json.dumps(d))
                self.restart(tpm=tpm)
                self.assertNotIn("configure", self.k.accts["accounts"]["luis"].get("perms") or [])
                d["accounts"]["luis"]["perms"] = ["read", "decide"]
                accounts._path().write_text(json.dumps(d))

    def test_also_after_removing_with_a_permit(self):
        self.sealed_once()
        self._permit_used("remove")
        cfg = json.loads(config.config_path().read_text())
        cfg.setdefault("channels", {})["loosen"] = "code"
        config.config_path().write_text(json.dumps(cfg))
        self.restart()
        self.assertEqual(self.k.files["config"].get("channels"), {"loosen": "code"})
        self.assertEqual(self.stopped(), [])


class W4TheGateRunsWithWhatItVouchedFor(_Restart):
    def _loosened_while_stopped(self, tpm):
        self.sealed_once(tpm=tpm)
        p = config.config_path()
        d = json.loads(p.read_text())
        d["protect"] = {"enabled": False}
        d["gate"] = {"mode": "off"}
        p.write_text(json.dumps(d))

    def test_it_starts_with_self_protection_on(self):
        for tpm in (False, True):
            with self.subTest(tpm=tpm):
                self._loosened_while_stopped(tpm)
                got = {}

                class Started(Exception):
                    pass

                def effective_mode(cfg):
                    got["cfg"] = cfg
                    raise Started
                with self._tpm(tpm), mock.patch.object(gate.sys, "platform", "linux"), \
                        mock.patch.object(gate, "effective_mode", effective_mode):
                    with self.assertRaises(Started):
                        gate.run_service()
                self.assertTrue(selfprotect.settings(got["cfg"])["enabled"])
                self.assertNotEqual((got["cfg"].get("gate") or {}).get("mode"), "off")
                self.restart(tpm=tpm)
                self.assertTrue(selfprotect.settings(self.k.cfg)["enabled"])

    def test_the_loop_keeps_applying_the_vouched_configuration(self):
        self.sealed_once()
        self.watch()
        p = config.config_path()
        d = json.loads(p.read_text())
        d["protect"] = {"enabled": False}
        p.write_text(json.dumps(d))                                               # a mano, con el gate en marcha
        self.watch()
        applied = self.k.config_in_force({})
        self.assertTrue(selfprotect.settings(applied)["enabled"])

    def test_without_accounts_the_loop_follows_the_disk(self):
        self.start()
        self.k.accts = {"accounts": {}, "secrets": {}, "doc": {}}
        d = json.loads(config.config_path().read_text())
        d["lang"] = "en"
        config.config_path().write_text(json.dumps(d))
        self.assertEqual(self.k.config_in_force({}).get("lang"), "en")


class W3TheInstallationMustBeReal(_Gate):
    def test_a_process_named_like_a_manager_is_not_enough(self):
        with mock.patch.object(state_migrate, "_transaction_mark_is_mine", lambda: False):
            self.assertFalse(state_migrate.in_package_transaction())

    def test_the_mark_alone_is_not_enough(self):
        from arx.modules import kguard
        with mock.patch.object(state_migrate, "_transaction_mark_is_mine", lambda: True), \
                mock.patch.object(kguard, "package_transaction", lambda pid, *a, **k: False):
            self.assertFalse(state_migrate.in_package_transaction())

    def test_the_mark_of_this_version_and_a_real_manager_are(self):
        from arx.modules import kguard
        with mock.patch.object(state_migrate, "_transaction_mark_is_mine", lambda: True), \
                mock.patch.object(kguard, "package_transaction", lambda pid, *a, **k: pid == os.getpid()):
            self.assertTrue(state_migrate.in_package_transaction())

    def test_the_mark_is_of_this_version_and_recent(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        mark = os.path.join(d, "package-transaction")
        with open(mark, "w") as f:
            f.write("0.0.1\n")
        with mock.patch.object(state_migrate, "TRANSACTION_MARK", mark), \
                mock.patch.object(state_migrate.os, "stat", lambda p: os.lstat(p)):
            self.assertFalse(state_migrate._transaction_mark_is_mine())


class AnAnnouncementThatDidNotReachARestartingGate(_Restart):
    def test_the_guardian_relays_it_and_there_is_no_false_alarm(self):
        self.sealed_once()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set channels.loosen"), "mperez")
        token = accounts._GATE["grant"]
        self.k._persist_auth()                                                    # el pase, sellado por su huella
        real = accounts._ask_gate
        with mock.patch.object(accounts, "_ask_gate", lambda req, timeout=20.0:
                               None if req.get("op") == "wrote" else real(req, timeout)):
            config.save_config({**config.load_config(), "channels": {"loosen": "code"}})   # el gate no contesta
        pending = json.loads((config.state_dir() / accounts.PENDING_FILE).read_text())
        self.assertEqual(pending[0]["req"]["grant"], token)
        self.restart()                                                            # el gate vuelve
        self.watch()
        with self.as_guardian():
            self.assertEqual(accounts.relay_pending(), 1)                         # el guardián lo reenvía
        self.assertEqual(self.k.files["config"].get("channels"), {"loosen": "code"})
        self.watch(after=START)
        self.assertEqual(self.stopped(), [])
        self.assertFalse((config.state_dir() / accounts.PENDING_FILE).exists())

    def test_only_the_guardian_can_relay_it(self):
        self.sealed_once()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set channels.loosen"), "mperez")
        token = accounts._GATE["grant"]
        self.k._persist_auth()
        self.restart()
        self.pid = 7777
        r = self.ask({"op": "wrote", "file": "config", "grant": token, "relay": True,
                      "content": {**config.load_config(), "channels": {"loosen": "code"}}})
        self.assertFalse(r.get("ok"))


class TheWitnessKnowsAboutWhatIsSealed(_Restart):
    def _transition(self, old_auth, new_auth):
        from arx.modules import witness_server as ws
        alerts = []
        srv = ws.Witness.__new__(ws.Witness)
        srv.alert = lambda a, sev, key, text, **k: alerts.append((sev, text))
        old = {"started": 1, "accounts": "a", "files": "f", "auth": old_auth}
        new = {"started": 2, "accounts": "a", "files": "f", "auth": new_auth}
        srv._gate_transition({"last": {"gate": old}}, {"gate": new})
        return alerts

    def test_the_gate_reports_the_seal(self):
        self.sealed_once()
        auth = self.k._auth_summary()
        self.assertTrue(auth["sealed"])
        self.assertIn("tpm", auth)

    def test_losing_the_tpm_seal_is_critical(self):
        alerts = self._transition({"tpm": True, "sealed": "x"}, {"tpm": False, "sealed_start": "x"})
        self.assertEqual([a[0] for a in alerts], ["crit"])

    def test_a_different_seal_after_a_restart_is_told(self):
        alerts = self._transition({"tpm": False, "sealed": "x"}, {"tpm": False, "sealed_start": "y"})
        self.assertEqual([a[0] for a in alerts], ["high"])
        self.assertEqual(self._transition({"sealed": "x"}, {"sealed_start": "x"}), [])

    def test_a_server_that_had_a_sealed_state_and_comes_back_without_it_is_critical(self):
        alerts = self._transition({"tpm": False, "sealed": "x"},
                                  {"tpm": False, "sealed_start": None, "missing": True, "state": "gone"})
        self.assertEqual([a[0] for a in alerts], ["crit"])
        self.assertEqual(self._transition({"sealed": None}, {"sealed_start": None, "missing": True}), [])

    def test_a_tpm_key_that_no_longer_opens_is_told_by_the_gate_itself(self):
        self.assertEqual(self._transition({"tpm": True, "sealed": "x"},
                                          {"tpm": False, "sealed_start": None, "state": "key_lost"}), [])


class W5TheStateGoneWhileTheGateWasStopped(_Restart):
    """gate-auth.json borrado con el gate parado: un aviso crítico propio y, del disco, nada que afloje (con y sin TPM)."""

    def setUp(self):
        super().setUp()
        tpmseal._keys.clear()            # cada prueba, su máquina: la llave del estado se escribe en su directorio
        self.addCleanup(tpmseal._keys.clear)

    def _gone_and_changed(self, tpm=False, key_too=False):
        self.sealed_once(tpm=tpm)
        sd = config.state_dir()
        os.unlink(sd / accounts.GATE_STATE)
        if key_too:
            os.unlink(sd / (selfprotect.GATE_SEAL + ".tpmkey"))
        p = accounts._path()
        d = json.loads(p.read_text())
        d["accounts"]["luis"].update(role="admin", perms=["read", "decide", "configure", "accounts"])
        p.write_text(json.dumps(d))
        c = json.loads(config.config_path().read_text())
        c["protect"] = {"enabled": False}
        config.config_path().write_text(json.dumps(c))

    def _nothing_loosening_was_taken(self):
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)
        self.assertTrue(selfprotect.settings(self.k.cfg)["enabled"])              # y es lo que hace cumplir (W4)
        self.assertEqual(self.k.accts["accounts"]["luis"]["role"], "subadmin")
        self.assertNotIn("accounts", self.k.accts["accounts"]["luis"].get("perms") or [])
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == "self_state_gone"], ["self_state_gone"])
        self.assertTrue(self.k.auth.get("prudent"))                               # lo remoto espera
        f = [x for x in selfprotect.findings(list(self.k.events)) if x.get("item") == "gate-auth.json"]
        self.assertEqual([x["sev"] for x in f], ["crit"])
        auth = self.k._auth_summary()
        self.assertTrue(auth["missing"])
        self.assertIsNone(auth["sealed_start"])

    def test_without_the_tpm(self):
        self._gone_and_changed()
        self.restart()
        self.assertEqual(self.k.auth_seal, "gone")
        self._nothing_loosening_was_taken()

    def test_accounts_and_the_mark_of_the_version_are_also_there_on_a_first_start(self):
        """Una instalación desde el código (o una nueva antes de que el paquete lo dijera): las cuentas y la marca de la
        versión, sin estado ni su llave. Es una primera vez, no un aviso."""
        self.start()
        sd = config.state_dir()
        for name in (accounts.GATE_STATE, selfprotect.GATE_SEAL + ".tpmkey"):
            os.unlink(sd / name)
        (sd / state_migrate.MARK).write_text("0.1.2\n")
        tpmseal._keys.clear()
        self.restart()
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_gone"], [])
        self.assertFalse(self.k.auth.get("prudent"))

    def test_with_the_tpm_and_its_sealed_key_it_is_forged(self):
        self._gone_and_changed(tpm=True)
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"k" * 32, "tpm2")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "forged")
        self._nothing_loosening_was_taken()

    def test_with_the_tpm_and_only_its_counter_left_it_is_forged(self):
        self._gone_and_changed(tpm=True, key_too=True)
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 7):
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "forged")
        self._nothing_loosening_was_taken()

    def test_with_the_tpm_a_counter_never_used_is_a_first_time(self):
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_gone"], [])

    def test_a_first_start_told_by_the_package_is_not_an_alarm_and_the_mark_is_spent(self):
        self._gone_and_changed(tpm=True, key_too=True)                           # como un paquete puesto de nuevo
        mark = config.state_dir() / selfprotect.FIRST_MARK
        mark.write_text("0.1.2\n")
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 7):
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_gone"], [])
        self.assertFalse(mark.exists())                                           # ya hay estado: la próxima, desapareció
        tpmseal._keys.clear()
        self.k._persist_auth()                                                    # (sin el doble del TPM: con su llave)
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self.restart()
        self.assertEqual(self.k.auth_seal, "gone")

    def test_the_package_leaves_the_mark_only_without_the_state_and_its_key(self):
        mark = config.state_dir() / state_migrate.FIRST_MARK
        state_migrate.note_first_start()
        self.assertTrue(mark.exists())
        mark.unlink()
        self.sealed_once()
        state_migrate.note_first_start()
        self.assertFalse(mark.exists())
        with mock.patch.object(state_migrate, "in_package_transaction", lambda: False):
            os.unlink(config.state_dir() / accounts.GATE_STATE)
            os.unlink(config.state_dir() / (selfprotect.GATE_SEAL + ".tpmkey"))
            self.assertEqual(state_migrate.command(), 1)                          # fuera de la instalación, no
        self.assertFalse(mark.exists())
        self.assertEqual(state_migrate.FIRST_MARK, selfprotect.FIRST_MARK)

    def test_a_new_install_is_told_without_creating_the_configuration(self):
        conf = os.path.join(self.tmp, "sin-configurar")
        with mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": conf}), \
                mock.patch.object(state_migrate, "in_package_transaction", lambda: True), \
                mock.patch.object(state_migrate, "run", lambda out=None: self.fail("nada que pasar")):
            self.assertEqual(state_migrate.command(), 0)
        self.assertTrue((config.state_dir() / state_migrate.FIRST_MARK).exists())
        self.assertFalse(os.path.exists(conf))

    def test_what_only_hardens_is_kept(self):
        self.sealed_once()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        c = json.loads(config.config_path().read_text())
        c.setdefault("modules", {})["guard"] = "enforce"                         # endurece: se queda
        c.setdefault("channels", {})["loosen"] = "code"                          # afloja: vuelve a su valor por defecto
        config.config_path().write_text(json.dumps(c))
        self.restart()
        self.assertEqual(self.k.files["config"]["modules"]["guard"], "enforce")
        self.assertNotIn("loosen", self.k.files["config"].get("channels") or {})
        self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])


if __name__ == "__main__":
    unittest.main()

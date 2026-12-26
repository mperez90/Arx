"""0.1.2 · la base de lo que una orden escribe, novena revisión (W1-W4, el caso estrecho y el testigo): con o sin TPM,
el gate se queda con lo que avaló; el secreto del código es el suyo; tras bajar o quitar con permiso se toma el disco;
el gate arranca y sigue con la configuración avalada; la migración pide la instalación de verdad; un anuncio que no
llegó a un gate que se reiniciaba lo reenvía el guardián; el testigo sabe de lo sellado; y sin el estado del gate (W5),
un aviso crítico y nada que afloje.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, state_migrate, tpmseal  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402
from _cuentas_fake import CLI, KEY, _Gate  # noqa: E402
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


class _Program(_Restart):
    """El programa de Arx instalado (el .pyz: dispositivo, inodo, ctime), a mano: otra versión es otro."""

    def setUp(self):
        super().setUp()
        self.prog = [1, 2, 3]
        p = mock.patch.object(selfprotect, "_program_id", lambda: list(self.prog) if self.prog is not None else None)
        p.start()
        self.addCleanup(p.stop)

    def other_version_installed(self):
        self.prog = [self.prog[0], self.prog[1] + 1, self.prog[2] + 1]


class W2AfterGoingBackOrRemovingWithAPermit(_Program):
    def _permit_used(self, what="downgrade"):
        self.k.permits[what] = {"what": what, "to": "0.1.1.1" if what == "downgrade" else None, "by": "mperez",
                                "until": __import__("time").time() + 600, "used_at": None, "gate": True}
        with self.from_package():
            self.assertTrue(self.ask({"op": "permit_check", "what": what, "to": "0.1.1.1"})["permit"])

    def test_the_next_start_takes_the_disk_and_seals_it_again(self):
        for tpm in (False, True):
            with self.subTest(tpm=tpm):
                self.sealed_once(tpm=tpm)
                with self._tpm(tpm):
                    self._permit_used()
                self.other_version_installed()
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
        self.other_version_installed()                                            # quitado y puesto de nuevo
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
                        mock.patch.object(gate, "effective_mode", effective_mode), \
                        mock.patch.object(selfprotect, "gate_places", lambda *a, **k: None), \
                        mock.patch.object(selfprotect, "wait_places", lambda *a, **k: True), \
                        mock.patch.object(gate.config, "enforce_rest", lambda *a, **k: None):   # sus directorios, aparte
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


class _Born(_Restart):
    """Cuándo arrancó cada proceso (lo que el gate ata a un pase): la orden de la prueba y, si hace falta, otros."""

    def setUp(self):
        super().setUp()
        self.born = {CLI: 4242}
        real = selfprotect._stat
        p = mock.patch.object(selfprotect, "_stat",
                              lambda pid: (1, self.born[pid]) if pid in self.born else real(pid))
        p.start()
        self.addCleanup(p.stop)

    def grant_sealed(self, action="config set channels.loosen"):
        self.sealed_once()
        self.assertEqual(self.login("mperez", KEY, "configure", action), "mperez")
        self.k._persist_auth()                                                    # el pase, sellado por su huella
        return accounts._GATE["grant"]


class Y5TheCommandRepeatsItsOwnAnnouncement(_Born):
    def test_the_command_waits_for_the_gate_and_repeats_it_with_no_file_and_no_alarm(self):
        token = self.grant_sealed()
        self.assertNotIn(token, (config.state_dir() / accounts.GATE_STATE).read_text())   # nunca el pase
        real, back = accounts._ask_gate, []

        def ask(req, timeout=20.0):
            if req.get("op") == "wrote" and not back:
                return None                                                       # el gate se está reiniciando
            return real(req, timeout)

        def sleep(_s):
            if not back:
                back.append(True)
                self.restart()                                                    # y vuelve
        with mock.patch.object(accounts, "_ask_gate", ask), mock.patch.object(accounts, "_sleep", sleep), \
                mock.patch.object(accounts, "ANNOUNCE_WAIT_S", 5.0), contextlib.redirect_stderr(io.StringIO()):
            config.save_config({**config.load_config_disk(), "channels": {"loosen": "code"}})
        self.assertEqual(self.k.files["config"].get("channels"), {"loosen": "code"})
        self.watch()
        self.watch(after=START)
        self.assertEqual(self.stopped(), [])
        self.assertEqual([p.name for p in config.state_dir().iterdir() if "pending" in p.name], [])

    def test_a_gate_already_back_takes_it_from_the_same_command(self):
        token = self.grant_sealed()
        self.restart()
        accounts._see_gate()
        accounts._GATE.update(grant=token, account="mperez")                     # la misma orden, con su pase
        config.save_config({**config.load_config_disk(), "channels": {"loosen": "code"}})
        self.assertEqual(self.k.files["config"].get("channels"), {"loosen": "code"})
        self.watch()
        self.watch(after=START)
        self.assertEqual(self.stopped(), [])

    def test_only_the_same_process_can_use_the_pass_of_the_gate_before(self):
        token = self.grant_sealed()
        content = {**config.load_config(), "channels": {"loosen": "code"}}
        config.config_path().write_text(json.dumps(content))
        self.restart()
        for pid, born in ((7777, 1), (CLI, 9999)):                                # otro proceso, o el pid reutilizado
            with self.subTest(pid=pid, born=born):
                saved, self.pid = dict(self.born), pid
                self.born[pid] = born
                r = self.ask({"op": "wrote", "file": "config", "grant": token, "relay": True, "content": content})
                self.assertFalse(r.get("ok"))
                self.born, self.pid = saved, CLI
        r = self.ask({"op": "wrote", "file": "config", "grant": token, "relay": True, "content": content})
        self.assertTrue(r.get("ok"))
        self.assertEqual(self.k.files["config"].get("channels"), {"loosen": "code"})


class Y2WhatChangedWhileStoppedIsToldAtStart(_Born):
    def _loosen(self):
        p = config.config_path()
        good = p.read_text()
        d = json.loads(good)
        d["protect"] = {"enabled": False}
        p.write_text(json.dumps(d))
        return good

    def test_without_a_pass_still_in_play_it_is_told_at_start_and_once(self):
        self.sealed_once()
        self._loosen()
        self.restart()
        self.assertEqual([e["file"] for e in self.stopped()], ["config"])
        self.watch()
        self.watch(after=START)
        self.assertEqual(len(self.stopped()), 1)

    def test_with_a_pass_still_in_play_it_waits_and_a_change_put_back_is_told_too(self):
        self.grant_sealed()
        good = self._loosen()
        self.restart()
        self.assertEqual(self.stopped(), [])                                      # su orden sigue viva: espera
        self.watch()
        config.config_path().write_text(good)                                    # devuelto, sin anuncio
        self.watch(after=5)
        told = self.stopped()
        self.assertEqual([(e["file"], e.get("undone")) for e in told], [("config", True)])
        self.watch(after=START)
        self.watch(after=3600)
        self.assertEqual(len(self.stopped()), 1)

    def test_the_wait_counts_on_the_monotonic_clock(self):
        self.grant_sealed()
        self._loosen()
        self.restart()
        jump = time.time() + 86400                                                # la hora de pared salta un día
        with mock.patch.object(selfprotect.time, "time", lambda: jump):
            self.k.watch_files()
            self.k.watch_files()
        self.assertEqual(self.stopped(), [])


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

    def test_an_installation_that_finds_an_earlier_one_is_critical(self):
        alerts = self._transition({"tpm": True, "sealed": "x"},
                                  {"tpm": False, "sealed_start": None, "missing": True, "state": "previous"})
        self.assertEqual([a[0] for a in alerts], ["crit"])

    def test_a_gate_that_could_not_check_its_state_yet_is_judged_once_it_does(self):
        from arx.modules import witness_server as ws
        alerts = []
        srv = ws.Witness.__new__(ws.Witness)
        srv.alert = lambda a, sev, key, text, **k: alerts.append(sev)
        a = {"last": {"gate": {"started": 1, "accounts": "a", "files": "f", "auth": {"tpm": True, "sealed": "x"}}}}

        def beat(auth):
            g = {"started": 2, "accounts": "a", "files": "f", "auth": auth}
            srv._gate_transition(a, {"gate": g})
            a["last"]["gate"] = g
        beat({"tpm": False, "sealed_start": None, "state": "unavailable"})
        self.assertEqual(alerts, [])                                              # aún sin comprobar: se espera
        beat({"tpm": True, "sealed_start": "x", "state": "ok"})
        self.assertEqual(alerts, [])                                              # comprobado y el mismo: nada
        a["last"]["gate"] = {"started": 2, "accounts": "a", "files": "f", "auth": {"tpm": True, "sealed": "x"}}
        a["last"]["gate"]["started"] = 1
        beat({"tpm": False, "sealed_start": None, "state": "unavailable"})
        beat({"tpm": False, "sealed_start": None, "state": "forged"})
        self.assertEqual(alerts, ["crit"])                                        # comprobado y sin el sello: crítico

    def test_a_tpm_key_that_no_longer_opens_is_told_by_the_gate_itself(self):
        self.assertEqual(self._transition({"tpm": True, "sealed": "x"},
                                          {"tpm": False, "sealed_start": None, "state": "key_lost"}), [])


class _FreshKeys(_Restart):
    def setUp(self):
        super().setUp()
        tpmseal._keys.clear()            # cada prueba, su máquina: la llave del estado se escribe en su directorio
        self.addCleanup(tpmseal._keys.clear)


class W5TheStateGoneWhileTheGateWasStopped(_FreshKeys):
    """gate-auth.json borrado con el gate parado: un aviso crítico propio y, del disco, nada que afloje (con y sin TPM)."""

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

    def _nothing_loosening_was_taken(self, said="self_state_gone"):
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)
        self.assertTrue(selfprotect.settings(self.k.cfg)["enabled"])              # y es lo que hace cumplir (W4)
        self.assertEqual(self.k.accts["accounts"]["luis"]["role"], "subadmin")
        self.assertNotIn("accounts", self.k.accts["accounts"]["luis"].get("perms") or [])
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == said], [said])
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
        """Las cuentas y la marca de la versión, sin estado, sin su llave y sin la anotación del registro: una
        primera vez, no un aviso."""
        (config.state_dir() / state_migrate.MARK).write_text("0.1.2\n")
        self.restart()
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_gone"], [])
        self.assertFalse(self.k.auth.get("prudent"))

    def test_with_the_state_its_key_and_the_log_deleted_the_chained_log_says_it(self):
        """Sin TPM no queda nada local que diga que hubo estado: el arranque es una primera vez. Pero el registro
        encadenado guarda su propio estado: la siguiente línea dice que lo borraron (crítico, y lo ve el testigo)."""
        self.sealed_once()
        gate.findings([e for e in self.k.events if e["action"] == "self_state_sealed"])   # el primer sellado, anotado
        self._gone_and_changed(key_too=True)
        from arx.modules import logchain, response
        old = open(response._incidents_path(), "rb")     # abierto: el fichero nuevo no puede llevar su mismo número
        self.addCleanup(old.close)
        os.unlink(response._incidents_path())
        self.restart()
        self.assertEqual(self.k.auth_seal, "empty")
        info = logchain.record(response._incidents_path(), {"at": "2026-12-21T00:00:00Z", "kind": "x", "sev": "low"})
        self.assertTrue(info.get("tamper"))
        tampered = logchain.records(response._incidents_path(), ("log_tamper",))
        self.assertEqual([t["sev"] for t in tampered], ["crit"])
        self.assertIn("se borró", tampered[0]["detail"])

    def test_without_the_key_the_chained_log_says_it_was_sealed(self):
        self.sealed_once()
        sealed = [e for e in self.k.events if e["action"] == "self_state_sealed"]
        self.assertEqual(len(sealed), 1)
        gate.findings(sealed)                                                     # lo anota el guardián
        self.assertTrue(selfprotect._chain_says_sealed())
        gate.findings(sealed)                                                     # una vez
        from arx.modules import logchain, response
        self.assertEqual(len(logchain.records(response._incidents_path(), (selfprotect.STATE_SEALED_KIND,))), 1)
        self.k._persist_auth()
        self._gone_and_changed(key_too=True)
        self.restart()
        self.assertEqual(self.k.auth_seal, "gone")
        self._nothing_loosening_was_taken()
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_sealed"], [])   # ya anotado

    def test_with_the_tpm_and_its_sealed_key_it_is_forged(self):
        self._gone_and_changed(tpm=True)
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"k" * 32, "tpm2")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "forged")
        self._nothing_loosening_was_taken()

    def test_with_the_tpm_and_only_its_counter_left_it_is_an_earlier_installation(self):
        self._gone_and_changed(tpm=True, key_too=True)
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(selfprotect, "_chain_says_sealed", lambda: False), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 7):
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == "self_state_gone"], [])
        self._nothing_loosening_was_taken(said="self_state_previous")

    def test_with_the_tpm_a_counter_never_used_is_a_first_time(self):
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_gone"], [])

    def test_a_mark_planted_by_hand_decides_nothing(self):
        self._gone_and_changed()
        (config.state_dir() / ".gate-first").write_text("0.1.2\n")
        self.restart()
        self.assertEqual(self.k.auth_seal, "gone")
        self._nothing_loosening_was_taken()

    def test_with_the_tpm_it_is_asked_first(self):
        self._gone_and_changed(key_too=True)
        (config.state_dir() / ".gate-first").write_text("0.1.2\n")
        asked = []
        with mock.patch.object(tpmseal, "state_missing", lambda name: asked.append(name) or "forged"):
            self.restart()
        self.assertEqual(set(asked), {selfprotect.GATE_SEAL})                    # antes que nada
        self.assertEqual(self.k.auth_seal, "forged")
        self._nothing_loosening_was_taken()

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


class Y3APermitUsedWithoutAnotherVersion(_Program):
    def test_the_same_program_installed_the_mark_is_not_taken_and_it_is_told(self):
        self.sealed_once()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                       "until": time.time() + 600, "used_at": None, "gate": True}
        with self.from_package():
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})   # la consulta; nadie baja
        self.assertIn("reseal", json.loads((config.state_dir() / accounts.GATE_STATE).read_text()))
        p = config.config_path()
        d = json.loads(p.read_text())
        d["protect"] = {"enabled": False}
        p.write_text(json.dumps(d))
        month = time.time() + 30 * 86400
        with mock.patch.object(selfprotect.time, "time", lambda: month):
            self.restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)        # se compara, como siempre
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == "self_reseal_unused"],
                         ["self_reseal_unused"])
        self.assertEqual([e["file"] for e in self.stopped()], ["config"])
        self.assertNotIn("reseal", json.loads((config.state_dir() / accounts.GATE_STATE).read_text()))
        f = selfprotect.findings([e for e in self.k.events if e["action"] == "self_reseal_unused"])
        self.assertEqual([x["sev"] for x in f], ["med"])

    def test_without_knowing_the_program_the_mark_is_not_taken(self):
        self.prog = None
        self.sealed_once()
        self.k.permits["remove"] = {"what": "remove", "to": None, "by": "mperez", "until": time.time() + 600,
                                    "used_at": None, "gate": True}
        with self.from_package():
            self.ask({"op": "permit_check", "what": "remove"})
        with mock.patch.object(selfprotect, "_program_id", lambda: None):
            self.assertFalse(selfprotect._reseal_valid({"what": "remove", "program": None}))


class Y4WithoutAReferenceTheAccountsKeepTheirCredentials(_FreshKeys):
    NEW = "una frase que puso otro, larga"

    def _gone(self):
        self.sealed_once()
        os.unlink(config.state_dir() / accounts.GATE_STATE)

    def test_an_account_whose_key_changed_is_not_taken(self):
        self._gone()
        d = json.loads(accounts._path().read_text())
        d["accounts"]["mperez"]["pw"] = accounts.hash_pw(self.NEW)
        accounts._path().write_text(json.dumps(d))
        self.restart()
        self.assertEqual(self.k.auth_seal, "gone")
        self.assertNotIn("mperez", self.k.accts["accounts"])
        self.assertIn("luis", self.k.accts["accounts"])
        self.assertEqual([e["what"] for e in self.k.events if e.get("file") == "accounts"], [["mperez"]])
        self.now += 60
        self.assertIsNone(self.login("mperez", self.NEW, "accounts", "account key add"))

    def test_nor_one_whose_keys_or_seed_changed(self):
        summary = config._account_summary({"accounts": {"x": {"pw": {"h": 1}, "keys": [{"blob": "AAAA"}],
                                                              "seed": {"h": 2}}}})["x"]
        self.assertTrue(summary["keys"] and summary["seed"])
        for field, value in (("keys", [{"id": "k1", "blob": "QUFBQQ==", "pin": False}]), ("seed", {"hash": "otra"})):
            with self.subTest(field=field):
                self._gone()
                d = json.loads(accounts._path().read_text())
                d["accounts"]["luis"][field] = value
                accounts._path().write_text(json.dumps(d))
                self.restart()
                self.assertNotIn("luis", self.k.accts["accounts"])
                d["accounts"]["luis"].pop(field, None)
                accounts._path().write_text(json.dumps(d))

    def test_without_the_summary_and_with_the_tpm_none_is_taken(self):
        self._gone()
        os.unlink(config.state_dir() / config.ACCOUNTS_SUMMARY)
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"k" * 32, "tpm2")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 3):
            self.restart(tpm=True)
        self.assertEqual(self.k.auth_seal, "forged")
        self.assertEqual(self.k.accts["accounts"], {})
        self.assertIsNotNone(self.k.accts_unknown)
        f = selfprotect.findings([e for e in self.k.events if e.get("file") == "accounts"])
        self.assertEqual([x["sev"] for x in f], ["crit"])

    def test_without_the_summary_and_without_the_tpm_none_is_taken_either(self):
        self._gone()
        os.unlink(config.state_dir() / config.ACCOUNTS_SUMMARY)
        self.restart()
        self.assertEqual(self.k.auth_seal, "gone")
        self.assertEqual(self.k.accts["accounts"], {})
        self.assertEqual(self.k.accts_unknown, {"missing": True, "summary": False})
        f = selfprotect.findings([e for e in self.k.events if e.get("file") == "accounts"])
        self.assertEqual([x["sev"] for x in f], ["crit"])
        self.assertIn("resumen", f[0]["detail"])


class Z2TheProgramIsKnownByItsContentAndVersion(_Restart):
    def setUp(self):
        super().setUp()
        import arx
        self.pyz = os.path.join(self.tmp, "arx.pyz")
        with open(self.pyz, "wb") as f:
            f.write(b"PK un programa")
        p = mock.patch.object(arx, "__file__", os.path.join(self.pyz, "arx", "__init__.py"))
        p.start()
        self.addCleanup(p.stop)

    def test_a_touch_is_the_same_program(self):
        mark = {"what": "downgrade", "program": selfprotect._program_id()}
        os.utime(self.pyz, (time.time() + 60, time.time() + 60))
        self.assertFalse(selfprotect._reseal_valid(mark))

    def test_the_same_program_copied_over_is_the_same_program(self):
        mark = {"what": "downgrade", "program": selfprotect._program_id()}
        new = self.pyz + ".dpkg-new"
        with open(new, "wb") as f:
            f.write(b"PK un programa")                                           # otro inodo, el mismo contenido
        os.replace(new, self.pyz)
        self.assertFalse(selfprotect._reseal_valid(mark))

    def test_other_content_or_version_is_another(self):
        import arx
        mark = {"what": "downgrade", "program": selfprotect._program_id()}
        with mock.patch.object(arx, "__version__", "0.0.1"):
            self.assertTrue(selfprotect._reseal_valid(mark))
        with open(self.pyz, "r+b") as f:
            f.write(b"PK otro")
        self.assertTrue(selfprotect._reseal_valid(mark))


if __name__ == "__main__":
    unittest.main()

"""0.1.2 · la base de lo que una orden escribe, octava revisión (V1-V4 y lo de fondo): lo desconocido solo vuelve si es
justo lo sellado; lo sellado sin el sello del TPM no afloja nada; lo avalado se sella en cuanto cambia; la migración
solo corre durante la instalación del paquete; y al arrancar, lo que cambió con el gate parado y pide cuenta no se toma.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import copy  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, state_migrate, tpmseal  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
from test_0112_cuentas_base7 import as_tpm, repeated  # noqa: E402

GRACE = selfprotect.WATCH_GRACE_S + 1
START = selfprotect.START_GRACE_S + 1


def gate_state() -> dict:
    return json.loads((config.state_dir() / accounts.GATE_STATE).read_text())


class _Restart(_Gate):
    def restart(self, tpm=False):
        """El gate arranca de nuevo por su camino de verdad (gate_config y Keeper)."""
        with (as_tpm() if tpm else mock.patch.object(tpmseal, "state_open", tpmseal.state_open)):
            self.k = selfprotect.Keeper(selfprotect.gate_config())
        return self.k

    def sealed_once(self, tpm=False):
        with (as_tpm() if tpm else mock.patch.object(tpmseal, "state_open", tpmseal.state_open)):
            self.start()
            self.k._persist_auth()


class V1OnlyExactlyWhatWasSealedComesBack(_Restart):
    def test_a_fabricated_configuration_with_the_same_three_values_does_not(self):
        self.sealed_once()
        p = config.config_path()
        good = json.loads(p.read_text())
        repeated(p)
        self.restart()
        sealed = self.k.files["config"]
        self.assertEqual(sealed, selfprotect._project("config", good))              # lo sellado, también sin TPM
        loose = copy.deepcopy(good)
        loose.setdefault("channels", {})["loosen"] = "code"
        loose["gate"] = {"mode": "off"}
        self.assertEqual(selfprotect._enforced(loose), selfprotect._enforced(good))
        p.write_text(json.dumps(loose))
        self.watch()
        self.watch(after=START)
        got = self.k.files["config"]
        self.assertNotIn("loosen", got.get("channels") or {})                      # lo que afloja no se toma
        self.assertEqual({k: v for k, v in got.items() if k != "gate"}, sealed)    # gate.mode off es el de serie
        self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])
        self.assertTrue([e for e in self.tampered() if e.get("file") == "config"])

    def test_the_previous_copy_does_not_come_back_on_its_own(self):
        self.start()
        cfg = config.load_config_disk()
        config.save_config({**cfg, "modules": {"guard": "observe"}})
        config.save_config({**config.load_config_disk(), "modules": {"guard": "enforce"}})   # el último cambio: endurece
        self.restart()
        self.k._persist_auth()
        p = config.config_path()
        repeated(p)
        self.restart()
        config.load_config()                                                       # vuelve el .bak (lo de antes)
        self.watch()
        self.watch(after=START)
        self.assertEqual(self.k.files["config"]["modules"]["guard"], "enforce")     # sigue lo último avalado
        self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])


class V2WhatWasSealedWithoutTheTpm(_Restart):
    def test_a_state_without_its_seal_on_a_machine_that_sealed_is_forged(self):
        state = {"governs": True, "photos": {}}
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"k" * 32, "tpm2")):
            self.assertEqual(tpmseal.state_open(selfprotect.GATE_SEAL, state)[0], "forged")
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 3):
            self.assertEqual(tpmseal.state_open(selfprotect.GATE_SEAL, state)[0], "forged")
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self.assertEqual(tpmseal.state_open(selfprotect.GATE_SEAL, state)[0], "unsealed")   # de antes de sellar
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "plain")), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: None):
            self.assertEqual(tpmseal.state_open(selfprotect.GATE_SEAL, state)[0], "unavailable")  # el TPM no contesta

    def test_with_the_tpm_a_state_without_its_seal_is_not_believed(self):
        self.sealed_once(tpm=True)
        path = config.state_dir() / accounts.GATE_STATE
        d = json.loads(path.read_text())
        d.pop("tpm", None)
        d["photos"]["config"]["protect"] = {"enabled": False}
        path.write_text(json.dumps(d))
        repeated(config.config_path())
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"k" * 32, "tpm2")):
            self.assertTrue(selfprotect.settings(selfprotect.gate_config())["enabled"])   # «forged»: lo más estricto


class V3WhatIsVouchedForIsSealedAtOnce(_Restart):
    def test_an_adopted_configuration_is_sealed_when_it_is_taken(self):
        self.sealed_once()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set lang"), "mperez")
        before = gate_state()["photos"]["config"].get("lang")
        config.save_config({**config.load_config_disk(), "lang": "en" if before != "en" else "es"})
        self.assertEqual(gate_state()["photos"]["config"].get("lang"), self.k.files["config"].get("lang"))

    def test_what_the_watcher_takes_is_sealed_too(self):
        self.sealed_once()
        self.watch()
        p = config.state_dir() / "mode.json"
        p.write_text('{"mode": "protect"}')                                       # solo endurece: lo toma el vigilante
        self.watch()
        self.assertEqual(gate_state()["photos"]["mode"], {"mode": "protect"})


class V4TheMigrationOnlyWhileTheArxPackageIsInstalled(_Gate):
    def test_without_the_mark_and_without_the_package_it_does_not_migrate(self):
        p = config.config_path()
        repeated(p)
        with mock.patch.object(state_migrate.os, "geteuid", lambda: 0), \
                mock.patch.object(state_migrate, "in_package_transaction", lambda: False), \
                mock.patch.object(state_migrate, "_tell", lambda results, out=None: None):
            state_migrate.ensure()
        self.assertTrue(state_migrate.done_for_this_version())                    # la marca, sí
        self.assertFalse(list(p.parent.glob("config.json.pre-0.1.2-*")))           # la migración, no
        self.assertRaises(ValueError, config.read_strict, p)

    def test_the_command_refuses_outside_the_installation(self):
        err = io.StringIO()
        with mock.patch.object(state_migrate, "in_package_transaction", lambda: False), mock.patch("sys.stderr", err):
            self.assertEqual(state_migrate.command(), 1)
        self.assertIn("only while the Arx package", err.getvalue())

    def test_inside_the_installation_it_does(self):
        p = config.config_path()
        good = repeated(p)
        with mock.patch.object(state_migrate.os, "geteuid", lambda: 0), \
                mock.patch.object(state_migrate, "in_package_transaction", lambda: True), \
                mock.patch.object(state_migrate, "_tell", lambda results, out=None: None):
            self.assertEqual(state_migrate.command(), 0)
        self.assertEqual(config.read_strict(p), good)


class ChangedWhileTheGateWasStopped(_Restart):
    def _loosen_config(self):
        p = config.config_path()
        d = json.loads(p.read_text())
        good = selfprotect._project("config", copy.deepcopy(d))
        d["protect"] = {**(d.get("protect") or {}), "enabled": False}             # afloja: pide cuenta
        p.write_text(json.dumps(d))
        return good

    def test_with_the_tpm_the_photo_is_what_was_sealed(self):
        self.sealed_once(tpm=True)
        good = self._loosen_config()
        self.restart(tpm=True)
        self.assertEqual(self.k.files["config"], good)
        self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])
        told = [e for e in self.k.events if e["action"] == "self_state_tampered" and e.get("while_stopped")]
        self.assertEqual([e["file"] for e in told], ["config"])                    # ya al arrancar: no hay anuncio pendiente
        self.watch()
        self.watch(after=START)
        told = [e for e in self.k.events if e["action"] == "self_state_tampered" and e.get("while_stopped")]
        self.assertEqual([e["file"] for e in told], ["config"])
        f = selfprotect.findings(told)[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("no estaba en marcha", f["detail"])
        self.watch(after=START + 10)
        self.assertEqual(len([e for e in self.tampered() if e.get("file") == "config"]), 1)   # una vez

    def test_without_the_tpm_too_the_photo_is_what_was_sealed(self):
        self.sealed_once()
        good = self._loosen_config()
        self.restart()
        self.assertEqual(self.k.files["config"], good)
        self.watch()
        self.watch(after=START)
        self.assertTrue([e for e in self.k.events if e.get("while_stopped")])

    def test_what_only_hardens_or_is_bookkeeping_is_taken(self):
        self.sealed_once()
        p = config.config_path()
        d = json.loads(p.read_text())
        d["lang"] = "en" if d.get("lang") != "en" else "es"                       # contabilidad: no pide cuenta
        p.write_text(json.dumps(d))
        self.restart()
        self.assertEqual(self.k.files["config"].get("lang"), d["lang"])
        self.assertFalse([e for e in self.k.events if e.get("while_stopped")])

    def test_an_account_makes_it_its_own_with_its_pass(self):
        self.sealed_once(tpm=True)
        self._loosen_config()
        self.restart(tpm=True)
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "configure", "protect adopt"), "mperez")
        out = io.StringIO()
        creds = accounts.Creds("mperez", None, None, {"grant": accounts._GATE["grant"]})
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            selfprotect.adopt_cmd(ask=lambda prompt: "s")
        self.assertIs(self.k.files["config"]["protect"]["enabled"], False)

    def test_accounts_changed_while_stopped_with_the_tpm_keep_the_sealed_ones(self):
        self.sealed_once(tpm=True)
        p = accounts._path()
        d = json.loads(p.read_text())
        d["accounts"]["luis"]["perms"] = ["read", "decide", "configure"]
        p.write_text(json.dumps(d))
        self.restart(tpm=True)
        self.assertNotIn("configure", self.k.accts["accounts"]["luis"].get("perms") or [])
        self.watch()
        self.watch(after=START)
        self.assertTrue([e for e in self.k.events if e.get("while_stopped") and e.get("file") == "accounts"])
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")   # se sigue entrando

    def test_a_second_restart_does_not_make_them_its_own(self):
        for tpm in (False, True):
            with self.subTest(tpm=tpm):
                self.sealed_once(tpm=tpm)
                p = accounts._path()
                good = p.read_bytes()
                d = json.loads(good)
                d["accounts"]["luis"]["perms"] = ["read", "decide", "configure"]
                p.write_text(json.dumps(d))
                self.restart(tpm=tpm)
                self.restart(tpm=tpm)                                             # y otra vez
                self.assertNotIn("configure", (self.k.accts["accounts"].get("luis") or {}).get("perms") or [])
                p.write_bytes(good)

    def test_accounts_changed_while_stopped_without_the_tpm_keep_the_sealed_ones_too(self):
        self.sealed_once()
        p = accounts._path()
        d = json.loads(p.read_text())
        d["accounts"]["luis"]["perms"] = ["read", "decide", "configure"]
        p.write_text(json.dumps(d))
        self.restart()
        self.assertIsNone(self.k.accts_unknown)
        self.assertNotIn("configure", self.k.accts["accounts"]["luis"].get("perms") or [])
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")

    def test_other_accounts_put_in_their_place_while_stopped_get_nobody_in(self):
        self.sealed_once()
        os.unlink(accounts._path())
        sec = config.load_secrets()
        sec["accounts_totp"] = {}
        config.save_secrets(sec)
        accounts._forget_gate()
        with mock.patch.object(accounts, "governed_traces", lambda *a, **k: []):   # root sin la orden oficial (alta12: ella ya no crea otra primera cuenta)
            ok, why, self.secrets["otro"], _ = accounts.init_superadmin("otro", "x", "otra frase larga de verdad")
        self.assertTrue(ok, why)
        for tpm in (False, True):
            with self.subTest(tpm=tpm):
                self.restart(tpm=tpm)
                self.assertNotIn("otro", self.k.accts.get("accounts") or {})
                self.now += 30
                self.assertIsNone(self.login("otro", "otra frase larga de verdad", "maintain", "protect unlock",
                                             creds=True))

    def test_missing_accounts_with_the_tpm_keep_the_sealed_ones_and_revert_rebuilds_them(self):
        self.sealed_once(tpm=True)
        os.unlink(accounts._path())
        self.restart(tpm=True)
        self.assertIsNone(self.k.accts_unknown)
        self.assertEqual(sorted(self.k.accts["accounts"]), ["ana", "luis", "mperez"])
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            rc = selfprotect.revert_cmd(ask=lambda prompt: "s")
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(sorted(config.read_strict(accounts._path())["accounts"]), ["ana", "luis", "mperez"])

    def test_the_migration_leaves_the_same_photo(self):
        self.sealed_once()
        p = config.config_path()
        repeated(p)
        with mock.patch.object(state_migrate, "_files", lambda: [p]):
            state_migrate.migrate()
        self.restart()
        self.assertNotEqual(self.k.files["config"], selfprotect.UNKNOWN)
        self.assertFalse([e for e in self.k.events if e.get("while_stopped")])


if __name__ == "__main__":
    unittest.main()

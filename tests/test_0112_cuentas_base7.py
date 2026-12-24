"""0.1.2 · la base de lo que una orden escribe, séptima revisión (U1-U4): al actualizar, lo que el lector de antes
aceptaba se pasa a la forma que lee el cargador estricto antes de que nada lo lea (y lo que no se puede pasar se dice);
la marca BOM se lee igual en todas partes; el gate distingue «no hay cuentas» de «las había y no están», y las cuentas
que no se leen se quedan donde están; un anuncio que solo endurece se toma siempre; lo desconocido es lo último que una
cuenta dejó, y sale de ahí cuando lo repuesto cuadra con lo sellado; y con las cuentas desconocidas la palabra tampoco
abre nada.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import copy  # noqa: E402
import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import __version__, accounts, config, state_migrate, tpmseal  # noqa: E402
from arx.modules import selfprotect, telegram  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

BOM = b"\xef\xbb\xbf"
NOBODY = 7777
GRACE = selfprotect.WATCH_GRACE_S + 1


def as_tpm():
    """Como en una máquina con TPM: el estado que el gate sella se comprueba con él («ok»)."""
    real = tpmseal.state_open

    def opened(name, obj):
        verdict, body = real(name, obj)
        return ("ok" if verdict == "plain" else verdict), body
    return mock.patch.object(tpmseal, "state_open", opened)


@contextlib.contextmanager
def _places_apart():
    """run_service sin juzgar los directorios del sistema (apagado4 los recuerda para el proceso)."""
    with mock.patch.object(selfprotect, "gate_places", lambda *a, **k: None), \
            mock.patch.object(selfprotect, "wait_places", lambda *a, **k: True), \
            mock.patch.object(config, "enforce_rest", lambda *a, **k: None):
        yield


def repeated(path) -> dict:
    """El fichero con una línea pegada dos veces (el lector de antes se quedaba con la última)."""
    good = json.loads(path.read_text())
    key = next(iter(good))
    path.write_text(json.dumps(good)[:-1] + ", " + json.dumps(key) + ": " + json.dumps(good[key]) + "}")
    return good


class U1TheMigration(_Gate):
    def test_a_repeated_key_is_rewritten_and_the_original_kept(self):
        p = config.config_path()
        good = repeated(p)
        self.assertEqual(selfprotect.read_watched("config"), {"unreadable": True})   # sin migrar, se sigue rechazando
        out = io.StringIO()
        with mock.patch.object(state_migrate, "_files", lambda: [p]):
            state_migrate.run(out=out)
        self.assertEqual(config.read_strict(p), good)
        asides = list(p.parent.glob("config.json.pre-0.1.2-*"))
        self.assertEqual(len(asides), 1)
        self.assertIn(b'"protect"', asides[0].read_bytes())
        self.assertIn("clave repetida", out.getvalue())
        self.assertFalse(list(p.parent.glob("config.json.corrupt-*")))             # nada se apartó como dañado

    def test_utf16_and_the_backup_copy_too(self):
        p = config.config_path()
        good = json.loads(p.read_text())
        p.write_bytes(json.dumps(good).encode("utf-16"))
        bak = p.with_name("config.json.bak")
        bak.write_text(json.dumps(good)[:-1] + ', "lang": "en", "lang": "es"}')
        with mock.patch.object(state_migrate, "_files", lambda: [p, bak]):
            results = state_migrate.migrate()
        self.assertEqual([r["done"] for r in results], [True, True])
        self.assertEqual(config.read_strict(p), good)
        self.assertEqual(config.read_strict(p.with_name("config.json"))["protect"], good["protect"])
        self.assertEqual(config.loads_strict(bak.read_text())["lang"], "es")

    def test_what_cannot_be_made_canonical_is_told_and_left_as_it_is(self):
        p = accounts._path()
        p.write_bytes(b"{not json")
        out = io.StringIO()
        with mock.patch.object(state_migrate, "_files", lambda: [p]):
            state_migrate.run(out=out)
        self.assertEqual(p.read_bytes(), b"{not json")                            # ni apartado ni tocado
        self.assertIn("arx protect revert", out.getvalue())

    def test_every_root_process_does_it_once_per_version_before_reading(self):
        p = config.config_path()
        good = repeated(p)
        with mock.patch.object(state_migrate.os, "geteuid", lambda: 0), \
                mock.patch.object(state_migrate, "in_package_transaction", lambda: True), \
                mock.patch.object(state_migrate, "_tell", lambda results, out=None: None):
            state_migrate.ensure()
            self.assertEqual(config.read_strict(p), good)
            self.assertEqual((config.state_dir() / state_migrate.MARK).read_text().strip(), __version__)
            repeated(p)
            state_migrate.ensure()                                                 # ya hecho para esta versión
        self.assertRaises(ValueError, config.read_strict, p)

    def test_the_packages_do_it_first(self):
        root = os.path.join(os.path.dirname(__file__), "..", "packaging")
        for name, before in (("build-deb.sh", "arx service refresh-maintenance"),
                             ("build-rpm.sh", "/usr/bin/arx service refresh-maintenance")):
            with open(os.path.join(root, name)) as f:
                text = f.read()
            self.assertLess(text.index("/usr/bin/arx migrate-state"), text.index(before), name)


class U1ByteOrderMark(_Gate):
    def test_the_three_readers_accept_it(self):
        cfg = config.load_config_disk()
        config.save_config({**cfg, "modules": {"guard": "enforce"}})
        p = config.config_path()
        good = json.loads(p.read_text())
        p.write_bytes(BOM + json.dumps(good).encode())
        self.assertEqual(config.load_config_disk(), good)                         # el guardián y la CLI
        self.assertFalse(list(p.parent.glob("config.json.corrupt-*")))
        self.assertEqual(selfprotect.read_config_capped(), good)                  # el gate
        a = accounts._path()
        a.write_bytes(BOM + a.read_bytes())
        self.start()
        self.assertIsNone(self.k.accts_unknown)
        self.assertEqual(sorted(self.k.accts["accounts"]), ["ana", "luis", "mperez"])


class U1AccountsThatWereThereAndAreNot(_Gate):
    def _governed(self):
        self.start()
        self.k._persist_auth()                                                    # lo que el gate deja sellado
        self.assertTrue(accounts.governs_mark())

    def test_an_unreadable_accounts_file_read_first_by_a_command_stays_where_it_is(self):
        self._governed()
        p = accounts._path()
        good = p.read_bytes()
        repeated(p)
        self.assertEqual(accounts.load()["accounts"], {})                         # la orden, o el guardián
        self.assertTrue(p.exists())                                               # no se aparta
        self.assertFalse(list(p.parent.glob("accounts.json.corrupt-*")))
        self.start()                                                              # el gate siguiente: las suyas
        self.assertIsNone(self.k.accts_unknown)
        self.assertEqual(sorted(self.k.accts["accounts"]), ["ana", "luis", "mperez"])
        self.k._persist_auth()
        self.assertTrue(accounts.governs_mark())
        intruder = json.loads(good)
        intruder["accounts"] = {"intruso": copy.deepcopy(intruder["accounts"]["mperez"])}
        p.write_text(json.dumps(intruder))
        self.pid = NOBODY
        r = self.ask({"op": "wrote", "file": "accounts"})
        self.assertFalse(r.get("adopted"))
        self.assertNotIn("intruso", self.k.accts["accounts"])

    def test_a_deleted_accounts_file_and_a_restart_open_nothing(self):
        self._governed()
        p = accounts._path()
        os.unlink(p)
        self.start()
        self.assertIsNone(self.k.accts_unknown)                                   # sigue con las suyas
        self.assertEqual(sorted(self.k.accts["accounts"]), ["ana", "luis", "mperez"])
        f = selfprotect.findings([e for e in self.k.events if e["action"] == "self_state_tampered"])[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("se gobierna con cuentas", f["detail"])
        p.write_text(json.dumps({"accounts": {"x": {"role": "superadmin"}}}))      # otras, puestas en su sitio
        self.pid = NOBODY
        self.assertFalse(self.ask({"op": "wrote", "file": "accounts"}).get("adopted"))
        self.assertNotIn("x", self.k.accts["accounts"])

    def test_without_anything_sealed_missing_accounts_are_unknown(self):
        self._governed()
        st = json.loads((config.state_dir() / accounts.GATE_STATE).read_text())
        st.pop("accounts_photo", None)                                            # sin foto sellada de las cuentas
        (config.state_dir() / accounts.GATE_STATE).write_text(json.dumps(st))
        good = accounts._path().read_bytes()
        os.unlink(accounts._path())
        self.start()
        self.assertEqual(self.k.accts_unknown, {"missing": True})
        snap = {"accounts": {"x": {"role": "superadmin"}}, "secrets": {}, "doc": {}}
        self.assertEqual(self.k._first_accounts(snap, None).get("why"), "unknown")
        accounts._path().write_bytes(good)
        self.watch()
        self.assertIsNotNone(self.k.accts_unknown)                                # sin foto con la que cuadrar

    def test_other_accounts_put_in_their_place_are_not_taken(self):
        self._governed()
        p = accounts._path()
        good = json.loads(p.read_text())
        other = copy.deepcopy(good)
        other["accounts"]["luis"]["perms"] = ["read", "decide", "configure"]
        p.write_text(json.dumps(other))
        self.start()
        self.assertNotIn("configure", self.k.accts["accounts"]["luis"].get("perms") or [])

    def test_revert_rebuilds_it_and_keeps_a_copy(self):
        self.start()
        self.watch()
        p = accounts._path()
        repeated(p)
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            rc = selfprotect.revert_cmd(ask=lambda prompt: "s")
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(sorted(config.read_strict(p)["accounts"]), ["ana", "luis", "mperez"])
        self.assertTrue(list(p.parent.glob("accounts.json.corrupt-*")))


class U2WhatOnlyHardensIsAlwaysTaken(_Gate):
    def test_protect_enters_even_if_observe_is_put_back_before_the_announcement(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "decide", "mode observe"), "mperez")
        self.assertEqual(telegram.set_mode("observe"), "ok")
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "decide", "mode protect"), "mperez")
        real, path = accounts._ask_gate, telegram._mode_path()

        def racing(req, timeout=20.0):
            if req.get("op") == "wrote" and req.get("file") == "mode":
                path.write_text('{"mode": "observe"}')
            return real(req, timeout)
        with mock.patch.object(accounts, "_ask_gate", racing):
            telegram.set_mode("protect")
        self.assertEqual(self.k.files["mode"]["mode"], "protect")
        self.assertFalse(self.ask({"op": "attest", "file": "mode"})["same"])     # el guardián no obedece «observe»
        self.watch()
        self.watch(after=GRACE)
        self.assertTrue([e for e in self.tampered() if e.get("file") == "mode"])

    def test_set_mode_says_when_the_gate_did_not_take_it(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")   # sin «decide»
        self.assertEqual(telegram.set_mode("observe"), "refused")
        self.assertIn("no tomó", telegram.mode_text("observe", "refused"))


class U3WithTheAccountsUnknownTheWordOpensNothing(_Gate):
    def test_unlock_with_the_word_is_refused(self):
        word = "una palabra puesta a mano en config.json"
        cfg = json.loads(config.config_path().read_text())
        config.config_path().write_text(json.dumps({**cfg, "auth_word": config.hash_word(word)}))
        repeated(accounts._path())
        self.start()
        self.assertIsNotNone(self.k.accts_unknown)
        self.pid = NOBODY
        r = self.ask({"op": "unlock", "word": word, "minutes": 5})
        self.assertEqual((r.get("ok"), r.get("why")), (False, "unknown"))
        r = self.ask({"op": "unlock", "scope": "modules", "word": word, "minutes": 5})
        self.assertEqual((r.get("ok"), r.get("why")), (False, "unknown"))


class TheRealStartOfTheGateWithARepeatedKey(_Gate):
    """Un config.json con una clave repetida y sin migrar (lo que el cargador estricto sigue rechazando fuera de la
    migración): el gate que arranca por su camino de verdad (gate.run_service → gate_config → Keeper) no se queda «sin
    nada», sino con lo que hacía cumplir la vez anterior."""

    def test_run_service_starts_with_what_was_sealed(self):
        from arx.modules import gate
        self.start()
        self.k._persist_auth()                                                    # lo que el gate dejó sellado
        repeated(config.config_path())
        self.assertEqual(selfprotect.read_watched("config"), {"unreadable": True})

        class Started(Exception):
            pass
        got = {}

        def effective_mode(cfg):
            got["cfg"] = cfg
            raise Started
        with mock.patch.object(gate.sys, "platform", "linux"), mock.patch.object(gate, "effective_mode", effective_mode), \
                _places_apart():
            with self.assertRaises(Started):
                gate.run_service()
        cfg = got["cfg"]
        self.assertTrue(cfg)                                                      # no arranca «sin nada»
        self.assertTrue(selfprotect.settings(cfg)["enabled"])                     # lo avalado, también sin TPM
        k = selfprotect.Keeper(cfg)
        self.assertEqual(k.files["config"], cfg)
        self.assertFalse(k._require_key())
        self.assertIsNone(k.accts_unknown)

    def test_with_the_tpm_it_starts_with_what_it_vouched_for(self):
        from arx.modules import gate
        with as_tpm():
            self.start()
            self.k._persist_auth()
            good = selfprotect.read_watched("config")
            repeated(config.config_path())
            got = {}

            class Started(Exception):
                pass

            def effective_mode(cfg):
                got["cfg"] = cfg
                raise Started
            with mock.patch.object(gate.sys, "platform", "linux"), \
                    mock.patch.object(gate, "effective_mode", effective_mode), _places_apart():
                with self.assertRaises(Started):
                    gate.run_service()
            self.assertEqual(got["cfg"], good)                                    # la configuración avalada, entera
            k = selfprotect.Keeper(got["cfg"])
        self.assertEqual(k.files["config"], good)
        self.assertFalse(k._require_key())


class U4UnknownIsWhatAnAccountLeftLast(_Gate):
    def _sealed_then_unreadable(self, tpm=True):
        with (as_tpm() if tpm else mock.patch.object(tpmseal, "state_open", tpmseal.state_open)):
            self.start()
            self.k._persist_auth()                                                # require_key no puesto, sellado
            p = config.config_path()
            good = p.read_bytes()
            repeated(p)
            self.k = selfprotect.Keeper(selfprotect.gate_config())                # el gate arranca de nuevo
        return p, good

    def test_accounts_without_a_key_still_get_in(self):
        self._sealed_then_unreadable()
        self.assertFalse(self.k._require_key())
        self.assertFalse(self.k._tpm_strict())
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "configure", "protect adopt"), "mperez")

    def test_the_gate_starts_with_what_it_enforced(self):
        self._sealed_then_unreadable()
        with as_tpm():
            cfg = selfprotect.gate_config()
        self.assertTrue(selfprotect.settings(cfg)["enabled"])
        self.assertIs((cfg.get("accounts") or {}).get("require_key") is True, False)

    def test_without_the_tpm_too_it_is_what_was_sealed(self):
        self._sealed_then_unreadable(tpm=False)
        self.assertNotEqual(self.k.files["config"], selfprotect.UNKNOWN)          # cuentasfix4c: con o sin TPM
        self.assertFalse(self.k._require_key())
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "configure", "protect adopt"), "mperez")

    def test_without_anything_sealed_it_is_the_strictest(self):
        self.start()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        repeated(config.config_path())
        self.k = selfprotect.Keeper(selfprotect.gate_config())
        self.assertEqual(self.k.files["config"], selfprotect.UNKNOWN)
        self.assertTrue(self.k._require_key())
        self.assertTrue(selfprotect.settings(selfprotect.gate_config())["enabled"])

    def test_what_is_put_back_as_sealed_is_simply_the_same(self):
        p, good = self._sealed_then_unreadable(tpm=False)
        p.write_bytes(good)
        self.watch()
        self.watch(after=selfprotect.START_GRACE_S + 1)
        self.assertTrue(self.ask({"op": "attest", "file": "config"})["same"])
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_tampered"
                          and e.get("file") == "config" and not e.get("unreadable")], [])

    def test_what_is_put_back_and_does_not_match_is_not_taken(self):
        p, good = self._sealed_then_unreadable(tpm=False)
        d = json.loads(good)
        d.setdefault("channels", {})["loosen"] = "code"                           # otra cosa, que pide cuenta
        p.write_text(json.dumps(d))
        self.watch()
        self.assertEqual(self.k.files["config"], selfprotect.read_watched("config") if False else
                         selfprotect._project("config", json.loads(good)))
        self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])


if __name__ == "__main__":
    unittest.main()

"""Lo que contesta el TPM y lo que hace el gate con ello, de punta a punta y con un TPM 2.0 de verdad (swtpm): un TPM
borrado o cambiado tiene salida (un índice nuevo y los códigos rehechos por una cuenta), y uno que no contesta o que aún
no está no cambia nada y se vuelve a preguntar."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_0112_tpm_una_lectura as una  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import canaryecho, halfstore, selfprotect, tpmlock  # noqa: E402

NEW_KEY = "otra clave bien larga"


class _Boots(una._Halves, _Gate):
    """Un gate con cuentas y su TPM, arrancado las veces que haga falta."""

    def setUp(self):
        super().setUp()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s"),     # los de sus cuentas
                                               "ARX_CONFIG_DIR": os.path.join(self.tmp, "c")}),
                  mock.patch.object(selfprotect, "_half_create_here", lambda: True),
                  mock.patch.object(selfprotect, "_gate_unit_foreign", lambda: False),
                  mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False),   # con LSM bpf o sin él
                  mock.patch.object(halfstore, "take", lambda: []),
                  mock.patch.object(halfstore, "keep", lambda *a, **k: False),
                  mock.patch.object(tpmlock, "take", lambda: None),
                  mock.patch.object(tpmlock, "present", lambda: False),
                  mock.patch.object(tpmlock, "started_before", lambda: [])):
            p.start()
            self.addCleanup(p.stop)

    def boot(self, wipe=False, lose=False):
        """El servidor reiniciado (`wipe`: con el TPM vacío; `lose`: sin la mitad del disco) y el gate, arrancado."""
        if self.k is not None:
            self.k.close()
            self.k = None
            self.tpm.stop()
            if wipe:
                shutil.rmtree(self.tpm.dir)
                os.mkdir(self.tpm.dir)
            self.tpm.start()
        if lose:
            tpmseal.auth_path().unlink()
        tpmseal._half.update(auth=None, done=None, other=False)
        for d in (tpmseal._read, tpmseal._keys, selfprotect._PREPARED):
            d.clear()
        selfprotect.prepare_gate()
        self.start()
        self.k._sync_totp()
        return selfprotect._PREPARED["half"]

    def codes(self):
        return sorted(self.k.accts.get("secrets") or {})

    def enters(self, key):
        return self.login("mperez", key, "configure", "authorize-upgrade --remove", creds=True)

    def leftovers(self):
        return [n for n in os.listdir(config.state_dir()) if n.endswith(tpmseal.ROTATING)]


class AWipedOrChangedTPMHasAWayOut(_Boots):
    def check(self, **how):
        self.assertEqual(self.boot()["state"], "created")
        self.assertEqual(self.codes(), ["ana", "luis", "mperez"])
        self.assertEqual(self.boot()["state"], "ok")
        self.assertEqual(self.codes(), ["ana", "luis", "mperez"], "un reinicio normal los conserva")
        got = self.boot(**how)
        self.assertIn(got["state"], ("gone", "replaced"))
        self.assertTrue(got.get("rotated"), got)
        self.assertEqual(self.codes(), [], "lo sellado con el de antes no abre")
        self.assertIsNotNone(tpmseal._half["auth"])
        ok, why, self.secrets["mperez"], self.seed = accounts.recover("mperez", " ".join(self.seed), NEW_KEY)
        self.assertTrue(ok, why)
        self.k._sync_totp()
        self.assertEqual(self.codes(), ["mperez"])
        self.assertIsNotNone(self.enters(NEW_KEY))
        for _ in range(2):                      # y sano: los arranques siguientes son normales
            self.assertEqual(self.boot()["state"], "ok")
            self.assertEqual(self.codes(), ["mperez"])
            self.assertEqual(self.k.half_state, "ok")
        self.assertIsNotNone(self.enters(NEW_KEY))
        self.assertEqual(self.leftovers(), [])

    def test_wiped(self):
        self.check(wipe=True)

    def test_wiped_and_without_the_disk_half(self):
        self.check(wipe=True, lose=True)

    def test_without_the_disk_half(self):
        self.check(lose=True)

    def test_wiped_before_any_file_of_codes_was_written(self):
        """La llave de datos existe, no abre y ningún fichero está cifrado con ella: se hace otra y el código se rehace."""
        self.boot()
        selfprotect._totp_path().unlink()
        self.assertTrue(self.boot(wipe=True).get("rotated"))
        self.assertFalse(self.k.totp_wait)
        ok, why, self.secrets["mperez"], self.seed = accounts.recover("mperez", " ".join(self.seed), NEW_KEY)
        self.assertTrue(ok, why)
        self.k._sync_totp()
        self.assertEqual(self.boot()["state"], "ok")
        self.assertIn("mperez", self.codes())
        self.assertIsNotNone(self.enters(NEW_KEY))

    def test_what_else_the_gate_seals_starts_again_too(self):
        p = self.as_guardian()
        p.start()
        self.addCleanup(p.stop)
        self.boot()
        canaryecho._write_keyring({"keys": {}, "current": None})
        self.assertEqual(tpmseal.sealed_kind(canaryecho._keys_path().read_bytes()), "tpm2")
        self.assertFalse(canaryecho._read_keyring().get("unavailable"))
        self.assertTrue(self.boot(wipe=True).get("rotated"))
        self.assertFalse(canaryecho._read_keyring().get("unavailable"), "no abre: no es que no conteste")
        canaryecho._write_keyring({"keys": {}, "current": None})
        key, kind = tpmseal._state_key(selfprotect.GATE_SEAL, create=True)
        self.assertEqual((len(key), kind), (32, "tpm2"))
        self.assertEqual(self.boot()["state"], "ok")
        for name, path in selfprotect._half_blobs():
            if name != selfprotect.TOTP_KEY_NAME:
                tpmseal.unseal(name, path.read_bytes())

    def test_it_rotates_again_with_what_does_not_open_any_more_still_there(self):
        self.boot()
        self.assertTrue(self.boot(wipe=True).get("rotated"))
        old = selfprotect._totp_key_path().read_bytes()                    # la cuenta aún no ha rehecho su código
        self.assertTrue(selfprotect.half_rotate())
        self.assertEqual(selfprotect._totp_key_path().read_bytes(), old)
        self.assertEqual(self.boot()["state"], "ok")
        self.assertEqual(self.leftovers(), [])


class ATPMThatDoesNotAnswerChangesNothing(_Boots):
    """Callado, ocupado o aún sin aparecer: nada cambia en el disco, y en cuanto contesta todo abre sin reiniciar."""

    def disk(self):
        return {n: (config.state_dir() / n).read_bytes() for n in
                (tpmseal.HALF_RECORD, tpmseal.HALF_CHECK, tpmseal.auth_path().name, selfprotect.TOTP_KEY_FILE)}

    def rounds(self, n=3):
        for _ in range(n):
            self.k._half_migrate_at = self.k._auth_recheck_at = self.k._totp_key_next = 0.0
            self.k._half_migrate_now()
            self.k._recheck_auth()
            self.k._totp_key_again()
            self.k._load_held()

    def check(self, away):
        self.boot()
        self.boot()
        before = self.disk()
        with away:
            self.assertEqual(self.boot()["state"], "error")
            self.rounds()
            self.assertEqual(self.k.half_state, "error")
            self.assertEqual(self.disk(), before)
        tpmseal._busy["until"] = 0.0
        self.rounds()
        self.assertEqual(self.k.half_state, "ok")
        self.assertEqual(self.codes(), ["ana", "luis", "mperez"])
        self.assertIsNotNone(self.enters(KEY))
        self.assertEqual(self.boot()["state"], "ok")
        self.assertEqual(self.codes(), ["ana", "luis", "mperez"])

    def test_the_chip_is_not_there_yet(self):
        self.check(mock.patch.object(tpmseal, "available", lambda: False))

    def test_it_is_silent(self):
        def raw(tpm, cmd):
            raise tpmseal._mute_error()
        self.check(mock.patch.object(tpmseal._Tpm, "_raw", raw))

    def test_without_a_chip_nor_a_record_there_is_nothing(self):
        with mock.patch.object(tpmseal, "available", lambda: False):
            self.assertEqual(self.boot(), {"state": "none"})
        self.assertIsNone(selfprotect._PREPARED.get("half_held"))


class TheRelayOfTheSetWithTheTPMSilent(_Boots):
    def test_it_waits_for_the_next_round(self):
        self.boot()
        self.boot()
        auth = tpmseal._half["auth"]
        tpmseal._half["auth"] = None                                       # el gate siguiente: lo trae el conjunto
        self.k._half_wait = selfprotect._boot_clock() + 60
        sec = mock.Mock(half_take=lambda: (selfprotect._boot_clock() + 60, auth))
        with mock.patch.object(tpmseal, "half_rotate_recover", mock.Mock(side_effect=tpmseal.TPMError(0x922, "retry"))):
            self.k._half_from_set(sec)
        self.assertIsNone(tpmseal._half["auth"])
        self.k._half_pending_again()
        self.assertEqual(tpmseal._half["auth"], auth)


class TheSetBringsWhatTheStateIsReadWith(_Boots):
    """El gate de antes se fue con permiso y dejó en su conjunto la mitad del TPM; el siguiente, en el mismo arranque, no
    puede leerla del TPM ni, sin ella, comprobar el estado que dice qué conjunto era."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(selfprotect, "_boot_id", lambda: "b1")
        p.start()
        self.addCleanup(p.stop)

    def again(self, noted=True):
        self.boot()
        self.boot()
        auth, path = tpmseal._half["auth"], "/sys/fs/bpf/arx-sec-7"
        if noted:
            self.k.auth["set"] = {"boot": "b1", "path": path}
        self.k._persist_auth()
        self.k.close()
        tpmseal._half.update(auth=None, done=None, other=False)
        for d in (tpmseal._read, tpmseal._keys, selfprotect._PREPARED):
            d.clear()
        selfprotect.prepare_gate()
        self.start()
        self.assertEqual((selfprotect._PREPARED["half"]["state"], self.k.auth_seal), ("locked", "unavailable"))
        self.left = [(float("inf"), auth)]
        self.k.sec = mock.Mock(path=path, half_take=lambda: self.left.pop() if self.left else None,
                               **{"anchors.return_value": {}, "anchor_entries.return_value": {}})
        self.k._adopt_unverified = True
        return auth

    def said(self):
        return [e for e in self.k.events if e.get("action") == "self_tpm_half"]

    def test_it_is_taken_and_the_state_is_read(self):
        auth = self.again()
        self.assertEqual(self.said(), [])                     # puede llegar: aún no hay nada que avisar
        with mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None if rec else "x"):
            self.k._check_adopted()
            self.assertEqual((tpmseal._half["auth"], self.k.half_state, self.left), (auth, "ok", []))
            self.k._recheck_auth()
            self.assertEqual(self.k.auth_seal, "ok")
            self.k._check_adopted()
        self.assertFalse(self.k._adopt_unverified)
        self.k._load_held()
        self.assertEqual(self.codes(), ["ana", "luis", "mperez"])
        self.assertIsNotNone(self.enters(KEY))
        self.assertEqual(self.said(), [])

    def test_what_the_tpm_does_not_vouch_for_is_not_taken(self):
        self.again()
        self.left = [(float("inf"), b"z" * 32)]
        self.k._check_adopted()
        self.assertIsNone(tpmseal._half["auth"])
        self.assertEqual((self.k.half_state, self.k.auth_seal), ("locked", "unavailable"))
        with mock.patch.object(selfprotect.time, "monotonic", lambda: self.k._half_wait + 1):
            self.k._half_wait_due()
        self.assertEqual([e["state"] for e in self.said()], ["locked"])

    def test_without_a_set_of_this_boot_it_is_said_at_once(self):
        self.again(noted=False)
        self.assertEqual([e["state"] for e in self.said()], ["locked"])


if __name__ == "__main__":
    unittest.main()

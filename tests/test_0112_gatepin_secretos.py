"""0.1.2 · gatepin (rev-gatepin14, U1): el fichero de los secretos de las cuentas, atado al estado sellado del gate.

El gate guarda en su estado sellado (gate-auth.json; con TPM, atado al contador) las huellas de las semillas que
escribió en gate-totp.json. Al arrancar, un fichero que no casa con ellas (lo puso otro con todo parado: decidiría los
códigos de las cuentas) no se toma: el gate espera y lo dice en crítico. Sin estado (una instalación nueva) se toma.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp, tpmseal  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_gate import KEY  # noqa: E402
from test_0112_cuentas_totp_gate import _Held  # noqa: E402

NAMES = ("mperez", "ana", "luis")


class _Plant(_Held):
    def path(self):
        return config.state_dir() / selfprotect.TOTP_FILE

    def plant(self, secrets):
        """Con todo parado, otro fichero en su sitio (con el formato del gate)."""
        doc = self.k._totp_doc(secrets)
        self.path().write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
        os.chmod(self.path(), 0o600)

    def actions(self):
        return [e["action"] for e in self.k.events]


class TheSecretsFileIsTheOneTheGateSealed(_Plant):
    def test_the_state_remembers_what_the_gate_wrote(self):
        self.held_and_scrubbed()
        state = json.loads((config.state_dir() / accounts.GATE_STATE).read_text(encoding="utf-8"))
        self.assertEqual(state["totp_prints"], [selfprotect._totp_prints({n: self.secrets[n] for n in NAMES})])
        self.assertNotIn(self.secrets["mperez"], json.dumps(state), "huellas, nunca las semillas")

    def test_a_file_put_with_everything_stopped_is_not_taken(self):
        self.held_and_scrubbed()
        other = {n: totp.new_secret() for n in NAMES}
        self.plant(other)
        self.start()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))
        self.assertNotIn(other["mperez"], (self.k.accts.get("secrets") or {}).values())
        self.assertIn("self_secrets_replaced", self.actions())
        got = selfprotect.findings([e for e in self.k.events if e["action"] == "self_secrets_replaced"])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("no lo toma", got[0]["detail"])
        self.k._load_held()
        self.assertEqual(self.k.totp_wait_why, "replaced", "una vuelta después tampoco lo toma")

    def test_one_seed_changed_is_enough(self):
        self.held_and_scrubbed()
        self.plant({**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()})
        self.start()
        self.assertEqual(self.k.totp_wait_why, "replaced")

    def test_without_a_state_on_a_new_machine_it_is_taken(self):
        """Sin TPM no hay con qué decir que esta máquina ya selló: como una instalación nueva (lo dice doctor)."""
        self.held_and_scrubbed()
        other = {n: totp.new_secret() for n in NAMES}
        self.plant(other)
        (config.state_dir() / accounts.GATE_STATE).unlink()
        self.start()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], other["mperez"], "una instalación nueva: el que hay")
        self.assertNotIn("self_secrets_replaced", self.actions())

    def test_without_a_state_on_a_machine_that_already_sealed_it_is_not_taken(self):
        """rev-gatepin16 (U1-c): con TPM, la llave del MAC del estado sellada, el contador ya usado o un fichero cifrado
        dicen que aquí ya selló: sin estado, lo borraron; el fichero no se toma."""
        for sign in ("tpmkey", "counter", "file"):
            with self.subTest(sign=sign):
                self.held_and_scrubbed()
                data_key = b"d" * 32 if sign == "file" else None
                self.k._totp_key = data_key
                self.plant({n: totp.new_secret() for n in NAMES})       # con la llave de datos: cifrado (v 2)
                (config.state_dir() / accounts.GATE_STATE).unlink()
                key = tpmseal._key_path(selfprotect.GATE_SEAL)
                if sign == "tpmkey":
                    key.write_bytes(b"sellada")
                else:
                    key.unlink(missing_ok=True)   # el gate la escribe también sin TPM: que decida solo esta señal
                # pista cuentas (W5): sin la anotación del registro encadenado, para que decida solo esta señal; el
                # contador se lee sin crearlo (_nv_seen). Con él pasado de cero y sin otro rastro es «previous»: una
                # instalación anterior de Arx en este TPM (no se sabe si se borró o se quitó con permiso)
                with mock.patch.object(tpmseal, "available", lambda: True), \
                        mock.patch.object(tpmseal, "nv_read", lambda: 7 if sign == "counter" else None), \
                        mock.patch.object(tpmseal, "_nv_seen", lambda: 7 if sign == "counter" else 0), \
                        mock.patch.object(selfprotect, "_chain_says_sealed", lambda: False), \
                        mock.patch.object(tpmseal, "state_seal", lambda name, d, nv=-1: dict(d)), \
                        mock.patch.object(selfprotect, "totp_data_key", lambda create=False: data_key):
                    tpmseal._keys.clear()      # la llave del estado que abrió el gate de antes, en este proceso
                    self.start()
                self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "unverified"))
                got = selfprotect.findings([e for e in self.k.events if e["action"] == "self_secrets_unverified"])
                self.assertIn("anterior" if sign == "counter" else "borrado", got[0]["detail"])
                with contextlib.suppress(OSError):
                    key.unlink()
                self.k.close()

    def test_without_a_tpm_what_the_gate_left_says_it_was_deleted(self):
        """Sin TPM, una llave «en claro» no avala nada; lo que el gate deja de su estado en el registro encadenado, sí:
        sin estado, «gone» (pista cuentas, W5), y el fichero no se toma."""
        self.held_and_scrubbed()
        self.plant({n: totp.new_secret() for n in NAMES})
        (config.state_dir() / accounts.GATE_STATE).unlink()
        tpmseal._key_path(selfprotect.GATE_SEAL).write_bytes(b"en claro")
        with mock.patch.object(tpmseal, "available", lambda: False), mock.patch.object(tpmseal, "nv_read", lambda: 9):
            self.start()
        self.assertEqual(self.k.auth_seal, "gone")
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "unverified"))
        got = selfprotect.findings([e for e in self.k.events if e["action"] == "self_secrets_unverified"])
        self.assertIn("borrado", got[0]["detail"])

    def test_a_new_machine_with_a_tpm_still_takes_what_there_is(self):
        self.held_and_scrubbed()
        other = {n: totp.new_secret() for n in NAMES}
        self.plant(other)
        (config.state_dir() / accounts.GATE_STATE).unlink()
        # una máquina nueva: sin los rastros del estado de un gate anterior (su llave y la anotación en el registro
        # encadenado: pista cuentas, W5) y con el contador a cero
        tpmseal._key_path(selfprotect.GATE_SEAL).unlink(missing_ok=True)
        with mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "nv_read", lambda: 0), \
                mock.patch.object(tpmseal, "_nv_seen", lambda: 0), \
                mock.patch.object(selfprotect, "_state_traces", lambda: False), \
                mock.patch.object(tpmseal, "state_seal", lambda name, d, nv=-1: dict(d)), \
                mock.patch.object(selfprotect, "totp_data_key", lambda create=False: None):
            tpmseal._keys.clear()              # la llave del estado que abrió el gate de antes, en este proceso
            self.start()
        self.assertFalse(self.k.totp_wait, self.k.totp_wait_why)

    def test_the_same_file_after_a_restart_is_taken(self):
        self.held_and_scrubbed()
        self.start()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_what_the_gate_writes_later_stays_bound(self):
        self.held_and_scrubbed()
        new = {**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()}
        self.assertTrue(self.k._write_totp(new))
        self.start()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["ana"], new["ana"])

    def test_a_cut_between_the_state_and_the_file_is_not_an_alarm(self):
        """El estado sabe lo nuevo antes de escribir el fichero: si se corta entre los dos, el de antes sigue valiendo."""
        self.held_and_scrubbed()
        new = {**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()}
        before = self.k.auth["totp_prints"][-1]
        self.k.auth["totp_prints"] = [before, selfprotect._totp_prints(new)]
        self.assertTrue(self.k._persist_auth())
        self.start()                                   # el fichero sigue siendo el de antes
        self.assertFalse(self.k.totp_wait)


class WithTheStateNotCheckedYet(_Plant):
    """Lab de swtpm: un gate que arranca sin poder comprobar aún su estado (tpm-auth.key la guarda el conjunto que el
    guardián le pasará, o el TPM no contesta) no toma un fichero que se deja leer: espera (y así el guardián le pasa el
    conjunto), lo compara con las huellas en cuanto comprueba el estado y entonces lo toma o lo deja."""

    def start_unchecked(self):
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))):
            self.start()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "unchecked"))

    def check_now(self):
        self.k._auth_recheck_at = 0.0
        self.k._recheck_auth(now=time.time() + 3600)

    def test_its_own_file_is_taken_once_checked(self):
        self.held_and_scrubbed()
        self.start_unchecked()
        self.assertNotIn(self.secrets["mperez"], (self.k.accts.get("secrets") or {}).values(), "aún no")
        self.k._load_held()
        self.assertEqual(self.k.totp_wait_why, "unchecked", "una vuelta tampoco lo toma antes de comprobar")
        self.check_now()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_a_planted_file_is_left_once_checked(self):
        self.held_and_scrubbed()
        other = {n: totp.new_secret() for n in NAMES}
        self.plant(other)
        self.start_unchecked()
        self.check_now()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))
        self.assertNotIn(other["mperez"], (self.k.accts.get("secrets") or {}).values())
        self.assertIn("self_secrets_replaced", self.actions())

    def test_the_guardian_hands_over_to_a_gate_that_waits(self):
        self.held_and_scrubbed()
        self.start_unchecked()
        st = self.ask({"op": "secrets_state"})
        self.assertTrue(st["totp_wait"], "espera los secretos: el guardián le pasa el conjunto")


class EachSeedHasItsPrint(_Plant):
    """rev-gatepin15: cada semilla del fichero tiene su huella en el estado sellado, sin mirar accounts.json; lo que el
    estado conoce y falta en el fichero (una baja) no lo bloquea."""

    def test_a_seed_the_state_has_no_print_for_is_not_taken(self):
        self.held_and_scrubbed()
        self.start()
        other = {"otra": totp.new_secret(), **{n: self.secrets[n] for n in ("ana", "luis")}}
        self.k.accts["accounts"] = {n: {"status": "active"} for n in other}
        self.assertFalse(self.k._totp_fits(other))
        self.assertFalse(self.k._totp_check(other))
        self.assertEqual(self.k.totp_wait_why, "replaced")

    def test_what_accounts_json_lists_does_not_decide(self):
        self.held_and_scrubbed()
        self.start()
        mine = {n: self.secrets[n] for n in NAMES}
        for listed in ({}, {"otra": {}}, {n: {} for n in NAMES}):
            self.k.accts["accounts"] = listed
            self.assertTrue(self.k._totp_fits(mine))
            self.assertFalse(self.k._totp_fits({**mine, "otra": totp.new_secret()}))

    def test_an_account_missing_from_the_file_does_not_block(self):
        self.held_and_scrubbed()
        self.start()
        self.assertTrue(self.k._totp_fits({n: self.secrets[n] for n in ("mperez", "ana")}))
        self.assertFalse(self.k._totp_fits({}))

    def _restarted(self):
        self.k._sync_totp()
        self.start()
        self.assertFalse(self.k.totp_wait, self.k.totp_wait_why)
        return self.k

    def test_an_account_added_with_an_account_survives_a_restart(self):
        self.held_and_scrubbed()
        self.manage("mperez", KEY)
        ok, code = accounts.invite("mperez", "eva", "eva", "subadmin", ["read"])
        self.assertTrue(ok, code)
        ok, why, secret, _seed = accounts.enroll("eva", code, "frase larga de la invitada")
        self.assertTrue(ok, why)
        self.k._sync_totp()
        self.assertEqual(self._restarted().accts["secrets"]["eva"], secret)

    def test_an_account_removed_with_an_account_survives_a_restart(self):
        self.held_and_scrubbed()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account remove"), "mperez")
        self.assertTrue(accounts.remove("mperez", "luis")[0])
        k = self._restarted()
        self.assertEqual(k.accts["secrets"]["mperez"], self.secrets["mperez"])
        self.assertNotIn("luis", k.accts.get("accounts") or {})

    def test_an_account_replaced_by_another_name_survives_a_restart(self):
        """Lo más parecido a cambiar el nombre de una cuenta: quitarla y dar de alta otra (las dos con cuenta)."""
        self.held_and_scrubbed()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account remove"), "mperez")
        self.assertTrue(accounts.remove("mperez", "luis")[0])
        self.k._sync_totp()
        self.manage("mperez", KEY)
        ok, code = accounts.invite("mperez", "luisa", "luisa", "subadmin", ["read"])
        self.assertTrue(ok, code)
        ok, why, secret, _seed = accounts.enroll("luisa", code, "otra frase larga de la invitada")
        self.assertTrue(ok, why)
        self.k._sync_totp()
        k = self._restarted()
        self.assertEqual(k.accts["secrets"]["luisa"], secret)
        self.assertNotIn("luis", k.accts["secrets"])


class OnlyWithTheStateChecked(_Plant):
    """rev-gatepin15: el fichero se compara con las huellas de un estado comprobado, también cuando se lee al llegar el
    conjunto; y el gate no lo escribe mientras su estado sigue sin comprobar."""

    def _start_kernel_wait(self, state="unavailable"):
        """El fichero no se deja leer al arrancar (lo guarda el conjunto)."""
        def unreadable(*a, **k):
            raise selfprotect.TotpUnreadable("kernel")
        opener = (lambda name, d: (state, dict(d))) if state else tpmseal.state_open
        with mock.patch.object(tpmseal, "state_open", opener), \
                mock.patch.object(selfprotect, "load_totp", unreadable):
            self.start()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "kernel"))

    def check_now(self):
        self.k._auth_recheck_at = 0.0
        self.k._recheck_auth(now=time.time() + 3600)

    def test_read_when_the_set_comes_and_not_checked_yet_it_waits(self):
        self.held_and_scrubbed()
        self._start_kernel_wait()
        self.assertIsNotNone(self.k._auth_recheck)
        self.plant({n: totp.new_secret() for n in NAMES})
        self.k._load_held()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "unchecked"))
        self.check_now()
        self.assertEqual(self.k.totp_wait_why, "replaced")

    def test_read_when_the_set_comes_its_own_file_is_taken_once_checked(self):
        self.held_and_scrubbed()
        self._start_kernel_wait()
        self.k._load_held()
        self.assertEqual(self.k.totp_wait_why, "unchecked")
        self.check_now()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_with_the_state_checked_a_file_read_later_is_compared_too(self):
        """El estado se comprobó al arrancar y el fichero no se dejaba leer: el que se lee al llegar el conjunto se
        compara con las huellas (mutante g2)."""
        self.held_and_scrubbed()
        self._start_kernel_wait(state=None)
        self.assertIsNone(self.k._auth_recheck)
        self.plant({n: totp.new_secret() for n in NAMES})
        self.k._load_held()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))
        self.assertIn("self_secrets_replaced", self.actions())

    def test_the_state_is_checked_as_soon_as_the_set_is_adopted(self):
        self.held_and_scrubbed()
        self._start_kernel_wait()
        from arx.modules import bpflsm
        from test_0112_cuentas_totp_gate import FakeSet
        with mock.patch.object(bpflsm.SecretGuard, "adopt", classmethod(lambda c, p, i: FakeSet(p))), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: []), \
                mock.patch.object(self.k, "_record_set", lambda: None):
            self.k._handover = {"path": "/sys/fs/bpf/arx-sec-9", "ids": {}}
            self.k._establish_secrets()
        self.assertIsNone(self.k._auth_recheck, "comprobado al adoptarlo, antes de leer el fichero")
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_not_written_while_the_state_is_not_checked(self):
        self.held_and_scrubbed()
        before = self.path().read_bytes()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))):
            self.start()
        self.assertFalse(self.k._write_totp({**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()}))
        self.assertEqual(self.path().read_bytes(), before)

    def test_the_new_prints_are_sealed_before_the_file_changes(self):
        """Mutante g4: cuando el fichero nuevo ocupa su sitio, el estado del disco ya tiene sus huellas."""
        self.held_and_scrubbed()
        new = {**{n: self.secrets[n] for n in NAMES}, "ana": totp.new_secret()}
        seen, real = [], os.replace
        state = config.state_dir() / accounts.GATE_STATE

        def replace(a, b, *args, **kw):
            if os.path.basename(str(b)) == selfprotect.TOTP_FILE:
                seen.append(json.loads(state.read_text(encoding="utf-8")).get("totp_prints"))
            return real(a, b, *args, **kw)
        with mock.patch.object(selfprotect.os, "replace", replace):
            self.assertTrue(self.k._write_totp(new))
        self.assertEqual(len(seen), 1)
        self.assertIn(selfprotect._totp_prints(new), seen[0])

    def test_what_was_taken_before_the_check_is_compared_then(self):
        """Mutante g19: lo que estuviera tomado antes de comprobar el estado se compara con las huellas al comprobarlo."""
        self.held_and_scrubbed()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))):
            self.start()
        self.k._held_pending = None
        other = {n: totp.new_secret() for n in NAMES}
        self.k.totp_wait, self.k.totp_wait_why, self.k.totp_saved = False, None, dict(other)
        self.check_now()
        self.assertEqual(self.k.totp_wait_why, "replaced")

    def test_its_own_taken_before_the_check_stays(self):
        self.held_and_scrubbed()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))):
            self.start()
        self.k._held_pending = None
        self.k.totp_wait, self.k.totp_wait_why = False, None
        self.k.totp_saved = {n: self.secrets[n] for n in NAMES}
        self.check_now()
        self.assertFalse(self.k.totp_wait)


class WhatTheSeedsGaveGoesWithThem(_Plant):
    """rev-gatepin15: un fichero que deja de tomarse se lleva lo que dieron los códigos de esas cuentas: sus pases de
    código, su ventana y sus permisos (lo de una llave de seguridad se queda)."""

    def test_passes_window_and_permits_of_those_accounts(self):
        self.held_and_scrubbed()
        self.start()
        now = time.time()
        self.k.grants = {"a": {"account": "mperez", "factor": "totp", "exp": now + 99},
                         "b": {"account": "mperez", "factor": "key", "exp": now + 99},
                         "c": {"account": "otra", "factor": "totp", "exp": now + 99}}
        self.k.unlocked_until = now + 300
        self.k.windows = [{"account": "mperez", "until": now + 300}]
        self.k.mod_unlocked_until, self.k._mod_unlocked_by = now + 300, "ana"
        self.k.permits = {"remove": {"by": "luis", "until": now + 300}, "downgrade": {"by": "otra", "until": now + 9}}
        closed = []
        with mock.patch.object(self.k, "_unlock_until", lambda until, pid, what, account=None: closed.append(what)):
            self.k._totp_check({n: totp.new_secret() for n in NAMES})
        self.assertEqual(sorted(self.k.grants), ["b", "c"])
        self.assertEqual(closed, ["lock"])
        self.assertEqual(self.k.mod_unlocked_until, 0.0)
        self.assertEqual(sorted(self.k.permits), ["downgrade"])

    def test_the_critical_says_what_it_took_back_and_that_it_stays_done(self):
        f = selfprotect.findings([{"action": "self_secrets_replaced", "at": 1,
                                   "revoked": {"passes": 2, "window": True, "permits": ["remove"]}}])[0]
        self.assertIn("2 pase(s)", f["why"])
        self.assertIn("no se deshace", f["why"])
        g = selfprotect.findings([{"action": "self_secrets_replaced", "at": 1}])[0]
        self.assertNotIn("no se deshace", g["why"], "sin nada retirado, no lo dice")

    def test_a_modules_window_opened_with_an_account_goes_with_its_seeds(self):
        """Mutante m15: abierta de verdad (con cuenta), no puesta a mano."""
        self.held_and_scrubbed()
        self.start()
        c = self.login("mperez", KEY, "maintain", "protect modules guard", creds=True)
        self.assertTrue(self.ask({"op": "unlock", "scope": "modules", **c.gate})["ok"])
        self.assertGreater(self.k.mod_unlocked_until, time.time())
        self.k._totp_check({n: totp.new_secret() for n in NAMES})
        self.assertEqual(self.k.mod_unlocked_until, 0.0)

    def test_a_modules_window_opened_by_word_belongs_to_no_account(self):
        self.held_and_scrubbed()
        self.start()
        self.k._mod_unlocked_by = "mperez"
        with mock.patch.object(selfprotect.config, "verify_word", lambda w, ref: True), \
                mock.patch.object(self.k, "_sync_modules", lambda: None):
            self.k._unlock_modules("palabra", 5, None)
        self.assertIsNone(self.k._mod_unlocked_by)

    def test_nothing_of_other_accounts(self):
        self.held_and_scrubbed()
        self.start()
        now = time.time()
        self.k.grants = {"c": {"account": "otra", "factor": "totp", "exp": now + 99}}
        self.k.unlocked_until, self.k.windows = now + 300, [{"account": "otra", "until": now + 300}]
        closed = []
        with mock.patch.object(self.k, "_unlock_until", lambda until, pid, what, account=None: closed.append(what)):
            self.k._totp_check({"mperez": totp.new_secret()})
        self.assertEqual(sorted(self.k.grants), ["c"])
        self.assertEqual(closed, [])


class APlainFileWhereTheGateEncrypts(_Plant):
    """rev-gatepin15: con la llave de datos de antes del arranque, el fichero va cifrado: uno en claro no es el del
    gate. Sin ella (una instalación que venía en claro y ahora cifra por primera vez), en claro se toma y se reescribe
    cifrado."""

    def setUp(self):
        self.calls = []

        def seal(name, data, *a, **k):
            return tpmseal.HEADER + b" tpm2\n" + bytes(reversed(data))

        def unseal(name, blob):
            head, _, body = blob.partition(b"\n")
            if head != tpmseal.HEADER + b" tpm2":
                raise ValueError("no abre")
            return bytes(reversed(body))
        # lo que un arranque anterior del proceso dejó preparado (la llave de datos) no vale aquí: la abre el gate
        for p in (mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "seal", seal),
                  mock.patch.object(tpmseal, "unseal", unseal), mock.patch.dict(selfprotect._PREPARED, {}, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        super().setUp()

    def write_plain(self, secrets):
        self.path().write_text(json.dumps({"v": 1, "secrets": secrets}), encoding="utf-8")
        os.chmod(self.path(), 0o600)

    def test_plain_where_the_key_was_already_there_is_not_taken(self):
        self.held_and_scrubbed()
        self.assertTrue((config.state_dir() / selfprotect.TOTP_KEY_FILE).exists())
        self.write_plain({n: self.secrets[n] for n in NAMES})
        self.start()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))
        self.assertIn("self_secrets_replaced", self.actions())

    def test_load_totp_says_so(self):
        self.held_and_scrubbed()
        self.write_plain({"mperez": "JBSWY3DPEHPK3PXP"})
        with self.assertRaises(selfprotect.TotpPlain):
            selfprotect.load_totp(strict=True, key=b"k" * 32, open_key=False, plain_ok=False)
        self.assertEqual(selfprotect.load_totp(strict=False, plain_ok=False), {})
        self.assertEqual(selfprotect.load_totp(strict=True, plain_ok=True), {"mperez": "JBSWY3DPEHPK3PXP"})

    def test_a_plain_install_that_now_encrypts_is_taken_and_rewritten(self):
        self.held_and_scrubbed()
        mine = {n: self.secrets[n] for n in NAMES}
        (config.state_dir() / selfprotect.TOTP_KEY_FILE).unlink()
        self.k.auth.pop("totp_v", None)                    # el estado de un gate que aún no cifraba
        self.assertTrue(self.k._persist_auth())
        self.write_plain(mine)
        self.start()
        self.assertFalse(self.k.totp_wait, self.k.totp_wait_why)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])
        self.k.totp_saved, self.k._totp_sig = {}, None          # lo que hay, a escribir (cifrado ya)
        self.k._sync_totp()
        self.assertEqual(json.loads(self.path().read_text(encoding="utf-8"))["v"], 2)


class TheStateSaysTheGateEncrypts(_Plant):
    """rev-gatepin16 (U1-c, 3): que el gate ya cifraba lo dice su estado sellado (totp_v), no que gate-totp.key esté."""

    def setUp(self):
        def seal(name, data, *a, **k):
            return tpmseal.HEADER + b" tpm2\n" + bytes(reversed(data))

        def unseal(name, blob):
            head, _, body = blob.partition(b"\n")
            if head != tpmseal.HEADER + b" tpm2":
                raise ValueError("no abre")
            return bytes(reversed(body))
        for p in (mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "seal", seal),
                  mock.patch.object(tpmseal, "unseal", unseal), mock.patch.dict(selfprotect._PREPARED, {}, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        super().setUp()

    def write_plain(self, secrets):
        self.path().write_text(json.dumps({"v": 1, "secrets": secrets}), encoding="utf-8")

    def test_the_state_remembers_it(self):
        self.held_and_scrubbed()
        state = json.loads((config.state_dir() / accounts.GATE_STATE).read_text(encoding="utf-8"))
        self.assertEqual(state.get("totp_v"), 2)

    def test_with_its_key_gone_too_a_plain_file_is_still_not_taken(self):
        self.held_and_scrubbed()
        (config.state_dir() / selfprotect.TOTP_KEY_FILE).unlink()
        self.write_plain({n: self.secrets[n] for n in NAMES})
        self.start()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))

    def test_read_when_the_set_comes_a_plain_file_is_not_taken(self):
        """Mutante m8: el camino de _load_held (el fichero no se dejaba leer al arrancar)."""
        self.held_and_scrubbed()

        def unreadable(*a, **k):
            raise selfprotect.TotpUnreadable("kernel")
        with mock.patch.object(selfprotect, "load_totp", unreadable):
            self.start()
        self.assertEqual(self.k.totp_wait_why, "kernel")
        self.write_plain({n: self.secrets[n] for n in NAMES})
        self.k._load_held()
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "replaced"))

    def test_a_state_from_before_the_field_goes_by_the_key(self):
        self.held_and_scrubbed()
        path = config.state_dir() / accounts.GATE_STATE
        d = json.loads(path.read_text(encoding="utf-8"))
        d.pop("totp_v", None)
        path.write_text(json.dumps(d), encoding="utf-8")
        self.write_plain({n: self.secrets[n] for n in NAMES})
        with mock.patch.object(tpmseal, "state_open", lambda name, x: ("ok", {k: v for k, v in dict(x).items()
                                                                              if k != "tpm"})):
            self.start()
        self.assertEqual(self.k.totp_wait_why, "replaced", "con la llave de antes, en claro no")


class TheStateAndItsPrintFromOneRead(_Plant):
    def test_one_read_of_the_state_file(self):
        """rev-gatepin15 (Q4): el contenido juzgado y la huella que vigila watch_auth_file, de los mismos bytes."""
        self.held_and_scrubbed()
        state = config.state_dir() / accounts.GATE_STATE
        raw = state.read_bytes()
        real = config.read_json

        def no_second_read(path, default=None):
            if os.path.basename(str(path)) == accounts.GATE_STATE:
                raise AssertionError("segunda lectura del estado")
            return real(path, default)
        real_sha = selfprotect._file_sha

        def no_second_sha(path):
            if os.path.basename(str(path)) == accounts.GATE_STATE:
                raise AssertionError("segunda lectura del estado")
            return real_sha(path)
        with mock.patch.object(config, "read_json", no_second_read), \
                mock.patch.object(selfprotect, "_file_sha", no_second_sha):
            self.start()
        self.assertEqual(self.k._auth_sig, hashlib.sha256(raw).hexdigest())


class AStateThatDoesNotCheckOut(_Plant):
    """U1 (decisión de rev-gatepin15): con el estado sellado del gate falsificado, de antes sin la marca que lo explica o
    con su llave del TPM perdida sin re-sellado preparado, el fichero de los secretos no se toma (no hay con qué saber
    que es el del gate): espera, crítico con la salida exacta. Una instalación nueva, lo de una versión sin estado del
    gate, lo explicado y lo preparado con cuenta, sí."""

    def start_as(self, verdict, **patches):
        ps = [mock.patch.object(tpmseal, "state_open", lambda name, d: (verdict, dict(d)))]
        ps += [mock.patch.object(selfprotect, k, v) for k, v in patches.items()]
        for p in ps:
            p.start()
        try:
            self.start()
        finally:
            for p in reversed(ps):
                p.stop()

    def unverified(self):
        return [e for e in self.k.events if e["action"] == "self_secrets_unverified"]

    def test_forged_rolled_back_and_key_lost_are_not_taken(self):
        for verdict in ("forged", "rolled_back", "key_lost"):
            with self.subTest(verdict=verdict):
                self.held_and_scrubbed()
                self.start_as(verdict, _reseal_prepared=lambda now=None: False)
                self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "unverified"))
                self.assertNotIn(self.secrets["mperez"], (self.k.accts.get("secrets") or {}).values())
                got = selfprotect.findings(self.unverified())
                self.assertEqual(got[0]["sev"], "crit")
                self.k._load_held()
                self.assertEqual(self.k.totp_wait_why, "unverified", "una vuelta después tampoco")
                self.assertEqual(len(self.unverified()), 1, "y no lo vuelve a decir en cada vuelta")
                self.k.close()

    def test_the_way_out_says_exactly_what_to_do(self):
        self.held_and_scrubbed()
        self.start_as("forged")
        f = selfprotect.findings(self.unverified())[0]
        for want in ("sudo arx account recover <nombre>", "sudo arx account remove <nombre>",
                     "sudo arx account invite <nombre> --role", "sudo arx account claim", "reescrito por otro"):
            self.assertIn(want, f["detail"] + " " + f["why"])
        r = selfprotect.findings([{"action": "self_secrets_replaced", "at": 1}])[0]
        self.assertIn("sudo arx account invite <nombre> --role", r["why"], "también cuando no casa")
        self.assertNotIn("Reinicia el servidor", r["why"])

    def test_what_is_explained_or_prepared_with_an_account_is_taken(self):
        self.held_and_scrubbed()
        self.start_as("key_lost", _reseal_prepared=lambda now=None: True)
        self.assertFalse(self.k.totp_wait, "un re-sellado preparado con cuenta")
        self.k.close()
        with mock.patch.object(selfprotect.Keeper, "_unsaved_episode", lambda k, known: ({}, {"state": {}}, [])):
            self.start_as("rolled_back")
        self.assertFalse(self.k.totp_wait, "lo de antes que explica la marca de un gate que no pudo guardar")

    def test_a_new_install_and_states_without_a_seal_are_taken(self):
        for verdict in ("ok", "plain", "unsealed"):
            with self.subTest(verdict=verdict):
                self.held_and_scrubbed()
                self.start_as(verdict)
                self.assertFalse(self.k.totp_wait, verdict)
                self.k.close()
        self.held_and_scrubbed()
        (config.state_dir() / accounts.GATE_STATE).unlink()          # nueva, o desde 0.1.1.1 (sin estado del gate)
        self.start()
        self.assertFalse(self.k.totp_wait)

    def test_a_verdict_that_comes_late_decides_too(self):
        self.held_and_scrubbed()
        self.start_as("unavailable")
        self.assertEqual(self.k.totp_wait_why, "unchecked")
        self.k._auth_recheck_at = 0.0
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("forged", dict(d))):
            self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "unverified"))
        self.assertTrue(self.unverified())

    def test_read_when_the_set_comes_it_is_not_taken_either(self):
        self.held_and_scrubbed()

        def unreadable(*a, **k):
            raise selfprotect.TotpUnreadable("kernel")
        with mock.patch.object(selfprotect, "load_totp", unreadable):
            self.start_as("forged")
        self.assertEqual(self.k.totp_wait_why, "kernel")
        self.k._load_held()
        self.assertEqual(self.k.totp_wait_why, "unverified")

    def test_without_a_file_the_gate_still_writes_its_own(self):
        """Lo que no se puede creer es un fichero que ya estaba: el que el gate escribe (la reinstalación que trae sus
        secretos en secrets.json) es suyo."""
        self.held_and_scrubbed()
        self.path().unlink()
        self.start_as("forged")
        self.assertFalse(self.k.totp_wait, "sin fichero, nada que rechazar")
        self.assertTrue(self.k._state_unverified)
        self.k.accts.setdefault("secrets", {})["mperez"] = self.secrets["mperez"]
        self.k._sync_totp()
        self.assertTrue(self.path().exists())
        self.assertFalse(self.k._state_unverified)

    def test_the_twelve_words_leave_a_state_of_its_own(self):
        self.held_and_scrubbed()
        self.start_as("forged")
        self.assertTrue(self.k._state_unverified)
        with mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False):
            self.k._abandon_locked("mperez")
        self.assertFalse(self.k._state_unverified)
        self.assertFalse(self.k.totp_wait)
        state = json.loads((config.state_dir() / accounts.GATE_STATE).read_text(encoding="utf-8"))
        # rev-integra (S1): las cuentas que aún tienen que rehacer su código, con una huella que ninguna semilla da
        lost = sorted(n for n in self.k.accts["accounts"] if not self.k.accts["secrets"].get(n))
        self.assertEqual(state.get("totp_prints"), [{n: selfprotect.TOTP_PRINT_LOCKED for n in lost}] if lost else [])
        self.k._sync_totp()                              # el repaso escribe su fichero (lo que tiene)
        self.k.close()
        self.start()                                     # su estado, ya del gate: se comprueba y el fichero suyo, se toma
        self.assertFalse(self.k.totp_wait, self.k.totp_wait_why)


if __name__ == "__main__":
    unittest.main()

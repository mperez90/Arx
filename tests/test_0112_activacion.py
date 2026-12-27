"""0.1.2 · la activación de una cuenta no se pierde y la primera llave siempre entra con clave y código. Instalación
desatendida (require_key por defecto) hasta la primera llave; y desde cada estado de la foto del gate, con las
credenciales buenas hay salida, y con las malas ninguna.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import gate_cli, selfprotect  # noqa: E402
from _cuentas_fake import KEY, TestKey, _Gate  # noqa: E402

LAB = TestKey("lab")


class _NewInstall(_Gate):
    def setUp(self):
        super().setUp()
        for p in (accounts._path(), config.secrets_path()):
            if os.path.exists(p):
                os.unlink(p)
        config.save_config({})
        accounts._forget_gate()
        self.start()
        ok, why, self.secrets["labadmin"], _seed = accounts.init_superadmin("labadmin", "L", KEY,
                                                                            require_key_if_new=True)
        self.assertTrue(ok, why)
        self.assertTrue(accounts.require_key())
        self.assertIsNone(selfprotect.adopt_accounts(None))          # setup, con el gate en marcha

    def photo(self):
        return self.k.accts["accounts"]["labadmin"]

    def first_key(self, key=KEY, code=None):
        """Como `arx account key add`: la cuenta, su clave y su código (accounts_cli._actor), y después la llave."""
        return first_key(self, key, code)


def first_key(t, key=KEY, code=None) -> bool:
    a = accounts.load()["accounts"].get("labadmin")
    with mock.patch("sys.stdout"):
        problem, _typed = accounts.second_factor("labadmin", a, key, "accounts", "account key add",
                                                 lambda prompt: code if code is not None else t.code("labadmin"))
    if problem:
        t.out.write(str(problem))
        return False
    try:
        ok, res = accounts.key_add("labadmin", LAB.line)
    except accounts.BaseRefused as e:
        ok, res = False, f"BaseRefused {e}"
    if not ok:
        t.out.write(str(res))                                        # lo que diga la prueba que falle
    return ok


class TheUnattendedInstallUpToTheFirstKey(_NewInstall):
    def test_pending_then_active_with_its_first_key_and_it_survives_a_restart(self):
        self.assertEqual(self.photo()["status"], "pending")
        self.assertTrue(self.first_key())
        self.assertEqual((self.photo()["status"], bool(self.photo().get("keys"))), ("active", True))
        self.assertEqual(accounts.load()["accounts"]["labadmin"]["status"], "active")
        self.assertEqual(self.tampered(), [], "la activación que escribe la misma orden no es un cambio de otro")
        self.start()                                                 # el gate se reinicia: lo sellado, igual
        self.assertEqual((self.photo()["status"], bool(self.photo().get("keys"))), ("active", True))
        self.assertFalse(self.tampered())


    def test_the_new_hash_of_its_key_goes_in_with_the_first_key(self):
        """La misma orden guarda la clave con el coste de scrypt de ahora, si el gate lo propuso."""
        real, box = accounts.verify_request, []

        def propose(snap, state, req, **kw):
            why, out = real(snap, state, req, **kw)
            if not why:
                box.append(accounts.hash_pw(KEY))
                out["rehash"] = state.setdefault("rehash", {})["labadmin"] = box[-1]
            return why, out
        with mock.patch.object(accounts, "verify_request", propose):
            self.assertTrue(self.first_key())
        self.assertEqual((self.photo()["pw"], bool(self.photo().get("keys"))), (box[-1], True))
        self.assertEqual(self.tampered(), [])

    def test_a_pending_account_with_an_older_cost_logs_in_for_anything(self):
        """Creada por una versión con otro coste de scrypt y aún sin usar: su primer acceso la activa y guarda el hash
        nuevo, sin que nada parezca un cambio de otro."""
        for perm in ("decide", "configure", "accounts"):
            with self.subTest(perm=perm):
                self.setUp()
                self.k._require_key = lambda: False
                with mock.patch.object(accounts, "weak_hash", lambda stored: True), \
                        mock.patch.object(accounts, "require_key", lambda *a, **k: False):
                    self.assertEqual(self.login("labadmin", KEY, perm, "x"), "labadmin", self.out.getvalue())
                disk = accounts.load()["accounts"]["labadmin"]
                self.assertEqual((self.photo()["status"], disk["status"]), ("active", "active"))
                self.assertEqual(self.photo()["pw"], disk["pw"])
                self.assertEqual(self.tampered(), [])

    def test_with_the_first_key_only_that_goes_in(self):
        """Lo que cambie además en la cuenta (su papel, sus permisos, otra clave) no entra con ese pase."""
        mine = {"role": "subadmin", "perms": ["read"], "status": "pending", "pw": {"hash": "a"}}
        key = [{"id": "k", "blob": "b", "pin": False}]
        ok = selfprotect._first_key_change
        for theirs in ({**mine}, {**mine, "status": "active"}, {**mine, "keys": key}, {**mine, "pw": {"hash": "n"}},
                       {**mine, "status": "active", "keys": key, "pw": {"hash": "n"}}):
            self.assertTrue(ok(mine, theirs, {"hash": "n"}), theirs)
        for theirs in (None, {**mine, "role": "admin", "keys": key}, {**mine, "perms": ["read", "configure"]},
                       {**mine, "status": "disabled"}, {**mine, "pw": {"hash": "x"}, "keys": key}):
            self.assertFalse(ok(mine, theirs, {"hash": "n"}), theirs)
        self.assertFalse(ok(mine, {**mine, "pw": {"hash": "n"}}))                      # nadie propuso ese hash
        self.assertFalse(ok({**mine, "status": "active"}, mine))                       # de activa no se vuelve atrás
        held = {**mine, "keys": key}
        self.assertTrue(ok(held, {**held, "status": "active"}))
        self.assertFalse(ok(held, {**mine, "keys": key + key}))                        # ya tenía llave
        self.assertFalse(ok(held, mine))


class FromEveryStateThereIsAWayOut(_NewInstall):
    def states(self):
        """(nombre, cómo se llega): la foto del gate y el disco en cada estado posible antes de la primera llave."""
        def synced():
            pass

        def disk_ahead():                                            # lo de antes: el disco activo, la foto pendiente
            d = accounts.load()
            d["accounts"]["labadmin"]["status"] = "active"
            with mock.patch.object(accounts, "vouch_base", lambda *a, **k: None):
                accounts._save(d)

        def restarted():
            self.start()

        def active_without_key():                                    # activada antes con su código solo
            self.assertIsNone(accounts.check_code("labadmin", self.code("labadmin"), perm="activate"))
        return [("pendiente en los dos", synced), ("el disco por delante de la foto", disk_ahead),
                ("el gate recién reiniciado", restarted), ("activa sin llave", active_without_key)]

    def test_while_the_gate_waits_for_the_secrets_it_says_so_and_then_there_is_a_way(self):
        held = dict(self.k.accts["secrets"])
        self.k.accts = {**self.k.accts, "secrets": {}}                 # esperando los secretos de los códigos
        self.assertFalse(self.first_key())
        self.assertIn("aún no tiene el código", self.out.getvalue())
        self.k.accts = {**self.k.accts, "secrets": held}               # ya los tiene
        self.assertTrue(self.first_key())

    def test_with_the_right_credentials_the_first_key_goes_in(self):
        for name, reach in self.states():
            with self.subTest(state=name):
                self.setUp()
                reach()
                self.assertTrue(self.first_key(), f"{name}: {self.out.getvalue()}")
                self.assertTrue(self.photo().get("keys"), name)

    def test_with_wrong_credentials_nothing_goes_in(self):
        for name, reach in self.states():
            for key, code in (("otra clave", None), (KEY, "000000")):
                with self.subTest(state=name, key=key, code=code):
                    self.setUp()
                    reach()
                    self.assertFalse(self.first_key(key=key, code=code))
                    self.assertFalse((self.k.accts.get("accounts") or {}).get("labadmin", {}).get("keys"))
                    self.assertFalse(accounts.load()["accounts"]["labadmin"].get("keys"))


class SetupCutBeforeTheHandOver(_Gate):
    """El gate en marcha sin cuentas (setup se cortó antes de entregársela): la primera llave, con clave y código, y el
    gate la toma con ella al entregársela (o al arrancar)."""

    def setUp(self):
        super().setUp()
        for p in (accounts._path(), config.secrets_path()):
            if os.path.exists(p):
                os.unlink(p)
        config.save_config({})
        accounts._forget_gate()
        self.start()
        ok, why, self.secrets["labadmin"], _seed = accounts.init_superadmin("labadmin", "L", KEY,
                                                                            require_key_if_new=True)
        self.assertTrue(ok, why)

    def test_the_first_key_goes_in_and_the_gate_takes_it(self):
        self.assertFalse(self.k.accts.get("accounts"))
        self.assertTrue(first_key(self))
        self.start()                                                 # el gate vuelve: la toma, con su llave
        self.assertTrue(self.k.accts["accounts"]["labadmin"].get("keys"))

    def test_with_a_wrong_code_nothing_goes_in(self):
        self.assertFalse(first_key(self, code="000000"))


class TheGateIsNotRestartedBeforeItHoldsTheAccounts(_NewInstall):
    def test_a_write_the_gate_has_not_taken_stops_the_restart(self):
        d = accounts.load()
        d["accounts"]["labadmin"]["role"] = "admin"                   # escrito sin que el gate lo tenga
        with mock.patch.object(accounts, "vouch_base", lambda *a, **k: None):
            accounts._save(d)
        self.assertFalse(selfprotect.gate_holds_accounts(timeout=0.0))
        restarted = []
        with mock.patch.object(selfprotect, "gate_holds_accounts", return_value=False), \
                mock.patch("arx.modules.gate.install_unit", lambda: restarted.append(1) or True):
            gate_cli._restart_gate()
        self.assertEqual(restarted, [])

    def test_when_it_holds_them_it_is_restarted_as_always(self):
        self.assertIs(selfprotect.gate_holds_accounts(), True)

    def test_a_gate_ahead_of_the_disk_is_said_brought_up_to_date_and_restarted(self):
        """La orden que activaba murió tras validar el código y antes de escribirlo: el gate la tiene activa."""
        with mock.patch.object(accounts, "_activate_if_pending"):   # muere antes de escribirlo
            self.assertTrue(self.login("labadmin", KEY, perm="accounts", action="account key add"))
        self.assertEqual((self.photo()["status"], accounts.load()["accounts"]["labadmin"]["status"]),
                         ("active", "pending"))
        self.assertEqual(selfprotect.gate_holds_accounts(), ("ahead", frozenset({"labadmin"})))
        restarted, out = [], []
        with mock.patch("arx.modules.gate.install_unit", lambda: restarted.append(1) or False), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            gate_cli._restart_gate()
        self.assertEqual(restarted, [1])                              # se reinicia
        self.assertTrue(any("pendiente" in line for line in out), out)
        self.assertEqual(accounts.load()["accounts"]["labadmin"]["status"], "active")   # el fichero, al día
        self.assertIs(selfprotect.gate_holds_accounts(), True)


class WhatTheRestartCheckDoesWithOthers(_NewInstall):
    def test_a_gate_of_before_without_the_body_print_is_restarted_as_before(self):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, **k: {"accounts": "huella"}):
            self.assertIs(selfprotect.gate_holds_accounts(timeout=0.0), True)

    def test_without_a_gate_that_answers_nothing_is_lost(self):
        for running in (None, 4242):                                  # ni sin gate ni con uno que ya no va a contestar
            with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, **k: None), \
                    mock.patch.object(selfprotect, "_main_pid", lambda unit: running):
                self.assertIs(selfprotect.gate_holds_accounts(timeout=0.0), True)

    def test_one_that_is_running_is_asked_again(self):
        for first in (None, {"ok": False, "why": "busy"}):
            answers, waits = iter([first, first]), []
            with self.subTest(first), mock.patch.object(selfprotect.os.path, "exists", lambda p: True), \
                    mock.patch.object(selfprotect, "_main_pid", lambda unit: 4242), \
                    mock.patch.object(selfprotect, "ask_gate", lambda req, **k: next(answers, {"accounts": "huella"})):
                self.assertIs(selfprotect.gate_holds_accounts(sleep=waits.append), True)
            self.assertEqual(len(waits), 2)

    def test_one_that_is_busy_to_the_end_is_not_restarted(self):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": False, "why": "busy"}):
            self.assertIs(selfprotect.gate_holds_accounts(timeout=0.0), False)


class AnActivationDuringAShutdownIsWrittenAtOnce(_NewInstall):
    def test_the_disk_starts_resting_after_the_code_is_checked(self):
        calls = iter([False])                                        # al validar, aún no; al sellar, ya en reposo
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: next(calls, True)), \
                mock.patch.object(self.k, "_state_writable", return_value=True), \
                mock.patch.object(accounts, "_activate_if_pending"):
            self.login("labadmin", KEY, perm="accounts", action="account key add")
        self.assertEqual(self.photo()["status"], "active")
        self.assertFalse(getattr(self.k, "_auth_dirty", False))        # escrito ya, no para después


class OnlyWhatTheGateHoldsActiveIsBroughtUpToDate(_NewInstall):
    def test_another_account_left_pending_meanwhile_is_not_activated(self):
        with mock.patch.object(accounts, "_activate_if_pending"):
            self.assertTrue(self.login("labadmin", KEY, perm="accounts", action="account key add"))
        held = selfprotect.gate_holds_accounts()
        self.assertEqual(held, ("ahead", frozenset({"labadmin"})))
        d = accounts.load()                                          # entre medias, otra orden deja otra pendiente
        d["accounts"]["otra"] = {**d["accounts"]["labadmin"], "status": "pending", "role": "subadmin"}
        with mock.patch.object(accounts, "vouch_base", lambda *a, **k: None):
            accounts._save(d)
        photo = accounts.snapshot()["accounts"]["otra"]              # y el gate la tiene, pendiente (su alta)
        self.k.accts = {**self.k.accts, "accounts": {**self.k.accts["accounts"], "otra": photo}}
        with mock.patch.object(selfprotect, "gate_holds_accounts", lambda *a, **k: held), \
                mock.patch("arx.modules.gate.install_unit", lambda: False), mock.patch("builtins.print"):
            gate_cli._restart_gate()
        d = accounts.load()["accounts"]
        self.assertEqual((d["labadmin"]["status"], d["otra"]["status"]), ("active", "pending"))


class OneOfSeveralPending(_NewInstall):
    def test_the_gate_activated_only_one_of_two_and_that_one_is_ahead(self):
        d = accounts.load()
        d["accounts"]["otra"] = {**d["accounts"]["labadmin"], "status": "pending", "role": "subadmin"}
        with mock.patch.object(accounts, "vouch_base", lambda *a, **k: None):
            accounts._save(d)
        photo = accounts.snapshot()["accounts"]["otra"]
        self.k.accts = {**self.k.accts, "accounts": {**self.k.accts["accounts"], "otra": photo}}
        with mock.patch.object(accounts, "_activate_if_pending"):
            self.assertTrue(self.login("labadmin", KEY, perm="accounts", action="account key add"))
        self.assertEqual(selfprotect.gate_holds_accounts(), ("ahead", frozenset({"labadmin"})))


class AnActivationThatCannotBeSealedIsUndone(_NewInstall):
    def test_it_does_not_stay_only_in_memory_and_the_pass_still_holds(self):
        with mock.patch.object(self.k, "_persist_auth", return_value=False), \
                mock.patch.object(selfprotect.config, "disk_resting", lambda: False), \
                mock.patch.object(accounts, "_activate_if_pending"):
            ok = self.login("labadmin", KEY, perm="accounts", action="account key add")
        self.assertTrue(ok)                                           # el pase, como antes
        self.assertEqual(self.photo()["status"], "pending")
        self.assertNotIn("self_account_activated", self.events())


if __name__ == "__main__":
    unittest.main()

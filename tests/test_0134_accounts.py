"""rc14 · las cuentas de Arx: superadmin, admins y subadmins, TOTP obligatorio, semilla BIP-39 y sucesión.

Diseño aprobado por Mauricio el 2026-12-12 (DevelopDocs/diseno-cuentas-rc14.md).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config, totp  # noqa: E402

KEY = "una frase larga de verdad"
MKEY = "otra frase distinta y larga"


def code_for(secret, t=None):
    import base64
    t = time.time() if t is None else t
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


class _Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)   # el de verdad vuelve (0.1.2: 2^17)
        accounts.SCRYPT_N = 2 ** 10   # rápido en las pruebas
        self.records, self.sent = [], []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: self.sent.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def superadmin(self, name="mperez"):
        ok, why, secret, seed = accounts.init_superadmin(name, "Mauricio Pérez", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret)))
        return secret, seed

    def member(self, actor, name, role, perms=()):
        ok, code = accounts.invite(actor, name, name, role, list(perms))
        self.assertTrue(ok, code)
        ok, why, secret, seed = accounts.enroll(name, code, MKEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret)))
        return secret, seed


class Validation(_Base):
    def test_names(self):
        self.assertIsNone(accounts.name_problem("mperez"))
        self.assertIsNone(accounts.name_problem("ana.gomez_2"))
        for bad in ("ab", "Mperez", "1ana", "ana gomez", "año", "a" * 33, "root", "arx", "ana;rm", ""):
            self.assertIsNotNone(accounts.name_problem(bad), bad)

    def test_keys(self):
        self.assertIsNone(accounts.password_problem(KEY, "mperez"))
        self.assertIsNone(accounts.password_problem("Ñandú y café con 12 €", "mperez"))
        for bad in ("corta", "x" * 129, "password1234", "aaaaaaaaaaaaaaa", "mperez es mi clave", ""):
            self.assertIsNotNone(accounts.password_problem(bad, "mperez"), bad)


class Seed(_Base):
    def test_bip39_vectors_and_checksum(self):
        self.assertEqual(" ".join(accounts.new_seed("en", bytes(16))),
                         "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
        self.assertEqual(" ".join(accounts.new_seed("en", bytes.fromhex("80" * 16))),
                         "letter advice cage absurd amount doctor acoustic avoid letter advice cage above")
        es = accounts.new_seed("es")
        self.assertEqual(len(es), 12)
        ent = accounts.seed_entropy(" ".join(es))
        self.assertIsNotNone(ent)
        self.assertEqual(accounts.seed_entropy(" ".join(accounts._plain(w).upper() for w in es)), ent,
                         "sin tildes y en mayúsculas también vale")
        self.assertIsNone(accounts.seed_entropy(" ".join(es[:11])))
        self.assertIsNone(accounts.seed_entropy(" ".join(es[:11] + ["noexiste"])))


class Codes(_Base):
    def test_each_code_once_and_failures_back_off(self):
        """0.1.2 (01-M1): ya no hay un bloqueo fijo de 15 min compartido por todos los canales; cada fallo seguido
        dobla la espera de ESE canal (tests/test_0112_cuentas_bajas.py lo prueba a fondo)."""
        secret, _ = self.superadmin()
        now = time.time() + 120
        c = code_for(secret, now)
        self.assertIsNone(accounts.check_code("mperez", c, now))
        self.assertIsNotNone(accounts.check_code("mperez", c, now), "un código no sirve dos veces")
        for _ in range(4):
            accounts.check_code("mperez", "000000", now)
        self.assertIn("account_locked_out", self.records)
        self.assertIn("espera", accounts.check_code("mperez", code_for(secret, now + 10), now + 10))
        self.assertIsNone(accounts.check_code("mperez", code_for(secret, now + 60), now + 60), "pasada la espera, entra")


class Roles(_Base):
    def test_who_manages_whom(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.member("ana", "luis", "subadmin", ["read", "maintain"])
        self.assertEqual(accounts.perms_of(accounts.load()["accounts"]["luis"]), {"read", "maintain"})
        ok, _ = accounts.invite("ana", "pedro", "Pedro", "admin", [])
        self.assertFalse(ok, "un admin no crea admins")
        ok, _ = accounts.invite("luis", "eva", "Eva", "subadmin", ["read"])
        self.assertFalse(ok, "un subadmin no gestiona cuentas")
        self.assertFalse(accounts.remove("ana", "mperez")[0], "nadie toca al superadmin")
        self.assertTrue(accounts.set_perms("mperez", "luis", ["read", "decide"])[0],
                        "el superadmin gestiona lo que creó otro")
        self.assertTrue(accounts.remove("mperez", "luis")[0])
        self.assertNotIn("luis", accounts.load()["accounts"])
        self.assertFalse(accounts.add("mperez", "otro", "", "superadmin", [], KEY)[0], "solo hay un superadmin")

    def test_an_invitation_is_once_and_expires(self):
        self.superadmin()
        ok, code = accounts.invite("mperez", "ana", "Ana", "admin", [])
        self.assertFalse(accounts.enroll("ana", "AAAA-BBBB-CCCC", MKEY)[0])
        self.assertFalse(accounts.enroll("ana", code, MKEY, now=time.time() + 49 * 3600)[0])
        self.assertTrue(accounts.enroll("ana", code, MKEY)[0])
        self.assertFalse(accounts.enroll("ana", code, MKEY)[0], "un solo uso")


class Succession(_Base):
    def test_transfer_needs_both_sides(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.assertFalse(accounts.transfer_accept("ana")[0], "sin oferta, nada")
        self.assertTrue(accounts.transfer_start("mperez", "ana")[0])
        self.assertEqual(accounts.owner(), "mperez", "hasta que acepte, sigue el mismo")
        self.assertTrue(accounts.transfer_accept("ana")[0])
        self.assertEqual(accounts.owner(), "ana")
        self.assertEqual(accounts.load()["accounts"]["mperez"]["role"], "admin")

    def test_emergency_claim_two_admins_72h_and_veto(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.member("mperez", "luis", "admin")
        t0 = time.time()
        accounts.claim("ana", now=t0)
        self.assertIsNone(accounts.load()["claims"]["since"], "con un admin no corre el plazo")
        accounts.claim("luis", now=t0 + 10)
        self.assertIsNone(accounts.process_claims(now=t0 + 3600))
        self.assertTrue(accounts.veto("mperez")[0])
        self.assertNotIn("claims", accounts.load())
        accounts.claim("ana", now=t0)
        accounts.claim("luis", now=t0 + 10)
        # 0.1.2 · estado (revisión R): las 72 h tienen que pasar también en tiempo observado (CLOCK_BOOTTIME): se
        # simulan los dos relojes del kernel, no solo la pared
        from arx import obstime
        real = obstime._readings
        w0, b0, bid = real()
        later = t0 + 10 + 72 * 3600
        with mock.patch.object(obstime, "_readings", lambda: (later, b0 + (later - w0) + 60, bid)):
            self.assertEqual(accounts.process_claims(now=later), "ana")
        self.assertEqual(accounts.owner(), "ana")


class Recover(_Base):
    def test_the_seed_gives_a_new_key_code_and_seed(self):
        old_secret, seed = self.superadmin()
        self.assertFalse(accounts.recover("mperez", " ".join(accounts.new_seed("es")), KEY + " nueva")[0])
        ok, why, secret, seed2 = accounts.recover("mperez", " ".join(seed), KEY + " nueva")
        self.assertTrue(ok, why)
        self.assertNotEqual(secret, old_secret)
        self.assertFalse(accounts.recover("mperez", " ".join(seed), KEY + " otra")[0], "la semilla vieja ya no vale")
        self.assertIsNone(accounts.authenticate("mperez", KEY + " nueva", code_for(secret)))
        self.assertTrue(self.sent)


class Authorize(_Base):
    def test_without_accounts_the_word_still_works(self):
        config.save_config({"auth_word": config.hash_word("palabra")})
        self.assertEqual(accounts.authorize("decide", "x", ask_secret=lambda p: "palabra"), "word")
        self.assertIsNone(accounts.authorize("decide", "x", ask_secret=lambda p: "otra"))

    def test_account_key_code_and_permission(self):
        secret, _ = self.superadmin()
        self.member("mperez", "luis", "subadmin", ["read"])
        sec_luis = config.load_secrets()["accounts_totp"]["luis"]
        answers = iter(["luis"])
        self.assertIsNone(accounts.authorize("decide", "unlock", ask=lambda p: next(answers),
                                             ask_secret=lambda p: MKEY), "sin el permiso")
        t = time.time() + 300
        with mock.patch("time.time", lambda: t):
            answers = iter(["mperez", code_for(secret, t)])
            self.assertEqual(accounts.authorize("decide", "unlock", ask=lambda p: next(answers),
                                                ask_secret=lambda p: KEY), "mperez")
            answers = iter(["mperez", code_for(secret, t + 30)])
            self.assertIsNone(accounts.authorize("decide", "unlock", ask=lambda p: next(answers),
                                                 ask_secret=lambda p: "mala clave larga"))
        self.assertTrue(sec_luis)

    def test_a_preauthorized_session_answers_only_within_its_role(self):
        self.superadmin()
        self.member("mperez", "luis", "subadmin", ["read", "maintain"])
        with accounts.preauthorized("luis"):
            self.assertEqual(accounts.authorize("maintain", "protect unlock"), "luis")
            self.assertIsNone(accounts.authorize("configure", "config set"))


class SetupAgain(_Base):
    def test_running_setup_again_needs_an_account_with_configure_before_any_question(self):
        """Revisión rc14: con cuentas, `arx setup` otra vez no pedía nada y cambiaba claves, alcance y canales."""
        from arx.modules import setup
        self.superadmin()
        asked = []
        with mock.patch.object(setup, "_ask", lambda q, d="", key=None: asked.append(q) or "es"), \
                mock.patch.object(setup, "_ask_secret", side_effect=AssertionError("no debe preguntar claves")), \
                mock.patch.object(accounts, "authorize_creds", return_value=None) as au:
            self.assertEqual(setup.run(), 1)
        self.assertEqual(au.call_args.args[0], "configure")
        self.assertEqual(len(asked), 1, "solo el idioma")


    def test_answers_on_a_server_that_still_uses_the_word_must_bring_it(self):
        """Revisión rc14: con respuestas, en un servidor con la palabra, cualquiera con root creaba el superadmin."""
        import json
        from arx.modules import setup
        config.save_config({"auth_word": config.hash_word("la palabra de antes, larga")})
        path = os.path.join(self.tmp, "r.json")

        def answers(**extra):
            with open(path, "w") as f:
                json.dump({"admin_name": "mperez", "admin_key": KEY, **extra}, f)
            os.chmod(path, 0o600)
            return path
        with self.assertRaises(SystemExit):
            setup.load_answers(answers())
        with self.assertRaises(SystemExit):
            setup.load_answers(answers(word="otra"))
        self.assertEqual(setup.load_answers(answers(word="la palabra de antes, larga"))["admin_name"], "mperez")


    def test_account_init_from_the_word_hands_that_word_to_the_running_gate(self):
        import argparse

        from arx import accounts_cli
        from arx.modules import selfprotect
        config.save_config({"auth_word": config.hash_word("la palabra de antes, larga")})
        args = argparse.Namespace(account_cmd="init", name="mperez", display="M")
        with mock.patch("arx.modules.response._is_linux_root", lambda: True), \
                mock.patch.object(accounts, "authorize_creds", return_value=("word", "la palabra de antes, larga", None)), \
                mock.patch.object(accounts_cli, "_new_key", lambda n: KEY), \
                mock.patch.object(accounts_cli, "_finish_enrollment", lambda *a: 0), \
                mock.patch.object(selfprotect, "adopt_accounts", return_value=None) as adopt:
            self.assertEqual(accounts_cli.run(args), 0)
        adopt.assert_called_once_with("la palabra de antes, larga")
        self.assertEqual(accounts.owner(), "mperez")


class Lost(_Base):
    """Revisión rc14 (pista D, B3): sin accounts.json, la palabra volvía a valer en silencio y los comandos que solo
    piden cuenta «si hay cuentas» dejaban pasar a cualquiera."""

    def test_the_word_goes_away_with_the_first_superadmin(self):
        config.save_config({"auth_word": config.hash_word("la palabra de antes, larga")})
        self.superadmin()
        cfg = config.load_config()
        self.assertNotIn("auth_word", cfg)
        self.assertTrue(cfg.get("accounts_since"))

    def test_without_the_accounts_file_nothing_is_authorized_and_recreating_is_loud(self):
        self.superadmin()
        os.remove(accounts._path())
        self.assertTrue(accounts.exist(), "sigue en modo cuentas")
        self.assertTrue(accounts.lost())
        with mock.patch("builtins.input", side_effect=AssertionError("no debe preguntar")):
            self.assertIsNone(accounts.authorize("decide", "x", ask_secret=lambda p: "la palabra de antes, larga"))
        self.assertIn("accounts_missing", self.records)
        self.assertIn("falta o está dañado", accounts.warning() or "")
        ok, why, *_ = accounts.init_superadmin("mperez2", "M", KEY)
        self.assertFalse(ok)   # alta12: sin otra primera cuenta libre; las 12 palabras, o empezar de nuevo a la vista
        self.assertIn("--start-over", why)
        with mock.patch.object(accounts, "start_installed_gate", lambda wait_s=15.0: False):
            ok, *_ = accounts.init_superadmin("mperez2", "M", KEY, start_over=True)
        self.assertTrue(ok)
        self.assertIn("accounts_start_over", self.records)
        self.assertTrue(any("se está quedando con Arx" in t for t in self.sent))


class Channels(_Base):
    """Telegram y la consola hablan como UNA cuenta: sus códigos y sus permisos. 0.1.2 (01-M2): una cuenta dedicada,
    de subadmin; sin ella el canal no es nadie (antes, el superadmin). Más en tests/test_0112_cuentas_canales.py."""

    def setUp(self):
        super().setUp()
        from arx.modules import telegram
        self.telegram = telegram
        self.sup_secret, _ = self.superadmin()
        self.luis_secret, _ = self.member("mperez", "luis", "subadmin", ["read"])

    def test_by_default_nobody_and_the_superadmins_code_is_worth_nothing_in_the_chat(self):
        self.assertIsNone(accounts.channel_account("telegram"))
        later = time.time() + 31
        self.assertIsNotNone(self.telegram._check_code(code_for(self.sup_secret, later), later))
        self.assertIsNone(accounts.check_code("mperez", code_for(self.sup_secret, later), later),
                          "y el código no se gastó: nadie lo miró")
        accounts.bind_channel("telegram", "luis")
        self.assertIsNotNone(self.telegram._check_code(code_for(self.sup_secret, later + 30), later + 30),
                             "el código de otra cuenta no vale en este chat")

    def test_a_bound_subadmin_reads_but_does_not_decide_and_keeps_its_code(self):
        ok, _ = accounts.bind_channel("telegram", "luis")
        self.assertTrue(ok)
        self.assertIsNone(self.telegram._may("read"))
        later = time.time() + 31
        why = self.telegram._check_code(code_for(self.luis_secret, later), later)
        self.assertIn("decide", why)
        self.assertIsNone(accounts.check_code("luis", code_for(self.luis_secret, later), later),
                          "sin permiso, el código no se gasta")
        with mock.patch("arx.modules.response.record"):
            self.assertIn("decide", self.telegram.handle_text("/unlock ana 123456", {}, later))
        self.assertIsNotNone(self.telegram._may("operate"))

    def test_silencing_alerts_from_the_chat_needs_maintain_and_the_code(self):
        """Revisión rc14 (pista D, A2): /mute salía con solo «read» y sin código."""
        from arx import notify
        from arx.modules import confirm
        ops_secret, _ = self.member("mperez", "ops", "subadmin", ["read", "maintain"])
        accounts.bind_channel("telegram", "ops")
        with mock.patch("arx.modules.response.record"), mock.patch.object(confirm, "_notify", lambda *a, **k: None):
            self.assertIn("código", self.telegram.handle_text("/mute 4", {}))
            self.assertFalse(notify.muted())
            later = time.time() + 31
            self.telegram.handle_text(f"/mute 4 {code_for(ops_secret, later)}", {}, later)
            # 0.1.2 (01-M2): con el código, silenciar queda PEDIDO; se hace al confirmarlo por otro camino
            self.assertFalse(notify.muted(later))
            pend = confirm.pending(later)
            self.assertEqual(pend[0]["op"], ["mute", "4"])
            self.assertTrue(confirm.run(pend[0]["id"], via="local", by="mperez", now=later)[0])
            self.assertTrue(notify.muted(later))
            accounts.bind_channel("telegram", "luis")
            self.assertIn("maintain", self.telegram.handle_text("/mute 2 123456", {}, later))
            self.telegram.handle_text("/mute 0", {}, later)
            self.assertFalse(notify.muted(later), "volver a encenderlas no pide nada")

    def test_removing_the_bound_account_leaves_the_channel_without_one(self):
        accounts.bind_channel("console", "luis")
        self.assertEqual(accounts.channel_account("console"), "luis")
        accounts.remove("mperez", "luis")
        self.assertIsNone(accounts.channel_account("console"), "0.1.2: ya no vuelve al superadmin")
        self.assertFalse(accounts.bind_channel("console", "nadie")[0])
        self.assertFalse(accounts.bind_channel("correo", "mperez")[0])

    def test_console_actions_use_the_console_account(self):
        from arx.console import relay
        accounts.bind_channel("console", "luis")
        with mock.patch.object(relay, "allowed", lambda url, cfg=None: True), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(relay, "_do", side_effect=AssertionError("no debe ejecutarse")), \
                mock.patch.object(relay, "_remember", lambda *a: None):
            res = relay.handle("https://c", [{"id": "a" * 16, "action": "block", "ref": "203.0.113.9"},
                                             {"id": "b" * 16, "action": "undo", "ref": "x", "code": "123456"}])
        self.assertEqual([r["ok"] for r in res], [False, False])
        self.assertTrue(all("luis" in r["msg"] for r in res), res)


if __name__ == "__main__":
    unittest.main()

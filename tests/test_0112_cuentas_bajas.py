"""0.1.2 · pista «cuentas» · las bajas del anexo 01 (L1, L2, L4, L5, L7), el bug 07-#5 y el bloqueo por canal (01-M1).

Cada prueba reproduce el fallo tal como lo describe la auditoría (DevelopDocs/analisis-integral/01-cuentas-accesos.md)
y falla sobre v0.1.1.1.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config, throttle, totp  # noqa: E402

KEY = "una frase larga de verdad"
MKEY = "otra frase distinta y larga"
T0 = 1_800_000_000.0


def code_for(secret, t=None):
    t = time.time() if t is None else t
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


def bad_code(secret, t):
    """Un código de 6 dígitos que NO vale en ese momento (ni en los pasos vecinos)."""
    good = {totp._code(base64.b32decode(secret), int(t // totp.STEP_S) + d) for d in (-1, 0, 1)}
    return next(c for c in ("000000", "111111", "222222", "333333") if c not in good)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        prev = accounts.SCRYPT_N
        accounts.SCRYPT_N = 2 ** 10   # rápido en las pruebas
        self.addCleanup(setattr, accounts, "SCRYPT_N", prev)
        self.records, self.sent = [], []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: self.sent.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def superadmin(self, name="mperez"):
        ok, why, secret, seed = accounts.init_superadmin(name, "Mauricio Pérez", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret, T0 - 3600), T0 - 3600))
        return secret, seed

    def member(self, actor, name, role, perms=()):
        ok, code = accounts.invite(actor, name, name, role, list(perms))
        self.assertTrue(ok, code)
        ok, why, secret, seed = accounts.enroll(name, code, MKEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret, T0 - 3600), T0 - 3600))
        return secret, seed


# ── 07-#5 ────────────────────────────────────────────────────────────────────
class NamesWithATrailingNewline(_Base):
    """`re.match` con `$` casa antes de un salto de línea final: «ana\\n» pasaba por nombre válido y la instalación
    desatendida creaba un superadmin que nadie podía usar («cuenta desconocida» al escribir «ana»)."""

    def test_a_trailing_newline_is_not_a_valid_name(self):
        for bad in ("ana\n", "ana\r\n", "ana\n\n", "\nana", "ana gomez\n"):
            self.assertIsNotNone(accounts.name_problem(bad), repr(bad))
        self.assertIsNone(accounts.name_problem("ana"))

    def test_the_reserved_names_stay_reserved_with_a_newline(self):
        self.assertIsNotNone(accounts.name_problem("root\n"))

    def test_an_unattended_install_gets_a_usable_superadmin(self):
        """El vector del anexo: `--answers` con "admin_name": "ana\\n". La cuenta se crea como «ana»."""
        ok, why, secret, _seed = accounts.init_superadmin("ana\n", "Ana", KEY)
        self.assertTrue(ok, why)
        self.assertEqual(list(accounts.load()["accounts"]), ["ana"])
        self.assertIsNone(accounts.authenticate("ana", KEY, code_for(secret)))

    def test_invite_and_add_clean_the_name_too(self):
        self.superadmin()
        ok, code = accounts.invite("mperez", " luis\n", "Luis", "admin", [])
        self.assertTrue(ok, code)
        self.assertIn("luis", accounts.load()["accounts"])
        ok, why, _s, _seed = accounts.add("mperez", "eva\n", "Eva", "subadmin", ["read"], MKEY)
        self.assertTrue(ok, why)
        self.assertIn("eva", accounts.load()["accounts"])

    def test_export_sink_names(self):
        from arx.export import sinks
        self.assertTrue(any(e.startswith("name") for e in sinks.validate({"name": "siem\n", "type": "json"})))
        self.assertFalse(any(e.startswith("name") for e in sinks.validate({"name": "siem", "type": "json"})))


# ── 01-M1 y 01-L1 ────────────────────────────────────────────────────────────
class ThrottleMaths(unittest.TestCase):
    def test_first_failures_are_free_then_it_doubles_up_to_the_cap(self):
        waits = [throttle.wait_after(n) for n in range(1, 12)]
        self.assertEqual(waits[:3], [0, 0, 0])
        self.assertEqual(waits[3:8], [30, 60, 120, 240, 480])
        self.assertEqual(waits[-1], throttle.CAP_S)
        self.assertTrue(all(b >= a for a, b in zip(waits, waits[1:])))

    def test_a_success_ends_the_streak_but_not_the_30_day_count(self):
        e = {}
        for i in range(6):
            throttle.fail(e, T0 + i)
        self.assertEqual(throttle.blocked(e, T0 + 6)[0], "wait")
        throttle.ok(e)
        self.assertIsNone(throttle.blocked(e, T0 + 6))
        self.assertEqual(throttle.recent(e, T0 + 6), 6)

    def test_100_failures_in_30_days_close_it_and_it_reopens_alone(self):
        e = {}
        for i in range(throttle.WINDOW_MAX):
            throttle.fail(e, T0 + i * 3600)          # uno por hora: nunca en espera, pero cuentan
            throttle.ok(e)
        kind, left = throttle.blocked(e, T0 + 101 * 3600)
        self.assertEqual(kind, "closed")
        self.assertGreater(left, 20 * 86400)
        self.assertIsNone(throttle.blocked(e, T0 + 101 * 3600, hard=False), "la terminal local no tiene tope duro")
        self.assertIsNone(throttle.blocked(e, T0 + 40 * 86400), "a los 30 días del primer fallo vuelve a abrirse")

    def test_the_state_stays_small(self):
        e = {}
        for d in range(400):
            throttle.fail(e, T0 + d * 86400)
        self.assertLessEqual(len(e["days"]), throttle.WINDOW_DAYS + 1)


class LockoutIsPerChannel(_Base):
    """PoC A del anexo: 5 `/unlock x 000000` por Telegram y el superadmin ya no podía autenticarse en la terminal;
    repetido cada 15 min, ni vetar la sucesión."""

    def test_wrong_codes_from_telegram_do_not_block_the_terminal(self):
        secret, _ = self.superadmin()
        for i in range(8):
            why, _name = accounts.channel_check("telegram", "decide", bad_code(secret, T0), T0 + i)
            self.assertIsNotNone(why)
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 10), now=T0 + 10),
                          "el canal bloqueado es Telegram; la terminal tiene su propio contador")

    def test_the_veto_survives_a_flood_of_wrong_codes_from_every_remote_channel(self):
        secret, _ = self.superadmin()
        self.member("mperez", "ana", "admin")
        self.member("mperez", "luis", "admin")
        self.assertTrue(accounts.claim("ana", T0)[0])
        self.assertTrue(accounts.claim("luis", T0)[0])
        for ch in ("telegram", "console", "remote:abcd1234"):
            for i in range(30):
                accounts.check_code("mperez", bad_code(secret, T0), T0 + i, channel=ch)
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 60), now=T0 + 60))
        self.assertTrue(accounts.veto("mperez")[0])

    def test_the_channel_itself_backs_off_exponentially(self):
        secret, _ = self.superadmin()
        t = T0
        for _ in range(throttle.FREE):
            self.assertIn("incorrecto", accounts.check_code("mperez", bad_code(secret, t), t, channel="telegram"))
        accounts.check_code("mperez", bad_code(secret, t), t, channel="telegram")      # el cuarto: 30 s de espera
        self.assertIn("espera", accounts.check_code("mperez", code_for(secret, t + 5), t + 5, channel="telegram"))
        self.assertIsNone(accounts.check_code("mperez", code_for(secret, t + 40), t + 40, channel="telegram"),
                          "pasada la espera, el código bueno entra")

    def test_a_waiting_channel_does_not_burn_the_code(self):
        """Un código rechazado por la espera no se gasta: vale después en otro canal."""
        secret, _ = self.superadmin()
        for i in range(6):
            accounts.check_code("mperez", bad_code(secret, T0), T0 + i, channel="telegram")
        good = code_for(secret, T0 + 10)
        self.assertIsNotNone(accounts.check_code("mperez", good, T0 + 10, channel="telegram"))
        self.assertIsNone(accounts.check_code("mperez", good, T0 + 10, channel="local"))

    def test_100_failures_close_a_remote_channel_and_it_is_told(self):
        secret, _ = self.superadmin()
        t = T0
        for _ in range(throttle.WINDOW_MAX):
            accounts.check_code("mperez", bad_code(secret, t), t, channel="telegram")
            t += throttle.CAP_S + 1
        why = accounts.check_code("mperez", code_for(secret, t), t, channel="telegram")
        self.assertIn("cerrado", why)
        self.assertIn("account_channel_closed", self.records)
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, t), now=t))
        ok, _msg = accounts.reopen("mperez", "telegram")
        self.assertTrue(ok)
        self.assertIsNone(accounts.check_code("mperez", code_for(secret, t + 60), t + 60, channel="telegram"))

    def test_the_local_terminal_never_closes_for_good(self):
        secret, _ = self.superadmin()
        t = T0
        for _ in range(throttle.WINDOW_MAX + 20):
            accounts.authenticate("mperez", KEY, bad_code(secret, t), now=t)
            t += throttle.CAP_S + 1
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, t), now=t))


class KeyFailuresCountAndLookTheSame(_Base):
    """01-L1: los fallos de clave no contaban para el bloqueo y el mensaje decía qué factor había fallado."""

    def test_same_message_for_a_wrong_key_and_a_wrong_code(self):
        secret, _ = self.superadmin()
        wrong_key = accounts.authenticate("mperez", "esta no es la clave", code_for(secret, T0), now=T0)
        wrong_code = accounts.authenticate("mperez", KEY, bad_code(secret, T0), now=T0 + 1)
        self.assertEqual(wrong_key, wrong_code)

    def test_wrong_keys_back_off_like_wrong_codes(self):
        secret, _ = self.superadmin()
        for i in range(throttle.FREE + 1):
            accounts.authenticate("mperez", "esta no es la clave", code_for(secret, T0), now=T0 + i)
        self.assertIn("espera", accounts.authenticate("mperez", KEY, code_for(secret, T0 + 5), now=T0 + 5))
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 60), now=T0 + 60))

    def test_a_wrong_key_does_not_burn_the_code(self):
        secret, _ = self.superadmin()
        good = code_for(secret, T0)
        self.assertIsNotNone(accounts.authenticate("mperez", "esta no es la clave", good, now=T0))
        self.assertIsNone(accounts.authenticate("mperez", KEY, good, now=T0 + 1))


# ── 01-H1 (parte): el coste de scrypt ─────────────────────────────────────────
class ScryptCost(_Base):
    """La auditoría: romper fuera de línea un scrypt N=2^15 es lo único que separaba a root de una cuenta. OWASP pide
    N=2^17 (r=8, p=1) como mínimo; las claves ya guardadas se vuelven a guardar en el siguiente acceso válido."""

    def test_the_cost_is_the_owasp_minimum(self):
        import importlib
        src = importlib.util.find_spec("arx.accounts").origin
        with open(src, encoding="utf-8") as f:
            self.assertIn("SCRYPT_N = 2 ** 17", f.read())

    def test_an_old_hash_still_verifies_and_is_stored_again_on_the_next_valid_login(self):
        secret, _ = self.superadmin()                         # guardada con el coste «de antes» (2^10 en la prueba)
        old = accounts.load()["accounts"]["mperez"]["pw"]
        self.assertEqual(old["n"], 2 ** 10)
        accounts.SCRYPT_N = 2 ** 11                           # el coste sube con la versión nueva
        self.assertIsNotNone(accounts.authenticate("mperez", "no es la clave", code_for(secret, T0), now=T0))
        self.assertEqual(accounts.load()["accounts"]["mperez"]["pw"], old, "un acceso fallido no toca nada")
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 1), now=T0 + 1))
        new = accounts.load()["accounts"]["mperez"]["pw"]
        self.assertEqual(new["n"], 2 ** 11)
        self.assertNotEqual(new["hash"], old["hash"])
        self.assertIn("account_rehashed", self.records)
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 60), now=T0 + 60))
        self.assertEqual(accounts.load()["accounts"]["mperez"]["pw"], new, "ya está al día: no se vuelve a guardar")

    def test_the_real_cost_fits_and_works(self):
        accounts.SCRYPT_N = 2 ** 17
        h = accounts.hash_pw(KEY)
        self.assertEqual((h["n"], h["r"], h["p"]), (2 ** 17, 8, 1))
        self.assertTrue(accounts.verify_pw(KEY, h))
        self.assertFalse(accounts.verify_pw(KEY + "x", h))

    def test_parameters_written_by_hand_are_not_trusted(self):
        """accounts.json lo puede escribir cualquiera con root: un N gigante agotaría la memoria de quien verifica."""
        h = accounts.hash_pw(KEY)
        for bad in ({"n": 2 ** 24}, {"n": 3000}, {"n": 0}, {"r": 64}, {"p": 0}, {"p": 99}, {"n": "x"}, {"salt": "zz"},
                    {"algo": "md5"}):
            self.assertFalse(accounts.verify_pw(KEY, {**h, **bad}), bad)
        self.assertTrue(accounts.verify_pw(KEY, h))


# ── 01-L4 ────────────────────────────────────────────────────────────────────
class SuccessionRevalidates(_Base):
    def test_a_handover_to_someone_no_longer_an_active_admin_does_not_pass(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.assertTrue(accounts.transfer_start("mperez", "ana", T0)[0])
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["ana"]["status"] = "disabled"
            accounts._save(d)
        ok, _msg = accounts.transfer_accept("ana", T0 + 60)
        self.assertFalse(ok)
        self.assertEqual(accounts.owner(), "mperez")

    def test_a_handover_whose_giver_is_no_longer_superadmin_does_not_pass(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.member("mperez", "luis", "admin")
        self.assertTrue(accounts.transfer_start("mperez", "ana", T0)[0])
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["mperez"]["role"], d["accounts"]["luis"]["role"] = "admin", "superadmin"
            accounts._save(d)
        self.assertFalse(accounts.transfer_accept("ana", T0 + 60)[0])
        self.assertEqual(accounts.owner(), "luis")

    def test_an_emergency_claim_does_not_crown_a_disabled_admin(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.member("mperez", "luis", "admin")
        accounts.claim("ana", T0)
        accounts.claim("luis", T0)
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["ana"]["status"] = "disabled"
            accounts._save(d)
        self.assertIsNone(accounts.process_claims(T0 + accounts.EMERGENCY_WAIT_S + 1))
        self.assertEqual(accounts.owner(), "mperez")

    def test_a_claim_needs_its_claimers_still_active(self):
        """Dos admins lo pidieron; uno fue deshabilitado durante la espera: ya no son dos."""
        self.superadmin()
        self.member("mperez", "ana", "admin")
        self.member("mperez", "luis", "admin")
        accounts.claim("ana", T0)
        accounts.claim("luis", T0)
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["luis"]["status"] = "disabled"
            accounts._save(d)
        self.assertIsNone(accounts.process_claims(T0 + accounts.EMERGENCY_WAIT_S + 1))
        self.assertEqual(accounts.owner(), "mperez")


# ── 01-L2 ────────────────────────────────────────────────────────────────────
class MuteInWordMode(_Base):
    """Sin cuentas (la palabra de siempre), `/mute 72` no pedía código: quien controla el chat silenciaba las alertas."""

    def setUp(self):
        super().setUp()
        from arx.modules import telegram
        self.tg = telegram
        self.secret = totp.new_secret()
        config.save_secrets({"telegram_bot_token": "x", "telegram_totp": self.secret})
        self.cfg = {"notify": {"telegram_interactive": True, "telegram_chat_id": "1"}, "auth_word": config.hash_word("w")}
        config.save_config(self.cfg)
        self.muted = []
        p = mock.patch.object(telegram.notify, "mute", lambda hours, now=None: self.muted.append(hours))
        p.start()
        self.addCleanup(p.stop)

    def test_muting_asks_for_the_code(self):
        self.assertFalse(accounts.exist())
        out = self.tg.handle_text("/mute 72", self.cfg, T0)
        self.assertEqual(self.muted, [], out)
        self.assertIn("código", out)

    def test_with_the_code_it_mutes_and_a_wrong_one_does_not(self):
        self.tg.handle_text(f"/mute 72 {bad_code(self.secret, T0)}", self.cfg, T0)
        self.assertEqual(self.muted, [])
        self.tg.handle_text(f"/mute 72 {code_for(self.secret, T0)}", self.cfg, T0)
        self.assertEqual(self.muted, [72])

    def test_turning_alerts_back_on_needs_nothing(self):
        self.tg.handle_text("/mute 0", self.cfg, T0)
        self.assertEqual(self.muted, [0])


# ── 01-L5 ────────────────────────────────────────────────────────────────────
class SudoersNamesEachDevice(_Base):
    def test_no_wildcard(self):
        from arx.modules import remote
        text = remote.sudoers_text("/usr/bin/arx", {"devices": {"0a1b2c3d": {}, "deadbeef": {"disabled": True}}})
        rules = [ln for ln in text.splitlines() if "NOPASSWD" in ln or ln.startswith("Cmnd_Alias")]
        self.assertTrue(rules)
        self.assertNotIn("*", "".join(rules))
        self.assertIn("/usr/bin/arx remote serve --device 0a1b2c3d", text)
        self.assertNotIn("deadbeef", text, "un equipo desactivado no conserva su regla")

    def test_without_devices_arx_admin_can_run_nothing(self):
        from arx.modules import remote
        text = remote.sudoers_text("/usr/bin/arx", {"devices": {}})
        self.assertNotIn("NOPASSWD", text)

    def test_only_well_formed_ids_reach_sudoers(self):
        from arx.modules import remote
        text = remote.sudoers_text("/usr/bin/arx", {"devices": {"0a1b2c3d": {}, "x, ALL": {}, "../../etc": {}}})
        self.assertNotIn("ALL,", text.replace("ALL=(root)", ""))
        self.assertNotIn("..", text)


# ── 01-L7 ────────────────────────────────────────────────────────────────────
class RefusedCommandsKeepNoCode(_Base):
    def setUp(self):
        super().setUp()
        from arx.modules import remote
        self.remote = remote
        self.recorded = []
        p = mock.patch.object(remote, "_record", lambda kind, sev, detail, **e: self.recorded.append((detail, e)))
        p.start()
        self.addCleanup(p.stop)

    def _all_text(self):
        return " ".join(d + " " + " ".join(str(v) for v in e.values()) for d, e in self.recorded)

    def test_a_refused_command_with_a_code_does_not_reach_the_sealed_log(self):
        dev = {"name": "portatil"}
        rc = self.remote.handle(["--code", "123456", "service", "uninstall"], dev, "0a1b2c3d", "203.0.113.9", {},
                                nets=[])
        self.assertEqual(rc, 2)
        self.assertTrue(self.recorded)
        self.assertNotIn("123456", self._all_text())

    def test_nor_a_code_anywhere_else_in_the_line(self):
        dev = {"name": "portatil"}
        self.remote.handle(["shell", "--code=654321"], dev, "0a1b2c3d", "203.0.113.9", {}, nets=[])
        self.remote.handle(["shell", "-c", "112233"], dev, "0a1b2c3d", "203.0.113.9", {}, nets=[])
        text = self._all_text()
        self.assertNotIn("654321", text)
        self.assertNotIn("112233", text)

    def test_what_is_not_a_code_stays_readable(self):
        dev = {"name": "portatil"}
        self.remote.handle(["shell", "ls", "/root"], dev, "0a1b2c3d", "203.0.113.9", {}, nets=[])
        self.assertIn("shell ls /root", self._all_text())


if __name__ == "__main__":
    unittest.main()

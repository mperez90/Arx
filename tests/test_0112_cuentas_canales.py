"""0.1.2 · pista «cuentas» · 01-M2 y 01-M4: los canales ya no actúan como el superadmin con un solo factor.

La auditoría: un chat de Telegram (o la consola web) sin cuenta ligada actuaba como el SUPERADMIN, y para aflojar
bastaba su código de 6 dígitos: quien controlara el chat y viera un código ejecutaba /unlock, /accept, /mode observe o
/pause con los permisos máximos. Además, el código que se tecleaba en la consola viajaba en claro hasta el servidor y no
iba ligado a la acción: una consola comprometida cambiaba «silenciar» por «deshacer».

Ahora: un canal sin cuenta ligada solo lee y endurece; la cuenta de un canal es un subadmin dedicado; y aflojar desde
un canal es una PETICIÓN que alguien confirma por otro camino (la terminal, `arx remote` o el otro canal).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config, totp  # noqa: E402
from arx.console import relay  # noqa: E402
from arx.modules import actions, confirm, pause, response, telegram  # noqa: E402

KEY = "una frase larga de verdad"
T0 = 1_800_000_000.0


def code_at(secret, t):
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
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        accounts._forget_gate()
        self.addCleanup(accounts._forget_gate)
        self.now = T0
        self.records, self.sent, self.offers = [], [], []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: self.sent.append(text)),
                  mock.patch.object(confirm, "_notify", self._notified),
                  mock.patch.object(confirm, "_now", lambda: self.now),
                  mock.patch.object(response, "record", lambda e: self.records.append(e.get("kind"))),
                  mock.patch.object(pause, "_notify", lambda text: None),
                  mock.patch.object(pause, "_record", lambda *a, **k: None)):
            p.start()
            self.addCleanup(p.stop)
        self.secrets = {}
        ok, why, self.secrets["mperez"], _ = accounts.init_superadmin("mperez", "M", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code("mperez", self.code("mperez"), self.now))
        self.cfg = {**(config.load_config_disk() or {}), "notify": {"telegram_interactive": True, "telegram_chat_id": "1"}}
        config.save_config(self.cfg)
        config.save_secrets({**config.load_secrets(), "telegram_bot_token": "x"})

    def _notified(self, text, offers=None):
        self.sent.append(text)
        self.offers += offers or []

    def code(self, name):
        self.now += totp.STEP_S
        return code_at(self.secrets[name], self.now)

    def sub(self, name, perms):
        ok, why, self.secrets[name], _ = accounts.add("mperez", name, name, "subadmin", perms,
                                                      "otra frase distinta y bien larga")
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, self.code(name), self.now))

    def bind(self, channel, name):
        ok, msg = accounts.bind_channel(channel, name)
        self.assertTrue(ok, msg)

    def say(self, text):
        return telegram.handle_text(text, self.cfg, self.now)


class NoFallbackToTheSuperadmin(_Base):
    def test_an_unlinked_channel_is_nobody(self):
        self.assertIsNone(accounts.channel_account("telegram"), "hasta la 0.1.1: el superadmin")
        self.assertIsNone(accounts.channel_account("console"))

    def test_it_reads_and_hardens_and_nothing_else(self):
        self.assertIsNone(accounts.channel_check("telegram", "read")[0])
        self.assertIsNone(accounts.channel_check("telegram", "operate")[0])
        for perm in ("decide", "maintain", "configure"):
            why, name = accounts.channel_check("telegram", perm, self.code("mperez"), self.now)
            self.assertIsNotNone(why, perm)
            self.assertIn("arx account channel telegram", why)
            self.assertIsNone(name)

    def test_the_superadmins_code_typed_in_the_chat_does_nothing(self):
        """El escenario de la auditoría: quien controla el chat y ve un código del superadmin."""
        with mock.patch.object(response, "unlock_account", lambda u: self.fail("no debe desbloquear")):
            out = self.say(f"/unlock ana {self.code('mperez')}")
        self.assertIn("arx account channel telegram", out)
        self.assertEqual(self.say("/status").splitlines()[0][:3], "Arx")       # leer, sí

    def test_wrong_codes_on_an_unlinked_channel_lock_nobody(self):
        for _ in range(8):
            self.say("/unlock ana 000000")
        self.assertIsNone(accounts.authenticate("mperez", KEY, self.code("mperez"), now=self.now))

    def test_a_channel_is_linked_to_a_dedicated_subadmin_only(self):
        ok, msg = accounts.bind_channel("telegram", "mperez")
        self.assertFalse(ok)
        self.assertIn("subadmin", msg)
        accounts.add("mperez", "ana", "Ana", "admin", [], "otra frase distinta y bien larga")
        self.assertFalse(accounts.bind_channel("telegram", "ana")[0])
        self.sub("tg-ops", ["read", "operate", "decide"])
        self.bind("telegram", "tg-ops")
        self.assertEqual(accounts.channel_account("telegram"), "tg-ops")

    def test_a_binding_from_before_to_the_superadmin_is_no_longer_honoured(self):
        """Quien actualiza con el chat ligado al superadmin (lo que se podía hasta la 0.1.1): el chat lee y endurece,
        y Arx dice cómo ligarlo a una cuenta dedicada."""
        with config.locked("accounts"):
            d = accounts.load()
            d["channels"] = {"telegram": "mperez"}
            accounts._save(d)
        self.assertIsNone(accounts.channel_account("telegram"))
        self.assertIn("telegram", accounts.warning() or "")

    def test_the_account_of_a_channel_that_is_removed_or_pending(self):
        self.sub("tg-ops", ["read", "decide"])
        self.bind("telegram", "tg-ops")
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["tg-ops"]["status"] = "pending"
            accounts._save(d)
        self.assertIsNone(accounts.channel_account("telegram"), "01-L4: una cuenta sin verificar no actúa")


class LooseningIsARequest(_Base):
    def setUp(self):
        super().setUp()
        self.sub("tg-ops", ["read", "operate", "decide", "maintain"])
        self.bind("telegram", "tg-ops")
        self.unlocked, self.accepted = [], []
        for p in (mock.patch.object(response, "unlock_account", lambda u: self.unlocked.append(u) or "desbloqueada"),
                  mock.patch.object(response, "accept", lambda fp, *a, **k: self.accepted.append(fp) or "✓ aceptado"),
                  mock.patch.object(response, "revert_failed", lambda m: False)):
            p.start()
            self.addCleanup(p.stop)

    def ask_unlock(self):
        out = self.say(f"/unlock ana {self.code('tg-ops')}")
        self.assertEqual(self.unlocked, [], "hasta la 0.1.1 se desbloqueaba con ese código y nada más")
        pend = confirm.pending(self.now)
        self.assertEqual(len(pend), 1, out)
        self.assertIn(pend[0]["id"], out)
        self.assertIn("arx confirm", out)
        return pend[0]

    def test_from_the_chat_it_waits_for_a_confirmation_from_somewhere_else(self):
        p = self.ask_unlock()
        self.assertEqual((p["via"], p["account"], p["perm"]), ("telegram", "tg-ops", "decide"))
        self.assertTrue(any(p["id"] in t for t in self.sent), "y se avisa por todos los canales")

    def test_the_same_channel_cannot_confirm_its_own_request(self):
        p = self.ask_unlock()
        out = self.say(f"/confirm {p['id']} {self.code('tg-ops')}")
        self.assertEqual(self.unlocked, [])
        self.assertIn("otro", out)

    def test_the_terminal_confirms_it(self):
        p = self.ask_unlock()
        ok, msg = confirm.run(p["id"], via="local", by="mperez", now=self.now)
        self.assertTrue(ok, msg)
        self.assertEqual(self.unlocked, ["ana"])
        self.assertEqual(confirm.pending(self.now), [])
        self.assertFalse(confirm.run(p["id"], via="local", by="mperez", now=self.now)[0], "una vez")

    def test_it_expires(self):
        p = self.ask_unlock()
        self.assertFalse(confirm.run(p["id"], via="local", by="mperez", now=self.now + confirm.TTL_S + 1)[0])
        self.assertEqual(self.unlocked, [])

    def test_a_wrong_code_asks_nothing(self):
        out = self.say("/unlock ana 000000")
        self.assertEqual(confirm.pending(self.now), [], out)

    def test_every_loosening_command_of_the_chat(self):
        with mock.patch.object(telegram, "set_mode", lambda m: self.fail("no debe cambiar el modo")), \
                mock.patch.object(telegram.notify, "mute", lambda *a, **k: self.fail("no debe silenciar")):
            self.say(f"/accept abc123 {self.code('tg-ops')}")
            self.say(f"/mode observe {self.code('tg-ops')}")
            self.say(f"/pause 30m {self.code('tg-ops')}")
            self.say(f"/mute 4 {self.code('tg-ops')}")
        self.assertEqual(self.accepted, [])
        self.assertIsNone(pause.active(self.now))
        self.assertEqual(sorted(p["op"][0] for p in confirm.pending(self.now)), ["accept", "mode", "mute", "pause"])

    def test_what_hardens_is_still_one_message(self):
        modes = []
        with mock.patch.object(telegram, "set_mode", modes.append):
            self.say(f"/mode protect {self.code('tg-ops')}")
        self.assertEqual(modes, ["protect"])
        self.assertEqual(confirm.pending(self.now), [])

    def test_the_owner_can_choose_code_only_and_arx_says_what_that_means(self):
        self.cfg["channels"] = {"loosen": "code"}
        config.save_config(self.cfg)
        self.say(f"/unlock ana {self.code('tg-ops')}")
        self.assertEqual(self.unlocked, ["ana"])
        self.assertEqual(confirm.pending(self.now), [])

    def test_a_button_that_loosens_becomes_a_request_too(self):
        token = actions.issue({"action": "unlock", "ref": "ana", "detail": "intrusión contenida"}, self.now)
        telegram._set_awaiting(token, self.now)
        out = self.say(self.code("tg-ops"))
        self.assertEqual(self.unlocked, [], out)
        self.assertEqual(confirm.pending(self.now)[0]["op"], ["button", token, "unlock", "ana"])   # tal como era
        ok, _msg = confirm.run(confirm.pending(self.now)[0]["id"], via="local", by="mperez", now=self.now)
        self.assertTrue(ok)
        self.assertEqual(self.unlocked, ["ana"])

    def test_the_request_carries_a_button_for_the_other_channel(self):
        p = self.ask_unlock()
        offer = next(o for o in self.offers if o.get("action") == "confirm")
        self.assertEqual((offer["ref"], offer["perm"]), (p["id"], "decide"))
        self.assertTrue(actions.needs_code(offer))
        self.assertEqual(actions.perm_for(offer), "decide")


class TheConsoleNoLongerCarriesTheCode(_Base):
    """01-M4."""

    URL = "https://consola.example:8445"

    def setUp(self):
        super().setUp()
        self.sub("con-ops", ["read", "operate", "decide", "maintain"])
        self.sub("tg-ops", ["read", "operate", "decide", "maintain"])
        self.bind("console", "con-ops")
        self.bind("telegram", "tg-ops")
        self.cfg["console"] = {"actions_from": [self.URL]}
        config.save_config(self.cfg)
        self.undone, self.blocked = [], []
        for p in (mock.patch.object(response, "undo", lambda ref: self.undone.append(ref) or (True, "deshecho")),
                  mock.patch.object(response, "block_source", lambda ip, by: self.blocked.append(ip) or (True, "ok")),
                  mock.patch.object(relay, "_tell", lambda *a, **k: None)):
            p.start()
            self.addCleanup(p.stop)

    def act(self, action, ref, code="", aid="0123456789abcdef"):
        return relay.handle(self.URL, [{"id": aid, "action": action, "ref": ref, "code": code}], self.cfg)[0]

    def test_undo_from_the_console_is_a_request_and_needs_no_code_through_it(self):
        r = self.act("undo", "203.0.113.9")
        self.assertEqual(self.undone, [], "hasta la 0.1.1 se ejecutaba con el código tecleado en la consola")
        p = confirm.pending()[0]
        self.assertEqual((p["via"], p["op"]), ("console", ["undo", "203.0.113.9"]))
        self.assertIn(p["id"], r["msg"])

    def test_a_code_sent_through_the_console_is_not_even_looked_at(self):
        """Una consola comprometida que guardó un código tuyo no gana nada: por ahí ya no se comprueban códigos."""
        with mock.patch.object(accounts, "check_code", lambda *a, **k: self.fail("no debe gastar un código")):
            self.act("lift", "intrusion:test", code="123456")
        self.assertEqual(len(confirm.pending()), 1)

    def test_what_hardens_still_goes_straight(self):
        r = self.act("block", "203.0.113.7")
        self.assertTrue(r["ok"])
        self.assertEqual(self.blocked, ["203.0.113.7"])
        self.assertEqual(confirm.pending(), [])

    def test_telegram_confirms_what_the_console_asked_and_the_action_is_the_hosts(self):
        self.act("undo", "203.0.113.9")
        p = confirm.pending()[0]
        out = telegram.handle_text(f"/confirm {p['id']} {self.code('tg-ops')}", self.cfg, self.now)
        self.assertEqual(self.undone, ["203.0.113.9"], out)

    def test_the_summary_tells_the_console_what_is_waiting(self):
        self.act("undo", "203.0.113.9")
        s = relay.summary(self.URL, self.cfg)
        self.assertEqual(s["confirm"][0]["what"][:8], confirm.pending()[0]["what"][:8])


class ConfirmCommand(_Base):
    def test_arx_confirm_asks_for_an_account_with_that_permission(self):
        import contextlib
        import io
        self.sub("tg-ops", ["read", "decide", "maintain"])
        self.bind("telegram", "tg-ops")
        with mock.patch.object(pause, "start", lambda *a, **k: (True, "pausado")):
            self.say(f"/pause 30m {self.code('tg-ops')}")
            p = confirm.pending(self.now)[0]
            asked = []

            def authorize(perm, action, **kw):
                asked.append(perm)
                return "mperez"
            out = io.StringIO()
            with mock.patch.object(accounts, "authorize", authorize), contextlib.redirect_stdout(out):
                rc = confirm.run_cli(p["id"])
        self.assertEqual((rc, asked), (0, ["maintain"]), out.getvalue())

    def test_listing(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(confirm.run_cli(None), 0)
        self.assertIn("Nada", out.getvalue())


if __name__ == "__main__":
    unittest.main()

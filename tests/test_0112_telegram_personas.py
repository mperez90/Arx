"""0.1.2 · Telegram por persona, el chat de `arx setup`, los cebos por descriptor y los topes de la consola y el testigo.

· T1: en un grupo manda una persona autorizada (sin cuentas, channels.telegram_people; con cuentas, la suya, ligada a
  su id de Telegram); a quien no lo está se le dice una vez al día cómo autorizarlo. Un chat privado sigue igual.
· T2: `arx setup` enseña quién escribió y en qué chat, y manda a ese chat un código que hay que teclear.
· C1: los cebos de ransomware se crean y se quitan en su directorio abierto por descriptor.
· R1: un bloqueo pedido desde la consola se avisa por los canales del host, con un tope por consola y hora.
· W1: los fallos de emparejamiento del testigo se podan y tienen techo.
· La redacción tiene un tope de tiempo por llamada.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, setUpModule, tearDownModule  # noqa: E402,F401


class TelegramBase(unittest.TestCase):
    GROUP = -100777
    BOSS = 4242
    OTHER = 9090

    def setUp(self):
        _isolate(self)
        from arx import config, totp
        from arx.modules import response, telegram
        self.c, self.tp, self.r, self.t = config, totp, response, telegram
        self.secret = totp.new_secret()
        config.save_secrets({"telegram_bot_token": "T", "telegram_totp": self.secret})
        self.cfg = {"notify": {"telegram_chat_id": str(self.GROUP), "telegram_interactive": True}}
        config.save_config(self.cfg)
        self.now = 1_800_000_000.0
        self.sent, self.updates = [], []
        p = mock.patch.object(response, "_is_linux_root", lambda: False)
        p.start()
        self.addCleanup(p.stop)

    def _post(self, url, payload, timeout=15):
        if url.endswith("/getUpdates"):
            out, self.updates = self.updates, []
            return {"ok": True, "result": out}
        self.sent.append(payload)
        return {"ok": True}

    def msg(self, text, frm, chat=None, ctype="supergroup", uid=None):
        self.updates.append({"update_id": uid or len(self.updates) + 1,
                             "message": {"chat": {"id": chat or self.GROUP, "type": ctype, "title": "ops"},
                                         "from": {"id": frm, "first_name": "Persona"}, "text": text}})

    def poll(self):
        return self.t.poll_once(self.c.load_config(), self._post, self.now)

    def texts(self):
        return [p.get("text") or "" for p in self.sent if "text" in p]


class OnlyAnAllowedPersonGivesOrdersInAGroup(TelegramBase):
    def test_a_member_of_the_group_is_not_the_owner(self):
        """T1: en un grupo, quien no está autorizado no manda: ni /status ni /mute 0; se le dice (una vez) cómo
        autorizarlo, con su id."""
        self.c.save_config({**self.cfg, "channels": {"telegram_people": [str(self.BOSS)]}})
        from arx import notify
        notify.mute(5, self.now)
        self.msg("/mute 0", self.OTHER)
        self.msg("/status", self.OTHER)
        self.poll()
        self.assertTrue(notify.muted(self.now + 1), "un miembro cualquiera no quita el silencio")
        self.assertEqual(len(self.texts()), 1, self.texts())
        self.assertIn("aún no puede dar órdenes", self.texts()[0])
        # T1-e: en el grupo, ningún id; la orden exacta, en el servidor (arx status)
        self.assertNotIn(str(self.BOSS), self.texts()[0])
        self.assertNotIn(str(self.OTHER), self.texts()[0])
        lines = "\n".join(self.t.status_lines(self.c.load_config()))
        self.assertIn(f"channels.telegram_people {self.BOSS},{self.OTHER}", lines)

    def test_the_allowed_person_does_and_a_private_chat_is_as_before(self):
        self.c.save_config({**self.cfg, "channels": {"telegram_people": [str(self.BOSS)]}})
        self.msg("/status", self.BOSS)
        self.assertEqual(self.poll(), 1)
        self.assertIn("Arx", self.texts()[-1])
        self.c.save_config({"notify": {"telegram_chat_id": str(self.BOSS), "telegram_interactive": True}})
        self.sent.clear()
        self.updates.append({"update_id": 50, "message": {"chat": {"id": self.BOSS, "type": "private"},
                                                          "from": {"id": self.BOSS}, "text": "/status"}})
        self.assertEqual(self.poll(), 1)
        self.assertIn("Arx", self.texts()[-1])

    def test_the_how_to_is_said_once_a_day(self):
        for k in range(3):
            self.msg(f"/status {k}", self.OTHER)
        self.poll()
        self.assertEqual(len(self.texts()), 1)
        self.now += 25 * 3600
        self.msg("/status", self.OTHER)
        self.poll()
        self.assertEqual(len(self.texts()), 2)

    def test_a_button_in_the_group_is_pressed_only_by_who_may(self):
        """T1: un botón que endurece no lo ejecuta un miembro cualquiera del grupo."""
        from arx.modules import actions
        done = []
        with mock.patch.object(actions, "peek", lambda token, now=None: {"action": "block", "ref": "x"}), \
                mock.patch.object(actions, "needs_code", lambda e: False), \
                mock.patch.object(actions, "perm_for", lambda e: "operate"), \
                mock.patch.object(actions, "execute", lambda *a, **k: done.append(a) or (True, "hecho")):
            self.updates.append({"update_id": 7, "callback_query": {
                "id": "q", "data": "a:tok", "from": {"id": self.OTHER},
                "message": {"message_id": 3, "chat": {"id": self.GROUP, "type": "group"}}}})
            self.poll()
            self.assertEqual(done, [])
            self.c.save_config({**self.cfg, "channels": {"telegram_people": [str(self.BOSS)]}})
            self.updates.append({"update_id": 8, "callback_query": {
                "id": "q2", "data": "a:tok", "from": {"id": self.BOSS},
                "message": {"message_id": 3, "chat": {"id": self.GROUP, "type": "group"}}}})
            self.poll()
            self.assertEqual(len(done), 1)

    def test_the_code_after_a_button_comes_from_who_pressed_it(self):
        """T1: el código que espera un botón lo tiene que mandar quien lo tocó."""
        from arx.modules import telegram
        self.c.save_config({**self.cfg, "channels": {"telegram_people": [str(self.BOSS), str(self.OTHER)]}})
        who = telegram._WHO.set({"channel": "telegram", "from": str(self.BOSS)})
        try:
            telegram._set_awaiting("tok", self.now)
            self.assertEqual(telegram._awaiting(self.now), "tok")
        finally:
            telegram._WHO.reset(who)
        who = telegram._WHO.set({"channel": "telegram", "from": str(self.OTHER)})
        try:
            self.assertIsNone(telegram._awaiting(self.now))
        finally:
            telegram._WHO.reset(who)

    def test_with_accounts_each_person_speaks_as_their_own_account(self):
        """T1: con cuentas, en un grupo manda quien tiene su propia cuenta ligada a su id; los permisos y los códigos
        se miran en SU canal («telegram:<id>»)."""
        from arx import accounts
        seen = []
        bound = {f"telegram:{self.BOSS}": "ana-ops"}
        with mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "channel_account", lambda ch: bound.get(ch)), \
                mock.patch.object(accounts, "channel_check",
                                  lambda ch, perm, code=None, now=None: seen.append(ch) or (None, bound.get(ch))):
            self.msg("/status", self.OTHER)
            self.msg("/status", self.BOSS)
            self.poll()
            lines = "\n".join(self.t.status_lines(self.c.load_config()))
        self.assertEqual(seen, [f"telegram:{self.BOSS}"])
        self.assertIn(f"--person {self.OTHER}", lines)
        self.assertIn("Arx", self.texts()[1])

    def test_the_people_list_is_a_list_of_ids(self):
        from arx.modules import config_cli
        spec = config_cli._schema()["channels.telegram_people"]
        self.assertEqual(config_cli.parse(spec, "42, 7,42"), ["7", "42"])
        with self.assertRaisesRegex(ValueError, "id de usuario de Telegram"):
            config_cli.parse(spec, "@ana")
        self.assertTrue(config_cli._hardens(spec, []))
        self.assertFalse(config_cli._hardens(spec, ["7"]))


class WhoIsNeverAPerson(TelegramBase):
    """T1-a, T1-c, T1-d: un bot, quien escribe en nombre de un chat, lo que reenvía el canal enlazado, las cuentas de
    servicio de Telegram y los mensajes reenviados nunca son una orden, ni se les aconseja cómo autorizarlos; y un chat
    sin «type» se toma por grupo."""

    def setUp(self):
        super().setUp()
        self.c.save_config({**self.cfg, "channels": {"telegram_people": [str(self.BOSS)]}})

    def push(self, **extra):
        msg = {"chat": {"id": self.GROUP, "type": "supergroup"}, "from": {"id": self.BOSS}, "text": "/status", **extra}
        self.updates.append({"update_id": len(self.updates) + 1, "message": msg})

    def test_none_of_them_is_heard_or_advised(self):
        self.push(**{"from": {"id": 1087968824, "is_bot": True, "username": "GroupAnonymousBot"},
                     "sender_chat": {"id": self.GROUP}})
        self.push(**{"from": {"id": 777000, "first_name": "Telegram"}, "is_automatic_forward": True})
        self.push(**{"from": {"id": 4343, "is_bot": True}})
        self.push(**{"from": {"id": 136817688}})
        self.push(forward_origin={"type": "user"})                     # el dueño reenvía la orden de otro
        self.push(forward_date=1)
        self.assertEqual(self.poll(), 0)
        self.assertEqual(self.texts(), [])
        self.assertEqual(self.t.asked(), [])

    def test_a_chat_without_type_is_not_private(self):
        self.c.save_config({"notify": {"telegram_chat_id": str(self.OTHER), "telegram_interactive": True}})
        self.updates.append({"update_id": 9, "message": {"chat": {"id": self.OTHER}, "from": {"id": self.OTHER},
                                                         "text": "/status"}})
        self.poll()
        self.assertFalse([t for t in self.texts() if "Arx" in t and "órdenes" not in t])

    def test_a_service_account_cannot_be_allowed_by_hand(self):
        from arx import accounts
        from arx.modules import config_cli
        spec = config_cli._schema()["channels.telegram_people"]
        for sid in ("1087968824", "777000", "136817688"):
            with self.assertRaisesRegex(ValueError, "cuenta de servicio"):
                config_cli.parse(spec, f"42,{sid}")
            ok, why = accounts.bind_channel(f"telegram:{sid}", "x")
            self.assertFalse(ok)
            self.assertIn("cuenta de servicio", why)


class NobodyCanCommandFromTheGroup(TelegramBase):
    """T1-b: un grupo desde el que no manda nadie (al actualizar, sin personas): un aviso alto, una vez, y la línea en
    arx status y en doctor con la orden exacta."""

    def test_it_is_said_once_and_shown_in_status_and_doctor(self):
        from arx import notify
        from arx.modules import doctor, response
        cfg = self.c.load_config_disk()
        self.assertTrue(self.t.nobody_commands(cfg))
        recorded, sent = [], []
        with mock.patch.object(response, "record", lambda e: recorded.append(e)), \
                mock.patch.object(notify, "send", lambda text, cfg=None, **k: sent.append(text) or {}):
            self.assertTrue(self.t.tell_nobody_once(cfg))
            self.assertFalse(self.t.tell_nobody_once(cfg))
        self.assertEqual([e["sev"] for e in recorded], ["high"])
        self.assertIn("channels.telegram_people", sent[0])
        self.assertTrue(any("nadie" in line for line in self.t.status_lines(cfg)))
        with mock.patch.object(notify, "channels", lambda cfg=None: ["telegram"]), \
                mock.patch.object(notify, "last_results", lambda: {}):
            row = doctor.check_alerts({"cfg": cfg, "now": None, "opts": {}})
        self.assertEqual(row["status"], doctor.WARN)
        self.assertIn("channels.telegram_people", row["fix"])
        self.c.save_config({**cfg, "channels": {"telegram_people": [str(self.BOSS)]}})
        self.assertFalse(self.t.nobody_commands(self.c.load_config()))

    def test_a_private_chat_is_not_a_group_without_people(self):
        self.assertFalse(self.t.nobody_commands({"notify": {"telegram_chat_id": "4242", "telegram_interactive": True}}))


class AGroupThatBecomesASupergroup(TelegramBase):
    """Telegram cambia el id de un grupo al pasarlo a supergrupo: Arx sigue en el nuevo, por lo que dice Telegram."""
    NEW = -1001234567890
    ELSEWHERE = -1005555555555

    def test_the_messages_of_the_supergroup_are_heard_after_the_migration(self):
        self.c.save_config({**self.cfg, "channels": {"telegram_people": [str(self.BOSS)]}})
        self.updates.append({"update_id": 1, "message": {"chat": {"id": self.GROUP, "type": "group"},
                                                         "migrate_to_chat_id": self.NEW}})
        self.poll()
        self.assertEqual(self.t.chat_id(self.c.load_config()), str(self.NEW))
        self.msg("/status", self.BOSS, chat=self.NEW, uid=2)
        self.assertEqual(self.poll(), 1)
        self.assertIn("Arx", self.texts()[-1])

    def test_only_the_configured_group_can_move(self):
        cfg = self.c.load_config()
        self.assertFalse(self.t.note_migration(cfg, -123, self.NEW))
        self.assertFalse(self.t.note_migration(cfg, self.GROUP, "abc"))
        for elsewhere in (self.BOSS, -4444, "-100999", "-0", -1000000000000, "-2000000000000",
                          "-100" + "\u00b2" * 10):   # una persona, otro grupo, cifras que no son ASCII…
            self.assertFalse(self.t.note_migration(cfg, self.GROUP, elsewhere), elsewhere)
        self.assertEqual(self.t.chat_id(cfg), str(self.GROUP))
        self.assertTrue(self.t.note_migration(cfg, self.GROUP, self.NEW))
        self.c.save_config({"notify": {"telegram_chat_id": "777", "telegram_interactive": True}})
        self.assertEqual(self.t.chat_id(self.c.load_config()), "777")   # otra configuración: lo de antes no vale
        for configured in ("777", str(self.ELSEWHERE), "-0", "-\u00b2\u00b2"):   # solo un grupo básico pasa a supergrupo
            cfg = {"notify": {"telegram_chat_id": configured}}
            self.assertFalse(self.t.note_migration(cfg, configured, self.NEW), configured)

    def test_the_migration_of_another_group_does_not_take_the_alerts(self):
        """T8: el supergrupo que sale de OTRO grupo (migrate_from_chat_id) o el grupo de otro que pasa a supergrupo no
        se llevan los avisos."""
        from arx import notify
        self.updates += [
            {"update_id": 1, "message": {"chat": {"id": self.ELSEWHERE, "type": "supergroup"},
                                         "migrate_from_chat_id": -4444}},
            {"update_id": 2, "message": {"chat": {"id": -4444, "type": "group"}, "migrate_to_chat_id": self.ELSEWHERE}},
            {"update_id": 3, "message": {"chat": {"id": self.ELSEWHERE, "type": "supergroup"},
                                         "migrate_from_chat_id": self.BOSS}},
        ]
        self.poll()
        cfg = self.c.load_config()
        self.assertEqual(self.t.chat_id(cfg), str(self.GROUP))
        sent = []
        notify.send("aviso", cfg, post=lambda url, body, timeout=15: sent.append(body["chat_id"]) or {"ok": True})
        self.assertEqual([str(x) for x in sent], [str(self.GROUP)])

    def test_an_answer_that_points_to_a_chat_that_is_no_supergroup_is_not_followed(self):
        import io
        import urllib.error
        from arx import notify
        for configured, target in ((self.GROUP, self.BOSS), (self.GROUP, -4444), (self.ELSEWHERE, self.NEW)):
            self.c.save_config({"notify": {"telegram_chat_id": str(configured), "telegram_interactive": True}})
            sent = []

            def post(url, body, timeout=15, target=target):
                sent.append(body["chat_id"])
                raise urllib.error.HTTPError(url, 400, "Bad Request", None, io.BytesIO(
                    b'{"ok":false,"error_code":400,"parameters":{"migrate_to_chat_id":%d}}' % target))
            r = notify.send("aviso", self.c.load_config(), post=post)
            self.assertNotEqual(r["telegram"], "ok")
            self.assertEqual([str(x) for x in sent], [str(configured)])
            self.assertEqual(self.t.chat_id(self.c.load_config()), str(configured))

    def test_doctor_warns_when_the_bot_api_goes_unencrypted(self):
        from arx.modules import doctor
        for api, warned in (("http://proxy.lan:8081", True), ("HTTP://x", True), ("https://proxy.lan", False), ("", False)):
            cfg = {"notify": {**self.cfg["notify"], **({"telegram_api": api} if api else {})},
                   "channels": {"telegram_people": [str(self.BOSS)]}}
            with mock.patch("arx.notify.last_results", lambda: {}):
                got = doctor.check_alerts({"cfg": cfg, "now": None, "opts": {}})
            self.assertEqual((got["status"] == doctor.WARN, "http://" in got["detail"]), (warned, warned), api)

    def test_an_alert_to_the_old_group_goes_to_the_new_one(self):
        import io
        import urllib.error
        from arx import notify
        sent = []

        def post(url, body, timeout=15):
            sent.append(body["chat_id"])
            if str(body["chat_id"]) == str(self.GROUP):
                raise urllib.error.HTTPError(url, 400, "Bad Request", None, io.BytesIO(
                    b'{"ok":false,"error_code":400,"description":"Bad Request: group chat was upgraded to a supergroup '
                    b'chat","parameters":{"migrate_to_chat_id":-1001234567890}}'))
            return {"ok": True}
        r = notify.send("aviso", self.c.load_config(), post=post)
        self.assertEqual(r["telegram"], "ok")
        self.assertEqual([str(x) for x in sent], [str(self.GROUP), str(self.NEW)])
        sent.clear()
        notify.send("otro", self.c.load_config(), post=post)
        self.assertEqual([str(x) for x in sent], [str(self.NEW)])


class PersonChannels(unittest.TestCase):
    def test_a_person_channel_is_a_channel_and_only_with_digits(self):
        from arx import accounts
        self.assertTrue(accounts.is_channel("telegram:4242"))
        self.assertTrue(accounts.is_channel("console"))
        for bad in ("telegram:", "telegram:0", "telegram:ana", "telegram:1x", "console:1", "telegram:" + "9" * 21):
            self.assertFalse(accounts.is_channel(bad), bad)

    def test_the_gate_lets_a_code_through_only_for_the_account_bound_to_that_person(self):
        from arx import accounts
        a = {"role": "subadmin", "status": "active", "perms": ["read", "operate", "decide"]}
        snap = {"doc": {"channels": {"telegram:4242": "ana-ops"}}}
        with mock.patch.object(accounts, "needs_key", lambda a, perm: False), \
                mock.patch.object(accounts, "perms_of", lambda a: set(a["perms"])):
            self.assertTrue(accounts._code_only_allowed(snap, a, "ana-ops", "decide", "telegram:4242"))
            self.assertFalse(accounts._code_only_allowed(snap, a, "ana-ops", "decide", "telegram:9090"))
            self.assertFalse(accounts._code_only_allowed(snap, a, "otro", "decide", "telegram:4242"))


class TheTelegramChannelsOfAnAccountShareOneCap(unittest.TestCase):
    """M1: los canales de Telegram de una cuenta (su chat privado y cada persona ligada) suman sus fallos recientes
    contra un solo tope; los no reconocidos y los demás canales van aparte."""
    NOW = 1_800_000_000.0

    def setUp(self):
        from arx import accounts, throttle, totp
        self.a, self.th = accounts, throttle
        self.snap = {"accounts": {"ana-ops": {"role": "subadmin", "status": "active", "perms": ["read", "operate"]}},
                     "secrets": {"ana-ops": totp.new_secret()},
                     "doc": {"channels": {"telegram": "ana-ops", "telegram:4242": "ana-ops", "telegram:5151": "ana-ops",
                                          "console": "ana-ops"}}}
        for patch in (mock.patch.object(accounts, "needs_key", lambda a, perm: False),
                      mock.patch.object(accounts, "perms_of", lambda a: set(a["perms"]))):
            patch.start()
            self.addCleanup(patch.stop)

    def state(self, **fails):
        day = time.strftime("%Y%m%d", time.gmtime(self.NOW))
        return {"fails": {"ana-ops": {c.replace("_", ":"): {"days": {day: n}} for c, n in fails.items()}}}

    def ask(self, state, channel):
        return self.a.verify_request(self.snap, state, {"account": "ana-ops", "perm": "read", "channel": channel,
                                                       "mode": "code", "code": "000000"}, now=self.NOW)

    def test_the_sum_of_its_telegram_channels_closes_all_of_them(self):
        st = self.state(telegram=60, telegram_4242=40)
        for channel in ("telegram", "telegram:4242", "telegram:5151"):
            self.assertEqual(self.ask(st, channel)[0], "closed", channel)
        self.assertEqual(self.ask(st, "console")[0], "denied")   # otro canal, su propio tope

    def test_the_unknown_ones_do_not_count(self):
        st = self.state(telegram=50, unknown=99, console=99)
        self.assertEqual(self.ask(st, "telegram:4242")[0], "denied")

    def test_the_wait_of_one_telegram_channel_holds_the_others(self):
        st = {}
        for _ in range(self.th.FREE + 1):   # el cuarto fallo seguido, por el chat privado, empieza una espera
            self.ask(st, "telegram")
        for channel in ("telegram:4242", "telegram:5151"):
            self.assertEqual(self.ask(st, channel)[0], "locked", channel)
        self.assertEqual(self.ask(st, "console")[0], "denied")   # la consola, aparte

    def test_the_streak_is_of_all_its_telegram_channels(self):
        st = {}
        for channel in ("telegram", "telegram:4242", "telegram:5151"):   # tres fallos, uno por canal
            self.ask(st, channel)
        why, info = self.ask(st, "telegram:4242")   # el cuarto de la cuenta por Telegram ya espera
        self.assertEqual(why, "denied")
        self.assertGreater(info.get("wait") or 0, 0)

    def test_a_right_code_ends_the_streak_of_all_of_them(self):
        st = self.state(telegram=0)
        for channel in ("telegram", "telegram:4242", "telegram:5151", "telegram"):
            st["fails"]["ana-ops"].setdefault(channel, {}).update(streak=self.th.FREE)
        from _cuentas_fake import code_at
        code = code_at(self.snap["secrets"]["ana-ops"], self.NOW)
        why, _info = self.a.verify_request(self.snap, st, {"account": "ana-ops", "perm": "read", "channel": "telegram:4242",
                                                          "mode": "code", "code": code}, now=self.NOW)
        self.assertIsNone(why)
        for channel in ("telegram", "telegram:4242", "telegram:5151"):
            self.assertFalse(st["fails"]["ana-ops"][channel].get("streak"), channel)

    def test_the_failure_that_reaches_the_cap_closes_it_now(self):
        st = self.state(telegram=60, telegram_4242=38)
        self.assertNotIn("closed_now", self.ask(st, "telegram:5151")[1])
        why, info = self.ask(st, "telegram:5151")
        self.assertEqual((why, info.get("closed_now")), ("denied", True))
        self.assertEqual(self.ask(st, "telegram")[0], "closed")


class TheSetupChatIsConfirmedWithACode(unittest.TestCase):
    def test_who_wrote_and_where(self):
        """T2: lo que se enseña en la terminal: nombre, usuario, id y chat; no un número solo."""
        from arx.modules import telegram
        upd = {"result": [{"message": {"chat": {"id": -5, "type": "group", "title": "ops"},
                                       "from": {"id": 42, "first_name": "Ana", "last_name": "Pérez",
                                                "username": "ana"}}}]}
        info = {}
        self.assertEqual(telegram.detect_chat_id("T", lambda u, p, timeout=0: upd, info=info), "-5")
        text = telegram.who_text(info)
        for part in ("Ana Pérez", "@ana", "42", "ops"):
            self.assertIn(part, text)

    def test_the_code_must_match_and_be_on_time(self):
        from arx.modules import telegram
        self.assertIsNone(telegram.setup_code_problem("123456", " 123456 ", 10))
        self.assertIn("no coincide", telegram.setup_code_problem("123456", "123457", 10))
        self.assertIn("caducó", telegram.setup_code_problem("123456", "123456", telegram.SETUP_CODE_TTL_S + 1))
        self.assertIn("No se pudo", telegram.setup_code_problem(None, "", 1))

    def test_the_code_goes_to_that_chat(self):
        from arx.modules import telegram
        sent = []
        code = telegram.send_setup_code("T", "-5", lambda u, p, timeout=0: sent.append((u, p)) or {"ok": True})
        self.assertRegex(code, r"^\d{6}$")
        self.assertTrue(sent[0][0].endswith("/sendMessage"))
        self.assertEqual(sent[0][1]["chat_id"], "-5")
        self.assertIn(code, sent[0][1]["text"])
        self.assertIsNone(telegram.send_setup_code("T", "-5", lambda u, p, timeout=0: {"ok": False}))


class RansomBaitsByDescriptor(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_a_bait_is_placed_and_removed_in_its_directory(self):
        """C1: se pone y se quita como siempre (por el descriptor de su directorio)."""
        from arx.modules import ransomcanary, response
        data = os.path.join(os.path.realpath(self.d), "docs")
        os.makedirs(data)
        for i in range(6):
            with open(os.path.join(data, f"f{i}.docx"), "w") as f:
                f.write("x")
        with mock.patch.object(ransomcanary, "candidate_dirs", lambda roots, n, skip=(): [(data, 6)]), \
                mock.patch.object(response, "note_own_write", lambda *a, **k: None), \
                mock.patch.object(ransomcanary, "settings", lambda cfg=None: {"enabled": True, "max_dirs": 10}):
            out = ransomcanary.place([data])
        self.assertEqual(out["placed"], 1, out)
        c = ransomcanary.load()[0]
        self.assertTrue(os.path.isfile(c["path"]))
        self.assertTrue(ransomcanary._remove_one(c))
        self.assertFalse(os.path.exists(c["path"]))

    def test_a_file_that_is_not_the_bait_is_never_removed(self):
        from arx.modules import ransomcanary
        p = os.path.join(os.path.realpath(self.d), "otro.docx")
        with open(p, "w") as f:
            f.write("de alguien")
        st = os.stat(p)
        self.assertFalse(ransomcanary._remove_one({"path": p, "ino": st.st_ino, "sha256": "0" * 64}))
        self.assertTrue(os.path.exists(p))


class TheConsoleBlocksAreToldAndCapped(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.console import relay
        self.relay = relay
        self.told, self.blocked = [], []
        for name, value in (("allowed", lambda url, cfg=None: True), ("_check_code", lambda code, perm: None),
                            ("_tell", lambda url, a, r, ok: self.told.append((a, r, ok))),
                            ("_do", lambda a, r: self.blocked.append(r) or (True, "bloqueada"))):
            p = mock.patch.object(relay, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_block_from_the_console_is_told_and_capped_per_hour(self):
        """R1: cada bloqueo pedido desde la consola se avisa por los canales del host; pasado el tope de la hora, no se
        hace y se avisa igual."""
        n = self.relay.CONSOLE_BLOCKS_PER_H
        acts = [{"id": f"{i:016x}", "action": "block", "ref": f"203.0.113.{i}"} for i in range(1, n + 3)]
        m = self.relay.MAX_ACTIONS
        out = [r for i in range(0, len(acts), m) for r in self.relay.handle("https://c.example", acts[i:i + m])]
        self.assertEqual(len(self.blocked), n)
        self.assertEqual([r["ok"] for r in out].count(False), 2)
        self.assertEqual(len(self.told), n + 2)
        self.assertEqual([t[2] for t in self.told[-2:]], [False, False])
        other = self.relay.handle("https://otra.example", [{"id": "f" * 16, "action": "block", "ref": "198.51.100.9"}])
        self.assertTrue(other[0]["ok"], other)   # el tope es de cada consola


class WitnessPairingFailuresAreBounded(unittest.TestCase):
    def test_old_failures_are_pruned_and_the_number_of_addresses_capped(self):
        """W1: con muchas direcciones, el testigo no guarda sus fallos sin tope."""
        from arx.modules import witness_server
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        t = [1_000.0]
        w = witness_server.Witness(base=witness_server.Path(d), now_fn=lambda: t[0], quiet=True)
        with mock.patch.object(witness_server, "PAIR_FAIL_IPS_MAX", 50):
            for i in range(200):
                w.pair({"pub": "00" * 32, "host": "h", "anchor": {}, "proof": "00" * 64}, ip=f"192.0.2.{i}")
            self.assertLessEqual(len(w._fails), 50)
            self.assertIn("192.0.2.199", w._fails)   # se olvida lo que lleva más tiempo sin fallar
            t[0] += witness_server.PAIR_FAIL_WINDOW_S + 1
            w.pair({"pub": "00" * 32, "host": "h", "anchor": {}, "proof": "00" * 64}, ip="192.0.2.250")
            for i in range(60):
                w.pair({"pub": "00" * 32, "host": "h", "anchor": {}, "proof": "00" * 64}, ip=f"198.51.100.{i}")
            self.assertNotIn("192.0.2.199", w._fails)
            self.assertLessEqual(len(w._fails), 50)


class TheRedactionOutOfTimeKeepsTheEvidence(unittest.TestCase):
    def setUp(self):
        _isolate(self)

    def test_lines_with_nothing_to_cover_stay_and_the_original_is_named(self):
        """S1: pasado el tope, las líneas en que no hay nada que tapar se quedan; cada una de las demás sale tapada
        entera, y la siguiente también (el valor puede ir en ella); y queda la longitud y el sha256 del original."""
        import hashlib
        import hmac
        from arx import redact
        text = ("orden de ana en el servidor web\ncurl -u ana:x https://h/ password=secreto123\n"
                "aKz9Pq2LmN8xRt4VbW7yC1dE5fG3hJ6k\nla de detrás, por si lleva el valor\nfin de la línea")
        with mock.patch.object(redact, "SCRUB_BUDGET_S", -1.0):
            out = redact.scrub(text)
        self.assertNotIn("secreto123", out)
        self.assertNotIn("aKz9Pq2LmN8xRt4VbW7yC1dE5fG3hJ6k", out)
        self.assertNotIn("curl", out)
        lines = out.split("\n")
        self.assertEqual(lines[0], "orden de ana en el servidor web")
        self.assertEqual(lines[1:4], [redact.redacted()] * 3)
        self.assertTrue(lines[4].startswith("fin de la línea «"))
        self.assertNotIn(hashlib.sha256(text.encode()).hexdigest(), out)   # nada que se pueda probar fuera
        from arx import config
        with open(config.state_dir() / redact.EVIDENCE_KEY, "rb") as f:
            key = f.read()
        self.assertIn(hmac.new(key, text.encode(), hashlib.sha256).hexdigest(), out)
        self.assertIn(str(len(text)), out)
        with mock.patch.object(redact, "SCRUB_BUDGET_S", -1.0), mock.patch.object(redact, "_evidence_key", lambda: None):
            out = redact.scrub(text)
        self.assertIn(str(len(text)), out)
        self.assertNotIn("HMAC", out)


R = "\uE000"
AWS_DEMO = "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY"
FORMS = [
    "AKIA" + "IOSFODNN7EXAMPLE", "aws ASIA" + "Y34FZKBOKMUTVV7A ok", "git clone https://ana:Tr0ub4dor@github.com/x/y.git",
    "ftp://u:p4ss@h/", "Authorization: Bearer abcd", "Authorization: Basic YWJj", "authorization = token abcd1234",
    "mysql -u root -phunter2 db", "mysqldump -pS3cret x", "/usr/bin/mysql -pS3cret",
    "SG." + "abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq",
    "curl 'https://h/?a=1&q=pa%73sword%3Dhunter2xyz'", "pw%3DZx81Qp0LmA7tK2", "x=token%3DAb12Cd34Ef56Gh78",
    "ghp_" + "a" * 36, "github_pat_" + "a1" * 41, "password = hunter2", "DB_PASS=hunter2",
    "\"password\": \"hunter 2\"", "{\\\"token\\\": \\\"abc123def\\\"}", "echo 'hunter2' | sudo -S apt update",
    "echo root:pw1 | chpasswd", "printf '%s\\n' hunter2 | kinit ana", "cryptsetup open /dev/x y <<< 'hunter2'",
    "sudo -S true <<< hunter2",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\nQyNTUxOQAAACDx\n"
    "-----END OPENSSH PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx7\nabcdEFGH",
    "https://api.telegram.org/bot123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1/getMe",
    "123456789:" + "ABHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1", "7712345678:" + "AAHOzNgwUZ9aoZPcKoPx_x-AbCdEfGhIjK-",
    AWS_DEMO, "id AKIA" + "IOSFODNN7EXAMPLE y " + AWS_DEMO + ".",
    "sshpass -p hunter2 ssh x", "redis-cli -a hunter2 ping", "htpasswd -b f ana pw2", "openssl enc -k pw2 -in x",
    "net user ana Pw123 /add", "expect -c 'send hunter2\\r'", "az login -u x -p pw2", "docker login -u x -p pw2 r.io",
    "lftp -u ana,pw2 host", "7z a -ppw2 x.7z", "zip -P pw2 a.zip f", "ssh-keygen -N pw2 -f k",
    "vault kv put secret/x password=pw2", "heroku config:set X=pw2", "ldapsearch -w pw2 -x", "mongo -p pw2 db",
    "openssl passwd -6 pw2", "MAILGUN_KEY=8f2a9c1d7e4b6a3f", "https://h/x?sig=Zx81Qp0LmA7tK2", "--auth Xy7#pQ2!mn",
    "Cookie: session=abcdef123", "-U ana%hunter2", "--password hunter2", "--token=abc123xyz", "sk-ant-" + "abcdefghijklmnop12",
    "xoxb-" + "1234567890-abcdefghij", "AIza" + "SyA1234567890abcdefghijklmnopqrstuv", "glpat-" + "abcdefghijklmnopqrst",
    "npm_" + "abcdefghijklmnopqrstuvwxyz0123456789", "dckr_pat_" + "abcdefghijklmnopqrstuvwxyz1", "hf_" + "abcdefghijklmnopqrstuvwxyzabcdefgh",
    "sk_live_" + "abcdefghij1234", "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij12", "s.abcdefghijklmnopqrstuvwx",
    "hvs." + "abcdefghijklmnopqrstuv", "key-" + "0123456789abcdefghijklmnopqrstuv", "export API_KEY='Zx81Qp0LmA7tK2aa'",
    "aws configure set aws_secret_access_key " + AWS_DEMO,
    "client_secret: 9f8e7d6c5b4a3a2b1c0d", "credentials=AbCd1234EfGh",
]
PLAIN = ["Failed password for root from 203.0.113.9 port 22 ssh2", "systemd[1]: Started nginx.service", "ls -la /etc",
         "todo bien", "GET /index.html 200", "", "   ", "|", "=", "cat /var/log/syslog | grep x", "echo hola |",
         "nombre: ana", "ruta: /usr/lib/x86_64-linux-gnu", "version 1.2.3-4ubuntu1"]


def _split(form: str, rng: random.Random) -> str:
    """La misma forma con saltos de línea donde el completo los cruza: entre el nombre, el separador y el valor."""
    out = []
    for ch in form:
        if ch in " \t" and rng.random() < 0.35:
            out.append(rng.choice(["\n", "\n\n", " \n ", "\n|\n"]))
        elif rng.random() < 0.03:
            out.append(ch + rng.choice(["\n", "\r\n", "\n\t"]))
        elif ch in "=:|" and rng.random() < 0.3:
            out.append(rng.choice(["\n" + ch + "\n", ch + "\n", "\n" + ch]))
        else:
            out.append(ch)
    return "".join(out)


class TheQuickPassNeverCoversLessThanTheFullOne(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import redact
        self.redact = redact
        for patch in (mock.patch.object(redact, "redacted", lambda: R), mock.patch.object(redact, "known_secrets",
                                                                                           lambda: [])):
            patch.start()
            self.addCleanup(patch.stop)

    def hidden_by_full(self, text: str) -> set:
        import bisect
        import difflib
        full = self.redact.structural(text)
        starts, at = [], 0
        for line in text.split("\n"):
            starts.append(at)
            at += len(line) + 1
        hidden = set()
        for tag, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, text, full, autojunk=False).get_opcodes():
            if tag != "equal":
                hidden |= {bisect.bisect_right(starts, p) - 1 for p in range(max(0, min(i1, i2 - 1)), max(i1 + 1, i2))}
        return hidden

    def shown_by_quick(self, text: str) -> list:
        out = self.redact.covered(text)
        lines = out[:out.rindex(" «")].split("\n")
        self.assertEqual(len(lines), len(text.split("\n")))
        for got, line in zip(lines, text.split("\n")):
            self.assertIn(got, (R, line))
        return lines

    def check(self, text: str) -> set:
        hidden = self.hidden_by_full(text)
        quick = self.shown_by_quick(text)
        self.assertEqual([i for i in sorted(hidden) if quick[i] != R], [], repr(text))
        return hidden

    def test_each_form_the_full_pass_covers_is_covered_by_the_quick_one(self):
        for form in FORMS:
            with self.subTest(form=form[:40]):
                self.assertTrue(self.check(f"inicio\n{form}\nfin"), "el completo la tapa")
                self.check(form)

    def test_also_with_the_name_and_the_value_on_different_lines(self):
        rng = random.Random(20261223)
        for _ in range(400):
            text = "\n".join(_split(rng.choice(FORMS), rng) if rng.random() < 0.6 else rng.choice(PLAIN)
                             for _k in range(rng.randint(1, 6)))
            self.check(text)

    def test_the_lines_with_nothing_to_cover_stay(self):
        text = "\n".join(PLAIN[1:5] + ["", "nombre: ana"])
        self.assertEqual(self.shown_by_quick(text), text.split("\n"))


class TheEvidenceKeyIsWhole(unittest.TestCase):
    """La llave del HMAC: si falta o tiene menos de 32 bytes, se hace (bajo un cerrojo); mientras otro la hace, sale
    solo la longitud."""

    def setUp(self):
        _isolate(self)

    def test_a_short_or_empty_key_is_made_again(self):
        import hashlib
        import hmac
        from arx import config, redact
        path = config.state_dir() / redact.EVIDENCE_KEY
        os.makedirs(path.parent, exist_ok=True)
        for old in (b"", b"x" * 10, b"y" * 31):
            with open(path, "wb") as f:
                f.write(old)
            with mock.patch.object(redact, "SCRUB_BUDGET_S", -1.0), mock.patch.object(redact, "known_secrets", lambda: []):
                out = redact.scrub("password=secreto123")
            with open(path, "rb") as f:
                key = f.read()
            self.assertEqual(len(key), 32, old)
            self.assertNotEqual(key[:len(old)] if old else b"-", old or b"")
            self.assertIn(hmac.new(key, b"password=secreto123", hashlib.sha256).hexdigest(), out)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_the_key_another_made_meanwhile_is_kept(self):
        """Dos procesos ven a la vez la llave corta: el segundo, ya con el cerrojo, vuelve a leer y usa la del primero."""
        from arx import config, redact
        path = config.state_dir() / redact.EVIDENCE_KEY
        os.makedirs(path.parent, exist_ok=True)
        good = b"k" * 32
        with open(path, "wb") as f:
            f.write(good)
        real, calls = redact._read_evidence_key, []

        def stale_first(p):
            calls.append(p)
            return b"" if len(calls) == 1 else real(p)
        with mock.patch.object(redact, "_read_evidence_key", stale_first):
            self.assertEqual(redact._evidence_key(), good)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), good)

    def test_while_another_makes_it_only_the_length(self):
        import threading
        from arx import config, redact
        path = config.state_dir() / redact.EVIDENCE_KEY
        os.makedirs(path.parent, exist_ok=True)
        with open(path, "wb") as f:
            f.write(b"")
        held, done = threading.Event(), threading.Event()

        def other():
            with config.locked("redact-evidence"):
                held.set()
                done.wait(10)
        t = threading.Thread(target=other)
        t.start()
        try:
            held.wait(10)
            t0 = time.monotonic()
            with mock.patch.object(redact, "SCRUB_BUDGET_S", -1.0), mock.patch.object(redact, "known_secrets", lambda: []):
                out = redact.scrub("password=secreto123")
            self.assertLess(time.monotonic() - t0, 1.0)   # no espera al otro
        finally:
            done.set()
            t.join(10)
        self.assertNotIn("HMAC", out)
        self.assertIn("19", out)   # la longitud del original
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"")   # nadie más la hizo a la vez


class BothPassesCoverTheSameHardForms(unittest.TestCase):
    """Un bloque de YAML, lo codificado dos veces en una URL, un espacio duro entre nombre y valor, una línea de clave
    privada sin su BEGIN y un secreto de AWS tras «=»: los tapan los dos caminos."""
    S = "hunter2Xq9"

    def setUp(self):
        _isolate(self)

    def cases(self):
        import urllib.parse
        pem = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "Vq3kL9zX2mN7"
        return [(f"password: >\n  {self.S}\n  y otra {self.S}\nfin: 1", self.S),
                (f"db:\n  password: |-\n    {self.S}\n\n    {self.S}2\n  host: x", self.S),
                ("q=" + urllib.parse.quote(urllib.parse.quote(f"password={self.S}")), self.S),
                (f"password\u00a0{self.S}", self.S), (f"token\u00a0\u00a0{self.S}", self.S),
                (f"inicio\n{pem}\nfin", pem[10:40]), ("x=" + AWS_DEMO, AWS_DEMO[:20]), ("NOMBRE=" + AWS_DEMO, AWS_DEMO[:20])]

    def test_the_full_pass_covers_them(self):
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for text, secret in self.cases():
                with self.subTest(text=text[:30]):
                    self.assertNotIn(secret, redact.structural(text))

    def test_the_quick_pass_covers_them(self):
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for text, secret in self.cases():
                with self.subTest(text=text[:30]):
                    self.assertNotIn(secret, redact.covered(text))

    def test_what_follows_a_yaml_block_stays(self):
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: []):
            out = redact.structural(f"password: |\n  {self.S}\nhost: db1\ncomment: >\n  hola")
        self.assertIn("host: db1", out)
        self.assertIn("hola", out)   # el bloque de un nombre que no es de secreto se queda
        pem = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "Vq3kL9zX2mN7"
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for head in ("CERTIFICATE", "PUBLIC KEY", "PGP PUBLIC KEY BLOCK"):   # lo público, por su cabecera
                text = f"-----BEGIN {head}-----\n{pem}\n-----END {head}-----"
                self.assertEqual(redact.structural(text), text, head)
            out = redact.structural(f"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n{pem}")
            self.assertNotIn(pem[10:40], out)   # pasado su END, ya no es del certificado
        for line in ("Aa1" * 21, "AAAA" + "Bb3dE5f7Gh9jK1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9r", "a" * 64,
                     "0123456789abcdef" * 4):   # poco disperso, el cuerpo de una llave pública, sin mezcla, hex
            with self.subTest(line=line[:12]), mock.patch.object(redact, "known_secrets", lambda: []):
                self.assertEqual(redact.structural("x\n" + line + "\ny"), "x\n" + line + "\ny")


class TheFullPassCoversLooseKeys(unittest.TestCase):
    def setUp(self):
        _isolate(self)

    def test_a_loose_aws_secret_and_a_bot_token_in_its_url(self):
        """Un secreto de AWS sin nombre delante, y el token de un bot también dentro de la URL de la API y acabado en
        «-», salen tapados; una huella, un hash de git y una ruta, no."""
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for text in (AWS_DEMO, "x " + AWS_DEMO + ".", "575yx8xm5MslfY5ubiheyEd7P4zDL" + "/ak6J0kGODK",
                         "https://api.telegram.org/bot123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1/getMe",
                         "123456789:" + "ABHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1", "7712345678:" + "AAHOzNgwUZ9aoZPcKoPx_x-AbCdEfGhIjK-"):
                with self.subTest(text=text[:30]):
                    out = redact.scrub(text)
                    self.assertIn(redact.redacted(), out)
                    self.assertNotIn("HdqTcvCH1vGWJxfSeofSAs0K5", out)
                    self.assertNotIn("XUtnFEMI", out)
                    self.assertNotIn("AbCdEfGhIjK", out)
            for text in ("commit 9fceb02d0ae598e95dc970b74767f19372d61af8", "id aB3dE5f7A9c1B2d4E6f8a0C2e4F6b8D0f1A3c5E7",
                         "ruta /usr/lib/python3/dist/Abc1def2Gh3ijk4567", "SHA256:" + AWS_DEMO,
                         "x Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1", "AAAAk3Zq9Lp2Wm7Xr4Tn8Vb1Yc6Hd5Jf0Gs3Ke2Q",
                         "12345:A corto", "ip 10.0.0.1:80"):
                with self.subTest(text=text[:30]):
                    self.assertEqual(redact.scrub(text), text)


class TheWebSignatureStaysBeneathItsRoot(unittest.TestCase):
    def test_a_link_inside_the_root_is_not_followed(self):
        """W2: con su raíz, la firma no sigue ningún enlace dentro de ella."""
        from arx.modules import webroots
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        root, other = os.path.join(d, "www"), os.path.join(d, "otro")
        os.makedirs(root)
        os.makedirs(other)
        with open(os.path.join(other, "x.php"), "w") as f:
            f.write("<?php eval($_POST['c']); ?>")
        os.symlink(other, os.path.join(root, "sub"))
        with mock.patch.object(webroots, "signed_lines", lambda path, data, root=None: ("x",) if data else ()):
            self.assertFalse(webroots.signature(os.path.join(root, "sub", "x.php"), root))
            self.assertTrue(webroots.signature(os.path.join(other, "x.php"), other))


class TheRedactionHasATimeCap(unittest.TestCase):
    def test_normal_long_base64_and_binary_text_stay_fast(self):
        """La redacción de 64 KiB de texto normal, de base64 largo o de binario acaba en poco, siempre."""
        from arx import redact
        random.seed(3)
        n = 64 * 1024
        for text in (("Failed password for root from 203.0.113.9 port 2 ssh2\n" * 2000)[:n],
                     base64.b64encode(random.randbytes(n))[:n].decode(), random.randbytes(n).decode("latin-1")):
            t = time.process_time()
            redact.scrub(text)
            self.assertLess(time.process_time() - t, 2 * redact.SCRUB_BUDGET_S + 1)


if __name__ == "__main__":
    unittest.main()

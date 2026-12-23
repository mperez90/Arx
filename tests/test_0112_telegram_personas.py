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
        cfg = self.c.load_config()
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
    NEW = -100999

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
        self.assertEqual(self.t.chat_id(cfg), str(self.GROUP))
        self.assertTrue(self.t.note_migration(cfg, self.GROUP, self.NEW))
        self.c.save_config({"notify": {"telegram_chat_id": "777", "telegram_interactive": True}})
        self.assertEqual(self.t.chat_id(self.c.load_config()), "777")   # otra configuración: lo de antes no vale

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
                    b'chat","parameters":{"migrate_to_chat_id":-100999}}'))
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
    def test_only_what_looks_secret_is_covered_and_the_original_is_named(self):
        """S1: pasado el tope, un repaso barato tapa el valor tras un nombre de secreto y las tiras largas de alta
        entropía, y conserva lo demás, con la longitud y el sha256 del original."""
        import hashlib
        from arx import redact
        text = "orden: curl -u ana:x https://h/ password=secreto123 aKz9Pq2LmN8xRt4VbW7yC1dE5fG3hJ6k fin de la línea"
        with mock.patch.object(redact, "SCRUB_BUDGET_S", -1.0):
            out = redact.scrub(text)
        self.assertNotIn("secreto123", out)
        self.assertNotIn("aKz9Pq2LmN8xRt4VbW7yC1dE5fG3hJ6k", out)
        self.assertIn("fin de la línea", out)
        self.assertIn("orden: curl", out)
        self.assertIn(hashlib.sha256(text.encode()).hexdigest(), out)
        self.assertIn(str(len(text)), out)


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
        with mock.patch.object(webroots, "has_signature", lambda path, data, root=None: bool(data)):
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

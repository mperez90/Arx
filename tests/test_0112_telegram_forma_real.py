"""0.1.2 · El chat de Telegram con los mensajes tal como los manda la Bot API.

· Un chat privado (Update → Message con «from» y «chat.type» private) recibe su respuesta, con cuentas y sin ellas.
· En un supergrupo y en un grupo básico, manda la persona autorizada; a otra se le dice cómo autorizarla.
· Un mensaje sin «chat.type» ni «from» no es una orden de nadie.
· El Telegram falso del lab (lab/systemd/fake-telegram.py) da esa misma forma, por HTTP, al bucle real del chat.
Corre con:  python3 scripts/run_tests.py -k telegram_forma_real
"""
import os

os.environ["ARX_LANG"] = "es"

import importlib.util  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
import urllib.request  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, setUpModule, tearDownModule  # noqa: E402,F401

ROOT = pathlib.Path(__file__).resolve().parent.parent

# getUpdates, tal cual: un chat privado, un supergrupo y un grupo básico (Bot API: Update, Message, User, Chat)
PRIVATE = """{"ok":true,"result":[{"update_id":915700001,"message":{"message_id":311,
"from":{"id":4242,"is_bot":false,"first_name":"Ana","last_name":"Ruiz","username":"ana_ops","language_code":"es"},
"chat":{"id":4242,"first_name":"Ana","last_name":"Ruiz","username":"ana_ops","type":"private"},
"date":1800000000,"text":"/status","entities":[{"offset":0,"length":7,"type":"bot_command"}]}}]}"""
SUPERGROUP = """{"ok":true,"result":[{"update_id":915700002,"message":{"message_id":12,
"from":{"id":FROM,"is_bot":false,"first_name":"Persona","username":"persona","language_code":"es"},
"chat":{"id":-1001987654321,"title":"Ops","type":"supergroup"},
"date":1800000000,"text":"/status@arx_lab_bot","entities":[{"offset":0,"length":19,"type":"bot_command"}]}}]}"""
GROUP = """{"ok":true,"result":[{"update_id":915700003,"message":{"message_id":13,
"from":{"id":FROM,"is_bot":false,"first_name":"Persona","language_code":"es"},
"chat":{"id":-987654321,"title":"Ops","type":"group","all_members_are_administrators":true},
"date":1800000000,"text":"/status","entities":[{"offset":0,"length":7,"type":"bot_command"}]}}]}"""
BUTTON = """{"ok":true,"result":[{"update_id":915700005,"callback_query":{"id":"4382bfdwdsb323b2d9",
"from":{"id":4242,"is_bot":false,"first_name":"Ana","username":"ana_ops","language_code":"es"},
"message":{"message_id":312,"from":{"id":777000111,"is_bot":true,"first_name":"Arx","username":"arx_lab_bot"},
"chat":{"id":4242,"first_name":"Ana","username":"ana_ops","type":"private"},"date":1800000000,"text":"Arx"},
"chat_instance":"-7310044218733","data":"a:tok"}}]}"""
NO_TYPE_NO_FROM = """{"ok":true,"result":[{"update_id":915700004,"message":{"chat":{"id":4242},"text":"/status"}}]}"""


class _Chat(unittest.TestCase):
    BOSS, OTHER = 4242, 9090

    def setUp(self):
        _isolate(self)
        from arx import config, totp
        from arx.modules import response, telegram
        self.c, self.t = config, telegram
        config.save_secrets({"telegram_bot_token": "T", "telegram_totp": totp.new_secret()})
        self.sent, self.pending = [], []
        p = mock.patch.object(response, "_is_linux_root", lambda: False)
        p.start()
        self.addCleanup(p.stop)

    def chat(self, chat_id):
        self.c.save_config({"notify": {"telegram_chat_id": str(chat_id), "telegram_interactive": True}})

    def _post(self, url, payload, timeout=15):
        if url.endswith("/getUpdates"):
            out, self.pending = self.pending, []
            return {"ok": True, "result": out}
        self.sent.append(payload)
        return {"ok": True}

    def comes(self, raw, frm=None):
        self.pending += json.loads(raw.replace("FROM", str(frm)))["result"]

    def poll(self):
        return self.t.poll_once(self.c.load_config(), self._post, 1_800_000_000.0)

    def answers(self):
        return [p for p in self.sent if "text" in p]


class APrivateChatAsTelegramSendsIt(_Chat):
    def test_without_accounts_it_gets_its_answer(self):
        self.chat(self.BOSS)
        self.comes(PRIVATE)
        self.assertEqual(self.poll(), 1)
        self.assertEqual([a["chat_id"] for a in self.answers()], [self.BOSS])
        self.assertIn("Arx", self.answers()[0]["text"])

    def test_with_accounts_it_speaks_as_the_chat_and_gets_its_answer(self):
        from arx import accounts
        self.chat(self.BOSS)
        asked = []
        with mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "channel_account", lambda ch: None), \
                mock.patch.object(accounts, "channel_check",
                                  lambda ch, perm, code=None, now=None: asked.append(ch) or (None, "dueno")):
            self.comes(PRIVATE)
            self.assertEqual(self.poll(), 1)
        self.assertEqual(asked, ["telegram"])
        self.assertIn("Arx", self.answers()[0]["text"])

    def test_with_its_own_account_linked_it_speaks_as_that_account(self):
        from arx import accounts
        self.chat(self.BOSS)
        asked = []
        with mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "channel_account",
                                  lambda ch: "ana-ops" if ch == f"telegram:{self.BOSS}" else None), \
                mock.patch.object(accounts, "channel_check",
                                  lambda ch, perm, code=None, now=None: asked.append(ch) or (None, "ana-ops")):
            self.comes(PRIVATE)
            self.poll()
        self.assertEqual(asked, [f"telegram:{self.BOSS}"])

    def test_a_button_pressed_in_it_is_done(self):
        from arx.modules import actions
        self.chat(self.BOSS)
        done = []
        with mock.patch.object(actions, "peek", lambda token, now=None: {"action": "block", "ref": "x"}), \
                mock.patch.object(actions, "needs_code", lambda e: False), \
                mock.patch.object(actions, "perm_for", lambda e: "operate"), \
                mock.patch.object(actions, "execute", lambda *a, **k: done.append(a) or (True, "hecho")):
            self.comes(BUTTON)
            self.assertEqual(self.poll(), 1)
        self.assertEqual(done, [("tok",)])
        self.assertEqual(self.answers()[-1], {"chat_id": self.BOSS, "text": "hecho", "disable_web_page_preview": True})

    def test_a_message_without_its_type_or_its_sender_is_no_order(self):
        """Sin «chat.type» se toma por grupo, y sin «from» no hay persona: no se contesta."""
        self.chat(self.BOSS)
        self.comes(NO_TYPE_NO_FROM)
        self.assertEqual(self.poll(), 0)
        self.assertEqual(self.answers(), [])


class AGroupAsTelegramSendsIt(_Chat):
    def check(self, raw, chat_id):
        from arx import accounts
        self.chat(chat_id)
        with mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "channel_account",
                                  lambda ch: "ana-ops" if ch == f"telegram:{self.BOSS}" else None), \
                mock.patch.object(accounts, "channel_check",
                                  lambda ch, perm, code=None, now=None: (None, "ana-ops")):
            self.comes(raw, self.OTHER)
            self.poll()
            self.comes(raw, self.BOSS)
            self.poll()
        texts = [a["text"] for a in self.answers()]
        self.assertEqual(len(texts), 2, texts)
        self.assertIn("aún no puede dar órdenes", texts[0])
        self.assertIn("Arx", texts[1])
        self.assertEqual({a["chat_id"] for a in self.answers()}, {chat_id})

    def test_a_supergroup(self):
        self.check(SUPERGROUP, -1001987654321)

    def test_a_basic_group(self):
        self.check(GROUP, -987654321)


def _fake_telegram():
    spec = importlib.util.spec_from_file_location("fake_telegram_lab", ROOT / "lab" / "systemd" / "fake-telegram.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TheLabsFakeTelegram(unittest.TestCase):
    """Lo que el lab mete por /inject llega al bucle real del chat, por HTTP, con la forma de la Bot API."""

    def setUp(self):
        _isolate(self)
        from http.server import ThreadingHTTPServer

        from arx import config, totp
        from arx.modules import response, telegram
        self.c, self.t = config, telegram
        self.fake = _fake_telegram()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.fake.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        config.save_secrets({"telegram_bot_token": "T", "telegram_totp": totp.new_secret()})
        p = mock.patch.object(response, "_is_linux_root", lambda: False)
        p.start()
        self.addCleanup(p.stop)

    def http(self, path, body=None):
        req = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(),
                                     method="GET" if body is None else "POST")
        with urllib.request.urlopen(req, timeout=10) as r:   # noqa: S310 - el servidor de esta prueba
            return json.loads(r.read().decode())

    def run_chat(self, chat_id, *injected):
        self.c.save_config({"notify": {"telegram_chat_id": str(chat_id), "telegram_interactive": True,
                                       "telegram_api": self.base}})
        for body in injected:
            self.http("/inject", body)
        for _ in injected:
            self.t.poll_once(self.c.load_config(), timeout=1)
        return self.http("/sent")

    def test_its_messages_have_the_shape_of_the_bot_api(self):
        priv = self.fake.message({"chat": 4242, "text": "/status"}, 5)
        self.assertEqual(priv["chat"]["type"], "private")
        self.assertEqual(priv["from"]["id"], 4242)
        self.assertIs(priv["from"]["is_bot"], False)
        self.assertEqual(priv["entities"], [{"offset": 0, "length": 7, "type": "bot_command"}])
        group = self.fake.message({"chat": -1001987654321, "text": "hola", "from": 7}, 6)
        self.assertEqual((group["chat"]["type"], group["chat"]["title"], group["from"]["id"]), ("supergroup",
                                                                                                "Lab ops", 7))
        self.assertNotIn("entities", group)
        self.assertEqual(self.fake.message({"chat": -987654321, "text": "/status", "from": 7}, 7)["chat"]["type"],
                         "group")
        with self.assertRaises(KeyError):
            self.fake.message({"chat": -987654321, "text": "/status"}, 8)          # en un grupo, quién escribe
        for m in (priv, group):
            self.assertEqual(set(m) - {"entities"}, {"message_id", "from", "chat", "date", "text"})

    def test_the_owner_in_a_private_chat_gets_the_answer_and_a_stranger_nothing(self):
        sent = self.run_chat(4242, {"chat": 666, "text": "/status"}, {"chat": 4242, "text": "/status"})
        self.assertEqual([s["chat_id"] for s in sent], [4242])
        self.assertIn("Arx", sent[0]["text"])

    def test_in_a_group_a_person_not_allowed_is_told_how(self):
        sent = self.run_chat(-987654321, {"chat": -987654321, "text": "/status", "from": 9090})
        self.assertEqual([s["chat_id"] for s in sent], [-987654321])
        self.assertIn("aún no puede dar órdenes", sent[0]["text"])


if __name__ == "__main__":
    unittest.main()

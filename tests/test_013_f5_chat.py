"""0.1.3 · F5: the accounts and the work windows in the chat (/users, /user, /explain, /window, «See its card», «See
the list» and «Accept all of the list»). A chat is not the server: never an address, a path or a key fingerprint."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx import redact  # noqa: E402
from arx.modules import actions, response, selfprotect, telegram, users, workwin  # noqa: E402


class ForChat(unittest.TestCase):
    def test_no_address_no_path_no_key(self):
        t = redact.for_chat("entró desde 203.0.113.9 y 2001:db8::1 a /home/bob/.ssh/authorized_keys y ~/.bashrc "
                            "con SHA256:abcdEFGH12345678 en 198.51.100.0/24, por 192.0.2.7:2222 y al final 192.0.2.8.")
        for never in ("203.0.113.9", "2001:db8", "/home/bob", ".bashrc", "abcdEFGH", "198.51.100", "192.0.2"):
            self.assertNotIn(never, t)
        self.assertIn("‹dirección›", t)
        self.assertIn("‹ruta›", t)
        self.assertIn("‹llave›", t)

    def test_what_is_not_an_address_stays(self):
        for keep in ("de 10:30 a 10:52:07 UTC", "nivel Alto · miembro de sudo", "tcp 4444 all", "a/b",
                     "con  /contener bob <código>", "/revertir aprobar ab12cd"):
            self.assertEqual(redact.for_chat(keep), keep)


ACC = [{"name": "bob", "level": 3, "level_name": "Alto", "phrase": "Puede hacerse root.", "because": "está en sudo",
        "signals": [{"text": "entró desde 203.0.113.9, un origen nuevo"}],
        "paths": [{"level": 3, "text": "grupo sudo"}, {"level": 2, "text": "llave en /home/bob/.ssh/authorized_keys"}]},
       {"name": "ana", "level": 1, "level_name": "Bajo", "phrase": "Entra y no puede más.", "because": "tiene shell",
        "signals": [], "paths": []},
       {"name": "daemon", "level": 0, "level_name": "Ninguno", "phrase": "No entra.", "because": "sin shell",
        "signals": [], "paths": []}]
CTX = {"accounts": [{"name": a["name"]} for a in ACC], "notes": []}


class TheAccounts(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(users, "inventory", lambda ctx, note=True: [dict(a) for a in ACC]),
                  mock.patch.object(users, "recorded_line", lambda name, index=None:
                                    "Registradas: 4 acción(es) · arx users actions bob" if name == "bob" else None)):
            p.start()
            self.addCleanup(p.stop)

    def test_users(self):
        t = users.chat_users(CTX)
        self.assertIn("3 cuentas", t)
        self.assertIn("· bob · Alto — Puede hacerse root · ⚠ 1 señal(es)", t)
        self.assertIn("· ana · Bajo", t)
        self.assertNotIn("daemon", t)
        self.assertIn("1 cuenta(s) no pueden entrar ni actuar", t)

    def test_one_account_never_says_an_address_or_a_path(self):
        t = users.chat_user("bob", CTX)
        self.assertIn("▸ bob · Alto", t)
        self.assertIn("un origen nuevo", t)
        self.assertIn("Registradas: 4 acción(es)", t)
        self.assertIn("/contener bob", t)
        for never in ("203.0.113.9", "/home/bob", "arx users actions"):
            self.assertNotIn(never, t)
        self.assertIn("No hay ninguna cuenta nadie", users.chat_user("nadie", CTX))

    def test_explain_in_plain_words(self):
        ex = {"summary": "bob tiene nivel 3; entró desde 203.0.113.9", "does_not_fit": ["entró desde 203.0.113.9"],
              "recommendation": "quita las llaves de /home/bob/.ssh/authorized_keys que no sean tuyas"}
        with mock.patch.object(users, "explain_template", return_value=ex):
            t = users.chat_explain("bob", CTX)
        self.assertNotIn("/home/bob", t)
        self.assertIn("Recomendación:", t)
        self.assertIn("Lo que no encaja:", t)
        self.assertNotIn("203.0.113.9", t)
        self.assertIn("sudo arx users explain bob", t)


class TheCommands(unittest.TestCase):
    def _say(self, text):
        with mock.patch.object(telegram, "_may", return_value=None):
            return telegram.handle_text(text, {}, 1_800_000_000.0)

    def test_spanish_and_english_commands(self):
        with mock.patch.object(users, "chat_users", return_value="LISTA"), \
                mock.patch.object(users, "chat_user", side_effect=lambda n: "FICHA " + n), \
                mock.patch.object(users, "chat_explain", side_effect=lambda n: "EXPLICA " + n), \
                mock.patch.object(workwin, "chat_windows", return_value="VENTANAS"):
            self.assertEqual(self._say("/usuarios"), "LISTA")
            self.assertEqual(self._say("/users"), "LISTA")
            self.assertEqual(self._say("/usuario bob"), "FICHA bob")
            self.assertEqual(self._say("/explicar bob"), "EXPLICA bob")
            self.assertEqual(self._say("/ventana"), "VENTANAS")
            self.assertIn("Uso:", self._say("/usuario"))
        self.assertIn("/usuarios", telegram.tr(telegram.HELP))

    def test_closing_a_window_from_the_chat_needs_the_window_permission(self):
        with mock.patch.object(selfprotect, "ask_gate", return_value={"ok": True}) as g:
            with mock.patch.object(telegram, "_may", side_effect=lambda perm: None):
                ok = telegram.handle_text("/ventana cerrar ab12cd34", {}, 1_800_000_000.0)
            with mock.patch.object(telegram, "_may", side_effect=lambda perm: "No." if perm != "read" else None):
                no = telegram.handle_text("/ventana cerrar ab12cd34", {}, 1_800_000_000.0)
        self.assertIn("ab12cd34 cerrada", ok)
        self.assertEqual(no, "No.")
        self.assertEqual(g.call_count, 1)
        self.assertEqual(g.call_args[0][0]["op"], "work_close")


class TheButtons(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)

    def _offers(self, kind, sev="high", **target):
        return [o["action"] for o in actions.offers({"kind": kind, "sev": sev, "detail": "x", "target": target},
                                                    {"fp": "f1"})]

    def test_an_account_alert_carries_its_card(self):
        self.assertIn("user_card", self._offers("account_level_changed", user="bob", level=3, previous=1))
        self.assertIn("user_card", self._offers("account_new", sev="med", user="bob"))
        self.assertNotIn("user_card", self._offers("port_scan", user="bob"))
        e = {"action": "user_card", "ref": "bob"}
        self.assertFalse(actions.needs_code(e))
        self.assertEqual(actions.perm_for(e), "read")

    def _fill(self):
        items = {"fpC": {"cls": "C", "kind": "listen_ports", "sev": "high", "detail": "puerto 631 en /etc/cups"},
                 "fpB": {"cls": "B", "kind": "suid_new", "sev": "high", "detail": "suid /usr/local/bin/x"}}
        workwin._update(lambda d: d.update({"ab12cd34": {"account": "ana", "until": 1e12, "items": items}}))

    def test_the_summary_carries_the_list_and_accepting_it_is_a_request(self):
        self._fill()
        offers = self._offers("work_window_closed", sev="med", window="ab12cd34", user="ana")
        self.assertIn("window_list", offers)
        self.assertNotIn("window_accept", offers)                              # it comes under the list, once seen
        under = [o["action"] for o in actions.after({"action": "window_list", "ref": "ab12cd34"})]
        self.assertEqual(under, ["window_accept"])
        self.assertEqual(actions.perm_for({"action": "window_list"}), "read")
        self.assertIn("window_accept", actions.LOOSEN)                        # confirmed from somewhere else
        workwin._update(lambda d: d["ab12cd34"]["items"].pop("fpC"))           # only what is dangerous: one by one
        offers = self._offers("work_window_closed", sev="med", window="ab12cd34", user="ana")
        self.assertIn("window_list", offers)
        self.assertEqual(actions.after({"action": "window_list", "ref": "ab12cd34"}), [])
        self._fill()
        self.assertTrue(actions.needs_code({"action": "window_accept"}))
        t = workwin.chat_review("ab12cd34")
        self.assertIn("1. [propuesto] listen_ports", t)
        self.assertIn("2. [peligroso: solo uno a uno] suid_new", t)
        self.assertNotIn("/etc/cups", t)

    def test_accepting_all_takes_only_the_proposed_of_that_exact_list(self):
        self._fill()
        _items, witness = workwin.review_list("ab12cd34")
        with mock.patch.object(response, "accept", return_value="ok") as acc:
            self.assertFalse(workwin.accept_all("ab12cd34", "000000000000", "telegram:sec")[0])
            acc.assert_not_called()
            ok, msg = workwin.accept_all("ab12cd34", witness, "telegram:sec")
        self.assertTrue(ok)
        self.assertEqual([c.args[0] for c in acc.call_args_list], ["fpC"])
        self.assertIn("Aceptado 1 de 1", msg)

    def test_the_buttons_do_what_they_say(self):
        for action, ref, fn, args in (("user_card", "bob", (users, "chat_user"), ("bob",)),
                                      ("window_list", "ab12cd34", (workwin, "chat_review"), ("ab12cd34",))):
            with mock.patch.object(actions, "peek", return_value={"action": action, "ref": ref}), \
                    mock.patch.object(actions, "_take", return_value={"action": action, "ref": ref}), \
                    mock.patch("arx.modules.response.record"), \
                    mock.patch.object(fn[0], fn[1], return_value="TEXTO") as f:
                self.assertEqual(actions.execute("tok", "telegram:sec"), (True, "TEXTO"))
            self.assertEqual(f.call_args[0], args)
        e = {"action": "window_accept", "ref": "ab12cd34:abc123"}
        with mock.patch.object(actions, "peek", return_value=dict(e)), \
                mock.patch.object(actions, "_take", return_value=dict(e)), \
                mock.patch("arx.modules.response.record"), \
                mock.patch.object(workwin, "accept_all", return_value=(True, "HECHO")) as f:
            self.assertFalse(actions.execute("tok", "telegram:sec")[0])         # it needs the code
            self.assertEqual(actions.execute("tok", "telegram:sec", code_ok=True), (True, "HECHO"))
        self.assertEqual(f.call_args[0], ("ab12cd34", "abc123", "telegram:sec"))


class TheOperatorInTheChat(unittest.TestCase):
    WS = [{"id": "ab12cd34", "account": "ana", "until": 1_800_000_600, "reason": "impresora de /etc/cups",
           "closed_by": None}, {"id": "ffff0000", "account": "luis", "until": 1_800_000_600, "reason": "x"}]

    def _say(self, text, perm_no=None):
        from arx import accounts
        with mock.patch.object(telegram, "_may", side_effect=lambda p: "No." if p == perm_no else None), \
                mock.patch.object(accounts, "channel_account", return_value="ana"), \
                mock.patch.object(selfprotect, "ask_gate", side_effect=lambda req, **kw: {"windows": self.WS}
                                  if req["op"] == "work_list" else {"ok": True}) as g:
            return telegram.handle_text(text, {}, 1_800_000_000.0), g

    def test_ones_own_windows_and_how_to_open_one(self):
        out, _g = self._say("/operador")
        self.assertIn("ab12cd34 · abierta hasta", out)
        self.assertNotIn("ffff0000", out)
        self.assertNotIn("/etc/cups", out)
        self.assertIn("sudo arx window open", out)

    def test_closing_only_ones_own(self):
        out, g = self._say("/operador cerrar ab12cd34")
        self.assertIn("ab12cd34 cerrada", out)
        self.assertEqual(g.call_args_list[-1][0][0]["op"], "work_close")
        out, g = self._say("/operador cerrar ffff0000")
        self.assertIn("no es tuya", out)
        self.assertNotIn("work_close", [c[0][0]["op"] for c in g.call_args_list])
        self.assertEqual(self._say("/operador cerrar ab12cd34", perm_no="window")[0], "No.")


class TheReportAfterInstalling(unittest.TestCase):
    def test_its_sentence_goes_to_the_channels_without_paths(self):
        from arx import notify
        from arx.modules import report
        rep = {"summary": {"sentence": "2 cosas que mirar: /home/bob/.ssh/authorized_keys y 203.0.113.9."}}
        with mock.patch.object(notify, "channels", return_value=["telegram"]), \
                mock.patch.object(notify, "send") as send:
            report.tell_channels(rep)
            report.tell_channels({"summary": {}})
        self.assertEqual(send.call_count, 1)
        text = send.call_args[0][0]
        self.assertIn("Arx revisó este servidor al instalarse", text)
        self.assertNotIn("/home/bob", text)
        self.assertNotIn("203.0.113.9", text)
        with mock.patch.object(notify, "channels", return_value=[]), mock.patch.object(notify, "send") as send:
            report.tell_channels(rep)
        send.assert_not_called()

    def test_installing_tells_them(self):
        from arx.modules import report
        rep = {"summary": {"sentence": "nada que mirar."}}
        with mock.patch.object(report, "_is_root", return_value=True), \
                mock.patch.object(report.sys, "platform", "linux"), \
                mock.patch.object(report, "_ai_configured", return_value=False), \
                mock.patch.object(report, "build", return_value=rep), mock.patch.object(report, "emit"), \
                mock.patch.object(report, "tell_channels") as tell, mock.patch("builtins.print"):
            report.after_setup()
        tell.assert_called_once_with(rep)


if __name__ == "__main__":
    unittest.main()

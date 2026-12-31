"""0.1.3 · F5: the accounts and the work windows on the console, and contain or close a window from it (containing
always asks for the code of whoever does it)."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.console import relay  # noqa: E402
from arx.modules import contain, selfprotect, users, workwin  # noqa: E402
from test_060_console import ScreenBase  # noqa: E402

ACC = [{"name": "bob", "level": 3, "level_name": "Alto", "phrase": "Puede hacerse root.", "because": "está en sudo",
        "signals": [{"text": "entró desde 203.0.113.9"}], "paths": []},
       {"name": "daemon", "level": 0, "level_name": "Ninguno", "phrase": "No entra.", "because": "sin shell",
        "signals": [], "paths": []}]


class WhatTheServerSends(unittest.TestCase):
    def setUp(self):
        relay._users_cache.clear()
        self.addCleanup(relay._users_cache.clear)

    def test_the_accounts_that_can_log_in_or_act_and_at_most_every_ten_minutes(self):
        with mock.patch.object(users, "context", return_value={}), \
                mock.patch.object(users, "inventory", return_value=[dict(a) for a in ACC]) as inv:
            got = relay._users()
            relay._users()
        self.assertEqual([u["name"] for u in got], ["bob"])
        self.assertEqual(got[0]["signals"], ["entró desde 203.0.113.9"])   # the server's own screen: the address
        self.assertEqual(inv.call_count, 1)

    def test_the_windows_with_what_each_one_proposes(self):
        ws = [{"id": "ab12cd34", "account": "ana", "since": 100.0, "until": 200.0, "reason": "impresora",
               "closed_by": None}]
        rec = {"ab12cd34": {"signals": ["new_origin"], "items": {"a": {"cls": "C"}, "b": {"cls": "C", "accepted": "x"},
                                                                  "c": {"cls": "B"}}}}
        with mock.patch.object(selfprotect, "ask_gate", return_value={"windows": ws}), \
                mock.patch.object(workwin, "load_state", return_value=rec):
            got = relay._windows()
        self.assertEqual(got[0]["proposed"], 1)
        self.assertEqual(got[0]["dangerous"], 1)
        self.assertEqual(got[0]["signals"], ["new_origin"])

    def test_the_references_of_the_new_actions(self):
        self.assertTrue(relay.valid_ref("contain", "bob"))
        self.assertFalse(relay.valid_ref("contain", "../etc"))
        self.assertTrue(relay.valid_ref("work_close", "ab12cd34"))
        self.assertFalse(relay.valid_ref("work_close", "ab12cd34\n"))


class TheActions(unittest.TestCase):
    def _one(self, action, ref, code=""):
        return relay._one("https://c.example", {"id": "0" * 16, "action": action, "ref": ref, "code": code}, True, {})

    def test_containing_asks_for_the_code_of_whoever_does_it(self):
        with mock.patch.object(relay, "_check_code", return_value=None) as chk, \
                mock.patch.object(relay, "_by", return_value="console:sec"), \
                mock.patch.object(relay, "_tell"), mock.patch.object(relay, "_refused",
                                                                      side_effect=lambda a, r, w: {"ok": False, "msg": w}), \
                mock.patch.object(contain, "chat", return_value=(True, "Cuenta bob contenida")) as ct:
            no = self._one("contain", "bob")
            self.assertFalse(no["ok"])
            ct.assert_not_called()
            ok = self._one("contain", "bob", "123456")
        self.assertTrue(ok["ok"])
        self.assertEqual(chk.call_args[0], ("123456", "decide"))
        self.assertEqual(ct.call_args[0][:3], ("bob", "console", "console:sec"))

    def test_closing_a_window_needs_no_code_and_decide_for_the_one_of_another(self):
        with mock.patch.object(relay, "_check_code", return_value=None) as chk, \
                mock.patch.object(relay, "_by", return_value="console:sec"), \
                mock.patch.object(selfprotect, "ask_gate", return_value={"ok": True}) as g:
            r = self._one("work_close", "ab12cd34")
        self.assertTrue(r["ok"])
        self.assertEqual(chk.call_args[0], (None, "decide"))
        self.assertEqual(g.call_args[0][0], {"op": "work_close", "id": "ab12cd34", "by": "console:sec"})

    def test_the_chat_plan_knows_who_asks_from_the_console(self):
        with mock.patch.object(contain, "chat_requester", return_value={"bound": True}) as who, \
                mock.patch.object(contain, "plan", return_value={"refusal": "x", "items": []}), \
                mock.patch.object(contain, "preview_text", return_value="PLAN"):
            contain.telegram("bob", None, "console:sec", {})
        self.assertEqual(who.call_args[0][0], "sec")


class WhatTheConsolePaints(ScreenBase):
    def test_the_accounts_and_the_windows_of_a_server(self):
        aid = self.pair()
        self.w.agents[aid]["console_state"] = {
            "actions": True,
            "users": [{"name": "bob", "level": 3, "level_name": "Alto", "phrase": "p", "because": "b",
                       "signals": ["s1"]}, {"name": "x", "level": 9}, "basura"],
            "windows": [{"id": "ab12cd34", "account": "ana", "until": 200, "since": 100, "reason": "r",
                         "proposed": 2, "dangerous": 99999, "attack": "x"}]}
        self.login()
        r, raw = self.req("GET", f"/api/host?id={aid}")
        h = json.loads(raw)
        self.assertEqual([u["name"] for u in h["users"]], ["bob", "x"])
        self.assertEqual(h["users"][1]["level"], 0)                      # a level that is not one is none
        self.assertEqual((h["windows"][0]["proposed"], h["windows"][0]["dangerous"], h["windows"][0]["attack"]),
                         (2, 0, 0))

    def test_what_is_in_custody_is_only_shown(self):
        aid = self.pair()
        self.w.agents[aid]["console_state"] = {"custody": {
            "closed": True, "roots": [{"path": "/srv/motor", "by": "ana", "since": 100}, "x"],
            "readers": [{"unit": "app.service", "path": "/srv/motor", "on": 1}],
            "rooms": [{"id": "ab", "account": "opi", "path": "/srv/motor", "since": 5, "kib": -4}],
            "requests": [{"id": "cd", "by": "opi", "what": "w" * 900, "signs": True, "left": 60}]}}
        self.login()
        held = json.loads(self.req("GET", f"/api/host?id={aid}")[1])["custody"]
        self.assertEqual(held["roots"], [{"path": "/srv/motor", "by": "ana", "since": 100}])
        self.assertEqual((held["readers"][0]["on"], held["rooms"][0]["kib"], held["requests"][0]["signs"],
                          len(held["requests"][0]["what"])), (True, 0, 0, 300))
        self.w.agents[aid]["console_state"] = {}
        self.assertIsNone(json.loads(self.req("GET", f"/api/host?id={aid}")[1])["custody"])

    def test_the_screen_has_the_two_views(self):
        _r, raw = self.req("GET", "/static/app.js")
        for name in (b"function usersView", b"function windowsView", b"function custodyView", b"\"contain\"", b"\"work_close\""):
            self.assertIn(name, raw)


if __name__ == "__main__":
    unittest.main()

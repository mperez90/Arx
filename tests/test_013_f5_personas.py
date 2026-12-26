"""0.1.3 · F5: the persons of the console. Each one signs in with a passkey of their own (an authenticator with user
verification: never a person without one); what they do goes with their name, and each server decides it with the Arx
account linked to «console:<name>», with that person's code, never another's."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts  # noqa: E402
from arx.console import relay  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_consola import IP, ORIGIN, RP, FakeAuthenticator, _Console  # noqa: E402


class TheChannel(unittest.TestCase):
    def test_a_person_of_the_console_is_a_channel(self):
        for ok in ("console:ana", "console:luis.p", "console:op-2"):
            self.assertTrue(accounts.is_channel(ok), ok)
            self.assertEqual(accounts.channel_of(ok), ok)
        for bad in ("console:A", "console:../x", "console:", "console:a", "consola:ana"):
            self.assertFalse(accounts.is_channel(bad), bad)
            self.assertEqual(accounts.channel_of(bad), accounts.UNKNOWN)

    def test_the_gate_takes_it_only_from_the_guardian_and_only_if_linked_to_that_account(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.accts = {"doc": {"channels": {"console:ana": "ana-ops"}}}
        k.lock = threading.Lock()
        with mock.patch.object(selfprotect, "is_service_now", return_value=True):
            self.assertEqual(k._channel({"channel": "console:ana", "account": "ana-ops"}, 1), "console:ana")
            self.assertEqual(k._channel({"channel": "console:ana", "account": "otra"}, 1), accounts.UNKNOWN)
            self.assertEqual(k._channel({"channel": "console:luis", "account": "ana-ops"}, 1), accounts.UNKNOWN)
        with mock.patch.object(selfprotect, "is_service_now", return_value=False):
            self.assertEqual(k._channel({"channel": "console:ana", "account": "ana-ops"}, 1), accounts.UNKNOWN)


class OnTheConsole(_Console):
    def enroll_person(self, person):
        key = FakeAuthenticator(tag=person, rp_id=RP, origin=ORIGIN)   # each person, a passkey of their own
        code = self.a.enroll_code(person=person)
        opts = self.a.enroll_begin(code, IP, RP)
        out = self.a.enroll_finish(code, {**key.create(opts["challenge"]), "label": "móvil"}, IP, "n", {ORIGIN}, RP)
        self.assertIsInstance(out, tuple, out)
        return key, out

    def test_each_passkey_and_each_session_with_its_person(self):
        key, (token, _csrf) = self.enroll_person("ana")
        self.assertEqual(self.a.session(token)["person"], "ana")
        self.assertEqual(self.a.persons(), ["ana"])
        self.clock.t += 1
        token2, _ = self.passkey_login(key)
        self.assertEqual(self.a.session(token2)["person"], "ana")
        other, _ = self.enroll()                                          # a passkey of the console, no person
        token3, _ = self.passkey_login(other)
        self.assertNotIn("person", self.a.session(token3))

    def test_a_person_that_is_not_one_never_reaches_a_session(self):
        key, _ = self.enroll_person("ana")
        c = self.a._conf()
        c["passkeys"][0]["person"] = "../x"                               # the file, changed by hand
        self.a._save_conf(c)
        self.clock.t += 1
        token, _ = self.passkey_login(key)
        self.assertNotIn("person", self.a.session(token))

    def test_a_name_that_is_not_one_is_refused(self):
        for bad in ("A", "../x", "a", "x" * 40):
            with self.assertRaises(ValueError):
                self.a.enroll_code(person=bad)

    def test_removing_a_person_takes_their_passkeys_and_their_sessions(self):
        _key, (token, _) = self.enroll_person("ana")
        self.enroll_person("luis")
        self.assertEqual(self.a.remove_person("ana"), 1)
        self.assertIsNone(self.a.session(token))
        self.assertEqual(self.a.persons(), ["luis"])
        self.assertEqual(self.a.remove_person("nadie"), 0)


class OnTheServer(unittest.TestCase):
    def test_the_action_is_decided_with_the_account_of_that_person(self):
        seen = []

        def check(chan, perm, code=None, now=None):
            seen.append((chan, perm, code))
            return None, "x"
        a = {"id": "1" * 16, "action": "work_close", "ref": "ab12cd34", "person": "ana"}
        with mock.patch.object(accounts, "exist", return_value=True), \
                mock.patch.object(accounts, "channel_check", side_effect=check), \
                mock.patch.object(accounts, "channel_account", side_effect=lambda c: {"console:ana": "ana-ops"}.get(c)), \
                mock.patch.object(relay, "allowed", return_value=True), \
                mock.patch.object(relay, "_remember"), mock.patch.object(relay, "_load", return_value={}), \
                mock.patch.object(selfprotect, "ask_gate", return_value={"ok": True}) as g:
            relay.handle("https://c.example", [{**a, "id": "2" * 16, "person": "../x"}])
            relay.handle("https://c.example", [a])
        self.assertEqual(seen[0][0], "console")                          # a name that is not one: the console
        self.assertEqual(seen[1][0], "console:ana")
        self.assertEqual(g.call_args_list[1][0][0]["by"], "console:ana-ops")
        self.assertEqual(relay._CHAN.get(), "console")                   # and nothing is left set after it


if __name__ == "__main__":
    unittest.main()

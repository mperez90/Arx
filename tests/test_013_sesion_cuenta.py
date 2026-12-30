"""Al abrirse una sesión, el guardián le dice al gate en el acto si esa cuenta administra, sin esperar al barrido."""
import os
import sys
import unittest
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import kcover, kguard, privwatch, selfprotect  # noqa: E402


class Watch:
    """Una vigilancia que da lo que se le pone y luego se cierra."""

    def __init__(self, *rounds):
        self.fd, self.rounds, self.checked = 5, list(rounds), 0

    def wait(self, _timeout):
        out = self.rounds.pop(0)
        if not self.rounds:
            self.fd = -1
        return out

    def changed(self):
        self.checked += 1
        return True

    def close(self):
        self.fd = -1


class ASessionOpens(unittest.TestCase):
    ADMIN = {1000: True, 7000: True, 7001: False, 7002: None}

    def setUp(self):
        self.sent, self.asked, self.reply = [], [], {"ok": True}
        self.cached = {1000: True}
        acc = kguard.Accounts("/nonexistent", judge=lambda uid: self.cached.get(uid))
        acc.slices = lambda: {1000: 11}
        state = {"admins": {0, 1000}, "nonadmins": set()}
        for p in (mock.patch.object(kcover, "_accounts", [acc]),
                  mock.patch.dict(kcover._state, state),
                  mock.patch.object(privwatch, "set_admins"),
                  mock.patch.object(kguard, "_account_is_admin", self.judge),
                  mock.patch.object(selfprotect, "ask_gate", self.gate)):
            p.start()
            self.addCleanup(p.stop)

    def judge(self, uid, sig=None, block=True, use_sudo=True):
        self.assertTrue(block and use_sudo)
        self.assertFalse(kcover._accounts_lock.locked(), "se pregunta fuera del cerrojo del barrido")
        self.asked.append(uid)
        self.cached[uid] = self.ADMIN[uid]
        return self.ADMIN[uid]

    def gate(self, req, timeout=0):
        self.sent.append(req)
        return self.reply

    def test_a_new_account_is_told_at_once_with_the_ones_already_known(self):
        self.assertTrue(kcover.session_opened({7001}))
        self.assertEqual(self.sent, [{"op": "accounts_told", "admins": [1000], "nonadmins": [7001]}])
        self.assertTrue(kcover.session_opened({7000}))
        self.assertEqual(self.sent[-1], {"op": "accounts_told", "admins": [1000, 7000], "nonadmins": [7001]})
        self.assertEqual(kcover._state["admins"], {0, 1000, 7000})

    def test_one_the_sweep_had_just_asked_about_does_not_wait_to_be_asked_again(self):
        kcover._decide_accounts({7001}, 1.0)
        self.assertEqual(kcover._state["nonadmins"], set())
        self.assertTrue(kcover.session_opened({7001}))
        self.assertEqual(self.sent[-1]["nonadmins"], [7001])

    def test_what_is_known_or_has_no_answer_is_not_told(self):
        for fresh in ({1000}, {0}, {7002}, set()):
            self.assertFalse(kcover.session_opened(fresh))
        self.assertEqual((self.sent, self.asked), ([], [7002]))

    def test_before_the_first_sweep_nothing_is_told(self):
        kcover._state["admins"] = None
        self.assertFalse(kcover.session_opened({7001}))
        self.assertEqual((self.sent, kcover._who_administers()), ([], {}))

    def test_without_an_answer_of_the_gate_the_sweep_still_tells_it_all(self):
        self.reply = None
        self.assertFalse(kcover.session_opened({7001}))
        self.assertEqual(kcover._who_administers(), {"admins": [1000], "nonadmins": [7001]})

    def test_the_loop_follows_every_session_and_renews_the_watch(self):
        watch = Watch(set(), {7001}, {7001}, {7000})
        with mock.patch.object(kguard, "SliceWatch", lambda: watch):
            kcover._sessions_loop()
        self.assertEqual([m["admins"] for m in self.sent], [[1000], [1000, 7000]])
        self.assertEqual((watch.checked, watch.fd), (4, -1))

    def test_after_an_error_it_watches_again(self):
        class Enough(BaseException):
            pass
        loops = mock.Mock(side_effect=[OSError("x"), None, Enough()])
        with mock.patch.object(kcover, "_sessions_loop", loops), mock.patch.object(kcover.time, "sleep") as sleep, \
                mock.patch.object(kcover.vitals, "swallowed") as told:
            self.assertRaises(Enough, kcover._sessions_forever)
        self.assertEqual((loops.call_count, sleep.call_count, told.call_count), (3, 2, 1))


class TheGateTakesIt(unittest.TestCase):
    def keeper(self):
        k = object.__new__(selfprotect.Keeper)
        k.accounts = kguard.Accounts("/nonexistent", judge=lambda uid: None, local_only=True)
        k.set_kernel_state, k.accts = mock.Mock(), {}
        return k

    def test_only_the_accounts_change(self):
        k, req = self.keeper(), {"op": "accounts_told", "admins": [7000], "nonadmins": [7001]}
        with mock.patch.object(selfprotect, "is_service", lambda pid: pid == 5):
            self.assertEqual(k._dispatch("accounts_told", req, 5), {"ok": True})
        k.set_kernel_state.assert_not_called()
        self.assertTrue(k.accounts.pending())
        self.assertEqual(k.accounts.refresh()[:2], ({7000: 1}, {7001}))

    def test_only_from_the_guardian(self):
        k, req = self.keeper(), {"op": "accounts_told", "admins": [7000], "nonadmins": []}
        with mock.patch.object(selfprotect, "is_service", lambda pid: False):
            with self.assertRaises(AttributeError):   # va a la respuesta de quien solo pregunta el estado, que este no tiene
                k._dispatch("accounts_told", req, 6)
        self.assertFalse(k.accounts.pending())


if __name__ == "__main__":
    unittest.main()

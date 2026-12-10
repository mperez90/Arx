"""rc10 · B94: el operador IA no gasta en lo que la capa determinista ya resolvió del todo (una fuerza bruta, un
escaneo o una IP de mala reputación con su bloqueo puesto).  Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.ai import operator  # noqa: E402

BLOCKED = {"tier": 1, "revert": {"tool": "nft_ip", "ip": "203.0.113.9"}}


class Settled(unittest.TestCase):
    def test_a_blocked_brute_force_is_settled(self):
        inc = {"lead": ({"kind": "auth_bruteforce", "sev": "high"}, BLOCKED),
               "members": [({"kind": "auth_bruteforce", "sev": "high"}, BLOCKED),
                           ({"kind": "port_scan", "sev": "high"}, BLOCKED)]}
        self.assertTrue(operator.settled(inc))
        self.assertIsNone(operator.judge(inc, None, {}, eng_factory=lambda r: self.fail("no model for this")))

    def test_not_settled_without_the_block_or_with_something_else(self):
        self.assertFalse(operator.settled({"members": [({"kind": "auth_bruteforce"}, {"tier": 2})]}))
        self.assertFalse(operator.settled({"members": [({"kind": "auth_bruteforce"}, BLOCKED),
                                                       ({"kind": "login_users"}, {"tier": 0})]}))
        self.assertFalse(operator.settled({"members": [({"kind": "credential_guessed"}, BLOCKED)]}))
        self.assertFalse(operator.settled({"members": []}))



class AdminStory(unittest.TestCase):
    def test_admin_config_changes_are_not_a_high_attack_story(self):
        from unittest import mock
        from arx.modules import intrusion, response
        got = []
        sigs = [{"cls": intrusion.PRIVESC, "sev": 4, "kind": "integrity", "detail": "sudoers.d/80-super"},
                {"cls": intrusion.PERSIST, "sev": 4, "kind": "integrity", "detail": "htv-egress.service"}]
        with mock.patch.object(response, "record", side_effect=got.append), \
                mock.patch.object(intrusion, "story_lines", return_value=["x"]), \
                mock.patch.object(intrusion, "graph", return_value={}):
            intrusion._record_story("administrador", {"signals": sigs}, "admin")
            intrusion._record_story("ana", {"signals": sigs}, "user")
        self.assertEqual([(g["target"]["user"], g["sev"]) for g in got], [("administrador", "med"), ("ana", "high")])


if __name__ == "__main__":
    unittest.main()

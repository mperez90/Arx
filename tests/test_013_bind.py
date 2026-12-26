"""0.1.3 · which accounts of the server are a person's: learnt when the Arx account is created or enrolled, and from
`arx account bind`; doctor says when an account that acts through Telegram has none."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import argparse  # noqa: E402
import io  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts, accounts_cli, config  # noqa: E402
from arx.modules import contain, doctor, response, selfprotect  # noqa: E402


class LearntHere(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(response, "_is_linux_root", return_value=True),
                  mock.patch.object(accounts_cli, "_finish_enrollment", return_value=0),
                  mock.patch.object(accounts_cli, "_new_key", return_value="k"),
                  mock.patch.object(accounts_cli, "_ask", return_value="123456")):
            p.start()
            self.addCleanup(p.stop)

    def _run(self, **kw):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = accounts_cli.run(argparse.Namespace(**kw))
        return rc, out.getvalue()

    def test_enrolling_binds_the_session(self):
        with mock.patch.object(accounts, "enroll", return_value=(True, "", "s", ["w"] * 12)), \
                mock.patch.object(accounts_cli, "_bind_here") as b:
            self.assertEqual(self._run(account_cmd="enroll", name="ana")[0], 0)
        b.assert_called_once_with("ana")

    def test_creating_the_superadmin_binds_the_session(self):
        with mock.patch.object(accounts, "load", return_value={"accounts": {}}), \
                mock.patch.object(accounts, "lost", return_value=False), \
                mock.patch.object(accounts, "governed_traces", return_value=None, create=True), \
                mock.patch.object(config, "load_config", return_value={}), \
                mock.patch.object(accounts, "init_superadmin", return_value=(True, "", "s", ["w"] * 12)), \
                mock.patch.object(accounts, "require_key", return_value=False), \
                mock.patch.object(accounts, "gate_rules", return_value=False), \
                mock.patch.object(selfprotect, "adopt_accounts", return_value=None), \
                mock.patch.object(accounts_cli, "_bind_here") as b:
            self.assertEqual(self._run(account_cmd="init", name="mauricio", display=None)[0], 0)
        b.assert_called_once_with("mauricio")

    def test_bind_from_another_session(self):
        with mock.patch.object(accounts_cli, "_actor", return_value="mauricio"), \
                mock.patch.object(contain, "requester", return_value={"loginuid": 1000, "user": "mperez"}), \
                mock.patch.object(contain, "bind") as b:
            rc, out = self._run(account_cmd="bind")
        self.assertEqual(rc, 0)
        b.assert_called_once_with("mauricio")
        self.assertIn("mperez (uid 1000) es la cuenta de mauricio", out)

    def test_without_a_login_session_nothing_is_bound(self):
        with mock.patch.object(accounts_cli, "_actor", return_value="mauricio"), \
                mock.patch.object(contain, "requester", return_value={"loginuid": None}), \
                mock.patch.object(contain, "bind") as b:
            rc, out = self._run(account_cmd="bind")
        self.assertEqual(rc, 1)
        b.assert_not_called()
        self.assertIn("no es una sesión de login", out)


class DoctorSays(unittest.TestCase):
    D = {"accounts": {"mauricio": {"role": "superadmin", "status": "active"},
                      "lectura": {"role": "subadmin", "status": "active", "perms": ["read"]},
                      "ana": {"role": "operator", "status": "active"}},
         "channels": {"telegram:1": "mauricio", "telegram:2": "lectura", "telegram:3": "ana", "console": "mauricio"}}

    def test_an_account_that_may_contain_from_the_chat_and_has_none(self):
        with mock.patch.object(accounts, "load", return_value=self.D), \
                mock.patch.object(contain, "bindings", return_value={}):
            self.assertEqual(doctor._chat_accounts_unbound(), ["mauricio"])
        with mock.patch.object(accounts, "load", return_value=self.D), \
                mock.patch.object(contain, "bindings", return_value={"mauricio": {"1000": {"user": "mperez"}}}):
            self.assertEqual(doctor._chat_accounts_unbound(), [])


if __name__ == "__main__":
    unittest.main()

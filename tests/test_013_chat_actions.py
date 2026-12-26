"""0.1.3 · what an account did, in the chat (/actions): by kind and with how sure Arx is, never paths, keys or
addresses; the detail stays on the server."""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx.modules import actionlog, telegram  # noqa: E402
from test_013_actions import T0, Isolated  # noqa: E402


class InTheChat(Isolated):
    def _fill(self):
        actionlog.append([self.act("file_write", path="/etc/sudoers.d/zz-secret", sha256_after="ab" * 32),
                          self.act("ssh_key_add", path="/root/.ssh/authorized_keys", fingerprint="SHA256:XyZsecret"),
                          self.act("package_install", package="nmap", version="7.94"),
                          self.act("sudo", t=T0 + 5, command="id"),
                          self.act("file_write", t=T0 + 9, sure="weak", path="/etc/cron.d/zz")], now=T0 + 10)

    def test_kinds_and_counts_and_never_a_path_or_a_key(self):
        self._fill()
        text = actionlog.chat_text("alice")
        for kind in ("ficheros sensibles: 2 (1 fuerte(s), 1 débil(es))", "llaves SSH: 1", "paquetes: 1",
                     "órdenes como root: 1", "5 acción(es) · 4 fuerte(s) · 1 débil(es)", "/contener alice"):
            self.assertIn(kind, text)
        for secret in ("/etc/sudoers.d", "authorized_keys", "XyZsecret", "nmap", "cron.d", "abab"):
            self.assertNotIn(secret, text)

    def test_only_the_last_days(self):
        self._fill()
        with mock.patch.object(time, "time", return_value=T0 + 30 * 86400):
            self.assertIn("no ha registrado nada hecho por alice en los últimos 7 días",
                          actionlog.chat_text("alice"))
            self.assertIn("5 acción(es)", actionlog.chat_text("alice", days=31))

    def test_repeats_count(self):
        a = self.act("sudo", command="id")
        a["repeat"] = {"n": 3, "last": "x"}
        actionlog.append([a], now=T0 + 1)
        self.assertIn("órdenes como root: 4", actionlog.chat_text("alice"))

    def test_without_an_account_a_line_each(self):
        idx = {"alice": {"n": 5, "strong": 4, "weak": 1, "last": "2027-01-15T08:00:10"}}
        with mock.patch.object(actionlog, "load_state", return_value={"index": idx}):
            text = actionlog.chat_text(None)
        self.assertIn("alice: 5", text)
        self.assertIn("/acciones <cuenta>", text)

    def test_the_command_in_the_chat(self):
        self._fill()
        with mock.patch.object(telegram, "_may", return_value=None):
            self.assertIn("ficheros sensibles", telegram.handle_text("/acciones alice", {}, T0 + 20))
            self.assertIn("ficheros sensibles", telegram.handle_text("/actions alice", {}, T0 + 20))
        self.assertIn("/actions [account]", telegram.HELP)


if __name__ == "__main__":
    unittest.main()

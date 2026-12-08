"""v0.1.0 · W7 · fuerza bruta SSH en un servidor solo con llaves.

Hasta 0.0.9.2 solo contaba «Failed password»: con las contraseñas desactivadas (lo recomendado), una fuerza bruta
deja usuarios inválidos, cierres antes de autenticar y llaves rechazadas, y Arx no la veía. Cada credencial rechazada
cuenta; cada conexión que acaba sin entrar cuenta una vez aunque deje varias líneas.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import sensors  # noqa: E402

IP = "203.0.113.7"


class KeyOnly(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        self.lines = []
        for p in (mock.patch.object(sensors, "_journal_sshd_lines", lambda: self._take()),
                  mock.patch.object(sensors, "_tail_new", lambda path, key: ([], False)),
                  mock.patch.object(sensors, "_log_vanished", lambda path: None),
                  mock.patch.object(sensors, "AUTH_LOGS", [])):
            p.start()
            self.addCleanup(p.stop)

    def _take(self):
        out, self.lines = self.lines, []
        return out

    def run_(self, *lines):
        self.lines = list(lines)
        return [e for e in sensors.read_auth_log(now=1000.0) if e["kind"] == "auth_bruteforce"]

    def fails(self):
        return sensors.config.read_json(sensors._window_path("auth"), {}).get(IP, {}).get("fails", 0)

    def test_usernames_probed_without_passwords_count(self):
        lines = []
        for port in range(40000, 40006):
            lines += [f"Invalid user admin{port} from {IP} port {port}",
                      f"Connection closed by invalid user admin{port} {IP} port {port} [preauth]"]
        ev = self.run_(*lines)
        self.assertEqual([e["target"]["ip"] for e in ev], [IP])
        self.assertEqual(self.fails(), 6)

    def test_rejected_keys_for_a_real_user_count(self):
        ev = self.run_(*[f"Connection closed by authenticating user root {IP} port {p} [preauth]"
                         for p in range(50000, 50006)])
        self.assertEqual(len(ev), 1)

    def test_one_connection_with_several_lines_counts_once(self):
        self.run_(f"Invalid user oracle from {IP} port 41000",
                  f"Failed password for invalid user oracle from {IP} port 41000 ssh2",
                  f"Connection closed by invalid user oracle {IP} port 41000 [preauth]")
        self.assertEqual(self.fails(), 1)

    def test_every_password_tried_counts(self):
        self.run_(*[f"Failed password for root from {IP} port 42000 ssh2" for _ in range(3)],
                  f"error: maximum authentication attempts exceeded for root from {IP} port 42000 ssh2 [preauth]",
                  f"Disconnected from authenticating user root {IP} port 42000 [preauth]")
        self.assertEqual(self.fails(), 3)

    def test_failed_publickey_counts(self):
        self.run_(f"Failed publickey for root from {IP} port 43000 ssh2: ED25519 SHA256:abcDEF123+/=")
        self.assertEqual(self.fails(), 1)

    def test_a_forged_username_cannot_blame_another_ip(self):
        self.run_(*[f"Invalid user x from 192.0.2.50 port 1 from {IP} port {p}" for p in range(44000, 44006)])
        win = sensors.config.read_json(sensors._window_path("auth"), {})
        self.assertNotIn("192.0.2.50", win)
        self.assertEqual(win[IP]["fails"], 6)

    def test_a_scanner_that_never_tries_to_authenticate_does_not_count(self):
        self.run_(*[f"Connection closed by {IP} port {p} [preauth]" for p in range(45000, 45010)],
                  *[f"Received disconnect from {IP} port {p}:11: Bye Bye [preauth]" for p in range(45000, 45010)])
        self.assertEqual(self.fails(), 0)


if __name__ == "__main__":
    unittest.main()

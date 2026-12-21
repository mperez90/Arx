"""v0.1.0 · W7 · fuerza bruta SSH en un servidor solo con llaves.

Hasta 0.0.9.2 solo contaba «Failed password»: con las contraseñas desactivadas (lo recomendado), una fuerza bruta
deja usuarios inválidos, cierres antes de autenticar y llaves rechazadas, y Arx no la veía. Cada credencial rechazada
cuenta; cada conexión que acaba sin entrar cuenta una vez aunque deje varias líneas.
Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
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
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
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


def _entry(comm, exe, msg):
    import json
    return json.dumps({"_COMM": comm, "_EXE": exe, "MESSAGE": msg})


class SudoSu(unittest.TestCase):
    """W7: fallos de sudo y su, del journal y solo con el `_EXE` de verdad."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        sensors._local_auth.clear()
        self.addCleanup(sensors._local_auth.clear)
        for p in (mock.patch.object(sensors, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"]),
                  mock.patch.object(sensors, "_service_account", lambda u: u in ("www-data", "postgres"))):
            p.start()
            self.addCleanup(p.stop)

    def feed(self, *entries):
        lines = sensors._sshd_entries("\n".join(entries))
        self.assertEqual(lines, [], "sudo/su nunca son líneas de sshd")
        return sensors.local_auth_findings(now=1000.0)

    def test_a_service_account_trying_sudo_is_high_at_once(self):
        out = self.feed(_entry("sudo", "/usr/bin/sudo",
                               "www-data : user NOT in sudoers ; TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=list"))
        self.assertEqual([(f["kind"], f["sev"], f["target"]["user"]) for f in out],
                         [("local_auth_failure", "high", "www-data")])

    def test_a_person_s_typo_is_not_an_alert_but_three_are(self):
        typo = _entry("sudo", "/usr/bin/sudo",
                      "  bob : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls")
        self.assertEqual(self.feed(typo), [])
        more = _entry("sudo", "/usr/bin/sudo",
                      "  bob : 2 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls")
        out = self.feed(more)
        self.assertEqual([(f["sev"], f["target"]["to"]) for f in out], [("med", "root")])
        self.assertEqual(self.feed(more), [])  # una vez por ventana

    def test_su_failures(self):
        out = self.feed(*[_entry("su", "/usr/bin/su", "FAILED SU (to root) bob on pts/1") for _ in range(3)])
        self.assertEqual([f["detail"] for f in out], ["bob no consiguió hacerse root con su (3 contraseña(s) "
                                                     "errónea(s), 0 denegado(s))"])

    def test_an_imitated_sudo_is_ignored(self):
        fake = _entry("sudo", "/tmp/sudo", "www-data : user NOT in sudoers ; TTY=x ; PWD=/ ; USER=root ; COMMAND=x")
        self.assertEqual(self.feed(fake), [])

    def test_the_follower_also_asks_for_sudo_and_su(self):
        cmd = sensors._follow_cmd("s=1;i=0")
        self.assertIn("_COMM=sudo", cmd)
        self.assertIn("_COMM=su", cmd)
        self.assertEqual(cmd[-4:-3], ["--after-cursor=s=1;i=0"])

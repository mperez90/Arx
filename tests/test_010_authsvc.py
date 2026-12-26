"""v0.1.0 · W7 · fuerza bruta contra otros servicios: autenticación básica web, FTP y Samba.

Cada fuente es el log del servicio, leído de forma incremental. Una ráfaga desde una IP es `auth_bruteforce` (Tier 1
bloquea esa IP). Nunca una IP propia o interna: detrás de un proxy inverso todo llega desde él.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import authsvc, recon  # noqa: E402

IP = "185.220.101.5"


class _Logs(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # un registro que el grupo pueda escribir no se lee
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.logs = {s: os.path.join(self.tmp, f"{s}.log") for s in ("http", "ftp", "smb")}
        for p in self.logs.values():
            open(p, "w").close()
        p = mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1", "::1"})
        p.start()
        self.addCleanup(p.stop)
        self.scan()  # primera vez: arranca al final

    def scan(self):
        return authsvc.scan(now=1000.0, sources={s: (p,) for s, p in self.logs.items()})

    def add(self, service, *lines):
        with open(self.logs[service], "a") as f:
            f.write("".join(line + "\n" for line in lines))


class Web(_Logs):
    def line(self, ip=IP, status=401, user="admin"):
        return f'{ip} - {user} [08/Dec/2026:10:00:00 +0000] "GET /admin HTTP/1.1" {status} 590 "-" "curl/8"'

    def test_a_burst_of_401_from_one_ip(self):
        self.add("http", *[self.line() for _ in range(authsvc.THRESHOLD["http"])])
        out = self.scan()
        self.assertEqual([(f["kind"], f["target"]["ip"], f["target"]["service"]) for f in out],
                         [("auth_bruteforce", IP, "http")])
        self.assertIn("HTTP", out[0]["detail"])

    def test_challenges_without_credentials_are_not_failures(self):
        self.add("http", *[self.line(user="-") for _ in range(100)])
        self.assertEqual(self.scan(), [])

    def test_the_window_does_not_stretch_forever(self):
        for t in range(0, 3000, 300):  # 2 fallos cada 5 min durante 50 min: nunca 20 en 10 min
            self.add("http", self.line(), self.line())
            self.assertEqual(authsvc.scan(now=1000.0 + t, sources={"http": (self.logs["http"],)}), [], t)

    def test_other_statuses_and_few_401_are_silent(self):
        self.add("http", *[self.line(status=403) for _ in range(50)], *[self.line() for _ in range(5)])
        self.assertEqual(self.scan(), [])

    def test_a_reverse_proxy_or_internal_address_is_never_blamed(self):
        self.add("http", *[self.line(ip=ip) for ip in ("127.0.0.1", "10.0.0.7") for _ in range(30)])
        self.assertEqual(self.scan(), [])

    def test_once_per_window(self):
        self.add("http", *[self.line() for _ in range(25)])
        self.assertEqual(len(self.scan()), 1)
        self.add("http", *[self.line() for _ in range(25)])
        self.assertEqual(self.scan(), [])


class Ftp(_Logs):
    def test_fail_login_counts_and_the_last_client_is_the_real_one(self):
        forged = 'x] FAIL LOGIN: Client "45.1.1.1'
        self.add("ftp", *[f'Mon Dec  8 10:00:00 2026 [pid 42] [{forged}] FAIL LOGIN: Client "::ffff:{IP}"'
                          for _ in range(6)])
        out = self.scan()
        self.assertEqual([f["target"]["ip"] for f in out], [IP])


class Samba(_Logs):
    def entry(self, status="NT_STATUS_WRONG_PASSWORD", addr=f"ipv4:{IP}:51234", user="bob"):
        # campo rc3 (A1 de la revisión): cada mensaje, detrás de la cabecera que escribe Samba
        return ("[2026/12/08 10:00:00.000000,  2] ../../lib/audit_logging/audit_logging.c:97(audit_log_json)\n  "
                + json.dumps({"type": "Authentication", "Authentication": {
                    "status": status, "remoteAddress": addr, "clientAccount": user,
                    "workstation": 'X] remote host [ipv4:45.1.1.1:1]'}}))

    def test_json_audit_failures(self):
        self.add("smb", *[self.entry() for _ in range(8)])
        out = self.scan()
        self.assertEqual([(f["target"]["ip"], f["target"]["user"]) for f in out], [(IP, "bob")])

    def test_successes_and_text_lines_do_not_count(self):
        self.add("smb", *[self.entry(status="NT_STATUS_OK") for _ in range(20)],
                 *[f"Auth: [SMB2] user [W]\\[bob] status [NT_STATUS_WRONG_PASSWORD] remote host [ipv4:{IP}:1]"
                   for _ in range(20)])
        self.assertEqual(self.scan(), [])


class Cost(_Logs):
    def test_nothing_new_writes_nothing(self):
        written = []
        with mock.patch.object(authsvc.config, "write_json", lambda p, d, **k: written.append(p)):
            self.scan()
        self.assertEqual(written, [])


if __name__ == "__main__":
    unittest.main()

"""v0.1.0 · fase 5 · W7: accesos con éxito desde orígenes nuevos (web, FTP, Samba, PostgreSQL) y credenciales
adivinadas (un éxito justo después de una ráfaga de fallos desde esa IP).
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

from arx.modules import attack, authsvc, recon, response  # noqa: E402

IP, IP2, FAR = "185.220.101.5", "185.220.101.77", "203.0.113.9"


class _Logs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.logs = {s: os.path.join(self.tmp, f"{s}.log") for s in ("http", "ftp", "smb", "pg")}
        for p in self.logs.values():
            open(p, "w").close()
        p = mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1", "::1"})
        p.start()
        self.addCleanup(p.stop)
        self.scan(learning=True)

    def scan(self, learning=False, known=()):
        return authsvc.scan(now=1000.0, sources={s: (p,) for s, p in self.logs.items()}, learning=learning,
                            known=set(known))

    def add(self, service, *lines):
        with open(self.logs[service], "a") as f:
            f.write("".join(line + "\n" for line in lines))


def web(ip=IP, status=200, user="ana"):
    return f'{ip} - {user} [08/Dec/2026:10:00:00 +0000] "GET /panel HTTP/1.1" {status} 590 "-" "Mozilla/5.0"'


def ftp(ok=True, ip=IP, user="ana"):
    return f'Mon Dec  8 10:00:00 2026 [pid 4242] [{user}] {"OK" if ok else "FAIL"} LOGIN: Client "{ip}"'


def smb(status="NT_STATUS_OK", ip=IP, user="ana"):
    return "  " + json.dumps({"type": "Authentication", "Authentication": {
        "status": status, "remoteAddress": f"ipv4:{ip}:51234", "clientAccount": user}})


class Origins(_Logs):
    def test_learned_while_maturing_then_new_networks_alert(self):
        self.add("http", web())
        self.assertEqual(self.scan(learning=True), [])                # se aprende sin avisar
        self.add("http", web(ip=IP2))                                 # la misma /24: conocida
        self.assertEqual(self.scan(), [])
        self.add("http", web(ip=FAR))
        out = self.scan()
        self.assertEqual([(f["kind"], f["sev"], f["set"], f["item"]) for f in out],
                         [("service_login_new", "med", "service_logins", "http|ana@203.0.113.0/24")])
        self.add("http", web(ip=FAR))
        self.assertEqual(self.scan(), [])                             # una vez por red

    def test_what_the_baseline_accepted_is_known(self):
        self.add("smb", smb(ip=FAR))
        self.assertEqual(self.scan(known={"smb|ana@203.0.113.0/24"}), [])

    def test_each_account_and_service_on_its_own(self):
        self.add("http", web(ip=FAR))
        self.scan(learning=True)
        self.add("ftp", ftp(ip=FAR), ftp(ip=FAR, user="luis"))
        out = self.scan()
        self.assertEqual(sorted(f["item"] for f in out), ["ftp|ana@203.0.113.0/24", "ftp|luis@203.0.113.0/24"])

    def test_internal_and_credentialless_are_ignored(self):
        self.add("http", web(ip="10.0.0.5"), web(ip="127.0.0.1"), web(ip=FAR, user="-"))
        self.assertEqual(self.scan(), [])

    def test_origin_nets(self):
        self.assertEqual(authsvc.origin_net("203.0.113.9"), "203.0.113.0/24")
        self.assertEqual(authsvc.origin_net("2001:db8:1:2::5"), "2001:db8:1::/48")
        self.assertEqual(authsvc.origin_net("::ffff:203.0.113.9"), "203.0.113.0/24")
        self.assertIsNone(authsvc.origin_net("nope"))


class Guessed(_Logs):
    def test_success_right_after_a_burst_is_a_guessed_credential(self):
        self.add("ftp", *[ftp(ok=False) for _ in range(authsvc.GUESSED_AFTER)], ftp())
        out = self.scan()
        self.assertEqual([(f["kind"], f["sev"], f["target"]["ip"]) for f in out],
                         [("credential_guessed", "crit", IP)])
        self.assertEqual(attack.technique_ids("credential_guessed"), ["T1110", "T1078"])

    def test_spraying_several_accounts_needs_fewer_failures(self):
        self.add("smb", *[smb("NT_STATUS_WRONG_PASSWORD", user=u) for u in ("a", "b", "c")], smb(user="c"))
        self.assertEqual([f["kind"] for f in self.scan()], ["credential_guessed"])

    def test_a_couple_of_typos_are_not_an_attack(self):
        self.add("ftp", ftp(ok=False), ftp(ok=False), ftp())
        self.assertEqual([f["kind"] for f in self.scan()], ["service_login_new"])   # nueva, pero no adivinada

    def test_the_plan_blocks_the_ip(self):
        f = {"kind": "credential_guessed", "sev": "crit", "detail": "x", "target": {"ip": IP, "user": "ana"}}
        with mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_is_linux_root", lambda: False), \
                mock.patch.object(response, "_never_block_ips", lambda: set()):
            o = response.handle(f, enforce=False, cfg={})
        self.assertEqual(o["tier"], 1)
        self.assertTrue(o.get("would_act"))


class Postgres(_Logs):
    def test_ip_and_account_from_two_lines_of_the_same_pid(self):
        self.add("pg",
                 f"2026-12-08 10:00:00.000 UTC [5151] [unknown]@[unknown] LOG:  connection received: host={FAR} port=5555",
                 "2026-12-08 10:00:00.010 UTC [5151] app@ventas LOG:  connection authorized: user=app database=ventas",
                 f"2026-12-08 10:00:01.000 UTC [5152] [unknown]@[unknown] LOG:  connection received: host={IP} port=1",
                 "2026-12-08 10:00:01.010 UTC [5152] app@ventas FATAL:  password authentication failed for user \"app\"")
        out = self.scan()
        self.assertEqual([f["item"] for f in out], ["pg|app@203.0.113.0/24"])
        win = authsvc.config.read_json(authsvc._window_path(), {})
        self.assertEqual(win[f"pg|{IP}"]["fails"], 1)                 # el fallo, con su IP del mismo pid


if __name__ == "__main__":
    unittest.main()

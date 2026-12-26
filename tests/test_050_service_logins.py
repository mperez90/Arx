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
        self.addCleanup(os.umask, os.umask(0o022))   # un registro que el grupo pueda escribir no se lee
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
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
        # campo rc3 (H10): un acceso web es de una cuenta del fichero de contraseñas de la web (no de esta máquina)
        p = mock.patch.object(authsvc, "web_users", lambda configs=None: {"ana", "luis"})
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
    # campo rc3 (A1 de la revisión): cada mensaje, detrás de la cabecera que escribe Samba
    return ("[2026/12/08 10:00:00.000000,  2] ../../lib/audit_logging/audit_logging.c:97(audit_log_json)\n  "
            + json.dumps({"type": "Authentication", "Authentication": {
                "status": status, "remoteAddress": f"ipv4:{ip}:51234", "clientAccount": user}}))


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


class PostgresInjection(_Logs):
    """Revisión de seguridad de la fase 5: PostgreSQL escribe sin escapar el usuario, la base y application_name
    (y con saltos de línea en el prefijo %u@%d). Con «x LOG:  connection received: host=<IP>» como usuario, Arx
    atribuía los fallos (y bloqueaba) la IP que eligiera el atacante, y un application_name así borraba un acceso."""
    TS = "2026-12-08 10:00:0{i}.000 UTC"
    VICTIM = "149.154.167.220"     # p. ej., la de la API de Telegram: sin ella Arx no avisa

    def recv(self, pid, ip, port=40000, i=0, who="[unknown]@[unknown] "):
        return f"{self.TS.format(i=i)} [{pid}] {who}LOG:  connection received: host={ip} port={port}"

    def pgfail(self, pid, user, db="postgres", i=1, debian=True):
        who = f"{user}@{db} " if debian else ""
        return f'{self.TS.format(i=i)} [{pid}] {who}FATAL:  password authentication failed for user "{user}"'

    def test_an_injected_user_never_moves_the_blame(self):
        evil = f"x LOG:  connection received: host={self.VICTIM}"
        for debian in (True, False):                      # el prefijo de Debian (%u@%d) y el de upstream
            lines = []
            for n in range(10):
                pid = 7000 + n + (100 if debian else 0)
                lines += [self.recv(pid, IP, 41000 + n, who="[unknown]@[unknown] " if debian else ""),
                          self.pgfail(pid, evil, debian=debian)]
            self.add("pg", *lines)
        with mock.patch.object(authsvc, "tcp_peer_seen", lambda ip, port: ip == IP):
            out = self.scan()
        brute = [f for f in out if f["kind"] == "auth_bruteforce"]
        self.assertEqual([f["target"]["ip"] for f in brute], [IP])            # la de verdad, nunca la elegida
        self.assertNotIn("unverified", brute[0]["target"])
        self.assertFalse([k for k in authsvc.config.read_json(authsvc._window_path(), {}) if self.VICTIM in k])

    def test_an_injected_database_or_application_name_does_not_hide_a_login(self):
        self.scan(learning=True)
        self.add("pg", self.recv(8100, FAR, 50001),
                 f"{self.TS.format(i=1)} [8100] app@x LOG:  connection received: host=127.0.0.1 port=1 LOG:  "
                 f"connection authorized: user=app database=x LOG:  connection received: host=127.0.0.1 "
                 f"application_name=y LOG:  connection received: host=127.0.0.1")
        out = self.scan()
        self.assertEqual([(f["kind"], f["target"]["ip"]) for f in out], [("service_login_new", FAR)])

    def test_a_forged_line_for_another_connection_is_caught(self):
        # un salto de línea en el usuario o la base fabrica una línea entera para la conexión siguiente (pid 8201)
        self.add("pg", self.recv(8200, IP, 1),
                 f"{self.TS.format(i=1)} [8200] x",
                 self.recv(8201, self.VICTIM, 2, i=1),
                 f'{self.TS.format(i=1)} [8200] y@postgres FATAL:  password authentication failed for user "x',
                 '\tforged"',
                 self.recv(8201, IP, 3, i=2),                       # la de verdad llega después: repetida
                 self.pgfail(8201, "postgres", i=3))
        out = self.scan()
        inj = [f for f in out if f["kind"] == "log_injection"]
        self.assertEqual(len(inj), 1)
        self.assertEqual(inj[0]["target"]["claimed"], sorted([self.VICTIM, IP]))
        win = authsvc.config.read_json(authsvc._window_path(), {})
        self.assertNotIn(f"pg|{self.VICTIM}", win)                  # ni a la elegida…
        self.assertEqual(attack.technique_ids("log_injection"), ["T1685"])
        with mock.patch.object(response, "record", lambda e: None):
            self.assertEqual(response.handle(inj[0], enforce=True, cfg={})["tier"], 0)

    def test_one_failure_per_connection_and_state_across_sweeps(self):
        self.add("pg", self.recv(8300, IP, 7))
        self.scan()                                                 # la conexión en un barrido…
        self.add("pg", *[self.pgfail(8300, "postgres")] * 12)         # …y su fallo (repetido a mano) en otro
        self.scan()
        win = authsvc.config.read_json(authsvc._window_path(), {})
        self.assertEqual(win[f"pg|{IP}"]["fails"], 1)
        self.assertEqual(win[f"pg|{IP}"]["ports"], ["7"])

    def test_only_what_the_kernel_saw_is_blocked(self):
        self.add("pg", *[x for n in range(8) for x in (self.recv(8400 + n, IP, 42000 + n),
                                                        self.pgfail(8400 + n, "postgres"))])
        with mock.patch.object(authsvc, "tcp_peer_seen", lambda ip, port: False):
            out = self.scan()
        f = [x for x in out if x["kind"] == "auth_bruteforce"][0]
        self.assertTrue(f["target"]["unverified"])
        with mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_never_block_ips", lambda: set()):
            o = response.handle(f, enforce=True, cfg={})
        self.assertEqual(o["tier"], 0)
        self.assertIn("núcleo", o["status"] + response.classify(f)["action"])

    def test_tcp_peer_seen(self):
        conns = [{"remote_ip": "::ffff:" + IP, "remote_port": 42001, "state": "TIME_WAIT"}]
        with mock.patch.object(recon, "collect_connections", lambda **k: conns):
            self.assertTrue(authsvc.tcp_peer_seen(IP, "42001"))
            self.assertFalse(authsvc.tcp_peer_seen(IP, "42002"))
            self.assertFalse(authsvc.tcp_peer_seen(self.VICTIM, "42001"))
            self.assertFalse(authsvc.tcp_peer_seen(IP, None))

    def test_postgres_closed_by_the_client_is_seen_by_conntrack(self):
        from arx.modules import authwatch, ctdump
        old = dict(authsvc._pg_mem)
        self.addCleanup(authsvc._pg_mem.update, old)
        flow = {"proto": "tcp", "src": IP, "sport": 42001, "dport": 5432, "assured": True}
        flows = mock.Mock(return_value=[flow, {**flow, "sport": 42002, "assured": False}, {**flow, "sport": 42003, "dport": 80}])
        with mock.patch.object(authsvc, "tcp_peer_seen", lambda ip, port: False), \
                mock.patch.object(authwatch, "ports", lambda: {"pg": {5432}}), mock.patch.object(ctdump, "flows", flows):
            authsvc._pg_mem.update(at=-1e9, peers=None)
            self.assertTrue(authsvc._peer_seen("pg", "::ffff:" + IP, "42001"))
            for port in ("42002", "42003", None, "x"):
                self.assertFalse(authsvc._peer_seen("pg", IP, port))
            self.assertFalse(authsvc._peer_seen("ftp", IP, "42001"))
            self.assertEqual(flows.call_count, 1)                    # lo leído hace nada vale
            flows.return_value = [{**flow, "sport": 42009}]
            authsvc._pg_mem["at"] -= authsvc.PG_AGAIN_S
            self.assertTrue(authsvc._peer_seen("pg", IP, "42009"))    # una conexión de después: se lee otra vez

    def test_jsonlog(self):
        rows = [{"timestamp": "2026-12-08 10:00:00.000 UTC", "pid": 9000 + n, "remote_host": IP, "remote_port": 43000 + n,
                 "user": "x LOG:  connection received: host=1.2.3.4", "error_severity": "FATAL",
                 "message": 'password authentication failed for user "x LOG:  connection received: host=1.2.3.4"'}
                for n in range(8)]
        self.add("pg", *[json.dumps(r) for r in rows])
        with mock.patch.object(authsvc, "tcp_peer_seen", lambda ip, port: True):
            out = self.scan()
        self.assertEqual([f["target"]["ip"] for f in out if f["kind"] == "auth_bruteforce"], [IP])

    def test_lines_parse_strictly(self):
        p = authsvc.pg_line
        self.assertEqual(p(self.recv(1, IP))["kind"], "recv")
        self.assertEqual(p(self.recv(1, IP, who=""))["kind"], "recv")
        self.assertEqual(p(self.recv(1, IP, who="bob@db "))["kind"], "other")     # al recibir aún no hay cuenta
        self.assertEqual(p(self.pgfail(1, "bob"))["user"], "bob")
        self.assertEqual(p(self.pgfail(1, 'a"b'))["user"], 'a"b')
        self.assertIsNone(p("\tTS [1] LOG:  connection received: host=1.2.3.4 port=1"))
        self.assertIsNone(p("[1] LOG:  connection received: host=1.2.3.4 port=1"))   # sin marca de tiempo
        self.assertEqual(p(f"{self.TS.format(i=0)} [5-3] LOG:  connection received: host={IP} port=9")["pid"], "5")


if __name__ == "__main__":
    unittest.main()

"""Arx · núcleo: reconocimiento y lectores del sistema: puertos, conexiones, cursores y base.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, _settled, setUpModule, tearDownModule  # noqa: E402,F401
from arx import runcmd  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class BaselineTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.modules import baseline
        self.baseline = baseline

    def test_compare_detects_new_with_target(self):
        b = {"sets": {"listen_ports": {}}, "gauges": {}}
        snap = {"sets": {"listen_ports": ["tcp 4444 all"], "executables": [], "services": [],
                         "login_users": []}, "gauges": {}}
        f = self.baseline.compare(b, snap)
        self.assertEqual(f[0]["target"], {"proto": "tcp", "port": 4444, "exposed": "all"})
        self.assertEqual(f[0]["sev"], "high")

    def test_ipv4_and_ipv6_listen_are_the_same_port(self):
        a = self.baseline.port_item("tcp", "0.0.0.0:22", "all")
        b = self.baseline.port_item("tcp", "[::]:22", "all")
        self.assertEqual(a, b)

    def test_ephemeral_udp_ignored(self):
        self.assertIsNone(self.baseline.port_item("udp", "0.0.0.0:41234", "all"))
        self.assertEqual(self.baseline.port_item("udp", "0.0.0.0:53", "all"), "udp 53 all")

    def test_sets_missing_from_base_are_not_flooded(self):
        b = {"sets": {"listen_ports": {"tcp 22 all": 1}}, "gauges": {}}
        snap = {"sets": {"listen_ports": ["tcp 22 all"], "executables": ["/usr/bin/x"] * 3},
                "gauges": {}}
        self.assertEqual(self.baseline.compare(b, snap), [])

    def test_tmp_executable_is_high(self):
        b = {"sets": {"executables": {"/usr/sbin/sshd": 1}}, "gauges": {}}
        f = self.baseline.compare(b, {"sets": {"executables": ["/tmp/.x/miner"]}, "gauges": {}})
        self.assertEqual(f[0]["sev"], "high")

    def test_system_binary_is_low(self):
        b = {"sets": {"executables": {"/usr/sbin/sshd": 1}}, "gauges": {}}
        f = self.baseline.compare(b, {"sets": {"executables": ["/usr/bin/tail", "/opt/x/run"]}, "gauges": {}})
        self.assertEqual([x["sev"] for x in f], ["low", "med"])

    def test_migrate_v1_ports(self):
        from arx import config
        v1 = {"meta": {"samples": 3, "sealed": True}, "sets": {
            "listen_ports": {"tcp 0.0.0.0:22": 3, "tcp [::]:22": 3}, "processes": {"sshd": 3}},
            "gauges": {}, "integrity": {}}
        config.write_json(self.baseline._baseline_path(), v1)
        b = self.baseline.load()
        self.assertEqual(b["sets"]["listen_ports"], {"tcp 22 all": 6})
        self.assertNotIn("processes", b["sets"])
        self.assertTrue(b["meta"]["migrated_from_v1"])

    def test_accept_adds_to_base(self):
        b = self.baseline.new_baseline()
        b["sets"]["listen_ports"] = {}
        self.baseline.save(b)
        self.assertTrue(self.baseline.accept("listen_ports", "tcp 80 all"))
        self.assertIn("tcp 80 all", self.baseline.load()["sets"]["listen_ports"])


class SensorCursorTests(unittest.TestCase):
    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors

    def test_falco_reads_only_new_lines(self):
        log = os.path.join(self.d, "falco.json")
        with open(log, "w") as f:
            f.write('{"priority":"Warning","rule":"old","output":"historia"}\n')
        self.assertEqual(self.s.read_falco_events(log), [])  # 1ª vez: no re-emitir historia
        with open(log, "a") as f:
            f.write('{"priority":"Critical","rule":"shell","output":"shell en contenedor"}\n')
        ev = self.s.read_falco_events(log)
        self.assertEqual([e["sev"] for e in ev], ["crit"])
        self.assertEqual(self.s.read_falco_events(log), [])


class ProcfsConnsTests(unittest.TestCase):
    """Conexiones desde /proc/net/*: decodificación little-endian y estados."""

    def test_parses_established_and_timewait_skips_listen(self):
        from arx.modules import recon
        tcp = """  sl  local_address rem_address   st
   0: 00000000:15B3 00000000:0000 0A
   1: 00000000:2329 0A01A8C0:C000 01
   2: 00000000:2330 0A01A8C0:C001 06
"""
        conns = recon._parse_procfs_conns(tcp, "tcp")
        self.assertEqual(len(conns), 2)  # el LISTEN (0A) no es conexión
        self.assertEqual(conns[0]["remote_ip"], "192.168.1.10")  # 0A01A8C0 little-endian
        self.assertEqual(conns[0]["local_port"], 9001)
        self.assertEqual(conns[0]["state"], "ESTABLISHED")
        self.assertEqual(conns[1]["state"], "TIME_WAIT")  # rastro post-cierre: clave L1

    def test_procfs_ip_v4_and_v6(self):
        from arx.modules import recon
        self.assertEqual(recon._procfs_ip("0100007F"), "127.0.0.1")
        self.assertEqual(recon._procfs_ip("00000000000000000000000001000000"), "::1")

    def test_local_ips_from_fib_trie(self):
        from arx.modules import recon
        trie = """Main table:
\t        |-- 10.0.0.9
\t           /32 host LOCAL
\t        |-- 172.17.0.0
\t           /16 link UNICAST
"""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "fib_trie"), "w") as f:
            f.write(trie)
        ips = recon.local_ips(fib_trie=os.path.join(d, "fib_trie"), if_inet6=os.path.join(d, "none"))
        self.assertIn("10.0.0.9", ips)      # /32 host LOCAL
        self.assertIn("127.0.0.1", ips)     # loopback siempre
        self.assertNotIn("172.17.0.0", ips)  # un /16 link no es IP propia


class PortScanTests(unittest.TestCase):
    """Fallback procfs: una IP tocando ≥8 puertos ACEPTADOS en 10 min = escaneo (L1)."""

    LISTEN = set(range(9001, 9013)) | {22}

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import recon, sensors
        self.s = sensors
        p = mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1", "::1", "10.0.0.5"})
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(sensors, "_scan_from_nft", lambda: None)  # forzar fallback
        p.start()
        self.addCleanup(p.stop)
        sensors._scan_read.update(at=None, nft=False)
        self.addCleanup(sensors._scan_read.update, at=None, nft=False)

    def _conns(self, ip, ports):
        return [{"proto": "tcp", "local_port": p, "remote_ip": ip,
                 "remote_port": 40000 + p, "state": "TIME_WAIT"} for p in ports]

    def test_eight_ports_fires_once(self):
        ev = self.s.detect_port_scan(self._conns("203.0.113.7", range(9001, 9010)),
                                     listen_ports=self.LISTEN)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["kind"], "port_scan")
        self.assertEqual(ev[0]["target"]["ip"], "203.0.113.7")
        self.assertEqual(self.s.detect_port_scan(self._conns("203.0.113.7", range(9001, 9010)),
                                                 listen_ports=self.LISTEN),
                         [])  # ya disparó en esta ventana

    def test_below_threshold_is_silent(self):
        self.assertEqual(self.s.detect_port_scan(self._conns("203.0.113.7", [22, 9001]),
                                                 listen_ports=self.LISTEN), [])

    def test_outbound_sessions_are_not_scans(self):
        """apt/update contra un mirror: puerto LOCAL efímero → nunca cuenta."""
        conns = [{"proto": "tcp", "local_port": 40000 + i, "remote_ip": "91.189.91.19",
                  "remote_port": 80, "state": "TIME_WAIT"} for i in range(12)]
        self.assertEqual(self.s.detect_port_scan(conns, listen_ports=self.LISTEN), [])

    def test_own_and_loopback_sources_ignored(self):
        conns = self._conns("10.0.0.5", range(9001, 9012)) + \
            self._conns("127.0.0.1", range(9001, 9012))
        self.assertEqual(self.s.detect_port_scan(conns, listen_ports=self.LISTEN), [])


class ProcfsPortsTests(unittest.TestCase):
    """Sin iproute2 (`ss`) el sensor de puertos NO puede morir: fallback a /proc/net/*."""
    def test_parses_tcp_listen_and_udp(self):
        from arx.modules import recon
        tcp = """  sl  local_address rem_address   st
   0: 00000000:15B3 00000000:0000 0A
   1: 0100007F:0016 0100007F:9C40 01
"""
        udp = """  sl  local_address rem_address   st
   0: 00000000:14E9 00000000:0000 07
"""
        ports = recon._parse_procfs_net(tcp, "tcp", "0A") + \
            recon._parse_procfs_net(udp, "udp", "07")
        items = {(p["proto"], p["local"], p["exposed"]) for p in ports}
        self.assertIn(("tcp", "*:5555", "all"), items)        # 0x15B3 LISTEN
        self.assertIn(("udp", "*:5353", "all"), items)         # 0x14E9
        self.assertNotIn(("tcp", "127.0.0.1:22", "local"), items)  # 01 = ESTABLISHED, fuera

    def test_collect_falls_back_when_no_ss(self):
        from arx.modules import recon
        with mock.patch.object(recon, "_run", lambda *a, **k: ""), \
             mock.patch.object(recon, "_listen_signature", lambda: None), \
             mock.patch.object(recon, "_collect_ports_procfs",
                               return_value=[{"proto": "tcp", "local": "*:4444",
                                              "exposed": "all", "process": ""}]) as fb:
            ports = recon.collect_ports()
        self.assertTrue(fb.called)
        self.assertEqual(ports[0]["local"], "*:4444")

    def test_procfs_host_classification(self):
        from arx.modules import recon
        self.assertEqual(recon._procfs_host("00000000"), "*")
        self.assertEqual(recon._procfs_host("0" * 32), "*")
        self.assertEqual(recon._procfs_host("0100007F"), "127.0.0.1")
        self.assertEqual(recon._procfs_host("0" * 24 + "01000000"), "127.0.0.1")
        self.assertEqual(recon._procfs_host("0A000001"), "0A000001")  # iface: hex crudo


@_fakeproc.isolated
class ConnOwnersTests(unittest.TestCase):
    """Correlación conexión→proceso por inode de socket (base del L6)."""

    def test_parse_captures_socket_inode(self):
        from arx.modules import recon
        tcp = ("  sl  local_address rem_address   st ... inode\n"
               "   0: 0100007F:1A0B 0200000A:115C 01 00000000:00000000 "
               "00:00000000 00000000  1000        0 55512 1 ffff 100\n")
        conns = recon._parse_procfs_conns(tcp, "tcp")
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0]["remote_ip"], "10.0.0.2")   # 0200000A little-endian
        self.assertEqual(conns[0]["remote_port"], 4444)       # 115C
        self.assertEqual(conns[0]["inode"], "55512")

    def test_owners_joined_by_inode(self):
        from arx.modules import recon
        conns = [{"proto": "tcp", "local_port": 55000, "remote_ip": "10.0.0.2",
                  "remote_port": 4444, "state": "ESTABLISHED", "inode": "55512"},
                 {"proto": "tcp", "local_port": 40000, "remote_ip": "10.0.0.3",
                  "remote_port": 443, "state": "ESTABLISHED", "inode": "99999"}]
        with mock.patch.object(recon, "collect_connections", lambda: conns), \
             mock.patch.object(recon, "_socket_inode_owners",
                               lambda: {"55512": [(4242, "/bin/bash")]}):
            out = recon.connection_owners()
        self.assertEqual(out[0]["pid"], 4242)
        self.assertEqual(out[0]["exe"], "/bin/bash")
        self.assertIsNone(out[1]["pid"])   # inode sin dueño resoluble → None honesto
        self.assertIsNone(out[1]["exe"])

    def test_every_owner_of_a_shared_socket_is_seen(self):
        """Un hijo que hereda el socket sigue usando el canal: también hay que verlo."""
        from arx.modules import recon, sensors
        conns = [{"proto": "tcp", "local_port": 55000, "remote_ip": "10.0.0.2",
                  "remote_port": 4444, "state": "ESTABLISHED", "inode": "55512"}]
        with mock.patch.object(recon, "collect_connections", lambda: conns), \
             mock.patch.object(recon, "_socket_inode_owners",
                               lambda: {"55512": [(10, "/bin/bash"), (11, "/bin/bash")]}):
            owners = recon.connection_owners()
        self.assertEqual([c["pid"] for c in owners], [10, 11])
        with mock.patch.object(recon, "local_ips", lambda: set()):
            ev = sensors.detect_reverse_shell(owners=owners, listen_ports=set())
        self.assertEqual(len(ev), 1)  # un canal, una alerta
        self.assertEqual(ev[0]["target"]["pids"], [10, 11])


@_fakeproc.isolated
class AuditLogTailTests(unittest.TestCase):
    """B50: `ausearch --checkpoint` no entregaba los eventos nuevos en auditd 4.0 (Debian 13, medido); Arx sigue el
    log de auditd por su cuenta, como el JSONL de Falco: sin historia al empezar, sin perder ni repetir eventos."""

    NOW = 1794571200.0

    def setUp(self):
        d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors
        self.log = os.path.join(d, "audit.log")
        open(self.log, "w").close()
        for attr, value in (("AUDIT_LOG", self.log), ("AUDIT_CONF", os.path.join(d, "no-auditd.conf"))):
            p = mock.patch.object(sensors, attr, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(sensors.time, "time", side_effect=lambda: self.now)
        p.start()
        self.addCleanup(p.stop)
        self.now = self.NOW
        sensors._audit_pending.clear()
        self.addCleanup(sensors._audit_pending.clear)

    @staticmethod
    def event(serial, key="arx_denied", name="/etc/shadow", t=1794571000.5, uid=33):
        """Registros de un evento tal como los escribe auditd 4.0 con log_format=ENRICHED."""
        a = f"msg=audit({t:.3f}:{serial})"
        return [f'type=SYSCALL {a}: arch=c00000b7 syscall=56 success=no exit=-13 a0=ffffffffffffff9c items=1 '
                f'ppid=1 pid={serial} auid=4294967295 uid={uid} gid={uid} comm="cat" exe="/usr/bin/cat" '
                f'subj=unconfined key="{key}"\x1dARCH=aarch64 SYSCALL=openat AUID="unset" UID="www-data"',
                f'type=CWD {a}: cwd="/"',
                f'type=PATH {a}: item=0 name="{name}" inode=1 dev=fe:01 mode=0100640 nametype=NORMAL\x1dOUID="root"',
                f'type=PROCTITLE {a}: proctitle=636174002F6574632F736861646F77']

    def write(self, lines, end="\n", path=None):
        with open(path or self.log, "a", encoding="utf-8") as f:
            f.write("".join(line + "\n" for line in lines[:-1]) + (lines[-1] + end if lines else ""))

    def pids(self):
        return [e["target"]["pid"] for e in self.s.read_denied_opens()]

    def test_first_sweep_sets_the_start_then_each_new_event_is_reported_once(self):
        self.write(self.event(100) + ['type=USER_ACCT msg=audit(1794571000.600:101): pid=5 uid=0 res=success'])
        self.assertEqual(self.pids(), [])  # la historia no se re-emite
        self.write(self.event(102) + self.event(103, key="otra") + self.event(104, key="arx_ident"))
        self.assertEqual(self.pids(), [102])
        self.assertEqual(self.pids(), [])
        self.assertEqual(len(self.s._audit_new("arx_ident")), 1)  # cada clave, a su lector

    def test_a_line_being_written_and_a_just_written_event_wait_for_the_next_sweep(self):
        self.pids()
        ev = self.event(200, t=self.NOW - 0.5)
        self.write(ev[:2] + [ev[2][:30]], end="")  # PATH a medio escribir
        self.assertEqual(self.pids(), [])
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(ev[2][30:] + "\n" + ev[3] + "\n")
        self.assertEqual(self.pids(), [])  # completo en disco, pero aún podría faltarle un registro
        self.now += 5
        got = self.s.read_denied_opens()
        self.assertEqual([(e["target"]["pid"], e["target"]["file"]) for e in got], [(200, "/etc/shadow")])
        self.assertEqual(self.pids(), [])

    def test_rotation_reads_the_rest_of_the_old_file_then_the_new_one(self):
        self.pids()
        self.write(self.event(300))
        os.rename(self.log, self.log + ".1")
        self.write(self.event(301), path=self.log)
        self.assertEqual(self.pids(), [300, 301])
        self.write(self.event(302))
        self.assertEqual(self.pids(), [302])

    def test_a_truncated_log_is_read_from_the_start(self):
        self.write(self.event(400) * 3)
        self.pids()
        with open(self.log, "w", encoding="utf-8") as f:
            f.write("".join(line + "\n" for line in self.event(401)))
        self.assertEqual(self.pids(), [401])

    def test_a_backlog_beyond_the_read_budget_drains_over_sweeps_without_loss_or_repeats(self):
        self.pids()
        for serial in range(500, 512):
            self.write(self.event(serial))
        seen = []
        with mock.patch.object(self.s, "AUDIT_READ_MAX", 1500):
            for _ in range(40):
                seen += self.pids()
        self.assertEqual(seen, list(range(500, 512)))

    def test_identity_and_canary_lines_come_from_ausearch_text_over_stdin_or_from_the_fields(self):
        self.pids()
        self.write(self.event(600, key="arx_ident", name="/etc/passwd")
                   + self.event(601, key="arx_canary", name="/root/.aws/credentials"))
        fed = []

        def fake_run(argv, **kw):
            fed.append((argv, kw.get("input", "")))
            n = kw["input"].count("type=SYSCALL")
            return mock.Mock(returncode=0, stdout="".join(f"At 06:58:40 www-data opened-file #{i}\n"
                                                          for i in range(n)))
        with mock.patch.object(runcmd, "tool", return_value="/usr/sbin/ausearch"), \
                mock.patch.object(self.s.subprocess, "run", side_effect=fake_run):
            got = self.s.read_auditd_events()
        self.assertEqual([e["kind"] for e in got], ["auditd", "canary"])
        self.assertIn("opened-file #0", got[0]["detail"])
        self.assertEqual([argv for argv, _ in fed], [["ausearch", "--format", "text"]] * 2)
        self.assertIn('name="/etc/passwd"', fed[0][1])
        self.assertNotIn("-k", fed[0][0])  # nada de buscar en el log ni de checkpoints
        self.write(self.event(602, key="arx_canary", name="/root/.aws/credentials"))
        with mock.patch.object(runcmd, "tool", return_value=None):
            got = self.s.read_auditd_events()
        self.assertEqual(len(got), 1)
        self.assertIn("/usr/bin/cat", got[0]["detail"])
        self.assertIn("/root/.aws/credentials", got[0]["detail"])

    def test_an_identity_change_that_found_nothing_to_change_is_not_an_event(self):
        """Piloto A: `rm -f` de un /etc/sudoers.d/x que no existía (ENOENT) salía high. Lo que falla por permisos
        (EPERM de un fichero inmutable) y lo que sí cambia, cuentan."""
        self.pids()
        gone = [l.replace("exit=-13", "exit=-2") for l in self.event(700, key="arx_ident", name="/etc/sudoers.d/")]
        perm = [l.replace("exit=-13", "exit=-1") for l in self.event(701, key="arx_ident", name="/etc/sudoers")]
        done = [l.replace("success=no exit=-13", "success=yes exit=0") for l in
                self.event(702, key="arx_ident", name="/etc/passwd")]
        self.write(gone + perm + done)
        with mock.patch.object(runcmd, "tool", return_value=None):
            got = self.s.read_auditd_events()
        self.assertEqual(len(got), 2)
        self.assertFalse([e for e in got if "sudoers.d/" in e["detail"]])
        self.assertTrue([e for e in got if "/etc/sudoers " in e["detail"] or e["detail"].endswith("/etc/sudoers")])
        self.assertTrue([e for e in got if "/etc/passwd" in e["detail"]])

    def test_log_file_comes_from_auditd_conf(self):
        conf = os.path.join(os.path.dirname(self.log), "auditd.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write("# comentario\nlog_format = ENRICHED\nlog_file = /srv/audit/audit.log\n")
        with mock.patch.object(self.s, "AUDIT_CONF", conf):
            self.assertEqual(self.s._audit_log_path(), "/srv/audit/audit.log")


class LogVanishedTests(unittest.TestCase):
    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors
        self.log = os.path.join(self.d, "auth.log")
        open(self.log, "w").write("x\n")
        p = mock.patch.object(sensors, "AUTH_LOGS", [self.log])
        p.start()
        self.addCleanup(p.stop)

    def test_deleting_the_log_is_reported_once(self):
        self.s.read_auth_log()
        os.unlink(self.log)
        self.assertEqual([e["kind"] for e in self.s.read_auth_log()], ["log_tamper"])
        self.assertEqual(self.s.read_auth_log(), [])

    def test_a_host_that_never_had_it_says_nothing(self):
        os.unlink(self.log)
        self.assertEqual(self.s.read_auth_log(), [])


class WhoCacheTests(unittest.TestCase):
    """`arx profile`: `who` era el programa más lanzado (2 por minuto). Se reutiliza mientras las sesiones no cambien."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import baseline
        self.b = baseline
        self.utmp = os.path.join(self.d, "utmp")
        open(self.utmp, "wb").write(b"x" * 384)
        p = mock.patch.object(baseline, "WHO_SOURCES", (self.utmp, os.path.join(self.d, "sessions")))
        p.start()
        self.addCleanup(p.stop)
        self.calls = []
        p = mock.patch.object(baseline.recon, "_run",
                              lambda argv, **k: self.calls.append(argv) or "ana pts/0 2026-12-03 10:00 (1.2.3.4)\n")
        p.start()
        self.addCleanup(p.stop)

    def test_same_sessions_same_answer_without_running_who_again(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        self.assertEqual(self.b._login_users(), ["ana@1.2.3.4"])
        self.assertEqual(self.b._login_users(), ["ana@1.2.3.4"])
        self.assertEqual(len(self.calls), 1)

    def test_a_new_session_runs_who_at_once(self):
        self.b._login_users()
        with open(self.utmp, "ab") as f:
            f.write(b"y" * 384)  # login: utmp crece
        self.b._login_users()
        self.assertEqual(len(self.calls), 2)

    def test_at_most_every_few_minutes_it_asks_anyway(self):
        self.b._login_users()
        sig, t, out = self.b._who_cache["v"]
        self.b._who_cache["v"] = (sig, t - self.b.WHO_MAX_AGE_S - 1, out)
        self.b._login_users()
        self.assertEqual(len(self.calls), 2)

    def test_a_failed_who_is_not_remembered(self):
        with mock.patch.object(self.b.recon, "_run", lambda argv, **k: self.calls.append(argv) or None):
            self.assertEqual(self.b._login_users(), [])
            self.b._login_users()
        self.assertEqual(len(self.calls), 2)


if __name__ == "__main__":
    unittest.main()

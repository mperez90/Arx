"""0.1.2 · campo rc3 (H4): la fuerza bruta por Samba con su registro de serie.

Ubuntu y Debian traen `log file = /var/log/samba/log.%m`: un fichero de texto por cliente, sin auditoría JSON. Arx lee
la línea «Auth:» de cada uno (también la de un cliente que aparece después), sin fiarse del nombre del fichero ni de lo
que el cliente escribe en su cuenta o su estación, y lo que smbd escribe en el journal si va allí.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import authsvc, recon, sensors  # noqa: E402

IP = "198.51.100.42"
IP2 = "203.0.113.9"


def auth(ip=IP, user="administrator", status="NT_STATUS_NO_SUCH_USER", ts=None, port=50000, ws="", domain=""):
    """Las dos líneas que escribe Samba por cada intento (cabecera y «Auth:»), como en el servidor de pruebas."""
    t = time.localtime(time.time() if ts is None else ts)
    head = time.strftime("[%Y/%m/%d %H:%M:%S.503525,  2] auth/auth_log.c:858(log_authentication_event_human_readable)",
                         t)
    at = time.strftime("%a, %d %b %Y %H:%M:%S.503410 CET", t)
    tail = (f"became [SRV]\\[{user}] [S-1-5-21-2803813339-4269722178-1265593070-1005]" if status == "NT_STATUS_OK"
            else f"mapped to [{domain}]\\[{user}]")
    return [head, f"  Auth: [SMB2,(null)] user [{domain}]\\[{user}] at [{at}] with [NTLMv2] status [{status}] "
                  f"workstation [{ws}] remote host [ipv4:{ip}:{port}] {tail}. local host [ipv4:10.0.0.2:445] "]


class _Dir(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.dir = os.path.join(self.tmp, "samba")
        os.makedirs(self.dir)
        p = mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1", "::1"})
        p.start()
        self.addCleanup(p.stop)
        self.now = time.time()
        self.write("log.smbd", "[2026/12/17 00:00:00.000000,  0] ../../source3/smbd/server.c:1746(main)",
                   "  smbd version 4.19.5 started.")
        self.scan()   # la primera vez, todo arranca al final

    def scan(self, **kw):
        self.now += 30
        return authsvc.scan(now=self.now, sources={"smb": (os.path.join(self.dir, "log.*"),)}, learning=False,
                            known=set(), **kw)

    def write(self, name, *lines):
        with open(os.path.join(self.dir, name), "a") as f:
            f.write("".join(line + "\n" for line in lines))

    def attempts(self, n, **kw):
        return [x for i in range(n) for x in auth(port=50000 + i, **kw)]


class PerClientText(_Dir):
    def test_a_burst_in_the_file_of_an_existing_client(self):
        self.write(f"log.{IP}", *auth(port=1))
        self.assertEqual(self.scan(), [])
        self.write(f"log.{IP}", *self.attempts(8))
        out = self.scan()
        self.assertEqual([(f["kind"], f["sev"], f["target"]["ip"], f["target"]["user"], f["target"]["service"])
                          for f in out], [("auth_bruteforce", "high", IP, "administrator", "smb")])
        self.assertIn("SMB", out[0]["detail"])

    def test_a_new_client_file_is_read_from_its_first_line(self):
        """Con `log.%m`, el fichero nace con la primera conexión del atacante: arrancar al final se comía su ráfaga."""
        self.write(f"log.{IP}", *self.attempts(12))
        out = self.scan()
        self.assertEqual([(f["kind"], f["target"]["ip"]) for f in out], [("auth_bruteforce", IP)])

    def test_thousands_of_attempts_in_an_hour_are_one_warning_per_window(self):
        self.write(f"log.{IP}", *self.attempts(3116))
        out = self.scan()
        self.assertEqual([(f["kind"], f["target"]["ip"]) for f in out], [("auth_bruteforce", IP)])
        self.write(f"log.{IP}", *self.attempts(50))
        self.assertEqual(self.scan(), [])

    def test_the_file_name_is_not_believed(self):
        """%m lo elige el cliente (su nombre NetBIOS por el 139): la IP sale de la línea."""
        self.write("log.10.0.0.7", *self.attempts(8, ip=IP2))
        self.assertEqual([f["target"]["ip"] for f in self.scan()], [IP2])

    def test_an_internal_address_is_never_blocked(self):
        self.write("log.192.168.1.5", *self.attempts(20, ip="192.168.1.5"))
        self.assertEqual(self.scan(), [])

    def test_compressed_files_are_skipped_by_their_content_not_their_name(self):
        """M3 (revisión): el nombre NetBIOS lo elige el cliente («x.gz», «x.old»): lo comprimido se reconoce por dentro."""
        import gzip
        with open(os.path.join(self.dir, "log.nmbd.2.gz"), "wb") as f:
            f.write(gzip.compress(("\n".join(self.attempts(20)) + "\n").encode()))
        self.assertEqual(self.scan(), [])
        self.write("log.x.gz", *self.attempts(20, ip=IP2))
        self.assertEqual([f["target"]["ip"] for f in self.scan()], [IP2])


class ForgedFields(_Dir):
    def test_a_second_remote_host_in_the_workstation_voids_the_line(self):
        forged = f"] remote host [ipv4:{IP2}:1"
        self.write(f"log.{IP}", *self.attempts(20, ws=forged))
        self.assertEqual(self.scan(), [])

    def test_markers_inside_the_account_void_the_line(self):
        for user in (f"x] status [NT_STATUS_OK] workstation [] remote host [ipv4:{IP2}:1",
                     f"x]. local host [ipv4:{IP2}:445", "x] at [Thu"):
            self.write(f"log.{IP}", *self.attempts(20, user=user))
        self.assertEqual(self.scan(), [])

    def test_a_forged_success_cannot_be_written_by_the_client(self):
        """Un «NT_STATUS_OK» metido en la cuenta tras una ráfaga no es un acceso (ni credencial adivinada)."""
        self.write(f"log.{IP}", *self.attempts(8))
        self.scan()
        user = "a] with [NTLMv2] status [NT_STATUS_OK] workstation [] remote host [ipv4:198.51.100.42:1] became [S]\\[a"
        self.write(f"log.{IP}", *auth(user=user))
        self.assertEqual(self.scan(), [])

    def test_the_parser_on_the_real_line_of_the_test_server(self):
        line = ("  Auth: [SMB2,(null)] user []\\[administrator] at [Thu, 17 Dec 2026 03:59:09.503410 CET] with "
                "[NTLMv2] status [NT_STATUS_NO_SUCH_USER] workstation [] remote host [ipv4:176.119.176.242:64454] "
                "mapped to []\\[administrator]. local host [ipv4:2.28.13.109:445] ")
        self.assertEqual(authsvc.smb_text(line), {"status": "NT_STATUS_NO_SUCH_USER", "ip": "176.119.176.242",
                                                  "user": "administrator", "became": None, "port": "64454"})
        ok = ("  Auth: [SMB2,(null)] user [HIDROTALVAR]\\[proyectos] at [Mon, 07 Dec 2026 16:40:02.679064 CET] with "
              "[NTLMv2] status [NT_STATUS_OK] workstation [HTV-PC239] remote host [ipv4:10.20.1.51:51682] became "
              "[HTV-FS01]\\[proyectos] [S-1-5-21-2803813339-4269722178-1265593070-1005]. local host "
              "[ipv4:10.20.0.15:445] ")
        self.assertEqual(authsvc.smb_text(ok), {"status": "NT_STATUS_OK", "ip": "10.20.1.51", "user": "proyectos",
                                                "became": "proyectos", "port": "51682"})


class Successes(_Dir):
    def test_a_login_from_a_new_network_and_a_guessed_password(self):
        self.write(f"log.{IP}", *auth(user="ana", status="NT_STATUS_OK"))
        out = self.scan()
        self.assertEqual([(f["kind"], f["item"]) for f in out], [("service_login_new", "smb|ana@198.51.100.0/24")])
        self.write(f"log.{IP2}", *self.attempts(6, ip=IP2, user="ana", status="NT_STATUS_WRONG_PASSWORD"),
                   *auth(ip=IP2, user="ana", status="NT_STATUS_OK"))
        out = self.scan()
        self.assertEqual([(f["kind"], f["sev"], f["target"]["ip"]) for f in out], [("credential_guessed", "crit", IP2)])

    def test_anonymous_sessions_are_nobody_logging_in(self):
        self.write(f"log.{IP}", *auth(user="", status="NT_STATUS_OK"))
        self.assertEqual(self.scan(), [])


class CursorsAndRotation(_Dir):
    def test_what_samba_moved_to_old_is_read_once(self):
        path = os.path.join(self.dir, f"log.{IP}")
        self.write(f"log.{IP}", *auth(port=1))
        self.scan()
        self.write(f"log.{IP}", *self.attempts(5))
        os.rename(path, path + ".old")            # `max log size`: Samba aparta el fichero y abre otro
        self.write(f"log.{IP}", *self.attempts(3))
        out = self.scan()
        self.assertEqual([(f["target"]["ip"], f["target"]["fails"]) for f in out], [(IP, 8)])

    def test_a_quiet_client_that_comes_back_does_not_recount_its_old_lines(self):
        old = self.now - 10 * 86400
        self.write(f"log.{IP}", *self.attempts(30, ts=old))
        os.utime(os.path.join(self.dir, f"log.{IP}"), (old, old))
        self.scan()                                # se olvida su cursor (callado más de una semana)
        self.write(f"log.{IP2}", *auth(ip=IP2, port=9))
        self.scan()                                # otro cliente: la hora de referencia avanza
        self.write(f"log.{IP}", *self.attempts(2))
        self.assertEqual(self.scan(), [])
        st = authsvc.config.read_json(authsvc._cursor_path(), {})
        self.assertIn(os.path.join(self.dir, f"log.{IP}"), st)

    def test_nothing_new_writes_nothing(self):
        written = []
        with mock.patch.object(authsvc.config, "write_json", lambda p, d, **k: written.append(p)):
            self.scan()
        self.assertEqual(written, [])


class Journal(unittest.TestCase):
    """`logging = systemd`: lo que escribe el binario de smbd como root llega por el seguidor del journal."""

    def setUp(self):
        sensors.take_smb_lines()
        self.addCleanup(sensors.take_smb_lines)
        p = mock.patch.object(sensors, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"])
        p.start()
        self.addCleanup(p.stop)

    def entry(self, exe="/usr/sbin/smbd", uid="0", comm="smbd[198.51.10", msg=None, pid="7"):
        return {"MESSAGE": msg or auth()[1], "_EXE": exe, "_UID": uid, "_COMM": comm, "_PID": pid}

    def pair(self, **kw):
        """Cada línea de Samba es una entrada del journal: la cabecera y luego el mensaje, del mismo proceso."""
        msg = kw.pop("msg", None)
        h, body = auth(**kw) if msg is None else (auth()[0], msg)
        return [self.entry(msg=h), self.entry(msg=body)]

    def test_only_the_real_binary_as_root(self):
        sensors._smb_partial.clear()
        lines = sensors._sshd_entries_from([*self.pair(), self.entry(msg=auth()[0], uid="1000"),
                                            self.entry(uid="1000"), self.entry(msg=auth()[0], exe="/tmp/smbd"),
                                            self.entry(exe="/tmp/smbd"), self.entry(msg="smbd version 4.19.5 started.")])
        self.assertEqual(lines, [])                # nunca como líneas de sshd
        got = sensors.take_smb_lines()
        self.assertEqual(len(got), 1)
        self.assertEqual(authsvc.smb_text(got[0])["ip"], IP)
        self.assertEqual(sensors.take_smb_lines(), [])

    def test_the_journal_filter_adds_samba_only_where_it_is_installed(self):
        with mock.patch.object(sensors.os.path, "exists", lambda p: p == "/usr/sbin/smbd"), \
                mock.patch.object(sensors.sys, "platform", "linux"):
            self.assertEqual(sensors._smbd_match(), ["_EXE=/usr/sbin/smbd", "+"])
            cmd = sensors._follow_cmd(None)
            self.assertIn("+ _EXE=/usr/sbin/smbd + _COMM=", " ".join(cmd))     # su grupo, aparte: en OR con el resto
            self.assertEqual(cmd[-3:], sensors._SSHD_COMM)
        with mock.patch.object(sensors.os.path, "exists", lambda p: False), \
                mock.patch.object(sensors.sys, "platform", "linux"):
            self.assertEqual(sensors._smbd_match(), [])
        with mock.patch.object(sensors.sys, "platform", "darwin"):   # el smbd de macOS no es el de Samba
            self.assertEqual(sensors._smbd_match(), [])

    def test_follower_entries_keep_uid_and_unit(self):
        e = sensors._compact({"MESSAGE": "x", "_UID": "0", "_SYSTEMD_UNIT": "ssh.service", "_PID": "1", "OTHER": 1})
        self.assertEqual(e, {"MESSAGE": "x", "_UID": "0", "_SYSTEMD_UNIT": "ssh.service", "_PID": "1"})

    def test_the_scan_counts_journal_lines(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(tmp, "s")}), \
                mock.patch.object(recon, "local_ips", lambda: set()), \
                mock.patch.object(authsvc, "SOURCES", {"smb": (os.path.join(tmp, "none", "log.*"),)}):
            sensors._smb_partial.clear()
            sensors._sshd_entries_from([e for p in range(8) for e in self.pair(port=p)])
            out = authsvc.scan(now=time.time(), learning=False, known=set())
        self.assertEqual([(f["kind"], f["target"]["ip"]) for f in out], [("auth_bruteforce", IP)])


if __name__ == "__main__":
    unittest.main()

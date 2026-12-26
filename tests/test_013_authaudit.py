"""Los accesos de un servidor sin journald, de la auditoría del núcleo (B63). Los registros son los que emiten OpenSSH 8.7
(Rocky 9), 9.6 (Ubuntu 24.04) y 10.0 (Debian 13) con Linux-PAM, con cuentas y direcciones de ejemplo."""
import os
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx.modules import auditnl, authaudit, sensors, users  # noqa: E402

A, L, S = authaudit.USER_AUTH, authaudit.USER_LOGIN, authaudit.USER_START
IP, PORT, PID = "198.51.100.7", 40022, 4100
INVALID = "(invalid user)".encode().hex().upper()


def rec(op, acct, res, pid=PID, uid=0, exe="/usr/sbin/sshd", addr=IP, terminal="ssh", ident=None):
    who = f"id={ident}" if ident is not None else f'acct="{acct}"' if " " not in acct and acct != INVALID else f"acct={acct}"
    return (f"pid={pid} uid={uid} auid=4294967295 ses=4294967295 subj=unconfined msg='op={op} {who} "
            f'exe="{exe}" hostname={addr} addr={addr} terminal={terminal} res={res}\'')


def entra(caso, contexto):
    """`enterContext`, que Python 3.10 no tiene."""
    valor = contexto.__enter__()
    caso.addCleanup(contexto.__exit__, None, None, None)
    return valor


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = Path(entra(self, tempfile.TemporaryDirectory()))
        for d in ("c", "s"):
            (self.dir / d).mkdir()
        entra(self, mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": str(self.dir / "c"),
                                                       "ARX_STATE_DIR": str(self.dir / "s")}))
        authaudit.reset()
        self.addCleanup(authaudit.reset)
        sensors._local_auth.clear()
        self.kind = {PID: "ssh"}
        self.peer = {PID: (IP, PORT)}
        for name, fake in (("_program", lambda pid: self.kind.get(pid)), ("_peer", lambda pid: self.peer.get(pid)),
                           ("start", lambda: True)):
            entra(self, mock.patch.object(authaudit, name, fake))
        entra(self, mock.patch.object(auditnl, "status", lambda: {"enabled": 1}))
        authaudit.arm()

    def lines(self, *records):
        for typ, body in records:
            authaudit.note(typ, body)
        got = authaudit.take()
        return None if got is None else [line for line, _a in got["ssh"]]


class TestRecords(Base):
    def test_kernel_fields_win_over_the_message(self):
        f = authaudit.fields(rec("PAM:authentication pid=1 uid=77", "deploy", "failed"))
        self.assertEqual((f["pid"], f["uid"], f["acct"], f["res"]), (PID, 0, "deploy", "failed"))
        self.assertEqual(authaudit.fields(rec("login", INVALID, "failed"))["acct"], "(invalid user)")
        self.assertIsNone(authaudit.fields("pid=1 uid=0 msg="))

    def test_failed_password_counts_once_per_attempt(self):
        # Debian y Ubuntu: PAM y `op=login`; Rocky: además `op=password`
        for extra in ((), ((A, rec("password", "deploy", "failed")),)):
            with self.subTest(records=2 + len(extra)):
                authaudit._sources.clear()
                got = self.lines(*((A, rec("PAM:authentication", "deploy", "failed")), *extra,
                                   (L, rec("login", "deploy", "failed", terminal="sshd"))) * 3)
                self.assertEqual(got, [f"Failed password for deploy from {IP} port {PORT} ssh2"] * 3)

    def test_failed_key(self):
        got = self.lines(*((L, rec("login", "deploy", "failed", terminal="sshd")),) * 2)
        self.assertEqual(got, [f"Failed publickey for deploy from {IP} port {PORT} ssh2"] * 2)

    def test_unknown_account(self):
        got = self.lines((L, rec("login", INVALID, "failed")), (A, rec("PAM:authentication", "?", "failed")),
                         (L, rec("login", INVALID, "failed")))
        self.assertEqual(got[0], f"Invalid user (invalid user) from {IP} port {PORT}")
        self.assertEqual(got[1:], [f"Failed password for invalid user ? from {IP} port {PORT} ssh2"])

    def test_access_said_once_with_its_method(self):
        for how, first in (("password", [(A, rec("PAM:authentication", "deploy", "success"))]), ("publickey", [])):
            with self.subTest(how=how):
                authaudit._sources.clear()
                for typ, body in [*first, (S, rec("PAM:session_open", "deploy", "success")),
                                  (L, rec("login", "", "success", ident=os.getuid()))]:
                    authaudit.note(typ, body)
                got = authaudit.take()["ssh"]
                self.assertEqual(len(got), 1)
                line, access = got[0]
                self.assertRegex(line, sensors.AUTH_OK_RE)
                self.assertEqual((access["user"], access["origin"], access["method"], access["vouched"]),
                                 ("deploy", IP, how, True))

    def test_only_the_programs_of_this_server(self):
        self.kind = {}
        self.assertIsNone(self.lines((A, rec("PAM:authentication", "deploy", "failed"))))
        self.kind = {PID: "ssh"}
        self.assertIsNone(self.lines((A, rec("PAM:authentication", "deploy", "failed", uid=1000))))

    def test_without_audit_the_file_is_read(self):
        with mock.patch.object(auditnl, "status", lambda: {"enabled": 0}):
            self.assertIsNone(self.lines((A, rec("PAM:authentication", "deploy", "failed"))))

    def test_bounded(self):
        body = rec("PAM:authentication", "deploy", "failed")
        t = time.process_time()
        for _ in range(50000):
            authaudit.note(A, body)
        self.assertLess(time.process_time() - t, 5)
        self.assertEqual(len(authaudit._state["queue"]), authaudit.QUEUE_MAX)
        self.assertEqual(len(authaudit.take()["ssh"]), authaudit.QUEUE_MAX)


class TestProgram(unittest.TestCase):
    def proc(self, pid, exe, ns="pid:[1]", start="77"):
        d = self.root / str(pid)
        (d / "ns").mkdir(parents=True)
        (d / "fd").mkdir()
        os.symlink(exe, d / "exe")
        os.symlink(ns, d / "ns/pid")
        (d / "stat").write_text(f"{pid} (sshd) S " + " ".join(["0"] * 18) + f" {start} 0\n")
        return d

    def setUp(self):
        self.root = Path(entra(self, tempfile.TemporaryDirectory()))
        authaudit.reset()
        self.addCleanup(authaudit.reset)
        entra(self, mock.patch.object(authaudit, "PROC", str(self.root)))
        entra(self, mock.patch.object(sensors, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"]))
        entra(self, mock.patch.object(authaudit.exeid, "another", lambda pid, path, proc: pid == 13))
        self.proc(1, "/usr/lib/systemd/systemd")

    def test_which_program(self):
        self.proc(10, "/usr/sbin/sshd")
        self.proc(11, "/usr/bin/sudo")
        self.proc(12, "/usr/bin/python3")
        self.proc(13, "/usr/sbin/sshd")
        self.proc(14, "/usr/sbin/sshd", ns="pid:[2]")
        self.assertEqual([authaudit._program(p) for p in (10, 11, 12, 13, 14, 15)], ["ssh", "sudo", None, None, None, None])

    def test_peer_of_the_connection(self):
        d = self.proc(10, "/usr/sbin/sshd")
        os.symlink("socket:[555]", d / "fd/4")
        (self.root / "net").mkdir()
        (self.root / "net/tcp").write_text(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0A00000A:0016 076433C6:9C56 01 00000000:00000000 00:00000000 00000000     0        0 555 1\n")
        self.assertEqual(authaudit._peer(10), (IP, 0x9C56))
        (d / "fd/4").unlink()
        self.assertEqual(authaudit._peer(10), (IP, 0x9C56))        # la misma conexión
        (d / "stat").write_text("10 (sshd) S " + " ".join(["0"] * 18) + " 99 0\n")
        self.assertIsNone(authaudit._peer(10))                      # otro proceso con ese pid

    def test_filter_lets_only_these_types(self):
        prog = authaudit._filter()
        ins = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]

        def run(typ):
            data, acc, pc = struct.pack("=IHHII", 16, typ, 0, 0, 0), 0, 0
            while True:
                code, jt, jf, k = ins[pc]
                if code == 0x28:
                    acc = struct.unpack_from("!H", data, k)[0]
                elif code == 0x15:
                    pc += jt if acc == k else jf
                else:
                    return k
                pc += 1
        self.assertTrue(all(run(t) for t in authaudit.TYPES))
        self.assertFalse(any(run(t) for t in (1101, 1300, 1307, 1400, 19525)))


class TestReadAuthLog(Base):
    FP = "SHA256:" + "a" * 43

    def setUp(self):
        super().setUp()
        self.log = self.dir / "auth.log"
        self.log.write_text("")
        self.notes = []
        for obj, name, fake in ((sensors, "AUTH_LOGS", [str(self.log)]), (sensors, "_journal_sshd_lines", lambda: None),
                                (sensors, "FILE_LATE_S", 0), (users, "note_login", lambda u, v: self.notes.append((u, v))),
                                (sensors, "_own_addresses", lambda: set()), (sensors, "_baseline_logins", lambda: set())):
            entra(self, mock.patch.object(obj, name, fake))
        sensors.read_auth_log()

    def syslog(self, msg):
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(f"Dec 26 10:00:00 srv sshd[{PID}]: {msg}\n")

    def test_burst_is_verified_and_not_counted_twice(self):
        for i in range(sensors.AUTH_THRESHOLD):
            authaudit.note(A, rec("PAM:authentication", f"user{i}", "failed"))
            authaudit.note(L, rec("login", f"user{i}", "failed"))
            self.syslog(f"Failed password for user{i} from {IP} port {PORT} ssh2")
        got = [f for f in sensors.read_auth_log() if f["kind"] == "auth_bruteforce"]
        self.assertEqual([f["target"]["fails"] for f in got], [sensors.AUTH_THRESHOLD])
        self.assertNotIn("log_file", got[0]["target"])

    def test_access_takes_the_key_from_the_file(self):
        self.syslog(f"Accepted publickey for deploy from {IP} port {PORT} ssh2: ED25519 {self.FP}")
        authaudit.note(S, rec("PAM:session_open", "deploy", "success"))
        got = [f for f in sensors.read_auth_log() if f["kind"] == "login_users"]
        self.assertEqual([(f["access"]["fingerprint"], f["access"]["vouched"]) for f in got], [(self.FP, True)])
        self.assertEqual(self.notes, [("deploy", True)])

    def test_file_only_access_is_said_later_without_vouching(self):
        authaudit.note(A, rec("PAM:authentication", "deploy", "failed"))
        self.syslog(f"Accepted publickey for backup from {IP} port 5000 ssh2: ED25519 {self.FP}")
        self.assertEqual([f for f in sensors.read_auth_log() if f["kind"] == "login_users"], [])
        with mock.patch.object(authaudit, "FILE_WAIT_S", -1):
            got = [f for f in sensors.read_auth_log() if f["kind"] == "login_users"]
        self.assertEqual([f["target"]["user"] for f in got], [f"backup@{IP}"])
        self.assertNotIn("vouched", got[0]["access"])
        self.assertEqual(self.notes, [("backup", False)])

    def test_silent_audit_leaves_the_file(self):
        for i in range(sensors.AUTH_THRESHOLD):
            self.syslog(f"Failed password for user{i} from {IP} port {PORT + i} ssh2")
        got = [f for f in sensors.read_auth_log() if f["kind"] == "auth_bruteforce"]
        self.assertTrue(got and got[0]["target"]["log_file"])

    def test_sudo_and_su(self):
        me = os.getuid()
        name = __import__("pwd").getpwuid(me).pw_name
        authaudit.note(A, rec("PAM:authentication", "deploy", "failed"))
        self.kind[50] = "sudo"
        for _ in range(sensors.LOCAL_AUTH_THRESHOLD):
            authaudit.note(A, rec("PAM:authentication", name, "failed", pid=50, uid=me, exe="/usr/bin/sudo", addr="?"))
        with mock.patch.object(sensors, "_service_account", lambda u: False):
            got = [f for f in sensors.read_auth_log() if name in f["detail"]]
        self.assertEqual(len(got), 1)

    def test_journal_back(self):
        authaudit._state["sock"] = mock.Mock()
        with mock.patch.object(sensors, "_journal_sshd_lines", lambda: []):
            sensors.read_auth_log()
        self.assertFalse(authaudit.running())

    def back(self, *lines):
        """Lo que dice el barrido con journald otra vez, que repite lo escrito mientras no contestaba."""
        with mock.patch.object(sensors, "_journal_sshd_lines", lambda: list(lines)):
            return sensors.read_auth_log()

    def test_what_was_counted_is_not_counted_again(self):
        half = sensors.AUTH_THRESHOLD - 1
        for i in range(half):
            self.peer[PID + i] = (IP, PORT + i)
            self.kind[PID + i] = "ssh"
            authaudit.note(A, rec("PAM:authentication", f"user{i}", "failed", pid=PID + i))
        self.assertEqual([f for f in sensors.read_auth_log() if f["kind"] == "auth_bruteforce"], [])
        said = [f"Failed password for user{i} from {IP} port {PORT + i} ssh2" for i in range(half)]
        self.assertEqual([f for f in self.back(*said) if f["kind"] == "auth_bruteforce"], [])
        self.assertEqual(self.back(), [])
        more = self.back(f"Failed password for other from {IP} port {PORT + 90} ssh2")   # uno nuevo sí cuenta
        self.assertEqual([f["target"]["fails"] for f in more if f["kind"] == "auth_bruteforce"], [sensors.AUTH_THRESHOLD])

    def test_what_nobody_counted_counts(self):
        authaudit.note(A, rec("PAM:authentication", "deploy", "failed"))
        sensors.read_auth_log()
        said = [f"Failed password for user{i} from {IP} port {PORT + 1 + i} ssh2" for i in range(sensors.AUTH_THRESHOLD - 1)]
        got = [f for f in self.back(*said) if f["kind"] == "auth_bruteforce"]
        self.assertEqual([f["target"]["fails"] for f in got], [sensors.AUTH_THRESHOLD])

    def test_untold(self):
        self.peer[PID + 1] = None
        self.kind[PID + 1] = "ssh"
        self.lines((A, rec("PAM:authentication", "deploy", "failed")), (A, rec("PAM:authentication", "x", "failed", pid=PID + 1)),
                   (S, rec("PAM:session_open", "deploy", "success")))
        fail, other = f"Failed password for deploy from {IP} port {PORT} ssh2", f"Failed password for x from {IP} port 9 ssh2"
        key = f"Accepted publickey for deploy from {IP} port {PORT} ssh2: ED25519 {self.FP}"
        self.assertEqual(authaudit.untold(["Server listening", fail, key, other], 10.0), ["Server listening", key])
        self.assertEqual(authaudit.untold([fail, key], 11.0), [fail, key])
        self.lines((A, rec("PAM:authentication", "deploy", "failed")))
        self.assertEqual(authaudit.untold([], 20.0), [])
        self.assertEqual(authaudit.untold([fail], 21.0 + authaudit.BACK_S), [fail])


if __name__ == "__main__":
    unittest.main()

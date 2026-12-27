"""0.1.3 · libro de accesos (B50): cada acceso por SSH, entre lo que dice sshd, lo que ve el núcleo y lo que responde
la biblioteca de contraseñas. Aquí, con un /proc, un registro y una configuración de mentira: lo que cuadra calla, lo que
no se puede comprobar se cuenta y solo dos fuentes sanas que se contradicen dan un hallazgo."""
import base64
import hashlib
import math
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import memo  # noqa: E402
from arx.modules import accessbook as book  # noqa: E402
from arx.modules import accesskeys as keys  # noqa: E402
from arx.modules import baseline, burst, cryptprobe, doors, integrity, provenance, sensors, users  # noqa: E402

T0 = 10_000.0
LISTENER = 100
BLOB = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + b"k" * 32).decode()
BLOB2 = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + b"q" * 32).decode()


def fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


FP, FP2 = fingerprint(BLOB), fingerprint(BLOB2)


def event(what, pid, uid=0):
    data = struct.pack("=IIII", pid, pid, uid, uid) if what == book.EV_UID else struct.pack("=II", pid, pid)
    body = struct.pack("=IIIIHH", 1, 1, 0, 0, 40, 0) + struct.pack("=IIQ", what, 0, 0) + data.ljust(24, b"\0")
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


def fork(parent, child):
    body = struct.pack("=IIIIHH", 1, 1, 0, 0, 40, 0) + struct.pack("=IIQ", book.EV_FORK, 0, 0)
    body += struct.pack("=IIII", parent, parent, child, child).ljust(24, b"\0")
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


REAL = {"_journal": book._journal, "_oldest": book._oldest, "_limits": book._limits, "effective": keys.effective}


class World(unittest.TestCase):
    """Un servidor de mentira: procesos {pid: {comm, ppid, start, ses, uid, title, sshd, box}} y un registro."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.dir / "arx-state")})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(burst.reset)
        self.home = self.dir / "home"
        (self.home / ".ssh").mkdir(parents=True)
        self.now = T0
        self.epoch = time.time() - T0
        for mod in (book, keys):
            clock = mock.Mock(wraps=time)
            clock.time = self.wall
            p = mock.patch.object(mod, "time", clock)
            p.start()
            self.addCleanup(p.stop)
        self.procs = {LISTENER: dict(comm="sshd", ppid=1, start=50.0, ses=None, uid=0, sshd=True,
                                     title="sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups")}
        self.accounts = [{"name": n, "uid": u, "gid": u, "home": h, "shell": "/bin/bash"} for n, u, h in (
            ("root", 0, str(self.dir / "root")), ("ana", 1000, str(self.home)), ("sshd", 74, "/run/sshd"))]
        (self.dir / "root").mkdir()
        self.cfg = {"authorizedkeysfile": [".ssh/authorized_keys"], "usepam": ["yes"], "passwordauthentication": ["no"],
                    "kbdinteractiveauthentication": ["no"], "loglevel": ["INFO"]}
        self.journal, self.marks = [], []
        self.conf = self.dir / "sshd_config"
        self.conf.write_text("UsePAM yes\n")
        self.old(self.conf)
        self.limits = {"burst": 10000, "every": 30.0, "quiet": False}
        for obj, name, new in (
                (book, "_stat", self._stat), (book, "_session", lambda p: self.procs.get(p, {}).get("ses")),
                (book, "_uid", lambda p: self.procs.get(p, {}).get("uid")),
                (book, "_title", lambda p: self.procs.get(p, {}).get("title", "")),
                (book, "_is_sshd", lambda p: self.procs.get(p, {}).get("sshd", False)),
                (book, "_apart", lambda p: self.procs.get(p, {}).get("box", False)),
                (book, "_write_mark", self._mark), (book, "_journal", self._journal),
                (book, "_oldest", lambda: self.oldest), (book, "_limits", lambda: dict(self.limits)),
                (book, "_listeners", self._listeners), (cryptprobe, "boot_s", lambda: self.now),
                (cryptprobe, "ensure", lambda now=None: True), (cryptprobe, "stop", lambda why="": None),
                (cryptprobe, "lost", lambda: 0), (cryptprobe, "sift", lambda: None), (sensors, "journald", lambda: True),
                (sensors, "sshd_exes", lambda: ["/usr/sbin/sshd"]), (sensors, "AUTH_LOGS", [str(self.dir / "auth.log")]),
                (users, "read_passwd", lambda root="": self.accounts), (integrity, "SSHD_CONFIG", str(self.conf)),
                (integrity, "SSHD_DIR", str(self.dir)), (keys, "MOUNTINFO", str(self.dir / "mountinfo")),
                (keys, "FSTAB", str(self.dir / "fstab")), (keys, "PAM_DIR", str(self.dir / "pam.d")),
                (keys, "effective", lambda *a, **k: self.cfg)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.oldest = 0.0
        self.mark_lands = True
        book.reset()
        self.addCleanup(book.reset)
        book._start()
        self.now += 1000

    def wall(self):
        return self.epoch + self.now

    def old(self, *paths):
        """Escritos hace rato (el ctime no se puede fijar: se adelanta el margen de los que se miran)."""
        if not hasattr(self, "ages"):
            self.ages, self.wrote = set(), {}       # sin apuntar, escrito ahora mismo
            real_stat, real_lstat = os.stat, os.lstat

            def aged(real):
                def look(path, *a, **k):
                    st = real(path, *a, **k)
                    if not str(path).startswith(str(self.dir)):
                        return st
                    moved = -9999 if str(path) in self.ages else self.wrote.get(str(path), self.now - T0)
                    return mock.Mock(wraps=st, st_mode=st.st_mode, st_ctime=st.st_ctime + moved, st_uid=st.st_uid,
                                     st_mtime=st.st_mtime + moved, st_size=st.st_size, st_ino=st.st_ino,
                                     st_dev=st.st_dev, st_gid=st.st_gid)
                return look
            fake = mock.Mock(wraps=os)
            fake.path, fake.sep, fake.stat, fake.lstat = os.path, os.sep, aged(real_stat), aged(real_lstat)
            p = mock.patch.object(keys, "os", fake)
            p.start()
            self.addCleanup(p.stop)
        self.ages |= {str(p) for p in paths}

    def _stat(self, pid):
        p = self.procs.get(pid)
        return p and (p["comm"], p["ppid"], int(p["start"] * book.CLK))

    def _listeners(self):
        return [(p, d["start"], d["title"]) for p, d in self.procs.items() if "[listener]" in d["title"]]

    def _mark(self, token):
        self.marks.append(token)
        if self.mark_lands:
            self.log(1, f"checking that logins are being recorded {token}")
        return True

    def mono(self, boot):
        return boot - self.now + time.monotonic()

    def log(self, pid, msg, at=None, **more):
        self.journal.append({"_PID": str(pid), "_UID": "0", "MESSAGE": msg, "at": self.now if at is None else at, **more})

    def _journal(self, argv, timeout=0):
        want = {a.partition("=")[2] for a in argv if a.startswith("_PID=")}
        names = {a.partition("=")[2] for a in argv if a.startswith("SYSLOG_IDENTIFIER=sshd")}
        if "-n" in argv and not want:
            return [{**e, "__MONOTONIC_TIMESTAMP": self.mono(e["at"]) * 1e6} for e in self.journal][-int(argv[-1]):]
        return [{**e, "__MONOTONIC_TIMESTAMP": self.mono(e["at"]) * 1e6} for e in self.journal
                if e["_PID"] in want or e.get("SYSLOG_IDENTIFIER") in names or "checking" in e["MESSAGE"] or "MESSAGE_ID" in e]

    def connect(self, pid=500, uid=1000, ses=7, listener=LISTENER, tell=True, start=None):
        """Lo que se ve de un acceso normal: nace el sshd de la conexión, se identifica y nace el de la cuenta."""
        start = self.now if start is None else start
        base = dict(comm="sshd", start=start, sshd=True)
        self.procs[pid] = {**base, "ppid": listener or 1, "ses": None, "uid": 0, "title": "sshd: ana [priv]"}
        if tell:
            book.feed(event(book.EV_SID, pid))
        self.procs[pid]["ses"] = ses
        self.procs[pid + 1] = {**base, "ppid": pid, "ses": ses, "uid": uid, "title": "sshd: ana@pts/0"}
        if tell:
            book.feed(event(book.EV_UID, pid + 1, uid) if uid else event(book.EV_SID, pid + 1))

    def accepted(self, pid=500, user="ana", method="publickey", fp=FP, cert=None, at=None, port=4000, **kw):
        at = self.now if at is None else at
        text = f"Accepted {method} for {user} from 192.0.2.7 port {port} ssh2"
        self.log(pid, text, at)
        a = {"user": user, "origin": "192.0.2.7", "port": port, "method": method, "key_type": "ED25519",
             "fingerprint": fp if method == "publickey" else None, "cert": cert}
        kw = {"pid": pid, "mono": self.mono(at), "wall": self.wall() - (self.now - at), **kw}
        book.note_access(a, kw.pop("source", "journal"), **kw)

    def sweeps(self, n=4, step=6.0):
        out = []
        for _ in range(n):
            out += book.sweep()
            self.now += step
        return out

    def counts(self, rule):
        return book._st["counts"][rule]

    def authorize(self, text, name="authorized_keys"):
        path = self.home / ".ssh" / name
        path.write_text(text)
        self.old(path, path.parent)
        return path


class CoreTests(World):
    def test_recorded_login_matches(self):
        self.authorize(f"ssh-ed25519 {BLOB} ana@laptop\n")
        self.connect()
        self.accepted()
        self.assertEqual(self.sweeps(), [])
        self.assertEqual((self.counts("core")["ok"], self.counts("keys")["ok"]), (1, 1))
        self.assertEqual(self.marks, [])           # lo normal no escribe ni pregunta nada

    def test_session_without_a_login_is_reported_once(self):
        self.connect()
        self.log(500, "pam_unix(sshd:session): session opened for user ana(uid=1000) by (uid=0)")
        found = self.sweeps(6)
        self.assertEqual([f["kind"] for f in found], ["access_unlogged"])
        self.assertEqual((found[0]["sev"], found[0]["target"]["user"]), ("crit", "ana"))

    def test_session_with_no_line_at_all(self):
        self.connect(uid=0)
        self.assertEqual([f["kind"] for f in self.sweeps(6)], ["access_unlogged"])

    def test_no_line_at_all_and_a_log_that_may_have_lost_it(self):
        for name, change in (("rotated", lambda: setattr(self, "oldest", time.monotonic())),
                             ("limited", lambda: self.log(1, "Suppressed 9 messages", MESSAGE_ID=book.SUPPRESSED)),
                             ("limited", lambda: self.log(1, "Journal started", MESSAGE_ID=book.JOURNAL_START)),
                             ("limited", lambda: self.limits.update(burst=1)),
                             ("quiet", lambda: self.limits.update(quiet=True)),
                             ("quiet", lambda: self.cfg.update(loglevel=["ERROR"]))):
            with self.subTest(name):
                book.reset()
                book._st["born"] = T0
                self.connect(ses=int(self.now))
                change()
                self.assertEqual(self.sweeps(5), [])
                self.assertEqual(self.counts("core")["skipped"], {name: 1})
                self.oldest, self.cfg["loglevel"] = 0.0, ["INFO"]
                self.limits = {"burst": 10000, "every": 30.0, "quiet": False}
                self.journal.clear()
                self.now += 100

    def test_log_not_answering(self):
        self.mark_lands = False
        self.connect()
        self.assertEqual(self.sweeps(30), [])
        self.assertEqual(self.counts("core")["skipped"], {"nolog": 1})

    def test_the_record_comes_late(self):
        self.connect()
        at = self.now
        self.assertEqual(self.sweeps(2), [])
        self.log(500, "Accepted publickey for ana from 192.0.2.7 port 4000 ssh2", at)
        self.assertEqual(self.sweeps(3), [])
        self.assertEqual(self.counts("core")["ok"], 1)

    def test_connection_open_before_arx(self):
        self.connect(start=T0 - 60)
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(self.counts("core")["skipped"], {"older": 1})

    def test_sessions_that_are_not_of_sshd(self):
        for n, comm in enumerate(("cron", "systemd", "login", "gdm-session-wor", "sudo", "su", "cockpit-session")):
            self.procs[700 + n] = dict(comm=comm, ppid=1, start=self.now, ses=40 + n, uid=1000, title=comm)
            book.feed(event(book.EV_UID, 700 + n, 1000))
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(book._st["conns"], {})

    def test_sshd_of_an_account_or_of_a_container(self):
        self.connect(ses=30)
        self.procs[500]["uid"] = 1000
        self.now += 1
        book.reset()
        self.connect(pid=600, ses=31, tell=False)
        self.procs[600]["box"] = True
        book.feed(event(book.EV_UID, 601, 1000))
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(book._st["conns"], {})

    def brief(self, pid=500, ses=7, top_lives=True, login=True, orphan=False):
        """Una sesión que acaba antes de que se llegue a mirar el proceso de la cuenta."""
        book._in_use(self.now)
        self.connect(pid=pid, ses=ses, tell=False)
        for a, b in ((LISTENER, pid), (pid, pid + 1), (pid + 1, pid + 2)):
            book.feed(fork(a, b))
        if orphan:                    # acabando: su programa ya no se lee y su padre es init
            self.procs[pid + 1].update(comm="", title="", ppid=1, sshd=False)
        else:
            del self.procs[pid + 1]
        if not top_lives:
            del self.procs[pid]
        book.feed(event(book.EV_UID, pid + 1, 1000))
        book.feed(event(book.EV_SID, pid + 2))
        for gone in (pid + 2, pid + 1):
            book.feed(event(book.EV_EXIT, gone))
        if login:
            self.accepted(pid=pid)

    def test_a_session_that_ends_during_the_look(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        for n, lives in enumerate((True, False)):
            with self.subTest(lives):
                self.brief(pid=500 + 10 * n, ses=7 + n, top_lives=lives, orphan=True)
                self.assertEqual(self.sweeps(), [])
                self.assertEqual((self.counts("core")["ok"], self.counts("core")["skipped"]), (n + 1, {}))

    def test_a_session_shorter_than_the_look(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        for n, lives in enumerate((True, False)):
            with self.subTest(lives):
                self.brief(pid=500 + 10 * n, ses=7 + n, top_lives=lives)
                self.assertEqual(self.sweeps(), [])
                self.assertEqual((self.counts("core")["ok"], self.counts("core")["skipped"]), (n + 1, {}))
        self.assertNotIn(501, book._kin)

    def test_a_short_session_without_a_login(self):
        self.brief(login=False)
        self.assertEqual([f["kind"] for f in self.sweeps(6)], ["access_unlogged"])

    def test_a_gone_connection_that_may_not_have_been_a_login(self):
        self.brief(login=False, top_lives=False)
        self.assertEqual(self.sweeps(6), [])
        self.assertEqual(self.counts("core")["skipped"], {"unread": 1})

    def test_what_an_account_runs_is_not_followed(self):
        book._in_use(self.now)
        self.connect(tell=False)
        for a, b in ((LISTENER, 500), (500, 501), (501, 502), (502, 503), (503, 504), (1, 505)):
            book.feed(fork(a, b))
        self.assertEqual(set(book._kin), {500, 501, 502})
        book.feed(fork(1, 500))                    # el número de otro que ya acabó
        self.assertNotIn(500, book._kin)

    def test_a_login_whose_session_was_not_seen_is_counted(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        self.accepted(pid=900)
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(self.counts("core")["skipped"], {"deaf": 1})
        book.feed(fork(1, 2))
        self.accepted(pid=901, port=4001)
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(self.counts("core")["skipped"], {"deaf": 1, "unread": 1})

    def test_unauthenticated_connections_are_not_sessions(self):
        for pid in range(800, 860, 2):
            self.procs[pid] = dict(comm="sshd", ppid=LISTENER, start=self.now, ses=None, uid=0, sshd=True,
                                   title="sshd: bob@corp [priv]")
            self.procs[pid + 1] = dict(self.procs[pid], ppid=pid, uid=74, title="sshd: bob@corp [net]")
            book.feed(event(book.EV_SID, pid))
            book.feed(event(book.EV_UID, pid + 1, 74))
        self.assertEqual(self.sweeps(3), [])
        for pid in range(800, 860):
            del self.procs[pid]
        self.assertEqual(self.sweeps(2), [])
        self.assertEqual((book._st["conns"], len(book._st["weak"])), ({}, 0))

    def test_key_command_child_is_not_a_session(self):
        self.procs[500] = dict(comm="sshd", ppid=LISTENER, start=self.now, ses=None, uid=0, sshd=True, title="sshd: x")
        self.procs[501] = dict(self.procs[500], ppid=500, uid=65534)
        book.feed(event(book.EV_UID, 501, 65534))
        del self.procs[501]
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(book._st["conns"], {})

    def test_several_sessions_over_one_connection(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        self.connect()
        self.accepted()
        self.sweeps(2)
        self.procs[510] = dict(self.procs[501], ppid=501, start=self.now)
        book.feed(event(book.EV_SID, 510))
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(self.counts("core")["ok"], 1)

    def test_sshd_restarted_from_a_login_keeps_its_session_number(self):
        self.procs[LISTENER]["ses"] = 3
        self.procs[500] = dict(comm="sshd", ppid=LISTENER, start=self.now, ses=3, uid=0, sshd=True,
                               title="sshd: ana [priv]")
        book.feed(event(book.EV_SID, 500))
        self.assertEqual(self.sweeps(), [])
        self.assertEqual(book._st["conns"], {})

    def test_socket_activated_sshd(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        del self.procs[LISTENER]
        self.connect(listener=None)
        self.accepted()
        self.assertEqual(self.sweeps(), [])
        self.assertEqual((self.counts("core")["ok"], self.counts("keys")["ok"]), (1, 1))

    def test_two_hundred_logins_in_a_minute(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        found = []
        for n in range(200):
            pid = 2000 + 2 * n
            self.connect(pid=pid, ses=100 + n)
            self.accepted(pid=pid, port=5000 + n)
            self.now += 0.3
            if n % 20 == 19:
                del self.procs[pid], self.procs[pid + 1]
                found += book.sweep()
        found += self.sweeps(4)
        self.assertEqual(found, [])
        self.assertEqual((self.counts("core")["ok"], self.counts("keys")["ok"]), (200, 200))
        self.assertEqual(self.counts("core")["skipped"], {})

    def test_only_a_log_file(self):
        log = self.dir / "auth.log"
        log.write_text("")
        with mock.patch.object(sensors, "journald", lambda: False), \
                mock.patch.object(book, "_write_mark", lambda t: bool(log.open("a").write(f"x arx-access[1]: {t}\n"))):
            self.connect()
            self.assertEqual(self.sweeps(), [])
            self.assertEqual(self.counts("core")["skipped"], {"unverified": 1})
            self.connect(pid=600, ses=8)
            with log.open("a") as f:
                f.write("h sshd[600]: Accepted password for ana from 192.0.2.7 port 1 ssh2\n")
            self.assertEqual(self.sweeps(), [])
            self.assertEqual(self.counts("core")["ok"], 1)
            self.connect(pid=700, ses=9)
            with log.open("a") as f:
                f.write("h sshd[700]: pam_unix(sshd:session): session opened for user ana\n")
            self.assertEqual(self.sweeps(), [])           # aún no se ha leído ahí ninguna entrada de este sshd
            self.assertEqual(self.counts("core")["skipped"], {"unverified": 2})
            self.accepted(pid=None, mono=None, source="file")
            self.now += 60
            for pid, changed, kinds in ((800, self.now - 100, ["access_unlogged"]), (900, self.now + 50, [])):
                self.connect(pid=pid, ses=pid)
                with log.open("a") as f:
                    f.write(f"h sshd[{pid}]: pam_unix(sshd:session): session opened for user ana\n")
                with mock.patch.object(keys, "conf_time", lambda *a, at=self.wall() - self.now + changed: at):
                    self.assertEqual([f["kind"] for f in self.sweeps()], kinds)

    def test_a_reader_never_waits_for_the_sweep(self):
        with book._lock:
            self.connect()
            self.accepted()
        self.assertGreater(len(book._inbox), 0)

    def test_other_messages_cost_nothing(self):
        with mock.patch.object(book, "_look", side_effect=AssertionError):
            book.feed(event(0x2, 5))
            book.feed(event(book.EV_UID, 5, 0))
            book.feed(b"")
            book.feed(b"\0" * 80)


class KeyTests(World):
    def judge(self, **kw):
        self.accepted(**kw)
        return self.sweeps(2)

    def edited_a_while_ago(self):
        """Cambiada después de arrancar sshd y antes del acceso: el que corre puede seguir con la de antes."""
        self.ages.discard(str(self.conf))
        self.wrote[str(self.conf)] = self.now - T0
        self.now += 60
        return {}

    def test_key_of_nobody_is_reported(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        found = self.judge(fp=FP2)
        self.assertEqual([f["kind"] for f in found], ["access_key_unknown"])
        self.assertIn(FP2, found[0]["detail"])

    def test_certificates(self):
        ca = {"id": "x", "serial": 1, "ca_type": "ED25519", "ca_fingerprint": FP2}
        (self.dir / "ca.pub").write_text(f"ssh-ed25519 {BLOB2} ca\n")
        self.old(self.dir / "ca.pub")
        self.cfg["trustedusercakeys"] = [str(self.dir / "ca.pub")]
        self.assertEqual(self.judge(cert=ca), [])
        self.assertEqual(self.counts("keys")["ok"], 1)
        self.cfg["trustedusercakeys"] = ["none"]
        self.authorize(f"cert-authority ssh-ed25519 {BLOB2}\n")
        self.assertEqual(self.judge(cert=ca, pid=501), [])
        self.authorize(f"ssh-ed25519 {BLOB2}\n")         # la autoridad como llave normal no firma a nadie
        self.assertEqual([f["kind"] for f in self.judge(cert=ca, pid=502)], ["access_key_unknown"])

    def test_what_cannot_be_checked_is_counted_not_reported(self):
        path = self.authorize(f"ssh-ed25519 {BLOB}\n")
        cases = {
            "nofp": lambda: {"fp": "MD5:00:11"},
            "notlocal": lambda: {"user": "ldapuser"},
            "unverified": lambda: {"source": "audit"},
            "before": lambda: {"at": T0 - 5},
            "clock": lambda: {"wall": self.wall() - 3600},
            "match": lambda: self.conf.write_text("Match LocalPort 2222\n AuthorizedKeysFile /x\n") and {},
            "reload": self.edited_a_while_ago,
        }
        for n, (why, prepare) in enumerate(cases.items()):
            with self.subTest(why):
                before = dict(self.counts("keys")["skipped"])
                kw = {"fp": FP2, "pid": 900 + n, **prepare()}
                self.assertEqual(self.judge(**kw), [])
                self.assertEqual(self.counts("keys")["skipped"].get(why, 0), before.get(why, 0) + 1)
                self.conf.write_text("UsePAM yes\n")
                self.old(self.conf)
        self.ages.discard(str(path))                     # Ansible quitó la llave justo después de entrar
        self.assertEqual(self.judge(fp=FP2, pid=950), [])
        self.assertEqual(self.counts("keys")["skipped"].get("changed"), 1)

    def test_key_in_a_place_set_with_an_option(self):
        other = self.dir / "keys-ana"
        other.write_text(f"ssh-ed25519 {BLOB2}\n")
        self.old(other)
        self.procs[LISTENER]["title"] = \
            f"sshd: /usr/sbin/sshd -D -o AuthorizedKeysFile={self.dir}/keys-%u [listener] 0 of 10-100 startups"
        with mock.patch.object(keys, "effective", lambda opts=(), *a: {
                "authorizedkeysfile": [f"{self.dir}/keys-%u"]} if opts else self.cfg):
            self.assertEqual(self.judge(fp=FP2), [])
        self.assertEqual(self.counts("keys")["ok"], 1)

    def test_keys_from_a_command(self):
        self.cfg.update(authorizedkeyscommand=["/usr/bin/keys %u %f"], authorizedkeyscommanduser=["ana"])
        self.authorize("")
        asked = []

        def run(argv, **kw):
            asked.append((argv, kw["user"]))
            return mock.Mock(returncode=0, stdout=self.answer)
        with mock.patch.object(keys.runcmd, "run", run), mock.patch.object(keys.runcmd, "chain_writers", lambda p: []):
            self.answer = f"ssh-ed25519 {BLOB2}\n"
            self.assertEqual(self.judge(fp=FP2), [])
            self.assertEqual(asked, [(["/usr/bin/keys", "ana", FP2], 1000)])
            self.answer = ""
            self.assertEqual(self.judge(fp=FP2, pid=501), [])
            self.assertEqual(self.counts("keys")["skipped"], {"command": 1})
            self.answer = f"ssh-ed25519 {BLOB}\n"
            self.assertEqual([f["kind"] for f in self.judge(fp=FP2, pid=502)], ["access_key_unknown"])

    def test_type_of_the_key_as_sshd_names_it(self):
        acc, base = self.accounts[1], {"fingerprint": FP}
        for named, whole in (("ED25519", "ssh-ed25519"), ("RSA", "ssh-rsa"),
                             ("ED25519-SK", "sk-ssh-ed25519@openssh.com"),
                             ("ECDSA-SK", "sk-ecdsa-sha2-nistp256@openssh.com")):
            self.assertEqual(keys._command_argv("/k %u %t", acc, {**base, "key_type": named}), ["/k", "ana", whole])
        for other in ({"key_type": "ECDSA"}, {}, {"key_type": "ED25519", "cert": {"id": "x"}}):
            self.assertIsNone(keys._command_argv("/k %u %t", acc, {**base, **other}))
            self.assertEqual(keys._command_argv("/k %u", acc, {**base, **other}), ["/k", "ana"])

    def test_authorities_in_a_path_relative_to_the_configuration(self):
        (self.dir / "ca.pub").write_text(f"ssh-ed25519 {BLOB2} ca\n")
        self.old(self.dir / "ca.pub")
        self.authorize("")
        self.cfg["trustedusercakeys"] = ["ca.pub"]
        cert = {"id": "x", "serial": 1, "ca_type": "ED25519", "ca_fingerprint": FP2}
        self.assertEqual(self.judge(cert=cert), [])
        self.assertEqual(self.counts("keys")["ok"], 1)
        other = {**cert, "ca_fingerprint": "SHA256:other"}
        self.assertEqual([f["kind"] for f in self.judge(cert=other, pid=501)], ["access_key_unknown"])

    def test_home_that_is_mounted_with_the_session(self):
        self.authorize("")
        info, fstab = Path(keys.MOUNTINFO), Path(keys.FSTAB)
        row = f"30 1 8:1 / {self.home} rw - {{}} /dev/x rw\n"
        listed = f"/dev/x {self.home} ext4 defaults 0 2\n"
        folder = self.home / ".ecryptfs"
        Path(keys.PAM_DIR).mkdir()
        pam = Path(keys.PAM_DIR, "common-session")
        cases = ((row.format("ext4"), listed, "", 1), ("", "", "# session optional pam_mount.so\n", 1),
                 (row.format("ext4"), "", "", 0), ("", listed, "", 0), (row.format("fuse.gocryptfs"), listed, "", 0),
                 (row.format("ecryptfs"), listed, "", 0), ("", "", "session optional pam_mount.so\n", 0),
                 ("", "", "", 0))
        for n, (now, table, stack, found) in enumerate(cases):
            with self.subTest(n):
                info.write_text(now)
                fstab.write_text(table)
                pam.write_text(stack)
                if n == len(cases) - 1:
                    folder.mkdir()
                self.assertEqual(len(self.judge(fp=FP2, pid=900 + n)), found)
        self.assertEqual(self.counts("keys")["skipped"], {"mounted": 6})

    def test_home_on_a_mount_that_was_there_before_the_connection(self):
        """Fuera de fstab (un conjunto de ZFS, un /home aparte que monta systemd)."""
        self.authorize("")
        info = Path(keys.MOUNTINFO)
        root, run = "22 1 8:1 / / rw - ext4 /dev/x rw\n", "31 22 0:40 / /run/user/0 rw - tmpfs tmpfs rw\n"
        home = f"30 22 0:39 / {self.home} rw - zfs tank/home/ana rw\n"
        steps = ((root + home, 0),               # aparece entre el barrido anterior y este
                 (root + home, 1), (root + home + run, 1),
                 (root + run + home, 0),         # se ha vuelto a montar, con el mismo número
                 (root + run + home, 1),
                 (root + run + home.replace("30 ", "33 "), 0), (root + run, 1), (root + run + home, 0))
        info.write_text(root)
        self.sweeps(1)
        for n, (table, found) in enumerate(steps):
            with self.subTest(n):
                self.now += 60
                self.connect(pid=900 + 10 * n)
                info.write_text(table)
                self.accepted(pid=900 + 10 * n, fp=FP2)
                self.assertEqual(len([f for f in self.sweeps(2) if f["kind"] == "access_key_unknown"]), found)
        self.assertEqual(self.counts("keys")["skipped"], {"mounted": 4})

    def test_options_of_the_running_sshd(self):
        self.assertEqual(keys.options("sshd: /usr/sbin/sshd -D -oLogLevel=ERROR -f /etc/x -p 22 -4q [listener] 0 of 1"),
                         (("-o", "LogLevel=ERROR", "-f", "/etc/x"), {"D", "o", "f", "p", "4", "q"}))
        self.assertEqual(keys.options("/usr/sbin/sshd -D")[0], ())


class NothingIsLostTests(World):
    def program(self, body):
        """Todos los programas a los que se pregunta son este guion."""
        path = self.dir / "program"
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)
        for obj, name, new in ((book.runcmd, "prepare", lambda argv, env=None: (str(path), dict(os.environ))),
                               (keys, "SWEEP_BUDGET_S", 0.6), (keys, "SHORT_S", 0.1),
                               *((book, n, REAL[n]) for n in ("_journal", "_oldest", "_limits"))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def timed(self, n):
        out, worst = [], 0.0
        for _ in range(n):
            begun = time.monotonic()
            out += self.sweeps(1)
            worst = max(worst, time.monotonic() - begun)
        self.assertLess(worst, 1.5)
        return out

    def test_a_log_that_never_answers_does_not_hold_the_sweep(self):
        self.program("sleep 20")
        for n in range(3):
            self.connect(pid=500 + 10 * n, ses=7 + n)
        self.assertEqual(self.timed(25), [])
        self.assertEqual(self.counts("core")["skipped"], {"nolog": 3})
        self.assertRaises(keys.Late, book._journal, [])        # y se le deja en paz un rato
        book._st["rest"] = 0.0
        keys.begin()
        self.assertRaises(keys.Late, book._oldest)
        book._st["rest"] = 0.0
        keys.begin()
        self.assertRaises(keys.Late, book._limits)

    def test_sshd_that_never_answers_does_not_hold_the_sweep(self):
        self.program("sleep 20")
        with mock.patch.object(keys, "effective", REAL["effective"]), \
                mock.patch.object(keys, "signature", lambda opts=(): (("sshd_config", None),)):
            for n in range(5):
                self.accepted(pid=900 + n, fp=FP2, port=n)
            self.assertEqual(self.timed(25), [])
        self.assertEqual(self.counts("keys")["skipped"], {"noconfig": 5})

    def test_a_log_that_answers_before_the_deadline(self):
        self.program("echo '{\"__MONOTONIC_TIMESTAMP\":\"5000000\"}'; exec sleep 20")
        self.assertEqual(book._oldest(), 5.0)

    def test_a_slow_log_goes_one_step_further_each_time(self):
        left = []

        def once(real):
            def ask(*a):
                if not left:
                    raise keys.Late("nolog")
                left.pop()
                return real(*a)
            return ask
        self.connect()
        out = []
        with mock.patch.object(book, "_journal", once(self._journal)), \
                mock.patch.object(book, "_oldest", once(lambda: 0.0)), \
                mock.patch.object(book, "_limits", once(lambda: dict(self.limits))):
            for n in range(8):
                left[:] = [1]
                got = self.sweeps(1)
                out += [(n, f["kind"]) for f in got]
        self.assertEqual(out, [(5, "access_unlogged")])        # la línea, el registro, los topes, lo antiguo y el resto
        self.assertIsNone(book._st["asked"])

    def test_a_finding_outlives_a_disk_that_does_not_take_the_state(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        self.accepted(fp=FP2)
        with mock.patch.object(book.config, "write_json", side_effect=OSError(28, "No space left on device")):
            self.assertEqual([f["kind"] for f in self.sweeps(3)], ["access_key_unknown"])

    def test_an_access_that_cannot_be_judged_does_not_take_the_others_with_it(self):
        self.authorize(f"ssh-ed25519 {BLOB}\n")
        real = keys.judge

        def judge(a, *rest):
            if a["port"] == 2:
                raise ValueError("x")
            return real(a, *rest)
        for n in (1, 2, 3):
            self.accepted(pid=900 + n, fp=FP2, port=n)
        with mock.patch.object(keys, "judge", judge):
            found = self.sweeps(3)
            self.assertEqual([f["target"]["pid"] for f in found], [901, 903])
            self.assertEqual(self.sweeps(25), [])
        self.assertEqual((self.counts("keys")["bad"], self.counts("keys")["skipped"]), (2, {"error": 1}))

    def test_the_same_with_the_sessions(self):
        real = book._quiet
        for n in range(3):
            self.connect(pid=500 + 10 * n, ses=7 + n)
        with mock.patch.object(book, "_quiet", lambda c, f: real(c, f) if c["pid"] != 510 else 1 / 0):
            self.assertEqual(sorted(f["target"]["pid"] for f in self.sweeps(25)), [500, 520])
        self.assertEqual(self.counts("core")["skipped"], {"error": 1})

    def test_a_slow_package_list_is_read_in_the_next_sweep(self):
        gate, asked = threading.Event(), []

        def owner(path):
            asked.append(path)
            gate.wait(10)
            return "libpam-x"

        self.addCleanup(gate.set)
        with mock.patch.object(keys, "SWEEP_BUDGET_S", 0.6), mock.patch.object(keys, "SHORT_S", 0.1), \
                mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", owner):
            for _ in range(3):
                keys.begin()
                book._forget_owners()
                begun = time.monotonic()
                self.assertRaises(keys.Late, book._of_a_package, {"/lib/x.so"})
                self.assertRaises(keys.Late, book._of_a_package, {"/lib/x.so"})       # ni un segundo turno
                self.assertLess(time.monotonic() - begun, 1.5)
            self.assertEqual(asked, ["/lib/x.so"])                 # una sola pregunta, la primera
            gate.set()
            book._st["owners"][frozenset({"/lib/x.so"})]["done"].wait(5)
            keys._sweep["spent"] = 99.0                             # contestada, no gasta plazo
            self.assertTrue(book._of_a_package({"/lib/x.so"}))
            keys.begin()
            with mock.patch.object(provenance, "package_of", mock.Mock(side_effect=provenance.NoAnswer)):
                self.assertRaises(keys.Late, book._of_a_package, {"/lib/y.so"})
            with mock.patch.object(provenance, "package_of", lambda p: None):
                self.assertRaises(keys.Late, book._of_a_package, {"/lib/y.so"})
                book._forget_owners()                               # quien no contestó, se le pregunta otra vez
                self.assertFalse(book._of_a_package({"/lib/y.so"}))
            book._forget_owners()
            self.assertEqual(list(book._st["owners"]), [frozenset({"/lib/x.so"})])

    def test_nothing_that_fails_gets_out_of_the_sweep(self):
        self.connect()
        self.accepted(fp=FP2)
        for name in ("_probe", "_take_one", "_settle", "_unseen", "_save", "_judge_core", "_judge_keys", "_judge_crypt"):
            with self.subTest(name), mock.patch.object(book, name, mock.Mock(side_effect=ValueError, __name__=name)):
                book.sweep()
        with mock.patch.object(cryptprobe, "lost", mock.Mock(side_effect=OSError, __name__="lost")):
            book.sweep()
        self.assertIsNotNone(book._st["lost_at"])


COMMON = ("auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n"
          "auth required pam_permit.so\nauth optional pam_cap.so\n")


class CryptTests(World):
    def setUp(self):
        super().setUp()
        self.cfg["passwordauthentication"] = ["yes"]
        self.hash = "$y$j9T$" + "a" * 60
        self.covered = True
        shadow = mock.patch.object(book, "_stored", lambda u: {"ana": self.hash}.get(u))
        real = os.stat
        fake = mock.patch.object(book.os, "stat", lambda p, *a, **k: mock.Mock(st_ctime=self.shadow_time)
                                 if str(p) == "/etc/shadow" else real(p, *a, **k))
        self.shadow_time = 0.0
        self.gave = []
        self.outside, self.asks = (None, []), False
        for p in (shadow, fake, mock.patch.object(cryptprobe, "active", lambda: True),
                  mock.patch.object(cryptprobe, "covered", lambda at: self.covered),
                  mock.patch.object(cryptprobe, "self_test", lambda: self.covered),
                  mock.patch.object(cryptprobe, "answers", lambda: list(self.gave)),
                  mock.patch.object(cryptprobe, "answered", lambda f, pids, since, got, until=None: any(
                      f == g and since <= at <= until for g, at in got)),
                  mock.patch.object(book, "outside_authority", lambda env=None, opts=(), since=0, said=None:
                                    ("external" if said("winbind") else None, []) if self.asks else self.outside)):
            p.start()
            self.addCleanup(p.stop)

    def told(self, *lines, pid=500, opened=True, **more):
        """Entra alguien con contraseña mientras contesta el servicio de un módulo, que escribe `lines` (pid, texto)."""
        self.asks = True
        self.log(pid, "Accepted password for ana from 1.2.3.4 port 5 ssh2", **more)
        for who, text in lines:
            self.log(who, text, SYSLOG_IDENTIFIER="sshd")
        if opened:
            self.log(pid, "pam_unix(sshd:session): session opened for user ana(uid=1000) by (uid=0)")
        before = dict(self.counts("crypt")["skipped"])
        found = [f["kind"] for f in self.enter(pid=pid)]
        return found or {k: n for k, n in self.counts("crypt")["skipped"].items() if n != before.get(k)}

    def test_a_module_that_writes_down_who_it_accepts(self):
        yes, no = "pam_winbind(sshd:auth): user 'ana' granted access", "pam_winbind(sshd:auth): user 'ana' denied access"
        bad = ["access_password_unmatched"]
        self.assertEqual(self.told(), bad)                                  # no dijo nada: no fue él
        self.assertEqual(self.told((510, no), pid=510), bad)
        self.assertEqual(self.told((520, yes), pid=520), {"external": 1})
        self.assertEqual(self.told((9999, yes), pid=530), {"external": 2})   # no se sabe de quién es ese proceso
        self.journal.clear()
        self.now += 300
        self.born(541, self.now - 3)
        self.assertEqual(self.told((541, yes), pid=540), bad)                # el de otra conexión
        self.assertNotIn("told", book._st["recent"][-1])

    def test_a_log_that_cannot_tell_what_the_module_wrote(self):
        self.limits["quiet"] = True
        self.assertEqual(self.told(), {"external": 1})
        self.limits["quiet"] = False
        self.now += 300
        self.log(1, "Suppressed 20 messages", MESSAGE_ID=book.SUPPRESSED)
        self.assertEqual(self.told(pid=510), {"external": 2})
        self.journal.clear()
        self.oldest = self.mono(self.now)
        self.assertEqual(self.told(pid=520, opened=False), {"external": 3})   # no conserva el principio
        with mock.patch.object(book, "_journal", lambda argv: None):
            self.assertEqual(self.told(pid=530), {"external": 4})
        with mock.patch.object(book, "_journal", mock.Mock(side_effect=keys.Late("nolog"))):
            self.assertEqual(self.told(pid=540), {})                          # se mira otra vez
        self.oldest = 0.0
        self.assertEqual([f["kind"] for f in self.sweeps(2)], ["access_password_unmatched"])

    def test_a_probe_test_that_does_not_finish_is_repeated(self):
        answers = [subprocess.TimeoutExpired("x", 1), keys.Late("noprobe"), True]
        with mock.patch.object(cryptprobe, "self_test", mock.Mock(side_effect=answers)):
            self.assertEqual(self.enter(), [])
            self.assertEqual(self.counts("crypt")["skipped"], {})
            self.assertEqual([f["kind"] for f in self.sweeps(2)], ["access_password_unmatched"])

    def enter(self, lasted=2.0, **kw):
        if lasted and kw.get("pid", 500):
            self.born(kw.get("pid", 500), self.now - lasted)
        self.accepted(method=kw.pop("method", "password"), **kw)
        return self.sweeps(2)

    def born(self, pid, at):
        """La conexión nace (se ve nacer) y acaba antes de que nadie mire su /proc."""
        book._kin_st["ears"] = frozenset({LISTENER})
        now, self.now = self.now, at
        book.feed(fork(LISTENER, pid))
        self.now = now
        book.feed(event(book.EV_EXIT, pid))

    def test_asked_for_since_the_connection_was_born(self):
        self.gave = [(self.hash.encode(), self.now - 400)]          # con más tiempo de espera del de serie
        self.assertEqual(self.enter(lasted=500), [])
        self.assertEqual(self.counts("crypt")["ok"], 1)
        self.assertEqual(len(self.enter(lasted=300, pid=501)), 1)   # la respuesta es de antes: de otra conexión

    def test_first_logins_after_the_probe_is_put(self):
        put = self.now
        with mock.patch.object(cryptprobe, "covered", lambda since: since >= put):
            self.now += 3
            self.assertEqual(self.enter(lasted=4), [])              # nació antes que la sonda
            self.now += 1
            self.assertEqual(len(self.enter(lasted=2, pid=501)), 1)
        self.assertEqual(self.counts("crypt")["skipped"], {"noprobe": 1})

    def test_a_connection_nobody_saw_begin(self):
        self.assertEqual(self.enter(lasted=0), [])
        self.born(501, self.now + 5)                                # otra, después, con el mismo número
        self.assertEqual(self.enter(lasted=0, pid=501), [])
        self.assertEqual(self.counts("crypt")["skipped"], {"unborn": 2})
        self.connect(pid=502, start=self.now - 1)                   # aún está
        self.assertEqual(len(self.enter(lasted=0, pid=502)), 1)

    def test_right_password(self):
        self.gave = [(self.hash.encode(), self.now - 1)]
        self.assertEqual(self.enter(), [])
        self.gave = [(self.hash.encode(), self.now - 1)]
        self.assertEqual(self.enter(method="keyboard-interactive/pam", pid=501), [])
        self.assertEqual(self.counts("crypt")["ok"], 2)

    def test_password_the_library_never_matched(self):
        self.gave = [(b"$y$j9T$" + b"b" * 60, self.now - 1)]
        self.outside = (None, ["pam_extra"])
        found = self.enter()
        self.assertEqual([f["kind"] for f in found], ["access_password_unmatched"])
        self.assertIn("pam_extra", found[0]["detail"])
        self.assertNotIn("$y$", repr(found) + repr(book._st["counts"]))

    def test_locked_account_that_gets_in(self):
        self.hash = "!*"
        self.assertEqual([f["kind"] for f in self.enter()], ["access_password_unmatched"])

    def test_not_checked(self):
        self.outside = ("external", [])
        self.assertEqual(self.enter(), [])
        self.outside, self.covered = (None, []), False
        self.assertEqual(self.enter(pid=501), [])
        self.covered, self.shadow_time = True, self.wall() + 60
        self.assertEqual(self.enter(pid=502), [])
        self.shadow_time = 0.0
        self.assertEqual(self.enter(pid=503, user="ldapuser"), [])
        self.assertEqual(self.enter(pid=None, mono=None, source="file"), [])
        self.hash = "$1$abc$def"
        self.assertEqual(self.enter(pid=505), [])
        self.assertEqual(self.counts("crypt")["skipped"], {"external": 1, "noprobe": 1, "changed": 1, "notlocal": 1,
                                                           "unverified": 1, "form": 1})

    def test_probe_follows_the_options_of_the_running_sshd(self):
        asked = []
        with mock.patch.object(keys, "effective", lambda opts=(), *a: {
                "passwordauthentication": ["yes" if opts else "no"]}), \
                mock.patch.object(cryptprobe, "ensure", lambda now=None: asked.append("on")), \
                mock.patch.object(cryptprobe, "stop", lambda why="": asked.append("off")):
            book.sweep()
            self.procs[LISTENER].update(start=60.0, title="sshd: /usr/sbin/sshd -o PasswordAuthentication=yes "
                                                          "[listener] 0 of 10-100 startups")
            self.now += 61
            book.sweep()
        self.assertEqual(asked, ["off", "on"])

    def test_status_lines(self):
        self.gave = [(self.hash.encode(), self.now - 1)]
        self.enter()
        lines = book.lines()
        self.assertEqual(len(lines), 3)
        self.assertIn("1", lines[2])
        self.assertEqual(book.lines({}), [])

    def test_status_of_another_shape(self):
        for st in ([], "x", {"rules": 5}, {"rules": []}):
            self.assertEqual(book.lines(st), [])
        for keys_rule in (5, {"ok": "x", "skipped": 3}, {"skipped": {"uid": "x"}}):
            self.assertIn("0", book.lines({"rules": {"keys": keys_rule}})[0])
        text = book.lines({"rules": {"keys": {"ok": 1, "skipped": {"other": 7}}}})[0]
        self.assertIn("7", text)
        self.assertNotRegex(text, r":\s*$")

    def test_everything_pam_reads_counts_as_its_configuration(self):
        with tempfile.TemporaryDirectory() as d:
            conf = tuple(f"{d}/{n}" for n in ("etc", "usr", "pam.conf"))
            os.makedirs(conf[0])
            os.makedirs(conf[1])
            real = os.stat
            for path in (*conf, f"{conf[0]}/sshd", f"{conf[1]}/sshd"):
                if not os.path.exists(path):
                    Path(path).write_text("")
                fake = lambda p, *a, top=path, **k: \
                    mock.Mock(st_ctime=9e9 if str(p) == top else 5.0, st_mode=real(p).st_mode)  # noqa: E731
                with self.subTest(path), mock.patch.object(book, "PAM_CONF", conf), \
                        mock.patch.object(book.os, "stat", fake):
                    self.assertEqual(book._pam_time(), 9e9)


class PamTests(unittest.TestCase):
    def outside(self, sshd, packaged=("pam_sss", "pam_oath"), cfg=None, served=None, since=100.0,
                sealed=None, said=None, conf=None):
        """`served`: hasta cuándo contestó cada servicio; `sealed`: {módulo: lo que había al sellar}."""
        with tempfile.TemporaryDirectory() as d:
            for f in ("etc/pam.d", "lib/security", "run"):
                os.makedirs(f"{d}/{f}")
            Path(d, "etc/pam.d/sshd").write_text(sshd)
            Path(d, "etc/pam.d/common-auth").write_text(COMMON)
            if conf is not None:
                os.makedirs(f"{d}/etc/security")
                Path(d, "etc/security/pam_winbind.conf").write_text(conf)
            for m in ("unix", "deny", "permit", "cap", "sss", "winbind", "oath", "extra", "succeed_if", "env",
                      "faillock"):
                Path(d, f"lib/security/pam_{m}.so").write_text("")
            with mock.patch.object(keys, "effective", lambda *a, **k: cfg or {"usepam": ["yes"]}), \
                    mock.patch.object(keys, "says", lambda *a, **k: set()), \
                    mock.patch.dict(book._st, served={"sss": 0.0, "winbind": 0.0, **(served or {})}), \
                    mock.patch.object(provenance, "available", lambda: True), \
                    mock.patch.object(provenance, "package_of", lambda p: "x" if Path(p).stem in packaged else None), \
                    mock.patch.object(baseline, "load", lambda: None if sealed is None else {"integrity_files": {
                        os.path.realpath(f"{d}/lib/security/pam_{m}.so"):
                            {"g": "pam_modules_local", "sha": hashlib.sha256(was).hexdigest()}
                        for m, was in sealed.items()}}):
                return book.outside_authority(doors.Env(root=d), since=since, said=said)

    def test_only_the_local_password_can_pass(self):
        self.assertEqual(self.outside("@include common-auth\n"), (None, []))
        self.assertEqual(self.outside("auth required pam_env.so\nauth required pam_faillock.so preauth\n"
                                      "auth sufficient pam_unix.so\nauth required pam_deny.so\n"), (None, []))
        self.assertEqual(self.outside("", cfg={"usepam": ["no"]}), (None, []))
        self.assertEqual(self.outside("auth required pam_oath.so\n@include common-auth\n"), (None, []))

    def test_another_one_can(self):
        self.assertEqual(self.outside("auth sufficient pam_oath.so\n@include common-auth\n")[0], "external")
        self.assertEqual(self.outside("auth [success=2 default=ignore] pam_succeed_if.so uid = 5\n"
                                      + COMMON)[0], "external")
        sss = "auth sufficient pam_unix.so\nauth sufficient pam_sss.so\nauth required pam_deny.so\n"
        for name in ("sss", "winbind"):
            stack = sss.replace("sss", name)
            with self.subTest(name):
                kw = {"packaged": ("pam_" + name,)}
                self.assertEqual(self.outside(stack, **kw), (None, []))       # su servicio no está en marcha
                self.assertEqual(self.outside(stack, served={name: math.inf}, **kw)[0], "external")
                self.assertEqual(self.outside(stack, served={name: 150.0}, **kw)[0], "external")   # paró después
                self.assertEqual(self.outside(stack, served={name: 50.0}, **kw), (None, []))       # y antes

    def test_a_module_that_writes_down_who_it_accepts(self):
        def ask(name, args="", wrote=False, **kw):
            stack = f"auth sufficient pam_unix.so\nauth sufficient pam_{name}.so {args}\nauth required pam_deny.so\n"
            kw.setdefault("packaged", ("pam_" + name,))
            return self.outside(stack, served={name: math.inf}, said=lambda short: wrote, **kw)

        for name, args in (("winbind", "krb5_auth krb5_ccache_type=FILE cached_login try_first_pass"),
                           ("sss", "use_first_pass forward_pass retry=2")):
            with self.subTest(name):
                self.assertEqual(ask(name, args), (None, []))
                self.assertEqual(ask(name, args, wrote=True)[0], "external")
                for quiet in ("silent", "quiet", "config=/etc/x.conf", "another"):
                    self.assertEqual(ask(name, quiet)[0], "external", quiet)
                self.assertEqual(ask(name, packaged=()), (None, [name]))
        for conf, why in (("[global]\nsilent = no\n;silent = yes\n", None), ("[global]\n silent=yes\n", "external"),
                          ("[global]\nsilent = 1\n", "external")):
            self.assertEqual(ask("winbind", conf=conf)[0], why, conf)

    def test_a_module_that_was_there_when_the_server_was_sealed(self):
        stack = "auth sufficient pam_extra.so\n@include common-auth\n"
        self.assertEqual(self.outside(stack, sealed={"extra": b""})[0], "external")
        self.assertEqual(self.outside(stack, sealed={"extra": b"antes"}), (None, ["extra"]))
        self.assertEqual(self.outside(stack, sealed={}), (None, ["extra"]))
        self.assertEqual(self.outside(stack, sealed=None), (None, ["extra"]))     # un servidor sin sellar todavía
        sss = "auth sufficient pam_sss.so\n@include common-auth\n"
        self.assertEqual(self.outside(sss, packaged=()), (None, ["sss"]))

    def test_the_service_is_asked_and_not_its_pid_file(self):
        def ask(show, procs=(), uid=0, log=lambda argv: []):
            with mock.patch.dict(book._st, served={}), \
                    mock.patch.object(book.os, "listdir", lambda p: [str(i + 7) for i in range(len(procs))]), \
                    mock.patch.object(book.os.path, "isdir", lambda p: True), \
                    mock.patch.object(book, "_stat", lambda pid: (procs[pid - 7], 1, 1)), \
                    mock.patch.object(book, "_uid", lambda pid: uid), \
                    mock.patch.object(book, "_apart", lambda pid: False), \
                    mock.patch.object(book.cryptprobe, "boot_s", lambda: book.time.monotonic() + 10), \
                    mock.patch.object(book, "_journal", log), \
                    mock.patch.object(book, "_systemctl", lambda *a: show):
                return book._serves("sss")
        off = "ActiveState=inactive\nInactiveEnterTimestampMonotonic="
        self.assertEqual(ask(off + "0\n\n" + off + "0"), 0)
        self.assertAlmostEqual(ask(off + "0\n\n" + off + "50000000"), 60, places=1)
        self.assertEqual(ask(off + "0\n\nActiveState=active\nInactiveEnterTimestampMonotonic=5"), math.inf)
        self.assertEqual(ask(""), math.inf)                                    # aquí no contesta nadie
        self.assertEqual(ask(off + "0", ("bash", "sssd_pam")), math.inf)
        self.assertEqual(ask(off + "0", ("sssd",), uid=1000), 0)
        # una que no está habilitada: systemd olvida cuándo paró, y se mira lo último que anotó de ella
        heard = [{"__MONOTONIC_TIMESTAMP": "70000000"}]
        self.assertAlmostEqual(ask(off + "0\n\n" + off + "50000000", log=lambda argv: heard), 80, places=1)
        self.assertEqual(ask(off + "0", log=lambda argv: None), math.inf)
        with self.assertRaises(book.accesskeys.Late) as late:
            ask(off + "0", log=mock.Mock(side_effect=book.accesskeys.Late("nolog")))
        self.assertEqual(late.exception.args[0], "external")

    def test_a_module_of_no_package_is_named_and_is_no_excuse(self):
        self.assertEqual(self.outside("auth sufficient pam_extra.so\n@include common-auth\n"), (None, ["extra"]))
        self.assertEqual(self.outside("auth sufficient pam_permit.so\n@include common-auth\n"), (None, []))
        self.assertEqual(self.outside("auth what pam_extra.so\n")[0], "pam")


class LocalPamModulesTests(unittest.TestCase):
    """Los módulos de PAM compilados aquí se sellan como los de los paquetes."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = os.path.realpath(tmp.name)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": f"{self.d}/arx-state"})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(burst.reset)
        for f in ("pam.d", "local", "opt"):
            os.makedirs(f"{self.d}/{f}")
        for f in ("local/pam_own.so", "opt/pam_named.so", "opt/pam_other.so"):
            Path(self.d, f).write_bytes(b"\x7fELF-a")
        self.stack(f"auth required {self.d}/opt/pam_named.so arg\n# auth required {self.d}/opt/pam_other.so\n")
        for name, value in (("_PAM_LOCAL_GLOBS", (f"{self.d}/local/*.so",)), ("_pam_named_cache", memo.Memo(ttl=60.0)),
                            ("_PAM_STACKS", (f"{self.d}/pam.d", f"{self.d}/none", f"{self.d}/pam.conf"))):
            p = mock.patch.object(integrity, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.both = [f"{self.d}/local/pam_own.so", f"{self.d}/opt/pam_named.so"]

    def stack(self, text):
        Path(self.d, "pam.d/sshd").write_text(text)

    def test_the_ones_in_usr_local_and_the_ones_named_by_path(self):
        self.assertEqual(integrity._pam_modules_local(["x"]), self.both)
        self.assertEqual(integrity._pam_modules_local(self.both[:1]), self.both[1:])
        self.stack(f"auth [success=1 default=ignore] {self.d}/opt/pam_other.so")
        self.assertEqual(integrity._pam_modules_local(["x"]), [self.both[0], f"{self.d}/opt/pam_other.so"])

    def test_a_stack_that_is_a_link(self):
        self.stack("auth include system-auth")
        Path(self.d, "system-auth").write_text(f"auth required {self.d}/opt/pam_other.so")
        os.symlink(f"{self.d}/system-auth", f"{self.d}/pam.d/system-auth")
        self.assertEqual(integrity._pam_named(), [f"{self.d}/opt/pam_other.so"])

    def test_a_file_that_could_not_be_read_is_read_again(self):
        clock, real = [0.0], integrity._read_safely
        with mock.patch.object(integrity, "_pam_named_cache", memo.Memo(ttl=60.0, clock=lambda: clock[0])), \
                mock.patch.object(integrity, "_dirs_signature", lambda files: tuple(files)):
            with mock.patch.object(integrity, "_read_safely", lambda p: (None, None)):
                self.assertEqual(integrity._pam_named(), [])
            clock[0] = 5.0
            with mock.patch.object(integrity, "_read_safely", side_effect=real) as read:
                self.assertEqual(integrity._pam_named(), self.both[1:])
                once = read.call_count
                self.assertEqual((integrity._pam_named(), read.call_count), (self.both[1:], once))

    def test_a_server_sealed_before_takes_them_as_known(self):
        from arx.modules import guard
        base = {"integrity": {"x": "y"}, "integrity_files": {},
                "meta": {"integrity_groups": [g for g in integrity.GROUP_NAMES if g != "pam_modules_local"]}}
        now = lambda: {"pam_modules_local": integrity._pam_modules_local(["x"])}  # noqa: E731
        with mock.patch.object(integrity, "groups", now), \
                mock.patch.object(baseline, "adopt_integrity_files", lambda *a, **k: None), \
                mock.patch.object(baseline, "mark_integrity_pending", lambda g: None):
            self.assertEqual([(f["kind"], f["sev"]) for f in guard._integrity_drift(base, False)],
                             [("integrity_watch_added", "med")])
            self.assertEqual(sorted(base["integrity_files"]), self.both)
            self.assertEqual(guard._integrity_drift(base, False), [])
            Path(self.d, "local/pam_new.so").write_bytes(b"\x7fELF-b")
            self.assertEqual([f["sev"] for f in guard._integrity_drift(base, False)], ["crit"])


if __name__ == "__main__":
    unittest.main()

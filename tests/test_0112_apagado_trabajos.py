"""0.1.2 · apagado: los trabajos de systemd se leen por su socket privado (ListJobs), sin lanzar ningún proceso, también
desde un proceso de Arx que no los lanza (el vigía del DNS). Si no contesta, `systemctl list-jobs`."""
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import sdbus  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

JOBS = [(12, "poweroff.target", "start", "waiting", "/org/freedesktop/systemd1/job/12",
         "/org/freedesktop/systemd1/unit/poweroff_2etarget"),
        (7, "arx.service", "stop", "running", "/org/freedesktop/systemd1/job/7",
         "/org/freedesktop/systemd1/unit/arx_2eservice")]


class FakeManager:
    """systemd de mentira: EXTERNAL, BEGIN y org.freedesktop.systemd1.Manager.ListJobs."""

    def __init__(self, path, jobs, error=None):
        self.jobs, self.error, self.members = jobs, error, []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        threading.Thread(target=self.loop, daemon=True).start()

    def close(self):
        self.srv.close()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        with c:
            buf, ok = b"", False
            while b"BEGIN\r\n" not in buf:
                got = c.recv(256)
                if not got:
                    return
                buf += got
                if not ok and b"AUTH EXTERNAL" in buf and buf.endswith(b"\r\n"):
                    c.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    ok = True
            rest = buf.split(b"BEGIN\r\n", 1)[1]
            while len(rest) < 16:
                rest += c.recv(4096)
            body_len, serial, fields_len = struct.unpack_from("<III", rest, 4)
            total = 16 + fields_len + ((-(16 + fields_len)) % 8) + body_len
            while len(rest) < total:
                rest += c.recv(4096)
            fields = dict(sdbus._Reader(rest, 12).read("a(yv)"))
            self.members.append(fields.get(3))
            h = sdbus._Writer()
            body = sdbus._Writer()
            if self.error:
                h.b += b"l" + bytes([3, 1, 1]) + struct.pack("<II", 0, 99)
                h.write("a(yv)", [(4, ("s", self.error)), (5, ("u", serial))])
            else:
                body.write("a(usssoo)", self.jobs)
                h.b += b"l" + bytes([2, 1, 1]) + struct.pack("<II", len(body.b), 99)
                h.write("a(yv)", [(5, ("u", serial)), (8, ("g", "a(usssoo)"))])
            h.align(8)
            c.sendall(bytes(h.b) + bytes(body.b))


class TheJobsFromItsSocket(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "private")
        p = mock.patch.object(sdbus, "BEGIN_PAUSE_S", 0.0)
        p.start()
        self.addCleanup(p.stop)

    def test_list_jobs_says_each_unit_and_what_is_pending(self):
        fake = FakeManager(self.path, JOBS)
        self.addCleanup(fake.close)
        self.assertEqual(sdbus.list_jobs(self.path), [("poweroff.target", "start"), ("arx.service", "stop")])
        self.assertEqual(fake.members, ["ListJobs"])

    def test_an_error_or_nobody_listening_is_none(self):
        fake = FakeManager(self.path, JOBS, error="org.freedesktop.DBus.Error.AccessDenied")
        self.addCleanup(fake.close)
        self.assertIsNone(sdbus.list_jobs(self.path))
        self.assertIsNone(sdbus.list_jobs(os.path.join(self.d, "nadie")))


class TheShutdownCheckUsesThem(unittest.TestCase):
    def test_as_root_no_process_is_launched(self):
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None: [("poweroff.target", "start"),
                                                                         ("arx.service", "stop")]), \
                mock.patch.object(selfprotect.subprocess, "run", side_effect=AssertionError("sin procesos")):
            jobs = selfprotect.systemd_jobs()
            self.assertTrue(selfprotect.shutting_down())
        self.assertTrue(selfprotect.stop_pending(jobs, "arx.service"))
        self.assertFalse(selfprotect.stop_pending(jobs, "arx-gate.service"))

    def test_without_an_answer_from_the_socket_systemctl_says_it(self):
        out = mock.Mock(stdout="9 reboot.target start waiting\n", returncode=0)
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None: None), \
                mock.patch.object(selfprotect.subprocess, "run", lambda *a, **k: out):
            self.assertTrue(selfprotect.shutting_down())

    def test_neither_is_not_a_no(self):
        with mock.patch.object(selfprotect.os, "geteuid", lambda: 0), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None: None), \
                mock.patch.object(selfprotect.subprocess, "run", side_effect=PermissionError("nunca lanza procesos")):
            self.assertIsNone(selfprotect.shutting_down())


class TheDnsWatchSaysWhenItCannotTell(unittest.TestCase):
    def test_its_check_is_yes_no_or_unknown(self):
        from arx.modules import dnsearly
        with mock.patch.object(dnsearly, "_dbus_call", lambda *a, **k: b"\x0fpoweroff.target\x00"):
            self.assertTrue(dnsearly.shutting_down())
        with mock.patch.object(dnsearly, "_dbus_call", lambda *a, **k: b"\x0barx.service\x00"):
            self.assertIs(dnsearly.shutting_down(), False)
        with mock.patch.object(dnsearly, "_dbus_call", lambda *a, **k: None):
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"shutdown": True}):
                self.assertTrue(dnsearly.shutting_down())
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}):
                self.assertIsNone(dnsearly.shutting_down())     # nadie lo pudo decir: se vuelve a mirar


if __name__ == "__main__":
    unittest.main()

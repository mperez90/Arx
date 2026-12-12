"""rc12 · en reposo, Arx no escribe en el disco lo que no cambió.

fanotify en el disco raíz de f-d13 (rc11, 3 min en reposo): 0,84 cierres de escritura por segundo, el 99 % del propio
Arx, y cada uno despierta al gate (que vigila los discos de datos contra ransomware). La mitad eran ficheros de
bloqueo abiertos para escribir sin escribir nada (`.state.lock`: 81 en 3 min) y otro cuarto el cursor de auditd
reescrito con el mismo valor."""
import fcntl
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import sensors  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.object(config, "state_dir", lambda: Path(self.d))
        p.start()
        self.addCleanup(p.stop)


class LockFiles(Base):
    def test_the_lock_is_taken_without_opening_the_file_for_writing(self):
        flags = []
        real = os.open

        def spy(path, fl, *a):
            if str(path).endswith(".lock"):
                flags.append(fl)
            return real(path, fl, *a)
        with mock.patch.object(config.os, "open", spy):
            with config.locked():
                pass
        self.assertEqual(len(flags), 1)
        self.assertEqual(flags[0] & (os.O_WRONLY | os.O_RDWR), 0)

    def test_and_it_still_excludes_everyone_else(self):
        with config.locked():
            other = os.open(Path(self.d) / ".state.lock", os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(other)
        other = os.open(Path(self.d) / ".state.lock", os.O_RDONLY)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)      # suelto: ya se puede
        finally:
            os.close(other)


class AuditCursor(Base):
    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.d, "audit.log")
        with open(self.log, "w") as f:
            f.write("type=DAEMON_START msg=audit(1797000000.000:1): op=start\n")
        for obj, name, value in ((sensors, "AUDIT_LOG", self.log),
                                 (sensors, "AUDIT_CONF", os.path.join(self.d, "no-auditd.conf"))):
            q = mock.patch.object(obj, name, value)
            q.start()
            self.addCleanup(q.stop)
        sensors._audit_pending.clear()
        self.addCleanup(sensors._audit_pending.clear)
        self.saves = []
        real = sensors._audit_save
        q = mock.patch.object(sensors, "_audit_save", lambda *a: self.saves.append(a) or real(*a))
        q.start()
        self.addCleanup(q.stop)

    def test_an_unchanged_cursor_is_not_written_again(self):
        sensors._audit_poll()                          # el punto de partida
        n = len(self.saves)
        for _ in range(5):
            sensors._audit_poll()
        self.assertEqual(len(self.saves), n)

    def test_new_lines_move_it(self):
        sensors._audit_poll()
        n = len(self.saves)
        with open(self.log, "a") as f:
            f.write("type=USER_LOGIN msg=audit(1797000001.000:2): pid=1 uid=0 res=success\n")
        with mock.patch.object(sensors.time, "time", lambda: 1797009999.0):
            sensors._audit_poll()
        self.assertEqual(len(self.saves), n + 1)
        self.assertEqual(self.saves[-1][2], os.path.getsize(self.log))


if __name__ == "__main__":
    unittest.main()

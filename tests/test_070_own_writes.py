"""Lab B2 en Hetzner: tras contener una cuenta, el `usermod -L` del propio Arx salía como cuatro «auditd · identity»
altos. Lo que Arx escribe en los ficheros de identidad (contener, deshacer, restaurar del vault) se anota antes y el
lector de auditd lo reconoce por su padre (o su pid), su programa y su hora."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response, sensors  # noqa: E402


def event(pid, ppid, exe, at):
    return [f'type=SYSCALL msg=audit({at:.3f}:812): arch=c000003e syscall=82 success=yes exit=0 a0=1 a1=2 a2=0 a3=0 '
            f'items=4 ppid={ppid} pid={pid} auid=4294967295 uid=0 gid=0 euid=0 comm="usermod" exe="{exe}" '
            'key="arx_ident"',
            f'type=PATH msg=audit({at:.3f}:812): item=3 name="/etc/shadow" inode=9 dev=fd:01 mode=0100640 '
            'nametype=CREATE']


class OwnWrites(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d})
        p.start()
        self.addCleanup(p.stop)

    def test_the_tool_arx_launches_is_recognized_by_its_parent_program_and_time(self):
        now = time.time()
        response.note_own_write("/usr/sbin/usermod", at=now)
        me = os.getpid()
        self.assertTrue(response.own_write(4242, me, "/usr/sbin/usermod", now + 0.2))
        self.assertFalse(response.own_write(4242, me + 1, "/usr/sbin/usermod", now))      # otro padre
        self.assertFalse(response.own_write(4242, me, "/usr/sbin/useradd", now))          # otro programa
        self.assertFalse(response.own_write(4242, me, "/usr/sbin/usermod", now + 600))    # fuera de su ventana
        self.assertTrue(sensors._own_identity_write(event(4242, me, "/usr/sbin/usermod", now + 1)))
        self.assertFalse(sensors._own_identity_write(event(4242, 1, "/usr/sbin/usermod", now + 1)))

    def test_what_arx_writes_itself(self):
        now = time.time()
        exe = os.path.realpath(sys.executable)
        response.note_own_write(exe, self_write=True, at=now)
        self.assertTrue(response.own_write(os.getpid(), 1, exe, now + 3))
        self.assertFalse(response.own_write(os.getpid() + 1, 1, exe, now + 3))

    def test_old_notes_are_dropped(self):
        response.note_own_write("/usr/sbin/usermod", at=time.time() - 2000)
        response.note_own_write("/usr/sbin/usermod")
        import json
        with open(os.path.join(os.environ["ARX_STATE_DIR"], response.OWN_WRITES)) as f:
            self.assertEqual(len(json.load(f)), 1)


if __name__ == "__main__":
    unittest.main()

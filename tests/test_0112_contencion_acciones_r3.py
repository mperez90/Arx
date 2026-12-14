"""Arx 0.1.2 · pista contención-acciones, tercera ronda (verificación de 09a13ef por los dos revisores).

Cada prueba reproduce lo que quedaba abierto (S# del revisor de seguridad, O# del de operación) y falla con 09a13ef.
Lo que necesita root, systemd y cgroup v2 de verdad va con `skipUnless` (lab de campo del integrador).

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import procsig, response  # noqa: E402

LINUX = sys.platform.startswith("linux")
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
SYSTEMD = (LINUX and ROOT and os.path.isdir("/run/systemd/system") and bool(shutil.which("busctl"))
           and os.path.exists("/sys/fs/cgroup/cgroup.controllers"))
# pids que no pueden existir (pid_max llega como mucho a 2^22): una prueba nunca toca un proceso de verdad ni el suyo
NOPID = 4194304 + 101

# un «minero» cuyo hilo principal termina (pthread_exit) y sigue trabajando en otro hilo: /proc/<pid>/stat dice «Z»
ZOMBIE_LEADER = ("import ctypes, sys, threading\n"
                 "def work():\n"
                 "    x = 0\n"
                 "    while True:\n"
                 "        x += 1\n"
                 "threading.Thread(target=work, daemon=False).start()\n"
                 "print('go', flush=True)\n"
                 "ctypes.CDLL(None).pthread_exit(None)\n")


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        for obj, name, value in ((response, "record", lambda e: self.records.append(e)),
                                 (response, "_sealed_files", lambda: None),
                                 (response, "_arx_own_paths", lambda: set()),
                                 (response, "note_own_write", lambda *a, **k: None)):
            r = mock.patch.object(obj, name, value)
            r.start()
            self.addCleanup(r.stop)
        response._usage.update(t=None, n=0)
        self.addCleanup(response._usage.update, t=None, n=0)

    def file(self, rel, data=b"x", mode=0o644):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        return p

    def cfg(self, **vault):
        config.write_json(config.config_path(), {"vault": vault})

    def manifest(self):
        return config.read_json(response._vault_manifest_path(), {})

    @staticmethod
    def ticks(pid):
        total = 0
        for tid in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{tid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            total += int(fields[11]) + int(fields[12])
        return total

    def zombie_leader(self):
        p = subprocess.Popen([sys.executable, "-c", ZOMBIE_LEADER], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        p.stdout.readline()
        for _ in range(50):
            if response._proc_state(p.pid) == "Z":
                break
            time.sleep(0.02)
        return p


# ── 1 · S-A: un líder zombi con hilos vivos no escapa del congelador ─────────────────────────────────────────────
class ZombieLeader(Isolated):

    @unittest.skipUnless(LINUX and os.path.isdir("/proc/self/task"), "/proc/<pid>/task")
    def test_a_zombie_leader_with_a_live_thread_is_alive_and_found_by_its_program(self):
        p = self.zombie_leader()
        self.assertEqual(response._proc_state(p.pid), "Z")
        live = response._live_tasks(p.pid)
        self.assertTrue(live and p.pid not in live)                   # el hilo que trabaja, no el líder
        exe = procsig.exe_of(p.pid)
        self.assertEqual(exe, os.path.realpath(sys.executable))       # por sus hilos: /proc/<pid>/exe no se lee
        self.assertIn(p.pid, response._pids_for_exe(exe))
        revert = {"pids": [p.pid], "frozen": []}
        self.assertFalse(response._pid_held(p.pid, revert))           # «Z» pero corriendo: no está retenido

    def test_a_true_zombie_without_threads_is_not_moved(self):
        with mock.patch.object(response, "_live_tasks", lambda pid: []), \
                mock.patch.object(procsig, "acquire", lambda pid, **k: type("P", (), {"fd": None,
                                                                                       "close": lambda s: None})()):
            self.assertIsNone(response._move_into("x/cell", NOPID, 7))

    @unittest.skipUnless(SYSTEMD, "lab: root, systemd y cgroup v2 de verdad")
    def test_the_freezer_holds_a_zombie_leader_against_kill_cont(self):
        p = self.zombie_leader()
        birth = procsig.birth_of(p.pid)
        for tid in response._live_tasks(p.pid):   # SIGSTOP al grupo (un hilo cualquiera lo para entero)
            os.kill(p.pid, signal.SIGSTOP)
            break
        revert = {"tool": "sigstop", "exe": "x", "pids": [p.pid], "pid_only": True, "births": {str(p.pid): birth}}
        self.assertTrue(response._freeze_held(revert))
        os.kill(p.pid, signal.SIGCONT)
        time.sleep(0.3)
        before = self.ticks(p.pid)
        time.sleep(1.0)
        self.assertEqual(self.ticks(p.pid), before)
        self.assertTrue(response._pid_held(p.pid, revert))
        response._apply_revert(revert)


if __name__ == "__main__":
    unittest.main()

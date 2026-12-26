"""0.1.2 · pista «cuentas» · verificación: el gate sordo (O-N1) y su memoria (O-N4).

O-N1: el gate abre un hilo por cliente, pero systemd le dejaba 16 tareas (TasksMax=16) y en reposo ya usa 4. Al no poder
crear un hilo, Thread.start() daba RuntimeError, que no se capturaba: moría el hilo que acepta, el gate seguía vivo (el
vigía latía) y nadie podía autorizar nada; el mensaje decía «start», que no sirve con el gate «active».
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts  # noqa: E402
from arx.modules import gate, selfprotect  # noqa: E402


class _Sock(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.k = selfprotect.Keeper({})
        self.path = os.path.join(self.d, "g.sock")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.path)
        s.listen(16)
        self.k._server = s
        self.addCleanup(s.close)

    def ask(self, req=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(3)
            c.connect(self.path)
            data = b""
            try:
                c.sendall(b'{"op": "status"}\n')
                while not data.endswith(b"\n"):
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except (BrokenPipeError, ConnectionResetError):
                return b""
            return data


class ON1_TheAcceptingThreadSurvives(_Sock):
    def test_a_thread_that_cannot_start_does_not_kill_the_loop(self):
        real = threading.Thread.start
        fails = {"n": 1}

        def start(th):
            if th.name == "arx-gate-client" and fails["n"]:
                fails["n"] -= 1
                raise RuntimeError("can't start new thread")
            return real(th)
        with mock.patch.object(threading.Thread, "start", start):
            self.k.start_accepting()
            self.assertEqual(self.ask(), b"")          # esa conexión se cierra
            self.assertTrue(self.ask().startswith(b"{"))   # y la siguiente se atiende
        self.assertTrue(self.k.accept_ok())

    def test_a_dead_accepting_thread_is_started_again(self):
        self.k.start_accepting()
        self.k._accept_thread = threading.Thread(target=lambda: None)   # uno que ya murió
        self.k._accept_thread.start()
        self.k._accept_thread.join()
        self.assertTrue(self.k.accept_ok())
        self.assertTrue(self.k._accept_thread.is_alive())
        self.assertTrue(self.ask().startswith(b"{"))

    def test_the_watchdog_stops_beating_if_it_cannot_be_started(self):
        self.k._accept_thread = threading.Thread(target=lambda: None)
        self.k._accept_thread.start()
        self.k._accept_thread.join()
        with mock.patch.object(self.k, "start_accepting", lambda: False):
            self.assertFalse(self.k.accept_ok())


class ON1_ClientsFitTheTasksSystemdAllows(unittest.TestCase):
    def test_the_unit_allows_more_tasks(self):
        self.assertIn("TasksMax=64", gate.unit_text("/usr/bin/arx"))

    def test_clients_are_below_pids_max(self):
        # los hilos del gate en reposo (4), no los que dejan otras pruebas en este proceso (CI de feat, 3.12 y 3.13:
        # 19 y 22 hilos de otras pruebas hacían fallar esta según el orden)
        with mock.patch.object(selfprotect, "_own_limit", lambda name: 16 if name == "pids.max" else None), \
                mock.patch.object(selfprotect.threading, "active_count", lambda: 4):
            n = selfprotect.Keeper({}).clients_max()
        self.assertLessEqual(n + 4, 16)
        self.assertGreaterEqual(n, 2)
        with mock.patch.object(selfprotect, "_own_limit", lambda name: None):
            self.assertEqual(selfprotect.Keeper({}).clients_max(), selfprotect.Keeper.CLIENTS_MAX)


class ON1_TheMessageSaysWhatWorks(unittest.TestCase):
    def test_active_but_deaf_says_restart(self):
        with mock.patch.object(accounts, "_gate_unit_state", lambda: ("loaded", "active")):
            self.assertIn("systemctl restart arx-gate", accounts.gate_silent_text())

    def test_stopped_says_start(self):
        with mock.patch.object(accounts, "_gate_unit_state", lambda: ("loaded", "inactive")):
            self.assertIn("systemctl start arx-gate", accounts.gate_silent_text())

    def test_without_the_unit_says_service_install(self):
        """O-N5: tras `apt remove` sin purge, la unidad ya no existe."""
        with mock.patch.object(accounts, "_gate_unit_state", lambda: ("not-found", "inactive")):
            self.assertIn("arx service install", accounts.gate_silent_text())


    def test_running_but_not_taken_as_arxs_says_why(self):
        """En marcha y sin reconocer: el motivo y su unidad, no «no contesta» ni un reinicio que no lo arregla."""
        with mock.patch.dict(selfprotect._refused, {"arx-gate.service": {4242: "sus ajustes"}}), \
                mock.patch.object(selfprotect, "_stat", lambda pid, *a: ("S", 1) if pid == 4242 else None), \
                mock.patch.object(accounts, "_gate_unit_state", lambda: ("loaded", "active")):
            text = accounts.gate_silent_text()
        self.assertIn("4242", text)
        self.assertIn("sus ajustes", text)
        self.assertIn("systemctl cat arx-gate.service", text)
        self.assertNotIn("restart arx-gate", text)

    def test_one_that_already_left_is_not_named(self):
        with mock.patch.dict(selfprotect._refused, {"arx-gate.service": {4242: "sus ajustes"}}), \
                mock.patch.object(selfprotect, "_stat", lambda pid, *a: None), \
                mock.patch.object(accounts, "_gate_unit_state", lambda: ("loaded", "active")):
            self.assertIn("systemctl restart arx-gate", accounts.gate_silent_text())


class ON4_ScryptChecksFitTheMemory(unittest.TestCase):
    """O-N4: tres scrypt a la vez llegaron a 432 MiB con MemoryMax=512M; una unidad personalizada con 256M no basta."""

    def test_heavy_follows_memory_max(self):
        mib = 1024 * 1024
        for limit, want in ((256 * mib, 1), (512 * mib, 2), (1024 * mib, 3), (None, 3), (64 * mib, 1)):
            with mock.patch.object(selfprotect, "_own_limit", lambda name, v=limit: v if name == "memory.max" else None):
                self.assertEqual(selfprotect.heavy_max(), want, limit)


if __name__ == "__main__":
    unittest.main()

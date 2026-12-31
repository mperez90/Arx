"""El aviso de dpkg al gate antes de cada operación (arx.pkgstep) y el arranque de arx.pyz (arx.launch)."""
import contextlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from arx import launch, pkgstep  # noqa: E402
from arx.modules import corevouch, selfprotect  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Gate:
    """Quien escucha al otro lado: `reply` es lo que contesta (None: cierra sin decir nada)."""

    def __init__(self, path, reply):
        self.got, self.reply = [], reply
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(path)
        self.s.listen(1)
        self.t = threading.Thread(target=self.serve, daemon=True)
        self.t.start()

    def serve(self):
        c, _ = self.s.accept()
        with c:
            self.got.append(c.makefile("rb").readline())
            for part in self.reply or ():
                with contextlib.suppress(OSError):   # quien preguntaba ya se fue
                    c.sendall(part)

    def close(self):
        self.t.join(5)
        self.s.close()


class Tell(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="ps", dir="/tmp")   # la ruta de un socket no pasa de 104 bytes en macOS
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "s")

    def ask(self, reply, uid=0):
        gate = Gate(self.path, reply)
        self.addCleanup(gate.close)
        with mock.patch.object(pkgstep, "_peer_uid", lambda s: uid):
            return pkgstep.tell(self.path, 5), gate

    def test_it_waits_for_the_whole_line(self):
        said, gate = self.ask([b'{"ok": true, ', b'"met": true}\n'])
        self.assertTrue(said)
        gate.t.join(5)
        self.assertEqual(gate.got, [b'{"op": "package_step"}\n'])

    def test_one_that_says_nothing(self):
        self.assertFalse(self.ask(None)[0])

    def test_only_a_process_of_root_is_told(self):
        said, gate = self.ask([b"{}\n"], uid=1000)
        self.assertFalse(said)
        gate.t.join(5)
        self.assertEqual(gate.got, [b""])

    def test_without_a_gate_there_is_no_wait(self):
        self.assertFalse(pkgstep.tell(self.path, 5))

    def test_the_time_is_for_the_whole_answer(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(s.close)
        s.bind(self.path)
        s.listen(1)
        with mock.patch.object(pkgstep, "_peer_uid", lambda s: 0):
            self.assertFalse(pkgstep.tell(self.path, 0.05))

    @unittest.skipUnless(sys.platform == "linux", "SO_PEERCRED")
    def test_who_is_at_the_other_end(self):
        a, b = socket.socketpair()
        with a, b:
            self.assertEqual(pkgstep._peer_uid(a), os.getuid())


class Run(unittest.TestCase):
    def test_the_order_says_when_the_time_ran_out(self):
        for took, code in ((0.2, 0), (pkgstep.ASKED_S + 0.1, 124)):
            now = [50.0]
            with mock.patch.object(pkgstep.os, "geteuid", lambda: 0), \
                    mock.patch.object(pkgstep.time, "monotonic", lambda: now[0]), \
                    mock.patch.object(pkgstep, "tell", lambda: now.__setitem__(0, now[0] + took)):
                self.assertEqual(pkgstep.run(), code)

    def test_it_is_the_socket_and_the_time_of_the_gate(self):
        self.assertEqual(pkgstep.GATE_SOCK, selfprotect.SOCK)
        self.assertEqual(corevouch.ASKED_S, pkgstep.ASKED_S)

    def test_the_command_line_does_the_same(self):
        from arx import cli
        with mock.patch.object(pkgstep, "run", lambda: 124):
            self.assertEqual(cli.main(pkgstep.ORDER), 124)

    def test_anything_else_goes_to_the_command_line(self):
        from arx import cli
        for argv in ([], ["status"], [*pkgstep.ORDER, "--to", "1"], pkgstep.ORDER[:1], ["custody", "status"],
                     launch.CUSTODY_READY):
            with mock.patch.object(sys, "argv", ["arx", *argv]), mock.patch.object(cli, "entry") as entry, \
                    mock.patch.object(pkgstep, "run", lambda: self.fail(argv)):
                launch.entry()
            entry.assert_called_once_with()


class WhatItLoads(unittest.TestCase):
    def loaded(self, order: list, writes: tuple = (), says: bool = False) -> str:
        d = tempfile.mkdtemp(prefix="arx-step-")
        self.addCleanup(shutil.rmtree, d, True)
        pyz = os.path.join(d, "arx.pyz")
        subprocess.run([sys.executable, os.path.join(ROOT, "packaging", "build-pyz.py"), pyz], check=True, timeout=120,
                       stdout=subprocess.DEVNULL)
        code = ("import atexit, os, runpy, sys\n"
                "os.geteuid = lambda: 0\n"
                "atexit.register(lambda: print(sorted(m for m in sys.modules if m.partition('.')[0] == 'arx'),"
                " len([m for m in ('argparse', 'json', 'subprocess') if m in sys.modules])))\n"
                f"sys.argv = [{pyz!r}, *{order!r}]\n"
                f"runpy.run_path({pyz!r}, run_name='__main__')\n")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update(ARX_CONFIG_DIR=os.path.join(d, "c"), ARX_STATE_DIR=os.path.join(d, "s"))
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, env=env, cwd=d)
        self.assertEqual((r.returncode, "" if says else r.stderr), (0, ""))
        self.assertEqual(sorted(os.listdir(d)), ["arx.pyz", *writes])      # ni escribe nada
        return r.stdout.strip()

    def test_the_step_loads_nothing_else_of_arx(self):
        self.assertEqual(self.loaded(pkgstep.ORDER), "['arx', 'arx.launch', 'arx.pkgstep'] 0")

    def test_what_the_boot_waits_for_does_not_load_the_command_line(self):
        got = self.loaded(launch.TPM_LOCK, ("c", "s"))
        self.assertIn("'arx.modules.tpmlock'", got)
        for m in ("cli", "accounts", "modules.selfprotect", "modules.guard"):
            self.assertNotIn(f"'arx.{m}'", got)

    def test_what_closes_custody_at_the_boot_does_not_load_the_command_line(self):
        got = self.loaded(launch.CUSTODY_CLOSE, says=True)
        for m in ("cli", "accounts", "modules.selfprotect", "modules.guard"):
            self.assertNotIn(f"'arx.{m}'", got)

    def test_the_start_of_a_service_loads_little(self):
        got = self.loaded([*launch.CUSTODY_READY, "copia.service"])
        self.assertEqual(got, "['arx', 'arx.launch', 'arx.modules', 'arx.modules.custodyready', 'arx.pkgstep'] 1")


if __name__ == "__main__":
    unittest.main()

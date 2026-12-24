"""Cuándo corrió un instalador de paquetes de Python (0.1.2): lo dice el aviso del exec, y de un `python3 -m pip` se mira
además su línea de órdenes, una vez y después."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src")]

from arx.modules import execfanwatch, execwatch, piprun  # noqa: E402


class WhatRan(unittest.TestCase):
    def setUp(self):
        piprun.reset()
        self.addCleanup(piprun.reset)
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def tool(self, name):
        path = f"{self.root}/{name}"
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("#\n")
        return path

    def argv(self, pid, *args):
        os.makedirs(f"{self.root}/{pid}", exist_ok=True)
        with open(f"{self.root}/{pid}/cmdline", "wb") as f:
            f.write(b"\0".join(os.fsencode(a) for a in ("python3", *args)) + b"\0")

    def test_an_installer_by_its_name(self):
        for name in ("pip", "pip3", "pip3.13", "pip-3.13", "pipx", "uv", "uvx", "poetry", "pdm", "pipenv", "conda", "mamba"):
            piprun.reset()
            exe = self.tool(name)
            began = time.time()
            piprun.note(7, exe)
            piprun.on_exec(7)
            (when, path, born), = piprun.runs()
            self.assertEqual((path, born), (exe, os.stat(exe).st_ctime_ns / 1e9))
            self.assertTrue(began - 1 <= when <= time.time())
        piprun.reset()
        for name in ("pipewire", "zip", "pip.conf", "python3-config", "uvicorn"):
            piprun.note(7, f"{self.root}/{name}")
        self.assertFalse(piprun._asked)
        self.assertEqual(piprun.runs(), [])

    def test_the_command_line_of_a_python(self):
        for args, want in ((["-m", "pip", "install", "x"], "-m"), (["-mpip"], "-m"), (["-Im", "pip"], "-m"),
                           (["-X", "dev", "-m", "pip"], "-m"), (["-W", "ignore", "-I", "/usr/bin/pip3", "install"], "/usr/bin/pip3"),
                           (["/usr/bin/app.py", "-m", "pip"], None), (["-c", "x", "-m", "pip"], None), (["-Ic", "pip"], None),
                           (["-c", "/usr/bin/pip"], None), (["-Ic", "/usr/bin/pip"], None),
                           (["-m", "http.server"], None), (["pip"], None), (["-m"], None), ([], None), (["-I"], None)):
            self.assertEqual(piprun._what(args), want, args)

    def test_a_python_is_looked_at_when_its_exec_is_over(self):
        exe, mine = self.tool("python3.13"), self.tool("pip")
        self.argv(7, "-m", "pip", "install", "flask")
        self.argv(8, mine, "install")
        self.argv(9, "/srv/app.py")
        for pid in (7, 8, 9, 10):
            piprun.note(pid, exe)
        self.assertEqual(list(piprun._runs), [], "nada todavía: está a mitad del exec")
        with mock.patch.object(piprun, "SETTLE_S", 60.0):
            piprun.on_exec(7, self.root)
            self.assertEqual([r[1] for r in piprun._runs], [exe])
            self.assertEqual(len(piprun._asked), 3)
        with mock.patch.object(piprun, "SETTLE_S", -1.0):
            piprun.on_exec(11, self.root)                          # los demás, que ya han tenido tiempo
        self.assertEqual([r[1] for r in piprun.runs()], [exe, mine])
        self.assertFalse(piprun._asked)

    def test_it_does_not_grow(self):
        for i in range(piprun.MAX * 2):
            piprun.note(i, "/usr/bin/python3")
        self.assertEqual(len(piprun._asked), piprun.MAX)
        self.assertIn((piprun.MAX * 2 - 1, "/usr/bin/python3"), piprun._asked)
        for i in range(piprun.MAX * 2):
            piprun.note(i, "/no/esta/pip")
        with mock.patch.object(piprun, "SETTLE_S", -1.0):
            got = piprun.runs()
        self.assertEqual((len(got), got[-1][1:]), (piprun.MAX, ["/no/esta/pip", None]))

    def test_every_exec_goes_through_it(self):
        exe = self.tool("pip3")
        fd = os.open(exe, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(execfanwatch, "_fd_path", lambda efd: exe if efd == fd else None):
            execfanwatch._note_shell(fd, 7)
        self.assertIn((7, exe), piprun._asked)
        with open(execwatch.__file__, encoding="utf-8", newline="\n") as f:
            listen = f.read().split("def _listen(", 1)[1].split("\ndef ", 1)[0]
        self.assertIn("piprun.on_exec(pid)", listen)


if __name__ == "__main__":
    unittest.main()

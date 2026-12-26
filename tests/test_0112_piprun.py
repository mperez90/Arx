"""Cuándo corrió un instalador de paquetes de Python (0.1.2): lo dice el aviso del exec, y de un `python3 -m pip`, además,
los argumentos que el núcleo copió en él. El programa se ejecuta en una máquina de prueba; test_0112_exec_root, en un núcleo
de verdad."""
import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from test_0112_gaterelay import ByteVM  # noqa: E402

from arx.modules import bpflsm, execfanwatch, execwatch, kshield, piprun  # noqa: E402

OFF = {"start": 16, "mm": 24, "exe_file": 0, "arg_start": 8, "arg_end": 16, "f_inode": 8, "i_ino": 16, "i_sb": 24, "s_dev": 40}
TASK, MM, FILE, INODE, SB, STACK, CTX = (0x2000 + 0x1000 * i for i in range(7))


class Machine(ByteVM):
    """Un proceso que acaba de hacer un exec: `comm`, sus argumentos y si se dejan leer."""

    def __init__(self, comm, args, there=True):
        super().__init__({"seen": 3}, {"seen": {}}, {"seen": 4}, 7)
        self.comm, self.there = comm, there
        raw = b"\0".join(os.fsencode(a) for a in args) + b"\0"
        for at, size, v in ((CTX, 8, TASK), (TASK + 16, 8, 5000), (TASK + 24, 8, MM), (MM, 8, FILE), (MM + 8, 8, STACK),
                            (MM + 16, 8, STACK + len(raw)), (FILE + 8, 8, INODE), (INODE + 16, 8, 77), (INODE + 24, 8, SB),
                            (SB + 40, 4, 0xfe00001)):
            self.put(at, size, v)
        self.mem.update({STACK + i: c for i, c in enumerate(raw)})
        self.mem.update({STACK + len(raw) + i: 0x41 for i in range(300)})      # detrás, el entorno

    def helper(self, n, r):
        if n == bpflsm.HELPER_COMM:
            self.mem.update({r[1] + i: c for i, c in enumerate(self.comm.ljust(16, b"\0"))})
            return 0
        if n == bpflsm.HELPER_KTIME:
            return 1_000_000_000
        if n == piprun.HELPER_PROBE_READ_USER:
            assert 0 <= r[2] <= piprun.ARGS, r[2]
            if not self.there:
                return -14 & self.M64
            self.mem.update({r[1] + i: self.mem.get(r[3] + i, 0) for i in range(r[2])})
            return 0
        if n == bpflsm.HELPER_MAP_UPDATE:
            self.tables["seen"][bytes(self.mem.get(r[2] + i, 0) for i in range(4))] = \
                bytes(self.mem.get(r[3] + i, 0) for i in range(piprun.VALUE))
            return 0
        return super().helper(n, r)

    def said(self):
        assert self.run(piprun.program(OFF, 3), CTX) == "allow"
        return self.tables["seen"].get(struct.pack("<I", 7))


class _Seen(unittest.TestCase):
    """`self.seen[pid]`: lo que el núcleo copió de cada exec."""

    def setUp(self):
        piprun.reset()
        self.addCleanup(piprun.reset)
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.seen = {}

        def elem(cmd, fd, key, value=None, flags=0):
            self.assertEqual((cmd, fd, len(value)), (bpflsm.BPF_MAP_LOOKUP_ELEM, 9, piprun.VALUE))
            pid, = struct.unpack("<I", key)
            if pid not in self.seen:
                raise bpflsm.BpfError(2, "no está")
            return self.seen[pid]
        for p in (mock.patch.object(bpflsm, "_elem", elem),
                  mock.patch.object(kshield, "exe_key_of", lambda p: struct.pack("<QIIQ", 77, 0xfe00001, 1, 2)
                                    if os.path.basename(p).startswith("python") else None)):
            p.start()
            self.addCleanup(p.stop)
        piprun._kernel.update(mode="on", fds={"seen": 9})
        self.addCleanup(piprun._kernel.update, fds={}, mode=None)      # no es un descriptor de verdad

    def exec_(self, pid, *args, comm=b"python3", there=True):
        got = Machine(comm, args, there).said()
        self.seen.pop(pid, None) if got is None else self.seen.update({pid: got})
        return got


class TheArguments(_Seen):
    def test_what_is_noted_of_an_exec(self):
        raw = self.exec_(7, "python3", "-m", "pip", "install", "flask")
        self.assertEqual(struct.unpack_from("<QQQIIQ", raw), (5000, 1_000_000_000, 77, 0xfe00001, 0, 29))
        self.assertEqual(raw[piprun.AT_ARGS:].rstrip(b"\0"), b"python3\0-m\0pip\0install\0flask")
        with mock.patch.object(piprun.time, "monotonic", lambda: 61.0), mock.patch.object(piprun.time, "time", lambda: 5000.0):
            self.assertEqual(piprun._given(7, "/usr/bin/python3"), (4940.0, ["-m", "pip", "install", "flask"]))
        self.assertIsNotNone(self.exec_(7, "x", comm=b"platform-python"))
        for comm in (b"bash", b"pip3", b"", b"pyt"):
            self.assertIsNone(self.exec_(7, "python3", "-m", "pip", comm=comm), comm)

    def test_more_than_what_fits(self):
        long = "x" * piprun.ARGS
        raw = self.exec_(7, "python3", "-m", "pip", "install", long)
        self.assertEqual(struct.unpack_from("<Q", raw, piprun.AT_SIZE)[0], len(long) + 24)
        self.assertEqual(piprun._given(7, "/usr/bin/python3")[1], ["-m", "pip", "install"], "sin lo que quedó a medias")
        fits = "x" * (piprun.ARGS - 12)
        self.exec_(7, "python3", "-c", fits)
        self.assertEqual(piprun._given(7, "/usr/bin/python3")[1], ["-c", fits])

    def test_what_could_not_be_copied(self):
        self.exec_(7, "python3", "-m", "pip")
        self.exec_(7, "python3", "-m", "pip", there=False)
        self.assertEqual(struct.unpack_from("<Q", self.seen[7], piprun.AT_SIZE)[0], 0, "y no queda lo de antes")
        self.assertIsNone(piprun._given(7, "/usr/bin/python3"))

    def test_of_another_file_or_not_seen(self):
        self.exec_(7, "python3", "-m", "pip")
        self.assertIsNone(piprun._given(8, "/usr/bin/python3"))
        self.assertIsNone(piprun._given(7, "/no/esta"))
        for at in (piprun.AT_INODE, piprun.AT_DEV):
            other = bytearray(self.seen[7])
            other[at] ^= 1
            self.seen[9] = bytes(other)
            self.assertIsNone(piprun._given(9, "/usr/bin/python3"))
        piprun._kernel["mode"] = "off"
        self.assertIsNone(piprun._given(7, "/usr/bin/python3"))

    def test_a_kernel_that_does_not_take_it(self):
        piprun._kernel.update(mode=None, fds={})
        self.assertEqual(piprun.blind(), "aún sin cargar")
        asked = []
        with mock.patch.object(piprun.sys, "platform", "linux"), \
                mock.patch.object(piprun, "offsets", lambda: asked.append(1)):
            for _ in range(piprun.TRIES + 2):
                self.assertFalse(piprun.start())
        self.assertEqual((len(asked), piprun.blind()), (piprun.TRIES, "BTF"))
        for error, why in ((KeyError("task_struct"), "'task_struct'"), (AssertionError(), "AssertionError")):
            piprun.reset()
            with mock.patch.object(piprun.sys, "platform", "linux"), \
                    mock.patch.object(piprun, "offsets", mock.Mock(side_effect=error)):
                self.assertFalse(piprun.start())
            self.assertEqual(piprun.blind(), why)
        closed = []
        piprun.reset()
        with mock.patch.object(piprun.sys, "platform", "linux"), mock.patch.object(piprun, "offsets", lambda: OFF), \
                mock.patch.object(bpflsm, "map_create", lambda *a: 21), mock.patch.object(piprun.os, "close", closed.append), \
                mock.patch.object(kshield, "_raw_load", mock.Mock(side_effect=bpflsm.BpfError(13, "no"))):
            self.assertFalse(piprun.start())
            self.assertEqual((closed, piprun._kernel["fds"]), ([21], {}))
            with mock.patch.object(kshield, "_raw_load", lambda code, name: 22), \
                    mock.patch.object(kshield, "_raw_attach", lambda fd, tp: 23 if (fd, tp) == (22, "sched_process_exec") else 0):
                self.assertTrue(piprun.start())
                self.assertTrue(piprun.start())
            self.assertIsNone(piprun.blind())
            piprun.stop()
            self.assertEqual(closed, [21, 23, 22, 21])


class WhatRan(_Seen):
    def empty(self):
        piprun._runs.clear()
        piprun._asked.clear()

    def tool(self, name):
        path = f"{self.root}/{name}"
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("#\n")
        return path

    def test_an_installer_by_its_name(self):
        for name in ("pip", "pip3", "pip3.13", "pip-3.13", "pipx", "uv", "uvx", "poetry", "pdm", "pipenv", "conda", "mamba"):
            self.empty()
            exe = self.tool(name)
            began = time.time()
            piprun.note(7, exe)
            piprun.on_exec(7)
            (when, path, born), = piprun.runs()
            self.assertEqual((path, born), (exe, os.stat(exe).st_ctime_ns / 1e9))
            self.assertTrue(began - 1 <= when <= time.time())
        self.empty()
        for name in ("pipewire", "zip", "pip.conf", "python3-config", "uvicorn"):
            piprun.note(7, f"{self.root}/{name}")
        self.assertFalse(piprun._asked)
        self.assertEqual(piprun.runs(), [])

    def test_the_command_line_of_a_python(self):
        for args, want in ((["-m", "pip", "install", "x"], "-m"), (["-mpip"], "-m"), (["-Im", "pip"], "-m"),
                           (["-X", "dev", "-m", "pip"], "-m"), (["-W", "ignore", "-I", "/usr/bin/pip3", "install"], "/usr/bin/pip3"),
                           (["/usr/bin/app.py", "-m", "pip"], None), (["-c", "x", "-m", "pip"], None), (["-Ic", "pip"], None),
                           (["-c", "/usr/bin/pip"], None), (["-cm", "pip"], None), (["-Ic", "/usr/bin/pip"], None),
                           (["-m", "http.server"], None), (["pip"], None), (["-m"], None), ([], None), (["-I"], None)):
            self.assertEqual(piprun._what(args), want, args)

    def test_a_python_is_looked_at_when_its_exec_is_over(self):
        exe, mine = self.tool("python3.13"), self.tool("pip")
        self.exec_(7, "python3", "-m", "pip", "install", "flask")
        self.exec_(8, "python3", mine, "install")
        self.exec_(9, "python3", "/srv/app.py")                    # y del 10 no se vio el exec
        for pid in (7, 8, 9, 10):
            piprun.note(pid, exe)
        self.assertEqual(list(piprun._runs), [], "nada todavía: está a mitad del exec")
        with mock.patch.object(piprun, "SETTLE_S", 60.0):
            piprun.on_exec(7)
            self.assertEqual([r[1] for r in piprun._runs], [exe])
            self.assertEqual(len(piprun._asked), 3)
        with mock.patch.object(piprun, "SETTLE_S", -1.0):
            piprun.on_exec(11)                          # los demás, que ya han tenido tiempo
        self.assertEqual([r[1] for r in piprun.runs()], [exe, mine])
        self.assertFalse(piprun._asked)
        self.empty()
        piprun.note(7, exe)
        with mock.patch.object(piprun.time, "monotonic", lambda: 1000.0), mock.patch.object(piprun.time, "time", lambda: 5000.0):
            piprun.on_exec(7)
        self.assertEqual(piprun._runs[0][0], 4001.0, "la hora del exec, no la de cuando se mira")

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
            code = f.read()
        body = {name: code.split(f"def {name}(", 1)[1].split("\ndef ", 1)[0] for name in ("_listen", "_on_exec", "_judge")}
        self.assertIn("piprun.on_exec(pid)", body["_on_exec"])
        for reader in ("_listen", "_judge"):             # lo que cuenta el núcleo y lo que se mira cuando no lo contó
            self.assertIn("_on_exec(pid, root, enforce", body[reader], reader)


if __name__ == "__main__":
    unittest.main()

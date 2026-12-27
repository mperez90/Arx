"""0.1.3 · lo que responde libcrypt (cryptprobe): el resumen, qué bibliotecas, cuándo vale y qué dice el estado."""
import os

os.environ["ARX_LANG"] = "es"

import pathlib  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, locale_es  # noqa: E402
from arx.modules import cryptprobe as c  # noqa: E402

FIELD = b"$y$j9T$abcdefgh$0123456789012345678901234567890123456789012"
M = (1 << 64) - 1


def interpret(code: bytes, returned: bytes, uid: int = 0, full: bool = False, chain=((70, 60), (60, 50))) -> dict:
    """El programa, instrucción a instrucción, en un núcleo de mentira: qué puso en el mapa ({clave: valor}) y cuántas
    respuestas contó como perdidas. Solo las instrucciones y las funciones que usa; otra cualquiera es un fallo."""
    mem = bytearray(1 << 16)
    ctx, stack, user, cell = 0x100, 0x1000, 0x2000, 0x3000
    struct.pack_into("<Q", mem, ctx + 80, user)
    mem[user:user + len(returned) + 1] = returned + b"\0"
    tasks = {}
    for i, (_pid, _parent) in enumerate(chain):          # la tarea i, su padre la i+1
        tasks[0x4000 + i * 64] = i
        struct.pack_into("<Q", mem, 0x4000 + i * 64 + 8, 0x4000 + (i + 1) * 64)
        struct.pack_into("<I", mem, 0x4000 + (i + 1) * 64 + 16, _parent)
    r, put, i = [0] * 11, {}, 0
    r[1], r[10] = ctx, stack
    while True:
        op, regs, off, imm = struct.unpack_from("<BBhi", code, 8 * i)
        d, s = regs & 15, regs >> 4
        i += 1
        if op == 0x18:
            r[d] = (struct.unpack_from("<I", code, 8 * i - 4)[0] | struct.unpack_from("<I", code, 8 * i + 4)[0] << 32) & M
            i += 1
        elif op == 0xBF:
            r[d] = r[s]
        elif op == 0xB7:
            r[d] = imm & M
        elif op == 0x07:
            r[d] = (r[d] + imm) & M
        elif op == 0x67:
            r[d] = (r[d] << imm) & M
        elif op == 0x77:
            r[d] >>= imm
        elif op == 0xAF:
            r[d] ^= r[s]
        elif op == 0x2F:
            r[d] = (r[d] * r[s]) & M
        elif op == 0x79:
            r[d] = struct.unpack_from("<Q", mem, r[s] + off)[0]
        elif op == 0x7A:
            struct.pack_into("<q", mem, r[d] + off, imm)
        elif op == 0x7B:
            struct.pack_into("<Q", mem, r[d] + off, r[s])
        elif op == 0x63:
            struct.pack_into("<I", mem, r[d] + off, r[s] & 0xFFFFFFFF)
        elif op == 0xDB:
            struct.pack_into("<Q", mem, r[d] + off, struct.unpack_from("<Q", mem, r[d] + off)[0] + r[s])
        elif op == 0x15:
            i += off if r[d] == imm & M else 0
        elif op == 0x55:
            i += off if r[d] != imm & M else 0
        elif op == 0x25:
            i += off if r[d] > imm & M else 0
        elif op == 0x05:
            i += off
        elif op == 0x95:
            return {"put": put, "lost": struct.unpack_from("<Q", mem, cell)[0]}
        elif op == 0x85:
            if imm == 15:
                r[0] = 1000 << 32 | uid
            elif imm == 14:
                r[0] = chain[0][0] << 32 | chain[0][0]
            elif imm == 125:
                r[0] = 5_000_000_000
            elif imm == 35:
                r[0] = 0x4000
            elif imm == 114:
                text = bytes(mem[r[3]:r[3] + r[2]]).split(b"\0")[0][:r[2] - 1] + b"\0"
                mem[r[1]:r[1] + len(text)] = text
                r[0] = len(text)
            elif imm == 113:
                mem[r[1]:r[1] + r[2]] = mem[r[3]:r[3] + r[2]]
                r[0] = 0
            elif imm == 2:
                if full:
                    r[0] = -7 & M
                else:
                    put[bytes(mem[r[2]:r[2] + 16])] = bytes(mem[r[3]:r[3] + 16])
                    r[0] = 0
            elif imm == 1:
                r[0] = cell
            else:
                raise AssertionError(f"helper {imm}")
        else:
            raise AssertionError(f"op {op:#x}")


class TheProgram(unittest.TestCase):
    def setUp(self):
        self.seeds = c.new_seeds()
        self.code = c.program(3, 4, 80, {"real_parent": 8, "tgid": 16}, self.seeds)

    def test_what_it_keeps_is_the_same_digest(self):
        for text in (FIELD, b"$6$rounds=656000$" + b"s" * 16 + b"$" + b"h" * 86, b"x" * 200, b"*0", b""):
            got = interpret(self.code, text)["put"]
            self.assertEqual(len(got), 1)
            (key, val), = got.items()
            self.assertEqual(struct.unpack("<QII", key), (c.digest(text, self.seeds), 70, 0))
            self.assertEqual(struct.unpack("<QII", val), (5_000_000_000, 60, 50))

    def test_the_text_is_not_in_what_it_keeps(self):
        (key, val), = interpret(self.code, FIELD)["put"].items()
        self.assertFalse(any(FIELD[i:i + 4] in key + val for i in range(len(FIELD) - 3)))

    def test_only_root_and_what_does_not_fit_is_counted(self):
        self.assertEqual(interpret(self.code, FIELD, uid=1000), {"put": {}, "lost": 0})
        self.assertEqual(interpret(self.code, FIELD, full=True), {"put": {}, "lost": 1})

    def test_another_text_or_another_load_is_another_digest(self):
        self.assertNotEqual(c.digest(FIELD, self.seeds), c.digest(FIELD[:-1] + b"3", self.seeds))
        self.assertNotEqual(c.digest(FIELD, self.seeds), c.digest(FIELD, c.new_seeds()))


class WhatWasSeen(unittest.TestCase):
    def setUp(self):
        self.addCleanup(c._live.update, dict(c._live))
        c._live["seeds"] = c.new_seeds()

    def test_by_pid_and_time(self):
        got = [(c.digest(FIELD, c._live["seeds"]), 100.0, frozenset({70, 60, 50}))]
        self.assertTrue(c.answered(FIELD, {60}, 90.0, got, 102.0))
        self.assertTrue(c.answered(FIELD, None, 90.0, got))
        self.assertFalse(c.answered(FIELD, {61}, 90.0, got))
        self.assertFalse(c.answered(FIELD, {60}, 101.0, got))
        self.assertFalse(c.answered(FIELD, {60}, 90.0, got, 99.0))
        self.assertFalse(c.answered(b"$y$other", {60}, 90.0, got))

    def test_covers_only_what_came_well_after_it_was_put(self):
        with tempfile.NamedTemporaryFile() as f:
            key = c._key(f.name)
            c._live.update(map=9, why=None, libs=[(f.name, key)], hooks={key: {"path": f.name, "fds": [], "since": 50.0}})
            self.assertFalse(c.covered(50.0 + c.LEAD_S - 1))
            self.assertTrue(c.covered(50.0 + c.LEAD_S))
            c._live["libs"] = [(f.name, (0, 0))]             # un paquete la acaba de cambiar
            self.assertFalse(c.covered(1000.0))
            c._live.update(libs=[(f.name, key)], why="attach")
            self.assertFalse(c.covered(1000.0))


class WhereItGoes(unittest.TestCase):
    def test_each_library_once_and_only_from_root(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "libcrypt.so.1.1.0")
            pathlib.Path(real).write_bytes(b"x")
            os.symlink("libcrypt.so.1.1.0", os.path.join(d, "libcrypt.so.1"))
            globs = (f"{d}/libcrypt.so.1*",)
            got = c.libraries(globs, lambda p, st: True)
            self.assertEqual([p for p, _k in got], [os.path.realpath(real)])
            self.assertEqual(c.libraries(globs, lambda p, st: False), [])

    def test_without_it_the_state_says_why(self):
        from arx.modules import smbprobe
        self.addCleanup(c._live.update, dict(c._live))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(config, "state_dir", return_value=pathlib.Path(d)):
            for why, patch in (("arch", mock.patch.object(c.platform, "machine", return_value="s390x")),
                               ("nouprobe", mock.patch.object(smbprobe, "UPROBE_PMU", d + "/none")),
                               ("nolib", mock.patch.object(c, "libraries", return_value=[]))):
                c._live.update(map=None, next=0.0, libs=[], why="starting")
                with mock.patch.object(c.platform, "machine", return_value="x86_64"), \
                        mock.patch.object(smbprobe, "UPROBE_PMU", d), patch:
                    self.assertFalse(c.ensure(1.0))
                    self.assertFalse(c.ensure(2.0))          # y no se vuelve a intentar enseguida
                self.assertEqual(c.status()["why"], why)
                self.assertFalse(c.status()["active"])
            c.stop()
            self.assertEqual(c.status()["why"], "notneeded")

    def test_every_reason_has_its_translation(self):
        for why in c.WHY:
            self.assertIn(c.why_text({"why": why, "args": {"kernel": "K", "error": "E"}}).replace("(K)", "({kernel})")
                          .replace(": E", ": {error}"), locale_es.ES.values(), why)
        self.assertIn("6.12", c.why_text({"why": "seccomp", "args": {"kernel": "6.12"}}))


if __name__ == "__main__":
    unittest.main()

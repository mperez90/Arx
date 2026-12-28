"""0.1.3 · lo que responde libcrypt (cryptprobe): el resumen, qué bibliotecas, cuándo vale y qué dice el estado."""
import os

os.environ["ARX_LANG"] = "es"

import pathlib  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, locale_es  # noqa: E402
from arx.modules import bpflsm, users  # noqa: E402
from arx.modules import accesskeys, smbprobe  # noqa: E402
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

    def test_covers_only_what_began_after_it_was_put(self):
        with tempfile.NamedTemporaryFile() as f:
            key = c._key(f.name)
            c._live.update(map=9, why=None, libs=[(f.name, key)], hooks={key: {"path": f.name, "fds": [], "since": 50.0}})
            self.assertFalse(c.covered(49.9))
            self.assertTrue(c.covered(50.0))
            c._live["libs"] = [(f.name, (0, 0))]             # un paquete la acaba de cambiar
            self.assertFalse(c.covered(1000.0))
            c._live.update(libs=[(f.name, key)], why="attach")
            self.assertFalse(c.covered(1000.0))


class ItsSites(unittest.TestCase):
    """Los bytes donde están puestas se conocen mientras lo están."""

    def test_known_from_before_until_they_are_out(self):
        self.addCleanup(c._live.update, {**c._live})
        c.close()
        c._live["prog"] = 0
        seen = []

        def opened(path, off):
            seen.append(c.own_site((1, 2), off))
            return os.open(os.devnull, os.O_RDONLY)
        with mock.patch.object(c, "offsets", lambda path: [16, 32]), mock.patch("arx.modules.smbprobe._perf_open", opened), \
                mock.patch("arx.modules.smbprobe._sys", lambda: mock.Mock(ioctl=lambda *a: 0)):
            c._hook("/usr/lib/libcrypt.so.1", (1, 2))
        self.assertEqual(seen, [True, True])
        self.assertEqual([c.own_site((1, 2), n) for n in (16, 32, 17)], [True, True, False])
        self.assertFalse(c.own_site((1, 3), 16))
        c._live["prog"] = None
        c.close()
        self.assertFalse(c.own_site((1, 2), 16))


class RoomInTheMap(unittest.TestCase):
    def setUp(self):
        self.now, self.map, self.calls = 5000.0, {}, []
        self.stored = "$y$j9T$" + "a" * 50
        c.close()
        c._live.update(map=9, why=None, seeds=c.new_seeds(), libs=[], hooks={})
        self.addCleanup(lambda: c._live.update(map=None, seeds=None, why="starting", stored=None, dropped=0.0))
        self.reads = 0

        def rows(path, *a, **k):
            self.reads += 1
            return iter(["root:*:1::::::", f"ana:{self.stored}:1::::::"])
        self.age = 1
        sign = mock.Mock(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4)
        real = os.stat

        def stat(p, *a, **k):
            if str(p) != "/etc/shadow":
                return real(p, *a, **k)
            sign.st_ctime_ns = self.age
            if self.age is None:
                raise PermissionError(13, "no")
            return sign
        for p in (mock.patch.object(c, "boot_s", lambda: self.now), mock.patch.object(users, "_open_lines", rows),
                  mock.patch.object(c.os, "stat", stat),
                  mock.patch.object(bpflsm, "map_items", lambda *a, **k: dict(self.map)),
                  mock.patch.object(bpflsm, "map_delete", lambda fd, k: self.map.pop(k))):
            p.start()
            self.addCleanup(p.stop)

    def put(self, text, pid, at):
        self.map[struct.pack("<QII", c.digest(text.encode(), c._live["seeds"]), pid, 0)] = \
            struct.pack("<QII", int(at * 1e9), 1, 1)

    def pids(self):
        return sorted(struct.unpack_from("<I", k, 8)[0] for k in self.map)

    def test_failed_attempts_leave_at_once(self):
        """Una hora de fuerza bruta a 100 por segundo, con un barrido cada 30: nunca se llena."""
        pid = 100
        for _ in range(120):
            for n in range(3000):
                self.put("$y$j9T$" + f"{pid:050d}", pid, self.now + n / 100)
                pid += 1
            self.put(self.stored, pid, self.now + 29)
            pid += 1
            self.assertLess(len(self.map), c.MAP_MAX)
            self.now += 30
            c.sift()
        self.assertEqual(len(self.map), 20)          # los aciertos de los últimos diez minutos
        self.assertEqual(self.reads, 1)
        self.assertLess(c._live["dropped"], self.now - c.KEEP_S)

    def test_a_line_that_is_not_text_does_not_stop_it(self):
        self.stored += "\udce9"
        self.put("$y$j9T$otra", 1, self.now - 60)
        c.sift()
        self.assertEqual(self.pids(), [])

    def test_what_is_taken_out_is_not_counted_as_seen(self):
        self.put(self.stored, 1, self.now - 700)
        self.put(self.stored, 2, self.now - 500)
        c.sift()
        self.assertEqual(self.pids(), [2])
        self.assertFalse(c.covered(self.now - 701))
        self.assertTrue(c.covered(self.now - 699))
        for n in range(c.MAP_MAX // 2):              # aciertos a mansalva: se quedan los más nuevos
            self.put(self.stored, 10 + n, self.now - 100 + n / 100)
        c.sift()
        self.assertNotIn(2, self.pids())
        self.assertFalse(c.covered(self.now - 501))

    def test_a_new_password_and_a_file_that_cannot_be_read(self):
        self.put("$y$new", 1, self.now + 0.1)        # la respuesta es posterior a lo que se leyó
        c.sift()
        self.assertEqual(self.pids(), [1])
        self.stored, self.age = "$y$new", 2
        self.now += 30
        c.sift()
        self.assertEqual(self.pids(), [1])
        self.put("$y$other", 2, self.now - 1)
        self.age = None
        c.sift()
        self.assertEqual(self.pids(), [1, 2])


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

    def test_a_test_that_does_not_fit_is_done_in_the_next_sweep(self):
        went = []

        def run(argv, timeout=None, **kw):
            went.append(timeout)
            raise subprocess.TimeoutExpired(argv, timeout)

        lib, live = ("/lib/libcrypt.so.1", (1, 2)), dict(c._live)
        self.addCleanup(lambda: (c._live.clear(), c._live.update(live)))
        self.addCleanup(accesskeys.reset)
        for p in (mock.patch.object(c.platform, "machine", return_value="aarch64"),
                  mock.patch.object(smbprobe, "UPROBE_PMU", "/"), mock.patch.object(c, "libraries", lambda: [lib]),
                  mock.patch.object(c, "offsets", lambda p: [1]), mock.patch.object(c, "_key", lambda p: lib[1]),
                  mock.patch.object(c, "_safe", lambda *a: (None, {})), mock.patch.object(c, "_note"),
                  mock.patch.object(c, "_load", lambda: c._live.update(map=-1) or {}),
                  mock.patch.object(c, "_hook", lambda p, k: c._live["hooks"].update({k: {"fds": []}})),
                  mock.patch.object(c.runcmd, "run", run), mock.patch.object(c.os, "close")):
            p.start()
            self.addCleanup(p.stop)
        c._live.update(map=None, hooks={}, libs=[], next=0.0, scan=0.0, untested=False)
        accesskeys.begin()
        accesskeys._sweep["spent"] = accesskeys.SWEEP_BUDGET_S - 1          # le queda poco: no cuenta como fallo
        self.assertRaises(accesskeys.Late, c.ensure, 1.0)
        self.assertLessEqual(went[0], 1.0)
        accesskeys._sweep["spent"] = accesskeys.SWEEP_BUDGET_S              # y sin nada, ni se lanza
        self.assertRaises(accesskeys.Late, c.ensure, 2.0)
        self.assertEqual(len(went), 1)
        accesskeys.begin()
        with mock.patch.object(c, "self_test", mock.Mock(return_value=True)) as tested:
            self.assertTrue(c.ensure(3.0))
            self.assertTrue(c.ensure(4.0))
            self.assertEqual(tested.call_count, 1)
        c._live["untested"] = True
        self.assertFalse(c.ensure(5.0))                                    # con todo el plazo, sí es un fallo
        self.assertIsNone(c._live["map"])

    def test_every_reason_has_its_translation(self):
        for why in c.WHY:
            self.assertIn(c.why_text({"why": why, "args": {"kernel": "K", "error": "E"}}).replace("(K)", "({kernel})")
                          .replace(": E", ": {error}"), locale_es.ES.values(), why)
        self.assertIn("6.12", c.why_text({"why": "seccomp", "args": {"kernel": "6.12"}}))


if __name__ == "__main__":
    unittest.main()

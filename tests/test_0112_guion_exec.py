"""Qué guion corre cada proceso, dicho por el núcleo en el exec (0.1.2): lo que apuntan los cuatro programas, lo que un gate
nuevo encuentra y lo que se siembra al empezar.

Los programas se ejecutan en una máquina de prueba; nada de esto toca el núcleo.
"""
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"),
                os.path.dirname(os.path.abspath(__file__))]

from test_0112_gaterelay import ByteVM  # noqa: E402

from arx.modules import bpflsm, execscript, kshield, readerlog, secretreads  # noqa: E402

OFF = {"check": 9, "file": 0, "filename": 8, "interp": 16, "buf": 32, "f_inode": 8, "i_ino": 16, "i_sb": 24, "i_gen": 32,
       "s_dev": 40, "pid": 0, "tgid": 4, "group_leader": 8, "start": 16, "ctime_sec": 48, "ctime_nsec": 56,
       "ctime_nsec_w": 4}
FDS = {"scripts": 3, "pending": 4, "names": 5, "state": 6}
SIZES = {"scripts": (4, execscript.VALUE), "pending": (4, execscript.KEY), "names": (execscript.KEY, execscript.NAME),
         "state": (4, 8)}
DEV = 0xfe00001
CTX, BPRM, FILE, INODE, SB, NAME, INTERP = (0x1000 + 0x1000 * i for i in range(7))


class Machine(ByteVM):
    """Los mapas del registro, con lo que cambian los programas; y las tareas, cada una con su pid, su proceso y su inicio."""

    def __init__(self):
        super().__init__(FDS, {k: {} for k in FDS}, {k: v[0] for k, v in SIZES.items()}, 0)
        self.tables["state"] = {struct.pack("<I", i): struct.pack("<Q", 0) for i in range(2)}
        self.clock, self.full, self.tasks, self.held, self.tid = 100, False, {}, [], 0

    def helper(self, n, r):
        if n == bpflsm.HELPER_PID_TGID:
            return self.pid << 32 | self.tid
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return self.tasks[self.tid]
        if n == bpflsm.HELPER_KTIME:
            return self.clock
        if n == execscript.HELPER_READ_STR:
            for i in range(r[2]):
                self.mem[r[1] + i] = self.mem.get(r[3] + i, 0) if i < r[2] - 1 else 0
                if not self.mem[r[1] + i]:
                    break
            return 0
        if n in (bpflsm.HELPER_MAP_LOOKUP, bpflsm.HELPER_MAP_UPDATE, execscript.HELPER_MAP_DELETE):
            name = self._name(r[1])
            table, (ks, vs) = self.tables[name], SIZES[name]
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(ks))
            if n == execscript.HELPER_MAP_DELETE:
                return 0 if table.pop(key, None) is not None else -2 & self.M64
            if n == bpflsm.HELPER_MAP_LOOKUP:
                if key not in table:
                    return 0
                at, self.heap = self.heap, self.heap + vs
                self.held.append((at, name, key))
                self.mem.update({at + i: byte for i, byte in enumerate(table[key])})
                return at
            if name == "scripts" and self.full:
                return -7 & self.M64
            table[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(vs))
            return 0
        return super().helper(n, r)

    def do(self, code, *args, pid=0, tid=None):
        for i, a in enumerate(args):
            self.put(CTX + 8 * i, 8, a)
        self.pid, self.tid, self.held = pid, tid or pid, []
        got = self.run(code, CTX)
        assert got == "allow", got
        for at, name, key in self.held:            # lo que se cambia en su sitio
            if key in self.tables[name] and self.tables[name][key] is not None:
                now = bytes(self.mem.get(at + i, 0) for i in range(SIZES[name][1]))
                if name in ("pending", "state"):
                    self.tables[name][key] = now

    def born(self, pid, tgid=None, start=None):
        at = 0x100000 + 0x100 * pid
        lead = 0x100000 + 0x100 * (tgid or pid)
        self.tasks[pid] = at
        self.put(at, 4, pid)
        self.put(at + 4, 4, tgid or pid)
        self.put(at + 8, 8, lead)
        self.put(at + 16, 8, start if start is not None else pid * 1000)
        return at

    def step(self, buf, ino=7, name=b"/x", first=True, pid=1, tid=None):
        self.put(BPRM, 8, FILE)
        self.put(BPRM + 8, 8, NAME)
        self.put(BPRM + 16, 8, NAME if first else INTERP)
        for i, c in enumerate(buf.ljust(8, b"\0")[:8]):
            self.mem[BPRM + 32 + i] = c
        for i, c in enumerate(name + b"\0"):
            self.mem[NAME + i] = c
        self.put(FILE + 8, 8, INODE)
        for off, size, v in ((16, 8, ino), (24, 8, SB), (32, 4, 5), (48, 8, 1700), (56, 4, 33)):
            self.put(INODE + off, size, v)
        self.put(SB + 40, 4, DEV)
        self.do(execscript.check_program(OFF, FDS), BPRM, pid=pid, tid=tid)

    def done(self, pid, old=None):
        self.do(execscript.exec_program(OFF, FDS), self.tasks[pid], old or pid, BPRM, pid=pid)

    def exec(self, pid, script=None, name=b"/root/copia.sh", interp=b"\x7fELF", old=None):
        """Un exec entero: de un guion (el inodo `script`) o, sin él, de un programa."""
        if script:
            self.step(b"#!/bin/sh", script, name, pid=pid, tid=old)
            self.step(interp, 9, first=False, pid=pid, tid=old)
        else:
            self.step(b"\x7fELF", 9, name, pid=pid, tid=old)
        self.done(pid, old)

    def fork(self, parent, child, tgid=None, start=None):
        self.born(child, tgid, start)
        self.do(execscript.fork_program(OFF, FDS), self.tasks[parent], self.tasks[child], pid=parent)

    def free(self, pid):
        self.do(execscript.free_program(OFF, FDS), self.tasks[pid], pid=1)

    def of(self, pid):
        """(inodo, flags) del guion de ese proceso, o None."""
        raw = self.tables["scripts"].get(struct.pack("<I", pid))
        if raw is None:
            return None
        got = execscript.told(raw[8:])
        return struct.unpack_from("<Q", got["key"])[0], got["flags"]


def key(ino):
    return struct.pack("<QIIQ", ino, DEV, 33, 1700)


class WhatTheKernelNotes(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        for pid in (10, 11, 12):
            self.m.born(pid)

    def test_the_script_and_not_its_interpreter(self):
        self.m.exec(10, script=7)
        raw = self.m.tables["scripts"][struct.pack("<I", 10)]
        self.assertEqual(struct.unpack_from("<Q", raw)[0], 10_000)                 # cuándo empezó el proceso
        self.assertEqual(execscript.told(raw[8:]), {"key": key(7), "gen": 5, "flags": 0, "at": 100})
        self.assertEqual(self.m.tables["pending"], {})
        (k, name), = self.m.tables["names"].items()
        self.assertEqual((k, name.rstrip(b"\0")), (key(7) + struct.pack("<II", 5, 0), b"/root/copia.sh"))

    def test_a_long_name_fits(self):
        self.m.exec(10, script=7, name=b"/" + b"a" * 400)
        (_k, name), = self.m.tables["names"].items()
        self.assertEqual(name, b"/" + b"a" * (execscript.NAME - 2) + b"\0")

    def test_until_the_exec_is_done_nothing_changes(self):
        self.m.exec(10, script=7)
        self.m.step(b"#!/bin/sh", 8, pid=10)
        self.assertEqual(self.m.of(10), (7, 0))
        self.m.step(b"\x7fELF", 9, pid=10)                 # aquel no salió; este es de un programa
        self.m.done(10)
        self.assertEqual(self.m.of(10), (7, execscript.VIA))

    def test_a_program_that_no_script_ran_has_none(self):
        self.m.step(b"#!/bin/sh", 7, pid=10)               # este tampoco salió
        self.m.exec(10)
        self.assertIsNone(self.m.of(10))
        self.assertEqual(self.m.tables["pending"], {})
        self.m.done(11)
        self.assertIsNone(self.m.of(11))

    def test_what_a_script_runs_says_which_once(self):
        self.m.exec(10, script=7)
        self.m.fork(10, 20)
        self.assertEqual(self.m.of(20), (7, 0), "lo mismo que su padre")
        self.m.exec(20)
        self.assertEqual((self.m.of(20), self.m.of(10)), ((7, execscript.VIA), (7, 0)))
        self.m.fork(20, 21)
        self.m.exec(21)
        self.assertIsNone(self.m.of(21), "lo lanzó otro programa")
        self.m.exec(20, script=8)
        self.assertEqual(self.m.of(20), (8, 0))

    def test_an_interpreter_that_is_another_script(self):
        self.m.exec(10, script=7, interp=b"#!/bin/x")
        self.assertEqual(self.m.of(10), (7, execscript.CHAIN))
        self.m.exec(10)
        self.assertEqual(self.m.of(10), (7, execscript.CHAIN | execscript.VIA))

    def test_from_a_thread(self):
        self.m.born(33, tgid=10)
        self.m.step(b"#!/bin/sh", 7, pid=10, tid=33)
        self.m.step(b"\x7fELF", 9, first=False, pid=10, tid=33)
        self.m.done(10, old=33)
        self.assertEqual(self.m.of(10), (7, 0))
        self.assertEqual(self.m.tables["pending"], {})

    def test_threads_are_not_processes(self):
        self.m.exec(10, script=7)
        before = dict(self.m.tables["scripts"])
        self.m.fork(10, 33, tgid=10)
        self.m.free(33)
        self.assertEqual(self.m.tables["scripts"], before)

    def test_a_thread_of_the_same_instant_does_not_take_it_away(self):
        """Lo sembrado lleva el nacimiento en ticks de /proc: un hilo puede haber empezado en el mismo."""
        tick = 1_000_000_000 // os.sysconf("SC_CLK_TCK")
        self.m.born(10, start=5 * tick)
        self.m.tables["scripts"][struct.pack("<I", 10)] = \
            struct.pack("<Q", kshield.TICKS | 5) + key(7) + struct.pack("<IIQ", 5, execscript.SEED, 9)
        self.m.born(33, tgid=10, start=5 * tick + 1)
        self.m.free(33)
        self.assertEqual(self.m.of(10), (7, execscript.SEED))
        self.m.free(10)
        self.assertIsNone(self.m.of(10))

    def test_a_number_used_again_inherits_nothing(self):
        self.m.exec(10, script=7)
        self.m.born(10, start=77_000)                      # otro proceso con el mismo número
        self.m.fork(10, 20)
        self.assertIsNone(self.m.of(20))
        self.m.free(10)
        self.assertEqual(self.m.of(10), (7, 0), "no es suyo: no lo quita")
        self.m.exec(10)
        self.assertIsNone(self.m.of(10))

    def test_gone_it_leaves(self):
        self.m.exec(10, script=7)
        self.m.free(10)
        self.assertIsNone(self.m.of(10))

    def test_what_does_not_fit_is_counted_and_nobody_is(self):
        self.m.exec(10, script=7)
        self.m.full = True
        self.m.exec(10, script=8)
        self.assertIsNone(self.m.of(10))
        self.m.full = False
        self.m.exec(10, script=7)
        self.m.full = True
        self.m.fork(10, 20)
        self.assertIsNone(self.m.of(20))
        self.assertEqual(self.m.tables["state"][struct.pack("<I", execscript.LOST)], struct.pack("<Q", 2))

    def test_what_was_there_when_it_began(self):
        start = 12_345_678_901_234                         # en ns; lo sembrado lo dice en ticks de /proc
        self.m.born(10, start=start)
        self.m.tables["scripts"][struct.pack("<I", 10)] = struct.pack(
            "<Q", kshield.TICKS | start // kshield._ns_per_tick()) + key(7) + struct.pack("<IIQ", 5, execscript.SEED, 1)
        self.m.fork(10, 20)
        self.assertEqual(self.m.of(20), (7, execscript.SEED))
        self.m.exec(20)
        self.assertEqual(self.m.of(20), (7, execscript.SEED | execscript.VIA))
        self.m.free(10)
        self.assertIsNone(self.m.of(10))

    def test_every_field_is_needed(self):
        class Btf:
            KIND_FUNC = 12

            def __init__(self, missing=None):
                self.missing = missing

            def member(self, s, name):
                return None if name == self.missing else 8

            def find(self, kind, name):
                return None if name == self.missing else 5
        with mock.patch.object(kshield, "_ctime", lambda btf: {"ctime_sec": 1, "ctime_nsec": 2, "ctime_nsec_w": 4}):
            self.assertIsNotNone(execscript.offsets(Btf()))
            for name in ("bpf_lsm_bprm_check_security", "buf", "interp", "i_generation", "group_leader"):
                self.assertIsNone(execscript.offsets(Btf(name)), name)


class TheFile(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "copia")

    def write(self, text):
        with open(self.path, "wb") as f:
            f.write(text)

    def test_its_first_line(self):
        for text, want in ((b"#!/bin/sh\necho\n", ["/bin/sh"]), (b"#! /usr/bin/perl -w -T \nx", ["/usr/bin/perl", "-w -T"]),
                           (b"#!/usr/bin/env python3\n", ["/usr/bin/env", "python3"]), (b"echo\n", []), (b"", []),
                           (b"#!\n/bin/sh\n", [])):
            self.write(text)
            self.assertEqual(execscript.shebang(self.path), want, text)
        self.assertEqual(execscript.shebang(self.path + "x"), [])

    def test_what_its_interpreter_calls_itself(self):
        for text, want in ((b"#!/bin/sh -e\n", {"/bin/sh"}), (b"#!/usr/bin/env python3\n", {"python3"}), (b"x", set())):
            self.write(text)
            self.assertEqual(execscript.called_by(self.path), want, text)

    def test_the_same_file_and_unchanged(self):
        self.write(b"#!/bin/sh\n")
        with mock.patch.object(kshield, "exe_key_of", lambda p: b"k" * 24), \
                mock.patch.object(execscript, "generation", lambda p: self.gen):
            for gen, told, same in ((5, 5, True), (5, 6, False), (0, 6, True), (5, 0, True)):
                self.gen = gen
                self.assertEqual(execscript.is_it(self.path, {"key": b"k" * 24, "gen": told}), same, (gen, told))
            self.assertFalse(execscript.is_it(self.path, {"key": b"o" * 24, "gen": 5}))

    def test_a_file_that_is_not_there_has_no_generation(self):
        self.assertEqual(execscript.generation(self.path), 0)


class Store:
    """Lo clavado en bpffs: nombre → descriptor."""

    def __init__(self, there=()):
        self.there = dict(there)

    def exists(self, name):
        return name in self.there

    def get(self, name):
        return self.there.get(name)

    def pin(self, fd, name):
        self.there[name] = fd
        return True


class TheRegister(unittest.TestCase):
    def setUp(self):
        self.next, self.closed, self.updates, self.spec = iter(range(100, 300)), [], [], True
        for p in (mock.patch.object(bpflsm, "map_create", lambda *a, **k: next(self.next)),
                  mock.patch.object(bpflsm, "prog_load", lambda *a, **k: (next(self.next), "")),
                  mock.patch.object(bpflsm, "attach", lambda fd: next(self.next)),
                  mock.patch.object(bpflsm, "map_update", lambda fd, k, v: self.updates.append((k, v))),
                  mock.patch.object(kshield, "_raw_load", lambda code, name: next(self.next)),
                  mock.patch.object(kshield, "_raw_attach", lambda fd, tp: next(self.next)),
                  mock.patch.object(kshield, "boottime_ns", lambda: 55),
                  mock.patch.object(kshield, "_map_spec_ok", lambda *a: self.spec),
                  mock.patch.object(execscript.os, "close", self.closed.append),
                  mock.patch.object(execscript.Scripts, "seed", lambda s: 3)):
            p.start()
            self.addCleanup(p.stop)

    def test_the_first_time_it_looks_at_what_was_running(self):
        store = Store()
        s = execscript.Scripts(OFF, store)
        self.assertEqual((s.reused, s.seeded, s.pinned), (False, 3, True))
        self.assertEqual(set(store.there), {*execscript.LINKS, *execscript.Scripts.MAPS})
        self.assertEqual(self.updates, [(struct.pack("<I", execscript.SINCE), struct.pack("<Q", 55))])

    def test_the_next_gate_goes_on_with_the_same_maps(self):
        store = Store()
        maps = execscript.Scripts(OFF, store).map_fds
        self.updates.clear()
        s = execscript.Scripts(OFF, store)
        self.assertEqual((s.reused, s.seeded, s.map_fds, self.updates), (True, 0, maps, []))

    def test_with_a_gap_or_another_shape_it_starts_again(self):
        store = Store()
        maps = execscript.Scripts(OFF, store).map_fds
        del store.there["scr_fork"]
        s = execscript.Scripts(OFF, store)
        self.assertEqual((s.reused, s.seeded), (False, 3))
        self.assertFalse(set(s.map_fds.values()) & set(maps.values()))
        self.spec = False
        self.assertFalse(execscript.Scripts(OFF, store).reused)
        self.spec = True
        del store.there["scr_names"]
        self.closed.clear()
        self.assertFalse(execscript.Scripts(OFF, store).reused)
        self.assertTrue(self.closed, "los que sí estaban no se quedan abiertos")

    def test_if_one_does_not_load_nothing_stays(self):
        with mock.patch.object(kshield, "_raw_attach", mock.Mock(side_effect=bpflsm.BpfError(22, "no"))), \
                self.assertRaises(bpflsm.BpfError):
            execscript.Scripts(OFF, Store())
        self.assertEqual(len(self.closed), 7)            # cuatro mapas, el primer programa, su enlace y el segundo

    def test_the_name_it_was_run_by(self):
        s, told = execscript.Scripts(OFF), {"key": key(7), "gen": 5}
        seen = []

        def elem(cmd, fd, k, v=None, flags=0):
            seen.append((fd, k))
            return b"/root/copia.sh".ljust(execscript.NAME, b"\0")
        with mock.patch.object(bpflsm, "_elem", elem):
            self.assertEqual(s.name(told), "/root/copia.sh")
        self.assertEqual(seen, [(s.map_fds["names"], key(7) + struct.pack("<II", 5, 0))])
        with mock.patch.object(bpflsm, "_elem", mock.Mock(side_effect=bpflsm.BpfError(2, "no"))):
            self.assertIsNone(s.name(told))


class WhatWasRunning(unittest.TestCase):
    """La siembra: los guiones de antes, como los deja el núcleo al ejecutarlos."""

    noted = ()

    def seed(self, tree, images=None):
        s, there = execscript.Scripts.__new__(execscript.Scripts), {}
        s.map_fds = {"scripts": 3}
        images = images or {}

        def elem(cmd, fd, k, v=None, flags=0):
            if struct.unpack("<I", k)[0] in self.noted:
                raise bpflsm.BpfError(17, "ya está")
            self.assertEqual(flags, execscript.NOEXIST)
            there[struct.unpack("<I", k)[0]] = v
        with mock.patch.object(execscript.os, "listdir", lambda p: [*map(str, tree), "self"]), \
                mock.patch.object(secretreads, "_image", lambda pid: next(images[pid]) if pid in images else 5), \
                mock.patch.object(secretreads, "_line", lambda pid, args: tree[pid] and (*tree[pid], "/")), \
                mock.patch.object(kshield, "proc_ticks", lambda pid: pid), \
                mock.patch.object(kshield, "exe_key_of", lambda p: key(7)), \
                mock.patch.object(execscript, "generation", lambda p: 5), \
                mock.patch.object(execscript, "called_by", lambda p: {"/usr/bin/python3"}), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: there.pop(struct.unpack("<I", k)[0])), \
                mock.patch.object(bpflsm, "_elem", elem):
            return s.seed(), there

    def test_only_what_ran_as_a_script(self):
        py = "/usr/bin/python3.13"
        n, there = self.seed({10: (py, ["/usr/bin/python3", "/usr/bin/borg"]), 11: (py, ["python3", "/usr/bin/borg"]),
                              12: ("/usr/bin/restic", ["restic"]), 13: None, 14: (py, ["/usr/bin/python3", "-c", "x"])})
        self.assertEqual((n, set(there)), (1, {10}))
        self.assertEqual(struct.unpack_from("<Q", there[10])[0], kshield.TICKS | 10)
        got = execscript.told(there[10][8:])
        self.assertEqual((got["key"], got["gen"], got["flags"]), (key(7), 5, execscript.SEED))

    def test_what_the_kernel_noted_or_changed_meanwhile_is_not_touched(self):
        line = ("/usr/bin/python3.13", ["/usr/bin/python3", "/usr/bin/borg"])
        self.noted = (10,)
        self.assertEqual(self.seed({10: line, 11: line}, {11: iter([5, 6])}), (0, {}))


class WithTheOneWhoOpens(unittest.TestCase):
    """Lo mismo, copiado a lo que se apunta de quien abre lo guardado."""

    def test_only_what_is_its_own(self):
        for start, birth, there in ((10_000, 10_000, True), (10_000, 11_000, False)):
            m = Machine()
            m.born(10, start=start)
            m.tables["scripts"][struct.pack("<I", 10)] = struct.pack("<Q", birth) + key(7) + struct.pack("<IIQ", 5, 0, 9)
            code = bpflsm.assemble([bpflsm.ldx_dw(9, 1, 0), *[bpflsm.st_dw(10, i, 0) for i in range(-40, 0, 8)],
                                    *execscript.copy_told(OFF, 3, 9, -40, -56, "s"),
                                    bpflsm.mov_imm(0, 0), bpflsm.exit_()])
            m.do(code, m.tasks[10], pid=10)
            got = execscript.told(bytes(m.mem.get(0x7FFF0000 - 40 + i, 0) for i in range(execscript.TOLD)))
            self.assertEqual(got, {"key": key(7), "gen": 5, "flags": 0, "at": 9} if there else None)
        self.assertEqual(readerlog.VALUE, readerlog.TOLD + 5 * execscript.TOLD)
        self.assertLessEqual(-readerlog.TMP, 512, "cabe en la pila de un programa")


if __name__ == "__main__":
    unittest.main()

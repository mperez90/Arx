"""Quién abre lo que solo lee el gate (0.1.2): lo apunta el núcleo en ese instante, lo mira el gate al momento, y si este
núcleo no puede decirlo, se dice. Y quién lanzó cada proceso, según el linaje.

Los programas se ejecutan en una máquina de prueba; nada de esto toca el núcleo ni lee ningún secreto.
"""
import os
import struct
import sys
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"),
                os.path.dirname(os.path.abspath(__file__))]

from test_0112_gaterelay import ByteVM  # noqa: E402

from arx.modules import bpflsm, execscript, kcover, kshield, readerlog, secretreads, selfprotect  # noqa: E402

EXE = struct.pack("<QII", 777, 0xfe00001, 4242) + struct.pack("<Q", 1_700_000_000)
OFF = {"open": 9, "f_inode": 8, "i_ino": 16, "i_sb": 24, "s_dev": 32, "mm": 40, "exe_file": 48, "arg_start": 56,
       "group_leader": 64, "start": 72, "real_parent": 80, "tgid": 88, "ctime_sec": 96, "ctime_nsec": 104,
       "ctime_nsec_w": 4}
MAPS = {"files": 3, "protect": 4, "log": 5, "ring": 6, "scripts": 7}
PID, INO, DEV = 4242, 123456, 0xfe00001


class OpenVM(ByteVM):
    """Con la tarea, el anillo y un registro cuyas entradas se cambian en su sitio."""

    def helper(self, n, r):
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return self.task[0]
        if n == bpflsm.HELPER_KTIME:
            return 99
        if n == bpflsm.HELPER_UID_GID:
            return 5 << 32 | 1003
        if n == bpflsm.HELPER_COMM:
            for i, c in enumerate(b"copia\0"):
                self.mem[r[1] + i] = c
            return 0
        if n == readerlog.HELPER_RINGBUF_OUTPUT:
            self.woken = getattr(self, "woken", 0) + (r[4] == readerlog.WAKE_ALWAYS)
            return 0
        if n == bpflsm.HELPER_MAP_UPDATE:
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(readerlog.KEY))
            if self.raced:                                     # otro hilo lo apunta justo antes
                self.tables["log"][key], self.raced = self.raced, None
            if r[4] == 1 and key in self.tables["log"]:
                return -17 & self.M64
            self.tables["log"][key] = bytes(self.mem.get(r[3] + i, 0) for i in range(readerlog.VALUE))
            return 0
        got = super().helper(n, r)
        if n == bpflsm.HELPER_MAP_LOOKUP and got and self._name(r[1]) == "log":
            self.heap += readerlog.VALUE
            self.held.append((got, bytes(self.mem.get(r[2] + i, 0) for i in range(readerlog.KEY))))
        return got

    def run(self, code, ctx):
        self.held = []
        got = super().run(code, ctx)
        for at, key in self.held:
            self.tables["log"][key] = bytes(self.mem.get(at + i, 0) for i in range(readerlog.VALUE))
        return got


def opened(log=None, role=None, listed=True, above=4, mm=True, ring=True, raced=None, off=OFF, asked=0,
           said=None):
    """(lo que dice el programa, el registro, veces que despertó) de una apertura de un proceso con `above` encima. `said`: el
    guion apuntado de cada uno ({cuántos por encima: lo que se apuntó}), si se lleva la cuenta."""
    file, inode, sb, exe, exe_inode, lead = (0x3000 + 0x100 * i for i in range(6))
    tasks = [0x5000 + 0x100 * i for i in range(6)]
    tables = {"files": {struct.pack("<QQ", INO, DEV): struct.pack("<I", 1)} if listed else {},
              "protect": {struct.pack("<I", PID): struct.pack("<I", role)} if role else {}, "log": dict(log or {}),
              "scripts": {struct.pack("<I", PID - i): struct.pack("<Q", 777_000 + i) + t for i, t in (said or {}).items()}}
    vm = OpenVM(MAPS, tables, {"files": 16, "protect": 4, "log": readerlog.KEY, "scripts": 4}, PID, task=tasks)
    vm.raced = raced
    ino, dev, nsec, sec = struct.unpack("<QIIQ", EXE)
    puts = [(0x1000, 8, file), (file + 8, 8, inode), (inode + 16, 8, INO), (inode + 24, 8, sb), (sb + 32, 4, DEV),
            (exe + 8, 8, exe_inode), (exe_inode + 16, 8, ino), (exe_inode + 24, 8, sb), (exe_inode + 96, 8, sec),
            (exe_inode + 104, 4, nsec | asked), (tasks[0] + 64, 8, lead), (lead + 72, 8, 777_000),
            (lead + 88, 4, PID)]
    for i, t in enumerate(tasks[:above + 1]):
        m = 0x8000 + 0x100 * i
        puts += [(t + 40, 8, m if mm else 0), (m + 48, 8, exe), (m + 56, 8, 1000 * (i + 1)), (t + 88, 4, PID - i),
                 (t + 80, 8, tasks[i + 1] if i < above else 0)]
        if i:                                                      # el líder de cada uno de los de encima es él mismo
            puts += [(t + 64, 8, t), (t + 72, 8, 777_000 + i)]
    for at, size, v in puts:
        vm.put(at, size, v)
    code = readerlog.program(off, 3, 4, 5, 6 if ring else None, None if said is None else 7)
    return vm.run(code, 0x1000), tables["log"], getattr(vm, "woken", 0)


class WhatTheKernelNotes(unittest.TestCase):
    def one(self, log):
        self.assertEqual(len(log), 1)
        (k, v), = log.items()
        return readerlog.record(k, v)

    def test_who_it_was(self):
        got, log, woken = opened()
        self.assertEqual((got, woken), ("allow", 1))                 # nunca niega: lo hacen los otros programas
        self.assertEqual(self.one(log), {
            "pid": PID, "exe": EXE, "class": 1, "args": 1000, "ino": INO, "n": 1, "ktime": 99, "birth": 777_000,
            "uid": 1003, "comm": "copia", "script": None, "above": [(PID - i, 1000 * (i + 1), None) for i in range(1, 5)]})

    def test_the_script_each_one_runs(self):
        """El suyo y el de cada uno de los de encima, cada cual en su sitio."""
        def noted(i):
            return struct.pack("<QIIQIIQ", 100 + i, 9, 0, 1700, i, 0, 50 + i)
        got, log, _w = opened(said={0: noted(0), 2: noted(2), 4: noted(4)})
        rec = self.one(log)
        self.assertEqual((got, rec["script"]), ("allow", execscript.told(noted(0))))
        self.assertEqual([a[2] for a in rec["above"]], [None, execscript.told(noted(2)), None, execscript.told(noted(4))])
        self.assertEqual([a[:2] for a in rec["above"]], [(PID - i, 1000 * (i + 1)) for i in range(1, 5)])
        rec = self.one(opened(said={1: noted(1)})[1])
        self.assertEqual((rec["script"], rec["above"][0][2]["gen"]), (None, 1))

    def test_the_ctime_is_the_one_stat_gives(self):
        """Desde Linux 6.13, el bit de arriba de los nanosegundos dice que alguien preguntó por el ctime: no es de él."""
        _got, log, _w = opened(asked=1 << 31)
        self.assertEqual(self.one(log)["exe"], EXE)
        for width in (4, 8):
            vm = ByteVM({}, {}, {}, PID)
            for at, size, v in ((0x2000 + 16, 8, 7), (0x2000 + 24, 8, 0x2800), (0x2800 + 32, 4, 9), (0x2000 + 96, 8, 1700),
                                (0x2000 + 104, 4, 555 | (1 << 31 if width == 4 else 0))):
                vm.put(at, size, v)
            vm.run(bpflsm.assemble([bpflsm.mov_reg(6, 1), *kshield.inode_key({**OFF, "ctime_nsec_w": width}, 6, -24, "x"),
                                    "x", bpflsm.mov_imm(0, 0), bpflsm.exit_()]), 0x2000)
            self.assertEqual([vm.get(0x7FFF0000 - 24 + i, n) for i, n in ((0, 8), (8, 4), (12, 4), (16, 8))],
                             [7, 9, 555, 1700], width)

    def test_again_is_counted_and_does_not_wake(self):
        _got, log, _w = opened()
        got, log, woken = opened(log)
        self.assertEqual((got, woken, self.one(log)["n"]), ("allow", 0, 2))

    def test_two_threads_at_once_lose_nothing(self):
        _got, first, _w = opened()
        got, log, _w = opened(raced=next(iter(first.values())))
        self.assertEqual((got, self.one(log)["n"]), ("allow", 2))

    def test_only_the_guarded_files_and_only_outsiders(self):
        self.assertEqual(opened(listed=False)[1], {})
        for role, noted in ((bpflsm.ROLE_GATE, 0), (bpflsm.ROLE_GUARD, 0), (bpflsm.ROLE_RELAY, 0),
                            (bpflsm.ROLE_WATCH, 1), (bpflsm.ROLE_CHILD, 1)):
            self.assertEqual(len(opened(role=role)[1]), noted, role)

    def test_what_is_missing_is_left_out(self):
        got, log, _w = opened(above=1)
        self.assertEqual((got, self.one(log)["above"]), ("allow", [(PID - 1, 2000, None)]))
        got, log, _w = opened(mm=False)
        r = self.one(log)
        self.assertEqual((got, r["exe"], r["args"], r["above"][0]), ("allow", b"\0" * 24, 0, (PID - 1, 0, None)))
        got, log, woken = opened(ring=False)
        self.assertEqual((got, len(log), woken), ("allow", 1, 0))

    def test_every_field_is_needed(self):
        class Btf:
            KIND_FUNC = 12

            def __init__(self, missing=None):
                self.missing = missing

            def member(self, s, name):
                return None if name == self.missing else 8

            def find(self, kind, name):
                return 5
        with mock.patch.object(kshield, "_ctime", lambda btf: {"ctime_sec": 1, "ctime_nsec": 2, "ctime_nsec_w": 4}):
            self.assertIsNotNone(readerlog.offsets(Btf()))
            for name in ("arg_start", "exe_file", "group_leader", "i_sb"):
                self.assertIsNone(readerlog.offsets(Btf(name)), name)


class TheLogOfTheGate(unittest.TestCase):
    def log(self):
        r = readerlog.ReaderLog.__new__(readerlog.ReaderLog)
        r.fds, r.prog, r.link, r.on, r.files, r.ring_fd, r._ring = [], 10, None, None, {}, None, None
        r.files_fd, r.log_fd = 3, 5
        return r

    def test_it_goes_in_front_again_when_the_others_change(self):
        r, closed, loaded = self.log(), [], iter(range(20, 30))
        with mock.patch.object(readerlog.ReaderLog, "_load", lambda self: next(loaded)), \
                mock.patch.object(bpflsm, "attach", lambda prog: prog + 100), \
                mock.patch.object(readerlog.os, "close", closed.append):
            self.assertTrue(r.attach("a"))
            self.assertEqual((r.prog, r.link, closed), (10, 110, []))
            self.assertFalse(r.attach("a"))
            self.assertTrue(r.attach("b"))                          # con otro programa, y soltando el viejo después
            self.assertEqual((r.prog, r.link, sorted(closed)), (20, 120, [10, 110]))
            with mock.patch.object(bpflsm, "attach", mock.Mock(side_effect=OSError)), self.assertRaises(OSError):
                r.attach("c")
            self.assertEqual((r.prog, r.link, r.on), (20, 120, "b"))   # el de antes sigue

    def test_exactly_those_files(self):
        r, there = self.log(), {}
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: there.update({k: v})), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: there.pop(k)):
            r.watch({(8, 5): 1, (8, 6): 2})
            r.watch({(8, 7): 1, (8, 6): 2})
        self.assertEqual(there, {struct.pack("<QQ", 7, 8): struct.pack("<I", 1),
                                 struct.pack("<QQ", 6, 8): struct.pack("<I", 2)})

    def test_taking_empties_it_and_peeking_does_not(self):
        r = self.log()
        _got, store, _w = opened()
        with mock.patch.object(bpflsm, "map_items", lambda fd, k, v, limit=0: dict(store)), \
                mock.patch.object(bpflsm, "map_take", lambda fd, k, v: store.pop(k)):
            self.assertEqual([x["n"] for x in r.peek().values()], [1])
            self.assertEqual([x["n"] for x in r.take().values()], [1])
            self.assertEqual((store, r.take()), ({}, {}))


def keeper(**k):
    out = selfprotect.Keeper.__new__(selfprotect.Keeper)
    out.lock, out.rl, out.rl_why, out.sg, out.sec, out.mg, out.lin = threading.Lock(), None, None, None, None, None, None
    out.totp_inode, out.retry = None, {"readers": selfprotect.Backoff()}
    for name, v in k.items():
        setattr(out, name, v)
    return out


def rec(pid, exe=b"e" * 24, n=1, args=1000, cls=1, ktime=0, comm="cat", ino=INO):
    return (pid, exe, args), {"pid": pid, "exe": exe, "class": cls, "args": args, "ino": ino, "n": n, "ktime": ktime,
                              "birth": 1, "uid": 0, "comm": comm, "above": []}


class Log:
    ring_fd = None

    def __init__(self, *recs):
        self.recs = dict(recs)

    def peek(self):
        return dict(self.recs)

    def take(self):
        out, self.recs = self.recs, {}
        return out


class TheGateLooks(unittest.TestCase):
    def setUp(self):
        self.looked = []
        p = mock.patch.object(secretreads, "look", lambda r, scripts=None: self.looked.append(r["pid"]) or {
            "exe": f"/usr/bin/p{r['pid']}", "kexe": r["exe"].hex()})
        p.start()
        self.addCleanup(p.stop)

    def test_all_of_them_once_each(self):
        k = keeper(rl=Log(*(rec(i) for i in range(70, 75))))
        k._peek_readers()
        k._peek_readers()
        self.assertEqual(self.looked, [70, 71, 72, 73, 74])
        self.assertEqual(len(k.rl.recs), 5)                          # mirar no saca nada
        k = keeper(rl=Log(*(rec(i) for i in range(selfprotect.READERS_MAX + 9))))
        k._peek_readers()
        self.assertEqual(len(self.looked), 5 + selfprotect.READERS_MAX)   # el resto, en la vuelta siguiente
        k._peek_readers()
        self.assertEqual(len(self.looked), 5 + selfprotect.READERS_MAX + 9)

    def test_what_was_seen_goes_with_the_attempt(self):
        k = keeper(rl=Log(rec(70, n=2)))
        k._peek_readers()
        out = k._who_tried([{"sender": 70, "sig": 253, "n": 2, "target": INO, "uid": 0}])
        self.assertEqual([(e["exe"], e["kexe"], e["comm"], e["n"], e["codes"], e["target"]) for e in out],
                         [("/usr/bin/p70", (b"e" * 24).hex(), "cat", 2, True, INO)])
        self.assertEqual(self.looked, [70])                          # al sacarlo no se vuelve a mirar

    def test_one_that_became_another_is_two(self):
        k = keeper(rl=Log(rec(70, exe=b"a" * 24, args=1, comm="cat"), rec(70, exe=b"b" * 24, args=2, comm="restic")))
        out = k._who_tried([{"sender": 70, "sig": 253, "n": 2, "target": INO, "uid": 0}])
        self.assertEqual(sorted((e["comm"], e["n"]) for e in out), [("cat", 1), ("restic", 1)])

    def test_the_guardian_of_before_a_restart_is_arx(self):
        """Su vigía de ransomware recibe un descriptor de cada fichero que el gate reescribe. Se reconoce por lo que
        apuntó el núcleo (tgid, nacimiento y programa), aunque ya no viva; otro con ese pid, u otro programa, se dice."""
        image = tuple("0" * 6) + ("1000",) + tuple("0" * 3)
        with mock.patch.dict(selfprotect._mains_seen, {"arx.service": [(70, 555, image)]}, clear=True), \
                mock.patch.object(selfprotect, "_clk_tck", lambda: 100):
            for pid, birth, args, sig, said in ((70, 5_551_234_567, 1000, 253, 0), (70, 5_561_234_567, 1000, 253, 1),
                                                (70, 5_551_234_567, 1001, 253, 1), (71, 5_551_234_567, 1000, 253, 1),
                                                (70, 5_551_234_567, 1000, 251, 1)):
                key, r = rec(pid, args=args, n=2)
                k = keeper(rl=Log((key, {**r, "birth": birth})))
                out = k._who_tried([{"sender": pid, "sig": sig, "n": 2, "target": INO, "uid": 0}])
                self.assertEqual((len(out), getattr(k, "left_guard_tries", 0)), (said, 0 if said else 2),
                                 (pid, birth, args, sig))

    def test_what_the_guardian_did_while_registered(self):
        """readerlog no apunta a quien está registrado: lo que el guardián intentó en vida y se lee cuando ya no está
        queda sin apuntar, y no es de nadie más. Lo que llegue tras el primer repaso después de su final, sí se dice."""
        image = tuple("0" * 6) + ("1000",) + tuple("0" * 3)
        tried = [{"sender": 70, "sig": 253, "n": 3, "target": INO, "uid": 0, "comm": "python3"}]
        with mock.patch.dict(selfprotect._mains_seen, {"arx.service": [(70, 555, image)]}, clear=True), \
                mock.patch.object(selfprotect, "_exe", lambda pid: None), \
                mock.patch.object(selfprotect, "_stat", lambda pid: None):
            def after(first=True, lose=False, **kw):
                k = keeper(rl=Log(), **kw)
                if first:
                    k._who_tried([])                             # el repaso anterior, con el programa ya puesto
                if lose:
                    k.rl.recs = dict(rec(i) for i in range(200, 200 + readerlog.KEEP // 8))
                return k
            k = after()
            gone = k._guards_gone()
            self.assertEqual((k._who_tried(tried), k.left_guard_tries, gone), ([], 3, {(70, 555, 1000)}))
            k._guards_read.update(gone)
            self.assertEqual(len(k._who_tried(tried)), 1)        # ese pid ya es de otro
            self.assertEqual(k._guards_gone(), set())
            for name, k, what in (("sin saber desde cuándo se apunta", after(first=False), tried),
                                  ("se pudo perder algo", after(lose=True), tried),
                                  ("el programa no está puesto", after(rl_why="x"), tried),
                                  ("otro pid", after(), [{**tried[0], "sender": 71}]),
                                  ("otra cosa", after(), [{**tried[0], "sig": 251}])):
                with self.subTest(name):
                    self.assertEqual(len(k._who_tried(what)), 1)

    def test_the_next_gate_knows_the_guardians_of_this_boot(self):
        """Los dos reiniciados seguidos: el gate nuevo no llegó a ver al guardián de antes, pero el conjunto lo dice."""
        class Set:
            def __init__(self):
                self.have = {}

            def anchor_put(self, kind, aux, aid, at, digest, only=False, new=False):
                self.have[(kind, aux, aid)] = (at, digest)
                return True

            def anchor_drop(self, kind, aux, aid):
                self.have.pop((kind, aux, aid), None)

            def anchors(self):
                return dict(self.have)
        pinned, clock = Set(), iter(range(100, 200))
        image = tuple("0" * 6) + ("1000",) + tuple("0" * 3)
        old = keeper(sec=pinned)
        with mock.patch.object(selfprotect, "_boot_clock", lambda: float(next(clock))):
            for pid in range(66, 71):
                with mock.patch.dict(selfprotect._mains_seen, {"arx.service": [(pid, 555, image)]}, clear=True):
                    for _ in range(2):
                        old._note_guard((pid, bpflsm.ROLE_GUARD, 555))
        self.assertEqual(sorted(pid for _k, pid, _t in pinned.have), [67, 68, 69, 70])       # los últimos
        with mock.patch.dict(selfprotect._mains_seen, {}, clear=True), \
                mock.patch.object(selfprotect, "_clk_tck", lambda: 100):
            for pid, args, sig, said in ((70, 1000, 253, 0), (70, 1001, 253, 1), (66, 1000, 253, 1), (70, 1000, 251, 1)):
                key, r = rec(pid, args=args)
                k = keeper(sec=pinned, rl=Log((key, {**r, "birth": 5_551_234_567})))
                out = k._who_tried([{"sender": pid, "sig": sig, "n": 1, "target": INO, "uid": 0}])
                self.assertEqual((len(out), getattr(k, "left_guard_tries", 0)), (said, 1 - said), (pid, args, sig))

    def test_what_the_kernel_did_not_note_says_nobody(self):
        k = keeper(rl=Log(rec(70, n=1)))
        with mock.patch.object(selfprotect, "_exe", lambda pid: "/usr/bin/restic"), \
                mock.patch.object(selfprotect, "_comm", lambda pid: "restic"):
            out = k._who_tried([{"sender": 70, "sig": 253, "n": 3, "target": INO, "uid": 0},
                                {"sender": 71, "sig": 251, "n": 1, "target": 5, "uid": 0}])
        self.assertEqual([(e["sender"], e["n"], "kexe" in e) for e in out], [(70, 1, True), (70, 2, False), (71, 1, False)])
        k.rl = None                                                  # ni sin el apuntador
        with mock.patch.object(selfprotect, "_exe", lambda pid: None):
            self.assertNotIn("kexe", k._who_tried([{"sender": 70, "sig": 253, "n": 1, "target": 5, "uid": 0,
                                                    "comm": "x"}])[0])

    def test_which_file_it_was(self):
        k = keeper(rl=Log(rec(70, cls=readerlog.OWN_KEY)), totp_inode=(8, 55))
        with mock.patch.object(selfprotect, "_exe", lambda pid: None):
            out = k._who_tried([{"sender": 70, "sig": 251, "n": 1, "target": INO, "uid": 0, "comm": "x"},
                                {"sender": 71, "sig": 253, "n": 1, "target": 55, "uid": 0, "comm": "x"},
                                {"sender": 72, "sig": 253, "n": 1, "target": 56, "uid": 0, "comm": "x"}])
        self.assertEqual([e["codes"] for e in out], [False, True, False])

    def test_what_arrives_before_its_attempt_waits(self):
        """Se apunta antes de negar: el intento puede salir en el repaso siguiente."""
        k, clock = keeper(rl=Log(rec(70))), [100.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            k._peek_readers()
            self.assertEqual(k._who_tried([]), [])
            clock[0] += 1
            out = k._who_tried([{"sender": 70, "sig": 253, "n": 1, "target": INO, "uid": 0}])
            self.assertEqual([e.get("exe") for e in out], ["/usr/bin/p70"])
            self.assertEqual(self.looked, [70])
            k.rl = Log(rec(80))
            k._who_tried([])
            clock[0] += selfprotect.READS_KEEP_S + 1                 # y no se guarda para siempre
            k._who_tried([])
            self.assertEqual((k._reads_left, k._readers), ([], {}))

    def test_a_pid_used_again_is_looked_at_again(self):
        """Lo visto se guarda por la imagen, no por el pid: otro programa con ese pid se mira de nuevo."""
        k = keeper(rl=Log(rec(70)))
        k._peek_readers()
        k.rl = Log(rec(70, exe=b"z" * 24, args=77))
        k._peek_readers()
        self.assertEqual(self.looked, [70, 70])

    def test_when_it_tried(self):
        k = keeper(rl=Log(rec(70, ktime=95 * 10**9)))
        with mock.patch.object(selfprotect.time, "monotonic", lambda: 100.0), \
                mock.patch.object(selfprotect.time, "time", lambda: 5000.0):
            out = k._who_tried([{"sender": 70, "sig": 253, "n": 1, "target": INO, "uid": 0}])
        self.assertEqual((out[0]["at"], out[0]["tried"]), (5000.0, 4995.0))

    def test_the_files_it_is_told(self):
        k = keeper(rl=mock.Mock(), sec=mock.Mock(files={(8, 55, 1), (8, 56, 1)}), sg=mock.Mock(arxfiles={(8, 60)}),
                   totp_inode=(8, 55))
        k._tell_readers()
        k.rl.watch.assert_called_once_with({(8, 55): readerlog.CODES, (8, 56): readerlog.OWN_KEY,
                                            (8, 60): readerlog.OWN_KEY})
        self.assertEqual(k.sec.on_files, k._files_changed)           # el fichero de los códigos se reescribe con otro inodo

    def test_two_threads_do_not_undo_each_other(self):
        """Una llave que otro hilo reescribe mientras se cuentan los ficheros: queda la lista de después, no la de antes."""
        k = keeper(rl=mock.Mock(), sec=mock.Mock(files={(8, 60, 1)}), sg=mock.Mock(arxfiles={}), totp_inode=(8, 55))
        told, inside, other = [], threading.Event(), []

        def write(files):
            if not told:
                told.append(None)
                k.sec.files = {(8, 61, 1)}
                other.append(threading.Thread(target=lambda: (inside.set(), k._files_changed())))
                other[0].start()
                inside.wait(10)
                other[0].join(0.2)
            told.append(set(files))
        k.rl.watch = write
        k._tell_readers()
        other[0].join(10)
        self.assertEqual(told, [None, {(8, 60)}, {(8, 61)}])
        k.rl = None
        k._files_changed()                              # cerrado antes o mientras se esperaba: no hay a quién decírselo
        k._tell_readers()

    def test_the_name_of_a_key_that_was_written_again(self):
        """La llave del registro de incidentes se reescribe en cada época: un intento sobre el inodo de antes dice cuál era."""
        now = {"node.key": 60, "logchain.key": 61}
        k = keeper(rl=mock.Mock(), sec=mock.Mock(files=set()), sg=mock.Mock(arxfiles={}), totp_inode=(8, 55))
        with mock.patch.object(secretreads, "own_keys", lambda: dict(now)):
            k._tell_readers()
            now["logchain.key"] = 62
            k._files_changed()
            now["node.key"] = 61                       # un inodo que se vuelve a usar es del último
            k._files_changed()
            self.assertEqual(k._key_names, {60: "node.key", 62: "logchain.key", 61: "node.key"})
            for i in range(200, 200 + selfprotect.KEY_NAMES + 5):
                now["logchain.key"] = i
                k._files_changed()                     # la que no cambia no se olvida
                self.assertEqual({k._key_names.get(x) for x in now.values()}, set(now))
        self.assertEqual(len(k._key_names), selfprotect.KEY_NAMES)
        k.rl = Log(rec(70, cls=readerlog.OWN_KEY))
        k._key_names = {INO: "logchain.key"}
        out = k._who_tried([{"sender": 70, "sig": 253, "n": 2, "target": INO, "uid": 0}])
        self.assertEqual([(e["n"], e["codes"], e["file"]) for e in out],
                         [(1, False, "logchain.key"), (1, False, "logchain.key")])

    def test_in_front_again_when_any_of_the_refusing_programs_is_another(self):
        numbers = {7: 70, 8: 80, 9: 90}
        sg = mock.Mock(fds=[7], arxfiles={})
        k = keeper(rl=mock.Mock(ring_fd=None, scripts=None), rl_of=sg, sg=sg,
                   sec=mock.Mock(files=set(), fds={bpflsm.SEC_LINKS[0]: 8}), totp_inode=None, rl_thread=None)
        said = []
        k.rl.attach = lambda on: said.append(on)
        with mock.patch.object(bpflsm, "obj_info", lambda fd, *a: struct.pack("<II", 3, numbers[fd]) + bytes(80)):
            k._sync_readers()
            k._sync_readers()
            self.assertEqual(said[0], said[1])
            numbers[7] = 71                                          # otro enlace, con el mismo descriptor
            k._sync_readers()
            numbers[8] = 81
            k._sync_readers()
            sg.fds.append(9)
            k._sync_readers()
        self.assertEqual(len(set(said)), 4)

    def test_the_number_of_an_object(self):
        self.assertIsNone(readerlog.number(None))
        with mock.patch.object(bpflsm, "obj_info", mock.Mock(side_effect=OSError)):
            self.assertIsNone(readerlog.number(5))

    def test_the_set_says_when_its_files_change(self):
        g = bpflsm.SecretGuard(None, {"files": 1}, {}, True)
        told = []
        g.on_files = lambda: told.append(set(g.files))
        with mock.patch.object(bpflsm, "map_update", lambda *a: None), mock.patch.object(bpflsm, "map_delete", lambda *a: None):
            g.add_file(8, 5, 1)
        self.assertEqual(told, [{(8, 5, 1)}])


class IfTheKernelCannotTell(unittest.TestCase):
    """Un núcleo que no acepta alguna de estas lecturas: lo negado sigue negado, y se dice."""

    def test_the_gate_says_so_and_tries_again_later(self):
        k = keeper(sg=mock.Mock(protect_fd=4), rl_of=None, retry={"readers": selfprotect.Backoff(now=lambda: 0.0)},
                   creating=lambda: mock.MagicMock())
        with mock.patch.object(readerlog, "ReaderLog", mock.Mock(side_effect=bpflsm.BpfError(13, "no"))) as made, \
                mock.patch("builtins.print"):
            k._sync_readers()
            k._sync_readers()
        self.assertEqual(made.call_count, 1)                         # con espera, no en cada vuelta
        self.assertIsNone(k.rl)
        self.assertIn("BpfError", k._unread()["secret_reader_who"])
        k.mg = mock.Mock(who_why="falta un campo")
        self.assertEqual(set(k._unread()), {"secret_reader_who", "bpf_load_who"})
        k.mg.who_why, k.rl_why = None, None
        self.assertEqual(k._unread(), {})

    def test_it_reaches_the_finding_and_the_doctor(self):
        st = {"kcover": ["exec"], "kcover_missing": {}, "lineage": ["fork"], "lineage_why": None,
              "kernel_reads": {"secret_reader_who": "no lo acepta"}, "shield_verified": {"ok": 1, "total": 1, "bad": []}}
        self.assertEqual(kcover.shield_report(st)["missing"], {"secret_reader_who": "no lo acepta"})
        kcover._state.pop("shield_sig", None)
        kcover._state["shield_at"] = 0.0
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            (f,) = kcover.shield_health(1e9)
        self.assertIn("secret_reader_who", f["target"]["missing"])
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            got = doctor.check_kshield({"accounts": {}})
        self.assertNotEqual(got["status"], doctor.OK)
        self.assertIn("secret_reader_who", str(got))


class WhoStartedIt(unittest.TestCase):
    """El linaje apunta lo que lanza el PID 1 en el fork: un huérfano que adopta después no lo lanzó él."""
    OFF = {"task_pid": 8, "tgid": 16, "group_leader": 24, "start_boottime": 32}

    def forked(self, parent, child=500, thread=False):
        t_parent, t_child, lead = 0x3000, 0x4000, 0x5000
        tables = {"kids": {}}
        vm = ByteVM({"kids": 7}, tables, {"kids": 4}, parent)
        for at, size, v in ((0x1000, 8, t_parent), (0x1008, 8, t_child), (t_parent + 8, 4, parent),
                            (t_parent + 16, 4, parent), (t_child + 8, 4, child), (t_child + 16, 4, parent if thread else child),
                            (t_parent + 24, 8, lead), (lead + 32, 8, 5), (t_child + 32, 8, 7_000_000_123)):
            vm.put(at, size, v)
        self.assertEqual(vm.run(kshield.fork_program(self.OFF, {"kids": 7}), 0x1000), "allow")
        return tables["kids"]

    def test_only_what_the_first_process_starts(self):
        self.assertEqual(self.forked(1), {struct.pack("<I", 500): struct.pack("<Q", 7_000_000_123)})
        self.assertEqual(self.forked(900), {})
        self.assertEqual(self.forked(1, thread=True), {})

    def test_that_one_and_not_another_with_its_pid(self):
        lin = kshield.Lineage.__new__(kshield.Lineage)
        lin.kids_fd = 7
        there = {500: 7_000_000_123}

        def elem(cmd, fd, k, v):
            pid = struct.unpack("<I", k)[0]
            if pid not in there:
                raise bpflsm.BpfError(2, "no está")
            return struct.pack("<Q", there[pid])
        with mock.patch.object(kshield.b, "_elem", elem):
            self.assertTrue(lin.born_of_init(500, 7_000_000_123))
            for pid, birth in ((500, 7_000_000_124), (500, 0), (501, 7_000_000_123)):
                self.assertIsNone(lin.born_of_init(pid, birth), (pid, birth))
            there[502] = 0
            self.assertIsNone(lin.born_of_init(502, 0))

    def test_a_lineage_pinned_by_an_older_gate_is_kept(self):
        """El mapa nuevo se crea aparte: lo demás del linaje sigue sin cortarse."""
        def reuse(pinned, spec_ok=True):
            lin = kshield.Lineage.__new__(kshield.Lineage)
            lin.store = mock.Mock(exists=lambda n: n in pinned, get=lambda n: pinned.get(n))
            specs = {n: (f"{n}_fd", 4, 8, 4, 0, 1, b"x") for n in ("lineage_state", "holds", "kids")}
            with mock.patch.object(kshield, "_map_spec_ok", lambda *a: spec_ok), \
                    mock.patch.object(kshield.os, "close", lambda fd: None), \
                    mock.patch.object(kshield.b, "_elem", lambda *a: struct.pack("<Q", kshield.LAYOUT)):
                return lin._reuse(specs)
        old = {"lineage_state": 11, "holds": 12}
        self.assertEqual(reuse(old), old)
        self.assertEqual(reuse({**old, "kids": 13}), {**old, "kids": 13})
        self.assertIsNone(reuse({"lineage_state": 11}))              # uno de los de siempre no puede faltar
        self.assertEqual(kshield.Lineage.ADDED, ("kids",))


if __name__ == "__main__":
    unittest.main()

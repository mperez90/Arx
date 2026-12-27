"""0.1.2 · en qué unidad de systemd empezó cada proceso, y cuáles conoce Arx (unithome).

Los programas de verdad, ejecutados en una máquina de prueba; nada de esto toca el núcleo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"),
                os.path.dirname(os.path.abspath(__file__))]

from arx.modules import bpfgrant, bpflsm as b, kguard as k, kshield as s, modguard as m, unithome as u  # noqa: E402
from test_0112_gaterelay import ByteVM  # noqa: E402
from test_0112_kexec_ventana import IDENT, OFF as MOFF, START, UNSET  # noqa: E402
from test_0112_memoria_nucleo import (ADMIN, BOFF, DENIED, FDS as KFDS, IDS, KLOG, KOFF, KPROBE, LOADS,  # noqa: E402
                                      MAPS, NOW, PROCS, REASONS, TRACING, WHO, XDP, Kernel)

OFF = {"pid": 0, "tgid": 4, "group_leader": 8, "start": 16, "flags": 24, "mm": 32, "loginuid": 40, "exe_file": 8,
       "f_inode": 8, "i_ino": 16, "i_sb": 24, "i_gen": 32, "s_dev": 40}
FDS = {"homes": 3, "units": 4, "execs": 5, "state": 6}
SIZES = {"homes": (4, u.VALUE), "units": (8, u.UNIT_VALUE), "execs": (16, 4), "state": (4, 8)}
DEV, CTX, FOREVER = 0xfe00001, 0x1000, (1 << 64) - 1
EXECUTOR, BASH, SERVICE = 900, 901, 902          # inodos
A_CG, B_CG, INIT_CG = 7001, 7002, 7000


class Machine(ByteVM):
    """Los mapas de unithome, y las tareas: cada una con su pid, su proceso, su comienzo, su programa y su cgroup."""

    def __init__(self):
        super().__init__(FDS, {n: {} for n in FDS}, {n: v[0] for n, v in SIZES.items()}, 0)
        self.tables["state"] = {struct.pack("<I", i): struct.pack("<Q", 0) for i in range(2)}
        self.tables["execs"] = {b.file_key(DEV, EXECUTOR, 5): b"\1\0\0\0"}
        self.full, self.tasks, self.held, self.cg = False, {}, [], INIT_CG
        self.born(1), self.born(2)
        self.tasks_flags(2, s.PF_KTHREAD)

    def helper(self, n, r):
        if n == u.HELPER_CURRENT_CGROUP:
            return self.cg
        if n == b.HELPER_CURRENT_TASK_BTF:
            return self.tasks[self.pid]
        if n in (b.HELPER_MAP_LOOKUP, b.HELPER_MAP_UPDATE, b.HELPER_MAP_DELETE):
            name = self._name(r[1])
            table, (ks, vs) = self.tables[name], SIZES[name]
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(ks))
            if n == b.HELPER_MAP_DELETE:
                return 0 if table.pop(key, None) is not None else -2 & self.M64
            if n == b.HELPER_MAP_LOOKUP:
                if key not in table:
                    return 0
                at, self.heap = self.heap, self.heap + vs
                self.held.append((at, name, key))
                self.mem.update({at + i: byte for i, byte in enumerate(table[key])})
                return at
            if name == "homes" and self.full:
                return -7 & self.M64
            table[key] = bytes(self.mem.get(r[3] + i, 0) for i in range(vs))
            return 0
        return super().helper(n, r)

    def do(self, code, *args, pid):
        for i, a in enumerate(args):
            self.put(CTX + 8 * i, 8, a)
        self.pid, self.held = pid, []
        got = self.run(code, CTX)
        for at, name, key in self.held:            # lo que se cambia en su sitio
            if key in self.tables[name]:
                self.tables[name][key] = bytes(self.mem.get(at + i, 0) for i in range(SIZES[name][1]))
        return got

    def born(self, pid, tgid=None, start=None, login=UNSET, flags=0, exe=SERVICE):
        at = self.tasks[pid] = 0x100000 + 0x1000 * pid
        for off, size, v in (("pid", 4, pid), ("tgid", 4, tgid or pid), ("group_leader", 8, 0x100000 + 0x1000 * (tgid or pid)),
                             ("start", 8, start if start is not None else pid * 1000), ("flags", 4, flags),
                             ("loginuid", 4, login), ("mm", 8, 0 if flags else at + 0x100)):
            self.put(at + OFF[off], size, v)
        self.runs(pid, exe)

    def tasks_flags(self, pid, flags):
        self.put(self.tasks[pid] + OFF["flags"], 4, flags)

    def runs(self, pid, exe, gen=5):
        at = self.tasks[pid]
        for where, size, v in ((0x100 + OFF["exe_file"], 8, at + 0x200), (0x200 + OFF["f_inode"], 8, at + 0x300),
                               (0x300 + OFF["i_ino"], 8, exe), (0x300 + OFF["i_sb"], 8, at + 0x400),
                               (0x300 + OFF["i_gen"], 4, gen), (0x400 + OFF["s_dev"], 4, DEV)):
            self.put(at + where, size, v)

    def fork(self, parent, child, off=OFF, **kw):
        kw.setdefault("login", self.get(self.tasks[parent] + OFF["loginuid"], 4))
        self.born(child, **kw)
        assert self.do(u.fork_program(off, FDS), self.tasks[parent], self.tasks[child], pid=parent) == "allow"

    def exec(self, pid, exe=SERVICE, cg=None, off=OFF, **kw):
        self.runs(pid, exe, **kw)
        self.cg = self.cg if cg is None else cg
        assert self.do(u.exec_program(off, FDS), self.tasks[pid], pid, 0, pid=pid) == "allow"

    def free(self, pid):
        assert self.do(u.free_program(OFF, FDS), self.tasks[pid], pid=1) == "allow"

    def home(self, pid):
        raw = self.tables["homes"].get(struct.pack("<I", pid))
        return struct.unpack_from("<QQ", raw, 8) if raw else None

    def knows(self, cg, until=0, since=0):
        self.tables["units"][struct.pack("<Q", cg)] = struct.pack("<QQ", until, since)

    def placed(self, pid, kernel=None):
        """Por dónde sale unithome.placed para ese proceso."""
        out = [*u.placed(OFF, FDS, -64, "yes", "no", "t", kernel, "start"),
               "no", b.mov_imm(0, 1), b.exit_(), "yes", b.mov_imm(0, 0), b.exit_()]
        out += ["kernel", b.mov_imm(0, 2), b.exit_()] if kernel else []
        return {"allow": True, "exit 1": False, "exit 2": "kernel"}[self.do(b.assemble(out), pid=pid)]


class WhatTheKernelNotes(unittest.TestCase):
    def setUp(self):
        self.m = Machine()

    def start(self, pid, cg, executor=True):
        """Lo que hace systemd: lanza, prepara en su propio cgroup y ejecuta el programa ya en el de la unidad."""
        self.m.fork(1, pid)
        if executor:
            self.m.exec(pid, EXECUTOR, INIT_CG)
        self.m.exec(pid, SERVICE, cg)

    def test_a_service_is_of_the_unit_it_was_started_in(self):
        for pid, executor in ((50, True), (51, False)):
            self.m.fork(1, pid)
            self.assertEqual(self.m.home(pid), (u.NEW, pid * 1000))
            if executor:
                self.m.exec(pid, EXECUTOR, INIT_CG)
                self.assertEqual(self.m.home(pid), (u.PREP, pid * 1000))
            self.m.exec(pid, SERVICE, A_CG)
            self.assertEqual(self.m.home(pid), (A_CG, pid * 1000))

    def test_it_is_said_once(self):
        self.start(50, A_CG)
        self.m.exec(50, BASH, B_CG)
        self.assertEqual(self.m.home(50)[0], A_CG, "moverse y ejecutar otra cosa no lo cambia")

    def test_the_executor_counts_only_as_what_prepares(self):
        """El programa que se ejecuta después de él es el del servicio, sea cual sea: también él mismo."""
        self.m.fork(1, 50)
        self.m.exec(50, EXECUTOR, INIT_CG)
        self.m.exec(50, EXECUTOR, A_CG)
        self.assertEqual(self.m.home(50)[0], A_CG)
        self.m.exec(50, BASH, B_CG)
        self.assertEqual(self.m.home(50)[0], A_CG)

    def test_a_filesystem_without_generation(self):
        self.m.tables["execs"] = {b.file_key(DEV, EXECUTOR, u.NO_GEN): b"\1\0\0\0"}
        self.m.fork(1, 50)
        self.m.exec(50, EXECUTOR, INIT_CG, gen=77)
        self.assertEqual(self.m.home(50)[0], u.PREP)
        self.m.tables["execs"] = {b.file_key(DEV, EXECUTOR, 5): b"\1\0\0\0"}
        self.m.fork(1, 51)
        self.m.exec(51, EXECUTOR, INIT_CG, gen=77)
        self.assertEqual(self.m.home(51)[0], INIT_CG, "el inodo se reutilizó: es otro fichero")

    def test_what_a_service_launches_inherits_it(self):
        self.start(50, A_CG)
        self.m.fork(50, 60)
        self.m.exec(60, BASH, A_CG)
        self.m.fork(60, 61)
        self.assertEqual(self.m.home(61), (A_CG, 50000))
        self.m.born(62, tgid=61)                                     # un hilo de 61 que lanza a otro
        self.m.fork(62, 63)
        self.assertEqual(self.m.home(63), (A_CG, 50000))

    def test_threads_are_not_processes(self):
        self.start(50, A_CG)
        self.m.fork(50, 52, tgid=50)
        self.assertIsNone(self.m.home(52))

    def test_a_login_inherits_nothing(self):
        self.start(50, A_CG)                                         # sshd, cron
        self.m.fork(50, 60)
        self.assertEqual(self.m.home(60)[0], A_CG)
        self.m.put(self.m.tasks[60] + OFF["loginuid"], 4, 1000)      # pam_loginuid
        self.m.fork(60, 61)
        self.assertIsNone(self.m.home(61))
        self.m.exec(60, BASH, B_CG)
        self.assertIsNone(self.m.home(60), "ni el propio proceso, cuando ejecuta la sesión")

    def test_a_kernel_without_audit(self):
        off = {**OFF, "loginuid": None}
        self.m.fork(1, 50, off=off)
        self.m.exec(50, SERVICE, A_CG, off=off)
        self.m.fork(50, 60, off=off, login=1000)
        self.assertEqual(self.m.home(60)[0], A_CG)

    def test_what_the_kernel_launches(self):
        self.m.born(30, flags=s.PF_KTHREAD)
        self.m.fork(2, 31, flags=s.PF_KTHREAD)
        self.assertIsNone(self.m.home(31), "un hilo del núcleo")
        self.m.fork(30, 40)
        self.m.exec(40, SERVICE, INIT_CG)
        self.assertEqual(self.m.home(40)[0], u.KERNEL)
        self.m.fork(40, 41)
        self.assertEqual(self.m.home(41)[0], u.KERNEL)

    def test_a_number_used_again(self):
        self.start(50, A_CG)
        self.m.born(50, start=99)                                    # otro proceso con ese número, sin apuntar
        self.m.fork(50, 60)
        self.assertIsNone(self.m.home(60))
        self.m.exec(50, BASH, B_CG)
        self.assertIsNone(self.m.home(50))

    def test_it_ends(self):
        self.start(50, A_CG)
        self.m.born(52, tgid=50)
        self.m.free(52)
        self.assertIsNotNone(self.m.home(50))
        self.m.free(50)
        self.assertIsNone(self.m.home(50))

    def test_what_does_not_fit_is_counted(self):
        self.m.full = True
        self.m.fork(1, 50)
        self.assertIsNone(self.m.home(50))
        self.assertEqual(struct.unpack("<Q", self.m.tables["state"][struct.pack("<I", 1)])[0], 1)


class Placed(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.m.fork(1, 50)
        self.m.exec(50, SERVICE, A_CG)

    def test_only_the_units_arx_knows(self):
        self.assertFalse(self.m.placed(50))
        self.m.knows(B_CG)
        self.assertFalse(self.m.placed(50))
        self.m.knows(A_CG)
        self.assertTrue(self.m.placed(50))
        self.m.fork(50, 60)
        self.assertTrue(self.m.placed(60))

    def test_init_itself(self):
        self.assertTrue(self.m.placed(1))

    def test_nothing_noted(self):
        self.m.born(70)
        self.m.knows(0)
        self.assertFalse(self.m.placed(70))
        self.m.fork(1, 71)
        self.m.tables["units"].clear()
        self.assertFalse(self.m.placed(71), "aún no ha ejecutado su programa")

    def test_when_it_was_started(self):
        """Una unidad que cambia: vale lo que arrancó hasta entonces, y lo de después cuando vuelve a conocerse."""
        self.m.fork(50, 60, start=99999)                             # lo que lanza luego cuenta por su servicio
        for until, since, want in ((50000, FOREVER, True), (49999, FOREVER, False), (0, 50000, True), (0, 50001, False), (0, 0, True), (10, 60000, False)):
            self.m.knows(A_CG, until, since)
            for pid in (50, 60):
                self.assertEqual(self.m.placed(pid), want, (until, since, pid))

    def test_a_number_used_again(self):
        self.m.knows(A_CG)
        self.m.born(50, start=99)
        self.assertFalse(self.m.placed(50))

    def test_what_the_kernel_launched_is_told_apart(self):
        self.m.born(30, flags=s.PF_KTHREAD)
        self.m.fork(30, 40)
        self.assertEqual(self.m.placed(40, "kernel"), "kernel")
        self.assertFalse(self.m.placed(40))
        self.m.knows(A_CG)
        self.assertIs(self.m.placed(50, "kernel"), True)

    def test_a_seeded_one_is_compared_by_ticks(self):
        tick = 10 ** 9 // os.sysconf("SC_CLK_TCK")
        self.m.born(80, start=7 * tick + 3)
        self.m.tables["homes"][struct.pack("<I", 80)] = struct.pack("<QQQ", s.TICKS | 7, A_CG, 0)
        self.m.knows(A_CG)
        self.assertTrue(self.m.placed(80))
        self.m.tables["homes"][struct.pack("<I", 80)] = struct.pack("<QQQ", s.TICKS | 8, A_CG, 0)
        self.assertFalse(self.m.placed(80))


HOMES, UNITS, ARXID = 60, 61, 62
ON = {"homes": HOMES, "units": UNITS}
UOFF = {**MOFF, "group_leader": IDENT["group_leader"], "start": IDENT["start"], "real_parent": 0x708, "task_flags": 0x710}
STRAY, KNOWN, HELPED = {"home": A_CG}, {"home": A_CG, "known": True}, {"home": u.KERNEL}


def kernel(home=None, known=False, units=True, parent=0, **kw):
    """Un núcleo de mentira con lo que apunta unithome: de dónde viene quien pide, y si esa unidad se conoce."""
    ker = Kernel(**kw)
    st = [*struct.unpack("<QQQQQ", ker.tables[3][b"\0" * 4])]
    st[3] |= m.BPF_F_UNITS if units else 0
    ker.tables[3][b"\0" * 4] = struct.pack("<QQQQQ", *st)
    lock = [*struct.unpack("<QQQQQ", ker.tables[31][b"\0" * 4])]
    lock[0] |= s.LOCK_UNITS if units and lock[0] else 0
    ker.tables[31][b"\0" * 4] = struct.pack("<QQQQQ", *lock)
    ker.tables[HOMES] = {} if home is None else {
        struct.pack("<I", 77): struct.pack("<QQQ", START * 10_000_000 + 1234, home, 5)}
    ker.tables[UNITS] = {struct.pack("<Q", A_CG): struct.pack("<QQ", 0, 0)} if known else {}
    ker.sizes.update({HOMES: (4, u.VALUE), UNITS: (8, u.UNIT_VALUE)})
    ker.put(ker.TASK + UOFF["real_parent"], 8, 0x2800)
    ker.put(0x2800 + UOFF["task_flags"], 4, parent)
    return ker


class Reading(unittest.TestCase):
    """La memoria del núcleo, con la autoprotección puesta."""

    def asked(self, reason, off=KOFF, **kw):
        ker = kernel(**kw)
        rc = ker.ask(REASONS[reason], 0).run(k.program("memdev", off, {**KFDS, **ON}))
        got = ker.tables.get(KLOG) or {}
        if not got:
            return rc != 0, None
        ev = k.decode(*next(iter(got.items())))
        self.assertEqual(ev["denied"], rc != 0)
        return rc != 0, ev["class"]

    READS = ("LOCKDOWN_DEV_MEM", "LOCKDOWN_BPF_READ_KERNEL", "LOCKDOWN_KPROBES", "LOCKDOWN_TRACEFS")

    def test_a_known_unit_is_recorded(self):
        for reason in self.READS:
            self.assertEqual(self.asked(reason, **KNOWN), (False, "service"), reason)
        for reason in ("LOCKDOWN_KCORE", "LOCKDOWN_BPF_WRITE_USER"):
            self.assertEqual(self.asked(reason, **KNOWN), (True, "service"), "como sin la autoprotección")

    def test_any_other_is_denied(self):
        for reason in (*self.READS, "LOCKDOWN_KCORE", "LOCKDOWN_BPF_WRITE_USER"):
            for who in (STRAY, HELPED, {}):
                self.assertEqual(self.asked(reason, **who), (True, "unit"), (reason, who))
            self.assertEqual(self.asked(reason, until=NOW + 1, own=(ADMIN, 7), **STRAY), (True, "unit"), "con una ventana")

    def test_an_exception_does_not_cover_it(self):
        self.assertEqual(self.asked("LOCKDOWN_BPF_READ_KERNEL", exempt=s.X_BPFREAD, **KNOWN), (False, None))
        self.assertEqual(self.asked("LOCKDOWN_BPF_READ_KERNEL", exempt=s.X_BPFREAD, **STRAY), (True, "unit"))

    def test_until_the_units_are_told_and_without_self_protection(self):
        for kw in ({"units": False}, {"locked": False}):
            self.assertEqual(self.asked("LOCKDOWN_DEV_MEM", **STRAY, **kw), (False, "service"))

    def test_a_session_is_a_session(self):
        for who in WHO.values():
            self.assertEqual(self.asked("LOCKDOWN_DEV_MEM", **who, **KNOWN)[0], True)
            self.assertNotEqual(self.asked("LOCKDOWN_DEV_MEM", **who, **STRAY)[1], "unit")

    def test_arx_itself(self):
        for reason in ("LOCKDOWN_KPROBES", "LOCKDOWN_TRACEFS", "LOCKDOWN_BPF_READ_KERNEL"):
            for who, want in ((b.ident_key(77, START), 0), (b.ident_key(77, START + 1), -b.EPERM)):
                ker = kernel()
                ker.sizes[ARXID] = (16, 4)
                ker.tables[ARXID] = {who: b"\1\0\0\0"}
                got = ker.ask(REASONS[reason], 0).run(k.program("memdev", KOFF, {**KFDS, **ON, "arxid": ARXID}))
                self.assertEqual((got, bool(ker.tables.get(KLOG))), (want, want != 0), reason)


class LoadingPrograms(unittest.TestCase):
    def load(self, prog_type, arx=False, **kw):
        ker = kernel(**kw)
        ker.tables[PROCS] = {b.ident_key(77, START): b"\1\0\0\0"} if arx else {}
        ker.put(0xA000, 4, prog_type)
        ker.put(0xA004, 4, 12)
        ker.ask(m.BPF_PROG_LOAD, 0).ask(0xA000, 1)
        rc = ker.run(m.bpf_program(BOFF, IDS, PROCS, DENIED, 3, MAPS, LOADS, 6, None, 7, homes=ON))
        (v,) = ker.tables[LOADS].values()
        return rc != 0, struct.unpack_from("<Q", v, 48)[0]

    def test_what_follows_kernel_pointers(self):
        for t in m.KMEM_TYPES:
            self.assertEqual(self.load(t, **KNOWN), (False, 0))
            for who in (STRAY, HELPED, {}):
                self.assertEqual(self.load(t, **who), (True, 8), (t, who))
        self.assertEqual(m.LOAD_DECIDED[8], "locked")

    def test_the_rest(self):
        self.assertEqual(self.load(XDP, **STRAY), (False, 0))
        self.assertEqual(self.load(KPROBE, arx=True), (False, 0))
        for kw in ({"units": False}, {"locked": False}):
            self.assertEqual(self.load(TRACING, **STRAY, **kw), (False, 0))
        self.assertEqual(self.load(KPROBE, until=NOW + 1, own=(ADMIN, 7), **STRAY), (True, 8))
        self.assertEqual(self.load(KPROBE, **WHO["administra"], **KNOWN), (True, 6))

    def test_what_was_refused_stays_told(self):
        for order in ((KPROBE, XDP), (XDP, KPROBE), (XDP, KPROBE, XDP)):
            ker = kernel(**STRAY)
            for t in order:
                ker.put(0xA000, 4, t)
                ker.put(0xA004, 4, 12)
                ker.ask(m.BPF_PROG_LOAD, 0).ask(0xA000, 1)
                ker.run(m.bpf_program(BOFF, IDS, PROCS, DENIED, 3, MAPS, LOADS, 6, None, 7, homes=ON))
            self.assertEqual({struct.unpack_from("<I", key, 4)[0]: struct.unpack_from("<I", v, 40)[0]
                              for key, v in ker.tables[LOADS].items()}, {8: KPROBE, 0: XDP}, order)

    def test_where_the_kernel_has_granted_it(self):
        for t, arx, who, want in ((KPROBE, False, KNOWN, (0, 0)), (KPROBE, False, STRAY, (-b.EPERM, 8)),
                                  (KPROBE, True, STRAY, (0, 0)), (XDP, False, STRAY, (0, 0)), (KPROBE, False, {}, (-b.EPERM, 8)),
                                  (KPROBE, False, {**STRAY, "units": False}, (0, 0))):
            ker = kernel(**who)
            ker.tables[PROCS] = {b.ident_key(77, START): b"\1\0\0\0"} if arx else {}
            ker.put(0xA000, 4, t)
            ker.put(0xA004, 4, 12)
            how = {"arg": 0, "asks": False, "asked_fd": None}
            rc = ker.ask(0xA000, 0).run(bpfgrant.program(BOFF, how, 3, MAPS, LOADS, 6, 7, ON, PROCS))
            (v,) = ker.tables[LOADS].values()
            self.assertEqual((rc, struct.unpack_from("<Q", v, 48)[0]), want, (t, arx, who))


class LoadingModules(unittest.TestCase):
    def load(self, hook="load", what=None, **kw):
        ker = kernel(**kw)
        what = m.READING_MODULE if what is None else what
        rc = ker.ask(what, UOFF["arg"][hook]).run(m.load_program(hook, UOFF, 3, 4, 7, homes=ON))
        got = list((ker.tables.get(4) or {}).values())
        return rc != 0, struct.unpack_from("<Q", got[0], 16)[0] if got else None

    def test_a_service(self):
        for hook in ("load", "read"):
            self.assertEqual(self.load(hook, **KNOWN), (False, 0))
            for who in (STRAY, HELPED, {}):
                self.assertEqual(self.load(hook, **who), (True, m.NOT_KNOWN), (hook, who))
            self.assertEqual(self.load(hook, units=False, **STRAY), (False, 0))
            self.assertEqual(self.load(hook, until=NOW + 1, own=(ADMIN, 7), **STRAY), (True, m.NOT_KNOWN))
        self.assertEqual(m.DECIDED[m.NOT_KNOWN], "denied")

    def test_what_the_kernel_asks_for(self):
        """En el cgroup raíz: lo que lanza el núcleo, y sus hijos, sin apuntar."""
        self.assertEqual(self.load(cg=0, **HELPED), (False, None))
        self.assertEqual(self.load(cg=0, parent=s.PF_KTHREAD), (False, None))
        self.assertEqual(self.load(cg=0, units=False), (False, None))
        self.assertEqual(self.load(cg=0, **KNOWN), (False, 0))
        for who in (STRAY, {}):
            self.assertEqual(self.load(cg=0, **who), (True, m.NOT_KNOWN))

    def test_a_session_has_its_own_rule(self):
        self.assertEqual(self.load(**WHO["administra"], **KNOWN), (True, 1))
        self.assertEqual(self.load(until=NOW + 1, own=(ADMIN, 7), **WHO["administra"], **STRAY), (False, 3))


class FromProc(unittest.TestCase):
    """Lo que ya corría la primera vez."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.proc, self.put = d.name, {}

    def run_(self, pid, ppid, cg, login=UNSET, ticks=None):
        os.mkdir(f"{self.proc}/{pid}")
        for name, text in (("stat", f"{pid} (a) b) S {ppid} " + " ".join(["0"] * 17) + f" {ticks or pid} 0\n"),
                           ("cgroup", f"0::{cg}\n"), ("loginuid", str(login))):
            with open(f"{self.proc}/{pid}/{name}", "w", encoding="utf-8", newline="\n") as f:
                f.write(text)

    def test_each_one_with_the_unit_init_started(self):
        self.run_(50, 1, "/system.slice/a.service")
        self.run_(51, 50, "/system.slice/a.service/sub")
        self.run_(52, 51, "/kubepods.slice/x")
        self.run_(60, 1, "/user.slice/user-1000.slice/session-1.scope")
        self.run_(61, 50, "/user.slice/user-1000.slice/session-1.scope", login=1000)
        self.run_(62, 61, "/system.slice/a.service")
        self.run_(70, 2, "/")
        self.run_(71, 4040, "/system.slice/a.service")
        ids = {"/system.slice/a.service": A_CG}
        h = u.Homes.__new__(u.Homes)
        h.map_fds, h.chain = {"homes": 3}, False
        wrote = {}
        with mock.patch.object(b, "cgroup_id", lambda p: ids.get(p, 0)), \
                mock.patch.object(b, "_elem", lambda cmd, fd, key, v, flags: wrote.__setitem__(
                    struct.unpack("<I", key)[0], (struct.unpack_from("<QQQ", v), flags))):
            self.assertEqual(h.seed(self.proc), 3)
        self.assertEqual({p: (v[0] & ~s.TICKS, v[1], v[2]) for p, (v, _f) in wrote.items()},
                         {p: (p, A_CG, 0) for p in (50, 51, 52)})
        self.assertEqual({f for _v, f in wrote.values()}, {1}, "lo que ya apuntó el núcleo se queda")


class Executors(unittest.TestCase):
    def test_the_installed_one_and_the_one_init_still_uses(self):
        """systemd se actualiza y el PID 1 sigue lanzando con el de antes hasta que se re-ejecuta."""
        from arx.modules import tpmusers
        have, key = {b"viejo": b"\1\0\0\0", b"nadie": b"\1\0\0\0"}, {}
        key.update({u.EXECUTORS[0]: b"nuevo", "/proc/1/fd/9": b"viejo", "/proc/1/exe": b"systemd"})
        h = u.Homes.__new__(u.Homes)
        h.map_fds = {"execs": 5}
        with mock.patch.object(tpmusers, "pid1_held", lambda: {1: "/proc/1/exe", 2: "/proc/1/fd/9"}), \
                mock.patch.object(u, "exec_key", key.get), \
                mock.patch.object(b, "map_items", lambda *a: dict(have)), \
                mock.patch.object(b, "map_delete", lambda fd, k_: have.pop(k_)), \
                mock.patch.object(b, "map_update", lambda fd, k_, v: have.__setitem__(k_, v)):
            h.executors()
        self.assertEqual(sorted(have), [b"nuevo", b"viejo"])


if __name__ == "__main__":
    unittest.main()

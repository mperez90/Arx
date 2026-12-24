"""0.1.2 · rev-caza-012d (W1): quién abre para escribir un registro web, visto por el núcleo (webopen): el programa
ejecutado, la atribución de un escritor que ya salió, y lo que no se puede atribuir, que baja la confianza del tramo
sin anularlo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import bpflsm, weblog, webopen, webrce  # noqa: E402
from test_0112_limred_weblog import LOG, ROOT_STAT, FakeProc, _reset  # noqa: E402

M64 = (1 << 64) - 1
OFF = {"f_mode": 0x14, "f_path": 0x40, "dentry": 0x8, "d_parent": 0x18, "d_inode": 0x30, "i_ino": 0x40,
       "i_sb": 0x28, "s_dev": 0x10, "f_inode": 0x20, "group_leader": 0x5d0, "start": 0x6b8, "real_cred": 0x780,
       "cred": 0x788, "uid": 4, "euid": 20, "mm": 0x400, "exe_file": 0x3a0, "func": 99}
FILE, DENT, DIR_DENT, DIR_INO, SB, TASK, LEADER, RCRED, CRED, MM, EXE, EXE_INO, EXE_SB = (
    0x10000, 0x11000, 0x12000, 0x13000, 0x14000, 0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000,
    0x27000)


class OpenVM:
    """El subconjunto de eBPF del programa de webopen, con memoria por bytes y los mapas como diccionarios."""

    def __init__(self, tgid=4242, ruid=0, euid=0, mode=0x2, watched=True, comm=b"nginx"):
        self.mem: dict[int, int] = {}
        self.tables = {"dirs": {}, "openers": {}, "roots": {}}
        self.tgid, self.comm = tgid, comm
        p = self.put
        p(0x30000, 8, FILE)                                           # ctx[0]
        p(FILE + OFF["f_mode"], 4, mode)
        p(FILE + OFF["f_path"] + OFF["dentry"], 8, DENT)
        p(DENT + OFF["d_parent"], 8, DIR_DENT)
        p(DIR_DENT + OFF["d_inode"], 8, DIR_INO)
        p(DIR_INO + OFF["i_ino"], 8, 777)
        p(DIR_INO + OFF["i_sb"], 8, SB)
        p(SB + OFF["s_dev"], 4, 0x800001)
        p(TASK + OFF["group_leader"], 8, LEADER)
        p(LEADER + OFF["start"], 8, 123 * bpflsm.NSEC_PER_TICK)
        p(TASK + OFF["real_cred"], 8, RCRED)
        p(RCRED + OFF["uid"], 4, ruid)
        p(TASK + OFF["cred"], 8, CRED)
        p(CRED + OFF["euid"], 4, euid)
        p(TASK + OFF["mm"], 8, MM)
        p(MM + OFF["exe_file"], 8, EXE)
        p(EXE + OFF["f_inode"], 8, EXE_INO)
        p(EXE_INO + OFF["i_ino"], 8, 5555)
        p(EXE_INO + OFF["i_sb"], 8, EXE_SB)
        p(EXE_SB + OFF["s_dev"], 4, 0x800002)
        if watched:
            self.tables["dirs"][struct.pack("<QII", 777, 0x800001, 0)] = struct.pack("<I", 1)

    def put(self, addr, size, value):
        for i in range(size):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def get(self, addr, size):
        return sum(self.mem.get(addr + i, 0) << (8 * i) for i in range(size))

    def run(self, code: bytes) -> int:
        r = [0] * 11
        r[1], r[10] = 0x30000, 0x7FFF0000
        insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
        pc = 0
        for _ in range(5000):
            op, regs, off, imm = insns[pc]
            dst, src = regs & 0xF, regs >> 4
            pc += 1
            if op == 0xBF:
                r[dst] = r[src]
            elif op == 0xB7:
                r[dst] = imm & M64
            elif op == 0x07:
                r[dst] = (r[dst] + imm) & M64
            elif op == 0x57:
                r[dst] &= imm & M64
            elif op == 0x77:
                r[dst] >>= imm
            elif op == 0x37:
                r[dst] //= imm
            elif op in (0x79, 0x61):
                r[dst] = self.get(r[src] + off, 8 if op == 0x79 else 4)
            elif op in (0x7B, 0x63):
                self.put(r[dst] + off, 8 if op == 0x7B else 4, r[src])
            elif op in (0x7A, 0x62):
                self.put(r[dst] + off, 8 if op == 0x7A else 4, imm & M64)
            elif op == 0x18:
                r[dst] = ("map", imm)
                pc += 1
            elif op in (0x15, 0x55):
                if (r[dst] == (imm & M64)) == (op == 0x15):
                    pc += off
            elif op == 0x05:
                pc += off
            elif op == 0x85:
                r[0] = self.helper(imm, r)
            elif op == 0x95:
                return r[0]
            else:
                raise AssertionError(f"opcode {op:#x}")
        raise AssertionError("no termina")

    def helper(self, n, r):
        names = {5: "dirs", 6: "openers", 7: "roots"}
        if n == bpflsm.HELPER_PID_TGID:
            return (self.tgid << 32) | (self.tgid + 1)
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return TASK
        if n == webopen.HELPER_KTIME_BOOT:
            return 9_000_000_000
        if n == bpflsm.HELPER_COMM:
            for i, ch in enumerate(self.comm.ljust(r[2], b"\0")[:r[2]]):
                self.mem[r[1] + i] = ch
            return 0
        name = names[r[1][1]]
        size = {"dirs": 16, "openers": webopen.KEY, "roots": webopen.KEY}[name]
        key = bytes(self.mem.get(r[2] + i, 0) for i in range(size))
        if n == bpflsm.HELPER_MAP_LOOKUP:
            return 0x900000 if key in self.tables[name] else 0
        if n == bpflsm.HELPER_MAP_UPDATE:
            self.tables[name][key] = bytes(self.mem.get(r[3] + i, 0) for i in range(webopen.VAL))
            return 0
        raise AssertionError(n)


class TheProgram(unittest.TestCase):
    def prog(self):
        return webopen.program(OFF, 5, 6, 7)

    def test_an_open_for_writing_in_a_watched_dir_records_who_with_its_names(self):
        vm = OpenVM(tgid=4242, ruid=0, euid=0)
        self.assertEqual(vm.run(self.prog()), 0)                           # nunca cambia la apertura
        self.assertEqual(vm.tables["openers"], {})                         # root, en su propio mapa
        (key, val), = vm.tables["roots"].items()
        self.assertEqual(struct.unpack("<IIQ", key), (4242, 0, 123))
        t, ruid, euid, exe_ino, exe_dev, _p = struct.unpack_from("<QIIQII", val)
        self.assertEqual((t, ruid, euid, exe_ino, exe_dev), (9_000_000_000, 0, 0, 5555, 0x800002))
        self.assertEqual(val[32:37], b"nginx")

    def test_reading_or_another_directory_records_nothing(self):
        for vm in (OpenVM(mode=0x1), OpenVM(watched=False)):               # solo lectura; directorio no vigilado
            vm.run(self.prog())
            self.assertEqual((vm.tables["openers"], vm.tables["roots"]), ({}, {}))

    def test_another_account_goes_to_the_common_map_and_cannot_push_root_out(self):
        vm = OpenVM(tgid=33, ruid=33, euid=33)
        vm.run(self.prog())
        self.assertEqual((len(vm.tables["openers"]), vm.tables["roots"]), (1, {}))

    def test_real_and_effective_uid_are_both_recorded(self):
        vm = OpenVM(ruid=33, euid=0)                                       # un setuid lanzado por www-data
        vm.run(self.prog())
        _t, ruid, euid = struct.unpack_from("<QII", next(iter(vm.tables["openers"].values())))
        self.assertEqual((ruid, euid), (33, 0))


class BothMaps(unittest.TestCase):
    def test_who_opened_is_looked_up_in_the_common_map_and_in_the_one_of_root(self):
        saved = dict(webopen._state)
        self.addCleanup(lambda: (webopen._state.clear(), webopen._state.update(saved)))
        webopen._state.update(mode="on", openers=6, roots=7)
        val = struct.pack("<QIIQII", 9_000_000_000, 0, 0, 1, 2, 0) + b"nginx".ljust(16, b"\0")
        tables = {6: {struct.pack("<IIQ", 600, 0, 5): val.replace(b"nginx", b"sh\0\0\0")},
                  7: {struct.pack("<IIQ", 601, 0, 6): val}}
        with mock.patch.object(bpflsm, "map_items", lambda fd, k, v, limit=0: dict(tables[fd])):
            self.assertEqual([r["comm"] for r in webopen.openers_of(601)], ["nginx"])
            self.assertEqual([r["comm"] for r in webopen.openers_of(600)], ["sh"])
        both = struct.pack("<IIQ", 602, 0, 7)       # el mismo proceso, como root y luego como otra cuenta: la última
        later = struct.pack("<QIIQII", 9_500_000_000, 33, 33, 1, 2, 0) + b"php".ljust(16, b"\0")
        tables = {6: {both: later}, 7: {both: val}}
        with mock.patch.object(bpflsm, "map_items", lambda fd, k, v, limit=0: dict(tables[fd])):
            self.assertEqual([(r["comm"], r["ruid"]) for r in webopen.openers_of(602)], [("php", 33)])
        tables = {6: {both: val.replace(b"nginx", b"sh\0\0\0")}, 7: {both: later.replace(b"php", b"nginx")}}
        with mock.patch.object(bpflsm, "map_items", lambda fd, k, v, limit=0: dict(tables[fd])):
            self.assertEqual([r["comm"] for r in webopen.openers_of(602)], ["nginx"])

    def test_the_program_that_is_loaded_writes_root_to_its_own_map(self):
        saved = dict(webopen._state)
        self.addCleanup(lambda: (webopen._state.clear(), webopen._state.update(saved)))
        webopen._state.update(mode=None)
        made, loaded = [], []

        def create(k, v, n, name, kind=1):
            made.append((name, n, kind))
            return 10 + len(made)
        with mock.patch.object(webopen.sys, "platform", "linux"), \
                mock.patch.object(webopen, "offsets", lambda: OFF), \
                mock.patch.object(bpflsm, "map_create", create), \
                mock.patch.object(bpflsm, "prog_load", lambda insns, *a, **k: (loaded.append(insns), (20, ""))[1]), \
                mock.patch.object(bpflsm, "attach", lambda fd: 21):
            self.assertTrue(webopen.start())
        self.assertIn((b"arx_web_root", webopen.ROOTS_MAX, 9), made)
        self.assertEqual(loaded, [webopen.program(OFF, 11, 12, 13)])
        self.assertEqual((webopen._state["openers"], webopen._state["roots"]), (12, 13))


class Attribution(unittest.TestCase):
    """Un escritor que ya salió, por lo que el núcleo vio al abrir."""

    def setUp(self):
        _reset()
        weblog._execs.clear()
        weblog._execs_lost[0] = 0.0
        self.addCleanup(weblog._execs.clear)
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, []), since={},
                                                     last={}, told_sustained={}, fd=-1))
        weblog._state.update(since={}, last={}, told_sustained={}, fd=7)
        self.proc = FakeProc(self)
        self.t0 = time.time()
        self.recs: list = []
        p = mock.patch.object(webopen, "openers_of", lambda pid: [r for r in self.recs if r["pid"] == pid])
        p.start()
        self.addCleanup(p.stop)

    def opened(self, pid, ruid=0, euid=0, at=None, comm="nginx"):
        self.recs.append({"pid": pid, "start": 1, "at": self.t0 if at is None else at, "ruid": ruid, "euid": euid,
                          "exe_ino": 0, "exe_dev": 0, "comm": comm})

    def note(self, pid, **kw):
        return weblog.note_event(pid, LOG, self.t0 + 0.5, self.proc.root, set(), ROOT_STAT, **kw)

    def test_a_root_opener_that_already_exited_is_trusted_and_the_chunk_keeps_its_confidence(self):
        self.opened(600)
        self.assertEqual(self.note(600, exited=True), "trusted")
        self.assertEqual(self.note(600, opened=True, exited=True), "trusted")
        self.assertFalse(weblog._foreign.get(LOG) or weblog._unattributed.get(LOG))
        self.assertEqual(weblog._pending, [])

    def test_another_account_is_unattributed_and_the_alert_says_who(self):
        self.opened(601, ruid=33, euid=33, comm="sh")
        self.assertEqual(self.note(601, exited=True), "unknown")
        self.assertTrue(weblog._unattributed.get(LOG))
        self.assertFalse(weblog._foreign.get(LOG))
        f = weblog.findings(self.t0 + 1)
        self.assertIn("sh (", f[0]["detail"])
        self.assertIn("cuenta", f[0]["detail"])

    def test_two_openers_with_one_number_an_exit_before_or_lost_events_say_nothing(self):
        self.opened(602)
        self.opened(602, at=self.t0 - 1)                                   # el número fue de otro también
        self.assertEqual(self.note(602, exited=True), "unknown")
        self.opened(603)
        weblog.observe_exit(603, self.t0 - 0.2)                            # otro con ese número salió antes
        self.assertEqual(self.note(603, exited=True), "unknown")
        self.opened(604, at=self.t0 - weblog.EXEC_KEEP_S - 5)              # de hace demasiado
        self.assertEqual(self.note(604, exited=True), "unknown")
        self.opened(605)
        weblog.execs_lost(self.t0 - 3)                                     # el conector tiró avisos
        self.assertEqual(self.note(605, exited=True), "unknown")


class LowerConfidenceNotNone(unittest.TestCase):
    """Lo no atribuido no anula el tramo: le baja la confianza. Se bloquea a quien ataca si el núcleo lo vio tantas
    veces como dice el registro; a quien solo nombra el registro, no."""

    def setUp(self):
        _reset()
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, [])))
        t0 = time.time() - 5
        weblog.note_read(LOG, t0)
        with weblog._lock:
            weblog._unattributed[LOG] = [t0 + 1]
        weblog.note_read(LOG, t0 + 2)
        for name, value in (("inprocess", lambda proc="/proc", now=None: False), ("drain", lambda now=None: 0)):
            p = mock.patch.object(weblog, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_doubt_is_said_and_it_is_not_another_process(self):
        self.assertTrue(weblog.doubtful(LOG))
        self.assertTrue(weblog.trusted(LOG))
        self.assertTrue(webrce.forgeable_log(LOG))                         # el régimen limitado

    def test_the_attacker_the_kernel_saw_is_blocked_and_a_named_visitor_is_not(self):
        ip = "203.0.113.9"
        with mock.patch.object(webrce, "forgeable_log", lambda p: True):
            self.assertIsNone(webrce.block_reason(ip, LOG, None, saw=lambda ip: True, claimed=20,
                                                  budget=lambda ip: 25))
            self.assertEqual(webrce.block_reason(ip, LOG, None, saw=lambda ip: True, claimed=20,
                                                 budget=lambda ip: 3),
                             "more requests in the log than the kernel saw from that address")


class LostEvents(unittest.TestCase):
    def test_a_full_fanotify_queue_leaves_the_chunk_unattributed_not_written_by_another(self):
        _reset()
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, []), fd=-1))
        weblog._state["fd"] = 7
        ev = webrce._EVENT.pack(webrce._EVENT.size, webrce.FANOTIFY_METADATA_VERSION, 0, webrce._EVENT.size,
                                weblog.FAN_Q_OVERFLOW, -1, 0)
        reads = [ev]

        def read(fd, n):
            if reads:
                return reads.pop()
            raise BlockingIOError
        with mock.patch.object(weblog.os, "read", read), mock.patch.object(weblog, "refresh_trusted", lambda now: None):
            weblog.drain(time.time())
        self.assertTrue(weblog._unattributed.get(LOG))
        self.assertFalse(weblog._foreign.get(LOG))


class Dirs(unittest.TestCase):
    def test_the_filter_follows_the_watched_directories(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        a, b = os.path.join(tmp, "a"), os.path.join(tmp, "b")
        os.mkdir(a)
        os.mkdir(b)
        saved = dict(webopen._state)
        self.addCleanup(lambda: (webopen._state.clear(), webopen._state.update(saved)))
        webopen._state.update(mode="on", dirs=5, keys=set())
        table: dict = {}
        with mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, st_dev=None, proc="/proc": 1), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: table.__setitem__(k, v)), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: table.pop(k, None) is not None):
            webopen.set_dirs([a, b])
            self.assertEqual(len(table), 2)
            webopen.set_dirs([b])
        self.assertEqual(list(table), [struct.pack("<QII", os.stat(b).st_ino, 1, 0)])

    def test_an_executable_is_named_by_its_inode(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        exe = os.path.join(tmp, "nginx")
        with open(exe, "w") as f:
            f.write("x")
        st = os.stat(exe)
        weblog._exe_names.clear()
        self.addCleanup(weblog._exe_names.clear)
        with mock.patch.object(weblog, "EXE_DIRS", (tmp,)):
            self.assertEqual(weblog.exe_by_inode(bpflsm.kernel_dev(st.st_dev), st.st_ino), exe)
            self.assertEqual(weblog.exe_by_inode(7, 12345), "inode 7:12345")
            other = bpflsm.kernel_dev(st.st_dev) + 1                           # el mismo inodo en otro disco
            self.assertEqual(weblog.exe_by_inode(other, st.st_ino), f"inode {other}:{st.st_ino}")


if __name__ == "__main__":
    unittest.main()

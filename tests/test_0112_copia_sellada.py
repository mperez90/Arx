"""0.1.2 · la copia sellada de un runtime de contenedores, comparada por el gate donde el núcleo no resume ficheros
(sealedcopy y kshield.copy_verdict). El programa corre en el intérprete de _bpfvm; lo que solo dice un núcleo de verdad (la
llamada que se repite, un contenedor que arranca) está en test_0112_copia_sellada_root."""
import os

os.environ["ARX_LANG"] = "es"

import mmap  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

import _bpfvm  # noqa: E402
from arx.modules import bpflsm as b  # noqa: E402
from arx.modules import kguard, kshield, sealedcopy, vitals  # noqa: E402
from test_0112_lim_kernel import OFF  # noqa: E402

COPIES, BEAT, RING, STATE, EXEMPT, HASHES, ANON = 40, 41, 42, 43, 44, 45, 46
FDS = {"copies": COPIES, "copies_beat": BEAT, "copies_ring": RING, "state": STATE, "exempt": EXEMPT, "hashes": HASHES}
BPRM, FILE, INODE, SB, PARENT, MM, EXEFILE, EXEINODE, EXESB, DENTRY, SIGNAL = (0x30000 + 0x4000 * n for n in range(11))
S = 1_000_000_000
POLICY, RUNTIME = 7, struct.pack("<QIIQ", 900, 5, 11, 22)       # la clave del runtime: inodo, dispositivo, ctime
RESTART = -kshield.ERESTARTNOINTR
MINE, ALL = _bpfvm.TASK + OFF["pending"] + OFF["sig"], SIGNAL + OFF["shared"] + OFF["sig"]    # lo pendiente: del hilo y del proceso
STOPS = sum(1 << n - 1 for n in (kshield.SIGSTOP, *kshield.SOFT_STOPS))


class Vm(_bpfvm.VM):
    """El intérprete con las tres funciones del núcleo que pide la espera, y un reloj que corre al mirarlo."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.asked, self.signals, self.stored, self.room, self.ring_ok, self.signal_ok = [], [], {}, True, True, True
        self.hash, self.lost, self.comes = -95, None, None

    def _call(self, fn, r):
        if fn == 5:
            self.now += 40
            return self.now
        if fn == kshield.HELPER_INODE_STORAGE_GET:
            if (r[1], r[2]) not in self.stored:
                if not r[4] or not self.room:
                    return 0
                self.heap += 256
                self.stored[r[1], r[2]] = self.heap
                self.put(self.heap, self.get(r[3], 8))
            return self.stored[r[1], r[2]]
        if fn == kshield.HELPER_RINGBUF_OUTPUT:
            if not self.ring_ok:
                return -11
            self.asked.append((r[1], self.get(r[2], r[3]), r[4]))
            return 0
        if fn in (kshield.HELPER_SEND_SIGNAL, kshield.HELPER_SEND_SIGNAL_THREAD):
            self.signals.append(r[1])
            if not self.signal_ok or r[1] == self.lost:
                return -1
            if r[1] == kshield.SIGCONT:
                self.resume()
            else:
                self.queue(MINE if fn == kshield.HELPER_SEND_SIGNAL_THREAD else ALL, r[1])
            if self.comes and self.comes[0] == len(self.signals):
                self.comes[1](self)
            return 0
        if fn == kshield.HELPER_IMA_FILE_HASH:
            return self.hash
        return super()._call(fn, r)

    def pending(self):
        return tuple(struct.unpack("<Q", self.get(at, 8))[0] for at in (MINE, ALL))

    def queue(self, at, n):
        self.put(at, struct.pack("<Q", struct.unpack("<Q", self.get(at, 8))[0] | 1 << n - 1))

    def resume(self):
        for at, bits in zip((MINE, ALL), self.pending()):
            self.put(at, struct.pack("<Q", bits & ~STOPS))
        self.put(SIGNAL + OFF["stopping"], bytes(4))

    def noted(self, inode=INODE):
        at = self.stored.get((COPIES, inode))
        return None if at is None else struct.unpack("<Q", self.get(at, 8))[0]

    def note(self, value, inode=INODE):
        self.put(self.stored[COPIES, inode], struct.pack("<Q", value))


def machine(beat_ago=0, exempt=kshield.X_RUNTIME, sealed=sealedcopy.SEALED, nlink=0, magic=kshield.TMPFS_MAGIC):
    """Un proceso (77) cuyo programa es el fichero 900 y que ejecuta el fichero en memoria 555 del dispositivo 9."""
    now = 100 * S
    vm = Vm({BEAT: _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", now - beat_ago)}),
             STATE: _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", kshield.F_FILELESS)}),
             EXEMPT: _bpfvm.HashMap(24, 4, {RUNTIME: struct.pack("<I", exempt) + bytes(4)}),
             HASHES: _bpfvm.HashMap(64, 4)}, pid=77, now=now)

    def link(at, to, n=8):
        vm.put(at, to.to_bytes(n, "little"))
    link(_bpfvm.CTX, BPRM)
    link(BPRM + OFF["bprm_file"], FILE)
    link(FILE + OFF["f_inode"], INODE)
    link(INODE + OFF["i_nlink"], nlink, 4)
    link(INODE + OFF["i_ino"], 555)
    link(INODE + OFF["i_sb"], SB)
    link(INODE + OFF["seals"] - OFF["shmem_vfs"], sealed, 4)
    link(SB + OFF["s_magic"], magic)
    link(SB + OFF["s_dev"], 9, 4)
    task = _bpfvm.TASK
    link(task + OFF["real_parent"], PARENT)
    link(PARENT + OFF["tgid"], 70, 4)
    link(task + OFF["mm"], MM)
    link(MM + OFF["exe_file"], EXEFILE)
    link(EXEFILE + OFF["f_inode"], EXEINODE)
    link(EXEINODE + OFF["i_ino"], 900)
    link(EXEINODE + OFF["i_sb"], EXESB)
    link(EXEINODE + OFF["ctime_sec"], 22)
    link(EXEINODE + OFF["ctime_nsec"], 11, 4)
    link(EXESB + OFF["s_dev"], 5, 4)
    link(task + OFF["signal"], SIGNAL)
    for at, n in ((MINE, 8), (ALL, 8), (SIGNAL + OFF["stopping"], 4), (SIGNAL + OFF["s_flags"], 4)):
        link(at, 0, n)
    return vm


def memexec(sleepable=False, fds=None):
    """El filtro y lo que decide la copia, como los pone kguard; POLICY es «sigue la política»."""
    fds = FDS if fds is None else fds
    return b.assemble([b.mov_reg(6, 1), *kshield.filter_memexec(OFF, fds, sleepable), *kshield.copy_verdict(OFF, fds),
                       b.mov_imm(0, POLICY), b.exit_(), "allow", b.mov_imm(0, 0), b.exit_()])


class TheWait(unittest.TestCase):
    """La primera vez pregunta; mientras no se le conteste, la llamada se repite; y nunca más de dos segundos."""

    def test_asks_once_and_calls_again(self):
        vm, code = machine(), memexec()
        t0 = vm.now
        self.assertEqual(vm.run(code), RESTART)
        self.assertEqual(vm.asked, [(RING, sealedcopy.RECORD.pack(77, 555, 9 << 32 | 70), kshield.RB_FORCE_WAKEUP)])
        self.assertEqual(vm.signals, [kshield.SIGSTOP, kshield.SIGCONT])        # la parada se retira en el acto
        since = vm.noted()
        self.assertTrue(t0 < since < vm.now)
        self.assertGreaterEqual(vm.now - since, kshield.COPY_PAUSE_NS)
        for _ in range(3):
            self.assertEqual(vm.run(code), RESTART)
        self.assertEqual((len(vm.asked), vm.noted()), (1, since))
        self.assertEqual(vm.signals, [kshield.SIGSTOP, kshield.SIGCONT] * 4)

    def test_what_was_answered_decides(self):
        for said, result in ((kshield.COPY_OK, 0), (kshield.COPY_NO, POLICY)):
            vm, code = machine(), memexec()
            vm.run(code)
            vm.note(said)
            vm.signals.clear()
            for _ in range(2):
                self.assertEqual(vm.run(code), result)
            vm.now += 3600 * S                       # y no caduca: el fichero está sellado
            self.assertEqual((vm.run(code), vm.noted(), len(vm.asked), vm.signals), (result, said, 1, []))

    def test_two_seconds_at_most(self):
        vm, code = machine(), memexec()
        vm.run(code)
        since = vm.noted()

        def later(ns):
            vm.now = since + ns
            vm.maps[BEAT].items[bytes(4)] = struct.pack("<Q", vm.now)
            vm.live.clear()
            return vm.run(code)
        self.assertEqual(later(kshield.COPY_WAIT_NS - 1000), RESTART)
        vm.signals.clear()
        self.assertEqual(later(kshield.COPY_WAIT_NS + 1000), POLICY)
        self.assertEqual((vm.noted(), vm.signals), (0, []))
        self.assertEqual(vm.run(code), RESTART)      # la próxima vez se pregunta de nuevo
        self.assertEqual(len(vm.asked), 2)
        self.assertLessEqual(kshield.COPY_WAIT_NS, 2 * S)

    def test_no_wait_when_nobody_would_answer(self):
        vm = machine(beat_ago=kshield.COPY_WAIT_NS + 1000)
        self.assertEqual((vm.run(memexec()), vm.asked, vm.signals, vm.noted()), (POLICY, [], [], 0))
        vm = machine(beat_ago=kshield.COPY_WAIT_NS - 1000)
        self.assertEqual(vm.run(memexec()), RESTART)
        vm = machine(beat_ago=-S)                    # un latido puesto justo después de mirar la hora
        self.assertEqual(vm.run(memexec()), RESTART)
        vm = machine()                               # quien contestaba se fue a mitad
        vm.run(memexec())
        vm.now += kshield.COPY_WAIT_NS + 1000
        vm.signals.clear()
        self.assertEqual((vm.run(memexec()), vm.noted(), vm.signals), (POLICY, 0, []))
        vm = machine()
        vm.maps[BEAT].items.clear()
        self.assertEqual((vm.run(memexec()), vm.asked, vm.signals), (POLICY, [], []))

    def test_what_cannot_be_asked_follows_the_policy(self):
        for what in ("room", "ring_ok", "signal_ok"):
            vm = machine()
            setattr(vm, what, False)
            self.assertEqual(vm.run(memexec()), POLICY, what)
            self.assertNotIn(kshield.SIGCONT, vm.signals, what)
            if what == "ring_ok":
                self.assertEqual((vm.noted(), vm.signals), (0, []))

    def test_it_never_stays_stopped(self):
        vm = machine()
        vm.lost = kshield.SIGCONT                    # la parada no se pudo retirar
        self.assertEqual(vm.run(memexec()), POLICY)
        self.assertEqual(vm.signals, [kshield.SIGSTOP, *[kshield.SIGCONT] * 3, kshield.SIGKILL])

    def test_the_stop_someone_else_sent_stays(self):
        stop, cont, bit = kshield.SIGSTOP, kshield.SIGCONT, kshield.STOP_BIT

        def put(at, value, n=8):
            return lambda vm: vm.put(at, value.to_bytes(n, "little"))
        stopping, stopped = SIGNAL + OFF["stopping"], SIGNAL + OFF["s_flags"]
        for name, before, comes, sent, left in (
                ("al hilo", put(MINE, bit), None, [], (bit, 0)),
                ("al proceso", put(ALL, bit), None, [stop], (bit, bit)),
                ("otro hilo ya lo está parando", put(stopping, 2, 4), None, [stop], (bit, 0)),
                ("ya parado", put(stopped, kshield.SIGNAL_STOP_STOPPED, 4), None, [stop], (bit, 0)),
                ("llega en medio", None, (1, lambda vm: vm.queue(ALL, stop)), [stop], (bit, bit)),
                ("lo reanudan en medio", put(ALL, bit), (1, lambda vm: vm.resume()), [stop, cont], (0, 0))):
            vm = machine()
            vm.comes = comes
            if before:
                before(vm)
            self.assertEqual((vm.run(memexec()), vm.signals, vm.pending()), (RESTART, sent, left), name)

    def test_the_stops_that_can_be_blocked_or_handled_are_still_pending(self):
        for n in kshield.SOFT_STOPS:
            for at in (MINE, ALL):
                vm = machine()
                vm.queue(at, n)
                self.assertEqual((vm.run(memexec()), vm.signals, vm.pending()),
                                 (RESTART, [kshield.SIGSTOP, kshield.SIGCONT, n], tuple(1 << n - 1 if at == x else 0 for x in (MINE, ALL))))

    def test_where_that_cannot_be_read_the_policy_is_followed(self):
        for x in kshield.STOP_FIELDS:
            self.assertEqual(kshield.copy_verdict({**OFF, x: None}, FDS), [], x)

    def test_the_pause_ends_by_itself(self):
        vm = machine()
        with mock.patch.object(Vm, "_call", autospec=True, side_effect=lambda me, fn, r: me.now if fn == 5 else
                               REAL_CALL(me, fn, r)):        # un reloj que no avanza
            self.assertEqual(vm.run(memexec()), RESTART)
        self.assertLessEqual(vm.calls.count(5), kshield.PAUSE_READS * kshield.PAUSE_ROUNDS + 1)


REAL_CALL = Vm._call


class WhoAsks(unittest.TestCase):
    """Solo se pregunta por la copia sellada que ejecuta un runtime verificado, y solo donde el núcleo no la resumió."""

    def test_everything_else_follows_the_policy_at_once(self):
        for what in ({"exempt": kshield.X_BPFREAD}, {"sealed": 0}, {"sealed": 0x2 | 0x4}, {"sealed": 0x8},
                     {"magic": kshield.RAMFS_MAGIC}):
            vm = machine(**what)
            self.assertEqual((vm.run(memexec()), vm.asked, vm.signals, vm.stored), (POLICY, [], [], {}), what)
        self.assertEqual(machine(nlink=1).run(memexec()), 0)                     # un fichero con nombre no es de aquí

    def test_the_hash_of_the_kernel_goes_first(self):
        vm = machine()
        vm.hash = 4
        vm.maps[HASHES].items[bytes(64)] = struct.pack("<I", 1)
        self.assertEqual((vm.run(memexec(True)), vm.asked), (0, []))
        for code, asked in ((-12, 0), (-95, 1), (4, 1)):    # falló; no resume; no es de aquí (el de un contenedor)
            vm = machine()
            vm.hash = code
            self.assertEqual((vm.run(memexec(True)), len(vm.asked)), (RESTART if asked else POLICY, asked), code)
            vm = machine(exempt=0)                          # quien la ejecuta no es un runtime verificado
            vm.hash = code
            self.assertEqual((vm.run(memexec(True)), vm.asked), (POLICY, []), code)

    def test_without_its_maps_nothing_is_asked(self):
        bare = {k: v for k, v in FDS.items() if not k.startswith("copies")}
        for sleepable in (True, False):
            vm = machine()
            self.assertEqual((vm.run(memexec(sleepable, bare)), vm.signals), (POLICY, []), sleepable)

    def test_the_policy_of_the_event_is_kept(self):
        """La marca de preguntar va aparte de las clases a las que se niega."""
        code = b.assemble([b.mov_reg(6, 1), *kshield.filter_memexec(OFF, FDS), b.ldx_dw(0, 10, kshield.P), b.exit_(),
                           "allow", b.mov_imm(0, 0), b.exit_()])
        deny = kshield.C_SERVICE | kshield.C_NONADMIN | kshield.C_UNPROVEN
        self.assertEqual(machine().run(code), deny | kshield.PX_ASK)
        self.assertEqual(machine(sealed=0).run(code), deny)
        self.assertEqual(kshield.PX_ASK & (deny | kshield.PX_EXEMPT | 0xFF), 0)

    def test_it_is_only_part_of_memexec(self):
        for hook in kguard.SHIELD_HOOKS:
            fds = {**dict.fromkeys(("seq", "log", "nonadmins", "sessions", "slices", "admins", "marked", "credexp",
                                    "shield_state", "tasknote", "powers", "unit_names", "aliases"), 9), **FDS}
            code = kguard.program(hook, OFF, fds)
            self.assertEqual(struct.pack("<BBhi", 0x85, 0, 0, kshield.HELPER_RINGBUF_OUTPUT) in
                             [code[i:i + 8] for i in range(0, len(code), 8)], hook == "memexec", hook)


class TheMapping(unittest.TestCase):
    """El cargador del núcleo proyecta después la copia: vale lo que se contestó de ESE inodo."""

    def verdict(self, noted):
        vm = machine()
        if noted is not None:
            vm.heap += 256
            vm.stored[COPIES, INODE] = vm.heap
            vm.note(noted)
        code = b.assemble([b.ld_map_fd(1, 0), *b_inode(), *kshield._copy_ok(OFF, FDS, 8, "allow", "t"), b.mov_imm(0, POLICY),
                           b.exit_(), "allow", b.mov_imm(0, 0), b.exit_()])
        got = vm.run(code)
        self.assertEqual(set(vm.stored), {(COPIES, INODE)} if noted is not None else set())      # mirar no apunta
        return got

    def test_only_what_was_accepted(self):
        self.assertEqual([self.verdict(x) for x in (kshield.COPY_OK, kshield.COPY_NO, 0, 100 * S, None)],
                         [0, POLICY, POLICY, POLICY, POLICY])

    def test_it_is_in_the_program(self):
        with_, without = (kshield.filter_mmapx(OFF, f) for f in (FDS, {k: v for k, v in FDS.items() if k != "copies"}))
        ask = b.call(kshield.HELPER_INODE_STORAGE_GET)
        self.assertEqual((with_.count(ask), without.count(ask)), (1, 0))


def b_inode():
    return [b.insn(0x18, 8, 0, 0, INODE), b.insn(0, 0, 0, 0, 0)]


def ring_with(records, start=0):
    """Un anillo del núcleo con esas anotaciones: [(bytes, bandera)], desde esa posición."""
    page = mmap.PAGESIZE
    mine, theirs = mmap.mmap(-1, page), mmap.mmap(-1, 3 * page)
    pos = start
    for data, flag in records:
        for i, c in enumerate(struct.pack("<II", len(data) | flag, 0) + data):
            at = pos % page + i                      # las páginas de datos van dos veces seguidas
            for x in {at, at + page if at < page else at - page}:
                theirs[page + x] = c
        pos += (len(data) + 8 + 7) & ~7
    struct.pack_into("<Q", mine, 0, start)
    struct.pack_into("<Q", theirs, 0, pos)
    return mine, theirs


def answers(**kw):
    a = sealedcopy.Answers.__new__(sealedcopy.Answers)
    a.shield, a.fds, a.asked, a._thread, a._stop = mock.Mock(exempt={}, _runtime_paths=()), [], 0, None, threading.Event()
    a._ring, a._wake, a.copies_fd, a.beat_fd, a.ring_fd = None, (), 71, 72, 73
    a._kept = {}
    a.__dict__.update(kw)
    return a


class TheRing(unittest.TestCase):
    ONE, TWO = (1, 2, 3 << 32 | 4), (5, 6, 7)

    def read(self, records, start=0):
        a = answers(_ring=ring_with(records, start))
        got = a.questions()
        at = struct.unpack_from("<Q", a._ring[0], 0)[0]
        again = a.questions()
        a._let_go()
        return got, at, again

    def test_reads_each_one_once(self):
        one, two = (sealedcopy.RECORD.pack(*x) for x in (self.ONE, self.TWO))
        self.assertEqual(self.read([(one, 0), (two, 0)]), ([self.ONE, self.TWO], 64, []))
        page = mmap.PAGESIZE
        self.assertEqual(self.read([(one, 0), (two, 0)], 5 * page - 8), ([self.ONE, self.TWO], 5 * page + 56, []))

    def test_stops_at_one_being_written_and_skips_the_discarded(self):
        one, two = (sealedcopy.RECORD.pack(*x) for x in (self.ONE, self.TWO))
        self.assertEqual(self.read([(one, 0), (two, 1 << 31)]), ([self.ONE], 32, []))
        self.assertEqual(self.read([(one, 1 << 30), (b"x" * 5, 0), (two, 0)]), ([self.TWO], 80, []))


class TheComparison(unittest.TestCase):
    """Sellado, y byte a byte el de un runtime verificado; todo lo demás es que no."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = os.path.realpath(t.name)
        self.data = os.urandom(sealedcopy.CHUNK + 4097)
        self.runtime = self.write("runc", self.data)
        self.proc = os.path.join(self.dir, "proc")
        for d in ("77/fd", "70/fd"):
            os.makedirs(os.path.join(self.proc, d))
        self.shield = mock.Mock(exempt={self.key(self.runtime): kshield.X_RUNTIME}, _runtime_paths=(self.runtime,))
        self.wrote = []
        self.sealed = True
        for target, name, new in ((b, "map_update", lambda fd, k, v, *_a: self.wrote.append((fd, k, v))),
                                  (sealedcopy, "is_sealed", lambda _fd: self.sealed)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    @staticmethod
    def dev(st):
        return os.major(st.st_dev) << 20 | os.minor(st.st_dev)

    def key(self, path):
        st = os.stat(path)
        return struct.pack("<QIIq", st.st_ino, self.dev(st), st.st_ctime_ns % S, st.st_ctime_ns // S)

    def judge(self, data, pid=77, pids=(77, 70), n="9"):
        path = os.path.join(self.proc, str(pid), "fd", n)
        with open(path, "wb") as f:
            f.write(data)
        st = os.stat(path)
        self.wrote.clear()
        got = answers(shield=self.shield).judge(list(pids), st.st_ino, self.dev(st), self.proc)
        said = [(fd, struct.unpack("<Q", v)[0]) for fd, _k, v in self.wrote]
        os.unlink(path)
        return got, said

    def test_the_same_bytes(self):
        self.assertEqual(self.judge(self.data), (True, [(71, kshield.COPY_OK)]))
        self.assertEqual(self.judge(self.data, pid=70), (True, [(71, kshield.COPY_OK)]))      # lo tiene el padre

    def test_other_bytes_or_another_size(self):
        no = (False, [(71, kshield.COPY_NO)])
        for data in (self.data[:-1] + bytes([self.data[-1] ^ 1]), bytes([self.data[0] ^ 1]) + self.data[1:],
                     self.data[:-1], self.data + b"x", b""):
            self.assertEqual(self.judge(data), no, len(data))

    def test_the_seals_go_first(self):
        self.sealed = False
        with mock.patch.object(sealedcopy, "same_bytes", side_effect=AssertionError("se leyó sin sellar")):
            self.assertEqual(self.judge(self.data), (False, [(71, kshield.COPY_NO)]))

    def test_only_a_verified_runtime(self):
        self.shield.exempt = {self.key(self.runtime): kshield.X_BPFREAD}
        self.assertEqual(self.judge(self.data)[0], False)
        self.shield.exempt = {}
        self.assertEqual(self.judge(self.data)[0], False)

    def test_a_runtime_replaced_while_it_is_read(self):
        """La clave se mira antes y después: lo que se leyó era ese programa."""
        real = sealedcopy.same_bytes

        def compare(one, other, size):
            same = real(one, other, size)
            with open(self.runtime, "r+b") as f:
                f.write(b"otro")
            return same
        with mock.patch.object(sealedcopy, "same_bytes", compare):
            self.assertEqual(self.judge(self.data)[0], False)

    def test_the_program_of_the_one_that_asks_is_a_candidate(self):
        """Un runtime dentro de su contenedor no está en las rutas de este equipo: se le ve por su /proc."""
        self.shield._runtime_paths = None
        self.assertEqual(self.judge(self.data)[0], False)
        os.symlink(self.runtime, os.path.join(self.proc, "77", "exe"))
        self.assertEqual(self.judge(self.data)[0], True)

    def test_nobody_has_it(self):
        self.assertEqual(self.judge(self.data, pid=70, pids=(77,)), (None, []))
        os.makedirs(os.path.join(self.proc, "78"))
        self.assertEqual(self.judge(self.data, pids=(78, 79)), (None, []))

    def test_the_kernels_device_number(self):
        with open(self.runtime, "rb") as f:
            st = os.fstat(f.fileno())
            self.assertEqual(sealedcopy.runtime_key(st, self.runtime, self.shield.exempt), self.key(self.runtime))
            other = b"\1" * 24                          # btrfs: la clave que ve el núcleo no es la de fstat
            with mock.patch.object(kshield, "exe_key_of", return_value=other):
                self.assertEqual(sealedcopy.runtime_key(st, self.runtime, {other: kshield.X_RUNTIME}), other)
                self.assertIsNone(sealedcopy.runtime_key(st, self.write("otro", b"x"), {other: kshield.X_RUNTIME}))
                self.assertIsNone(sealedcopy.runtime_key(st, self.runtime, {other: kshield.X_BPFREAD}))
        self.assertIsNone(sealedcopy.runtime_key(os.stat(self.dir), self.dir, {self.key(self.dir): kshield.X_RUNTIME}))


class TheSeals(unittest.TestCase):
    def test_the_three_of_them(self):
        for seals, good in ((0xE, True), (0xF, True), (0x6, False), (0xA, False), (0xC, False), (0, False)):
            with mock.patch.object(sealedcopy.fcntl, "fcntl", return_value=seals):
                self.assertEqual(sealedcopy.is_sealed(3), good, seals)
        with mock.patch.object(sealedcopy.fcntl, "fcntl", side_effect=OSError(22, "Invalid argument")):
            self.assertFalse(sealedcopy.is_sealed(3))


class TheThread(unittest.TestCase):
    """Contesta mientras vive Arx, late para que se le espere, y al cerrar no deja nada abierto."""

    def setUp(self):
        self.beats, self.judged = [], []
        ring, self.bell = os.pipe()
        self.addCleanup(os.close, self.bell)
        self.a = answers(ring_fd=ring, fds=[ring], _wake=os.pipe(), _ring=ring_with([]))
        self.a.judge = lambda pids, ino, dev: self.judged.append((pids, ino, dev))
        self.addCleanup(self.a.close)
        for target, name, new in ((b, "map_update", lambda fd, _k, v, *_a: self.beats.append((fd, struct.unpack("<Q", v)[0]))),
                                  (sealedcopy, "BEAT_S", 0.02)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def until(self, true, s=20):
        end = time.monotonic() + s
        while not true():
            self.assertLess(time.monotonic(), end, "no llegó a pasar")
            time.sleep(0.005)

    def ask(self, *what):
        old, self.a._ring = self.a._ring, ring_with([(sealedcopy.RECORD.pack(*x), 0) for x in what])
        os.write(self.bell, b"x")
        return old

    def test_beats_and_answers(self):
        t0 = time.monotonic_ns()
        self.a.start()
        self.until(lambda: len(self.beats) >= 3)
        self.assertTrue(all(fd == 72 and t0 <= at <= time.monotonic_ns() for fd, at in self.beats))
        self.ask((77, 555, 9 << 32 | 70), (1, 556, 9 << 32))
        self.until(lambda: len(self.judged) == 2)
        self.assertEqual(self.judged, [([77, 70], 555, 9), ([], 556, 9)])
        self.assertEqual(self.a.asked, 2)

    def test_one_that_fails_is_counted_and_the_next_is_answered(self):
        real = self.a.judge

        def judge(pids, ino, dev):
            if ino == 1:
                raise OSError(3, "No such process")
            real(pids, ino, dev)
        self.a.judge = judge
        with mock.patch.object(vitals, "swallowed") as counted:
            self.a.start()
            self.ask((7, 1, 0), (8, 2, 0))
            self.until(lambda: self.judged)
        self.assertEqual(self.judged, [([8], 2, 0)])
        self.assertEqual([c.args[0] for c in counted.mock_calls], ["sealedcopy.Answers.answer"])

    def test_whatever_fails_it_keeps_answering(self):
        real, self.a.answer = self.a.answer, mock.Mock(side_effect=[struct.error("roto"), MemoryError()])
        with mock.patch.object(vitals, "swallowed") as counted:
            self.a.start()
            self.until(lambda: self.a.answer.call_count >= 2)
            self.a.answer = real
            self.ask((8, 2, 0))
            self.until(lambda: self.judged)
        self.assertEqual({c.args[0] for c in counted.mock_calls}, {"sealedcopy.Answers._run"})

    def test_it_is_only_one_and_comes_back(self):
        self.a.start()
        first = self.a._thread
        self.a.start()
        self.assertIs(self.a._thread, first)
        with mock.patch.object(threading, "excepthook"):
            self.a.answer = mock.Mock(side_effect=SystemExit)
            self.until(lambda: not self.a.alive())
        del self.a.answer
        self.assertTrue(self.a.fds)                    # sigue teniendo lo suyo
        self.a.start()
        self.assertTrue(self.a.alive())
        self.assertIsNot(self.a._thread, first)

    def test_close_leaves_nothing_open(self):
        sealedcopy.BEAT_S = 30                         # no espera al próximo latido
        self.a.start()
        fds = [*self.a.fds, *self.a._wake]
        self.until(lambda: self.beats)
        t0 = time.monotonic()
        self.a.close()
        self.until(lambda: not self.a.alive())
        self.assertLess(time.monotonic() - t0, 10)
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual((self.a.fds, self.a._wake, self.a._ring), ([], (), None))
        self.a.start()
        self.assertFalse(self.a.alive())
        self.a.close()

    def test_close_without_ever_starting(self):
        fds = [*self.a.fds, *self.a._wake]
        self.a.close()
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_a_map_that_cannot_be_made_leaves_nothing(self):
        made = []

        def new(*_a, **_k):
            if len(made) == 2:
                raise b.BpfError(22, "Invalid argument")
            made.append(os.dup(1))
            return made[-1]
        with mock.patch.object(b, "map_create", new), mock.patch.object(b, "inode_storage_create", new), \
                self.assertRaises(b.BpfError):
            sealedcopy.Answers(mock.Mock())
        self.assertEqual(len(made), 2)
        for fd in made:
            with self.assertRaises(OSError):
                os.fstat(fd)


class TheCover(unittest.TestCase):
    """KernelCover: lo pone en marcha, lo cuenta entre lo suyo y lo cierra."""

    def cover(self, loaded=("memexec",)):
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.fds, kc.own_maps, kc.valuable, kc.copies = [3, 4], True, None, mock.Mock(fds=[5, 6])
        kc.loaded = dict.fromkeys(loaded, True)
        return kc

    def test_its_descriptors_are_ours(self):
        kc = self.cover()
        self.assertEqual(kc.own_fds(), [3, 4, 5, 6])
        kc.copies = None
        self.assertEqual(kc.own_fds(), [3, 4])

    def test_answers_only_with_its_program(self):
        for loaded, n in ((("memexec",), 1), (("setuid",), 0)):
            kc = self.cover(loaded)
            kc.keep_answering()
            self.assertEqual(kc.copies.start.call_count, n)
        kc.copies = None
        kc.keep_answering()

    def test_closes_it(self):
        kc = self.cover()
        kc.fds, copies = [], kc.copies
        kc.close()
        copies.close.assert_called_once_with()

    def test_which_variant_is_loaded(self):
        """La que resume, solo si este núcleo sabe; la otra no es un fallo, y tampoco si el núcleo no admite la primera."""
        refused = b.BpfError(22, "Sleepable programs can only use array, hash, and ringbuf maps")
        for has, answers_, asked in ((True, [(9, "")], [True]), (False, [(9, "")], [False]),
                                     (True, [refused, (9, "")], [True, False])):
            kc = self.cover()
            kc.off, kc.why, kc.modes, kc.loaded = {"hooks": {"memexec": 1}, "file_hash": has}, {}, {}, {}
            kc._link = mock.Mock()
            with mock.patch.object(b, "prog_load", side_effect=answers_) as load, \
                    mock.patch.object(kguard, "program", return_value=b"") as program:
                kc._load_shield("memexec", {})
            self.assertEqual((load.call_count, kc.why, kc.sleepable), (len(asked), {}, {"memexec": asked[-1]}))
            self.assertEqual([c.args[2]["_sleepable"] for c in program.mock_calls], asked)

    def test_whether_this_kernel_can_hash(self):
        for names, has in (({"BPF_FUNC_ima_inode_hash": 161, "BPF_FUNC_ima_file_hash": 193}, True),
                           ({"BPF_FUNC_ima_inode_hash": 161}, False), ({}, False)):
            with mock.patch.object(kshield, "enum_values", lambda _btf, what, n=names: n if what == "bpf_func_id" else {}):
                self.assertIs(kshield.offsets(b.BTF(b.INT_AND_U64))["file_hash"], has)


class TheMap(unittest.TestCase):
    """Lo que se le pide al núcleo para apuntar algo en un inodo."""

    def test_the_request(self):
        asked, closed = [], []

        def sys_(cmd, attr):
            asked.append((cmd, bytes(attr)))
            return 50 + len(asked)
        with mock.patch.object(b, "_sys", sys_), mock.patch.object(b.os, "close", closed.append):
            self.assertEqual(b.inode_storage_create(b"arx_ks_copies"), 52)
        (load, _), (create, attr) = asked
        self.assertEqual((load, create, closed), (18, 0, [51]))
        self.assertEqual(struct.unpack_from("<5I", attr, 0), (28, 4, 8, 0, 1))
        self.assertEqual(attr[28:44], b"arx_ks_copies".ljust(16, b"\0"))
        self.assertEqual(struct.unpack_from("<3I", attr, 48), (51, 1, 2))

    def test_its_types(self):
        """La clave, un int; el valor, un u64: leídos con el lector de BTF de Arx."""
        btf = b.BTF(b.INT_AND_U64)
        self.assertEqual([(btf.name(t[0]), t[1], t[3]) for t in btf.types[1:]], [("int", 1, 4), ("u64", 1, 8)])


if __name__ == "__main__":
    unittest.main()

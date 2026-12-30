"""0.1.2 · procguard: las señales que mandan los ficheros, los límites y los ficheros de /proc de los procesos de Arx, y los
ficheros del núcleo que actúan sobre todos los procesos. Los programas, instrucción a instrucción; su carga, lo que se
aprende de cada servidor y lo que ve la persona.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _bpfvm import CTX, TASK, VM, HashMap  # noqa: E402

from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import bpflsm, doctor, procguard, selfprotect, tpmusers  # noqa: E402

NOW = 10 ** 9
PROTECT, STATE, TRIES, OWNERS, KFILES, DAEMONS, WHO, OWN = 3, 4, 5, 6, 7, 8, 9, 10
ARX, HELPER, DNS, SHELL = 500, 501, 502, 900        # el guardián, un hijo suyo, el vigía del DNS y alguien de fuera
# un núcleo inventado: dónde está cada campo
OFF = {**{n: 1000 + i for i, n in enumerate(procguard.HOOKS)},
       "tgid": 0x10, "mm": 0x18, "real_parent": 0x20, "pid_links": 0x30, "exe_file": 0x40, "tasks": 0x50,
       "f_mode": 0x08, "f_inode": 0x20, "f_owner": 0x40, "owner_file": None, "i_sb": 0x28, "i_ino": 0x40,
       "i_generation": 0x48, "s_magic": 0x60, "s_dev": 0x10, "proc_pid": 0x00, "proc_vfs": 0x80,
       "f_path": 0x60, "p_dentry": 0x08, "d_name": 0x20, "q_name": 0x08, "machine": "x86_64", "syscall": 0x78,
       "d_inode": 0x38, "d_parent": 0x48, "p_hw": 0x100, "hw_target": 0x60, "p_attr": 0x80, "sample_type": 0x18}
VICTIM, FILE, INODE, SB, PID, DENTRY, NAME, MM, EXE, EXE_INODE, EXE_SB, PARENT, REGS = (
    0x100000 * i for i in range(2, 15))


def u32(*n):
    return struct.pack(f"<{len(n)}I", *(x & 0xFFFFFFFF for x in n))


def u64(*n):
    return struct.pack(f"<{len(n)}Q", *(x & 0xFFFFFFFFFFFFFFFF for x in n))


class Programs(unittest.TestCase):
    def setUp(self):
        self.tries, self.owners = HashMap(4, 48), HashMap(8, 32)
        self.kfiles, self.daemons = HashMap(16, 8), HashMap(16, 4)
        self.window, self.off = 0, dict(OFF)

    def vm(self, pid, *args):
        roles = {u32(ARX): u32(bpflsm.ROLE_GUARD), u32(HELPER): u32(bpflsm.ROLE_CHILD), u32(DNS): u32(bpflsm.ROLE_WATCH)}
        vm = VM({PROTECT: HashMap(4, 4, roles), STATE: HashMap(4, 24, {u32(0): u64(self.window, 0, 0)}),
                 TRIES: self.tries, OWNERS: self.owners, KFILES: self.kfiles, DAEMONS: self.daemons}, pid=pid, now=NOW,
                comm=b"tarea-con-nombre", uid=33)
        vm.put(CTX, u64(*args))
        vm.put(TASK + self.off["tgid"], u32(pid))
        vm.put(TASK + self.off["mm"], u64(MM))
        return vm

    def noted(self, vm):
        """{(quién, clase): (veces, destino)} de lo apuntado."""
        out = {}
        for k, v in vm.items(TRIES).items():
            who = struct.unpack("<I", k)[0]
            n, sig, target = struct.unpack_from("<QQQ", v)
            self.assertEqual(who >> bpflsm.TRY_CLASS_SHIFT & bpflsm.TRY_CLASS_MASK, sig & bpflsm.TRY_CLASS_MASK)
            out[(who & bpflsm.TRY_PID_MASK, sig)] = (n, target)
        return out


class SignalsFromFiles(Programs):
    def owner(self, pid, file=FILE):
        vm = self.vm(pid, file)
        self.assertEqual(vm.run(procguard.fowner_program(self.off, OWNERS)), 0)

    def send(self, sig, target=ARX, pid=SHELL, fown=None):
        fown = FILE + self.off["f_owner"] if fown is None else fown
        vm = self.vm(pid, VICTIM, fown, 0xDEAD00000000 | sig)     # un int: los 32 bits de arriba, cualquier cosa
        vm.put(VICTIM + self.off["tgid"], u32(target))
        got = vm.run(procguard.sigio_program(self.off, PROTECT, TRIES, OWNERS))
        return got, self.noted(vm), vm

    def test_none_reaches_arx_and_the_one_told_is_who_set_it_up(self):
        self.owner(SHELL)
        for sig in (0, 1, 9, 15, 19, 29, 34):
            self.tries.items.clear()
            got, told, _vm = self.send(sig, pid=ARX)          # quien corre es quien hizo la E/S
            self.assertEqual(got, -errno.EPERM, sig)
            self.assertEqual(told, {(SHELL, procguard.SIGIO_MARK): (1, sig << 32 | ARX)}, sig)

    def test_the_name_and_the_account_are_of_who_set_it_up(self):
        self.owner(SHELL)
        self.send(9, pid=ARX)
        v = next(iter(self.tries.items.values()))
        self.assertEqual(v[24:], u32(33, 33) + b"tarea-con-nombr\0")

    def test_a_window_does_not_open_it(self):
        self.window = NOW * 9
        self.assertEqual(self.send(9)[0], -errno.EPERM)

    def test_the_harmless_ones_and_other_processes(self):
        for sig in (17, 18, 23, 28):
            self.assertEqual(self.send(sig)[:2], (0, {}), sig)
        self.assertEqual(self.send(9, target=SHELL)[:2], (0, {}))
        self.assertEqual(self.send(9, target=HELPER)[0], -errno.EPERM)

    def test_an_unknown_author_is_told_as_unknown(self):
        self.assertEqual(self.send(9)[:2], (-errno.EPERM, {(0, procguard.SIGIO_MARK): (1, 9 << 32 | ARX)}))

    def test_what_a_process_of_arx_asked_for_itself_is_not_told(self):
        self.owner(ARX)
        self.assertEqual(self.send(29)[:2], (-errno.EPERM, {}))

    def test_repeated_ones_add_up(self):
        self.owner(SHELL)
        self.send(9)
        _got, _told, vm = self.send(9)
        self.assertEqual(self.noted(vm), {(SHELL, procguard.SIGIO_MARK): (2, 9 << 32 | ARX)})

    def test_where_the_owner_is_kept_apart_from_the_file(self):
        self.off["owner_file"] = 0
        code = procguard.fowner_program(self.off, OWNERS)
        vm = self.vm(SHELL, FILE)
        vm.put(FILE + self.off["f_owner"], u64(0x123450))
        vm.run(code)
        self.assertEqual(list(self.owners.items), [u64(0x123450)])
        self.assertEqual(self.send(9, fown=0x123450)[1], {(SHELL, procguard.SIGIO_MARK): (1, 9 << 32 | ARX)})
        self.owners.items.clear()
        self.vm(SHELL, FILE).run(code)                         # sin dueño todavía: nada que apuntar
        self.assertEqual(self.owners.items, {})

    def test_one_that_does_not_fit_is_counted(self):
        class Full(VM):
            def _call(self, fn, r):
                if fn == 2 and self.get(r[2], 4) != u32(bpflsm.TRIES_LOST):
                    return -errno.E2BIG
                return super()._call(fn, r)
        self.tries.items[u32(bpflsm.TRIES_LOST)] = bytes(48)
        _got, _told, vm = self.send(9)                             # este cabe
        self.assertEqual((len(vm.items(TRIES)), vm.items(TRIES)[u32(bpflsm.TRIES_LOST)]), (2, bytes(48)))
        self.tries.items.clear()
        with mock.patch(f"{__name__}.VM", Full):
            self.assertEqual(self.send(9)[0], -errno.EPERM)        # ni esa cuenta está
            self.tries.items[u32(bpflsm.TRIES_LOST)] = bytes(48)
            got, _told, vm = self.send(9)
        self.assertEqual(got, -errno.EPERM)
        self.assertEqual(vm.items(TRIES), {u32(bpflsm.TRIES_LOST): u64(1) + bytes(40)})


class Limits(Programs):
    def ask(self, what, pid=SHELL, target=ARX, regs=None, mm=MM):
        vm = self.vm(pid, VICTIM, 7, 0)
        vm.put(VICTIM + self.off["tgid"], u32(target))
        vm.put(TASK + self.off["mm"], u64(mm))
        if regs is not None:
            vm.regs = REGS
            vm.put(REGS + self.off["syscall"], regs)
        return vm.run(procguard.limit_program(self.off, PROTECT, STATE, TRIES, what)), self.noted(vm)

    def test_who_may(self):
        for what, code in procguard.LIMITS.items():
            self.tries.items.clear()
            self.assertEqual(self.ask(what), (-errno.EPERM, {(SHELL, procguard.LIMIT_MARK): (1, code << 32 | ARX)}), what)
            self.tries.items.clear()
            for pid in (1, ARX):
                self.assertEqual(self.ask(what, pid=pid), (0, {}), (what, pid))
            self.assertEqual(self.ask(what, pid=HELPER, target=HELPER), (0, {}))
            self.assertEqual(self.ask(what, target=SHELL + 1), (0, {}))
            self.assertEqual(self.ask(what, pid=HELPER)[0], -errno.EPERM)      # un hijo, sobre el guardián
            with mock.patch.object(bpflsm, "ROLE_CHILD", bpflsm.ROLE_WATCH):
                self.assertEqual(self.ask(what, pid=HELPER, target=HELPER)[0], 0)      # el vigía del DNS, los suyos

    def test_with_a_window(self):
        self.window = NOW * 9
        for what in procguard.LIMITS:
            self.assertEqual(self.ask(what), (0, {}), what)

    def test_the_scheduling_question_of_a_cgroup(self):
        for machine, (_field, load) in procguard.SYSCALL_FIELD.items():
            self.off["machine"] = machine
            self.tries.items.clear()
            size = 8 if load is bpflsm.ldx_dw else 4
            for n in procguard.WRITES[machine]:
                self.assertEqual(self.ask("sched", regs=n.to_bytes(size, "little")), (0, {}), (machine, n))
            for n in (0, 144, 156, 157, 203, 241, 314, 351):    # sched_set* de las dos tablas, y read
                self.assertEqual(self.ask("sched", regs=n.to_bytes(size, "little"))[0], -errno.EPERM, (machine, n))
        self.tries.items.clear()
        self.assertEqual(self.ask("sched", mm=0), (0, {}))                     # un hilo del núcleo
        self.assertEqual(self.ask("sched")[0], -errno.EPERM)                   # sin registros que leer

    def test_the_calls_that_write(self):
        """write, writev, pwrite64, pwritev2, sendfile, splice y io_uring_enter, en las dos tablas de cada máquina."""
        for machine, numbers in (("x86_64", {1, 20, 18, 328, 40, 275, 426, 4, 146, 181, 379, 187, 239, 313}),
                                 ("aarch64", {64, 66, 68, 287, 71, 76, 426, 4, 146, 181, 393, 187, 239, 340})):
            self.assertLessEqual(numbers, set(procguard.WRITES[machine]), machine)

    def test_the_calls_that_write_are_never_one_that_sets_the_scheduling(self):
        theirs = {"x86_64": {142, 144, 203, 314, 154, 156, 241, 351, 97, 34, 289}, "aarch64": {118, 119, 122, 274, 154,
                                                                                               156, 241, 380, 140}}
        for machine, numbers in theirs.items():
            self.assertFalse(numbers & set(procguard.WRITES[machine]), machine)


class Files(Programs):
    def open(self, pid=SHELL, mode=bpflsm.FMODE_WRITE, magic=procguard.PROC_MAGIC, ino=77, of=ARX, name=b"oom_score_adj",
             parent=2, exe=(5, 6), off=None, unreadable=()):
        """Abre un fichero; `of`: de qué proceso es (None: de ninguno; 0: de uno que ya no está)."""
        off = off or self.off
        vm = self.vm(pid, FILE)
        vm.put(FILE + OFF["f_mode"], u32(mode))
        vm.put(FILE + OFF["f_inode"], u64(INODE))
        vm.put(FILE + OFF["f_path"] + OFF["p_dentry"], u64(DENTRY))
        vm.put(DENTRY + OFF["d_name"] + OFF["q_name"], u64(NAME))
        vm.put(NAME, name + b"\0")
        vm.put(INODE + OFF["i_sb"], u64(SB))
        vm.put(INODE + OFF["i_ino"], u64(ino))
        vm.put(SB + OFF["s_magic"], u64(magic))
        vm.put(INODE + OFF["proc_pid"] - OFF["proc_vfs"], u64(0 if of is None else PID))
        vm.put(PID + OFF["tasks"], u64(VICTIM + OFF["pid_links"] if of else 0))
        vm.put(VICTIM + OFF["tgid"], u32(of or 0))
        # con pid->tasks vacío no hay tarea: lo que hubiera en esa dirección no se mira
        vm.put(OFF["tgid"] - OFF["pid_links"] & (1 << 64) - 1, u32(ARX))
        vm.unreadable = set(unreadable)
        vm.put(TASK + OFF["real_parent"], u64(PARENT if parent else 0))
        vm.put(PARENT + OFF["tgid"], u32(parent))
        vm.put(MM + OFF["exe_file"], u64(EXE))
        vm.put(EXE + OFF["f_inode"], u64(EXE_INODE))
        vm.put(EXE_INODE + OFF["i_ino"], u64(exe[1]))
        vm.put(EXE_INODE + OFF["i_sb"], u64(EXE_SB))
        vm.put(EXE_INODE + OFF["i_generation"], u32(3))
        vm.put(EXE_SB + OFF["s_dev"], u32(exe[0]))
        code = procguard.files_program(off, PROTECT, STATE, TRIES, KFILES, DAEMONS)
        return vm.run(code), self.noted(vm)

    def test_what_is_of_a_process_of_arx(self):
        self.assertEqual(self.open(), (-errno.EPERM, {(SHELL, procguard.PROCF_MARK): (1, ARX)}))
        self.tries.items.clear()
        self.assertEqual(self.open(pid=ARX), (0, {}))
        self.assertEqual(self.open(pid=1, of=1), (0, {}))
        self.assertEqual(self.open(pid=1), (0, {(1, procguard.PROCF_MARK): (1, ARX)}))      # puede ser para una unidad
        self.tries.items.clear()
        self.assertEqual(self.open(pid=HELPER, of=HELPER), (0, {}))
        self.assertEqual(self.open(pid=DNS, of=DNS), (0, {}))
        self.assertEqual(self.open(pid=DNS), (-errno.EPERM, {(DNS, procguard.PROCF_MARK): (1, ARX)}))
        self.tries.items.clear()
        self.assertEqual(self.open(mode=1), (0, {}))            # leer
        self.assertEqual(self.open(of=SHELL + 1), (0, {}))
        self.assertEqual(self.open(of=0), (0, {}))
        self.kfile(1, True, magic=0xEF53)
        self.assertEqual(self.open(magic=0xEF53), (0, {}))      # el mismo número en otro sistema de ficheros
        for at in (INODE + OFF["proc_pid"] - OFF["proc_vfs"], PID + OFF["tasks"], VICTIM + OFF["tgid"], NAME):
            self.assertEqual(self.open(unreadable=[at]), (0, {}), hex(at))
        self.window = NOW * 9
        self.assertEqual(self.open(), (0, {}))

    def test_its_memory_is_for_the_trace_hook(self):
        self.assertEqual(self.open(name=b"mem"), (0, {}))
        self.assertEqual(self.open(name=b"mems")[0], -errno.EPERM)
        without = {**self.off, "d_name": None}
        self.assertEqual(self.open(name=b"mem", off=without)[0], -errno.EPERM)

    def kfile(self, code, deny, ino=77, magic=procguard.PROC_MAGIC):
        self.kfiles.items[u64(ino, magic)] = u32(code, int(deny))

    def test_a_file_of_the_kernel(self):
        self.kfile(1, True)
        self.assertEqual(self.open(of=None), (-errno.EPERM, {(SHELL, procguard.KFILE_MARK): (1, 1)}))
        for pid in (HELPER, 1):
            self.assertEqual(self.open(of=None, pid=pid)[0], -errno.EPERM, pid)
        self.tries.items.clear()
        self.assertEqual(self.open(of=None, pid=ARX), (0, {}))
        self.assertEqual(self.open(of=None, ino=78), (0, {}))
        self.assertEqual(self.open(of=None, mode=1), (0, {}))
        self.assertEqual(self.open(magic=procguard.SYSFS_MAGIC, of=None), (0, {}))   # el mismo inodo, en sysfs
        self.window = NOW * 9
        self.assertEqual(self.open(of=None), (0, {}))

    def test_one_that_is_only_noted(self):
        self.kfile(3, False, magic=procguard.SYSFS_MAGIC)
        self.assertEqual(self.open(magic=procguard.SYSFS_MAGIC), (0, {(SHELL, procguard.KFILE_MARK): (1, 3)}))
        self.tries.items.clear()
        self.assertEqual(self.open(magic=procguard.SYSFS_MAGIC, pid=1), (0, {(1, procguard.KFILE_MARK): (1, 3)}))

    def test_the_services_that_retire_memory(self):
        self.kfile(2, True, magic=procguard.SYSFS_MAGIC)
        self.kfile(1, True, ino=80)
        self.daemons.items[bpflsm.file_key(5, 6, 3)] = u32(1)
        ask = lambda **kw: self.open(magic=procguard.SYSFS_MAGIC, **kw)[0]  # noqa: E731
        self.assertEqual(ask(parent=1), 0)
        self.assertEqual(ask(parent=2), -errno.EPERM)                      # no lo lanzó pid 1
        self.assertEqual(ask(parent=0), -errno.EPERM)
        self.assertEqual(ask(parent=1, exe=(5, 7)), -errno.EPERM)          # otro ejecutable
        self.assertEqual(self.open(of=None, ino=80, parent=1)[0], -errno.EPERM)      # sysrq-trigger no entra en eso
        for missing in ("exe_file", "real_parent", "s_dev"):
            self.assertEqual(ask(parent=1, off={**self.off, missing: None}), -errno.EPERM, missing)


class Perf(Programs):
    def ask(self, target=ARX, sample=0, pid=SHELL):
        vm = self.vm(pid, FILE)
        vm.put(FILE + OFF["p_hw"] + OFF["hw_target"], u64(VICTIM if target else 0))
        vm.put(FILE + OFF["p_attr"] + OFF["sample_type"], u64(sample))
        vm.put(VICTIM + OFF["tgid"], u32(target or 0))
        return vm.run(procguard.perf_program(self.off, PROTECT, TRIES)), self.noted(vm)

    def test_on_a_process_of_arx(self):
        for self.window in (0, NOW * 9):
            self.tries.items.clear()
            self.assertEqual(self.ask(), (-errno.EPERM, {(SHELL, procguard.PERF_MARK): (1, ARX)}))
        self.tries.items.clear()
        for pid in (1, ARX, HELPER):
            self.assertEqual(self.ask(pid=pid), (0, {}), pid)
        self.assertEqual(self.ask(target=SHELL + 1, sample=procguard.STACKS), (0, {}))

    def test_the_dns_watch_is_no_more_than_the_rest(self):
        with mock.patch.object(bpflsm, "ROLE_CHILD", bpflsm.ROLE_WATCH):
            self.assertEqual(self.ask(pid=HELPER)[0], -errno.EPERM)

    def test_on_every_cpu(self):
        for bit in (12, 13):
            self.tries.items.clear()
            self.assertEqual(self.ask(target=0, sample=1 << bit | 1), (0, {(SHELL, procguard.PERF_MARK): (1, procguard.WIDE)}))
        self.tries.items.clear()
        self.assertEqual(self.ask(target=0, sample=0xFFFFF ^ procguard.STACKS), (0, {}))


class Fanotify(Programs):
    """Un árbol de directorios de mentira: cada dentry en DENTRY + n·0x1000, con su inodo 100 + n."""

    def ask(self, depth, own=None, mask=0x10000, kind=0, pid=SHELL, dev=5, off=None, empty=None):
        """Una marca en algo que está `depth` niveles por debajo del inodo 100, que es el de Arx (salvo `own`)."""
        off = off or self.off
        vm = self.vm(pid, FILE, mask, 0xDEAD00000000 | kind)
        own = {bpflsm.file_key(5, 100): u32(2), bpflsm.file_key(5, 0): u32(0)} if own is None else own
        vm.maps[OWN] = HashMap(16, 4, own)
        vm.put(FILE + OFF["p_dentry"], u64(DENTRY + depth * 0x1000))
        vm.put(SB + OFF["s_dev"], u32(dev))
        for n in range(depth + 1):
            d, ino = DENTRY + n * 0x1000, INODE + n * 0x1000
            vm.put(d + OFF["d_inode"], u64(0 if n == empty else ino))
            vm.put(d + OFF["d_parent"], u64(d - 0x1000 if n else d))
            vm.put(ino + OFF["i_ino"], u64(100 + n))
            vm.put(ino + OFF["i_sb"], u64(SB))
        return vm.run(procguard.notify_program(off, PROTECT, TRIES, OWN)), self.noted(vm)

    def test_on_what_is_arxs(self):
        for depth in range(procguard.OWN_DEPTH):
            for bit in (16, 17, 18, 20):
                self.tries.items.clear()
                self.assertEqual(self.ask(depth, mask=1 << bit), (-errno.EPERM, {(SHELL, procguard.NOTIFY_MARK): (1, 2)}))
        self.tries.items.clear()
        self.assertEqual(self.ask(procguard.OWN_DEPTH), (0, {}))
        self.assertEqual(self.ask(1, mask=0xFFFFFFFF & ~procguard.PERMISSION), (0, {}))     # solo mirar
        self.assertEqual(self.ask(1, dev=6), (0, {}))
        self.assertEqual(self.ask(1, own={}), (0, {}))
        for level in (0, 3):                                        # un nombre sin fichero
            self.assertEqual(self.ask(3, empty=level), (0, {}), level)
        for pid in (1, ARX, HELPER):
            self.assertEqual(self.ask(0, pid=pid), (0, {}), pid)
        self.window = NOW * 9
        self.assertEqual(self.ask(0)[0], -errno.EPERM)

    def test_on_a_whole_filesystem(self):
        for kind in (1, 2):
            self.tries.items.clear()
            self.assertEqual(self.ask(1, kind=kind), (0, {(SHELL, procguard.NOTIFY_MARK): (1, procguard.WIDE)}))
        self.tries.items.clear()
        self.assertEqual(self.ask(0, kind=1, dev=6), (0, {}))
        self.assertEqual(self.ask(0, kind=1, mask=0x20), (0, {}))
        self.assertEqual(self.ask(0, kind=1, empty=0), (0, {}))


class Kernel:
    """bpf(2) para la carga: mapas en memoria, programas que cargan o no."""

    def __init__(self, refuse=()):
        self.maps, self.loaded, self.refuse, self.last = {}, {}, set(refuse), 100

    def map_create(self, key, value, entries, name, kind=1, flags=0):
        self.last += 1
        self.maps[self.last] = {"spec": (key, value, entries, kind, flags), "items": {}}
        return self.last

    def prog_load(self, code, hook, name, *_a):
        if hook in self.refuse:
            raise bpflsm.BpfError(errno.EACCES, "R1 invalid mem access")
        self.last += 1
        self.loaded[self.last] = (hook, name)
        return self.last, ""

    def attach(self, fd):
        return fd + 1000

    def patch(self):
        def update(fd, k, v, *_a):
            self.maps[fd]["items"][k] = v

        def delete(fd, k):
            del self.maps[fd]["items"][k]
        return mock.patch.multiple(bpflsm, map_create=self.map_create, prog_load=self.prog_load, attach=self.attach,
                                   map_update=update, map_delete=delete)


class Loading(unittest.TestCase):
    def guard(self, off=None, refuse=()):
        k = Kernel(refuse)
        p = k.patch()
        p.start()
        self.addCleanup(p.stop)
        self.sg = types.SimpleNamespace(protect_fd=3, state_fd=4, tries_fd=5, fds=[])
        self.sg._hooked = self.sg.fds.append
        with mock.patch.object(procguard, "offsets", lambda btf: off or OFF):
            return k, procguard.ProcGuard(self.sg, object())

    def test_each_on_its_own(self):
        k, g = self.guard()
        self.assertEqual((g.loaded, g.missing), (list(procguard.HOOKS), {}))
        self.assertEqual({h for h, _n in k.loaded.values()}, {OFF[n] for n in procguard.HOOKS})
        # todo lo que crea lo suelta la SelfGuard al cerrar
        self.assertEqual(set(self.sg.fds), set(k.maps) | set(k.loaded) | {fd + 1000 for fd in k.loaded})

    def test_one_that_does_not_load_leaves_the_others(self):
        _k, g = self.guard(refuse={OFF["nice"]})
        self.assertEqual(sorted(g.missing), ["nice"])
        self.assertIn("R1 invalid", g.missing["nice"])
        self.assertEqual(len(g.loaded), len(procguard.HOOKS) - 1)

    def test_a_btf_it_cannot_read(self):
        self.guard()
        self.sg.fds.clear()
        g = procguard.ProcGuard(self.sg, None)
        self.assertEqual((g.loaded, self.sg.fds, set(g.missing)), ([], [], set(procguard.HOOKS)))
        self.assertIn("AttributeError", g.missing["sched"])
        self.assertFalse(g.denies(1))
        g.guard_kernel_files()
        g.allow_daemons([b"a" * 16])

    def test_what_a_kernel_does_not_have(self):
        for gone, names in (("memory", ["memory"]), ("syscall", ["sched"]), ("machine", ["sched"]),
                            ("proc_pid", ["files"]), ("f_owner", ["fowner"]), ("tgid", sorted(set(procguard.HOOKS) - {"fowner"}))):
            if gone == "tgid":
                names = sorted(set(names) - {"notify"})
            _k, g = self.guard({**OFF, gone: None})
            self.assertEqual(sorted(g.missing), names, gone)
            self.assertEqual(set(g.missing.values()), {"este núcleo no lo tiene"})
        # lo que solo hace falta para una excepción no quita el programa
        self.assertEqual(self.guard({**OFF, "exe_file": None, "d_name": None})[1].missing, {})

    def test_the_maps_programs_only_read(self):
        k, g = self.guard()
        for fd in (g.kfiles_fd, g.daemons_fd, g.own_fd):
            self.assertEqual(k.maps[fd]["spec"][3:], (bpflsm.BPF_MAP_TYPE_HASH, bpflsm.BPF_F_RDONLY_PROG))
        self.assertEqual(k.maps[g.owners_fd]["spec"], (8, 32, procguard.MAX_OWNERS, procguard.BPF_MAP_TYPE_LRU_HASH, 0))

    def test_the_files_of_this_kernel(self):
        k, g = self.guard()
        self.assertIsNone(g.status()["sysrq"])
        inos = {"/proc/sysrq-trigger": 11, "/sys/devices/system/memory/soft_offline_page": 13}

        def stat(path, *_a, **_k):
            if path not in inos:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_ino=inos[path])
        with mock.patch.object(procguard.os, "stat", stat):
            g.guard_kernel_files()
            items = k.maps[g.kfiles_fd]["items"]
            trigger, soft = u64(11, procguard.PROC_MAGIC), u64(13, procguard.SYSFS_MAGIC)
            self.assertEqual(items, {trigger: u32(1, 1), soft: u32(3, 0)})
            self.assertEqual((g.denies(1), g.denies(3), g.denies(2), g.status()["sysrq"]), (True, False, False, True))
            g.guard_kernel_files(sysrq_allowed=True)
            self.assertEqual(items, {trigger: u32(1, 0), soft: u32(3, 0)})
            self.assertEqual((g.denies(1), g.status()["sysrq"]), (False, False))
            inos["/sys/devices/system/memory/hard_offline_page"] = 12
            g.guard_kernel_files(sysrq_allowed=True)            # las páginas de memoria, igual que siempre
            self.assertEqual(items.pop(u64(12, procguard.SYSFS_MAGIC)), u32(2, 1))
            g.kfiles.pop(u64(12, procguard.SYSFS_MAGIC))
            del inos["/sys/devices/system/memory/hard_offline_page"]
            del inos["/sys/devices/system/memory/soft_offline_page"]
            g.guard_kernel_files()
            self.assertEqual(items, {trigger: u32(1, 1)})
            with mock.patch.object(bpflsm, "map_update", side_effect=AssertionError):
                g.guard_kernel_files()                          # sin cambios, nada que escribir

    def test_the_key_of_a_packaged_program(self):
        for verdict, ident, want in ((True, (77, 5), bpflsm.file_key(0x801, 77, 5)), (None, (77, 5), None),
                                     (False, (77, 5), b""), (True, None, b"")):
            with mock.patch.object(tpmusers, "verdict", lambda p, v=verdict: v), \
                    mock.patch.object(tpmusers, "_ident", lambda p, i=ident: i), \
                    mock.patch.object(tpmusers, "kernel_dev_of", lambda p: 0x801):
                self.assertEqual(procguard.packaged_key("/x"), want)

    def test_the_memory_services(self):
        k, g = self.guard()
        g.allow_daemons({b"a" * 16, b"b" * 16})
        g.allow_daemons([b"b" * 16])
        self.assertEqual(k.maps[g.daemons_fd]["items"], {b"b" * 16: u32(1)})

    def test_where_arx_lives(self):
        k, g = self.guard()
        inos = {"/etc/arx": (5, 11), "/var/lib/arx": (6, 11), "/usr/lib/arx/arx.pyz": (5, 12)}

        def stat(path, *_a, **_k):
            if path not in inos:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_ino=inos[path][1])
        with mock.patch.object(procguard.os, "stat", stat), \
                mock.patch.object(tpmusers, "kernel_dev_of", lambda p: inos[p][0]):
            g.guard_own(["/etc/arx", "/nada", "/var/lib/arx", "/usr/lib/arx/arx.pyz"])
            items = k.maps[g.own_fd]["items"]
            key = bpflsm.file_key
            self.assertEqual(items, {key(5, 11): u32(1), key(6, 11): u32(3), key(5, 12): u32(4), key(5, 0): u32(0),
                                     key(6, 0): u32(0)})
            self.assertEqual([g.own_path(n) for n in (0, 1, 3, 4, 5)],
                             [None, "/etc/arx", "/var/lib/arx", "/usr/lib/arx/arx.pyz", None])
            with mock.patch.object(bpflsm, "map_update", side_effect=AssertionError):
                g.guard_own(["/etc/arx", "/nada", "/var/lib/arx", "/usr/lib/arx/arx.pyz"])
            g.guard_own(["/etc/arx"])
            self.assertEqual(items, {key(5, 11): u32(1), key(5, 0): u32(0)})

    def test_what_was_only_noted(self):
        _k, g = self.guard()
        g.kfiles = {b"a": (1, True), b"b": (3, False)}
        for sig, target, want in ((procguard.KFILE_MARK, 1, False), (procguard.KFILE_MARK, 3, True),
                                  (procguard.PERF_MARK, 500, False), (procguard.PERF_MARK, procguard.WIDE, True),
                                  (procguard.NOTIFY_MARK, 2, False), (procguard.NOTIFY_MARK, procguard.WIDE, True),
                                  (procguard.LIMIT_MARK, 3 << 32 | 500, False), (procguard.PROCF_MARK, 3, False)):
            self.assertIs(g.noted(sig, target), want, (sig, target))
            self.assertIs(g.noted(sig, target, 1), want or sig == procguard.PROCF_MARK, (sig, target))
            self.assertIs(g.noted(sig, target, 9), want, (sig, target))

    def test_without_the_program_nothing_to_write(self):
        k, g = self.guard({**OFF, "files": None, "notify": None})
        g.guard_own(["/etc"])
        with mock.patch.object(procguard.os, "stat", lambda *_a, **_k: types.SimpleNamespace(st_ino=9)):
            g.guard_kernel_files()
        g.allow_daemons([b"a" * 16])
        self.assertEqual(k.maps[g.owners_fd]["items"], {})
        self.assertIsNone(g.status()["sysrq"])

    def test_what_it_asks_of_a_kernel(self):
        asked = []

        class Btf:
            KIND_FUNC = 12

            def find(self, kind, name):
                return 7

            def member(self, struct_name, field):
                asked.append((struct_name, field))
                return 8
        with mock.patch.object(procguard.os, "uname", return_value=types.SimpleNamespace(machine="aarch64")):
            off = procguard.offsets(Btf())
        self.assertEqual((off["machine"], set(off.values())), ("aarch64", {7, 8, "aarch64"}))
        self.assertIn(("pt_regs", "syscallno"), asked)
        with mock.patch.object(procguard.os, "uname", return_value=types.SimpleNamespace(machine="riscv64")):
            off = procguard.offsets(Btf())
        self.assertEqual((off["machine"], off["syscall"]), (None, None))


class ThisServer(unittest.TestCase):
    """HostBase: los servicios de alta disponibilidad de este servidor."""

    def setUp(self):
        self.active, self.ok = {}, {}
        from arx import sdbus
        for p in (mock.patch.object(sdbus, "show_many", lambda units, props: self.active if self.active is None else
                                    {u: {"ActiveState": self.active.get(u[:-8], "inactive")} for u in units}),
                  mock.patch.object(tpmusers, "verdict", lambda path: self.ok.get(path, False))):
            p.start()
            self.addCleanup(p.stop)
        self.host = procguard.HostBase()

    def look(self, base, window=False, trusted=True):
        return self.host.look(base, 100.0, window, trusted)

    def test_most_servers_have_none(self):
        base, passing, added = self.look(None)
        self.assertEqual((base["ha"], passing, added), ([], False, []))
        self.assertEqual(self.look(base), (base, False, []))

    def test_what_runs_from_its_package_the_first_time(self):
        self.active, self.ok = {"pacemaker": "active", "sbd": "activating", "drbd": "failed", "corosync": "active"}, \
            {"/usr/sbin/pacemakerd": True, "/usr/sbin/sbd": True, "/usr/sbin/drbdadm": True}
        base, passing, added = self.look(None)
        self.assertEqual((base["ha"], passing, added), (["pacemaker", "sbd"], True, ["pacemaker", "sbd"]))

    def test_later_ones_only_with_a_window(self):
        self.active, self.ok = {"sbd": "active"}, {"/usr/sbin/sbd": True}
        base = {"ha": [], "at": 1}
        self.assertEqual(self.look(base), (base, False, []))
        new, passing, added = self.look(base, window=True)
        self.assertEqual((new["ha"], passing, added), (["sbd"], True, ["sbd"]))
        self.assertEqual(self.look(new, window=True), (new, True, []))
        self.active["pacemaker"], self.ok["/usr/sbin/pacemakerd"] = "active", True
        self.assertEqual(self.look(new, window=True)[0]["ha"], ["pacemaker", "sbd"])

    def test_what_is_in_the_base_stays_while_its_package_is_there(self):
        base = {"ha": ["pacemaker"], "at": 1}
        self.active, self.ok = {}, {"/usr/sbin/pacemakerd": True}      # parado ahora: el nodo se está recuperando
        self.assertEqual(self.look(base), (base, True, []))
        self.ok = {"/usr/sbin/pacemakerd": None}                       # una actualización, a medias
        self.assertEqual(self.look(base), (base, True, []))
        self.ok = {"/usr/sbin/pacemakerd": False}
        self.assertEqual(self.look(base), (base, False, []))
        self.ok = {"/usr/sbin/pacemakerd": None}
        self.assertEqual(self.look(base), (base, False, []))

    def test_until_it_is_known_nothing_is_learned(self):
        self.active, self.ok = {"sbd": "active"}, {"/usr/sbin/sbd": None}
        self.assertEqual(self.look(None), (None, True, []))
        self.active = None                                              # systemd no contesta
        self.assertEqual(self.look(None), (None, True, []))
        self.assertEqual(self.look({"ha": [], "at": 1}, window=True), ({"ha": [], "at": 1}, False, []))
        self.active, self.ok = {"sbd": "active"}, {"/usr/sbin/sbd": True}
        self.assertEqual(self.look(None, trusted=False), (None, True, []))
        self.active = {}
        self.assertEqual(self.look(None, trusted=False), (None, False, []))
        self.active = {"sbd": "active"}
        self.ok = {}
        self.assertEqual(self.look(None, trusted=False), (None, False, []))

    def test_when_to_look(self):
        self.assertTrue(self.host.due(0.0, False))
        self.look({"ha": [], "at": 1})
        self.assertFalse(self.host.due(159.9, False))
        self.assertTrue(self.host.due(160.0, False))
        self.assertTrue(self.host.due(101.0, True))                     # se abre una ventana

    def test_the_kept_base(self):
        self.assertEqual(procguard.clean_base({"ha": ["sbd", "otro", 3], "at": 5}), {"ha": ["sbd"], "at": 5})
        self.assertEqual(procguard.clean_base({"ha": [], "at": "x"}), {"ha": [], "at": 0})
        for bad in (None, [], {}, {"ha": "sbd"}):
            self.assertIsNone(procguard.clean_base(bad))

    def test_the_memory_services(self):
        got = {"/usr/sbin/rasdaemon": b"r" * 16, "/usr/sbin/mcelog": b""}
        with mock.patch.object(procguard, "packaged_key", got.get), mock.patch.object(procguard.os.path, "exists",
                                                                                        lambda p: True):
            self.assertEqual(procguard.memory_daemons(), (frozenset({b"r" * 16}), True))
            got["/usr/sbin/mcelog"] = None
            self.assertEqual(procguard.memory_daemons(), (frozenset({b"r" * 16}), False))


class InTheKeeper(unittest.TestCase):
    def setUp(self):
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.cfg, k.auth, k.unlocked_until, k.events = {}, {}, 0.0, []
        k.lock, k.state_lock = threading.Lock(), threading.RLock()
        k._seal_ready, k._auth_recheck, k._state_unverified = True, None, False
        k._persist_auth = mock.Mock(return_value=True)
        self.guard = mock.Mock()
        k.sg = types.SimpleNamespace(procguard=self.guard)
        self.running = {"sbd": True}
        for p in (mock.patch.object(procguard, "ha_running", lambda: self.running),
                  mock.patch.object(tpmusers, "verdict", lambda path: True),
                  mock.patch.object(procguard, "own_places", lambda: ["/etc/arx"]),
                  mock.patch.object(procguard, "memory_daemons", lambda: (frozenset({b"k"}), True))):
            p.start()
            self.addCleanup(p.stop)

    def test_the_first_time_it_is_learned_and_kept(self):
        self.k._sync_host()
        self.assertEqual(self.k.auth["host"]["ha"], ["sbd"])
        self.k._persist_auth.assert_called_once_with()
        self.guard.guard_kernel_files.assert_called_once_with(sysrq_allowed=True)
        self.guard.allow_daemons.assert_called_once_with(frozenset({b"k"}))
        self.guard.guard_own.assert_called_once_with(["/etc/arx"])
        self.assertEqual([(e["action"], e["added"], e["later"]) for e in self.k.events], [("self_host_ha", ["sbd"], False)])
        self.k._sync_host()                                     # aún no toca
        self.guard.guard_kernel_files.assert_called_once()

    def test_a_state_that_is_not_checked_teaches_nothing(self):
        for field, value in (("_seal_ready", False), ("_auth_recheck", {}), ("_state_unverified", True)):
            with mock.patch.object(self.k, field, value):
                self.k.__dict__.pop("_host", None)
                self.k._sync_host()
                self.assertNotIn("host", {n: v for n, v in self.k.auth.items() if v is not None}, field)
        self.k._persist_auth.assert_not_called()
        self.assertEqual(self.k.events, [])

    def test_with_the_window_of_an_account(self):
        self.k.auth["host"] = {"ha": [], "at": 1}
        self.k._sync_host()
        self.assertEqual(self.k.auth["host"]["ha"], [])
        self.guard.guard_kernel_files.assert_called_once_with(sysrq_allowed=False)
        self.k.unlocked_until = selfprotect.time.time() + 60
        self.k._sync_host()
        self.assertEqual(self.k.auth["host"]["ha"], ["sbd"])
        self.assertEqual([e["later"] for e in self.k.events], [True])

    def test_without_those_programs(self):
        self.k.sg = types.SimpleNamespace()
        self.k._sync_host()
        self.assertEqual(self.k.auth, {})

    def test_what_an_attempt_carries(self):
        self.guard.noted = lambda sig, target, sender: target >= procguard.WIDE
        self.guard.own_path = {2: "/etc/arx"}.get
        exe = ["/usr/sbin/clamd"]
        ask = lambda sig, target, sg=self.k.sg: selfprotect._procguard_extra(  # noqa: E731
            sg, {"sig": sig, "target": target, "sender": 9})
        with mock.patch.object(selfprotect, "_exe", lambda pid: exe[0]), \
                mock.patch.object(tpmusers, "verdict", lambda path: path == "/usr/sbin/clamd"):
            self.assertEqual(ask(procguard.PERF_MARK, 500), {})
            self.assertEqual(ask(procguard.PERF_MARK, procguard.WIDE), {"noted": True})
            self.assertEqual(ask(procguard.NOTIFY_MARK, 2), {"path": "/etc/arx"})
            self.assertEqual(ask(procguard.NOTIFY_MARK, procguard.WIDE), {"noted": True, "packaged": True})
            for exe[0] in ("/tmp/x", None):
                self.assertEqual(ask(procguard.NOTIFY_MARK, procguard.WIDE), {"noted": True, "packaged": False})
            self.assertEqual(ask(9, procguard.WIDE), {})
            self.assertEqual(ask(procguard.NOTIFY_MARK, 2, types.SimpleNamespace()), {})

    def test_an_attempt_that_was_noted(self):
        self.guard.noted = lambda sig, target, sender: True
        self.k.sg.attempts = lambda: [{"sender": 9, "comm": "sbd", "uid": 0, "sig": procguard.KFILE_MARK, "n": 1, "target": 1}]
        self.k.sec = self.k.mg = self.k.kc = None
        with mock.patch.object(selfprotect, "_tries_full", return_value=[]):
            got = [e for e in self.k.poll() if e["action"] == "self_denied"]
        self.assertEqual([e.get("noted") for e in got], [True])


class Kept(unittest.TestCase):
    """La base de este servidor, en el estado sellado del gate."""
    BASE = {"ha": ["sbd"], "at": 5}

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")})
        p.start()
        self.addCleanup(p.stop)
        for name in "sc":
            os.makedirs(os.path.join(d, name))
        config.write_json(config.state_dir() / accounts.GATE_STATE, {"x": 1})

    def keeper(self, verdict="ok"):
        with mock.patch.object(tpmseal, "state_open", lambda name, raw: (verdict, {"host": self.BASE})):
            return selfprotect.Keeper({"auth_word": config.hash_word("w")})

    def test_only_from_a_state_that_is_checked(self):
        for verdict, want in (("ok", self.BASE), ("forged", None), ("rolled_back", None), ("unavailable", None)):
            self.assertEqual(self.keeper(verdict).auth.get("host"), want, verdict)

    def test_a_state_checked_late(self):
        for had, want in ((None, self.BASE), ({"ha": [], "at": 9}, {"ha": [], "at": 9})):
            k = self.keeper("unavailable")
            k.auth = {"host": had}
            k._auth_recheck, k._auth_recheck_at = {"x": 1}, 0.0
            with mock.patch.object(tpmseal, "state_open", lambda name, raw: ("ok", {"host": self.BASE})), \
                    mock.patch.object(k, "_persist_auth", lambda now=False: True), contextlib.suppress(Exception):
                k._recheck_auth(now=1e12)
            self.assertEqual(k.auth["host"], want)

    def test_it_is_written_and_told(self):
        k = self.keeper()
        self.assertEqual(k._auth_body()["host"], self.BASE)
        import json
        sent = []
        for sg in (types.SimpleNamespace(procguard=mock.Mock(**{"status.return_value": {"loaded": ["nice"]}})), None):
            k.sg = sg
            k._answer(types.SimpleNamespace(sendall=lambda b: sent.append(json.loads(b))), {"op": "status"}, os.getpid())
        self.assertEqual([st["procguard"] for st in sent], [{"loaded": ["nice"], "ha": ["sbd"]}, None])
        k.auth.pop("host")
        self.assertNotIn("host", k._auth_body())

    def test_every_round_looks_at_it(self):
        class Done(Exception):
            pass
        k = self.keeper()
        k.cfg = {"protect": {"enabled": True}}
        k.sg = mock.Mock(tpm_guarded=False)
        with mock.patch.object(selfprotect.Keeper, "_sync_host", side_effect=Done), \
                mock.patch.object(selfprotect, "arx_procs", dict), \
                mock.patch.object(selfprotect.Keeper, "_sync_cgfiles", lambda s, p: None), \
                mock.patch.object(selfprotect.Keeper, "_sync_modules", lambda s, ids: None), \
                mock.patch.object(selfprotect.Keeper, "_sync_arx_files", lambda s: None), self.assertRaises(Done):
            k.sync()


class InTheSet(unittest.TestCase):
    """Los dos del conjunto fijado: guardan al relevo de una actualización."""
    OFF = {"tgid": 0x10, "group_leader": 0x18, "start": 0x28}
    RELAY = 600

    def setUp(self):
        self.tries = HashMap(4, 48)
        self.who = HashMap(16, 4, {bpflsm.who_key(self.RELAY, bpflsm.ROLE_RELAY, 50): u32(1)})

    def ask(self, build, pid, *args, target=None, start=50, role=None):
        if role is not None:
            self.who.items[bpflsm.who_key(pid, role, 70)] = u32(1)
        vm = VM({TRIES: self.tries, WHO: self.who}, pid=pid)
        vm.put(CTX, u64(VICTIM, *args))
        for at, tgid, ticks in ((VICTIM, target or self.RELAY, start), (TASK, pid, 70)):
            vm.put(at + 0x10, u32(tgid))
            vm.put(at + 0x18, u64(at))
            vm.put(at + 0x28, u64(ticks * bpflsm.NSEC_PER_TICK))
        got = vm.run(build(self.OFF, {"who": WHO, "tries": TRIES}))
        noted = [struct.unpack_from("<QQQ", v) for v in vm.items(TRIES).values()]
        self.tries.items.clear()
        return got, noted

    def test_a_signal_from_a_file(self):
        self.assertEqual(self.ask(bpflsm.sec_sigio_program, SHELL, 0, 9),
                         (-errno.EPERM, [(1, procguard.SIGIO_MARK, 9 << 32 | self.RELAY)]))
        for sig in procguard.HARMLESS_IO:
            self.assertEqual(self.ask(bpflsm.sec_sigio_program, SHELL, 0, sig), (0, []))
        self.assertEqual(self.ask(bpflsm.sec_sigio_program, SHELL, 0, 9, target=700), (0, []))
        self.assertEqual(self.ask(bpflsm.sec_sigio_program, SHELL, 0, 9, start=51), (0, []))    # otro, con su número

    def test_its_limits(self):
        self.assertEqual(self.ask(bpflsm.sec_limit_program, SHELL, 7),
                         (-errno.EPERM, [(1, procguard.LIMIT_MARK, 1 << 32 | self.RELAY)]))
        for pid in (1, self.RELAY):
            self.assertEqual(self.ask(bpflsm.sec_limit_program, pid, 7), (0, []), pid)
        self.assertEqual(self.ask(bpflsm.sec_limit_program, SHELL, 7, target=700), (0, []))
        for i, role in enumerate((bpflsm.ROLE_GATE, bpflsm.ROLE_GUARD)):
            self.assertEqual(self.ask(bpflsm.sec_limit_program, 800 + i, 7, role=role), (0, []))

    def test_they_are_part_of_the_set(self):
        for hook, link in (("sigio", "l_sigio"), ("limit", "l_limit"), ("switch", "l_switch")):
            self.assertIn(hook, bpflsm.SEC_OPTIONAL_HOOKS)
            self.assertIn(link, bpflsm.SEC_LINKS)
            self.assertIn((hook, link), [p[:2] for p in bpflsm.SEC_PROGRAMS])


class Told(unittest.TestCase):
    def told(self, sig, target, **kw):
        e = {"action": "self_denied", "sender": 77, "comm": "sh", "exe": "/bin/sh", "uid": 0, "sig": sig, "n": 2,
             "target": target, "at": 0.0, **kw}
        got = selfprotect.findings([e])
        self.assertEqual([f["kind"] for f in got], ["self_tamper"])
        return got[0]

    def test_each_one(self):
        for sig, target, sev, words in (
                (procguard.SIGIO_MARK, 9 << 32 | 500, "crit", "la señal 9 a un proceso de Arx (pid 500)"),
                (procguard.SIGIO_MARK, 500, "crit", "la señal 29 a un proceso de Arx (pid 500)"),
                (procguard.LIMIT_MARK, 1 << 32 | 500, "high", "cambiar los límites de un proceso de Arx (pid 500)"),
                (procguard.LIMIT_MARK, 2 << 32 | 500, "high", "cambiar la planificación de"),
                (procguard.LIMIT_MARK, 3 << 32 | 500, "high", "cambiar la prioridad de un"),
                (procguard.LIMIT_MARK, 4 << 32 | 500, "high", "cambiar la prioridad de disco"),
                (procguard.LIMIT_MARK, 5 << 32 | 500, "high", "cambiar el lugar de la memoria"),
                (procguard.PROCF_MARK, 500, "high", "escribir en /proc/500"),
                (procguard.KFILE_MARK, 1, "high", "escribir en /proc/sysrq-trigger"),
                (procguard.KFILE_MARK, 2, "high", "hard_offline_page"),
                (procguard.KFILE_MARK, 3, "med", "soft_offline_page"),
                (procguard.PERF_MARK, 500, "crit", "seguir con perf a un proceso de Arx (pid 500)"),
                (procguard.PERF_MARK, procguard.WIDE, "med", "la pila o los registros de todos"),
                (procguard.NOTIFY_MARK, 2, "high", "si se abren los ficheros de Arx (?)"),
                (procguard.NOTIFY_MARK, procguard.WIDE, "med", "un sistema de ficheros entero")):
            f = self.told(sig, target)
            self.assertEqual(f["sev"], sev, words)
            self.assertIn(words, f["detail"])
            self.assertIn("sh (pid 77, uid 0)", f["detail"])
            self.assertEqual(f["target"]["pid"], 77)

    def test_noted_and_unknown(self):
        f = self.told(procguard.KFILE_MARK, 1, noted=True)
        self.assertEqual(f["sev"], "high")
        self.assertIn("pidió al núcleo escribir en /proc/sysrq-trigger", f["detail"])
        self.assertIn("(/etc/arx)", self.told(procguard.NOTIFY_MARK, 1, path="/etc/arx")["detail"])
        self.assertEqual(self.told(procguard.NOTIFY_MARK, procguard.WIDE, noted=True, packaged=True)["sev"], "info")
        f = self.told(procguard.SIGIO_MARK, 9 << 32 | 500, sender=0, comm=None, exe=None)
        self.assertIn("no se sabe quién lo preparó", f["detail"])
        self.assertIsNone(f["target"]["pid"])

    def test_different_things_are_different_alerts(self):
        keys = {self.told(s, t)["fp_key"] for s, t in ((procguard.LIMIT_MARK, 1 << 32 | 5), (procguard.LIMIT_MARK, 2 << 32 | 5),
                                                       (procguard.PROCF_MARK, 5), (procguard.KFILE_MARK, 1),
                                                       (procguard.KFILE_MARK, 2), (procguard.SIGIO_MARK, 5),
                                                       (procguard.PERF_MARK, 5), (procguard.PERF_MARK, procguard.WIDE),
                                                       (procguard.NOTIFY_MARK, 5), (procguard.NOTIFY_MARK, procguard.WIDE))}
        self.assertEqual(len(keys), 10)
        self.assertEqual(self.told(procguard.PROCF_MARK, 5)["fp_key"], self.told(procguard.PROCF_MARK, 6)["fp_key"])

    def test_what_a_server_learned(self):
        for later, sev, words in ((False, "info", "al activar la autoprotección"), (True, "med", "abrió la ventana")):
            f = selfprotect.findings([{"action": "self_host_ha", "added": ["pacemaker", "sbd"], "later": later, "at": 0}])[0]
            self.assertEqual((f["kind"], f["sev"]), ("self_tamper", sev))
            self.assertIn("pacemaker, sbd", f["detail"])
            self.assertIn(words, f["why"])

    def test_status_and_doctor(self):
        good = {"procguard": {"loaded": ["sigio"], "missing": {}, "sysrq": True, "ha": []}}
        bad = {"procguard": {"loaded": [], "missing": {"nice": "no cabe"}, "sysrq": False, "ha": ["sbd"]}}
        self.assertEqual(procguard.status_lines(good), [])
        lines = procguard.status_lines(bad)
        self.assertEqual(len(lines), 2)
        self.assertIn("task_setnice no está en uso: no cabe", lines[0])
        self.assertIn("sbd puede reiniciar este servidor", lines[1])
        self.assertEqual(len(procguard.status_lines({"procguard": {**good["procguard"], "ha": ["sbd"]}})), 0)
        for st in (None, {}, {"procguard": None}, {"procguard": "x"}):
            self.assertEqual((procguard.problems(st), procguard.status_lines(st)), ([], []))
        for st, want, words in ((None, "ok", "el gate no contesta"), ({"x": 1}, "ok", "no está en uso"),
                                (good, "ok", "guarda los límites"), (bad, "warn", "task_setnice (no cabe)")):
            with mock.patch.object(selfprotect, "ask_gate", return_value=st):
                got = doctor.check_process_guard({})
            self.assertEqual(got["status"], want, st)
            self.assertIn(words, got["detail"])
        self.assertIn(("process_guard", doctor.check_process_guard), doctor.CHECKS)


class Places(unittest.TestCase):
    def test_where_arx_is(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            for n in ("etc", "var", "app.pyz"):
                os.mkdir(os.path.join(d, n))
            at = lambda *p: os.path.join(d, *p)  # noqa: E731
            with mock.patch.object(config, "state_dir", lambda: at("var")), \
                    mock.patch.object(config, "config_dir", lambda: at("etc")), \
                    mock.patch.object(config, "run_dir", lambda: None), \
                    mock.patch.object(procguard, "__file__", at("app.pyz", "arx", "modules", "procguard.py")):
                self.assertEqual(procguard.own_places(), [at("var"), at("etc"), at("app.pyz")])
            with mock.patch.object(config, "state_dir", lambda: at("var")), \
                    mock.patch.object(config, "config_dir", lambda: at("var")), \
                    mock.patch.object(config, "run_dir", lambda: at("no")):
                code = os.path.dirname(os.path.dirname(os.path.realpath(procguard.__file__)))
                self.assertEqual(procguard.own_places(), [at("var"), code])

    def test_who_decides_by_fanotify(self):
        with tempfile.TemporaryDirectory() as d:
            def proc(pid, *groups):
                for sub in ("fd", "fdinfo"):
                    os.makedirs(os.path.join(d, str(pid), sub))
                with open(os.path.join(d, str(pid), "comm"), "w") as f:
                    f.write(f"p{pid}\n")
                for n, (link, info) in enumerate(groups, 3):
                    os.symlink(link, os.path.join(d, str(pid), "fd", str(n)))
                    with open(os.path.join(d, str(pid), "fdinfo", str(n)), "w") as f:
                        f.write(info)
            head = "pos:\t0\nfanotify flags:3 event-flags:0\n"
            fan = "anon_inode:[fanotify]"
            proc(10, (fan, head + "fanotify mnt_id:1d mflags:0 mask:10000 ignored_mask:0\n"))
            proc(11, (fan, head + "fanotify ino:1 sdev:8 mflags:0 mask:20 ignored_mask:10000\n"))
            proc(12, ("/dev/null", head + "fanotify ino:1 sdev:8 mflags:0 mask:10000 ignored_mask:0\n"))
            proc(13, ("socket:[1]", ""), (fan, "fanotify ino:1 sdev:8 mflags:0 mask:zz\n"))
            proc(14, (fan, head + "fanotify ino:1 mask:8 ignored_mask:0\nfanotify sdev:8 mask:40002 ignored_mask:0\n"))
            os.mkdir(os.path.join(d, "self"))
            os.mkdir(os.path.join(d, "15"))
            got = sorted(procguard.permission_holders(d), key=lambda h: h["pid"])
        self.assertEqual(got, [{"pid": 10, "comm": "p10"}, {"pid": 14, "comm": "p14"}])
        self.assertEqual(procguard.permission_holders("/no/hay"), [])


class AThreadOfAnother(unittest.TestCase):
    def test_it_is_read_from_its_own_process(self):
        from arx.modules import hangguard
        d = tempfile.mkdtemp(prefix="arx-hilo-")
        self.addCleanup(shutil.rmtree, d, True)
        os.mkdir(os.path.join(d, "41"))
        for name, text in (("stat", "41 (a) b) D " + " ".join(["0"] * 10) + " 3 4 0 0\n"), ("wchan", "fanotify_handle_event"),
                           ("stack", "[<0>] fanotify_handle_event+0x1\n")):
            with open(os.path.join(d, "41", name), "w", encoding="ascii") as f:
                f.write(text)
        self.assertEqual(hangguard._task(41, d), {"state": "D", "cpu": 7, "wchan": "fanotify_handle_event",
                                                  "stack": "[<0>] fanotify_handle_event+0x1\n"})
        self.assertIsNone(hangguard._task(42, d))


class Held(unittest.TestCase):
    """hangguard: un hilo de Arx que espera a que otro diga si un fichero se abre."""

    def setUp(self):
        from arx.modules import hangguard
        self.h = hangguard
        for box in (hangguard._seen, hangguard._gate_seen):
            box.clear()
            self.addCleanup(box.clear)
        self.waits, self.gate = {}, {}
        for p in (mock.patch.object(procguard, "permission_holders",
                                    lambda: [{"pid": os.getpid(), "comm": "arx"}, {"pid": 7, "comm": "clamonacc"}]),
                  mock.patch.object(hangguard, "_emit", lambda ev: None),
                  mock.patch.object(hangguard, "_attribute", lambda tid, kind: ("/etc/passwd", None)),
                  mock.patch.object(hangguard, "_task", lambda tid, tasks=None: (self.gate if tasks else self.waits).get(tid)),
                  mock.patch.object(selfprotect, "_main_pid", lambda unit: 40 if self.gate else None),
                  mock.patch.object(hangguard.os, "listdir", lambda p: [str(t) for t in self.gate])):
            p.start()
            self.addCleanup(p.stop)
        hangguard._events.clear()
        self.addCleanup(hangguard._events.clear)

    def info(self, wchan="fanotify_handle_event", cpu=5):
        return {"state": "D", "cpu": cpu, "wchan": wchan, "stack": ""}

    def test_which_waits(self):
        for wchan, want in (("fanotify_handle_event", "fanotify"), ("fanotify_get_response.isra.0", "fanotify"),
                            ("fanotify_read", None), ("do_select", None)):
            self.assertEqual(self.h.fs_wait(self.info(wchan)), want, wchan)

    def test_a_thread_of_the_guardian(self):
        done, ready = threading.Event(), threading.Event()
        t = threading.Thread(target=lambda: (ready.set(), done.wait(20)), name="arx-prueba", daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(done.set)
        ready.wait(5)
        self.waits[t.native_id] = self.info()
        self.assertEqual(self.h.scan(100.0), [])
        self.assertEqual(self.h.scan(109.9), [])
        ev, = self.h.scan(110.0)
        self.assertEqual((ev["sev"], ev["kind"], ev["item"]), ("high", "sensor_hung", "/etc/passwd"))
        self.assertIn("clamonacc (pid 7)", ev["detail"])
        self.assertNotIn(f"pid {os.getpid()})", ev["detail"])
        self.assertIn("arx-prueba", ev["detail"])
        self.assertEqual(self.h.scan(130.0), [])                   # una vez por espera

    def test_the_gates(self):
        self.gate[41] = self.info()
        self.gate[42] = self.info("do_epoll_wait")
        self.assertEqual(self.h.scan(100.0), [])
        ev, = self.h.scan(120.0)
        self.assertIn("arx-gate", ev["detail"])
        self.assertIn("tid 41", ev["detail"])
        self.assertEqual(self.h.scan(140.0), [])
        self.gate[41] = self.info(cpu=6)                            # avanzó: otra espera
        self.assertEqual(self.h.scan(160.0), [])
        self.assertEqual(len(self.h.scan(180.0)), 1)
        self.gate.clear()
        self.assertEqual((self.h.scan(200.0), self.h._gate_seen), ([], {}))


class Signals(unittest.TestCase):
    def test_arx_goes_on_after_one(self):
        import signal
        from arx.modules import guard
        with mock.patch.object(signal, "signal") as put:
            guard._ignore_stray_signals()
        self.assertEqual({c.args[0] for c in put.call_args_list}, {signal.SIGHUP, signal.SIGINT, signal.SIGIO})


if __name__ == "__main__":
    unittest.main()
